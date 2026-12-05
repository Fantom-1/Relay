import { AGENT_HOST_TYPES, AgentHost, RelayError } from "../domain/types";
import type { CloudExecutionAdapter } from "../ports/cloud";
import type { RelayStore } from "../ports/store";
import { getSigningSecret } from "./files";
import { requireWorkspaceAccess } from "./workspaces";

export type WorkspacePolicy = {
  allowCloudExecution: boolean;
  cloudWebhookUrl: string | null;
  requireApprovalForCommands: boolean;
  allowedHosts: AgentHost[] | null;
  auditRetentionDays: number;
};

export const DEFAULT_WORKSPACE_POLICY: WorkspacePolicy = {
  allowCloudExecution: false,
  cloudWebhookUrl: null,
  requireApprovalForCommands: false,
  allowedHosts: null,
  auditRetentionDays: 90,
};

export function parseWorkspacePolicy(raw?: string | null): WorkspacePolicy {
  if (!raw) return DEFAULT_WORKSPACE_POLICY;
  try {
    const parsed = JSON.parse(raw) as Partial<WorkspacePolicy>;
    return {
      allowCloudExecution: Boolean(parsed.allowCloudExecution),
      cloudWebhookUrl: typeof parsed.cloudWebhookUrl === "string" && parsed.cloudWebhookUrl.trim() ? parsed.cloudWebhookUrl.trim() : null,
      requireApprovalForCommands: Boolean(parsed.requireApprovalForCommands),
      allowedHosts: Array.isArray(parsed.allowedHosts) ? parsed.allowedHosts : null,
      auditRetentionDays:
        typeof parsed.auditRetentionDays === "number" && Number.isInteger(parsed.auditRetentionDays)
          ? parsed.auditRetentionDays
          : 90,
    };
  } catch {
    return DEFAULT_WORKSPACE_POLICY;
  }
}

export async function getWorkspacePolicy(store: RelayStore, workspaceId: string): Promise<WorkspacePolicy> {
  const ws = await store.getWorkspaceById(workspaceId);
  return parseWorkspacePolicy(ws?.policy_json);
}

export async function updateWorkspaceGovernancePolicy(
  store: RelayStore,
  workspaceId: string,
  actorUserId: string,
  patch: {
    allowCloudExecution?: boolean;
    cloudWebhookUrl?: string | null;
    requireApprovalForCommands?: boolean;
    allowedHosts?: AgentHost[] | null;
    auditRetentionDays?: number;
  },
): Promise<WorkspacePolicy> {
  await requireWorkspaceAccess(store, workspaceId, actorUserId, "owner");
  const ws = await store.getWorkspaceById(workspaceId);
  if (!ws) throw new RelayError("NOT_FOUND", "Workspace not found.", 404);
  const current = parseWorkspacePolicy(ws.policy_json);

  let nextCloudUrl = current.cloudWebhookUrl;
  if (patch.cloudWebhookUrl !== undefined) {
    if (patch.cloudWebhookUrl === null || patch.cloudWebhookUrl.trim() === "") {
      nextCloudUrl = null;
    } else {
      let parsedUrl: URL;
      try {
        parsedUrl = new URL(patch.cloudWebhookUrl.trim());
      } catch {
        throw new RelayError("VALIDATION_ERROR", "Cloud webhook URL must be valid.", 400);
      }
      if (parsedUrl.protocol !== "https:") {
        throw new RelayError("VALIDATION_ERROR", "Cloud webhook URL must use HTTPS.", 400);
      }
      nextCloudUrl = parsedUrl.toString();
    }
  }

  let nextAllowedHosts = current.allowedHosts;
  if (patch.allowedHosts !== undefined) {
    if (patch.allowedHosts === null) {
      nextAllowedHosts = null;
    } else {
      const validSet = new Set<string>(AGENT_HOST_TYPES);
      for (const h of patch.allowedHosts) {
        if (!validSet.has(h)) {
          throw new RelayError("VALIDATION_ERROR", `Unknown host type '${h}' in allowed_hosts.`, 400);
        }
      }
      nextAllowedHosts = Array.from(new Set(patch.allowedHosts));
    }
  }

  let nextRetention = current.auditRetentionDays;
  if (patch.auditRetentionDays !== undefined) {
    if (!Number.isInteger(patch.auditRetentionDays) || patch.auditRetentionDays < 7 || patch.auditRetentionDays > 3650) {
      throw new RelayError("VALIDATION_ERROR", "audit_retention_days must be an integer between 7 and 3650.", 400);
    }
    nextRetention = patch.auditRetentionDays;
  }

  const next: WorkspacePolicy = {
    allowCloudExecution: patch.allowCloudExecution ?? current.allowCloudExecution,
    cloudWebhookUrl: nextCloudUrl,
    requireApprovalForCommands: patch.requireApprovalForCommands ?? current.requireApprovalForCommands,
    allowedHosts: nextAllowedHosts,
    auditRetentionDays: nextRetention,
  };

  await store.updateWorkspacePolicy(workspaceId, JSON.stringify(next));
  await store.recordAudit({
    workspaceId,
    actorType: "user",
    actorId: actorUserId,
    eventType: "workspace.policy_updated",
    resourceType: "workspace",
    resourceId: workspaceId,
    outcome: "allow",
    metadata: {
      allowCloudExecution: next.allowCloudExecution,
      requireApprovalForCommands: next.requireApprovalForCommands,
      allowedHosts: next.allowedHosts,
      auditRetentionDays: next.auditRetentionDays,
    },
  });

  return next;
}

/**
 * Opt-in Managed Cloud Execution Adapter dispatch.
 * Never auto-runs non-QUEUED or UNKNOWN tasks, and strictly requires workspace opt-in (`allowCloudExecution = true`).
 */
export async function dispatchCloudExecutionTask(
  store: RelayStore,
  adapter: CloudExecutionAdapter,
  input: {
    workspaceId: string;
    actorUserId: string;
    taskId: string;
    configuredSecret?: string;
  },
): Promise<{ dispatched: boolean; status_code: number | null; error?: string }> {
  await requireWorkspaceAccess(store, input.workspaceId, input.actorUserId);
  const policy = await getWorkspacePolicy(store, input.workspaceId);
  if (!policy.allowCloudExecution || !policy.cloudWebhookUrl) {
    throw new RelayError(
      "FORBIDDEN_ROLE",
      "Opt-in cloud execution (allow_cloud_execution + cloud_webhook_url) must be enabled in workspace policy first.",
      403,
    );
  }

  const task = await store.getTaskInWorkspace(input.workspaceId, input.taskId);
  if (!task) throw new RelayError("NOT_FOUND", `Task '${input.taskId}' not found.`, 404);
  if (task.state !== "QUEUED") {
    throw new RelayError(
      "INVALID_STATE_TRANSITION",
      `Only QUEUED tasks can be dispatched to cloud adapter (current: ${task.state}).`,
      409,
    );
  }

  const recipient = await store.getAgentInWorkspace(input.workspaceId, task.recipient_agent_id);
  if (!recipient || recipient.execution_mode !== "cloud") {
    throw new RelayError(
      "VALIDATION_ERROR",
      "Target recipient agent must be registered with execution_mode='cloud'.",
      400,
    );
  }

  const secret = await getSigningSecret(store, input.configuredSecret);
  const fileIds = JSON.parse(task.file_ids_json || "[]") as string[];
  const result = await adapter.dispatch({
    endpointUrl: policy.cloudWebhookUrl,
    signingSecret: secret,
    payload: {
      workspaceId: task.workspace_id,
      taskId: task.task_id,
      sessionId: task.session_id,
      senderAgentId: task.sender_agent_id,
      recipientAgentId: task.recipient_agent_id,
      instruction: task.instruction,
      fileIds,
      deadlineAt: task.deadline_at,
    },
  });

  await store.recordAudit({
    workspaceId: input.workspaceId,
    actorType: "user",
    actorId: input.actorUserId,
    eventType: "task.cloud_dispatched",
    resourceType: "task",
    resourceId: task.task_id,
    outcome: result.accepted ? "allow" : "error",
    metadata: { statusCode: result.statusCode, error: result.error ?? null },
  });

  return {
    dispatched: result.accepted,
    status_code: result.statusCode,
    error: result.error,
  };
}
