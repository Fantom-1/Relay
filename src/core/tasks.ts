import { assertTaskTransition, isTerminalTaskState } from "../domain/task-machine";
import {
  AgentAuthContext,
  ApprovalRecord,
  RelayError,
  TaskEventRecord,
  TaskRecord,
} from "../domain/types";
import { generateId, sha256Hex } from "../lib/crypto";
import type { RelayStore } from "../ports/store";
import { authorizeReadyFiles } from "./files";
import { getWorkspacePolicy } from "./governance";
import { enforceAndTrackMutationQuota, getWorkspaceQuotaLimits } from "./quotas";
import { requireWorkspaceAccess } from "./workspaces";

const DEFAULT_DELIVERY_TIMEOUT_MS = 15 * 60 * 1000;
const DEFAULT_EXECUTION_DEADLINE_MS = 15 * 60 * 1000;
const DEFAULT_PROGRESS_STALENESS_MS = 5 * 60 * 1000;

export async function sendCommandTask(
  store: RelayStore,
  auth: AgentAuthContext,
  input: {
    recipientAgentId: string;
    sessionId?: string;
    instruction: string;
    requiresApproval?: boolean;
    deadlineSec?: number;
    deliveryTimeoutSec?: number;
    progressStalenessSec?: number;
    fileIds?: string[];
    idempotencyKey?: string;
    parentTaskId?: string;
  },
): Promise<{ task: TaskRecord; approval: ApprovalRecord | null; deduplicated: boolean; recipientStatus: string }> {
  const recipient = await store.getAgentInWorkspace(auth.workspace_id, input.recipientAgentId);
  if (!recipient || recipient.revoked_at !== null) {
    throw new RelayError(
      "NOT_FOUND",
      `Recipient agent '${input.recipientAgentId}' not found in workspace '${auth.workspace_id}'.`,
      404,
    );
  }

  let sessionId = input.sessionId;
  if (sessionId) {
    const session = await store.getSessionInWorkspace(auth.workspace_id, sessionId);
    if (!session) throw new RelayError("NOT_FOUND", `Session '${sessionId}' not found.`, 404);
    if (session.status !== "ACTIVE" || (session.expires_at !== null && session.expires_at < Date.now())) {
      throw new RelayError("SESSION_EXPIRED", "Session is closed or expired.", 409);
    }
    const members = await store.getSessionMembers(auth.workspace_id, sessionId, false);
    if (!members.some((m) => m.agent_id === auth.agent_id)) {
      throw new RelayError("FORBIDDEN_SESSION", "Sender is not an active member of this session.", 403);
    }
    if (!members.some((m) => m.agent_id === input.recipientAgentId)) {
      throw new RelayError("FORBIDDEN_SESSION", "Recipient is not an active member of this session.", 403);
    }
  } else {
    const direct = await store.getOrCreateDirectSession({
      workspaceId: auth.workspace_id,
      senderAgentId: auth.agent_id,
      recipientAgentId: input.recipientAgentId,
    });
    sessionId = direct.session_id;
  }

  const now = Date.now();
  const deliveryTimeoutMs = (input.deliveryTimeoutSec ? input.deliveryTimeoutSec * 1000 : DEFAULT_DELIVERY_TIMEOUT_MS);
  const deadlineMs = (input.deadlineSec ? input.deadlineSec * 1000 : DEFAULT_EXECUTION_DEADLINE_MS);
  const progressStalenessMs =
    input.progressStalenessSec ? input.progressStalenessSec * 1000 : DEFAULT_PROGRESS_STALENESS_MS;

  const validatedFileIds = await authorizeReadyFiles(store, auth, input.fileIds);
  const policy = await getWorkspacePolicy(store, auth.workspace_id);
  const effectiveRequiresApproval = Boolean(input.requiresApproval || policy.requireApprovalForCommands);
  const limits = await getWorkspaceQuotaLimits(store, auth.workspace_id);
  await enforceAndTrackMutationQuota(store, auth.workspace_id, "task", 0, limits);

  const instructionHash = await sha256Hex(
    JSON.stringify({
      sessionId,
      recipientAgentId: input.recipientAgentId,
      instruction: input.instruction,
      requiresApproval: effectiveRequiresApproval,
      fileIds: validatedFileIds,
    }),
  );

  const created = await store.createTaskCommand({
    taskId: generateId("task"),
    workspaceId: auth.workspace_id,
    sessionId,
    senderAgentId: auth.agent_id,
    recipientAgentId: input.recipientAgentId,
    instruction: input.instruction,
    instructionHash,
    requiresApproval: effectiveRequiresApproval,
    deliveryDeadlineAt: now + deliveryTimeoutMs,
    deadlineAt: now + deadlineMs,
    progressStalenessMs,
    fileIds: validatedFileIds,
    idempotencyKey: input.idempotencyKey,
    parentTaskId: input.parentTaskId ?? null,
  });

  if (!created.deduplicated) {
    await store.recordAudit({
      workspaceId: auth.workspace_id,
      actorType: "agent",
      actorId: auth.agent_id,
      eventType: created.task.requires_approval ? "task.awaiting_approval" : "task.queued",
      resourceType: "task",
      resourceId: created.task.task_id,
      outcome: "allow",
      metadata: {
        recipient_agent_id: input.recipientAgentId,
        state: created.task.state,
      },
    });
  }

  return { ...created, recipientStatus: recipient.status };
}

export async function getAuthorizedTaskStatus(
  store: RelayStore,
  auth: AgentAuthContext,
  taskId: string,
): Promise<{ task: TaskRecord; events: TaskEventRecord[]; approvals: ApprovalRecord[]; cancellation_notice?: string }> {
  const task = await store.getTaskInWorkspace(auth.workspace_id, taskId);
  if (!task) {
    throw new RelayError("NOT_FOUND", `Task '${taskId}' not found.`, 404);
  }
  if (task.sender_agent_id !== auth.agent_id && task.recipient_agent_id !== auth.agent_id) {
    throw new RelayError("FORBIDDEN_SESSION", "Agent is not authorized to inspect this task.", 403);
  }

  const [events, approvals] = await Promise.all([
    store.listTaskEvents(auth.workspace_id, taskId),
    store.listApprovalsForTask(auth.workspace_id, taskId),
  ]);

  const cancellationNotice =
    task.cancel_requested && !isTerminalTaskState(task.state)
      ? "Cancellation was requested, but Relay cannot forcibly halt remote execution until the recipient confirms cancellation."
      : undefined;

  return { task, events, approvals, cancellation_notice: cancellationNotice };
}

export async function updateAgentTaskStatus(
  store: RelayStore,
  auth: AgentAuthContext,
  input: {
    taskId: string;
    state: "RUNNING" | "COMPLETED" | "FAILED" | "REJECTED" | "CANCELLED" | "UNKNOWN";
    note?: string;
    result?: string;
    error?: string;
  },
): Promise<TaskRecord> {
  const task = await store.getTaskInWorkspace(auth.workspace_id, input.taskId);
  if (!task) {
    throw new RelayError("NOT_FOUND", `Task '${input.taskId}' not found.`, 404);
  }
  if (task.recipient_agent_id !== auth.agent_id) {
    throw new RelayError("FORBIDDEN_ROLE", `Only recipient '${task.recipient_agent_id}' may report status '${input.state}'.`, 403);
  }

  assertTaskTransition(task.state, input.state);

  const updated = await store.updateTaskLifecycle({
    workspaceId: auth.workspace_id,
    taskId: task.task_id,
    actorType: "agent",
    actorId: auth.agent_id,
    nextState: input.state,
    note: input.note ?? null,
    result: input.result ?? null,
    error: input.error ?? null,
    refreshProgress: input.state === "RUNNING",
  });

  await store.recordAudit({
    workspaceId: auth.workspace_id,
    actorType: "agent",
    actorId: auth.agent_id,
    eventType: "task.status_updated",
    resourceType: "task",
    resourceId: task.task_id,
    outcome: "allow",
    metadata: { from_state: task.state, to_state: input.state },
  });

  return updated;
}

export async function reportAgentTaskProgress(
  store: RelayStore,
  auth: AgentAuthContext,
  input: { taskId: string; note: string },
): Promise<TaskRecord> {
  const task = await store.getTaskInWorkspace(auth.workspace_id, input.taskId);
  if (!task) {
    throw new RelayError("NOT_FOUND", `Task '${input.taskId}' not found.`, 404);
  }
  if (task.recipient_agent_id !== auth.agent_id) {
    throw new RelayError("FORBIDDEN_ROLE", "Only the recipient agent may report task progress.", 403);
  }
  if (task.state !== "ACKNOWLEDGED" && task.state !== "RUNNING") {
    assertTaskTransition(task.state, "RUNNING");
  }

  const updated = await store.updateTaskLifecycle({
    workspaceId: auth.workspace_id,
    taskId: task.task_id,
    actorType: "agent",
    actorId: auth.agent_id,
    nextState: "RUNNING",
    note: input.note,
    refreshProgress: true,
  });

  await store.recordAudit({
    workspaceId: auth.workspace_id,
    actorType: "agent",
    actorId: auth.agent_id,
    eventType: "task.progress_reported",
    resourceType: "task",
    resourceId: task.task_id,
    outcome: "allow",
  });

  return updated;
}

export async function requestTaskCancellation(
  store: RelayStore,
  input: {
    workspaceId: string;
    actorType: "user" | "agent";
    actorId: string;
    taskId: string;
    reason?: string;
  },
): Promise<{ task: TaskRecord; immediate: boolean; notice: string }> {
  if (input.actorType === "user") {
    await requireWorkspaceAccess(store, input.workspaceId, input.actorId);
  }

  const task = await store.getTaskInWorkspace(input.workspaceId, input.taskId);
  if (!task) {
    throw new RelayError("NOT_FOUND", `Task '${input.taskId}' not found.`, 404);
  }

  if (
    input.actorType === "agent" &&
    task.sender_agent_id !== input.actorId &&
    task.recipient_agent_id !== input.actorId
  ) {
    throw new RelayError("FORBIDDEN_SESSION", "Agent is not authorized to cancel this task.", 403);
  }

  if (isTerminalTaskState(task.state)) {
    throw new RelayError("INVALID_STATE_TRANSITION", `Task is already terminal (${task.state}).`, 409);
  }

  // Before ACKNOWLEDGED (or in UNKNOWN), Relay can transition directly to CANCELLED
  if (
    task.state === "CREATED" ||
    task.state === "VALIDATED" ||
    task.state === "QUEUED" ||
    task.state === "DELIVERED" ||
    task.state === "UNKNOWN"
  ) {
    const cancelled = await store.updateTaskLifecycle({
      workspaceId: input.workspaceId,
      taskId: task.task_id,
      actorType: input.actorType,
      actorId: input.actorId,
      nextState: "CANCELLED",
      note: input.reason ?? "Cancelled before execution",
    });

    await store.recordAudit({
      workspaceId: input.workspaceId,
      actorType: input.actorType,
      actorId: input.actorId,
      eventType: "task.cancelled",
      resourceType: "task",
      resourceId: task.task_id,
      outcome: "allow",
    });

    return {
      task: cancelled,
      immediate: true,
      notice: "Task cancelled before execution started.",
    };
  }

  // ACKNOWLEDGED or RUNNING: Relay cannot remotely kill external host execution (Rule #8 / FR-13)
  const updated = await store.markTaskCancellationRequested({
    workspaceId: input.workspaceId,
    taskId: task.task_id,
    requestedBy: input.actorId,
    note: input.reason ?? "Cancellation requested",
  });

  await store.recordAudit({
    workspaceId: input.workspaceId,
    actorType: input.actorType,
    actorId: input.actorId,
    eventType: "task.cancellation_requested",
    resourceType: "task",
    resourceId: task.task_id,
    outcome: "allow",
    metadata: { current_state: task.state },
  });

  return {
    task: updated,
    immediate: false,
    notice:
      "Cancellation requested and recorded, but the task is already ACKNOWLEDGED/RUNNING in an external AI host. Relay cannot forcibly halt remote execution; awaiting recipient confirmation.",
  };
}

export async function decideTaskApproval(
  store: RelayStore,
  input: {
    workspaceId: string;
    userId: string;
    approvalId: string;
    decision: "APPROVED" | "REJECTED";
    reason?: string;
  },
): Promise<{ approval: ApprovalRecord; task: TaskRecord }> {
  await requireWorkspaceAccess(store, input.workspaceId, input.userId);
  const res = await store.decideApproval({
    workspaceId: input.workspaceId,
    approvalId: input.approvalId,
    decidedByUserId: input.userId,
    decision: input.decision,
    reason: input.reason ?? null,
  });

  await store.recordAudit({
    workspaceId: input.workspaceId,
    actorType: "user",
    actorId: input.userId,
    eventType: input.decision === "APPROVED" ? "approval.approved" : "approval.rejected",
    resourceType: "approval",
    resourceId: res.approval.approval_id,
    outcome: "allow",
    metadata: { task_id: res.task.task_id, task_state: res.task.state },
  });

  return res;
}

export async function resolveUnknownTask(
  store: RelayStore,
  input: {
    workspaceId: string;
    userId: string;
    taskId: string;
    action: "COMPLETED" | "FAILED" | "CANCELLED" | "CLONE_NEW_TASK";
    note: string;
    acknowledgeDuplicateRisk?: boolean;
  },
): Promise<{ resolvedTask: TaskRecord; clonedTask?: TaskRecord }> {
  await requireWorkspaceAccess(store, input.workspaceId, input.userId);
  const task = await store.getTaskInWorkspace(input.workspaceId, input.taskId);
  if (!task) {
    throw new RelayError("NOT_FOUND", `Task '${input.taskId}' not found.`, 404);
  }
  if (task.state !== "UNKNOWN") {
    throw new RelayError(
      "INVALID_STATE_TRANSITION",
      `Task '${task.task_id}' is '${task.state}', not 'UNKNOWN'.`,
      409,
    );
  }

  if (input.action === "CLONE_NEW_TASK") {
    if (!input.acknowledgeDuplicateRisk) {
      throw new RelayError(
        "VALIDATION_ERROR",
        "Explicitly set acknowledge_duplicate_risk=true before cloning an UNKNOWN side-effecting task.",
        400,
      );
    }
    const cancelledOriginal = await store.updateTaskLifecycle({
      workspaceId: input.workspaceId,
      taskId: task.task_id,
      actorType: "user",
      actorId: input.userId,
      nextState: "CANCELLED",
      note: `Superseded by manual clone: ${input.note}`,
    });

    const now = Date.now();
    const cloned = await store.createTaskCommand({
      taskId: generateId("task"),
      workspaceId: input.workspaceId,
      sessionId: task.session_id,
      senderAgentId: task.sender_agent_id,
      recipientAgentId: task.recipient_agent_id,
      instruction: task.instruction,
      instructionHash: task.instruction_hash,
      requiresApproval: false,
      deliveryDeadlineAt: now + DEFAULT_DELIVERY_TIMEOUT_MS,
      deadlineAt: now + DEFAULT_EXECUTION_DEADLINE_MS,
      progressStalenessMs: task.progress_staleness_ms,
      parentTaskId: task.task_id,
    });

    await store.recordAudit({
      workspaceId: input.workspaceId,
      actorType: "user",
      actorId: input.userId,
      eventType: "task.unknown_cloned",
      resourceType: "task",
      resourceId: cloned.task.task_id,
      outcome: "allow",
      metadata: { parent_task_id: task.task_id },
    });

    return { resolvedTask: cancelledOriginal, clonedTask: cloned.task };
  }

  const resolvedTask = await store.updateTaskLifecycle({
    workspaceId: input.workspaceId,
    taskId: task.task_id,
    actorType: "user",
    actorId: input.userId,
    nextState: input.action,
    note: input.note,
    result: input.action === "COMPLETED" ? input.note : null,
    error: input.action === "FAILED" ? input.note : null,
  });

  await store.recordAudit({
    workspaceId: input.workspaceId,
    actorType: "user",
    actorId: input.userId,
    eventType: "task.unknown_resolved",
    resourceType: "task",
    resourceId: task.task_id,
    outcome: "allow",
    metadata: { resolved_to: input.action },
  });

  return { resolvedTask };
}
