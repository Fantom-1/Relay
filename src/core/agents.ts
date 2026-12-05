import {
  AgentAuthContext,
  AgentCredentialRecord,
  AgentHost,
  AgentRecord,
  AgentStatus,
  RelayError,
} from "../domain/types";
import { generateId, generateOpaqueToken, sha256Hex } from "../lib/crypto";
import type { RelayStore } from "../ports/store";
import { getWorkspacePolicy } from "./governance";
import { enforceAndTrackMutationQuota, getWorkspaceQuotaLimits } from "./quotas";
import { requireWorkspaceAccess } from "./workspaces";

const DEFAULT_AGENT_SCOPES = ["relay:mcp", "relay:messages", "relay:sessions"];

function defaultProfileIdForHost(host: AgentHost): string {
  return `prof_${host}`;
}

export async function registerWorkspaceAgent(
  store: RelayStore,
  input: {
    workspaceId: string;
    actorUserId: string;
    agentId?: string;
    hostType: AgentHost;
    displayName: string;
    profileId?: string;
    executionMode?: "interactive" | "companion" | "cloud";
    capabilities?: string[];
    issueBearerToken?: boolean;
    scopes?: string[];
  },
): Promise<{ agent: AgentRecord; credential: AgentCredentialRecord | null; bearerToken: string | null }> {
  await requireWorkspaceAccess(store, input.workspaceId, input.actorUserId);

  const profileId = input.profileId ?? defaultProfileIdForHost(input.hostType);
  const profile = await store.getConnectionProfile(profileId);
  if (!profile) {
    throw new RelayError("VALIDATION_ERROR", `Unknown connection profile '${profileId}'.`, 400);
  }

  const agentId = input.agentId?.trim() || generateId(`agent_${input.hostType}`);
  if (!/^[a-zA-Z0-9_-]{3,64}$/.test(agentId)) {
    throw new RelayError("VALIDATION_ERROR", "agent_id must be 3-64 alphanumeric, '-' or '_' characters.", 400);
  }

  const existing = await store.getAgentInWorkspace(input.workspaceId, agentId);
  if (existing && existing.revoked_at === null) {
    throw new RelayError("CONFLICT", `Agent '${agentId}' already exists in this workspace.`, 409);
  }

  const limits = await getWorkspaceQuotaLimits(store, input.workspaceId);
  await enforceAndTrackMutationQuota(store, input.workspaceId, "agent", 0, limits);

  const defaultCaps = JSON.parse(profile.capabilities_json) as string[];
  const executionMode =
    input.executionMode ??
    (input.hostType === "companion" || profile.liveness_mode === "streaming" ? "companion" : "interactive");

  const policy = await getWorkspacePolicy(store, input.workspaceId);
  if (policy.allowedHosts && !policy.allowedHosts.includes(input.hostType)) {
    await store.recordAudit({
      workspaceId: input.workspaceId,
      actorType: "user",
      actorId: input.actorUserId,
      eventType: "agent.policy_denied",
      resourceType: "agent",
      resourceId: agentId,
      outcome: "deny",
      metadata: { host_type: input.hostType, reason: "host_not_allowed" },
    });
    throw new RelayError(
      "FORBIDDEN_ROLE",
      `Workspace governance policy prohibits host type '${input.hostType}'.`,
      403,
    );
  }
  if (executionMode === "cloud" && !policy.allowCloudExecution) {
    throw new RelayError(
      "FORBIDDEN_ROLE",
      "Workspace governance policy has not enabled opt-in cloud execution (allow_cloud_execution=false).",
      403,
    );
  }

  const agent = existing
    ? (await store.updateAgent(input.workspaceId, agentId, {
        displayName: input.displayName.trim(),
        status: "REGISTERED",
        executionMode,
        capabilities: input.capabilities ?? defaultCaps,
        revokedAt: null,
      }))!
    : await store.createAgent({
        agentId,
        workspaceId: input.workspaceId,
        ownerUserId: input.actorUserId,
        profileId: profile.profile_id,
        hostType: input.hostType,
        displayName: input.displayName.trim(),
        executionMode,
        capabilities: input.capabilities ?? defaultCaps,
        status: "REGISTERED",
      });

  await store.recordAudit({
    workspaceId: input.workspaceId,
    actorType: "user",
    actorId: input.actorUserId,
    eventType: "agent.registered",
    resourceType: "agent",
    resourceId: agent.agent_id,
    outcome: "allow",
    metadata: { host_type: agent.host_type, profile_id: profile.profile_id },
  });

  if (input.issueBearerToken === false) {
    return { agent, credential: null, bearerToken: null };
  }

  const { credential, bearerToken } = await issueAgentBearerCredential(store, {
    workspaceId: input.workspaceId,
    actorUserId: input.actorUserId,
    agentId: agent.agent_id,
    scopes: input.scopes ?? DEFAULT_AGENT_SCOPES,
  });

  return { agent, credential, bearerToken };
}

export async function issueAgentBearerCredential(
  store: RelayStore,
  input: {
    workspaceId: string;
    actorUserId: string;
    agentId: string;
    scopes?: string[];
  },
): Promise<{ credential: AgentCredentialRecord; bearerToken: string }> {
  await requireWorkspaceAccess(store, input.workspaceId, input.actorUserId);
  const agent = await store.getAgentInWorkspace(input.workspaceId, input.agentId);
  if (!agent || agent.revoked_at !== null) {
    throw new RelayError("NOT_FOUND", `Active agent '${input.agentId}' not found in workspace.`, 404);
  }

  const bearerToken = generateOpaqueToken("rly_tok");
  const tokenHash = await sha256Hex(bearerToken);
  const credential = await store.issueAgentCredential({
    credentialId: generateId("cred"),
    agentId: agent.agent_id,
    workspaceId: input.workspaceId,
    authKind: "bearer_token",
    tokenHash,
    scopes: input.scopes ?? DEFAULT_AGENT_SCOPES,
  });

  await store.recordAudit({
    workspaceId: input.workspaceId,
    actorType: "user",
    actorId: input.actorUserId,
    eventType: "credential.issued",
    resourceType: "agent_credential",
    resourceId: credential.credential_id,
    outcome: "allow",
    metadata: { agent_id: agent.agent_id, auth_kind: "bearer_token" },
  });

  return { credential, bearerToken };
}

export async function revokeAgentCredential(
  store: RelayStore,
  workspaceId: string,
  actorUserId: string,
  credentialId: string,
): Promise<void> {
  await requireWorkspaceAccess(store, workspaceId, actorUserId);
  const revoked = await store.revokeAgentCredential(workspaceId, credentialId, actorUserId);
  if (!revoked) {
    throw new RelayError("NOT_FOUND", "Active credential not found in workspace.", 404);
  }
  await store.recordAudit({
    workspaceId,
    actorType: "user",
    actorId: actorUserId,
    eventType: "credential.revoked",
    resourceType: "agent_credential",
    resourceId: credentialId,
    outcome: "allow",
  });
}

export async function updateWorkspaceAgent(
  store: RelayStore,
  workspaceId: string,
  actorUserId: string,
  agentId: string,
  patch: { displayName?: string; status?: AgentStatus; capabilities?: string[] },
): Promise<AgentRecord> {
  await requireWorkspaceAccess(store, workspaceId, actorUserId);
  const updated = await store.updateAgent(workspaceId, agentId, patch);
  if (!updated) {
    throw new RelayError("NOT_FOUND", "Agent not found in workspace.", 404);
  }
  await store.recordAudit({
    workspaceId,
    actorType: "user",
    actorId: actorUserId,
    eventType: "agent.updated",
    resourceType: "agent",
    resourceId: agentId,
    outcome: "allow",
    metadata: { status: updated.status },
  });
  return updated;
}

export async function recordAgentHeartbeat(
  store: RelayStore,
  auth: AgentAuthContext,
  status: "AVAILABLE" | "BUSY" = "AVAILABLE",
): Promise<{ agent: AgentRecord; nextStaleCheckAt: number | null }> {
  const agent = await store.recordAgentHeartbeat(auth.workspace_id, auth.agent_id, status);
  const profile = await store.getConnectionProfile(agent.profile_id);
  const nextStaleCheckAt =
    profile?.liveness_mode === "streaming" && profile.stale_threshold_sec > 0
      ? (agent.last_heartbeat_at ?? Date.now()) + profile.stale_threshold_sec * 1000
      : null;
  return { agent, nextStaleCheckAt };
}
