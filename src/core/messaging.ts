import {
  AgentAuthContext,
  InboxItemRecord,
  MessageRecord,
  RelayError,
  SessionMemberRecord,
  SessionRecord,
} from "../domain/types";
import { generateId, sha256Hex } from "../lib/crypto";
import type { CheckInboxOutput, RelayStore } from "../ports/store";
import { authorizeReadyFiles } from "./files";
import { enforceAndTrackMutationQuota, getWorkspaceQuotaLimits } from "./quotas";

const DEFAULT_DELIVERY_LEASE_MS = 120_000; // 2 minutes per ADR-008

export async function createAgentSession(
  store: RelayStore,
  auth: AgentAuthContext,
  input: { title: string; kind?: "direct" | "group"; participantAgentIds: string[]; expiresInSec?: number },
): Promise<{ session: SessionRecord; members: SessionMemberRecord[] }> {
  const allParticipants = Array.from(new Set([auth.agent_id, ...input.participantAgentIds]));
  for (const agentId of allParticipants) {
    const agent = await store.getAgentInWorkspace(auth.workspace_id, agentId);
    if (!agent || agent.revoked_at !== null) {
      throw new RelayError(
        "NOT_FOUND",
        `Participant agent '${agentId}' does not exist in workspace '${auth.workspace_id}'.`,
        404,
      );
    }
  }

  const limits = await getWorkspaceQuotaLimits(store, auth.workspace_id);
  await enforceAndTrackMutationQuota(store, auth.workspace_id, "session", 0, limits);

  const kind = input.kind ?? (allParticipants.length <= 2 ? "direct" : "group");
  const expiresAt = input.expiresInSec ? Date.now() + input.expiresInSec * 1000 : null;
  const result = await store.createSession({
    sessionId: generateId("sess"),
    workspaceId: auth.workspace_id,
    title: input.title.trim() || `Session (${allParticipants.join(", ")})`,
    kind,
    createdByType: "agent",
    createdById: auth.agent_id,
    participantAgentIds: allParticipants,
    expiresAt,
  });

  await store.recordAudit({
    workspaceId: auth.workspace_id,
    actorType: "agent",
    actorId: auth.agent_id,
    eventType: "session.created",
    resourceType: "session",
    resourceId: result.session.session_id,
    outcome: "allow",
    metadata: { kind, participant_count: result.members.length },
  });

  return result;
}

export async function sendAgentMessage(
  store: RelayStore,
  auth: AgentAuthContext,
  input: {
    sessionId?: string;
    recipientAgentId?: string;
    kind?: "message" | "command";
    body: string;
    fileIds?: string[];
    idempotencyKey?: string;
    metadata?: Record<string, unknown>;
  },
): Promise<{
  message: MessageRecord;
  deliveries: InboxItemRecord[];
  deduplicated: boolean;
  recipientStatuses: Record<string, string>;
}> {
  if (!input.sessionId && !input.recipientAgentId) {
    throw new RelayError("VALIDATION_ERROR", "Provide either 'session_id' or 'recipient_agent_id'.", 400);
  }

  let session: SessionRecord;
  let recipientIds: string[];

  if (input.sessionId) {
    const found = await store.getSessionInWorkspace(auth.workspace_id, input.sessionId);
    if (!found) {
      throw new RelayError("NOT_FOUND", `Session '${input.sessionId}' not found in workspace.`, 404);
    }
    if (found.status !== "ACTIVE" || (found.expires_at !== null && found.expires_at < Date.now())) {
      throw new RelayError("SESSION_EXPIRED", "Session is closed or expired.", 409);
    }
    const members = await store.getSessionMembers(auth.workspace_id, found.session_id);
    const isCallerMember = members.some((m) => m.agent_id === auth.agent_id);
    if (!isCallerMember) {
      await store.recordAudit({
        workspaceId: auth.workspace_id,
        actorType: "agent",
        actorId: auth.agent_id,
        eventType: "session.access_denied",
        resourceType: "session",
        resourceId: found.session_id,
        outcome: "deny",
      });
      throw new RelayError("FORBIDDEN_SESSION", "Agent is not an active member of this session.", 403);
    }

    if (input.recipientAgentId) {
      if (!members.some((m) => m.agent_id === input.recipientAgentId)) {
        throw new RelayError("FORBIDDEN_SESSION", "Target recipient is not a member of this session.", 403);
      }
      recipientIds = [input.recipientAgentId];
    } else {
      recipientIds = members.map((m) => m.agent_id).filter((id) => id !== auth.agent_id);
    }
    if (recipientIds.length === 0) {
      throw new RelayError("VALIDATION_ERROR", "Session has no other active recipients to deliver to.", 400);
    }
    session = found;
  } else {
    const recipientId = input.recipientAgentId!;
    const recipient = await store.getAgentInWorkspace(auth.workspace_id, recipientId);
    if (!recipient || recipient.revoked_at !== null) {
      throw new RelayError("NOT_FOUND", `Recipient agent '${recipientId}' not found in workspace.`, 404);
    }
    session = await store.getOrCreateDirectSession({
      workspaceId: auth.workspace_id,
      senderAgentId: auth.agent_id,
      recipientAgentId: recipientId,
    });
    recipientIds = [recipientId];
  }

  const validatedFileIds = await authorizeReadyFiles(store, auth, input.fileIds);
  const limits = await getWorkspaceQuotaLimits(store, auth.workspace_id);
  await enforceAndTrackMutationQuota(store, auth.workspace_id, "message", 0, limits);

  const kind = input.kind ?? "message";
  const bodyHash = await sha256Hex(
    JSON.stringify({ sessionId: session.session_id, kind, body: input.body, recipientIds, fileIds: validatedFileIds }),
  );

  const out = await store.sendMessage({
    workspaceId: auth.workspace_id,
    sessionId: session.session_id,
    senderType: "agent",
    senderAgentId: auth.agent_id,
    recipientAgentIds: recipientIds,
    kind,
    body: input.body,
    bodyHash,
    fileIds: validatedFileIds,
    idempotencyKey: input.idempotencyKey,
    metadata: input.metadata,
  });

  const recipientStatuses: Record<string, string> = {};
  for (const rid of recipientIds) {
    const rAgent = await store.getAgentInWorkspace(auth.workspace_id, rid);
    recipientStatuses[rid] = rAgent?.status ?? "OFFLINE";
  }

  if (!out.deduplicated) {
    await store.recordAudit({
      workspaceId: auth.workspace_id,
      actorType: "agent",
      actorId: auth.agent_id,
      eventType: "message.queued",
      resourceType: "message",
      resourceId: out.message.message_id,
      outcome: "allow",
      metadata: {
        session_id: session.session_id,
        seq: out.message.seq,
        recipient_count: recipientIds.length,
      },
    });
  }

  return { ...out, recipientStatuses };
}

export async function checkAgentInbox(
  store: RelayStore,
  auth: AgentAuthContext,
  input: { limit?: number; cursor?: string; includeUnacknowledged?: boolean },
): Promise<CheckInboxOutput> {
  const limit = Math.min(Math.max(input.limit ?? 10, 1), 25);
  let cursorCreatedAt: number | undefined;
  if (input.cursor) {
    const parsed = Number(input.cursor);
    if (!Number.isFinite(parsed)) {
      throw new RelayError("VALIDATION_ERROR", "Invalid inbox cursor.", 400);
    }
    cursorCreatedAt = parsed;
  }

  const res = await store.checkInbox({
    workspaceId: auth.workspace_id,
    agentId: auth.agent_id,
    limit,
    cursorCreatedAt,
    includeUnacknowledged: input.includeUnacknowledged ?? true,
    leaseDurationMs: DEFAULT_DELIVERY_LEASE_MS,
  });

  if (res.newly_delivered_count > 0) {
    await store.recordAudit({
      workspaceId: auth.workspace_id,
      actorType: "agent",
      actorId: auth.agent_id,
      eventType: "inbox.delivered",
      resourceType: "agent",
      resourceId: auth.agent_id,
      outcome: "allow",
      metadata: { newly_delivered_count: res.newly_delivered_count },
    });
  }

  return res;
}

export async function acknowledgeAgentMessage(
  store: RelayStore,
  auth: AgentAuthContext,
  messageOrDeliveryId: string,
): Promise<{ item: InboxItemRecord; already_acknowledged: boolean }> {
  const res = await store.acknowledgeMessage({
    workspaceId: auth.workspace_id,
    agentId: auth.agent_id,
    messageOrDeliveryId,
  });

  if (!res.already_acknowledged) {
    await store.recordAudit({
      workspaceId: auth.workspace_id,
      actorType: "agent",
      actorId: auth.agent_id,
      eventType: "message.acknowledged",
      resourceType: "inbox_delivery",
      resourceId: res.item.delivery_id,
      outcome: "allow",
      metadata: { message_id: res.item.message_id },
    });
  }

  return res;
}

export async function getAuthorizedMessageHistory(
  store: RelayStore,
  auth: AgentAuthContext,
  input: { sessionId: string; cursor?: string; limit?: number },
): Promise<{ messages: MessageRecord[]; next_cursor: string | null }> {
  const session = await store.getSessionInWorkspace(auth.workspace_id, input.sessionId);
  if (!session) {
    throw new RelayError("NOT_FOUND", "Session not found in workspace.", 404);
  }
  const members = await store.getSessionMembers(auth.workspace_id, session.session_id);
  if (!members.some((m) => m.agent_id === auth.agent_id)) {
    throw new RelayError("FORBIDDEN_SESSION", "Agent is not authorized to read this session's history.", 403);
  }
  const limit = Math.min(Math.max(input.limit ?? 25, 1), 50);
  const beforeSeq = input.cursor ? Number(input.cursor) : undefined;
  if (input.cursor && !Number.isFinite(beforeSeq)) {
    throw new RelayError("VALIDATION_ERROR", "Invalid history cursor.", 400);
  }

  return store.getMessageHistory({
    workspaceId: auth.workspace_id,
    sessionId: session.session_id,
    beforeSeq,
    limit,
  });
}
