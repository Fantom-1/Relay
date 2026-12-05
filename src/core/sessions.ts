import { AgentAuthContext, RelayError, SessionMemberRecord, SessionRecord } from "../domain/types";
import type { RelayStore } from "../ports/store";

export async function getAuthorizedSession(
  store: RelayStore,
  auth: AgentAuthContext,
  sessionId: string,
  includeLeftMembers = true,
): Promise<{ session: SessionRecord; members: SessionMemberRecord[] }> {
  const session = await store.getSessionInWorkspace(auth.workspace_id, sessionId);
  if (!session) {
    throw new RelayError("NOT_FOUND", `Session '${sessionId}' not found in workspace.`, 404);
  }
  const activeMembers = await store.getSessionMembers(auth.workspace_id, sessionId, false);
  const allMembers = includeLeftMembers
    ? await store.getSessionMembers(auth.workspace_id, sessionId, true)
    : activeMembers;

  const callerWasOrIsMember = allMembers.some((m) => m.agent_id === auth.agent_id);
  if (!callerWasOrIsMember) {
    await store.recordAudit({
      workspaceId: auth.workspace_id,
      actorType: "agent",
      actorId: auth.agent_id,
      eventType: "session.access_denied",
      resourceType: "session",
      resourceId: sessionId,
      outcome: "deny",
    });
    throw new RelayError("FORBIDDEN_SESSION", "Agent is not authorized to inspect this session.", 403);
  }

  return { session, members: allMembers };
}

export async function joinWorkspaceSession(
  store: RelayStore,
  auth: AgentAuthContext,
  sessionId: string,
): Promise<{ session: SessionRecord; member: SessionMemberRecord }> {
  const session = await store.getSessionInWorkspace(auth.workspace_id, sessionId);
  if (!session) {
    throw new RelayError("NOT_FOUND", `Session '${sessionId}' not found in workspace.`, 404);
  }
  if (session.status !== "ACTIVE" || (session.expires_at !== null && session.expires_at < Date.now())) {
    throw new RelayError("SESSION_EXPIRED", "Cannot join a closed or expired session.", 409);
  }
  if (session.kind === "direct") {
    const members = await store.getSessionMembers(auth.workspace_id, sessionId, false);
    if (!members.some((m) => m.agent_id === auth.agent_id)) {
      throw new RelayError("FORBIDDEN_SESSION", "Cannot self-join another pair's direct session.", 403);
    }
  }

  const member = await store.addSessionMember({
    workspaceId: auth.workspace_id,
    sessionId,
    agentId: auth.agent_id,
    role: "participant",
  });

  await store.recordAudit({
    workspaceId: auth.workspace_id,
    actorType: "agent",
    actorId: auth.agent_id,
    eventType: "session.member_joined",
    resourceType: "session",
    resourceId: sessionId,
    outcome: "allow",
  });

  return { session, member };
}

export async function leaveWorkspaceSession(
  store: RelayStore,
  auth: AgentAuthContext,
  sessionId: string,
): Promise<{ ok: true; session_id: string }> {
  const session = await store.getSessionInWorkspace(auth.workspace_id, sessionId);
  if (!session) {
    throw new RelayError("NOT_FOUND", `Session '${sessionId}' not found.`, 404);
  }
  const removed = await store.removeSessionMember({
    workspaceId: auth.workspace_id,
    sessionId,
    agentId: auth.agent_id,
    removedBy: auth.agent_id,
  });
  if (!removed) {
    throw new RelayError("FORBIDDEN_SESSION", "Agent is not an active member of this session.", 403);
  }

  await store.recordAudit({
    workspaceId: auth.workspace_id,
    actorType: "agent",
    actorId: auth.agent_id,
    eventType: "session.member_left",
    resourceType: "session",
    resourceId: sessionId,
    outcome: "allow",
  });

  return { ok: true, session_id: sessionId };
}

export async function manageWorkspaceSession(
  store: RelayStore,
  auth: AgentAuthContext,
  input: {
    sessionId: string;
    action: "add_participant" | "remove_participant" | "close_session";
    targetAgentId?: string;
  },
): Promise<{ session: SessionRecord; members: SessionMemberRecord[] }> {
  const session = await store.getSessionInWorkspace(auth.workspace_id, input.sessionId);
  if (!session) {
    throw new RelayError("NOT_FOUND", `Session '${input.sessionId}' not found.`, 404);
  }

  const activeMembers = await store.getSessionMembers(auth.workspace_id, input.sessionId, false);
  const callerMember = activeMembers.find((m) => m.agent_id === auth.agent_id);
  const isOwner =
    callerMember?.role === "owner" || (session.created_by_type === "agent" && session.created_by_id === auth.agent_id);

  if (!isOwner) {
    await store.recordAudit({
      workspaceId: auth.workspace_id,
      actorType: "agent",
      actorId: auth.agent_id,
      eventType: "session.manage_denied",
      resourceType: "session",
      resourceId: input.sessionId,
      outcome: "deny",
      metadata: { action: input.action },
    });
    throw new RelayError("FORBIDDEN_ROLE", "Only the session owner may add/remove participants or close this session.", 403);
  }

  if (input.action === "close_session") {
    const closed = (await store.closeSession(auth.workspace_id, input.sessionId))!;
    await store.recordAudit({
      workspaceId: auth.workspace_id,
      actorType: "agent",
      actorId: auth.agent_id,
      eventType: "session.closed",
      resourceType: "session",
      resourceId: input.sessionId,
      outcome: "allow",
    });
    return { session: closed, members: await store.getSessionMembers(auth.workspace_id, input.sessionId, true) };
  }

  if (!input.targetAgentId) {
    throw new RelayError("VALIDATION_ERROR", "target_agent_id is required.", 400);
  }

  if (input.action === "add_participant") {
    if (session.status !== "ACTIVE" || (session.expires_at !== null && session.expires_at < Date.now())) {
      throw new RelayError("SESSION_EXPIRED", "Cannot add participants to a closed or expired session.", 409);
    }
    const targetAgent = await store.getAgentInWorkspace(auth.workspace_id, input.targetAgentId);
    if (!targetAgent || targetAgent.revoked_at !== null) {
      throw new RelayError("NOT_FOUND", `Agent '${input.targetAgentId}' not found in workspace.`, 404);
    }
    await store.addSessionMember({
      workspaceId: auth.workspace_id,
      sessionId: input.sessionId,
      agentId: input.targetAgentId,
      role: "participant",
    });
    await store.recordAudit({
      workspaceId: auth.workspace_id,
      actorType: "agent",
      actorId: auth.agent_id,
      eventType: "session.participant_added",
      resourceType: "session",
      resourceId: input.sessionId,
      outcome: "allow",
      metadata: { target_agent_id: input.targetAgentId },
    });
  } else {
    const removed = await store.removeSessionMember({
      workspaceId: auth.workspace_id,
      sessionId: input.sessionId,
      agentId: input.targetAgentId,
      removedBy: auth.agent_id,
    });
    if (!removed) {
      throw new RelayError("NOT_FOUND", "Active participant not found in session.", 404);
    }
    await store.recordAudit({
      workspaceId: auth.workspace_id,
      actorType: "agent",
      actorId: auth.agent_id,
      eventType: "session.participant_removed",
      resourceType: "session",
      resourceId: input.sessionId,
      outcome: "allow",
      metadata: { target_agent_id: input.targetAgentId },
    });
  }

  return {
    session: (await store.getSessionInWorkspace(auth.workspace_id, input.sessionId))!,
    members: await store.getSessionMembers(auth.workspace_id, input.sessionId, true),
  };
}
