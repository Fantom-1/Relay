import { RelayError, WorkspaceMemberRecord, WorkspaceRecord, WorkspaceRole, WorkspaceWithRole } from "../domain/types";
import { generateId } from "../lib/crypto";
import type { RelayStore } from "../ports/store";
import { parseQuotaProfile, QuotaLimits } from "./quotas";
import { DEFAULT_BETA_QUOTAS } from "./quotas";

export async function requireWorkspaceAccess(
  store: RelayStore,
  workspaceId: string,
  userId: string,
  requiredRole?: WorkspaceRole,
): Promise<WorkspaceMemberRecord> {
  const member = await store.getWorkspaceMember(workspaceId, userId);
  if (!member) {
    await store.recordAudit({
      workspaceId,
      actorType: "user",
      actorId: userId,
      eventType: "workspace.access_denied",
      resourceType: "workspace",
      resourceId: workspaceId,
      outcome: "deny",
    });
    throw new RelayError("FORBIDDEN_WORKSPACE", "You do not have access to this workspace.", 403);
  }
  if (requiredRole === "owner" && member.role !== "owner") {
    await store.recordAudit({
      workspaceId,
      actorType: "user",
      actorId: userId,
      eventType: "workspace.role_denied",
      resourceType: "workspace",
      resourceId: workspaceId,
      outcome: "deny",
    });
    throw new RelayError("FORBIDDEN_ROLE", "Workspace owner role is required for this action.", 403);
  }
  return member;
}

export async function listUserWorkspaces(store: RelayStore, userId: string): Promise<WorkspaceWithRole[]> {
  return store.listWorkspacesForUser(userId);
}

export async function createUserWorkspace(
  store: RelayStore,
  userId: string,
  input: { name: string; slug?: string },
): Promise<WorkspaceRecord> {
  const name = input.name.trim();
  if (name.length < 2) {
    throw new RelayError("VALIDATION_ERROR", "Workspace name must be at least 2 characters.", 400);
  }
  const slug =
    input.slug?.trim().toLowerCase().replaceAll(/[^a-z0-9-]+/g, "-") ||
    `${name.toLowerCase().replaceAll(/[^a-z0-9]+/g, "-").replaceAll(/^-+|-+$/g, "") || "ws"}-${crypto.randomUUID().slice(0, 6)}`;

  const workspace = await store.createWorkspace({
    workspaceId: generateId("ws"),
    slug,
    name,
    ownerUserId: userId,
  });

  await store.recordAudit({
    workspaceId: workspace.workspace_id,
    actorType: "user",
    actorId: userId,
    eventType: "workspace.created",
    resourceType: "workspace",
    resourceId: workspace.workspace_id,
    outcome: "allow",
  });

  return workspace;
}

export async function inviteWorkspaceMember(
  store: RelayStore,
  workspaceId: string,
  actorUserId: string,
  input: { email: string; role: WorkspaceRole },
): Promise<WorkspaceMemberRecord> {
  await requireWorkspaceAccess(store, workspaceId, actorUserId, "owner");
  const target = await store.findUserByEmail(input.email.trim().toLowerCase());
  if (!target) {
    throw new RelayError("NOT_FOUND", "No active Relay account found with that email.", 404);
  }
  const member = await store.addWorkspaceMember({
    workspaceId,
    userId: target.user_id,
    role: input.role,
    invitedBy: actorUserId,
  });

  await store.recordAudit({
    workspaceId,
    actorType: "user",
    actorId: actorUserId,
    eventType: "workspace.member_added",
    resourceType: "workspace_member",
    resourceId: target.user_id,
    outcome: "allow",
    metadata: { role: input.role },
  });

  return member;
}

export async function removeWorkspaceMember(
  store: RelayStore,
  workspaceId: string,
  actorUserId: string,
  targetUserId: string,
): Promise<void> {
  await requireWorkspaceAccess(store, workspaceId, actorUserId, "owner");
  const members = await store.listWorkspaceMembers(workspaceId);
  const target = members.find((m) => m.user_id === targetUserId);
  if (!target) {
    throw new RelayError("NOT_FOUND", "Workspace member not found.", 404);
  }
  const activeOwners = members.filter((m) => m.role === "owner");
  if (target.role === "owner" && activeOwners.length <= 1) {
    throw new RelayError("CONFLICT", "Cannot remove the last remaining workspace owner.", 409);
  }

  await store.revokeWorkspaceMember(workspaceId, targetUserId);
  await store.recordAudit({
    workspaceId,
    actorType: "user",
    actorId: actorUserId,
    eventType: "workspace.member_removed",
    resourceType: "workspace_member",
    resourceId: targetUserId,
    outcome: "allow",
  });
}

const QUOTA_NUMERIC_FIELDS: ReadonlyArray<keyof QuotaLimits> = [
  "maxAgents",
  "maxActiveSessions",
  "maxMessagesPerDay",
  "maxTasksPerDay",
  "maxOpenTasks",
  "maxStorageBytes",
  "maxFileSizeBytes",
  "maxActiveFilesPerWorkspace",
  "maxUploadsPerDayWorkspace",
  "maxDownloadsPerDayWorkspace",
  "maxRequestsPerMinAgent",
  "maxRequestsPerDayWorkspace",
  "globalDailyRequestCap",
];

export async function updateWorkspaceQuotas(
  store: RelayStore,
  workspaceId: string,
  actorUserId: string,
  patch: Partial<QuotaLimits>,
): Promise<QuotaLimits> {
  await requireWorkspaceAccess(store, workspaceId, actorUserId, "owner");
  const ws = await store.getWorkspaceById(workspaceId);
  if (!ws) {
    throw new RelayError("NOT_FOUND", "Workspace not found.", 404);
  }
  const current = parseQuotaProfile(ws.quota_profile_json);
  const next: QuotaLimits = { ...current };
  for (const key of QUOTA_NUMERIC_FIELDS) {
    const val = patch[key];
    if (val !== undefined) {
      if (typeof val !== "number" || !Number.isInteger(val) || val < 1) {
        throw new RelayError("VALIDATION_ERROR", `Quota field '${key}' must be a positive integer.`, 400);
      }
      const hardMax = DEFAULT_BETA_QUOTAS[key];
      if (val > hardMax) {
        throw new RelayError(
          "FORBIDDEN_ROLE",
          `Quota field '${key}' (${val}) cannot exceed platform free-tier ceiling (${hardMax}).`,
          403,
        );
      }
      next[key] = val;
    }
  }
  await store.updateWorkspaceQuotaProfile(workspaceId, JSON.stringify(next));
  await store.recordAudit({
    workspaceId,
    actorType: "user",
    actorId: actorUserId,
    eventType: "workspace.quotas_updated",
    resourceType: "workspace",
    resourceId: workspaceId,
    outcome: "allow",
    metadata: next,
  });
  return next;
}
