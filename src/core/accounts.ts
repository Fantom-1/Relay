import { PublicUser, RelayError, WorkspaceRecord } from "../domain/types";
import {
  generateId,
  generateOpaqueToken,
  hashPassword,
  sha256Hex,
  verifyPassword,
} from "../lib/crypto";
import type { RelayStore } from "../ports/store";

const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const RESET_TTL_MS = 30 * 60 * 1000;

function slugifyWorkspace(name: string): string {
  const base = name
    .toLowerCase()
    .replaceAll(/[^a-z0-9]+/g, "-")
    .replaceAll(/^-+|-+$/g, "")
    .slice(0, 32);
  const suffix = crypto.randomUUID().slice(0, 6);
  return `${base || "ws"}-${suffix}`;
}

export async function registerAccount(
  store: RelayStore,
  input: { email: string; password: string; displayName: string; workspaceName?: string },
): Promise<{ user: PublicUser; workspace: WorkspaceRecord; sessionToken: string }> {
  const email = input.email.trim().toLowerCase();
  const displayName = input.displayName.trim();
  if (!email.includes("@") || email.length < 5) {
    throw new RelayError("VALIDATION_ERROR", "A valid email address is required.", 400);
  }
  if (input.password.length < 8) {
    throw new RelayError("VALIDATION_ERROR", "Password must be at least 8 characters.", 400);
  }
  if (displayName.length < 1) {
    throw new RelayError("VALIDATION_ERROR", "Display name is required.", 400);
  }

  const userId = generateId("usr");
  const workspaceId = generateId("ws");
  const wsName = (input.workspaceName ?? `${displayName}'s Workspace`).trim();
  const passwordHash = await hashPassword(input.password);

  const { user, workspace } = await store.createUserWithDefaultWorkspace({
    userId,
    email,
    displayName,
    passwordHash,
    workspaceId,
    workspaceSlug: slugifyWorkspace(wsName),
    workspaceName: wsName,
  });

  const sessionToken = generateOpaqueToken("rly_ses");
  const sessionTokenHash = await sha256Hex(sessionToken);
  await store.createUserSession(user.user_id, sessionTokenHash, Date.now() + SESSION_TTL_MS);

  await store.recordAudit({
    workspaceId: workspace.workspace_id,
    actorType: "user",
    actorId: user.user_id,
    eventType: "user.registered",
    resourceType: "user",
    resourceId: user.user_id,
    outcome: "allow",
  });

  return { user, workspace, sessionToken };
}

export async function loginAccount(
  store: RelayStore,
  input: { email: string; password: string },
): Promise<{ user: PublicUser; sessionToken: string }> {
  const email = input.email.trim().toLowerCase();
  const user = await store.findUserByEmail(email);
  if (!user || !(await verifyPassword(input.password, user.password_hash))) {
    await store.recordAudit({
      workspaceId: null,
      actorType: "user",
      actorId: user?.user_id ?? null,
      eventType: "user.login_failed",
      resourceType: "user",
      resourceId: user?.user_id ?? null,
      outcome: "deny",
    });
    throw new RelayError("UNAUTHORIZED", "Invalid email or password.", 401);
  }

  const sessionToken = generateOpaqueToken("rly_ses");
  const sessionTokenHash = await sha256Hex(sessionToken);
  await store.createUserSession(user.user_id, sessionTokenHash, Date.now() + SESSION_TTL_MS);

  await store.recordAudit({
    workspaceId: null,
    actorType: "user",
    actorId: user.user_id,
    eventType: "user.logged_in",
    resourceType: "user",
    resourceId: user.user_id,
    outcome: "allow",
  });

  const { password_hash: _ignored, ...publicUser } = user;
  return { user: publicUser, sessionToken };
}

export async function logoutAccount(store: RelayStore, userId: string, sessionTokenHash: string): Promise<void> {
  await store.revokeUserSession(sessionTokenHash);
  await store.recordAudit({
    workspaceId: null,
    actorType: "user",
    actorId: userId,
    eventType: "user.logged_out",
    resourceType: "user",
    resourceId: userId,
    outcome: "allow",
  });
}

export async function requestPasswordRecovery(
  store: RelayStore,
  email: string,
): Promise<{ accepted: true; resetToken?: string }> {
  const user = await store.findUserByEmail(email.trim().toLowerCase());
  if (!user) {
    return { accepted: true };
  }
  const resetToken = generateOpaqueToken("rly_rst");
  const resetHash = await sha256Hex(resetToken);
  await store.createPasswordReset(user.user_id, resetHash, Date.now() + RESET_TTL_MS);
  await store.recordAudit({
    workspaceId: null,
    actorType: "user",
    actorId: user.user_id,
    eventType: "user.recovery_requested",
    resourceType: "user",
    resourceId: user.user_id,
    outcome: "allow",
  });
  return { accepted: true, resetToken };
}

export async function completePasswordRecovery(
  store: RelayStore,
  input: { resetToken: string; newPassword: string },
): Promise<void> {
  if (input.newPassword.length < 8) {
    throw new RelayError("VALIDATION_ERROR", "New password must be at least 8 characters.", 400);
  }
  const resetHash = await sha256Hex(input.resetToken);
  const consumed = await store.consumePasswordReset(resetHash);
  if (!consumed) {
    throw new RelayError("UNAUTHORIZED", "Invalid or expired recovery token.", 401);
  }
  const newHash = await hashPassword(input.newPassword);
  await store.updateUserPassword(consumed.user_id, newHash);
  await store.recordAudit({
    workspaceId: null,
    actorType: "user",
    actorId: consumed.user_id,
    eventType: "user.password_reset",
    resourceType: "user",
    resourceId: consumed.user_id,
    outcome: "allow",
  });
}

export async function deleteAccount(store: RelayStore, userId: string): Promise<void> {
  const res = await store.softDeleteUserAndRevoke(userId);
  if (!res.ok) {
    throw new RelayError(
      "CONFLICT",
      `Transfer ownership or remove other members from workspace(s) [${res.blockingWorkspaceIds.join(", ")}] before deleting your account.`,
      409,
    );
  }
  await store.recordAudit({
    workspaceId: null,
    actorType: "user",
    actorId: userId,
    eventType: "user.deleted",
    resourceType: "user",
    resourceId: userId,
    outcome: "allow",
  });
}
