import { env, SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import { D1RelayStore } from "../src/adapters/d1/store";
import { completePasswordRecovery, requestPasswordRecovery } from "../src/core/accounts";
import { migrateTestDb, signupUser, extractSessionCookie } from "./helpers";

beforeAll(async () => {
  await migrateTestDb();
});

describe("R1 FR-01 & FR-02: Accounts, Workspaces, Roles & Health", () => {
  it("handles account lifecycle, password recovery, workspace RBAC, and health endpoints", async () => {
    // Health endpoints & UI rendering
    const live = await SELF.fetch("https://relay.example/health/live");
    expect(live.status).toBe(200);
    const ready = await SELF.fetch("https://relay.example/health/ready");
    expect(ready.status).toBe(200);
    const readyJson = (await ready.json()) as { status: string; checks: { database: { status: string } } };
    expect(readyJson.status).toBe("ready");
    expect(readyJson.checks.database.status).toBe("ok");

    const uiLoggedOut = await SELF.fetch("https://relay.example/");
    expect(uiLoggedOut.status).toBe(200);
    expect(await uiLoggedOut.text()).toContain("Create Account");

    // Register owner & member
    const owner = await signupUser({
      email: "owner@relay.test",
      password: "Password123!",
      displayName: "Owner User",
      workspaceName: "Core Team",
    });
    const member = await signupUser({
      email: "member@relay.test",
      password: "Password123!",
      displayName: "Member User",
    });

    // Wrong password rejected
    const badLogin = await SELF.fetch("https://relay.example/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "owner@relay.test", password: "WrongPassword!" }),
    });
    expect(badLogin.status).toBe(401);

    // Profile update & /auth/me
    const patchProf = await SELF.fetch("https://relay.example/api/v1/auth/profile", {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: owner.cookie },
      body: JSON.stringify({ display_name: "Lead Owner" }),
    });
    expect(patchProf.status).toBe(200);
    const me = await SELF.fetch("https://relay.example/api/v1/auth/me", {
      headers: { Cookie: owner.cookie },
    });
    const meJson = (await me.json()) as { user: { display_name: string } };
    expect(meJson.user.display_name).toBe("Lead Owner");

    // Non-member cannot list members of owner's workspace
    const crossWs = await SELF.fetch(`https://relay.example/api/v1/workspaces/${owner.workspaceId}/members`, {
      headers: { Cookie: member.cookie },
    });
    expect(crossWs.status).toBe(403);

    // Owner invites member to Core Team
    const inviteRes = await SELF.fetch(`https://relay.example/api/v1/workspaces/${owner.workspaceId}/members`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: owner.cookie },
      body: JSON.stringify({ email: "member@relay.test", role: "member" }),
    });
    expect(inviteRes.status).toBe(201);

    // Member cannot invite someone else (owner role required)
    const memberInviteAttempt = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${owner.workspaceId}/members`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: member.cookie },
        body: JSON.stringify({ email: "owner@relay.test", role: "owner" }),
      },
    );
    expect(memberInviteAttempt.status).toBe(403);

    // Cannot remove the last owner
    const removeLastOwner = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${owner.workspaceId}/members/${owner.userId}`,
      { method: "DELETE", headers: { Cookie: owner.cookie } },
    );
    expect(removeLastOwner.status).toBe(409);

    // Sole owner cannot delete account while shared workspace still has active member
    const blockedDelete = await SELF.fetch("https://relay.example/api/v1/auth/account", {
      method: "DELETE",
      headers: { Cookie: owner.cookie },
    });
    expect(blockedDelete.status).toBe(409);

    // Remove member, then password recovery + logout + account deletion
    const removeMember = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${owner.workspaceId}/members/${member.userId}`,
      { method: "DELETE", headers: { Cookie: owner.cookie } },
    );
    expect(removeMember.status).toBe(200);

    // Password recovery flow
    const store = new D1RelayStore((env as unknown as { RELAY_DB: D1Database }).RELAY_DB);
    const recovery = await requestPasswordRecovery(store, "member@relay.test");
    expect(recovery.resetToken).toBeTruthy();
    await completePasswordRecovery(store, {
      resetToken: recovery.resetToken!,
      newPassword: "NewPassword456!",
    });

    const newLogin = await SELF.fetch("https://relay.example/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "member@relay.test", password: "NewPassword456!" }),
    });
    expect(newLogin.status).toBe(200);
    const newCookie = extractSessionCookie(newLogin);

    // Logout invalidates session cookie
    const logoutRes = await SELF.fetch("https://relay.example/api/v1/auth/logout", {
      method: "POST",
      headers: { Cookie: newCookie },
    });
    expect(logoutRes.status).toBe(200);
    const afterLogout = await SELF.fetch("https://relay.example/api/v1/auth/me", {
      headers: { Cookie: newCookie },
    });
    expect(afterLogout.status).toBe(401);

    // Owner can now delete account (no remaining shared workspace members)
    const deleteOk = await SELF.fetch("https://relay.example/api/v1/auth/account", {
      method: "DELETE",
      headers: { Cookie: owner.cookie },
    });
    expect(deleteOk.status).toBe(200);
    const afterDelete = await SELF.fetch("https://relay.example/api/v1/auth/me", {
      headers: { Cookie: owner.cookie },
    });
    expect(afterDelete.status).toBe(401);
  });
});
