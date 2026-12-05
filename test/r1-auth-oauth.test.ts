import { SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import { sha256Base64Url } from "../src/lib/crypto";
import { callMcp, callTool, migrateTestDb, signupUser } from "./helpers";

beforeAll(async () => {
  await migrateTestDb();
});

describe("R1 FR-03..FR-05 & FR-14: OAuth 2.1, Scoped Bearer Auth, Discovery, Revocation & Audit", () => {
  it("authenticates multiple hosts via OAuth 2.1 + Bearer, discovers agents, revokes credentials individually, and redacts audit logs", async () => {
    const unauth = await callMcp(null, "tools/list");
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get("WWW-Authenticate")).toContain("/.well-known/oauth-protected-resource");

    const user = await signupUser({
      email: "oauth-owner@relay.test",
      password: "Password123!",
      displayName: "OAuth Owner",
    });

    // Register Antigravity agent via REST API with scoped Bearer token
    const agRes = await SELF.fetch(`https://relay.example/api/v1/workspaces/${user.workspaceId}/agents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: user.cookie },
      body: JSON.stringify({
        agent_id: "agent_ag_01",
        host_type: "antigravity",
        display_name: "Antigravity IDE",
      }),
    });
    expect(agRes.status).toBe(201);
    const agJson = (await agRes.json()) as {
      credential: { credential_id: string };
      bearer_token: string;
      mcp_config_snippet: { mcpServers: { relay: { serverUrl: string } } };
    };
    expect(agJson.mcp_config_snippet.mcpServers.relay.serverUrl).toBe("https://relay.example/mcp");

    // Register Claude via OAuth 2.1 DCR + PKCE S256 using authenticated user cookie
    const regClient = await SELF.fetch("https://relay.example/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "Claude Remote Connector",
        redirect_uris: ["https://claude.ai/api/mcp/auth_callback"],
        grant_types: ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"],
      }),
    });
    expect(regClient.status).toBe(201);
    const { client_id } = (await regClient.json()) as { client_id: string };

    const verifier = "claude_verifier_0123456789abcdefghijklmnopqrstuvwxyz";
    const challenge = await sha256Base64Url(verifier);

    const authzPost = await SELF.fetch("https://relay.example/oauth/authorize", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: user.cookie },
      body: new URLSearchParams({
        client_id,
        redirect_uri: "https://claude.ai/api/mcp/auth_callback",
        state: "xyz",
        code_challenge: challenge,
        scope: "relay:mcp relay:messages relay:sessions",
        workspace_id: user.workspaceId,
        agent_id: "agent_claude_01",
        display_name: "Claude",
        host_type: "claude",
      }).toString(),
      redirect: "manual",
    });
    expect(authzPost.status).toBe(302);
    const code = new URL(authzPost.headers.get("Location")!).searchParams.get("code")!;

    // Wrong verifier rejected
    const badExchange = await SELF.fetch("https://relay.example/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        client_id,
        redirect_uri: "https://claude.ai/api/mcp/auth_callback",
        code_verifier: "wrong_verifier_0123456789abcdefghijklmnopqrstuvwxyz",
      }).toString(),
    });
    expect(badExchange.status).toBe(400);

    // Note: authorization code was single-use; re-issue a fresh code and exchange cleanly
    const authzPost2 = await SELF.fetch("https://relay.example/oauth/authorize", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: user.cookie },
      body: new URLSearchParams({
        client_id,
        redirect_uri: "https://claude.ai/api/mcp/auth_callback",
        state: "xyz2",
        code_challenge: challenge,
        scope: "relay:mcp relay:messages relay:sessions",
        workspace_id: user.workspaceId,
        agent_id: "agent_claude_01",
        display_name: "Claude",
        host_type: "claude",
      }).toString(),
      redirect: "manual",
    });
    const code2 = new URL(authzPost2.headers.get("Location")!).searchParams.get("code")!;

    const tokenExchange = await SELF.fetch("https://relay.example/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: code2,
        client_id,
        redirect_uri: "https://claude.ai/api/mcp/auth_callback",
        code_verifier: verifier,
      }).toString(),
    });
    expect(tokenExchange.status).toBe(200);
    const claudeTokens = (await tokenExchange.json()) as { access_token: string; refresh_token: string };

    // Verify independent identities & filtered agent discovery
    const idAg = await callTool(agJson.bearer_token, "get_my_identity");
    expect(idAg.data.agent_id).toBe("agent_ag_01");
    expect(idAg.data.workspace_id).toBe(user.workspaceId);

    const idClaude = await callTool(claudeTokens.access_token, "get_my_identity");
    expect(idClaude.data.agent_id).toBe("agent_claude_01");

    const filteredDiscovery = await callTool(claudeTokens.access_token, "list_agents", {
      host_type: "antigravity",
      capability: "files",
    });
    expect(filteredDiscovery.data.count).toBe(1);
    expect(filteredDiscovery.data.agents[0].agent_id).toBe("agent_ag_01");

    // Revoke Antigravity credential and verify instant 401 while Claude continues working
    const revokeRes = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${user.workspaceId}/credentials/${agJson.credential.credential_id}/revoke`,
      { method: "POST", headers: { Cookie: user.cookie } },
    );
    expect(revokeRes.status).toBe(200);

    const revokedMcp = await callMcp(agJson.bearer_token, "tools/list");
    expect(revokedMcp.status).toBe(401);

    const claudeStatus = await callTool(claudeTokens.access_token, "get_agent_status", {
      agent_id: "agent_claude_01",
    });
    expect(claudeStatus.isError).toBe(false);
    expect(claudeStatus.data.agent.status).toBe("AVAILABLE");

    // Audit log contains expected events and zero raw secrets
    const auditRes = await SELF.fetch(`https://relay.example/api/v1/workspaces/${user.workspaceId}/audit`, {
      headers: { Cookie: user.cookie },
    });
    expect(auditRes.status).toBe(200);
    const auditText = await auditRes.text();
    expect(auditText).toContain("credential.revoked");
    expect(auditText).not.toContain(agJson.bearer_token);
    expect(auditText).not.toContain(claudeTokens.access_token);
  });
});
