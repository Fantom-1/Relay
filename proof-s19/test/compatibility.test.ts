import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { sha256Base64Url } from "../src/crypto";

async function callMcp(
  token: string | null,
  method: string,
  params: Record<string, unknown> = {},
  id = 1,
): Promise<{ status: number; headers: Headers; body: any }> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const res = await SELF.fetch("https://relay.example/mcp", {
    method: "POST",
    headers,
    body: JSON.stringify({
      jsonrpc: "2.0",
      id,
      method,
      params,
    }),
  });

  const text = await res.text();
  let parsed: any = text;
  try {
    parsed = JSON.parse(text);
  } catch {
    // keep raw text if SSE or non-JSON
  }
  return { status: res.status, headers: res.headers, body: parsed };
}

async function callTool(token: string, name: string, args: Record<string, unknown> = {}, id = 2) {
  const res = await callMcp(token, "tools/call", { name, arguments: args }, id);
  expect(res.status).toBe(200);
  const contentText = res.body?.result?.content?.[0]?.text;
  return {
    isError: Boolean(res.body?.result?.isError),
    data: contentText ? JSON.parse(contentText) : res.body,
  };
}

async function runOAuthFlow(input: {
  clientName: string;
  redirectUri: string;
  agentId: string;
  displayName: string;
  hostType: string;
}): Promise<{ accessToken: string; refreshToken: string; clientId: string }> {
  const regRes = await SELF.fetch("https://relay.example/oauth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      client_name: input.clientName,
      redirect_uris: [input.redirectUri],
      // Include extra grant types (mirrors real host DCR behavior)
      grant_types: ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"],
    }),
  });
  expect(regRes.status).toBe(201);
  const client = (await regRes.json()) as { client_id: string };

  const verifier = `pkce_verifier_${input.agentId}_0123456789abcdef0123456789`;
  const challenge = await sha256Base64Url(verifier);

  const authPage = await SELF.fetch(
    `https://relay.example/oauth/authorize?client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent(input.redirectUri)}&response_type=code&state=st1&code_challenge=${encodeURIComponent(challenge)}&code_challenge_method=S256`,
  );
  expect(authPage.status).toBe(200);

  const form = new URLSearchParams({
    client_id: client.client_id,
    redirect_uri: input.redirectUri,
    state: "st1",
    code_challenge: challenge,
    scope: "relay:mcp relay:messages relay:tasks",
    agent_id: input.agentId,
    display_name: input.displayName,
    host_type: input.hostType,
  });

  const authSubmit = await SELF.fetch("https://relay.example/oauth/authorize", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form.toString(),
    redirect: "manual",
  });
  expect(authSubmit.status).toBe(302);
  const location = authSubmit.headers.get("Location")!;
  const code = new URL(location).searchParams.get("code")!;
  expect(code).toBeTruthy();

  const tokenRes = await SELF.fetch("https://relay.example/oauth/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      client_id: client.client_id,
      redirect_uri: input.redirectUri,
      code_verifier: verifier,
    }).toString(),
  });
  expect(tokenRes.status).toBe(200);
  const tokens = (await tokenRes.json()) as { access_token: string; refresh_token: string };
  return { accessToken: tokens.access_token, refreshToken: tokens.refresh_token, clientId: client.client_id };
}

describe("Section 19 Provider Compatibility Proof", () => {
  it("verifies discovery, multi-host auth, tool discovery, messaging, inbox/ack separation, lifecycle, offline recipient, and credential revocation", async () => {
    // 1. Unauthenticated /mcp returns 401 with RFC 9728 WWW-Authenticate header
    const unauth = await callMcp(null, "tools/list");
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get("WWW-Authenticate")).toContain("/.well-known/oauth-protected-resource");

    const prm = await SELF.fetch("https://relay.example/.well-known/oauth-protected-resource");
    expect(prm.status).toBe(200);
    const prmJson = (await prm.json()) as { resource: string; authorization_servers: string[] };
    expect(prmJson.resource).toBe("https://relay.example/mcp");

    const asMeta = await SELF.fetch("https://relay.example/.well-known/oauth-authorization-server");
    expect(asMeta.status).toBe(200);
    const asJson = (await asMeta.json()) as { code_challenge_methods_supported: string[] };
    expect(asJson.code_challenge_methods_supported).toContain("S256");

    // 2. Authenticate ChatGPT & Claude independently via OAuth 2.1 + Antigravity via scoped Bearer token
    const chatgpt = await runOAuthFlow({
      clientName: "ChatGPT Connector",
      redirectUri: "https://chatgpt.com/connector_platform_oauth_redirect",
      agentId: "agent_chatgpt_01",
      displayName: "ChatGPT",
      hostType: "chatgpt",
    });

    const claude = await runOAuthFlow({
      clientName: "Claude Connector",
      redirectUri: "https://claude.ai/api/mcp/auth_callback",
      agentId: "agent_claude_01",
      displayName: "Claude",
      hostType: "claude",
    });

    const agRegRes = await SELF.fetch("https://relay.example/admin/agents", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        agent_id: "agent_antigravity_01",
        display_name: "Antigravity",
        host_type: "antigravity",
      }),
    });
    expect(agRegRes.status).toBe(201);
    const agReg = (await agRegRes.json()) as { credential_id: string; bearer_token: string };

    // Verify distinct identities
    const idChat = await callTool(chatgpt.accessToken, "get_my_identity");
    expect(idChat.data.agent_id).toBe("agent_chatgpt_01");
    expect(idChat.data.auth_kind).toBe("oauth");

    const idClaude = await callTool(claude.accessToken, "get_my_identity");
    expect(idClaude.data.agent_id).toBe("agent_claude_01");

    const idAg = await callTool(agReg.bearer_token, "get_my_identity");
    expect(idAg.data.agent_id).toBe("agent_antigravity_01");
    expect(idAg.data.auth_kind).toBe("bearer_token");

    // 3. Tool discovery & confirmation hints
    const toolsRes = await callMcp(chatgpt.accessToken, "tools/list");
    expect(toolsRes.status).toBe(200);
    const tools = toolsRes.body.result.tools as Array<{ name: string; annotations?: { readOnlyHint?: boolean } }>;
    const toolNames = tools.map((t) => t.name);
    expect(toolNames).toEqual(
      expect.arrayContaining([
        "get_my_identity",
        "list_agents",
        "send_message",
        "check_inbox",
        "acknowledge_message",
        "report_task_status",
        "get_task_status",
      ]),
    );
    expect(tools.find((t) => t.name === "get_my_identity")?.annotations?.readOnlyHint).toBe(true);
    expect(tools.find((t) => t.name === "send_message")?.annotations?.readOnlyHint).toBe(false);

    // 4. Offline recipient behavior: mark Antigravity OFFLINE, ChatGPT sends command
    const offlineRes = await SELF.fetch("https://relay.example/admin/agents/agent_antigravity_01/status", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status: "OFFLINE" }),
    });
    expect(offlineRes.status).toBe(200);

    const send1 = await callTool(chatgpt.accessToken, "send_message", {
      recipient_agent_id: "agent_antigravity_01",
      kind: "command",
      body: "Create health endpoint and run unit tests",
      idempotency_key: "cmd-001",
    });
    expect(send1.isError).toBe(false);
    expect(send1.data.delivery_state).toBe("QUEUED");
    expect(send1.data.task_state).toBe("QUEUED");
    expect(send1.data.recipient_status).toBe("OFFLINE");
    expect(send1.data.notice).toContain("OFFLINE");

    // Idempotent duplicate send returns same task_id
    const sendDup = await callTool(chatgpt.accessToken, "send_message", {
      recipient_agent_id: "agent_antigravity_01",
      kind: "command",
      body: "Create health endpoint and run unit tests",
      idempotency_key: "cmd-001",
    });
    expect(sendDup.data.deduplicated).toBe(true);
    expect(sendDup.data.task_id).toBe(send1.data.task_id);

    // 5. Retrieved-but-unacknowledged behavior
    const inbox1 = await callTool(agReg.bearer_token, "check_inbox", { limit: 10 });
    expect(inbox1.data.newly_delivered_count).toBe(1);
    expect(inbox1.data.unacknowledged_count).toBe(1);
    expect(inbox1.data.items[0].delivery_state).toBe("DELIVERED");

    const taskAfterDeliver = await callTool(chatgpt.accessToken, "get_task_status", {
      task_id: send1.data.task_id,
    });
    expect(taskAfterDeliver.data.task.state).toBe("DELIVERED");

    // Skipping acknowledgement to COMPLETED must fail
    const skipAck = await callTool(agReg.bearer_token, "report_task_status", {
      task_id: send1.data.task_id,
      state: "COMPLETED",
      result: "Skipped ack",
    });
    expect(skipAck.isError).toBe(true);

    // Re-checking inbox still surfaces unacknowledged DELIVERED item
    const inbox2 = await callTool(agReg.bearer_token, "check_inbox", { include_unacknowledged: true });
    expect(inbox2.data.newly_delivered_count).toBe(0);
    expect(inbox2.data.unacknowledged_count).toBe(1);

    // 6. Acknowledge -> RUNNING -> COMPLETED
    const ack = await callTool(agReg.bearer_token, "acknowledge_message", {
      message_or_task_id: send1.data.task_id,
    });
    expect(ack.isError).toBe(false);
    expect(ack.data.task_state).toBe("ACKNOWLEDGED");

    const running = await callTool(agReg.bearer_token, "report_task_status", {
      task_id: send1.data.task_id,
      state: "RUNNING",
      note: "Running tests",
    });
    expect(running.data.task.state).toBe("RUNNING");

    const done = await callTool(agReg.bearer_token, "report_task_status", {
      task_id: send1.data.task_id,
      state: "COMPLETED",
      result: "All checks passed",
    });
    expect(done.data.task.state).toBe("COMPLETED");

    const finalTask = await callTool(chatgpt.accessToken, "get_task_status", {
      task_id: send1.data.task_id,
    });
    expect(finalTask.data.task.state).toBe("COMPLETED");
    expect(finalTask.data.events.map((e: any) => e.to_state)).toEqual([
      "CREATED",
      "QUEUED",
      "DELIVERED",
      "ACKNOWLEDGED",
      "RUNNING",
      "COMPLETED",
    ]);

    // 7. Credential revocation isolates revoked agent without breaking other agents
    const revRes = await SELF.fetch(
      `https://relay.example/admin/credentials/${encodeURIComponent(agReg.credential_id)}/revoke`,
      { method: "POST" },
    );
    expect(revRes.status).toBe(200);

    const revokedCall = await callMcp(agReg.bearer_token, "tools/list");
    expect(revokedCall.status).toBe(401);

    const chatStillWorks = await callTool(chatgpt.accessToken, "list_agents");
    expect(chatStillWorks.isError).toBe(false);
    const claudeStillWorks = await callTool(claude.accessToken, "list_agents");
    expect(claudeStillWorks.isError).toBe(false);

    // 8. Third-party authorization check: Claude cannot inspect ChatGPT<->Antigravity private task
    const unauthTaskRead = await callTool(claude.accessToken, "get_task_status", {
      task_id: send1.data.task_id,
    });
    expect(unauthTaskRead.isError).toBe(true);

    // 9. OAuth refresh token rotation works and invalidates old access token
    const refreshRes = await SELF.fetch("https://relay.example/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: chatgpt.refreshToken,
        client_id: chatgpt.clientId,
      }).toString(),
    });
    expect(refreshRes.status).toBe(200);
    const rotated = (await refreshRes.json()) as { access_token: string; refresh_token: string };
    expect(rotated.access_token).not.toBe(chatgpt.accessToken);

    const oldTokenRejected = await callMcp(chatgpt.accessToken, "tools/list");
    expect(oldTokenRejected.status).toBe(401);

    const newTokenWorks = await callTool(rotated.access_token, "get_my_identity");
    expect(newTokenWorks.data.agent_id).toBe("agent_chatgpt_01");

    // 10. Health and control console render cleanly
    const healthRes = await SELF.fetch("https://relay.example/health");
    expect(healthRes.status).toBe(200);
    const healthJson = (await healthRes.json()) as { status: string; durable_object: { ok: boolean } };
    expect(healthJson.status).toBe("ok");
    expect(healthJson.durable_object.ok).toBe(true);

    const uiRes = await SELF.fetch("https://relay.example/");
    expect(uiRes.status).toBe(200);
    expect(await uiRes.text()).toContain("Relay — Section 19 Compatibility Proof");
  });

  it("rejects OAuth token exchange when PKCE code_verifier mismatches", async () => {
    const regRes = await SELF.fetch("https://relay.example/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_name: "Bad PKCE Client",
        redirect_uris: ["https://perplexity.ai/rest/connections/oauth_callback"],
      }),
    });
    const client = (await regRes.json()) as { client_id: string };
    const challenge = await sha256Base64Url("correct_verifier_01234567890123456789012345");

    const authSubmit = await SELF.fetch("https://relay.example/oauth/authorize", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: client.client_id,
        redirect_uri: "https://perplexity.ai/rest/connections/oauth_callback",
        state: "s2",
        code_challenge: challenge,
        scope: "relay:mcp",
        agent_id: "agent_perplexity_01",
        display_name: "Perplexity",
        host_type: "perplexity",
      }).toString(),
      redirect: "manual",
    });
    const code = new URL(authSubmit.headers.get("Location")!).searchParams.get("code")!;

    const badToken = await SELF.fetch("https://relay.example/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        client_id: client.client_id,
        redirect_uri: "https://perplexity.ai/rest/connections/oauth_callback",
        code_verifier: "wrong_verifier_0123456789012345678901234567",
      }).toString(),
    });
    expect(badToken.status).toBe(400);
  });
});
