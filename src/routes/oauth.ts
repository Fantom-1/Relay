import { Hono } from "hono";
import { D1RelayStore } from "../adapters/d1/store";
import { loginAccount } from "../core/accounts";
import { registerWorkspaceAgent } from "../core/agents";
import { listUserWorkspaces, requireWorkspaceAccess } from "../core/workspaces";
import type { AgentHost } from "../domain/types";
import { buildSessionCookie, escapeHtml, parseCookies, RelayEnv, SESSION_COOKIE_NAME } from "../env";
import { generateId, generateOpaqueToken, sha256Hex, verifyPkceS256 } from "../lib/crypto";

const ACCESS_TOKEN_TTL_MS = 60 * 60 * 1000;
const AUTH_CODE_TTL_MS = 5 * 60 * 1000;

function getOrigin(request: Request): string {
  const url = new URL(request.url);
  return `${url.protocol}//${url.host}`;
}

function isAllowedRedirectUri(uri: string, registeredUris: string[]): boolean {
  if (registeredUris.includes(uri)) return true;
  try {
    const parsed = new URL(uri);
    if (parsed.protocol === "http:" && (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1")) {
      return registeredUris.some((reg) => {
        try {
          const r = new URL(reg);
          return r.protocol === "http:" && r.hostname === parsed.hostname && r.pathname === parsed.pathname;
        } catch {
          return false;
        }
      });
    }
  } catch {
    return false;
  }
  return false;
}

async function resolveOAuthClient(
  store: D1RelayStore,
  clientId: string,
): Promise<{ client_id: string; client_name: string | null; redirect_uris: string[] } | null> {
  const existing = await store.getOAuthClient(clientId);
  if (existing) return existing;

  if (clientId.startsWith("https://")) {
    try {
      const resp = await fetch(clientId, {
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(4000),
      });
      if (!resp.ok) return null;
      const meta = (await resp.json()) as {
        client_id?: string;
        client_name?: string;
        redirect_uris?: unknown;
      };
      if (meta.client_id && meta.client_id !== clientId) return null;
      if (!Array.isArray(meta.redirect_uris)) return null;
      const redirectUris = meta.redirect_uris.filter((u): u is string => typeof u === "string");
      if (redirectUris.length === 0) return null;
      return {
        client_id: clientId,
        client_name: typeof meta.client_name === "string" ? meta.client_name : clientId,
        redirect_uris: redirectUris,
      };
    } catch {
      return null;
    }
  }
  return null;
}

export function createOAuthRoutes(): Hono<{ Bindings: RelayEnv }> {
  const oauth = new Hono<{ Bindings: RelayEnv }>();

  const prmHandler = (c: { req: { raw: Request }; json: (d: unknown, s?: number) => Response }) => {
    const origin = getOrigin(c.req.raw);
    return c.json({
      resource: `${origin}/mcp`,
      authorization_servers: [origin],
      bearer_methods_supported: ["header"],
      scopes_supported: ["relay:mcp", "relay:messages", "relay:sessions"],
      resource_documentation: `${origin}/`,
    });
  };

  oauth.get("/.well-known/oauth-protected-resource", prmHandler);
  oauth.get("/.well-known/oauth-protected-resource/mcp", prmHandler);

  oauth.get("/.well-known/oauth-authorization-server", (c) => {
    const origin = getOrigin(c.req.raw);
    return c.json({
      issuer: origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      token_endpoint: `${origin}/oauth/token`,
      registration_endpoint: `${origin}/oauth/register`,
      scopes_supported: ["relay:mcp", "relay:messages", "relay:sessions"],
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
      code_challenge_methods_supported: ["S256"],
      client_id_metadata_document_supported: true,
    });
  });

  oauth.post("/oauth/register", async (c) => {
    let body: Record<string, unknown>;
    try {
      body = (await c.req.json()) as Record<string, unknown>;
    } catch {
      return c.json({ error: "invalid_client_metadata", error_description: "Invalid JSON body" }, 400);
    }

    const redirectUris = Array.isArray(body.redirect_uris)
      ? body.redirect_uris.filter((u): u is string => typeof u === "string" && u.length > 0)
      : [];
    if (redirectUris.length === 0) {
      return c.json({ error: "invalid_redirect_uri", error_description: "At least one redirect_uri is required" }, 400);
    }

    const grantTypes = Array.isArray(body.grant_types)
      ? body.grant_types.filter((g): g is string => typeof g === "string")
      : ["authorization_code", "refresh_token"];
    const clientName = typeof body.client_name === "string" ? body.client_name : "MCP Client";
    const clientId = generateId("client");

    const store = new D1RelayStore(c.env.RELAY_DB);
    await store.registerOAuthClient({
      clientId,
      clientName,
      redirectUris,
      grantTypes,
    });

    return c.json(
      {
        client_id: clientId,
        client_id_issued_at: Math.floor(Date.now() / 1000),
        client_name: clientName,
        redirect_uris: redirectUris,
        grant_types: grantTypes,
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      },
      201,
    );
  });

  oauth.get("/oauth/authorize", async (c) => {
    const url = new URL(c.req.url);
    const clientId = url.searchParams.get("client_id") ?? "";
    const redirectUri = url.searchParams.get("redirect_uri") ?? "";
    const responseType = url.searchParams.get("response_type") ?? "";
    const state = url.searchParams.get("state") ?? "";
    const codeChallenge = url.searchParams.get("code_challenge") ?? "";
    const codeChallengeMethod = url.searchParams.get("code_challenge_method") ?? "";
    const scope = url.searchParams.get("scope") ?? "relay:mcp relay:messages relay:sessions";

    if (responseType !== "code") {
      return c.text("Unsupported response_type; expected 'code'.", 400);
    }
    if (!codeChallenge || codeChallengeMethod !== "S256") {
      return c.text("PKCE with code_challenge_method=S256 is required.", 400);
    }

    const store = new D1RelayStore(c.env.RELAY_DB);
    const client = await resolveOAuthClient(store, clientId);
    if (!client || !isAllowedRedirectUri(redirectUri, client.redirect_uris)) {
      return c.text("Unknown client_id or unapproved redirect_uri.", 400);
    }

    const cookies = parseCookies(c.req.header("cookie"));
    const rawSession = cookies[SESSION_COOKIE_NAME];
    const human = rawSession ? await store.findUserBySessionTokenHash(await sha256Hex(rawSession)) : null;
    const workspaces = human ? await listUserWorkspaces(store, human.user_id) : [];

    const inferredHost: AgentHost = redirectUri.includes("claude.ai")
      ? "claude"
      : redirectUri.includes("chatgpt.com") || redirectUri.includes("openai.com")
        ? "chatgpt"
        : redirectUri.includes("perplexity.ai")
          ? "perplexity"
          : "custom";

    const wsOptions = workspaces
      .map((w) => `<option value="${escapeHtml(w.workspace_id)}">${escapeHtml(w.name)} (${escapeHtml(w.role)})</option>`)
      .join("");

    const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Relay — Authorize MCP Client</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 560px; margin: 2rem auto; padding: 0 1rem; color: #0f172a; background: #f8fafc; }
    .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 1.5rem; }
    label { display: block; font-size: .875rem; font-weight: 600; margin-top: 1rem; }
    input, select { width: 100%; padding: .55rem .7rem; margin-top: .35rem; border: 1px solid #cbd5e1; border-radius: 6px; box-sizing: border-box; }
    button { margin-top: 1.25rem; width: 100%; padding: .7rem; background: #0f172a; color: #fff; border: 0; border-radius: 6px; font-weight: 600; cursor: pointer; }
    .meta { font-size: .8rem; color: #475569; background: #f1f5f9; padding: .6rem .75rem; border-radius: 6px; margin-top: .75rem; word-break: break-all; }
  </style>
</head>
<body>
  <div class="card">
    <h2>Authorize Relay MCP Access</h2>
    <div class="meta">
      <div><strong>Client:</strong> ${escapeHtml(client.client_name ?? client.client_id)}</div>
      <div><strong>Redirect:</strong> ${escapeHtml(redirectUri)}</div>
      <div><strong>Scopes:</strong> ${escapeHtml(scope)}</div>
    </div>
    <form method="post" action="/oauth/authorize">
      <input type="hidden" name="client_id" value="${escapeHtml(clientId)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}" />
      <input type="hidden" name="state" value="${escapeHtml(state)}" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(codeChallenge)}" />
      <input type="hidden" name="scope" value="${escapeHtml(scope)}" />

      ${
        human
          ? `<p style="font-size:.875rem;">Signed in as <strong>${escapeHtml(human.display_name)}</strong> (${escapeHtml(human.email)}).</p>
             <label>Workspace
               <select name="workspace_id" required>${wsOptions}</select>
             </label>`
          : `<label>Relay Account Email
               <input type="email" name="email" required placeholder="you@example.com" />
             </label>
             <label>Password
               <input type="password" name="password" required />
             </label>
             <label>Workspace ID (optional; defaults to your first workspace)
               <input name="workspace_id" placeholder="ws_..." />
             </label>`
      }

      <label>Agent ID (leave default or enter existing agent ID to re-bind)
        <input name="agent_id" value="agent_${escapeHtml(inferredHost)}_${crypto.randomUUID().slice(0, 4)}" required pattern="[a-zA-Z0-9_-]+" />
      </label>
      <label>Display Name
        <input name="display_name" value="${escapeHtml(inferredHost.toUpperCase())} Agent" required />
      </label>
      <label>Host Platform
        <select name="host_type">
          <option value="chatgpt" ${inferredHost === "chatgpt" ? "selected" : ""}>ChatGPT</option>
          <option value="claude" ${inferredHost === "claude" ? "selected" : ""}>Claude</option>
          <option value="perplexity" ${inferredHost === "perplexity" ? "selected" : ""}>Perplexity</option>
          <option value="vscode">VS Code / Copilot</option>
          <option value="antigravity">Google Antigravity</option>
          <option value="custom" ${inferredHost === "custom" ? "selected" : ""}>Custom</option>
        </select>
      </label>
      <button type="submit">Approve &amp; Connect Agent</button>
    </form>
  </div>
</body>
</html>`;

    return c.html(html);
  });

  oauth.post("/oauth/authorize", async (c) => {
    const form = await c.req.parseBody();
    const clientId = String(form.client_id ?? "");
    const redirectUri = String(form.redirect_uri ?? "");
    const state = String(form.state ?? "");
    const codeChallenge = String(form.code_challenge ?? "");
    const scope = String(form.scope ?? "relay:mcp relay:messages relay:sessions");

    const store = new D1RelayStore(c.env.RELAY_DB);
    const client = await resolveOAuthClient(store, clientId);
    if (!client || !isAllowedRedirectUri(redirectUri, client.redirect_uris)) {
      return c.text("Invalid client_id or redirect_uri.", 400);
    }

    const cookies = parseCookies(c.req.header("cookie"));
    const rawSession = cookies[SESSION_COOKIE_NAME];
    let userId: string | null = rawSession
      ? (await store.findUserBySessionTokenHash(await sha256Hex(rawSession)))?.user_id ?? null
      : null;

    let setCookieHeader: string | null = null;
    if (!userId) {
      const email = String(form.email ?? "").trim();
      const password = String(form.password ?? "");
      if (!email || !password) {
        return c.text("Authentication required.", 401);
      }
      try {
        const loggedIn = await loginAccount(store, { email, password });
        userId = loggedIn.user.user_id;
        setCookieHeader = buildSessionCookie(loggedIn.sessionToken, c.req.url);
      } catch {
        return c.text("Invalid email or password.", 401);
      }
    }

    let workspaceId = String(form.workspace_id ?? "").trim();
    if (!workspaceId) {
      const workspaces = await listUserWorkspaces(store, userId);
      if (workspaces.length === 0) {
        return c.text("No workspace found for this user.", 400);
      }
      workspaceId = workspaces[0].workspace_id;
    } else {
      await requireWorkspaceAccess(store, workspaceId, userId);
    }

    const agentId = String(form.agent_id ?? "").trim();
    const displayName = String(form.display_name ?? agentId).trim();
    const hostType = (String(form.host_type ?? "custom") as AgentHost) || "custom";

    const existingAgent = await store.getAgentInWorkspace(workspaceId, agentId);
    if (!existingAgent || existingAgent.revoked_at !== null) {
      await registerWorkspaceAgent(store, {
        workspaceId,
        actorUserId: userId,
        agentId,
        hostType,
        displayName,
        issueBearerToken: false,
      });
    }

    const rawCode = generateOpaqueToken("code");
    const codeHash = await sha256Hex(rawCode);
    await store.createOAuthCode({
      codeHash,
      clientId,
      redirectUri,
      codeChallenge,
      userId,
      agentId,
      workspaceId,
      scopes: scope.split(/\s+/).filter(Boolean),
      expiresAt: Date.now() + AUTH_CODE_TTL_MS,
    });

    const target = new URL(redirectUri);
    target.searchParams.set("code", rawCode);
    if (state) target.searchParams.set("state", state);

    const headers = new Headers({ Location: target.toString() });
    if (setCookieHeader) headers.append("Set-Cookie", setCookieHeader);
    return new Response(null, { status: 302, headers });
  });

  oauth.post("/oauth/token", async (c) => {
    const contentType = c.req.header("content-type") ?? "";
    const params = contentType.includes("application/json")
      ? ((await c.req.json()) as Record<string, string>)
      : Object.fromEntries(Object.entries(await c.req.parseBody()).map(([k, v]) => [k, String(v)]));

    const grantType = params.grant_type ?? "";
    const store = new D1RelayStore(c.env.RELAY_DB);

    if (grantType === "authorization_code") {
      const code = params.code ?? "";
      const clientId = params.client_id ?? "";
      const redirectUri = params.redirect_uri ?? "";
      const codeVerifier = params.code_verifier ?? "";

      if (!code || !clientId || !redirectUri || !codeVerifier) {
        return c.json({ error: "invalid_request", error_description: "Missing required token parameters" }, 400);
      }

      const codeHash = await sha256Hex(code);
      const consumed = await store.consumeOAuthCode({ codeHash, clientId, redirectUri });
      if (!consumed) {
        return c.json({ error: "invalid_grant", error_description: "Code invalid, expired, or already used" }, 400);
      }

      if (!(await verifyPkceS256(codeVerifier, consumed.code_challenge))) {
        return c.json({ error: "invalid_grant", error_description: "PKCE code_verifier mismatch" }, 400);
      }

      const accessToken = generateOpaqueToken("rly_oa");
      const refreshToken = generateOpaqueToken("rly_rt");
      const [tokenHash, refreshTokenHash] = await Promise.all([
        sha256Hex(accessToken),
        sha256Hex(refreshToken),
      ]);

      const scopes = consumed.scopes.split(/\s+/).filter(Boolean);
      const cred = await store.issueAgentCredential({
        credentialId: generateId("cred"),
        agentId: consumed.agent_id,
        workspaceId: consumed.workspace_id,
        authKind: "oauth",
        tokenHash,
        refreshTokenHash,
        scopes,
        clientId,
        expiresAt: Date.now() + ACCESS_TOKEN_TTL_MS,
      });

      await store.recordAudit({
        workspaceId: consumed.workspace_id,
        actorType: "user",
        actorId: consumed.user_id,
        eventType: "oauth.token_issued",
        resourceType: "agent_credential",
        resourceId: cred.credential_id,
        outcome: "allow",
        metadata: { agent_id: consumed.agent_id, client_id: clientId },
      });

      return c.json({
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: Math.floor(ACCESS_TOKEN_TTL_MS / 1000),
        refresh_token: refreshToken,
        scope: scopes.join(" "),
      });
    }

    if (grantType === "refresh_token") {
      const refreshToken = params.refresh_token ?? "";
      if (!refreshToken) {
        return c.json({ error: "invalid_request", error_description: "Missing refresh_token" }, 400);
      }
      const newAccessToken = generateOpaqueToken("rly_oa");
      const newRefreshToken = generateOpaqueToken("rly_rt");
      const [oldRefreshHash, newTokenHash, newRefreshHash] = await Promise.all([
        sha256Hex(refreshToken),
        sha256Hex(newAccessToken),
        sha256Hex(newRefreshToken),
      ]);

      const rotated = await store.rotateOAuthToken({
        oldRefreshHash,
        newTokenHash,
        newRefreshHash,
        newExpiresAt: Date.now() + ACCESS_TOKEN_TTL_MS,
        clientId: params.client_id,
      });
      if (!rotated) {
        return c.json({ error: "invalid_grant", error_description: "Refresh token invalid or revoked" }, 400);
      }

      await store.recordAudit({
        workspaceId: rotated.workspace_id,
        actorType: "agent",
        actorId: rotated.agent_id,
        eventType: "oauth.token_refreshed",
        resourceType: "agent_credential",
        resourceId: rotated.credential_id,
        outcome: "allow",
      });

      return c.json({
        access_token: newAccessToken,
        token_type: "Bearer",
        expires_in: Math.floor(ACCESS_TOKEN_TTL_MS / 1000),
        refresh_token: newRefreshToken,
        scope: rotated.scopes,
      });
    }

    return c.json({ error: "unsupported_grant_type" }, 400);
  });

  return oauth;
}
