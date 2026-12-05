import { Hono } from "hono";
import { constantTimeEqual, generateId, generateOpaqueToken, sha256Hex, verifyPkceS256 } from "./crypto";
import type { ProofEnv, RelayProofDO } from "./store-do";
import type { AgentHost } from "./types";

const DEFAULT_WORKSPACE_ID = "ws_default";
const ACCESS_TOKEN_TTL_MS = 60 * 60 * 1000; // 1 hour
const AUTH_CODE_TTL_MS = 5 * 60 * 1000; // 5 minutes

function getOrigin(request: Request): string {
  const url = new URL(request.url);
  return `${url.protocol}//${url.host}`;
}

function getStore(env: ProofEnv): DurableObjectStub<RelayProofDO> {
  return env.RELAY_PROOF_DO.getByName(DEFAULT_WORKSPACE_ID);
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function isAllowedRedirectUri(uri: string, registeredUris: string[]): boolean {
  if (registeredUris.includes(uri)) return true;
  // Support ephemeral localhost/127.0.0.1 ports per RFC 8252 Section 7.3 (needed for CLI hosts like Claude Code)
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
  store: DurableObjectStub<RelayProofDO>,
  clientId: string,
): Promise<{ client_id: string; client_name: string | null; redirect_uris: string[] } | null> {
  const existing = await store.getOAuthClient(clientId);
  if (existing) return existing;

  // CIMD (Client ID Metadata Document) support: client_id is an HTTPS URL pointing to client metadata JSON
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
      if (!Array.isArray(meta.redirect_uris) || meta.redirect_uris.length === 0) return null;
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

export function createOAuthRoutes(): Hono<{ Bindings: ProofEnv }> {
  const oauth = new Hono<{ Bindings: ProofEnv }>();

  // RFC 9728 Protected Resource Metadata (root and /mcp path suffix for broad client compatibility)
  const prmHandler = (c: { req: { raw: Request }; json: (data: unknown, status?: number) => Response }) => {
    const origin = getOrigin(c.req.raw);
    return c.json({
      resource: `${origin}/mcp`,
      authorization_servers: [origin],
      bearer_methods_supported: ["header"],
      scopes_supported: ["relay:mcp", "relay:messages", "relay:tasks"],
      resource_documentation: `${origin}/`,
    });
  };

  oauth.get("/.well-known/oauth-protected-resource", prmHandler);
  oauth.get("/.well-known/oauth-protected-resource/mcp", prmHandler);

  // RFC 8414 OAuth 2.0 Authorization Server Metadata
  oauth.get("/.well-known/oauth-authorization-server", (c) => {
    const origin = getOrigin(c.req.raw);
    return c.json({
      issuer: origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      token_endpoint: `${origin}/oauth/token`,
      registration_endpoint: `${origin}/oauth/register`,
      scopes_supported: ["relay:mcp", "relay:messages", "relay:tasks"],
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
      code_challenge_methods_supported: ["S256"],
      client_id_metadata_document_supported: true,
    });
  });

  // RFC 7591 Dynamic Client Registration (gracefully accepts extra grant_types/fields sent by MCP hosts)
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

    const store = getStore(c.env);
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

  // OAuth 2.1 Authorization Endpoint (GET renders human agent-binding consent page)
  oauth.get("/oauth/authorize", async (c) => {
    const url = new URL(c.req.url);
    const clientId = url.searchParams.get("client_id") ?? "";
    const redirectUri = url.searchParams.get("redirect_uri") ?? "";
    const responseType = url.searchParams.get("response_type") ?? "";
    const state = url.searchParams.get("state") ?? "";
    const codeChallenge = url.searchParams.get("code_challenge") ?? "";
    const codeChallengeMethod = url.searchParams.get("code_challenge_method") ?? "";
    const scope = url.searchParams.get("scope") ?? "relay:mcp relay:messages relay:tasks";

    if (responseType !== "code") {
      return c.text("Unsupported response_type; expected 'code'.", 400);
    }
    if (!codeChallenge || codeChallengeMethod !== "S256") {
      return c.text("PKCE with code_challenge_method=S256 is required (OAuth 2.1).", 400);
    }

    const store = getStore(c.env);
    const client = await resolveOAuthClient(store, clientId);
    if (!client || !isAllowedRedirectUri(redirectUri, client.redirect_uris)) {
      return c.text("Unknown client_id or unapproved redirect_uri.", 400);
    }

    const existingAgents = await store.listAgents(DEFAULT_WORKSPACE_ID);
    const agentOptions = existingAgents
      .map(
        (a) =>
          `<option value="${escapeHtml(a.agent_id)}">${escapeHtml(a.display_name)} (${escapeHtml(a.agent_id)} · ${escapeHtml(a.host_type)})</option>`,
      )
      .join("");

    const inferredHost: AgentHost = redirectUri.includes("claude.ai")
      ? "claude"
      : redirectUri.includes("chatgpt.com") || redirectUri.includes("openai.com")
        ? "chatgpt"
        : redirectUri.includes("perplexity.ai")
          ? "perplexity"
          : "custom";

    const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Relay MCP — Authorize Agent Connection</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 540px; margin: 2rem auto; padding: 0 1rem; color: #111827; background: #f9fafb; }
    .card { background: #fff; border: 1px solid #e5e7eb; border-radius: 10px; padding: 1.5rem; box-shadow: 0 1px 3px rgba(0,0,0,.06); }
    label { display: block; font-size: .875rem; font-weight: 600; margin-top: 1rem; }
    input, select { width: 100%; padding: .55rem .7rem; margin-top: .35rem; border: 1px solid #d1d5db; border-radius: 6px; box-sizing: border-box; }
    button { margin-top: 1.25rem; width: 100%; padding: .7rem; background: #111827; color: #fff; border: 0; border-radius: 6px; font-weight: 600; cursor: pointer; }
    .meta { font-size: .8rem; color: #4b5563; background: #f3f4f6; padding: .6rem .75rem; border-radius: 6px; margin-top: .75rem; word-break: break-all; }
  </style>
</head>
<body>
  <div class="card">
    <h2>Authorize Relay MCP Client</h2>
    <p>Bind this remote MCP connection to a distinct, individually revocable Relay agent identity.</p>
    <div class="meta">
      <div><strong>Client:</strong> ${escapeHtml(client.client_name ?? client.client_id)}</div>
      <div><strong>Redirect URI:</strong> ${escapeHtml(redirectUri)}</div>
      <div><strong>Scopes:</strong> ${escapeHtml(scope)}</div>
    </div>
    <form method="post" action="/oauth/authorize">
      <input type="hidden" name="client_id" value="${escapeHtml(clientId)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}" />
      <input type="hidden" name="state" value="${escapeHtml(state)}" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(codeChallenge)}" />
      <input type="hidden" name="scope" value="${escapeHtml(scope)}" />

      ${
        existingAgents.length > 0
          ? `<label>Use existing agent (optional)
               <select name="existing_agent_id">
                 <option value="">-- Create / bind new agent below --</option>
                 ${agentOptions}
               </select>
             </label>`
          : ""
      }

      <label>New Agent ID
        <input name="agent_id" value="agent_${escapeHtml(inferredHost)}_01" required pattern="[a-zA-Z0-9_-]+" />
      </label>

      <label>Display Name
        <input name="display_name" value="${escapeHtml(inferredHost.toUpperCase())} Agent" required />
      </label>

      <label>Host Platform
        <select name="host_type">
          <option value="chatgpt" ${inferredHost === "chatgpt" ? "selected" : ""}>ChatGPT</option>
          <option value="claude" ${inferredHost === "claude" ? "selected" : ""}>Claude</option>
          <option value="antigravity">Google Antigravity</option>
          <option value="perplexity" ${inferredHost === "perplexity" ? "selected" : ""}>Perplexity</option>
          <option value="custom" ${inferredHost === "custom" ? "selected" : ""}>Custom</option>
        </select>
      </label>

      ${
        c.env.RELAY_ADMIN_SECRET
          ? `<label>Workspace Admin Secret
               <input type="password" name="admin_secret" required placeholder="Enter RELAY_ADMIN_SECRET" />
             </label>`
          : ""
      }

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
    const scope = String(form.scope ?? "relay:mcp");

    if (c.env.RELAY_ADMIN_SECRET) {
      const providedSecret = String(form.admin_secret ?? "");
      if (!(await constantTimeEqual(providedSecret, c.env.RELAY_ADMIN_SECRET))) {
        return c.text("Invalid admin secret.", 403);
      }
    }

    const store = getStore(c.env);
    const client = await resolveOAuthClient(store, clientId);
    if (!client || !isAllowedRedirectUri(redirectUri, client.redirect_uris)) {
      return c.text("Invalid client_id or redirect_uri.", 400);
    }

    const existingAgentId = String(form.existing_agent_id ?? "").trim();
    let agentId = existingAgentId || String(form.agent_id ?? "").trim();
    if (!/^[a-zA-Z0-9_-]{3,48}$/.test(agentId)) {
      return c.text("Invalid agent_id format.", 400);
    }

    if (!existingAgentId) {
      const displayName = String(form.display_name ?? agentId).trim();
      const hostType = (String(form.host_type ?? "custom") as AgentHost) || "custom";
      await store.upsertAgent({
        workspaceId: DEFAULT_WORKSPACE_ID,
        agentId,
        displayName,
        hostType,
        status: "CONNECTING",
      });
    }

    const rawCode = generateOpaqueToken("code");
    const codeHash = await sha256Hex(rawCode);
    await store.createOAuthCode({
      codeHash,
      clientId,
      redirectUri,
      codeChallenge,
      agentId,
      workspaceId: DEFAULT_WORKSPACE_ID,
      scopes: scope.split(/\s+/).filter(Boolean),
      expiresAt: Date.now() + AUTH_CODE_TTL_MS,
    });

    const target = new URL(redirectUri);
    target.searchParams.set("code", rawCode);
    if (state) target.searchParams.set("state", state);
    return c.redirect(target.toString(), 302);
  });

  oauth.post("/oauth/token", async (c) => {
    const contentType = c.req.header("content-type") ?? "";
    const params = contentType.includes("application/json")
      ? ((await c.req.json()) as Record<string, string>)
      : Object.fromEntries(
          Object.entries(await c.req.parseBody()).map(([k, v]) => [k, String(v)]),
        );

    const grantType = params.grant_type ?? "";
    const store = getStore(c.env);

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
        return c.json({ error: "invalid_grant", error_description: "Authorization code invalid, expired, or reused" }, 400);
      }

      const pkceValid = await verifyPkceS256(codeVerifier, consumed.code_challenge);
      if (!pkceValid) {
        return c.json({ error: "invalid_grant", error_description: "PKCE code_verifier mismatch" }, 400);
      }

      const accessToken = generateOpaqueToken("rly_oa");
      const refreshToken = generateOpaqueToken("rly_rt");
      const [tokenHash, refreshTokenHash] = await Promise.all([
        sha256Hex(accessToken),
        sha256Hex(refreshToken),
      ]);

      const scopes = consumed.scopes.split(/\s+/).filter(Boolean);
      await store.issueOAuthCredential({
        workspaceId: consumed.workspace_id,
        agentId: consumed.agent_id,
        clientId,
        tokenHash,
        refreshTokenHash,
        scopes,
        expiresAt: Date.now() + ACCESS_TOKEN_TTL_MS,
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
