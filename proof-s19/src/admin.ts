import { Hono } from "hono";
import { constantTimeEqual, generateOpaqueToken, sha256Hex } from "./crypto";
import type { ProofEnv, RelayProofDO } from "./store-do";
import type { AgentHost, AgentStatus } from "./types";

const DEFAULT_WORKSPACE_ID = "ws_default";

function getStore(env: ProofEnv): DurableObjectStub<RelayProofDO> {
  return env.RELAY_PROOF_DO.getByName(DEFAULT_WORKSPACE_ID);
}

async function isAdminAuthorized(request: Request, env: ProofEnv): Promise<boolean> {
  if (!env.RELAY_ADMIN_SECRET) return true;
  const header = request.headers.get("x-admin-secret") ?? "";
  return constantTimeEqual(header, env.RELAY_ADMIN_SECRET);
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function createAdminRoutes(): Hono<{ Bindings: ProofEnv }> {
  const admin = new Hono<{ Bindings: ProofEnv }>();

  admin.get("/health", async (c) => {
    try {
      const store = getStore(c.env);
      const ping = await store.ping();
      return c.json({
        status: "ok",
        service: "relay-proof-s19",
        environment: c.env.RELAY_ENVIRONMENT ?? "dev",
        durable_object: ping,
        timestamp: new Date().toISOString(),
      });
    } catch (error) {
      return c.json(
        {
          status: "degraded",
          service: "relay-proof-s19",
          error: error instanceof Error ? error.message : String(error),
          timestamp: new Date().toISOString(),
        },
        503,
      );
    }
  });

  admin.get("/admin/snapshot", async (c) => {
    if (!(await isAdminAuthorized(c.req.raw, c.env))) {
      return c.json({ error: "Unauthorized" }, 401);
    }
    const store = getStore(c.env);
    const snapshot = await store.getSnapshot(DEFAULT_WORKSPACE_ID);
    return c.json(snapshot);
  });

  admin.post("/admin/agents", async (c) => {
    if (!(await isAdminAuthorized(c.req.raw, c.env))) {
      return c.json({ error: "Unauthorized" }, 401);
    }
    const body = (await c.req.json()) as {
      agent_id?: string;
      display_name?: string;
      host_type?: AgentHost;
      issue_bearer_token?: boolean;
    };
    const agentId = (body.agent_id ?? "").trim();
    if (!/^[a-zA-Z0-9_-]{3,48}$/.test(agentId)) {
      return c.json({ error: "Invalid agent_id (use 3-48 chars: a-zA-Z0-9_-)" }, 400);
    }

    const store = getStore(c.env);
    const agent = await store.upsertAgent({
      workspaceId: DEFAULT_WORKSPACE_ID,
      agentId,
      displayName: (body.display_name ?? agentId).trim(),
      hostType: body.host_type ?? "custom",
      status: "REGISTERED",
    });

    let bearerToken: string | null = null;
    let credentialId: string | null = null;
    if (body.issue_bearer_token !== false) {
      bearerToken = generateOpaqueToken("rly_tok");
      const tokenHash = await sha256Hex(bearerToken);
      const cred = await store.createBearerCredential({
        workspaceId: DEFAULT_WORKSPACE_ID,
        agentId: agent.agent_id,
        tokenHash,
        scopes: ["relay:mcp", "relay:messages", "relay:tasks"],
      });
      credentialId = cred.credential_id;
    }

    const url = new URL(c.req.url);
    const mcpEndpoint = `${url.protocol}//${url.host}/mcp`;

    return c.json(
      {
        agent,
        credential_id: credentialId,
        bearer_token: bearerToken,
        antigravity_mcp_config: bearerToken
          ? {
              mcpServers: {
                relay: {
                  serverUrl: mcpEndpoint,
                  headers: {
                    Authorization: `Bearer ${bearerToken}`,
                  },
                },
              },
            }
          : null,
      },
      201,
    );
  });

  admin.post("/admin/agents/:agentId/status", async (c) => {
    if (!(await isAdminAuthorized(c.req.raw, c.env))) {
      return c.json({ error: "Unauthorized" }, 401);
    }
    const agentId = c.req.param("agentId");
    const body = (await c.req.json()) as { status?: AgentStatus };
    if (!body.status) return c.json({ error: "Missing status" }, 400);
    const store = getStore(c.env);
    const updated = await store.setAgentStatus(DEFAULT_WORKSPACE_ID, agentId, body.status);
    if (!updated) return c.json({ error: "Agent not found" }, 404);
    return c.json({ agent: updated });
  });

  admin.post("/admin/credentials/:credentialId/revoke", async (c) => {
    if (!(await isAdminAuthorized(c.req.raw, c.env))) {
      return c.json({ error: "Unauthorized" }, 401);
    }
    const credentialId = c.req.param("credentialId");
    const store = getStore(c.env);
    const revoked = await store.revokeCredential(DEFAULT_WORKSPACE_ID, credentialId);
    if (!revoked) return c.json({ error: "Credential not found" }, 404);
    return c.json({ ok: true, credential_id: credentialId, revoked: true });
  });

  admin.get("/", async (c) => {
    const url = new URL(c.req.url);
    const origin = `${url.protocol}//${url.host}`;
    const store = getStore(c.env);
    const snap = await store.getSnapshot(DEFAULT_WORKSPACE_ID);
    const requiresSecret = Boolean(c.env.RELAY_ADMIN_SECRET);

    const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Relay Proof S19 — MCP Compatibility Console</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 1080px; margin: 1.5rem auto; padding: 0 1rem; color: #111827; background: #f8fafc; }
    h1, h2 { margin: 0 0 .5rem; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 1rem; margin: 1rem 0; }
    .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 1rem; }
    code, pre { background: #0f172a; color: #e2e8f0; padding: .2rem .4rem; border-radius: 4px; font-size: .82rem; }
    pre { padding: .75rem; overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: .85rem; }
    th, td { text-align: left; padding: .45rem .5rem; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    input, select, button { padding: .45rem .6rem; border: 1px solid #cbd5e1; border-radius: 6px; font-size: .875rem; }
    button { background: #0f172a; color: #fff; border: 0; cursor: pointer; }
    button.danger { background: #b91c1c; }
    button.secondary { background: #334155; }
    .pill { display: inline-block; padding: .15rem .45rem; border-radius: 999px; font-size: .75rem; font-weight: 600; background: #e2e8f0; }
    .ok { background: #dcfce7; color: #166534; }
    .warn { background: #fef3c7; color: #92400e; }
    .bad { background: #fee2e2; color: #991b1b; }
  </style>
</head>
<body>
  <h1>Relay — Section 19 Compatibility Proof</h1>
  <p>Remote Streamable HTTP MCP endpoint: <code>${escapeHtml(origin)}/mcp</code> · OAuth 2.1 Discovery: <code>${escapeHtml(origin)}/.well-known/oauth-protected-resource</code></p>

  <div class="grid">
    <div class="card">
      <h2>Register Bearer Agent (e.g. Antigravity)</h2>
      <div style="display:grid;gap:.5rem;margin-top:.5rem;">
        ${requiresSecret ? `<input id="adminSecret" type="password" placeholder="Admin Secret (x-admin-secret)" />` : ""}
        <input id="agentId" value="agent_antigravity_01" placeholder="agent_id" />
        <input id="displayName" value="Antigravity Workspace Agent" placeholder="display_name" />
        <select id="hostType">
          <option value="antigravity">antigravity</option>
          <option value="chatgpt">chatgpt</option>
          <option value="claude">claude</option>
          <option value="perplexity">perplexity</option>
          <option value="custom">custom</option>
        </select>
        <button onclick="createAgent()">Register &amp; Issue Scoped Bearer Token</button>
      </div>
      <pre id="tokenOut" style="display:none;margin-top:.75rem;"></pre>
    </div>

    <div class="card">
      <h2>OAuth Hosts (ChatGPT / Claude / Perplexity)</h2>
      <p style="font-size:.875rem;">Add custom remote MCP connector URL:</p>
      <pre>${escapeHtml(origin)}/mcp</pre>
      <p style="font-size:.82rem;color:#475569;">Supports OAuth 2.1 + PKCE (S256), RFC 9728, RFC 8414, DCR (RFC 7591), and CIMD.</p>
    </div>
  </div>

  <div class="card" style="margin-bottom:1rem;">
    <h2>Agents (${snap.agents.length})</h2>
    <table>
      <thead><tr><th>ID</th><th>Host</th><th>Status</th><th>Last Seen</th><th>Last Inbox Check</th><th>Actions</th></tr></thead>
      <tbody>
        ${snap.agents
          .map(
            (a) => `<tr>
              <td><code>${escapeHtml(a.agent_id)}</code><br/><small>${escapeHtml(a.display_name)}</small></td>
              <td>${escapeHtml(a.host_type)}</td>
              <td><span class="pill ${a.status === "AVAILABLE" ? "ok" : a.status === "OFFLINE" ? "bad" : "warn"}">${escapeHtml(a.status)}</span></td>
              <td>${a.last_seen_at ? new Date(a.last_seen_at).toISOString() : "—"}</td>
              <td>${a.last_inbox_check_at ? new Date(a.last_inbox_check_at).toISOString() : "—"}</td>
              <td>
                <button class="secondary" onclick="setStatus('${escapeHtml(a.agent_id)}','OFFLINE')">Mark OFFLINE</button>
                <button class="secondary" onclick="setStatus('${escapeHtml(a.agent_id)}','AVAILABLE')">Mark AVAILABLE</button>
              </td>
            </tr>`,
          )
          .join("")}
      </tbody>
    </table>
  </div>

  <div class="card" style="margin-bottom:1rem;">
    <h2>Credentials (${snap.credentials.length})</h2>
    <table>
      <thead><tr><th>Credential ID</th><th>Agent</th><th>Kind</th><th>State</th><th>Action</th></tr></thead>
      <tbody>
        ${snap.credentials
          .map(
            (cr) => `<tr>
              <td><code>${escapeHtml(cr.credential_id)}</code></td>
              <td><code>${escapeHtml(cr.agent_id)}</code></td>
              <td>${escapeHtml(cr.auth_kind)}</td>
              <td>${cr.revoked_at ? `<span class="pill bad">REVOKED</span>` : `<span class="pill ok">ACTIVE</span>`}</td>
              <td>${cr.revoked_at ? "—" : `<button class="danger" onclick="revokeCred('${escapeHtml(cr.credential_id)}')">Revoke</button>`}</td>
            </tr>`,
          )
          .join("")}
      </tbody>
    </table>
  </div>

  <div class="card" style="margin-bottom:1rem;">
    <h2>Tasks (${snap.tasks.length}) &amp; Messages (${snap.messages.length})</h2>
    <table>
      <thead><tr><th>Task / Msg</th><th>From → To</th><th>State</th><th>Note / Result</th></tr></thead>
      <tbody>
        ${snap.tasks
          .map(
            (t) => `<tr>
              <td><code>${escapeHtml(t.task_id)}</code><br/><small>${escapeHtml(t.message_id)}</small></td>
              <td><code>${escapeHtml(t.sender_agent_id)}</code> → <code>${escapeHtml(t.recipient_agent_id)}</code></td>
              <td><span class="pill">${escapeHtml(t.state)}</span></td>
              <td>${escapeHtml(t.result ?? t.error ?? t.progress_note ?? t.instruction)}</td>
            </tr>`,
          )
          .join("")}
      </tbody>
    </table>
  </div>

  <div class="card">
    <h2>Recent Audit Log</h2>
    <table>
      <thead><tr><th>Time</th><th>Event</th><th>Agent</th><th>Detail</th></tr></thead>
      <tbody>
        ${snap.auditLogs
          .map(
            (l) => `<tr>
              <td>${new Date(l.created_at).toISOString()}</td>
              <td><code>${escapeHtml(l.event_type)}</code></td>
              <td>${l.agent_id ? `<code>${escapeHtml(l.agent_id)}</code>` : "—"}</td>
              <td>${escapeHtml(l.detail)}</td>
            </tr>`,
          )
          .join("")}
      </tbody>
    </table>
  </div>

  <script>
    function adminHeaders() {
      const h = { "content-type": "application/json" };
      const s = document.getElementById("adminSecret");
      if (s && s.value) h["x-admin-secret"] = s.value;
      return h;
    }
    async function createAgent() {
      const res = await fetch("/admin/agents", {
        method: "POST",
        headers: adminHeaders(),
        body: JSON.stringify({
          agent_id: document.getElementById("agentId").value,
          display_name: document.getElementById("displayName").value,
          host_type: document.getElementById("hostType").value,
        }),
      });
      const data = await res.json();
      const out = document.getElementById("tokenOut");
      out.style.display = "block";
      out.textContent = JSON.stringify(data, null, 2);
    }
    async function setStatus(agentId, status) {
      await fetch("/admin/agents/" + encodeURIComponent(agentId) + "/status", {
        method: "POST",
        headers: adminHeaders(),
        body: JSON.stringify({ status }),
      });
      location.reload();
    }
    async function revokeCred(id) {
      await fetch("/admin/credentials/" + encodeURIComponent(id) + "/revoke", {
        method: "POST",
        headers: adminHeaders(),
      });
      location.reload();
    }
  </script>
</body>
</html>`;
    return c.html(html);
  });

  return admin;
}
