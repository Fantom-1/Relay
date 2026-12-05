import { Hono } from "hono";
import { D1RelayStore } from "../adapters/d1/store";
import { getWorkspaceQuotaLimits, getWorkspaceUsageSummary } from "../core/quotas";
import { checkMonitoringFreshness } from "../core/reliability";
import { listUserWorkspaces } from "../core/workspaces";
import { escapeHtml, parseCookies, RelayEnv, SESSION_COOKIE_NAME } from "../env";
import { sha256Hex } from "../lib/crypto";

export function createUiRoutes(): Hono<{ Bindings: RelayEnv }> {
  const ui = new Hono<{ Bindings: RelayEnv }>();

  ui.get("/", async (c) => {
    const store = new D1RelayStore(c.env.RELAY_DB);
    const cookies = parseCookies(c.req.header("cookie") ?? undefined);
    const rawSession = cookies[SESSION_COOKIE_NAME];
    const human = rawSession ? await store.findUserBySessionTokenHash(await sha256Hex(rawSession)) : null;
    const workspaces = human ? await listUserWorkspaces(store, human.user_id) : [];
    const activeWsId = c.req.query("ws") ?? workspaces[0]?.workspace_id ?? "";
    const activeWs = workspaces.find((w) => w.workspace_id === activeWsId) ?? workspaces[0] ?? null;

    if (activeWs) {
      await checkMonitoringFreshness(store);
    }

    const [agents, credentials, sessions, tasks, approvals, audits, files, deadLetters, wsAlerts, globalAlerts, usage] =
      activeWs
        ? await Promise.all([
            store.listAgentsInWorkspace(activeWs.workspace_id),
            store.listAgentCredentials(activeWs.workspace_id),
            store.listSessionsInWorkspace(activeWs.workspace_id),
            store.listTasksInWorkspace(activeWs.workspace_id, { limit: 25 }),
            store.listApprovalsInWorkspace(activeWs.workspace_id),
            store.listAuditEvents(activeWs.workspace_id, 25),
            store.listFilesInWorkspace(activeWs.workspace_id, 25),
            store.listDeliveriesInWorkspace(activeWs.workspace_id, "DEAD_LETTER"),
            store.listAlerts(activeWs.workspace_id, false),
            store.listAlerts(null, false),
            getWorkspaceQuotaLimits(store, activeWs.workspace_id).then((limits) =>
              getWorkspaceUsageSummary(store, activeWs.workspace_id, limits),
            ),
          ])
        : [[], [], [], [], [], [], [], [], [], [], null];

    const seenAlerts = new Set<string>();
    const alerts = [...wsAlerts, ...globalAlerts]
      .filter((a) => {
        if (seenAlerts.has(a.alert_id)) return false;
        seenAlerts.add(a.alert_id);
        return true;
      })
      .sort((a, b) => b.last_observed_at - a.last_observed_at);

    const url = new URL(c.req.url);
    const origin = `${url.protocol}//${url.host}`;

    const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Relay — Collaboration &amp; Control</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 1100px; margin: 1.5rem auto; padding: 0 1rem; color: #0f172a; background: #f8fafc; }
    .row { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 1rem; margin: 1rem 0; }
    .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 1.15rem; }
    input, select, button { padding: .5rem .65rem; border: 1px solid #cbd5e1; border-radius: 6px; font-size: .875rem; }
    button { background: #0f172a; color: #fff; border: 0; cursor: pointer; font-weight: 600; }
    button.danger { background: #b91c1c; }
    pre, code { background: #0f172a; color: #e2e8f0; padding: .2rem .4rem; border-radius: 5px; font-size: .8rem; overflow-x: auto; }
    pre { padding: .75rem; }
    table { width: 100%; border-collapse: collapse; font-size: .84rem; }
    th, td { text-align: left; padding: .45rem; border-bottom: 1px solid #e2e8f0; }
    .pill { display: inline-block; padding: .15rem .45rem; border-radius: 999px; font-size: .74rem; font-weight: 600; background: #e2e8f0; }
  </style>
</head>
<body>
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:1rem;">
    <div>
      <h1 style="margin:0;">Relay — Collaboration &amp; Control Console</h1>
      <div style="font-size:.875rem;color:#475569;">Remote MCP Endpoint: <code>${escapeHtml(origin)}/mcp</code> · OAuth 2.1 Discovery: <code>/.well-known/oauth-protected-resource</code></div>
    </div>
    ${human ? `<button onclick="logout()">Sign Out (${escapeHtml(human.email)})</button>` : ""}
  </div>

  ${
    !human
      ? `<div class="row">
           <div class="card">
             <h2>Create Account</h2>
             <div style="display:grid;gap:.5rem;">
               <input id="regName" placeholder="Display Name" />
               <input id="regEmail" type="email" placeholder="Email" />
               <input id="regPass" type="password" placeholder="Password (min 8 chars)" />
               <input id="regWs" placeholder="Workspace Name (optional)" />
               <button onclick="register()">Register</button>
             </div>
           </div>
           <div class="card">
             <h2>Sign In</h2>
             <div style="display:grid;gap:.5rem;">
               <input id="logEmail" type="email" placeholder="Email" />
               <input id="logPass" type="password" placeholder="Password" />
               <button onclick="login()">Sign In</button>
             </div>
           </div>
         </div>
         <pre id="authErr" style="display:none;"></pre>`
      : `<div class="row">
           <div class="card">
             <h2>Workspaces</h2>
             <select onchange="location.href='/?ws='+this.value" style="width:100%;margin-bottom:.75rem;">
               ${workspaces.map((w) => `<option value="${escapeHtml(w.workspace_id)}" ${w.workspace_id === activeWs?.workspace_id ? "selected" : ""}>${escapeHtml(w.name)} (${escapeHtml(w.role)})</option>`).join("")}
             </select>
             <div style="display:flex;gap:.5rem;">
               <input id="newWsName" placeholder="New workspace name" style="flex:1;" />
               <button onclick="createWs()">Create</button>
             </div>
           </div>

           <div class="card">
             <h2>Register Agent (Scoped Bearer / Config)</h2>
             <div style="display:grid;gap:.5rem;">
               <select id="hostType">
                 <option value="antigravity">Google Antigravity</option>
                 <option value="chatgpt">ChatGPT (or use OAuth)</option>
                 <option value="claude">Claude (or use OAuth)</option>
                 <option value="perplexity">Perplexity</option>
                 <option value="vscode">VS Code</option>
                 <option value="custom">Custom / Companion</option>
               </select>
               <input id="agentName" value="Antigravity Agent" placeholder="Display Name" />
               <button onclick="registerAgent()">Register &amp; Generate Config</button>
             </div>
             <pre id="agentOut" style="display:none;margin-top:.75rem;"></pre>
           </div>
         </div>

         <div class="card" style="margin-bottom:1rem;">
           <h2>Agents (${agents.length})</h2>
           <table>
             <thead><tr><th>Agent ID</th><th>Host</th><th>Status</th><th>Last Seen</th><th>Last Inbox Check</th></tr></thead>
             <tbody>
               ${agents
                 .map(
                   (a) => `<tr>
                     <td><code>${escapeHtml(a.agent_id)}</code><br/><small>${escapeHtml(a.display_name)}</small></td>
                     <td>${escapeHtml(a.host_type)}</td>
                     <td><span class="pill">${escapeHtml(a.status)}</span></td>
                     <td>${a.last_seen_at ? new Date(a.last_seen_at).toISOString() : "—"}</td>
                     <td>${a.last_inbox_check_at ? new Date(a.last_inbox_check_at).toISOString() : "—"}</td>
                   </tr>`,
                 )
                 .join("")}
             </tbody>
           </table>
         </div>

         <div class="card" style="margin-bottom:1rem;">
           <h2>Agent Credentials (${credentials.length})</h2>
           <table>
             <thead><tr><th>Credential</th><th>Agent</th><th>Kind</th><th>State</th><th>Action</th></tr></thead>
             <tbody>
               ${credentials
                 .map(
                   (cr) => `<tr>
                     <td><code>${escapeHtml(cr.credential_id)}</code></td>
                     <td><code>${escapeHtml(cr.agent_id)}</code></td>
                     <td>${escapeHtml(cr.auth_kind)}</td>
                     <td>${cr.revoked_at ? "REVOKED" : "ACTIVE"}</td>
                     <td>${cr.revoked_at ? "—" : `<button class="danger" onclick="revokeCred('${escapeHtml(cr.credential_id)}')">Revoke</button>`}</td>
                   </tr>`,
                 )
                 .join("")}
             </tbody>
           </table>
         </div>

         <div class="card" style="margin-bottom:1rem;">
           <h2>Pending Approvals (${approvals.filter((ap) => ap.decision === "PENDING").length})</h2>
           <table>
             <thead><tr><th>Approval</th><th>Task</th><th>Requested By</th><th>Decision</th><th>Actions</th></tr></thead>
             <tbody>
               ${approvals
                 .map(
                   (ap) => `<tr>
                     <td><code>${escapeHtml(ap.approval_id)}</code></td>
                     <td><code>${escapeHtml(ap.task_id)}</code></td>
                     <td><code>${escapeHtml(ap.requested_by_agent_id)}</code></td>
                     <td><span class="pill">${escapeHtml(ap.decision)}</span></td>
                     <td>${
                       ap.decision === "PENDING"
                         ? `<button onclick="decideApproval('${escapeHtml(ap.approval_id)}','APPROVED')">Approve</button>
                            <button class="danger" onclick="decideApproval('${escapeHtml(ap.approval_id)}','REJECTED')">Reject</button>`
                         : "—"
                     }</td>
                   </tr>`,
                 )
                 .join("")}
             </tbody>
           </table>
         </div>

         <div class="card" style="margin-bottom:1rem;">
           <h2>Tasks (${tasks.length})</h2>
           <table>
             <thead><tr><th>Task</th><th>From → To</th><th>State</th><th>Progress / Result</th><th>Controls</th></tr></thead>
             <tbody>
               ${tasks
                 .map(
                   (t) => `<tr>
                     <td><code>${escapeHtml(t.task_id)}</code></td>
                     <td><code>${escapeHtml(t.sender_agent_id)}</code> → <code>${escapeHtml(t.recipient_agent_id)}</code></td>
                     <td><span class="pill">${escapeHtml(t.state)}</span>${t.cancel_requested ? " <small>(cancel req)</small>" : ""}</td>
                     <td>${escapeHtml(t.result ?? t.error ?? t.progress_note ?? t.instruction)}</td>
                     <td>${
                       t.state === "UNKNOWN"
                         ? `<button onclick="resolveUnknown('${escapeHtml(t.task_id)}','CANCELLED')">Mark Cancelled</button>`
                         : t.state === "QUEUED" || t.state === "DELIVERED" || t.state === "ACKNOWLEDGED" || t.state === "RUNNING"
                           ? `<button class="danger" onclick="cancelTask('${escapeHtml(t.task_id)}')">Cancel</button>`
                           : "—"
                     }</td>
                   </tr>`,
                 )
                 .join("")}
             </tbody>
           </table>
         </div>

         <div class="card" style="margin-bottom:1rem;">
           <h2>Active Alerts (${alerts.length})</h2>
           ${
             alerts.length === 0
               ? `<p style="color:#475569;margin:0;">No active workspace or monitoring alerts.</p>`
               : `<table>
             <thead><tr><th>Severity</th><th>Component</th><th>Alert</th><th>Recommended Action</th><th>Last Seen</th></tr></thead>
             <tbody>
               ${alerts
                 .map(
                   (al) => `<tr>
                     <td><span class="pill">${escapeHtml(al.severity)}</span></td>
                     <td><code>${escapeHtml(al.component)}</code></td>
                     <td><strong>${escapeHtml(al.title)}</strong><br/><small>${escapeHtml(al.impact)}</small></td>
                     <td>${escapeHtml(al.recommended_action)}</td>
                     <td>${new Date(al.last_observed_at).toISOString()}</td>
                   </tr>`,
                 )
                 .join("")}
             </tbody>
           </table>`
           }
         </div>

         ${
           usage
             ? `<div class="card" style="margin-bottom:1rem;">
           <h2>Usage &amp; Quotas <small style="font-weight:normal;color:#475569;">(observed ${escapeHtml(usage.observed_at)}, resets ${escapeHtml(usage.resets_at)})</small></h2>
           <table>
             <thead><tr><th>Metric</th><th>Used</th><th>Limit</th><th>%</th><th>Source</th></tr></thead>
             <tbody>
               ${usage.items
                 .map(
                   (item) => `<tr>
                     <td><code>${escapeHtml(item.metric)}</code></td>
                     <td>${item.used ?? "—"}</td>
                     <td>${item.limit ?? "—"}</td>
                     <td>${item.percent !== null ? `${item.percent}%` : "—"}</td>
                     <td><span class="pill">${escapeHtml(item.source)}</span></td>
                   </tr>`,
                 )
                 .join("")}
             </tbody>
           </table>
         </div>`
             : ""
         }

         <div class="card" style="margin-bottom:1rem;">
           <h2>Workspace Files (${files.length})</h2>
           <table>
             <thead><tr><th>File</th><th>MIME</th><th>Size</th><th>Status</th><th>Expires</th><th>Action</th></tr></thead>
             <tbody>
               ${files
                 .map(
                   (f) => `<tr>
                     <td><code>${escapeHtml(f.file_id)}</code><br/><small>${escapeHtml(f.filename)}</small></td>
                     <td>${escapeHtml(f.mime_type)}</td>
                     <td>${f.size_bytes} B</td>
                     <td><span class="pill">${escapeHtml(f.status)}</span></td>
                     <td>${new Date(f.expires_at).toISOString()}</td>
                     <td>${f.status === "DELETED" || f.status === "EXPIRED" ? "—" : `<button class="danger" onclick="deleteFile('${escapeHtml(f.file_id)}')">Delete</button>`}</td>
                   </tr>`,
                 )
                 .join("")}
             </tbody>
           </table>
         </div>

         <div class="card" style="margin-bottom:1rem;">
           <h2>Dead-Letter Deliveries (${deadLetters.length})</h2>
           <table>
             <thead><tr><th>Delivery</th><th>Recipient</th><th>Message / Task</th><th>Attempts</th><th>Action</th></tr></thead>
             <tbody>
               ${deadLetters
                 .map(
                   (d) => `<tr>
                     <td><code>${escapeHtml(d.delivery_id)}</code></td>
                     <td><code>${escapeHtml(d.recipient_agent_id)}</code></td>
                     <td><code>${escapeHtml(d.task_id ?? d.message_id)}</code></td>
                     <td>${d.attempt_count}</td>
                     <td><button onclick="retryDelivery('${escapeHtml(d.delivery_id)}')">Retry Delivery</button></td>
                   </tr>`,
                 )
                 .join("")}
             </tbody>
           </table>
         </div>

         <div class="card" style="margin-bottom:1rem;">
           <h2>Sessions (${sessions.length}) &amp; Audit Events (${audits.length})</h2>
           <table>
             <thead><tr><th>Time</th><th>Actor</th><th>Event</th><th>Outcome</th></tr></thead>
             <tbody>
               ${audits
                 .map(
                   (ev) => `<tr>
                     <td>${new Date(ev.created_at).toISOString()}</td>
                     <td><code>${escapeHtml(ev.actor_id ?? ev.actor_type)}</code></td>
                     <td><code>${escapeHtml(ev.event_type)}</code></td>
                     <td>${escapeHtml(ev.outcome)}</td>
                   </tr>`,
                 )
                 .join("")}
             </tbody>
           </table>
         </div>`
  }

  <script>
    const WS_ID = ${JSON.stringify(activeWs?.workspace_id ?? "")};
    async function register() {
      const r = await fetch("/api/v1/auth/register", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          display_name: document.getElementById("regName").value,
          email: document.getElementById("regEmail").value,
          password: document.getElementById("regPass").value,
          workspace_name: document.getElementById("regWs").value || undefined,
        }),
      });
      if (r.ok) location.reload();
      else {
        const err = document.getElementById("authErr");
        err.style.display = "block";
        err.textContent = await r.text();
      }
    }
    async function login() {
      const r = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email: document.getElementById("logEmail").value,
          password: document.getElementById("logPass").value,
        }),
      });
      if (r.ok) location.reload();
      else {
        const err = document.getElementById("authErr");
        err.style.display = "block";
        err.textContent = await r.text();
      }
    }
    async function logout() {
      await fetch("/api/v1/auth/logout", { method: "POST" });
      location.reload();
    }
    async function createWs() {
      const r = await fetch("/api/v1/workspaces", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name: document.getElementById("newWsName").value }),
      });
      if (r.ok) {
        const data = await r.json();
        location.href = "/?ws=" + encodeURIComponent(data.workspace.workspace_id);
      }
    }
    async function registerAgent() {
      const r = await fetch("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/agents", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          host_type: document.getElementById("hostType").value,
          display_name: document.getElementById("agentName").value,
        }),
      });
      const out = document.getElementById("agentOut");
      out.style.display = "block";
      out.textContent = JSON.stringify(await r.json(), null, 2);
    }
    async function revokeCred(id) {
      await fetch("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/credentials/" + encodeURIComponent(id) + "/revoke", {
        method: "POST",
      });
      location.reload();
    }
    async function decideApproval(id, decision) {
      await fetch("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/approvals/" + encodeURIComponent(id) + "/decide", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ decision }),
      });
      location.reload();
    }
    async function cancelTask(id) {
      await fetch("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/tasks/" + encodeURIComponent(id) + "/cancel", {
        method: "POST",
      });
      location.reload();
    }
    async function resolveUnknown(id, action) {
      await fetch("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/tasks/" + encodeURIComponent(id) + "/resolve-unknown", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ action, note: "Resolved via control console" }),
      });
      location.reload();
    }
    async function deleteFile(id) {
      await fetch("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/files/" + encodeURIComponent(id), {
        method: "DELETE",
      });
      location.reload();
    }
    async function retryDelivery(id) {
      await fetch("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/deliveries/" + encodeURIComponent(id) + "/retry", {
        method: "POST",
      });
      location.reload();
    }
  </script>
</body>
</html>`;
    return c.html(html);
  });

  return ui;
}
