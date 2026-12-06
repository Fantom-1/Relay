import { Hono } from "hono";
import { D1RelayStore } from "../adapters/d1/store";
import { getOptionalBlobStore } from "../adapters/r2/blob";
import { parseNotificationConfig } from "../core/incidents";
import {
  getWorkspaceQuotaLimits,
  getWorkspaceUsageSummary,
  PLATFORM_HARD_STORAGE_CEILINGS,
} from "../core/quotas";
import { probeDependencies } from "../core/reliability";
import { listUserWorkspaces } from "../core/workspaces";
import {
  escapeHtml,
  parseCookies,
  RelayEnv,
  resolveGlobalMaxStorageBytes,
  SESSION_COOKIE_NAME,
} from "../env";
import { sha256Hex } from "../lib/crypto";
import { renderControlCentreScript } from "./client-script";

const TABS: ReadonlyArray<{ id: string; label: string }> = [
  { id: "overview", label: "Overview" },
  { id: "agents", label: "Integrations & Agents" },
  { id: "sessions", label: "Sessions" },
  { id: "tasks", label: "Task Monitor" },
  { id: "deliveries", label: "Message Delivery" },
  { id: "files", label: "Files & Storage" },
  { id: "health", label: "System Health" },
  { id: "usage", label: "Usage & Quotas" },
  { id: "incidents", label: "Alerts & Incidents" },
  { id: "settings", label: "Audit & Settings" },
];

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

    const url = new URL(c.req.url);
    const origin = `${url.protocol}//${url.host}`;

    let initialState: Record<string, unknown> | null = null;
    let initialFiles: Array<{ filename: string; file_id: string }> = [];

    if (activeWs) {
      const probes = await probeDependencies(store, getOptionalBlobStore(c.env), false);
      const limits = await getWorkspaceQuotaLimits(store, activeWs.workspace_id);
      const [
        profiles,
        agents,
        credentials,
        sessions,
        tasks,
        approvals,
        deliveries,
        files,
        wsAlerts,
        globalAlerts,
        wsIncidents,
        globalIncidents,
        notifications,
        usage,
        audits,
        healthHistory,
      ] = await Promise.all([
        store.listConnectionProfiles(),
        store.listAgentsInWorkspace(activeWs.workspace_id),
        store.listAgentCredentials(activeWs.workspace_id),
        store.listSessionsInWorkspace(activeWs.workspace_id),
        store.listTasksInWorkspace(activeWs.workspace_id, { limit: 50 }),
        store.listApprovalsInWorkspace(activeWs.workspace_id),
        store.listDeliveriesInWorkspace(activeWs.workspace_id),
        store.listFilesInWorkspace(activeWs.workspace_id, 50),
        store.listAlerts(activeWs.workspace_id, true),
        store.listAlerts(null, true),
        store.listIncidents(activeWs.workspace_id, true),
        store.listIncidents(null, true),
        store.listNotifications(activeWs.workspace_id, 30),
        getWorkspaceUsageSummary(
          store,
          activeWs.workspace_id,
          limits,
          resolveGlobalMaxStorageBytes(c.env, PLATFORM_HARD_STORAGE_CEILINGS.globalMaxStorageBytes),
        ),
        store.listAuditEvents(activeWs.workspace_id, 50),
        store.getLatestHealthChecks(),
      ]);

      initialFiles = files.map((f) => ({ filename: f.filename, file_id: f.file_id }));
      const alertMap = new Map(globalAlerts.map((a) => [a.alert_id, a]));
      for (const a of wsAlerts) alertMap.set(a.alert_id, a);
      const incMap = new Map(globalIncidents.map((i) => [i.incident_id, i]));
      for (const i of wsIncidents) incMap.set(i.incident_id, i);

      const now = Date.now();
      const pending = deliveries.filter((d) => d.delivery_state === "QUEUED" || d.delivery_state === "DELIVERED");
      initialState = {
        observed_at: probes.observedAt,
        stale_after_ms: 60_000,
        service_version: "0.4.0",
        mcp_endpoint: `${origin}/mcp`,
        oauth_metadata_url: `${origin}/.well-known/oauth-protected-resource`,
        workspace: activeWs,
        health: {
          status: probes.dbOk && probes.r2Ok && probes.monitoring.fresh ? "ready" : "degraded",
          probes,
          history: healthHistory,
        },
        profiles,
        agents,
        credentials,
        sessions,
        tasks,
        approvals,
        deliveries,
        delivery_stats: {
          queued: deliveries.filter((d) => d.delivery_state === "QUEUED").length,
          delivered_unacked: deliveries.filter((d) => d.delivery_state === "DELIVERED").length,
          acknowledged: deliveries.filter((d) => d.delivery_state === "ACKNOWLEDGED").length,
          dead_letter: deliveries.filter((d) => d.delivery_state === "DEAD_LETTER").length,
          oldest_pending_age_ms: pending.length > 0 ? Math.max(...pending.map((d) => Math.max(0, now - d.created_at))) : 0,
        },
        files,
        usage,
        limits,
        alerts: Array.from(alertMap.values()).sort((a, b) => b.last_observed_at - a.last_observed_at),
        incidents: Array.from(incMap.values()).sort((a, b) => b.updated_at - a.updated_at),
        notifications,
        notification_config: parseNotificationConfig(activeWs.notification_config_json),
        audits,
      };
    }

    const safeInitialJson = JSON.stringify(initialState).replaceAll("<", "\\u003c");
    const safeWsJson = JSON.stringify(activeWs?.workspace_id ?? "").replaceAll("<", "\\u003c");

    const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Relay — Operational Control Centre</title>
  <style>
    :root { color-scheme: light; }
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 1200px; margin: 1.25rem auto; padding: 0 1rem; color: #0f172a; background: #f8fafc; line-height: 1.45; }
    header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 1rem; margin-bottom: 1rem; }
    .row { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 1rem; margin: 1rem 0; }
    .grid-cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: .85rem; margin-bottom: 1rem; }
    .card, .metric-card { background: #fff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 1rem; margin-bottom: 1rem; }
    .metric-card { margin-bottom: 0; }
    .big { font-size: 1.35rem; font-weight: 700; margin: .25rem 0; }
    .muted { font-size: .82rem; color: #475569; }
    input, select, button, .btn-link { padding: .48rem .7rem; border: 1px solid #94a3b8; border-radius: 6px; font-size: .86rem; }
    button, .btn-link { background: #0f172a; color: #fff; border: 0; cursor: pointer; font-weight: 600; text-decoration: none; display: inline-block; }
    button.danger { background: #b91c1c; }
    button:focus-visible, input:focus-visible, select:focus-visible, a:focus-visible { outline: 3px solid #2563eb; outline-offset: 2px; }
    .tablist { display: flex; flex-wrap: wrap; gap: .4rem; margin: .75rem 0 1rem; border-bottom: 2px solid #cbd5e1; padding-bottom: .5rem; }
    .tablist button[role="tab"] { background: #e2e8f0; color: #0f172a; }
    .tablist button[aria-selected="true"] { background: #0f172a; color: #fff; }
    .inline-form { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; }
    .stack-form { display: grid; gap: .6rem; }
    .checkbox-grid { display: flex; flex-wrap: wrap; gap: .75rem; }
    .pill { display: inline-block; padding: .15rem .5rem; border-radius: 999px; font-size: .74rem; font-weight: 700; background: #e2e8f0; color: #0f172a; }
    .pill-ok { background: #dcfce7; color: #166534; }
    .pill-warn { background: #fef3c7; color: #92400e; }
    .pill-danger { background: #fee2e2; color: #991b1b; }
    .pill-neutral { background: #e2e8f0; color: #1e293b; }
    .stale-banner { background: #fee2e2; border: 2px solid #dc2626; color: #7f1d1d; padding: .75rem 1rem; border-radius: 8px; margin-bottom: 1rem; }
    .is-stale .card, .is-stale .metric-card { opacity: .82; border-color: #f87171; }
    .bar-wrap { width: 90px; height: 8px; background: #e2e8f0; border-radius: 999px; display: inline-block; vertical-align: middle; overflow: hidden; }
    .bar { height: 100%; }
    .bar-ok { background: #16a34a; }
    .bar-warn { background: #d97706; }
    .bar-danger { background: #dc2626; }
    pre, code { background: #0f172a; color: #e2e8f0; padding: .18rem .4rem; border-radius: 5px; font-size: .8rem; overflow-x: auto; }
    pre { padding: .75rem; }
    table { width: 100%; border-collapse: collapse; font-size: .84rem; }
    th, td { text-align: left; padding: .48rem; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    .detail-box { margin-top: .75rem; padding-top: .75rem; border-top: 1px dashed #cbd5e1; }
    .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0,0,0,0); }

    * { box-sizing: border-box; }
    body { margin:0; max-width:none; padding:0; background:#fff; color:#272724; font-family:Inter,system-ui,sans-serif; }
    .space-shell { min-height:100vh; display:grid; grid-template-columns:218px minmax(0,1fr); }
    .space-rail { background:#f7f7f5; padding:28px 14px; }
    .space-brand { display:block; padding:0 12px; font-size:1.45rem; font-weight:700; letter-spacing:-.055em; color:inherit; text-decoration:none; }
    .space-brand::before { content:""; display:inline-block; width:.85em; height:.85em; border:4px double currentColor; border-radius:35%; margin-right:9px; vertical-align:-1px; }
    .tablist { flex-direction:column; align-items:stretch; gap:3px; margin:32px 0 0; padding:0; border:0; }
    .tablist button[role=tab] { padding:10px 12px; background:transparent; color:#494943; text-align:left; border-radius:9px; font-weight:500; }
    .tablist button[aria-selected=true], .tablist button:hover { background:#e9e9e5; color:#1d1d1a; }
    .space-page { width:100%; max-width:1320px; min-width:0; margin-inline:auto; padding:24px clamp(16px,4vw,64px) 64px; }
    header { min-height:42px; margin-bottom:30px; }
    .space-page h1 { font-size:clamp(2rem,4vw,3.4rem); line-height:1.1; letter-spacing:-.055em; margin:.4em 0 .65em; }
    h2 { font-size:1.18rem; letter-spacing:-.03em; }
    .card, .metric-card { border-color:#e4e4df; border-radius:16px; box-shadow:none; overflow:auto; }
    .row { grid-template-columns:repeat(auto-fit,minmax(min(100%,270px),1fr)); }
    button,.btn-link { background:#252522; border-radius:9px; }
    input,select { max-width:100%; border-color:#d3d3cd; border-radius:9px; background:white; color:inherit; }
    .space-actions { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:12px; margin:0 0 32px; }
    .space-action { display:grid; align-content:space-between; gap:20px; text-align:left; padding:18px; border:1px solid #e4e4df; border-radius:16px; background:#fff; color:#242421; font-size:1rem; }
    .space-action:hover { background:#f8f8f6; border-color:#b6b6ad; }
    .space-icon { display:grid; place-items:center; width:38px; height:38px; border-radius:12px; font-size:1.35rem; background:#e2eded; }
    .space-action:nth-child(2) .space-icon { background:#efe9f5; }
    .space-action:nth-child(3) .space-icon { background:#f4ebdc; }
    .space-suggested { display:none; }
    #controlMain:has(#panel-overview:not([hidden])) .space-suggested { display:block; }
    .space-tools summary { cursor:pointer; color:#595954; }
    .space-tools[open] .inline-form { margin-top:8px; }
    @media(max-width:760px) {
      .space-shell { display:block; }
      .space-rail { padding:14px; }
      .tablist { flex-direction:row; flex-wrap:nowrap; overflow-x:auto; margin:12px 0 0; }
      .tablist button { white-space:nowrap; flex:none; }
      .space-page { padding-top:16px; }
      header { margin-bottom:18px; }
    }
    @media(max-width:540px) {
      .space-actions { grid-template-columns:1fr; gap:8px; }
      .space-action { display:flex; align-items:center; justify-content:flex-start; gap:12px; padding:10px 14px; }
    }
  </style>
</head>
<body>
<div class="space-shell">
  <aside class="space-rail"><a class="space-brand" href="/">Relay</a>
    ${human ? `<nav class="tablist" role="tablist" aria-label="Control Centre Sections">
           ${TABS.map(
             (t, idx) =>
               `<button role="tab" id="tab-${t.id}" data-tab="${t.id}" aria-controls="panel-${t.id}" aria-selected="${idx === 0 ? "true" : "false"}" tabindex="${idx === 0 ? "0" : "-1"}" onclick="switchTab('${t.id}')">${escapeHtml(t.label)}</button>`,
           ).join("")}
         </nav>` : ""}
  </aside>
  <div class="space-page">
  <header>
    <div>
      <details class="space-tools"><summary>Connection details</summary><p>Remote MCP endpoint <code>${escapeHtml(origin)}/mcp</code></p><p>OAuth discovery <code>/.well-known/oauth-protected-resource</code></p></details>
    </div>
    ${
      human
        ? `<div class="inline-form">
             <span id="liveStatusBadge" class="pill pill-neutral" aria-live="polite">CONNECTING</span>
             <button onclick="refreshOverview()">Refresh</button>
             <button onclick="logout()">Sign Out (${escapeHtml(human.email)})</button>
           </div>`
        : ""
    }
  </header>

  ${
    !human
      ? `<main><h1>Welcome to Relay</h1>
           <div class="row">
             <section class="card" aria-labelledby="regHeading">
               <h2 id="regHeading">Create Account</h2>
               <form class="stack-form" onsubmit="event.preventDefault(); register()">
                 <input id="regName" autocomplete="name" placeholder="Display Name" aria-label="Display Name" />
                 <input id="regEmail" autocomplete="email" required type="email" placeholder="Email" aria-label="Email" />
                 <input id="regPass" autocomplete="new-password" minlength="8" required type="password" placeholder="Password (min 8 chars)" aria-label="Password" />
                 <input id="regWs" placeholder="Workspace Name (optional)" aria-label="Workspace Name" />
                 <button type="submit">Register</button>
               </form>
             </section>
             <section class="card" aria-labelledby="loginHeading">
               <h2 id="loginHeading">Sign In</h2>
               <form class="stack-form" onsubmit="event.preventDefault(); login()">
                 <input id="logEmail" autocomplete="username" required type="email" placeholder="Email" aria-label="Login Email" />
                 <input id="logPass" autocomplete="current-password" required type="password" placeholder="Password" aria-label="Login Password" />
                 <button type="submit">Sign In</button>
               </form>
             </section>
           </div>
           <pre id="authErr" style="display:none;" role="alert"></pre>
         </main>`
      : `<section class="card" aria-label="Workspace Switcher">
           <div class="inline-form" style="justify-content:space-between;">
             <div class="inline-form">
               <label for="wsSelect"><strong>Workspace</strong></label>
               <select id="wsSelect" onchange="location.href='/?ws='+encodeURIComponent(this.value)">
                 ${workspaces.map((w) => `<option value="${escapeHtml(w.workspace_id)}" ${w.workspace_id === activeWs?.workspace_id ? "selected" : ""}>${escapeHtml(w.name)} (${escapeHtml(w.role)})</option>`).join("")}
               </select>
             </div>
             <div class="inline-form">
               <input id="newWsName" placeholder="New workspace name" aria-label="New workspace name" />
               <button onclick="createWs()">Create Workspace</button>
             </div>
           </div>
         </section>

         <div id="staleBanner" class="stale-banner" role="alert" hidden></div>

         

         <main id="controlMain">
           <div class="space-suggested">
             <h1>${escapeHtml(activeWs?.name ?? "Workspace")}</h1>
             <h2>Suggested</h2>
             <div class="space-actions">
               ${[["agents","⌁","Connect an agent"],["sessions","◎","Open sessions"],["tasks","✓","Track tasks"]].map(([id,icon,label]) => `<button class="space-action" onclick="document.getElementById('tab-${id}').click();document.getElementById('tab-${id}').focus()"><span class="space-icon" aria-hidden="true">${icon}</span>${label}</button>`).join("")}
             </div>
             <h2>Workspace activity</h2>
           </div>
           <section role="tabpanel" id="panel-overview" data-panel="overview" aria-labelledby="tab-overview"><h2>Overview</h2></section>
           <section role="tabpanel" id="panel-agents" data-panel="agents" aria-labelledby="tab-agents" hidden><h2>Integrations &amp; Agents</h2></section>
           <section role="tabpanel" id="panel-sessions" data-panel="sessions" aria-labelledby="tab-sessions" hidden><h2>Sessions</h2></section>
           <section role="tabpanel" id="panel-tasks" data-panel="tasks" aria-labelledby="tab-tasks" hidden><h2>Task Monitor</h2></section>
           <section role="tabpanel" id="panel-deliveries" data-panel="deliveries" aria-labelledby="tab-deliveries" hidden><h2>Message Delivery</h2></section>
           <section role="tabpanel" id="panel-files" data-panel="files" aria-labelledby="tab-files" hidden><h2>Workspace Files (${initialFiles.length})</h2><ul>${initialFiles.map((f) => `<li>${escapeHtml(f.filename)}</li>`).join("")}</ul></section>
           <section role="tabpanel" id="panel-health" data-panel="health" aria-labelledby="tab-health" hidden><h2>System Health</h2></section>
           <section role="tabpanel" id="panel-usage" data-panel="usage" aria-labelledby="tab-usage" hidden><h2>Usage &amp; Quotas</h2></section>
           <section role="tabpanel" id="panel-incidents" data-panel="incidents" aria-labelledby="tab-incidents" hidden><h2>Alerts &amp; Incidents</h2></section>
           <section role="tabpanel" id="panel-settings" data-panel="settings" aria-labelledby="tab-settings" hidden><h2>Audit &amp; Settings</h2></section>
         </main>`
  }

  </div>
</div>
  <script>${renderControlCentreScript(safeInitialJson, safeWsJson)}</script>
</body>
</html>`;

    return c.html(html);
  });

  return ui;
}
