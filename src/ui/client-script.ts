export function renderControlCentreScript(initialStateJson: string, activeWsIdJson: string): string {
  return `
    const WS_ID = ${activeWsIdJson};
    let state = ${initialStateJson};
    let activeTab = "overview";
    let taskStateFilter = "ALL";
    let lastEventId = 0;
    let liveEvents = [];
    let wsMode = "CONNECTING"; // LIVE | POLLING_FALLBACK | STALE
    let wsSocket = null;
    let wsBackoffMs = 2000;
    let lastOverviewAt = Date.now();
    let refreshPending = false;
    let selectedTaskDetail = null;
    let selectedIncidentDetail = null;

    function esc(v) {
      return String(v ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#39;");
    }

    function fmtTime(msOrIso) {
      if (!msOrIso) return "—";
      const d = new Date(msOrIso);
      return Number.isNaN(d.getTime()) ? "—" : d.toISOString();
    }

    function fmtAge(ms) {
      if (ms === null || ms === undefined) return "—";
      const sec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
      if (sec < 60) return sec + "s ago";
      if (sec < 3600) return Math.floor(sec / 60) + "m ago";
      return Math.floor(sec / 3600) + "h ago";
    }

    function fmtDuration(ms) {
      if (!ms || ms <= 0) return "0s";
      const sec = Math.floor(ms / 1000);
      if (sec < 60) return sec + "s";
      if (sec < 3600) return Math.floor(sec / 60) + "m " + (sec % 60) + "s";
      return Math.floor(sec / 3600) + "h " + Math.floor((sec % 3600) / 60) + "m";
    }

    function badge(text, tone = "neutral") {
      return '<span class="pill pill-' + esc(tone) + '">' + esc(text) + "</span>";
    }

    function severityTone(sev) {
      if (sev === "CRITICAL" || sev === "ERROR" || sev === "DOWN" || sev === "FAILED" || sev === "DEAD_LETTER" || sev === "TIMED_OUT") return "danger";
      if (sev === "WARNING" || sev === "STALE" || sev === "UNKNOWN" || sev === "DEGRADED" || sev === "POLLING_FALLBACK") return "warn";
      if (sev === "OK" || sev === "ready" || sev === "AVAILABLE" || sev === "COMPLETED" || sev === "READY" || sev === "RESOLVED" || sev === "LIVE") return "ok";
      return "neutral";
    }

    function switchTab(tabId) {
      activeTab = tabId;
      document.querySelectorAll('[role="tab"]').forEach((el) => {
        const selected = el.getAttribute("data-tab") === tabId;
        el.setAttribute("aria-selected", selected ? "true" : "false");
        el.tabIndex = selected ? 0 : -1;
      });
      document.querySelectorAll('[role="tabpanel"]').forEach((el) => {
        el.hidden = el.getAttribute("data-panel") !== tabId;
      });
    }

    document.addEventListener("keydown", (ev) => {
      if (ev.target && ev.target.getAttribute && ev.target.getAttribute("role") === "tab") {
        const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
        const idx = tabs.indexOf(ev.target);
        if (idx === -1) return;
        let next = -1;
        if (ev.key === "ArrowRight") next = (idx + 1) % tabs.length;
        if (ev.key === "ArrowLeft") next = (idx - 1 + tabs.length) % tabs.length;
        if (next >= 0) {
          ev.preventDefault();
          tabs[next].focus();
          switchTab(tabs[next].getAttribute("data-tab"));
        }
      }
    });

    function updateFreshnessBanner() {
      if (!state) return;
      const obsMs = Date.parse(state.observed_at || "");
      const ageMs = Number.isFinite(obsMs) ? Date.now() - obsMs : 999999;
      const staleLimit = state.stale_after_ms || 60000;
      const cronFresh = state.health?.probes?.monitoring?.fresh !== false;
      const isStale = ageMs > staleLimit || !cronFresh;
      const displayMode = isStale ? "STALE" : wsMode === "LIVE" ? "LIVE" : "POLLING_FALLBACK";

      const statusEl = document.getElementById("liveStatusBadge");
      if (statusEl) {
        statusEl.className = "pill pill-" + severityTone(displayMode);
        statusEl.textContent = displayMode + " · Checked " + fmtAge(obsMs);
      }

      const bannerEl = document.getElementById("staleBanner");
      const mainEl = document.getElementById("controlMain");
      if (bannerEl && mainEl) {
        if (isStale) {
          bannerEl.hidden = false;
          bannerEl.innerHTML =
            "<strong>Telemetry Warning (" + esc(displayMode) + "):</strong> " +
            (!cronFresh
              ? "Scheduled Cron health pipeline exceeded 5m freshness threshold. Background monitoring may be degraded. "
              : "Dashboard has not received confirmed updates within " + Math.round(staleLimit / 1000) + "s. ") +
            "Last observed: <code>" + esc(state.observed_at) + "</code>. Telemetry below is marked STALE.";
          mainEl.classList.add("is-stale");
        } else {
          bannerEl.hidden = true;
          mainEl.classList.remove("is-stale");
        }
      }
    }

    async function apiJson(url, opts = {}) {
      const r = await fetch(url, opts);
      if (r.status === 401) {
        location.reload();
        return null;
      }
      const data = await r.json().catch(() => ({}));
      if (!r.ok) {
        alert((data && data.error && data.error.message) || ("Request failed: HTTP " + r.status));
        return null;
      }
      return data;
    }

    async function refreshOverview() {
      if (!WS_ID || refreshPending) return;
      refreshPending = true;
      try {
        const res = await fetch("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/overview");
        if (res.ok) {
          state = await res.json();
          lastOverviewAt = Date.now();
          renderAllPanels();
        }
      } finally {
        refreshPending = false;
        updateFreshnessBanner();
      }
    }

    async function pollLiveEvents() {
      if (!WS_ID) return;
      try {
        const res = await fetch("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/live?since_id=" + lastEventId);
        if (res.ok) {
          const data = await res.json();
          if (Array.isArray(data.events) && data.events.length > 0) {
            for (const ev of data.events) {
              if (ev.event_id > lastEventId) lastEventId = ev.event_id;
              liveEvents.unshift(ev);
            }
            liveEvents = liveEvents.slice(0, 30);
          }
        }
      } catch {
        // Keep current mode; staleness check handles timeout warning
      }
    }

    function connectLiveSocket() {
      if (!WS_ID) return;
      try {
        const proto = location.protocol === "https:" ? "wss:" : "ws:";
        const wsUrl = proto + "//" + location.host + "/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/live?since_id=" + lastEventId;
        wsSocket = new WebSocket(wsUrl);
        wsSocket.onopen = () => {
          wsMode = "LIVE";
          wsBackoffMs = 2000;
          updateFreshnessBanner();
        };
        wsSocket.onmessage = (ev) => {
          try {
            const parsed = JSON.parse(ev.data);
            if (parsed.event_id && parsed.event_id > lastEventId) lastEventId = parsed.event_id;
            liveEvents.unshift(parsed);
            liveEvents = liveEvents.slice(0, 30);
            if (!document.hidden) refreshOverview();
          } catch {
            // ignore malformed frame
          }
        };
        wsSocket.onclose = () => {
          wsMode = "POLLING_FALLBACK";
          updateFreshnessBanner();
          setTimeout(connectLiveSocket, wsBackoffMs);
          wsBackoffMs = Math.min(wsBackoffMs * 2, 30000);
        };
        wsSocket.onerror = () => {
          wsMode = "POLLING_FALLBACK";
          updateFreshnessBanner();
        };
      } catch {
        wsMode = "POLLING_FALLBACK";
        updateFreshnessBanner();
      }
    }

    function renderAllPanels() {
      if (!state) return;
      updateFreshnessBanner();

      // 1. Overview
      const openIncidents = state.incidents.filter((i) => i.state !== "RESOLVED" && i.state !== "CLOSED");
      const activeAlerts = state.alerts.filter((a) => a.status === "ACTIVE");
      const onlineAgents = state.agents.filter((a) => a.status === "AVAILABLE" || a.status === "BUSY");
      const activeSess = state.sessions.filter((s) => s.status === "ACTIVE");
      const taskCounts = {};
      for (const t of state.tasks) taskCounts[t.state] = (taskCounts[t.state] || 0) + 1;

      const ovEl = document.getElementById("panel-overview");
      if (ovEl) {
        ovEl.innerHTML =
          '<div class="grid-cards">' +
            '<div class="metric-card"><div class="muted">Service Health</div><div class="big">' + badge(state.health.status.toUpperCase(), severityTone(state.health.status)) + '</div><div class="muted">v' + esc(state.service_version) + ' · Observed ' + esc(fmtAge(Date.parse(state.observed_at))) + '</div></div>' +
            '<div class="metric-card"><div class="muted">Active Incidents / Alerts</div><div class="big">' + openIncidents.length + ' / ' + activeAlerts.length + '</div><div class="muted">Unread notices: ' + state.notifications.filter((n) => n.status !== "READ").length + '</div></div>' +
            '<div class="metric-card"><div class="muted">Agents (Active / Total)</div><div class="big">' + onlineAgents.length + ' / ' + state.agents.length + '</div><div class="muted">Sessions: ' + activeSess.length + ' active</div></div>' +
            '<div class="metric-card"><div class="muted">Delivery Backlog</div><div class="big">' + (state.delivery_stats.queued + state.delivery_stats.delivered_unacked) + ' pending</div><div class="muted">Oldest: ' + esc(fmtDuration(state.delivery_stats.oldest_pending_age_ms)) + ' · DLQ: ' + state.delivery_stats.dead_letter + '</div></div>' +
          '</div>' +
          '<div class="card"><h3>Tasks by State</h3><div class="pill-row">' +
            (Object.keys(taskCounts).length === 0 ? '<span class="muted">No tasks yet.</span>' : Object.entries(taskCounts).map(([st, cnt]) => badge(st + ": " + cnt, severityTone(st))).join(" ")) +
          '</div></div>' +
          '<div class="card"><h3>Live Event Stream (cursor: ' + lastEventId + ')</h3>' +
            (liveEvents.length === 0 ? '<p class="muted">Listening for live WorkspaceCoordinatorDO events...</p>' :
            '<table><thead><tr><th>ID</th><th>Event</th><th>Time</th><th>Detail</th></tr></thead><tbody>' +
            liveEvents.slice(0, 12).map((ev) => '<tr><td>' + ev.event_id + '</td><td><code>' + esc(ev.event_type) + '</code></td><td>' + esc(fmtTime(ev.created_at)) + '</td><td><code>' + esc(JSON.stringify(ev.payload)) + '</code></td></tr>').join("") +
            '</tbody></table>') +
          '</div>';
      }

      // 2. Agents & Hosts
      const agEl = document.getElementById("panel-agents");
      if (agEl) {
        agEl.innerHTML =
          '<div class="card"><h3>Register Agent &amp; Copy Connection Config</h3>' +
            '<div class="inline-form">' +
              '<select id="hostType" aria-label="Agent Host Platform">' +
                state.profiles.map((p) => '<option value="' + esc(p.host_type) + '">' + esc(p.display_name) + ' (' + esc(p.auth_mode) + ')</option>').join("") +
              '</select>' +
              '<input id="agentName" value="Agent Instance" placeholder="Display Name" aria-label="Agent Display Name" />' +
              '<button onclick="registerAgent()">Register Agent</button>' +
            '</div><pre id="agentOut" style="display:none;margin-top:.75rem;"></pre>' +
            '<p class="muted" style="margin-top:.5rem;">MCP Endpoint: <code>' + esc(state.mcp_endpoint) + '</code> · OAuth 2.1 Discovery: <code>' + esc(state.oauth_metadata_url) + '</code></p>' +
          '</div>' +
          '<div class="card"><h3>Connected Agents (' + state.agents.length + ')</h3><table>' +
            '<thead><tr><th>Agent</th><th>Host / Mode</th><th>Status</th><th>Last Heartbeat</th><th>Last Tool / Seen</th><th>Inbox Check</th><th>Last Ack</th><th>Disconnects</th></tr></thead><tbody>' +
            state.agents.map((a) =>
              '<tr><td><code>' + esc(a.agent_id) + '</code><br/><small>' + esc(a.display_name) + '</small></td>' +
              '<td>' + esc(a.host_type) + ' (' + esc(a.execution_mode) + ')</td>' +
              '<td>' + badge(a.status, severityTone(a.status)) + '</td>' +
              '<td>' + esc(fmtAge(a.last_heartbeat_at)) + '</td>' +
              '<td>' + esc(fmtAge(a.last_seen_at)) + '</td>' +
              '<td>' + esc(fmtAge(a.last_inbox_check_at)) + '</td>' +
              '<td>' + esc(fmtAge(a.last_ack_at)) + '</td>' +
              '<td>' + (a.disconnect_count_24h || 0) + '</td></tr>'
            ).join("") +
          '</tbody></table></div>' +
          '<div class="card"><h3>Agent Credentials (' + state.credentials.length + ')</h3><table>' +
            '<thead><tr><th>Credential</th><th>Agent</th><th>Kind</th><th>Status</th><th>Action</th></tr></thead><tbody>' +
            state.credentials.map((cr) =>
              '<tr><td><code>' + esc(cr.credential_id) + '</code></td><td><code>' + esc(cr.agent_id) + '</code></td><td>' + esc(cr.auth_kind) + '</td>' +
              '<td>' + (cr.revoked_at ? badge("REVOKED", "danger") : badge("ACTIVE", "ok")) + '</td>' +
              '<td>' + (cr.revoked_at ? "—" : '<button class="danger" onclick="revokeCred(\\'' + esc(cr.credential_id) + '\\')">Revoke</button>') + '</td></tr>'
            ).join("") +
          '</tbody></table></div>';
      }

      // 3. Sessions (Includes UI Session Creation per Section 6.1)
      const sessEl = document.getElementById("panel-sessions");
      if (sessEl) {
        const activeAgents = state.agents.filter((a) => a.revoked_at === null);
        sessEl.innerHTML =
          '<div class="card"><h3>Create Collaboration Session</h3>' +
            '<div class="stack-form">' +
              '<input id="newSessTitle" placeholder="Session title (e.g. Research to Coder)" aria-label="Session title" />' +
              '<select id="newSessKind" aria-label="Session kind"><option value="group">Group Session</option><option value="direct">Direct 1:1</option></select>' +
              '<div class="checkbox-grid" role="group" aria-label="Select participant agents">' +
                activeAgents.map((a) => '<label><input type="checkbox" class="sessParticipant" value="' + esc(a.agent_id) + '" /> <code>' + esc(a.agent_id) + '</code> (' + esc(a.host_type) + ')</label>').join("") +
              '</div>' +
              '<button onclick="createSessionUi()">Create Session</button>' +
            '</div>' +
          '</div>' +
          '<div class="card"><h3>Sessions (' + state.sessions.length + ')</h3><table>' +
            '<thead><tr><th>Session</th><th>Title</th><th>Kind</th><th>Status</th><th>Next Seq</th><th>Expires</th><th>Action</th></tr></thead><tbody>' +
            state.sessions.map((s) =>
              '<tr><td><code>' + esc(s.session_id) + '</code></td><td>' + esc(s.title) + '</td><td>' + esc(s.kind) + '</td>' +
              '<td>' + badge(s.status, severityTone(s.status)) + '</td><td>' + s.next_seq + '</td><td>' + esc(fmtTime(s.expires_at)) + '</td>' +
              '<td>' + (s.status === "ACTIVE" ? '<button class="danger" onclick="closeSessionUi(\\'' + esc(s.session_id) + '\\')">Close</button>' : "—") + '</td></tr>'
            ).join("") +
          '</tbody></table></div>';
      }

      // 4. Task Monitor + Pending Approvals
      const taskEl = document.getElementById("panel-tasks");
      if (taskEl) {
        const filteredTasks = taskStateFilter === "ALL" ? state.tasks : state.tasks.filter((t) => t.state === taskStateFilter);
        taskEl.innerHTML =
          '<div class="card"><h3>Human Approval Queue (' + state.approvals.filter((a) => a.decision === "PENDING").length + ' pending)</h3><table>' +
            '<thead><tr><th>Approval</th><th>Task</th><th>Requested By</th><th>Decision</th><th>Actions</th></tr></thead><tbody>' +
            state.approvals.map((ap) =>
              '<tr><td><code>' + esc(ap.approval_id) + '</code></td><td><code>' + esc(ap.task_id) + '</code></td><td><code>' + esc(ap.requested_by_agent_id) + '</code></td>' +
              '<td>' + badge(ap.decision, severityTone(ap.decision)) + '</td>' +
              '<td>' + (ap.decision === "PENDING" ? '<button onclick="decideApproval(\\'' + esc(ap.approval_id) + '\\',\\'APPROVED\\')">Approve</button> <button class="danger" onclick="decideApproval(\\'' + esc(ap.approval_id) + '\\',\\'REJECTED\\')">Reject</button>' : "—") + '</td></tr>'
            ).join("") +
          '</tbody></table></div>' +
          '<div class="card"><div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.5rem;">' +
            '<h3>Tasks (' + filteredTasks.length + ')</h3>' +
            '<select aria-label="Filter tasks by state" onchange="taskStateFilter=this.value;renderAllPanels()">' +
              ["ALL","QUEUED","DELIVERED","ACKNOWLEDGED","RUNNING","COMPLETED","FAILED","TIMED_OUT","UNKNOWN","CANCELLED","REJECTED"].map((st) => '<option value="' + st + '"' + (taskStateFilter === st ? " selected" : "") + '>' + st + '</option>').join("") +
            '</select>' +
          '</div><table><thead><tr><th>Task</th><th>From → To</th><th>State</th><th>Progress / Result / Error</th><th>Last Update</th><th>Controls</th></tr></thead><tbody>' +
            filteredTasks.map((t) => {
              let controls = '<button onclick="inspectTask(\\'' + esc(t.task_id) + '\\')">Timeline</button> ';
              if (t.state === "UNKNOWN") {
                controls += '<button onclick="statusProbeTask(\\'' + esc(t.task_id) + '\\')">Probe</button> ' +
                  '<button onclick="resolveUnknown(\\'' + esc(t.task_id) + '\\',\\'CANCELLED\\')">Mark Cancelled</button> ' +
                  '<button class="danger" onclick="cloneUnknownWithWarning(\\'' + esc(t.task_id) + '\\')">Clone New</button>';
              } else if (["QUEUED","DELIVERED","ACKNOWLEDGED","RUNNING","VALIDATED"].includes(t.state)) {
                controls += '<button class="danger" onclick="cancelTask(\\'' + esc(t.task_id) + '\\')">Cancel</button>';
              }
              return '<tr><td><code>' + esc(t.task_id) + '</code></td>' +
                '<td><code>' + esc(t.sender_agent_id) + '</code> → <code>' + esc(t.recipient_agent_id) + '</code></td>' +
                '<td>' + badge(t.state, severityTone(t.state)) + (t.cancel_requested ? ' <small>(cancel req)</small>' : "") + '</td>' +
                '<td>' + esc(t.result || t.error || t.progress_note || t.instruction) + '</td>' +
                '<td>' + esc(fmtAge(t.updated_at)) + '</td><td>' + controls + '</td></tr>';
            }).join("") +
          '</tbody></table>' +
          (selectedTaskDetail ? '<div class="detail-box"><h4>Task Timeline: <code>' + esc(selectedTaskDetail.task.task_id) + '</code></h4><pre>' + esc(JSON.stringify(selectedTaskDetail.events, null, 2)) + '</pre></div>' : "") +
          '</div>';
      }

      // 5. Message Delivery
      const delEl = document.getElementById("panel-deliveries");
      if (delEl) {
        const ds = state.delivery_stats;
        delEl.innerHTML =
          '<div class="grid-cards">' +
            '<div class="metric-card"><div class="muted">Queued</div><div class="big">' + ds.queued + '</div></div>' +
            '<div class="metric-card"><div class="muted">Delivered Unacked</div><div class="big">' + ds.delivered_unacked + '</div></div>' +
            '<div class="metric-card"><div class="muted">Acknowledged</div><div class="big">' + ds.acknowledged + '</div></div>' +
            '<div class="metric-card"><div class="muted">Dead Letter</div><div class="big">' + ds.dead_letter + '</div><div class="muted">Oldest pending: ' + esc(fmtDuration(ds.oldest_pending_age_ms)) + '</div></div>' +
          '</div>' +
          '<div class="card"><h3>Inbox Deliveries (' + state.deliveries.length + ')</h3><table>' +
            '<thead><tr><th>Delivery</th><th>From → To</th><th>Kind / Task</th><th>State</th><th>Attempts</th><th>Created</th><th>Action</th></tr></thead><tbody>' +
            state.deliveries.map((d) =>
              '<tr><td><code>' + esc(d.delivery_id) + '</code></td><td><code>' + esc(d.sender_agent_id) + '</code> → <code>' + esc(d.recipient_agent_id) + '</code></td>' +
              '<td>' + esc(d.kind) + (d.task_id ? ' / <code>' + esc(d.task_id) + '</code>' : "") + '</td>' +
              '<td>' + badge(d.delivery_state, severityTone(d.delivery_state)) + '</td><td>' + d.attempt_count + '</td><td>' + esc(fmtAge(d.created_at)) + '</td>' +
              '<td>' + (d.delivery_state === "DEAD_LETTER" ? '<button onclick="retryDelivery(\\'' + esc(d.delivery_id) + '\\')">Retry Delivery</button>' : "—") + '</td></tr>'
            ).join("") +
          '</tbody></table></div>';
      }

      // 6. Files & Storage
      const fileEl = document.getElementById("panel-files");
      if (fileEl) {
        const readyFiles = state.files.filter((f) => f.status === "READY");
        const bytesUsed = readyFiles.reduce((acc, f) => acc + (f.size_bytes || 0), 0);
        fileEl.innerHTML =
          '<div class="card"><h3>Files &amp; Object Storage (' + readyFiles.length + ' ready · ' + bytesUsed + ' / ' + state.limits.maxStorageBytes + ' B)</h3><table>' +
            '<thead><tr><th>File</th><th>MIME</th><th>Size</th><th>Status</th><th>SHA-256</th><th>Expires</th><th>Action</th></tr></thead><tbody>' +
            state.files.map((f) =>
              '<tr><td><code>' + esc(f.file_id) + '</code><br/><small>' + esc(f.filename) + '</small></td><td>' + esc(f.mime_type) + '</td><td>' + f.size_bytes + ' B</td>' +
              '<td>' + badge(f.status, severityTone(f.status)) + '</td><td><code>' + esc((f.actual_sha256 || f.expected_sha256 || "—").slice(0, 12)) + '</code></td>' +
              '<td>' + esc(fmtTime(f.expires_at)) + '</td>' +
              '<td>' + (f.status === "DELETED" || f.status === "EXPIRED" ? "—" : '<button class="danger" onclick="deleteFile(\\'' + esc(f.file_id) + '\\')">Delete</button>') + '</td></tr>'
            ).join("") +
          '</tbody></table></div>';
      }

      // 7. System Health
      const hlEl = document.getElementById("panel-health");
      if (hlEl) {
        const p = state.health.probes;
        hlEl.innerHTML =
          '<div class="card"><div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.5rem;">' +
            '<h3>Dependency Health Probes &amp; Background Pipeline</h3>' +
            '<div><button onclick="runDiagnostics()">Run Diagnostics</button> <button onclick="reconcileWs()">Reconcile Workspace</button></div>' +
          '</div><table><thead><tr><th>Component</th><th>Status</th><th>Latency / Age</th><th>Source</th><th>Observed</th></tr></thead><tbody>' +
            '<tr><td>Database (D1)</td><td>' + badge(p.dbOk ? "OK" : "DOWN", severityTone(p.dbOk ? "OK" : "DOWN")) + '</td><td>' + p.dbLatencyMs + ' ms</td><td>' + badge("measured", "ok") + '</td><td>' + esc(p.observedAt) + '</td></tr>' +
            '<tr><td>Object Storage (R2)</td><td>' + badge(p.r2Disabled ? "DISABLED" : p.r2Ok ? "OK" : "DOWN", p.r2Disabled ? "neutral" : severityTone(p.r2Ok ? "OK" : "DOWN")) + '</td><td>' + (p.r2Disabled ? "Zero-R2 mode" : p.r2LatencyMs + " ms") + '</td><td>' + badge("measured", "ok") + '</td><td>' + esc(p.observedAt) + '</td></tr>' +
            '<tr><td>Monitoring Pipeline (Cron)</td><td>' + badge(p.monitoring.fresh ? "OK" : "STALE", severityTone(p.monitoring.fresh ? "OK" : "STALE")) + '</td><td>' + (p.monitoring.ageMs !== null ? fmtDuration(p.monitoring.ageMs) + ' old' : 'No run recorded yet') + '</td><td>' + badge("measured", "ok") + '</td><td>' + esc(fmtTime(p.monitoring.lastCheckedAt)) + '</td></tr>' +
            '<tr><td>Workspace Coordinator DO</td><td>' + badge(wsMode, severityTone(wsMode)) + '</td><td>Cursor #' + lastEventId + '</td><td>' + badge("measured", "ok") + '</td><td>' + esc(p.observedAt) + '</td></tr>' +
          '</tbody></table></div>';
      }

      // 8. Usage & Quotas
      const usEl = document.getElementById("panel-usage");
      if (usEl) {
        usEl.innerHTML =
          '<div class="card"><h3>Usage, Forecasting &amp; Quotas</h3>' +
            '<p class="muted">Observed: <code>' + esc(state.usage.observed_at) + '</code> · Daily Reset: <code>' + esc(state.usage.resets_at) + '</code></p><table>' +
            '<thead><tr><th>Metric</th><th>Used / Limit</th><th>%</th><th>Burn Rate / Forecast</th><th>Source</th></tr></thead><tbody>' +
            state.usage.items.map((item) => {
              const pct = item.percent !== null ? item.percent : 0;
              const tone = pct >= 95 ? "danger" : pct >= 70 ? "warn" : "ok";
              const fc = item.burn_rate_per_hour ? item.burn_rate_per_hour + '/hr' + (item.estimated_exhaustion_at ? ' · Est hit ' + fmtTime(item.estimated_exhaustion_at) : ' · Safe before reset') : "—";
              return '<tr><td><code>' + esc(item.metric) + '</code></td><td>' + (item.used ?? "—") + ' / ' + (item.limit ?? "—") + '</td>' +
                '<td>' + (item.percent !== null ? '<div class="bar-wrap"><div class="bar bar-' + tone + '" style="width:' + Math.min(100, pct) + '%"></div></div> ' + pct + '%' : "—") + '</td>' +
                '<td>' + esc(fc) + (item.forecast_source ? ' ' + badge(item.forecast_source, "neutral") : "") + '</td>' +
                '<td>' + badge(item.source, "neutral") + '</td></tr>';
            }).join("") +
          '</tbody></table></div>' +
          '<div class="card"><h3>Adjust Workspace Quotas (Owner)</h3><div class="inline-form">' +
            '<label>Agents <input id="qMaxAgents" type="number" min="1" value="' + state.limits.maxAgents + '" /></label>' +
            '<label>Msg/Day <input id="qMaxMsg" type="number" min="1" value="' + state.limits.maxMessagesPerDay + '" /></label>' +
            '<label>Tasks/Day <input id="qMaxTasks" type="number" min="1" value="' + state.limits.maxTasksPerDay + '" /></label>' +
            '<button onclick="saveQuotasUi()">Save Quotas</button>' +
          '</div></div>';
      }

      // 9. Alerts & Incidents
      const incEl = document.getElementById("panel-incidents");
      if (incEl) {
        incEl.innerHTML =
          '<div class="card"><h3>Notifications (' + state.notifications.length + ')</h3><table>' +
            '<thead><tr><th>Channel</th><th>Severity</th><th>Title</th><th>Status / Error</th><th>Time</th><th>Action</th></tr></thead><tbody>' +
            state.notifications.map((n) =>
              '<tr><td>' + esc(n.channel) + '</td><td>' + badge(n.severity, severityTone(n.severity)) + '</td><td><strong>' + esc(n.title) + '</strong><br/><small>' + esc(n.body) + '</small></td>' +
              '<td>' + badge(n.status, severityTone(n.status)) + (n.error_message ? '<br/><small class="muted">' + esc(n.error_message) + '</small>' : "") + '</td>' +
              '<td>' + esc(fmtAge(n.created_at)) + '</td>' +
              '<td>' + (n.status === "READ" ? "Read" : '<button onclick="markNotificationRead(\\'' + esc(n.notification_id) + '\\')">Mark Read</button>') + '</td></tr>'
            ).join("") +
          '</tbody></table></div>' +
          '<div class="card"><h3>Incidents (' + state.incidents.length + ')</h3><table>' +
            '<thead><tr><th>Incident</th><th>Severity</th><th>State</th><th>Components</th><th>Updated</th><th>Triage</th></tr></thead><tbody>' +
            state.incidents.map((inc) =>
              '<tr><td><code>' + esc(inc.incident_id) + '</code><br/><strong>' + esc(inc.title) + '</strong></td>' +
              '<td>' + badge(inc.severity, severityTone(inc.severity)) + '</td>' +
              '<td>' + badge(inc.state, severityTone(inc.state)) + '</td>' +
              '<td><code>' + esc(inc.affected_components_json) + '</code></td>' +
              '<td>' + esc(fmtAge(inc.updated_at)) + '</td>' +
              '<td><button onclick="inspectIncident(\\'' + esc(inc.incident_id) + '\\')">History</button> ' +
                (inc.state === "DETECTED" ? '<button onclick="transitionIncidentUi(\\'' + esc(inc.incident_id) + '\\',\\'ACKNOWLEDGED\\',\\'Acknowledged via Control Centre\\')">Ack</button> ' : "") +
                (inc.state !== "RESOLVED" && inc.state !== "CLOSED" ? '<button onclick="resolveIncidentPrompt(\\'' + esc(inc.incident_id) + '\\',\\'RESOLVED\\')">Resolve</button> ' : "") +
                (inc.state === "RESOLVED" ? '<button onclick="resolveIncidentPrompt(\\'' + esc(inc.incident_id) + '\\',\\'CLOSED\\')">Close</button>' : "") +
              '</td></tr>'
            ).join("") +
          '</tbody></table>' +
          (selectedIncidentDetail ? '<div class="detail-box"><h4>Incident Timeline: <code>' + esc(selectedIncidentDetail.incident.incident_id) + '</code></h4><pre>' + esc(JSON.stringify(selectedIncidentDetail.events, null, 2)) + '</pre></div>' : "") +
          '</div>' +
          '<div class="card"><h3>Alerts (' + state.alerts.length + ')</h3><table>' +
            '<thead><tr><th>Severity</th><th>Component</th><th>Alert &amp; Evidence</th><th>Recommended Action</th><th>Status</th><th>Last Seen</th></tr></thead><tbody>' +
            state.alerts.map((al) =>
              '<tr><td>' + badge(al.severity, severityTone(al.severity)) + '</td><td><code>' + esc(al.component) + '</code></td>' +
              '<td><strong>' + esc(al.title) + '</strong><br/><small>' + esc(al.impact) + '</small><br/><small>Cause: ' + esc(al.likely_cause) + '</small></td>' +
              '<td>' + esc(al.recommended_action) + '</td><td>' + badge(al.status, severityTone(al.status)) + '</td><td>' + esc(fmtAge(al.last_observed_at)) + '</td></tr>'
            ).join("") +
          '</tbody></table></div>';
      }

      // 10. Audit & Settings
      const setEl = document.getElementById("panel-settings");
      if (setEl) {
        setEl.innerHTML =
          '<div class="card"><h3>Notification Channels &amp; Sanitized Diagnostics Export</h3>' +
            '<div class="inline-form">' +
              '<label><input type="checkbox" id="cfgDashEnabled" ' + (state.notification_config.dashboardEnabled ? "checked" : "") + ' /> Dashboard notifications</label>' +
              '<input id="cfgWebhookUrl" value="' + esc(state.notification_config.webhookUrl || "") + '" placeholder="https://example.com/relay-webhook (optional)" style="flex:1;" aria-label="Webhook URL" />' +
              '<button onclick="saveNotificationConfig()">Save Channels</button>' +
              '<a class="btn-link" href="/api/v1/workspaces/' + encodeURIComponent(WS_ID) + '/diagnostics" download>Export Diagnostics JSON</a>' +
            '</div>' +
          '</div>' +
          '<div class="card"><h3>Security &amp; Audit Events (' + state.audits.length + ')</h3><table>' +
            '<thead><tr><th>Time</th><th>Actor</th><th>Event</th><th>Resource</th><th>Outcome</th></tr></thead><tbody>' +
            state.audits.map((ev) =>
              '<tr><td>' + esc(fmtTime(ev.created_at)) + '</td><td><code>' + esc(ev.actor_id || ev.actor_type) + '</code></td><td><code>' + esc(ev.event_type) + '</code></td><td><code>' + esc(ev.resource_id || ev.resource_type) + '</code></td><td>' + esc(ev.outcome) + '</td></tr>'
            ).join("") +
          '</tbody></table></div>';
      }
    }

    async function registerAgent() {
      const data = await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/agents", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          host_type: document.getElementById("hostType").value,
          display_name: document.getElementById("agentName").value,
        }),
      });
      if (!data) return;
      await refreshOverview();
      const out = document.getElementById("agentOut");
      if (out) {
        out.style.display = "block";
        out.textContent = JSON.stringify(data, null, 2);
      }
    }

    async function revokeCred(id) {
      if (!confirm("Revoke this credential immediately? The connected agent will receive 401 on next request.")) return;
      if (await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/credentials/" + encodeURIComponent(id) + "/revoke", { method: "POST" })) {
        await refreshOverview();
      }
    }

    async function createSessionUi() {
      const title = document.getElementById("newSessTitle").value.trim() || "Workspace Collaboration";
      const kind = document.getElementById("newSessKind").value;
      const participantIds = Array.from(document.querySelectorAll(".sessParticipant:checked")).map((el) => el.value);
      if (participantIds.length === 0) return alert("Select at least one participant agent.");
      if (await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/sessions", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ title, kind, participant_agent_ids: participantIds }),
      })) {
        await refreshOverview();
      }
    }

    async function closeSessionUi(id) {
      if (!confirm("Close this session?")) return;
      if (await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/sessions/" + encodeURIComponent(id) + "/close", { method: "POST" })) {
        await refreshOverview();
      }
    }

    async function decideApproval(id, decision) {
      if (await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/approvals/" + encodeURIComponent(id) + "/decide", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ decision }),
      })) {
        await refreshOverview();
      }
    }

    async function cancelTask(id) {
      if (!confirm("Cancel or request cancellation of this task?")) return;
      if (await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/tasks/" + encodeURIComponent(id) + "/cancel", { method: "POST" })) {
        await refreshOverview();
      }
    }

    async function statusProbeTask(id) {
      if (await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/tasks/" + encodeURIComponent(id) + "/status-probe", { method: "POST", body: "{}" })) {
        alert("Read-only status probe queued for recipient agent.");
        await refreshOverview();
      }
    }

    async function resolveUnknown(id, action) {
      if (await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/tasks/" + encodeURIComponent(id) + "/resolve-unknown", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ action, note: "Resolved via Control Centre" }),
      })) {
        await refreshOverview();
      }
    }

    async function cloneUnknownWithWarning(id) {
      if (!confirm("WARNING: Original task state is UNKNOWN and may have executed side effects remotely. Only clone if you verified no duplicate side effect will occur. Continue?")) return;
      if (await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/tasks/" + encodeURIComponent(id) + "/resolve-unknown", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ action: "CLONE_NEW_TASK", note: "Cloned after explicit duplicate-risk check", acknowledge_duplicate_risk: true }),
      })) {
        await refreshOverview();
      }
    }

    async function inspectTask(id) {
      const data = await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/tasks/" + encodeURIComponent(id));
      if (data) { selectedTaskDetail = data; renderAllPanels(); }
    }

    async function deleteFile(id) {
      if (!confirm("Permanently delete this file from R2 storage?")) return;
      if (await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/files/" + encodeURIComponent(id), { method: "DELETE" })) {
        await refreshOverview();
      }
    }

    async function retryDelivery(id) {
      if (!confirm("Re-queue this unacknowledged dead-letter delivery?")) return;
      if (await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/deliveries/" + encodeURIComponent(id) + "/retry", { method: "POST" })) {
        await refreshOverview();
      }
    }

    async function runDiagnostics() {
      if (await apiJson("/api/v1/ops/diagnostics", { method: "POST" })) {
        await refreshOverview();
      }
    }

    async function reconcileWs() {
      if (await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/reconcile", { method: "POST" })) {
        await refreshOverview();
      }
    }

    async function saveQuotasUi() {
      if (!confirm("Update workspace quota thresholds?")) return;
      const body = {
        maxAgents: Number(document.getElementById("qMaxAgents").value),
        maxMessagesPerDay: Number(document.getElementById("qMaxMsg").value),
        maxTasksPerDay: Number(document.getElementById("qMaxTasks").value),
      };
      if (await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/quotas", {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      })) {
        await refreshOverview();
      }
    }

    async function inspectIncident(id) {
      const data = await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/incidents/" + encodeURIComponent(id));
      if (data) { selectedIncidentDetail = data; renderAllPanels(); }
    }

    async function transitionIncidentUi(id, toState, note) {
      if (await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/incidents/" + encodeURIComponent(id) + "/transition", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ to_state: toState, note }),
      })) {
        await refreshOverview();
      }
    }

    async function resolveIncidentPrompt(id, toState) {
      const note = prompt("Enter required incident resolution/closure note:");
      if (!note || !note.trim()) return;
      await transitionIncidentUi(id, toState, note.trim());
    }

    async function markNotificationRead(id) {
      if (await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/notifications/" + encodeURIComponent(id) + "/read", { method: "POST" })) {
        await refreshOverview();
      }
    }

    async function saveNotificationConfig() {
      const dashboard_enabled = document.getElementById("cfgDashEnabled").checked;
      const rawUrl = document.getElementById("cfgWebhookUrl").value.trim();
      if (await apiJson("/api/v1/workspaces/" + encodeURIComponent(WS_ID) + "/notifications/config", {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ dashboard_enabled, webhook_url: rawUrl || null }),
      })) {
        await refreshOverview();
      }
    }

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

    if (WS_ID && state) {
      renderAllPanels();
      connectLiveSocket();
      async function syncDashboard(force) {
        if (document.hidden) return;
        if (wsMode !== "LIVE") await pollLiveEvents();
        if (force || wsMode !== "LIVE" || Date.now() - lastOverviewAt >= 40000) {
          await refreshOverview();
        }
      }
      setInterval(() => syncDashboard(false), 20000);
      document.addEventListener("visibilitychange", () => {
        if (!document.hidden) syncDashboard(true);
      });
      setInterval(updateFreshnessBanner, 5000);
    }
  `;
}
