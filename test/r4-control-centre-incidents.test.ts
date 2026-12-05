import { env, runDurableObjectAlarm, SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import { WorkspaceCoordinatorDO } from "../src/do/workspace-coordinator";
import type { RelayEnv } from "../src/env";
import { callTool, migrateTestDb, signupUser } from "./helpers";

beforeAll(async () => {
  await migrateTestDb();
});

async function registerAgent(workspaceId: string, cookie: string, agentId: string, hostType: string) {
  const res = await SELF.fetch(`https://relay.example/api/v1/workspaces/${workspaceId}/agents`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: cookie },
    body: JSON.stringify({ agent_id: agentId, host_type: hostType, display_name: agentId }),
  });
  expect(res.status).toBe(201);
  return (await res.json()) as { bearer_token: string };
}

describe("R4 FR-15, FR-17, FR-18 & Section 6: Control Centre UI, Incidents, Notifications, Probes & CSRF", () => {
  it("serves accessible 10-area Control Centre, security headers, overview snapshot, live DO events & burn-rate forecasts", async () => {
    const ws = await signupUser({
      email: "r4-ui@relay.test",
      password: "Password123!",
      displayName: "Control Centre Owner",
    });

    const sender = await registerAgent(ws.workspaceId, ws.cookie, "cc_sender", "chatgpt");
    await registerAgent(ws.workspaceId, ws.cookie, "cc_worker", "antigravity");

    // Generate activity for burn-rate forecasting & live events
    await callTool(sender.bearer_token, "send_message", {
      recipient_agent_id: "cc_worker",
      body: "Telemetry warmup",
    });

    // 1. SSR Control Centre contains all 10 ARIA areas, staleness hook, and security response headers
    const uiRes = await SELF.fetch(`https://relay.example/?ws=${ws.workspaceId}`, {
      headers: { Cookie: ws.cookie },
    });
    expect(uiRes.status).toBe(200);
    expect(uiRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(uiRes.headers.get("X-Frame-Options")).toBe("DENY");
    expect(uiRes.headers.get("Referrer-Policy")).toBe("same-origin");

    const html = await uiRes.text();
    expect(html).toContain('role="tablist"');
    expect(html).toContain('id="staleBanner"');
    for (const tabLabel of [
      "Overview",
      "Integrations &amp; Agents",
      "Sessions",
      "Task Monitor",
      "Message Delivery",
      "Files &amp; Storage",
      "System Health",
      "Usage &amp; Quotas",
      "Alerts &amp; Incidents",
      "Audit &amp; Settings",
    ]) {
      expect(html).toContain(tabLabel);
    }

    // 2. Overview snapshot endpoint returns telemetry + burn-rate estimates + live diagnostics
    const ovRes = await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/overview`, {
      headers: { Cookie: ws.cookie },
    });
    expect(ovRes.status).toBe(200);
    const ov = (await ovRes.json()) as {
      service_version: string;
      stale_after_ms: number;
      delivery_stats: { queued: number };
      usage: { items: Array<{ metric: string; burn_rate_per_hour?: number | null; forecast_source?: string | null }> };
    };
    expect(ov.service_version).toBe("0.4.0");
    expect(ov.stale_after_ms).toBe(60_000);
    expect(ov.delivery_stats.queued).toBe(1);
    const msgUsage = ov.usage.items.find((i) => i.metric === "messages_daily");
    expect(msgUsage?.burn_rate_per_hour).toBeGreaterThan(0);
    expect(msgUsage?.forecast_source).toBe("estimated");

    // 3. On-demand diagnostics probe writes measured health check rows
    const diagProbeRes = await SELF.fetch("https://relay.example/api/v1/ops/diagnostics", {
      method: "POST",
      headers: { Cookie: ws.cookie },
    });
    expect(diagProbeRes.status).toBe(200);
    const diagProbeJson = (await diagProbeRes.json()) as {
      status: string;
      probes: { dbOk: boolean; r2Ok: boolean };
      history: Array<{ component: string; source: string }>;
    };
    expect(diagProbeJson.probes.dbOk).toBe(true);
    expect(diagProbeJson.probes.r2Ok).toBe(true);
    expect(diagProbeJson.history.some((h) => h.component === "database" && h.source === "measured")).toBe(true);

    // 4. WebSocket upgrade to /live replays buffered DO events
    const wsUpgrade = await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/live?since_id=0`, {
      headers: { Cookie: ws.cookie, Upgrade: "websocket" },
    });
    expect(wsUpgrade.status).toBe(101);
    const clientSock = wsUpgrade.webSocket;
    expect(clientSock).toBeDefined();
    clientSock!.accept();
    clientSock!.close();
  });

  it("manages DETECTED..CLOSED incident lifecycle, FR-15 notification resilience, UNKNOWN status probe, diagnostics export, and CSRF blocking", async () => {
    const ws = await signupUser({
      email: "r4-inc@relay.test",
      password: "Password123!",
      displayName: "Incident Owner",
    });
    const otherWs = await signupUser({
      email: "r4-other@relay.test",
      password: "Password123!",
      displayName: "Other Owner",
    });

    const sender = await registerAgent(ws.workspaceId, ws.cookie, "inc_sender", "chatgpt");
    const worker = await registerAgent(ws.workspaceId, ws.cookie, "inc_worker", "claude");

    // 1. CSRF check: cross-origin cookie-authenticated mutation must be rejected with 403
    const csrfBlocked = await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/sessions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: ws.cookie,
        Origin: "https://attacker.example",
      },
      body: JSON.stringify({ title: "CSRF attempt", participant_agent_ids: ["inc_sender", "inc_worker"] }),
    });
    expect(csrfBlocked.status).toBe(403);

    // Same-origin UI session creation works cleanly
    const uiSess = await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/sessions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: ws.cookie,
        Origin: "https://relay.example",
      },
      body: JSON.stringify({ title: "UI Created Session", kind: "group", participant_agent_ids: ["inc_sender", "inc_worker"] }),
    });
    expect(uiSess.status).toBe(201);

    // 2. Trigger quota WARNING alert -> auto-opens DETECTED incident + dashboard notification
    await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/quotas`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: ws.cookie },
      body: JSON.stringify({ maxMessagesPerDay: 10 }),
    });
    for (let i = 1; i <= 7; i += 1) {
      await callTool(sender.bearer_token, "send_message", { recipient_agent_id: "inc_worker", body: `warn-${i}` });
    }

    const incListRes = await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/incidents`, {
      headers: { Cookie: ws.cookie },
    });
    const incList = ((await incListRes.json()) as { incidents: Array<{ incident_id: string; state: string }> }).incidents;
    expect(incList.length).toBeGreaterThanOrEqual(1);
    const incidentId = incList[0].incident_id;
    expect(incList[0].state).toBe("DETECTED");

    // Cross-tenant isolation on incident inspection
    const crossTenantInc = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${otherWs.workspaceId}/incidents/${incidentId}`,
      { headers: { Cookie: otherWs.cookie } },
    );
    expect(crossTenantInc.status).toBe(403);

    // 3. Configure failing webhook URL + dispatch notification -> webhook records FAILED while dashboard persists (FR-15)
    const cfgRes = await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/notifications/config`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: ws.cookie },
      body: JSON.stringify({ dashboard_enabled: true, webhook_url: "https://webhook-unreachable.invalid/relay-hook" }),
    });
    expect(cfgRes.status).toBe(200);

    const dispatchRes = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${ws.workspaceId}/notifications/dispatch`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ws.cookie },
        body: JSON.stringify({
          severity: "WARNING",
          title: "Quota notice",
          body: "Reached 70% daily message threshold",
          incident_id: incidentId,
        }),
      },
    );
    expect(dispatchRes.status).toBe(201);
    const dispatched = (await dispatchRes.json()) as {
      notifications: Array<{ notification_id: string; channel: string; status: string; error_message: string | null }>;
    };
    const dashNotif = dispatched.notifications.find((n) => n.channel === "dashboard");
    const hookNotif = dispatched.notifications.find((n) => n.channel === "webhook");
    expect(dashNotif?.status).toBe("DELIVERED");
    expect(hookNotif?.status).toBe("FAILED");
    expect(hookNotif?.error_message).toBeTruthy();

    const readRes = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${ws.workspaceId}/notifications/${dashNotif!.notification_id}/read`,
      { method: "POST", headers: { Cookie: ws.cookie } },
    );
    expect(readRes.status).toBe(200);

    // 4. Advance incident through DETECTED -> ACKNOWLEDGED -> INVESTIGATING -> MITIGATING -> RESOLVED -> CLOSED
    for (const [toState, note] of [
      ["ACKNOWLEDGED", "Operator reviewing"],
      ["INVESTIGATING", "Checking noisy agent"],
      ["MITIGATING", "Throttling agent loop"],
    ] as const) {
      const tr = await SELF.fetch(
        `https://relay.example/api/v1/workspaces/${ws.workspaceId}/incidents/${incidentId}/transition`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json", Cookie: ws.cookie },
          body: JSON.stringify({ to_state: toState, note }),
        },
      );
      expect(tr.status).toBe(200);
    }

    // Missing note on RESOLVED is rejected (400)
    const missingNote = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${ws.workspaceId}/incidents/${incidentId}/transition`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ws.cookie },
        body: JSON.stringify({ to_state: "RESOLVED" }),
      },
    );
    expect(missingNote.status).toBe(400);

    const resolvedRes = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${ws.workspaceId}/incidents/${incidentId}/transition`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ws.cookie },
        body: JSON.stringify({ to_state: "RESOLVED", note: "Quota adjusted & traffic stabilized" }),
      },
    );
    expect(resolvedRes.status).toBe(200);

    const closedRes = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${ws.workspaceId}/incidents/${incidentId}/transition`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ws.cookie },
        body: JSON.stringify({ to_state: "CLOSED", note: "Post-incident review done" }),
      },
    );
    expect(closedRes.status).toBe(200);
    const closedData = (await closedRes.json()) as {
      incident: { state: string; resolution_notes: string };
      events: Array<{ to_state: string }>;
    };
    expect(closedData.incident.state).toBe("CLOSED");
    expect(closedData.incident.resolution_notes).toBe("Post-incident review done");
    expect(closedData.events.map((e) => e.to_state)).toEqual([
      "DETECTED",
      "ACKNOWLEDGED",
      "INVESTIGATING",
      "MITIGATING",
      "RESOLVED",
      "CLOSED",
    ]);

    // Closed incident cannot be re-transitioned (immutable history)
    const closedAgain = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${ws.workspaceId}/incidents/${incidentId}/transition`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ws.cookie },
        body: JSON.stringify({ to_state: "INVESTIGATING", note: "Reopen attempt" }),
      },
    );
    expect(closedAgain.status).toBe(409);

    // 5. UNKNOWN task safe status probe (queues read-only check without altering UNKNOWN state)
    const cmd = await callTool(sender.bearer_token, "send_command", {
      recipient_agent_id: "inc_worker",
      instruction: "Long task that stalls",
    });
    const taskId = cmd.data.task_id as string;
    await callTool(worker.bearer_token, "check_inbox", {});
    await callTool(worker.bearer_token, "acknowledge_message", { message_or_delivery_id: taskId });
    await callTool(worker.bearer_token, "update_task_status", { task_id: taskId, state: "RUNNING" });

    const testEnv = env as unknown as RelayEnv;
    await testEnv.RELAY_DB
      .prepare("UPDATE tasks SET last_progress_at = ?, started_at = ? WHERE task_id = ?")
      .bind(Date.now() - 600_000, Date.now() - 600_000, taskId)
      .run();
    const doNs = (env as unknown as { RELAY_WORKSPACE_DO: DurableObjectNamespace<WorkspaceCoordinatorDO> }).RELAY_WORKSPACE_DO;
    const stub = doNs.getByName(ws.workspaceId);
    await stub.scheduleWatchdog(ws.workspaceId, Date.now() + 60_000);
    await runDurableObjectAlarm(stub);

    const probeRes = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${ws.workspaceId}/tasks/${taskId}/status-probe`,
      { method: "POST", headers: { Cookie: ws.cookie } },
    );
    expect(probeRes.status).toBe(200);

    // Task stays UNKNOWN while recipient sees read-only status probe message in inbox
    const taskStatus = await callTool(sender.bearer_token, "get_task_status", { task_id: taskId });
    expect(taskStatus.data.task.state).toBe("UNKNOWN");

    const workerInbox = await callTool(worker.bearer_token, "check_inbox", {});
    expect(
      workerInbox.data.items.some((i: { body: string }) => i.body.includes("STATUS PROBE") && i.body.includes(taskId)),
    ).toBe(true);

    // 6. Export sanitized diagnostics JSON (no credentials/secrets leaked; audit event logged)
    const diagExportRes = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${ws.workspaceId}/diagnostics`,
      { headers: { Cookie: ws.cookie } },
    );
    expect(diagExportRes.status).toBe(200);
    const diagText = await diagExportRes.text();
    expect(diagText).not.toContain(sender.bearer_token);
    const diagJson = JSON.parse(diagText) as {
      sanitized: boolean;
      incidents: Array<{ incident_id: string }>;
      recent_audit_events: Array<{ event_type: string }>;
    };
    expect(diagJson.sanitized).toBe(true);
    expect(diagJson.incidents.some((i) => i.incident_id === incidentId)).toBe(true);
    expect(diagJson.recent_audit_events.some((e) => e.event_type === "diagnostics.exported")).toBe(true);
  });
});
