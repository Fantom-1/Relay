import { createExecutionContext, createScheduledController, env, SELF, waitOnExecutionContext } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import worker from "../src/index";
import type { RelayEnv } from "../src/env";
import { sha256Hex } from "../src/lib/crypto";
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
  return { status: res.status, json: (await res.json()) as any };
}

describe("R3 FR-12, FR-16, FR-17 & Section 13: Files, Quotas, Rate Limits, Dead-Letter & Monitoring", () => {
  it("streams signed R2 uploads/downloads, enforces SHA-256, size guards, session ACLs, and cleans expired/orphan objects via Cron", async () => {
    const ws = await signupUser({
      email: "r3-files@relay.test",
      password: "Password123!",
      displayName: "Files Owner",
    });

    const sender = (await registerAgent(ws.workspaceId, ws.cookie, "file_sender", "chatgpt")).json;
    const recipient = (await registerAgent(ws.workspaceId, ws.cookie, "file_recip", "claude")).json;
    const outsider = (await registerAgent(ws.workspaceId, ws.cookie, "file_outsider", "vscode")).json;

    const sessRes = await callTool(sender.bearer_token, "create_session", {
      title: "File Sharing Room",
      kind: "group",
      participant_agent_ids: ["file_recip"],
    });
    const sessionId = sessRes.data.session.session_id as string;

    // 1. Blocked MIME type is rejected
    const badMime = await callTool(sender.bearer_token, "create_file_upload", {
      filename: "malware.exe",
      mime_type: "application/x-msdownload",
      size_bytes: 128,
    });
    expect(badMime.isError).toBe(true);
    expect(badMime.data.error.code).toBe("VALIDATION_ERROR");

    // 2. Allocate signed upload with SHA-256 digest scoped to sessionId
    const content = "Relay R2 Binary Transfer Payload v1";
    const expectedSha = await sha256Hex(content);
    const byteLength = new TextEncoder().encode(content).byteLength;

    const slot = await callTool(sender.bearer_token, "create_file_upload", {
      filename: "report.txt",
      mime_type: "text/plain",
      size_bytes: byteLength,
      sha256: expectedSha,
      session_id: sessionId,
    });
    expect(slot.isError).toBe(false);
    const fileId = slot.data.file.file_id as string;
    const uploadUrl = slot.data.upload_url as string;

    // Outsider cannot read metadata or mint download URL
    const outsiderMeta = await callTool(outsider.bearer_token, "get_file_metadata", { file_id: fileId });
    expect(outsiderMeta.isError).toBe(true);
    expect(outsiderMeta.data.error.code).toBe("FORBIDDEN_SESSION");

    // 3. Wrong SHA-256 and oversized streaming PUTs fail safely without storing corrupt data
    const wrongPut = await SELF.fetch(uploadUrl, {
      method: "PUT",
      headers: { "Content-Type": "text/plain" },
      body: "Tampered payload bytes!",
    });
    expect(wrongPut.status).toBe(400);

    const oversizedPut = await SELF.fetch(uploadUrl, {
      method: "PUT",
      headers: { "Content-Type": "text/plain" },
      body: content + " EXTRA BYTES EXCEEDING DECLARED LIMIT",
    });
    expect(oversizedPut.status).toBe(413);

    // 4. Valid signed PUT streams into R2, then complete_file_upload transitions to READY
    const goodPut = await SELF.fetch(uploadUrl, {
      method: "PUT",
      headers: { "Content-Type": "text/plain" },
      body: content,
    });
    expect(goodPut.status).toBe(200);
    const putJson = (await goodPut.json()) as { uploaded: { file_id: string; size: number } };
    expect(putJson.uploaded.size).toBe(byteLength);

    const completed = await callTool(sender.bearer_token, "complete_file_upload", { file_id: fileId });
    expect(completed.isError).toBe(false);
    expect(completed.data.file.status).toBe("READY");

    // 5. Attach READY file_id to durable message & download from recipient
    const sentMsg = await callTool(sender.bearer_token, "send_message", {
      session_id: sessionId,
      body: "Attached report.txt",
      file_ids: [fileId],
    });
    expect(sentMsg.isError).toBe(false);

    const inbox = await callTool(recipient.bearer_token, "check_inbox", {});
    expect(inbox.data.items).toHaveLength(1);
    expect(JSON.parse(inbox.data.items[0].file_ids_json)).toEqual([fileId]);

    const dlSession = await callTool(recipient.bearer_token, "create_file_download", { file_id: fileId });
    expect(dlSession.isError).toBe(false);

    const downloaded = await SELF.fetch(dlSession.data.download_url);
    expect(downloaded.status).toBe(200);
    expect(downloaded.headers.get("Content-Type")).toBe("text/plain");
    expect(downloaded.headers.get("X-Relay-Sha256")).toBe(expectedSha);
    expect(await downloaded.text()).toBe(content);

    // UI Control Console renders usage, alerts, files, and dead-letter section
    const uiRes = await SELF.fetch(`https://relay.example/?ws=${ws.workspaceId}`, {
      headers: { Cookie: ws.cookie },
    });
    expect(uiRes.status).toBe(200);
    const uiHtml = await uiRes.text();
    expect(uiHtml).toContain("Usage &amp; Quotas");
    expect(uiHtml).toContain("report.txt");

    // 6. Seed an orphan upload > 1h old and expire our READY file, then invoke Worker scheduled() handler
    const orphanSlot = await callTool(sender.bearer_token, "create_file_upload", {
      filename: "orphan.bin",
      mime_type: "application/octet-stream",
      size_bytes: 16,
    });
    const orphanId = orphanSlot.data.file.file_id as string;

    const testEnv = env as unknown as RelayEnv;
    await testEnv.RELAY_DB
      .prepare("UPDATE files SET created_at = ? WHERE file_id = ?")
      .bind(Date.now() - 2 * 60 * 60 * 1000, orphanId)
      .run();
    await testEnv.RELAY_DB
      .prepare("UPDATE files SET expires_at = ? WHERE file_id = ?")
      .bind(Date.now() - 1000, fileId)
      .run();

    const ctrl = createScheduledController({ cron: "*/2 * * * *" });
    const ctx = createExecutionContext();
    await worker.scheduled(ctrl, testEnv, ctx);
    await waitOnExecutionContext(ctx);

    const filesListRes = await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/files`, {
      headers: { Cookie: ws.cookie },
    });
    const filesList = ((await filesListRes.json()) as { files: Array<{ file_id: string; status: string }> }).files;
    expect(filesList.find((f) => f.file_id === fileId)?.status).toBe("EXPIRED");
    expect(filesList.find((f) => f.file_id === orphanId)?.status).toBe("DELETED");
    expect(await testEnv.RELAY_FILES!.head(`workspaces/${ws.workspaceId}/files/${fileId}/report.txt`)).toBeNull();
  });

  it("enforces configurable quotas, 70/95/100% alerts, per-agent rate limits, and graceful degradation when exhausted", async () => {
    const ws = await signupUser({
      email: "r3-quota@relay.test",
      password: "Password123!",
      displayName: "Quota Owner",
    });
    const outsiderUser = await signupUser({
      email: "r3-nonowner@relay.test",
      password: "Password123!",
      displayName: "Non Owner",
    });
    await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/members`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: ws.cookie },
      body: JSON.stringify({ email: "r3-nonowner@relay.test", role: "member" }),
    });

    const sender = (await registerAgent(ws.workspaceId, ws.cookie, "q_sender", "chatgpt")).json;
    const workerAg = (await registerAgent(ws.workspaceId, ws.cookie, "q_worker", "antigravity")).json;

    // Non-owner cannot change workspace quotas
    const forbiddenQuota = await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/quotas`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: outsiderUser.cookie },
      body: JSON.stringify({ maxMessagesPerDay: 999 }),
    });
    expect(forbiddenQuota.status).toBe(403);

    // Configure compact beta test caps to exercise every threshold cleanly
    const patchQuotas = await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/quotas`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: ws.cookie },
      body: JSON.stringify({
        maxAgents: 2,
        maxMessagesPerDay: 10,
        maxRequestsPerMinAgent: 20,
      }),
    });
    expect(patchQuotas.status).toBe(200);

    // Exceeding maxAgents returns HTTP 429 QUOTA_EXCEEDED
    const extraAgent = await registerAgent(ws.workspaceId, ws.cookie, "q_extra", "claude");
    expect(extraAgent.status).toBe(429);
    expect(extraAgent.json.error.code).toBe("QUOTA_EXCEEDED");

    // Start an in-flight task before exhausting message quota to test Graceful Degradation
    const taskCmd = await callTool(sender.bearer_token, "send_command", {
      recipient_agent_id: "q_worker",
      instruction: "Complete cleanly despite later quota exhaustion",
    });
    const taskId = taskCmd.data.task_id as string;

    // Send 7 messages -> crosses 70% WARNING threshold
    for (let i = 1; i <= 7; i += 1) {
      const m = await callTool(sender.bearer_token, "send_message", {
        recipient_agent_id: "q_worker",
        body: `msg-${i}`,
      });
      expect(m.isError).toBe(false);
    }
    let alertsRes = await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/alerts`, {
      headers: { Cookie: ws.cookie },
    });
    let alerts = ((await alertsRes.json()) as { alerts: Array<{ dedupe_key: string; severity: string }> }).alerts;
    expect(alerts.find((a) => a.dedupe_key === `quota:${ws.workspaceId}:messages_sent`)?.severity).toBe("WARNING");

    // Send messages 8..10 -> 100% CRITICAL threshold; 11th is blocked with QUOTA_EXCEEDED + resets_at
    for (let i = 8; i <= 10; i += 1) {
      const m = await callTool(sender.bearer_token, "send_message", {
        recipient_agent_id: "q_worker",
        body: `msg-${i}`,
      });
      expect(m.isError).toBe(false);
    }
    const blockedMsg = await callTool(sender.bearer_token, "send_message", {
      recipient_agent_id: "q_worker",
      body: "msg-11-should-fail",
    });
    expect(blockedMsg.isError).toBe(true);
    expect(blockedMsg.data.error.code).toBe("QUOTA_EXCEEDED");
    expect(blockedMsg.data.error.resets_at).toBeTruthy();

    alertsRes = await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/alerts`, {
      headers: { Cookie: ws.cookie },
    });
    alerts = ((await alertsRes.json()) as { alerts: Array<{ dedupe_key: string; severity: string }> }).alerts;
    expect(alerts.find((a) => a.dedupe_key === `quota:${ws.workspaceId}:messages_sent`)?.severity).toBe("CRITICAL");

    // Graceful Degradation (Section 12.3): inbox check, ack, progress, task completion, usage summary & revocation MUST still work!
    const inbox = await callTool(workerAg.bearer_token, "check_inbox", {});
    expect(inbox.isError).toBe(false);
    expect(inbox.data.items.some((it: { task_id: string | null }) => it.task_id === taskId)).toBe(true);

    const ack = await callTool(workerAg.bearer_token, "acknowledge_message", { message_or_delivery_id: taskId });
    expect(ack.isError).toBe(false);

    const prog = await callTool(workerAg.bearer_token, "report_task_progress", {
      task_id: taskId,
      note: "Still completing under quota exhaustion",
    });
    expect(prog.isError).toBe(false);

    const comp = await callTool(workerAg.bearer_token, "update_task_status", {
      task_id: taskId,
      state: "COMPLETED",
      result: "Done safely",
    });
    expect(comp.isError).toBe(false);
    expect(comp.data.task.state).toBe("COMPLETED");

    // Usage endpoint reports provenance (`measured`, `estimated`, `unavailable`)
    const usageRes = await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/usage`, {
      headers: { Cookie: ws.cookie },
    });
    expect(usageRes.status).toBe(200);
    const usageJson = (await usageRes.json()) as {
      items: Array<{ metric: string; source: string; used: number | null }>;
    };
    expect(usageJson.items.find((i) => i.metric === "messages_daily")).toMatchObject({ used: 10, source: "measured" });
    expect(usageJson.items.find((i) => i.metric === "platform_worker_requests_daily")?.source).toBe("estimated");
    expect(usageJson.items.find((i) => i.metric === "external_provider_quotas")).toMatchObject({
      used: null,
      source: "unavailable",
    });

    // Credential revocation still succeeds even under exhausted quota
    const revokeRes = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${ws.workspaceId}/credentials/${sender.credential.credential_id}/revoke`,
      { method: "POST", headers: { Cookie: ws.cookie } },
    );
    expect(revokeRes.status).toBe(200);

    // Per-agent minute rate limit (RATE_LIMITED + retry_after_sec) on fresh agent
    const rlWs = await signupUser({
      email: "r3-ratelimit@relay.test",
      password: "Password123!",
      displayName: "Rate Limit Owner",
    });
    const rlSender = (await registerAgent(rlWs.workspaceId, rlWs.cookie, "rl_sender", "chatgpt")).json;
    await registerAgent(rlWs.workspaceId, rlWs.cookie, "rl_worker", "claude");
    await SELF.fetch(`https://relay.example/api/v1/workspaces/${rlWs.workspaceId}/quotas`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: rlWs.cookie },
      body: JSON.stringify({ maxRequestsPerMinAgent: 2 }),
    });

    expect((await callTool(rlSender.bearer_token, "send_message", { recipient_agent_id: "rl_worker", body: "1" })).isError).toBe(false);
    expect((await callTool(rlSender.bearer_token, "send_message", { recipient_agent_id: "rl_worker", body: "2" })).isError).toBe(false);
    const third = await callTool(rlSender.bearer_token, "send_message", { recipient_agent_id: "rl_worker", body: "3" });
    expect(third.isError).toBe(true);
    expect(third.data.error.code).toBe("RATE_LIMITED");
    expect(third.data.error.retry_after_sec).toBeGreaterThan(0);

    // Global daily safety circuit breaker returns HTTP 429 with Retry-After header on REST mutations
    await SELF.fetch(`https://relay.example/api/v1/workspaces/${rlWs.workspaceId}/quotas`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: rlWs.cookie },
      body: JSON.stringify({ globalDailyRequestCap: 1 }),
    });
    const circuitBlocked = await SELF.fetch(`https://relay.example/api/v1/workspaces/${rlWs.workspaceId}/agents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: rlWs.cookie },
      body: JSON.stringify({ agent_id: "rl_extra", host_type: "custom", display_name: "Blocked" }),
    });
    expect(circuitBlocked.status).toBe(429);
    expect(Number(circuitBlocked.headers.get("Retry-After"))).toBeGreaterThan(0);
  });

  it("moves repeatedly unacknowledged deliveries to DEAD_LETTER after 5 attempts, supports manual retry, and detects stale monitoring", async () => {
    const ws = await signupUser({
      email: "r3-dlq@relay.test",
      password: "Password123!",
      displayName: "DLQ Owner",
    });

    const sender = (await registerAgent(ws.workspaceId, ws.cookie, "dlq_sender", "chatgpt")).json;
    const workerAg = (await registerAgent(ws.workspaceId, ws.cookie, "dlq_worker", "antigravity")).json;

    const msg = await callTool(sender.bearer_token, "send_message", {
      recipient_agent_id: "dlq_worker",
      body: "Retry me up to 5 times",
    });
    const deliveryId = msg.data.deliveries[0].delivery_id as string;
    const testEnv = env as unknown as RelayEnv;

    // 5 failed delivery attempts -> exponential backoff on attempts 1..4, DEAD_LETTER on attempt 5
    for (let attempt = 1; attempt <= 5; attempt += 1) {
      const pull = await callTool(workerAg.bearer_token, "check_inbox", {});
      expect(pull.data.items.some((i: { delivery_id: string }) => i.delivery_id === deliveryId)).toBe(true);

      await testEnv.RELAY_DB
        .prepare("UPDATE inbox_deliveries SET lease_expires_at = ? WHERE delivery_id = ?")
        .bind(Date.now() - 1000, deliveryId)
        .run();

      const rec = await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/reconcile`, {
        method: "POST",
        headers: { Cookie: ws.cookie },
      });
      const recJson = (await rec.json()) as {
        result: { reexposedDeliveries: number; deadLetteredDeliveries: number };
      };

      if (attempt < 5) {
        expect(recJson.result.reexposedDeliveries).toBe(1);
        expect(recJson.result.deadLetteredDeliveries).toBe(0);
        const row = await testEnv.RELAY_DB
          .prepare("SELECT next_attempt_at FROM inbox_deliveries WHERE delivery_id = ?")
          .bind(deliveryId)
          .first<{ next_attempt_at: number }>();
        expect(row!.next_attempt_at).toBeGreaterThan(Date.now());
        await testEnv.RELAY_DB
          .prepare("UPDATE inbox_deliveries SET next_attempt_at = ? WHERE delivery_id = ?")
          .bind(Date.now() - 1000, deliveryId)
          .run();
      } else {
        expect(recJson.result.deadLetteredDeliveries).toBe(1);
      }
    }

    // Worker inbox no longer receives DEAD_LETTER item; workspace delivers endpoint exposes it
    expect((await callTool(workerAg.bearer_token, "check_inbox", {})).data.items).toHaveLength(0);
    const dlqList = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${ws.workspaceId}/deliveries?state=DEAD_LETTER`,
      { headers: { Cookie: ws.cookie } },
    );
    const dlqJson = (await dlqList.json()) as { deliveries: Array<{ delivery_id: string }> };
    expect(dlqJson.deliveries.map((d) => d.delivery_id)).toContain(deliveryId);

    // Operator triggers safe manual retry -> returns to QUEUED and worker receives & acks it
    const retryRes = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${ws.workspaceId}/deliveries/${deliveryId}/retry`,
      { method: "POST", headers: { Cookie: ws.cookie } },
    );
    expect(retryRes.status).toBe(200);
    expect((await retryRes.json() as { delivery: { delivery_state: string } }).delivery.delivery_state).toBe("QUEUED");

    const pullAfterRetry = await callTool(workerAg.bearer_token, "check_inbox", {});
    expect(pullAfterRetry.data.items).toHaveLength(1);
    const ackAfterRetry = await callTool(workerAg.bearer_token, "acknowledge_message", {
      message_or_delivery_id: deliveryId,
    });
    expect(ackAfterRetry.isError).toBe(false);

    // Independent monitoring pipeline staleness alerting on /health/ready (> 5 min stale Cron)
    const maintRes = await SELF.fetch("https://relay.example/api/v1/ops/maintenance", {
      method: "POST",
      headers: { Cookie: ws.cookie },
    });
    expect(maintRes.status).toBe(200);

    const healthyReady = await SELF.fetch("https://relay.example/health/ready");
    expect(healthyReady.status).toBe(200);
    const healthyJson = (await healthyReady.json()) as {
      status: string;
      checks: { database: { status: string }; object_storage: { status: string }; monitoring_pipeline: { status: string } };
    };
    expect(healthyJson.checks.database.status).toBe("ok");
    expect(healthyJson.checks.object_storage.status).toBe("ok");
    expect(healthyJson.checks.monitoring_pipeline.status).toBe("ok");

    await testEnv.RELAY_DB
      .prepare("UPDATE system_state SET value = ? WHERE key = 'last_cron_health_check_at'")
      .bind(String(Date.now() - 6 * 60 * 1000))
      .run();

    const staleReady = await SELF.fetch("https://relay.example/health/ready");
    expect(staleReady.status).toBe(503);
    const staleJson = (await staleReady.json()) as {
      status: string;
      checks: { monitoring_pipeline: { status: string } };
      active_global_alerts: Array<{ dedupe_key: string; severity: string }>;
    };
    expect(staleJson.status).toBe("degraded");
    expect(staleJson.checks.monitoring_pipeline.status).toBe("stale");
    expect(staleJson.active_global_alerts.some((a) => a.dedupe_key === "monitoring_staleness:global")).toBe(true);

    // Running Cron resolves the staleness alert and restores /health/ready -> 200 ready
    const ctrl = createScheduledController({ cron: "*/2 * * * *" });
    const ctx = createExecutionContext();
    await worker.scheduled(ctrl, testEnv, ctx);
    await waitOnExecutionContext(ctx);

    const recoveredReady = await SELF.fetch("https://relay.example/health/ready");
    expect(recoveredReady.status).toBe(200);
  });
});
