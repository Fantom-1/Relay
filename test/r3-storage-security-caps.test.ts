import { createExecutionContext, createScheduledController, env, SELF, waitOnExecutionContext } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_BETA_QUOTAS, PLATFORM_HARD_STORAGE_CEILINGS, currentMonthBucket, parseQuotaProfile } from "../src/core/quotas";
import type { RelayEnv } from "../src/env";
import worker from "../src/index";
import { sha256Hex } from "../src/lib/crypto";
import { callTool, migrateTestDb, signupUser } from "./helpers";

beforeAll(async () => {
  await migrateTestDb();
});

async function registerAgent(workspaceId: string, cookie: string, agentId: string) {
  const res = await SELF.fetch(`https://relay.example/api/v1/workspaces/${workspaceId}/agents`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: cookie },
    body: JSON.stringify({ agent_id: agentId, host_type: "chatgpt", display_name: agentId }),
  });
  return (await res.json()) as { bearer_token: string };
}

describe("Anti-Exploit Storage Caps, Single-Use PUTs & Optional Disabled Mode", () => {
  it("blocks dangerous extensions/MIMEs, enforces single-use completed PUTs, bounds failed retries, and sets download sandbox headers", async () => {
    const ws = await signupUser({
      email: "storage-sec-1@relay.test",
      password: "Password123!",
      displayName: "Storage Guard Owner",
    });
    const sender = await registerAgent(ws.workspaceId, ws.cookie, "sec_sender");

    // 1. Dangerous extensions & active content MIME types are blocked before creating D1/R2 rows
    for (const bad of [
      { filename: "payload.ps1", mime_type: "text/plain" },
      { filename: "xss.html", mime_type: "text/html" },
      { filename: "vector.svg", mime_type: "image/svg+xml" },
      { filename: "trailingdot.", mime_type: "text/plain" },
    ]) {
      const res = await callTool(sender.bearer_token, "create_file_upload", {
        ...bad,
        size_bytes: 64,
      });
      expect(res.isError).toBe(true);
      expect(res.data.error.code).toBe("VALIDATION_ERROR");
    }

    // 2. Completed signed PUT locks the URL so replays fail closed BEFORE hitting R2
    const payload = "Safe log payload";
    const expectedSha = await sha256Hex(payload);
    const bytes = new TextEncoder().encode(payload).byteLength;

    const slot = await callTool(sender.bearer_token, "create_file_upload", {
      filename: "safe.log",
      mime_type: "text/plain",
      size_bytes: bytes,
      sha256: expectedSha,
    });
    expect(slot.isError).toBe(false);
    expect(slot.data.expires_at - Date.now()).toBeLessThanOrEqual(5 * 60 * 1000 + 2000);

    const uploadUrl = slot.data.upload_url as string;
    const firstPut = await SELF.fetch(uploadUrl, {
      method: "PUT",
      headers: { "Content-Type": "text/plain" },
      body: payload,
    });
    expect(firstPut.status).toBe(200);

    // Replay on completed URL immediately fails with 409 CONFLICT
    const replayPut = await SELF.fetch(uploadUrl, {
      method: "PUT",
      headers: { "Content-Type": "text/plain" },
      body: payload,
    });
    expect(replayPut.status).toBe(409);

    const completed = await callTool(sender.bearer_token, "complete_file_upload", {
      file_id: slot.data.file.file_id,
    });
    expect(completed.isError).toBe(false);

    // Download URL has <= 2m TTL and sandbox CSP headers
    const dl = await callTool(sender.bearer_token, "create_file_download", {
      file_id: slot.data.file.file_id,
    });
    expect(dl.isError).toBe(false);
    expect(dl.data.expires_at - Date.now()).toBeLessThanOrEqual(2 * 60 * 1000 + 2000);

    const dlResp = await SELF.fetch(dl.data.download_url);
    expect(dlResp.status).toBe(200);
    expect(dlResp.headers.get("Content-Security-Policy")).toBe("sandbox");
    expect(dlResp.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(dlResp.headers.get("Cache-Control")).toBe("no-store");

    // 3. Repeated failed PUT attempts on one slot stop after 3 attempts (429 RATE_LIMITED)
    const retrySlot = await callTool(sender.bearer_token, "create_file_upload", {
      filename: "retry.txt",
      mime_type: "text/plain",
      size_bytes: bytes,
      sha256: expectedSha,
    });
    for (let i = 1; i <= 3; i += 1) {
      const badAttempt = await SELF.fetch(retrySlot.data.upload_url, {
        method: "PUT",
        headers: { "Content-Type": "text/plain" },
        body: "Bad log payload!",
      });
      expect(badAttempt.status).toBe(400);
    }
    const fourthFlood = await SELF.fetch(retrySlot.data.upload_url, {
      method: "PUT",
      headers: { "Content-Type": "text/plain" },
      body: payload,
    });
    expect(fourthFlood.status).toBe(429);
  });

  it("forbids workspace self-escalation above platform ceilings and clamps legacy JSON profiles", async () => {
    const ws = await signupUser({
      email: "storage-sec-2@relay.test",
      password: "Password123!",
      displayName: "Quota Ceiling Owner",
    });

    // Owner cannot raise storage, file size, active files, or daily caps above DEFAULT_BETA_QUOTAS
    for (const patch of [
      { maxStorageBytes: DEFAULT_BETA_QUOTAS.maxStorageBytes + 1 },
      { maxFileSizeBytes: DEFAULT_BETA_QUOTAS.maxFileSizeBytes + 1 },
      { maxActiveFilesPerWorkspace: DEFAULT_BETA_QUOTAS.maxActiveFilesPerWorkspace + 1 },
      { maxUploadsPerDayWorkspace: DEFAULT_BETA_QUOTAS.maxUploadsPerDayWorkspace + 1 },
      { maxDownloadsPerDayWorkspace: DEFAULT_BETA_QUOTAS.maxDownloadsPerDayWorkspace + 1 },
      { globalDailyRequestCap: DEFAULT_BETA_QUOTAS.globalDailyRequestCap + 1 },
    ]) {
      const res = await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/quotas`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json", Cookie: ws.cookie },
        body: JSON.stringify(patch),
      });
      expect(res.status).toBe(403);
    }

    // parseQuotaProfile clamps inflated values if tampered in DB
    const parsed = parseQuotaProfile(
      JSON.stringify({
        maxStorageBytes: 999_999_999_999,
        maxFileSizeBytes: 500_000_000,
        maxMessagesPerDay: 25,
      }),
    );
    expect(parsed.maxStorageBytes).toBe(DEFAULT_BETA_QUOTAS.maxStorageBytes);
    expect(parsed.maxFileSizeBytes).toBe(DEFAULT_BETA_QUOTAS.maxFileSizeBytes);
    expect(parsed.maxMessagesPerDay).toBe(25);
  });

  it("blocks cross-workspace Sybil bypass at 8 GB global cap and enforces monthly R2 Class A/B ops limits", async () => {
    const wsA = await signupUser({
      email: "sybil-a@relay.test",
      password: "Password123!",
      displayName: "Sybil A",
    });
    const wsB = await signupUser({
      email: "sybil-b@relay.test",
      password: "Password123!",
      displayName: "Sybil B",
    });
    const agentB = await registerAgent(wsB.workspaceId, wsB.cookie, "sybil_b_agent");

    const testEnv = env as unknown as RelayEnv;
    const now = Date.now();
    // Seed a synthetic READY row in workspace A holding (8 GB - 512 bytes) globally
    await testEnv.RELAY_DB
      .prepare(
        `INSERT INTO files (
          file_id, workspace_id, session_id, task_id, uploaded_by_agent_id, r2_key,
          filename, mime_type, size_bytes, status, expires_at, created_at
        ) VALUES (?, ?, NULL, NULL, ?, ?, 'big.bin', 'application/octet-stream', ?, 'READY', ?, ?)`,
      )
      .bind(
        "file_sybil_fill",
        wsA.workspaceId,
        "synthetic_agent",
        "synthetic/big.bin",
        PLATFORM_HARD_STORAGE_CEILINGS.globalMaxStorageBytes - 512,
        now + 86_400_000,
        now,
      )
      .run();

    // Workspace B attempts a small 1024-byte upload -> hits global 8 GB ceiling!
    const sybilUpload = await callTool(agentB.bearer_token, "create_file_upload", {
      filename: "overflow.txt",
      mime_type: "text/plain",
      size_bytes: 1024,
    });
    expect(sybilUpload.isError).toBe(true);
    expect(sybilUpload.data.error.code).toBe("QUOTA_EXCEEDED");

    // Clean up synthetic storage row & alert
    await testEnv.RELAY_DB.prepare("DELETE FROM files WHERE file_id = 'file_sybil_fill'").run();
    await testEnv.RELAY_DB.prepare("DELETE FROM alerts WHERE dedupe_key = 'quota:global:global_storage_bytes'").run();

    // Exhaust global monthly Class A op cap -> upload slot fails closed BEFORE R2 call
    const month = currentMonthBucket();
    await testEnv.RELAY_DB
      .prepare(
        `INSERT INTO usage_records (bucket_key, workspace_id, metric_name, value, source, updated_at)
         VALUES (?, '__global__', 'r2_class_a_ops', ?, 'measured', ?)
         ON CONFLICT(bucket_key, workspace_id, metric_name) DO UPDATE SET value = excluded.value`,
      )
      .bind(month.bucketKey, PLATFORM_HARD_STORAGE_CEILINGS.globalMonthlyClassAOpsCap, now)
      .run();

    const classABlocked = await callTool(agentB.bearer_token, "create_file_upload", {
      filename: "class-a-blocked.txt",
      mime_type: "text/plain",
      size_bytes: 128,
    });
    expect(classABlocked.isError).toBe(true);
    expect(classABlocked.data.error.code).toBe("QUOTA_EXCEEDED");

    // Clean up Class A counter override
    await testEnv.RELAY_DB
      .prepare("DELETE FROM usage_records WHERE bucket_key = ? AND workspace_id = '__global__' AND metric_name = 'r2_class_a_ops'")
      .bind(month.bucketKey)
      .run();
    await testEnv.RELAY_DB.prepare("DELETE FROM alerts WHERE dedupe_key = 'quota:global:r2_class_a_ops'").run();
  });

  it("runs cleanly with RELAY_STORAGE_MODE=disabled: /health/ready stays 200 ready and file transfers fail with 503", async () => {
    const testEnv = env as unknown as RelayEnv;
    const disabledEnv: RelayEnv = {
      ...testEnv,
      RELAY_FILES: undefined,
      RELAY_STORAGE_MODE: "disabled",
    };

    // Scheduled maintenance works cleanly with storage disabled
    const ctrl = createScheduledController({ cron: "*/2 * * * *" });
    const ctx = createExecutionContext();
    await worker.scheduled(ctrl, disabledEnv, ctx);
    await waitOnExecutionContext(ctx);

    const readyRes = await worker.fetch(new Request("https://relay.example/health/ready"), disabledEnv, ctx);
    expect(readyRes.status).toBe(200);
    const readyJson = (await readyRes.json()) as {
      status: string;
      checks: { object_storage: { status: string } };
    };
    expect(readyJson.status).toBe("ready");
    expect(readyJson.checks.object_storage.status).toBe("disabled");

    // File transfer endpoint fails closed with 503 STORAGE_UNAVAILABLE
    const uploadAttempt = await worker.fetch(
      new Request("https://relay.example/api/v1/files/transfer/upload/fake", { method: "PUT", body: "x" }),
      disabledEnv,
      ctx,
    );
    expect(uploadAttempt.status).toBe(503);
    const errJson = (await uploadAttempt.json()) as { error: { code: string } };
    expect(errJson.error.code).toBe("STORAGE_UNAVAILABLE");
  });
});
