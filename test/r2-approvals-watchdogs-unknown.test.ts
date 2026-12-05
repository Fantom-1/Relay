import { env, runDurableObjectAlarm, SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import { WorkspaceCoordinatorDO } from "../src/do/workspace-coordinator";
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

describe("R2 FR-13 & Watchdog Safety: Approvals, Cancellation, DO Alarms & UNKNOWN Recovery", () => {
  it("gates sensitive commands on human approval and enforces safe cancellation semantics", async () => {
    const ws = await signupUser({
      email: "r2-apr@relay.test",
      password: "Password123!",
      displayName: "Approval Owner",
    });

    const sender = await registerAgent(ws.workspaceId, ws.cookie, "apr_sender", "chatgpt");
    const worker = await registerAgent(ws.workspaceId, ws.cookie, "apr_worker", "antigravity");

    // 1. Sensitive command requires approval -> held in VALIDATED, NOT visible in recipient inbox
    const gated = await callTool(sender.bearer_token, "send_command", {
      recipient_agent_id: "apr_worker",
      instruction: "Deploy to production",
      requires_approval: true,
    });
    expect(gated.data.state).toBe("VALIDATED");
    expect(gated.data.approval_status).toBe("PENDING");
    const approvalId = gated.data.approval_id as string;
    const gatedTaskId = gated.data.task_id as string;

    const workerInboxBefore = await callTool(worker.bearer_token, "check_inbox", {});
    expect(workerInboxBefore.data.items).toHaveLength(0);

    // 2. Human approves -> moves to QUEUED and enters worker inbox
    const approveRes = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${ws.workspaceId}/approvals/${approvalId}/decide`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ws.cookie },
        body: JSON.stringify({ decision: "APPROVED", reason: "Looks safe" }),
      },
    );
    expect(approveRes.status).toBe(200);
    const approveJson = (await approveRes.json()) as { task: { state: string } };
    expect(approveJson.task.state).toBe("QUEUED");

    // Retrieve, acknowledge, and start RUNNING
    const workerInboxAfter = await callTool(worker.bearer_token, "check_inbox", {});
    expect(workerInboxAfter.data.items).toHaveLength(1);
    await callTool(worker.bearer_token, "acknowledge_message", { message_or_delivery_id: gatedTaskId });
    await callTool(worker.bearer_token, "update_task_status", { task_id: gatedTaskId, state: "RUNNING" });

    // 3. Cancellation during RUNNING records request & explicit limitation without falsely marking CANCELLED
    const cancelRunning = await callTool(sender.bearer_token, "cancel_task", {
      task_id: gatedTaskId,
      reason: "User changed mind",
    });
    expect(cancelRunning.data.immediate).toBe(false);
    expect(cancelRunning.data.task.state).toBe("RUNNING");
    expect(cancelRunning.data.task.cancel_requested).toBe(1);
    expect(cancelRunning.data.notice).toContain("cannot forcibly halt");

    // 4. Rejection flow on second gated command
    const gated2 = await callTool(sender.bearer_token, "send_command", {
      recipient_agent_id: "apr_worker",
      instruction: "Drop database",
      requires_approval: true,
    });
    const rejectRes = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${ws.workspaceId}/approvals/${gated2.data.approval_id}/decide`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ws.cookie },
        body: JSON.stringify({ decision: "REJECTED", reason: "Too dangerous" }),
      },
    );
    expect(rejectRes.status).toBe(200);
    const rejectJson = (await rejectRes.json()) as { task: { state: string } };
    expect(rejectJson.task.state).toBe("REJECTED");

    // 5. Immediate cancellation while QUEUED removes item before delivery
    const queuedCmd = await callTool(sender.bearer_token, "send_command", {
      recipient_agent_id: "apr_worker",
      instruction: "Temporary task",
    });
    const cancelQueued = await callTool(sender.bearer_token, "cancel_task", {
      task_id: queuedCmd.data.task_id,
    });
    expect(cancelQueued.data.immediate).toBe(true);
    expect(cancelQueued.data.task.state).toBe("CANCELLED");

    const inboxAfterCancel = await callTool(worker.bearer_token, "check_inbox", {
      include_unacknowledged: false,
    });
    expect(inboxAfterCancel.data.items).toHaveLength(0);
  });

  it("re-exposes unacked leases, transitions stalled RUNNING tasks to UNKNOWN via DO alarm without auto-rerunning, and enforces safe human UNKNOWN resolution", async () => {
    const ws = await signupUser({
      email: "r2-watchdog@relay.test",
      password: "Password123!",
      displayName: "Watchdog Owner",
    });

    const sender = await registerAgent(ws.workspaceId, ws.cookie, "wd_sender", "chatgpt");
    const worker = await registerAgent(ws.workspaceId, ws.cookie, "wd_worker", "antigravity");

    // Task A: retrieved but unacknowledged lease expiry -> re-exposed to QUEUED (never lost)
    const cmdA = await callTool(sender.bearer_token, "send_command", {
      recipient_agent_id: "wd_worker",
      instruction: "Check lease retry",
    });
    await callTool(worker.bearer_token, "check_inbox", {});

    const db = (env as unknown as { RELAY_DB: D1Database }).RELAY_DB;
    await db
      .prepare("UPDATE inbox_deliveries SET lease_expires_at = ? WHERE workspace_id = ?")
      .bind(Date.now() - 1000, ws.workspaceId)
      .run();

    const recA = await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/reconcile`, {
      method: "POST",
      headers: { Cookie: ws.cookie },
    });
    expect(recA.status).toBe(200);
    const recAJson = (await recA.json()) as { result: { reexposedDeliveries: number } };
    expect(recAJson.result.reexposedDeliveries).toBe(1);

    // Bounded exponential backoff delays next_attempt_at into the future; fast-forward before re-pulling
    const delivRow = await db
      .prepare("SELECT next_attempt_at FROM inbox_deliveries WHERE workspace_id = ?")
      .bind(ws.workspaceId)
      .first<{ next_attempt_at: number }>();
    expect(delivRow!.next_attempt_at).toBeGreaterThan(Date.now());
    await db
      .prepare("UPDATE inbox_deliveries SET next_attempt_at = ? WHERE workspace_id = ?")
      .bind(Date.now() - 1000, ws.workspaceId)
      .run();

    // Pull & acknowledge Task A, then start Task B and stall it to trigger DO alarm -> UNKNOWN
    await callTool(worker.bearer_token, "check_inbox", {});
    await callTool(worker.bearer_token, "acknowledge_message", { message_or_delivery_id: cmdA.data.task_id });
    await callTool(worker.bearer_token, "update_task_status", { task_id: cmdA.data.task_id, state: "RUNNING" });

    // Force progress staleness threshold into the past, then fire real WorkspaceCoordinatorDO alarm!
    await db
      .prepare("UPDATE tasks SET last_progress_at = ?, started_at = ? WHERE task_id = ?")
      .bind(Date.now() - 600_000, Date.now() - 600_000, cmdA.data.task_id)
      .run();

    const doNs = (env as unknown as { RELAY_WORKSPACE_DO: DurableObjectNamespace<WorkspaceCoordinatorDO> })
      .RELAY_WORKSPACE_DO;
    const stub = doNs.getByName(ws.workspaceId);
    await stub.scheduleWatchdog(ws.workspaceId, Date.now() + 60_000);
    const alarmRan = await runDurableObjectAlarm(stub);
    expect(alarmRan).toBe(true);

    // Task A is now UNKNOWN and must NOT be re-queued into worker inbox
    const taskStatusAfterAlarm = await callTool(sender.bearer_token, "get_task_status", {
      task_id: cmdA.data.task_id,
    });
    expect(taskStatusAfterAlarm.data.task.state).toBe("UNKNOWN");

    const workerInboxAfterUnknown = await callTool(worker.bearer_token, "check_inbox", {});
    expect(workerInboxAfterUnknown.data.items).toHaveLength(0);

    // Live DO events captured reconciliation event
    const liveRes = await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/live`, {
      headers: { Cookie: ws.cookie },
    });
    const liveJson = (await liveRes.json()) as { events: Array<{ event_type: string }> };
    expect(liveJson.events.some((e) => e.event_type === "workspace.reconciled")).toBe(true);

    // Cloning UNKNOWN without explicit acknowledge_duplicate_risk=true is rejected
    const unsafeClone = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${ws.workspaceId}/tasks/${cmdA.data.task_id}/resolve-unknown`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ws.cookie },
        body: JSON.stringify({
          action: "CLONE_NEW_TASK",
          note: "Retry manually",
          acknowledge_duplicate_risk: false,
        }),
      },
    );
    expect(unsafeClone.status).toBe(400);

    // With explicit duplicate-risk acknowledgement, original UNKNOWN cancels and linked clone is created
    const safeClone = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${ws.workspaceId}/tasks/${cmdA.data.task_id}/resolve-unknown`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: ws.cookie },
        body: JSON.stringify({
          action: "CLONE_NEW_TASK",
          note: "Verified no side effects occurred",
          acknowledge_duplicate_risk: true,
        }),
      },
    );
    expect(safeClone.status).toBe(200);
    const cloneJson = (await safeClone.json()) as {
      resolvedTask: { state: string };
      clonedTask: { task_id: string; parent_task_id: string; state: string };
    };
    expect(cloneJson.resolvedTask.state).toBe("CANCELLED");
    expect(cloneJson.clonedTask.parent_task_id).toBe(cmdA.data.task_id);
    expect(cloneJson.clonedTask.state).toBe("QUEUED");
  });
});
