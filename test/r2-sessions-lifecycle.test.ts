import { SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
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

describe("R2 FR-06, FR-09, FR-10, FR-11: Group Sessions & 12-State Task Lifecycle", () => {
  it("manages group session membership, owner controls, membership history, and session closing", async () => {
    const ws = await signupUser({
      email: "r2-sess@relay.test",
      password: "Password123!",
      displayName: "R2 Owner",
    });

    const a1 = await registerAgent(ws.workspaceId, ws.cookie, "r2_owner_ag", "chatgpt");
    const a2 = await registerAgent(ws.workspaceId, ws.cookie, "r2_part_ag", "claude");
    const a3 = await registerAgent(ws.workspaceId, ws.cookie, "r2_extra_ag", "antigravity");

    // Create group session with a1 + a2
    const created = await callTool(a1.bearer_token, "create_session", {
      title: "Build Review Room",
      kind: "group",
      participant_agent_ids: ["r2_part_ag"],
    });
    expect(created.isError).toBe(false);
    const sessionId = created.data.session.session_id as string;

    // Non-owner cannot add participants
    const nonOwnerAdd = await callTool(a2.bearer_token, "manage_session_members", {
      session_id: sessionId,
      action: "add_participant",
      target_agent_id: "r2_extra_ag",
    });
    expect(nonOwnerAdd.isError).toBe(true);
    expect(nonOwnerAdd.data.error.code).toBe("FORBIDDEN_ROLE");

    // Owner adds a3, then a2 leaves session
    const ownerAdd = await callTool(a1.bearer_token, "manage_session_members", {
      session_id: sessionId,
      action: "add_participant",
      target_agent_id: "r2_extra_ag",
    });
    expect(ownerAdd.isError).toBe(false);

    const a2Leave = await callTool(a2.bearer_token, "leave_session", { session_id: sessionId });
    expect(a2Leave.isError).toBe(false);

    // Membership history retains left_at for a2
    const details = await callTool(a1.bearer_token, "get_session", { session_id: sessionId });
    expect(details.isError).toBe(false);
    const a2Mem = details.data.members.find((m: any) => m.agent_id === "r2_part_ag");
    expect(a2Mem.left_at).not.toBeNull();

    // Left member cannot post into session anymore
    const leftPost = await callTool(a2.bearer_token, "send_message", {
      session_id: sessionId,
      body: "Should be denied after leaving",
    });
    expect(leftPost.isError).toBe(true);
    expect(leftPost.data.error.code).toBe("FORBIDDEN_SESSION");

    // Owner closes session; further messages fail with SESSION_EXPIRED
    const closed = await callTool(a1.bearer_token, "manage_session_members", {
      session_id: sessionId,
      action: "close_session",
    });
    expect(closed.data.session.status).toBe("CLOSED");

    const postAfterClose = await callTool(a1.bearer_token, "send_message", {
      session_id: sessionId,
      body: "After close",
    });
    expect(postAfterClose.isError).toBe(true);
    expect(postAfterClose.data.error.code).toBe("SESSION_EXPIRED");
  });

  it("enforces full task lifecycle, idempotency, strict state boundaries, and progress updates", async () => {
    const ws = await signupUser({
      email: "r2-task@relay.test",
      password: "Password123!",
      displayName: "Task Owner",
    });

    const sender = await registerAgent(ws.workspaceId, ws.cookie, "r2_sender", "chatgpt");
    const worker = await registerAgent(ws.workspaceId, ws.cookie, "r2_worker", "antigravity");
    const bystander = await registerAgent(ws.workspaceId, ws.cookie, "r2_bystander", "claude");

    // Send tracked command
    const cmd = await callTool(sender.bearer_token, "send_command", {
      recipient_agent_id: "r2_worker",
      instruction: "Implement /metrics endpoint and verify tests",
      idempotency_key: "cmd-r2-1",
    });
    expect(cmd.isError).toBe(false);
    expect(cmd.data.state).toBe("QUEUED");
    const taskId = cmd.data.task_id as string;

    // Duplicate idempotency_key deduplicates; altered instruction triggers conflict
    const dup = await callTool(sender.bearer_token, "send_command", {
      recipient_agent_id: "r2_worker",
      instruction: "Implement /metrics endpoint and verify tests",
      idempotency_key: "cmd-r2-1",
    });
    expect(dup.data.deduplicated).toBe(true);
    expect(dup.data.task_id).toBe(taskId);

    const conflict = await callTool(sender.bearer_token, "send_command", {
      recipient_agent_id: "r2_worker",
      instruction: "Different instruction",
      idempotency_key: "cmd-r2-1",
    });
    expect(conflict.isError).toBe(true);
    expect(conflict.data.error.code).toBe("IDEMPOTENCY_CONFLICT");

    // Cannot skip delivery/acknowledgement
    const skipToComplete = await callTool(worker.bearer_token, "update_task_status", {
      task_id: taskId,
      state: "COMPLETED",
      result: "Skipped!",
    });
    expect(skipToComplete.isError).toBe(true);
    expect(skipToComplete.data.error.code).toBe("INVALID_STATE_TRANSITION");

    // check_inbox advances QUEUED -> DELIVERED (still NOT ACKNOWLEDGED)
    const inbox = await callTool(worker.bearer_token, "check_inbox", { limit: 10 });
    expect(inbox.data.newly_delivered_count).toBe(1);
    expect(inbox.data.items[0].task_id).toBe(taskId);

    const skipAck = await callTool(worker.bearer_token, "update_task_status", {
      task_id: taskId,
      state: "RUNNING",
    });
    expect(skipAck.isError).toBe(true);
    expect(skipAck.data.error.code).toBe("INVALID_STATE_TRANSITION");

    // Acknowledge -> RUNNING -> progress -> COMPLETED
    const ack = await callTool(worker.bearer_token, "acknowledge_message", {
      message_or_delivery_id: taskId,
    });
    expect(ack.isError).toBe(false);
    expect(ack.data.item.delivery_state).toBe("ACKNOWLEDGED");

    const run = await callTool(worker.bearer_token, "update_task_status", {
      task_id: taskId,
      state: "RUNNING",
      note: "Writing endpoint",
    });
    expect(run.data.task.state).toBe("RUNNING");

    const prog = await callTool(worker.bearer_token, "report_task_progress", {
      task_id: taskId,
      note: "50% done — running vitest",
    });
    expect(prog.isError).toBe(false);
    expect(prog.data.task.progress_note).toBe("50% done — running vitest");
    expect(prog.data.task.last_progress_at).toBeTypeOf("number");

    const done = await callTool(worker.bearer_token, "update_task_status", {
      task_id: taskId,
      state: "COMPLETED",
      result: "PR ready, tests green",
    });
    expect(done.data.task.state).toBe("COMPLETED");

    // Sender verifies complete lifecycle event history
    const status = await callTool(sender.bearer_token, "get_task_status", { task_id: taskId });
    expect(status.data.task.state).toBe("COMPLETED");
    expect(status.data.events.map((e: any) => e.to_state)).toEqual([
      "CREATED",
      "VALIDATED",
      "QUEUED",
      "DELIVERED",
      "ACKNOWLEDGED",
      "RUNNING",
      "RUNNING",
      "COMPLETED",
    ]);

    // Bystander agent in same workspace cannot inspect private task
    const bystanderRead = await callTool(bystander.bearer_token, "get_task_status", { task_id: taskId });
    expect(bystanderRead.isError).toBe(true);
    expect(bystanderRead.data.error.code).toBe("FORBIDDEN_SESSION");
  });
});
