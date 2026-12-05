import { env, runDurableObjectAlarm, SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import { RelayCompanionRunner } from "../src/companion/runner";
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
  return (await res.json()) as { agent: { host_type: string; execution_mode: string }; bearer_token: string };
}

describe("Post-Beta: P1/P2 Host Profiles & Local Companion Runtime", () => {
  it("supports codex, cursor, gemini_cli, and companion execution_mode profiles", async () => {
    const ws = await signupUser({
      email: "postbeta-profiles@relay.test",
      password: "Password123!",
      displayName: "Profiles Owner",
    });

    const codex = await registerAgent(ws.workspaceId, ws.cookie, "ag_codex", "codex");
    const cursor = await registerAgent(ws.workspaceId, ws.cookie, "ag_cursor", "cursor");
    const gemini = await registerAgent(ws.workspaceId, ws.cookie, "ag_gemini", "gemini_cli");
    const comp = await registerAgent(ws.workspaceId, ws.cookie, "ag_comp", "companion");

    expect(codex.agent.execution_mode).toBe("interactive");
    expect(cursor.agent.execution_mode).toBe("interactive");
    expect(gemini.agent.execution_mode).toBe("interactive");
    expect(comp.agent.execution_mode).toBe("companion");

    const listComp = await callTool(codex.bearer_token, "list_agents", { host_type: "companion" });
    expect(listComp.isError).toBe(false);
    expect(listComp.data.agents.map((a: { agent_id: string }) => a.agent_id)).toEqual(["ag_comp"]);
  });

  it("drives heartbeat, durable task execution, UNKNOWN probe replies, and stale heartbeat detection via RelayCompanionRunner", async () => {
    const ws = await signupUser({
      email: "postbeta-runner@relay.test",
      password: "Password123!",
      displayName: "Companion Owner",
    });

    const sender = await registerAgent(ws.workspaceId, ws.cookie, "cmp_sender", "chatgpt");
    const companion = await registerAgent(ws.workspaceId, ws.cookie, "cmp_daemon", "companion");
    const manualWorker = await registerAgent(ws.workspaceId, ws.cookie, "cmp_manual", "antigravity");

    const runner = new RelayCompanionRunner({
      mcpUrl: "https://relay.example/mcp",
      token: companion.bearer_token,
      fetchImpl: (input, init) => SELF.fetch(input as RequestInfo, init),
      heartbeatIntervalMs: 10,
      onTask: async (item, reportProgress) => {
        await reportProgress("Running companion work");
        return { ok: true, result: `Executed locally: ${item.body}` };
      },
      onProbe: async (item) => `Companion healthy in session ${item.session_id}`,
    });

    // 1. Poll sends initial heartbeat and marks companion AVAILABLE
    await runner.pollOnce();
    let statusCheck = await callTool(sender.bearer_token, "get_agent_status", { agent_id: "cmp_daemon" });
    expect(statusCheck.data.agent.status).toBe("AVAILABLE");
    expect(statusCheck.data.agent.last_heartbeat_at).toBeGreaterThan(0);

    // 2. Delegate command to companion -> companion acknowledges, reports progress, executes & completes
    const cmd = await callTool(sender.bearer_token, "send_command", {
      recipient_agent_id: "cmp_daemon",
      instruction: "Generate repository summary",
    });
    const taskId = cmd.data.task_id as string;

    const polled = await runner.pollOnce();
    expect(polled.processed).toBe(1);

    const taskAfter = await callTool(sender.bearer_token, "get_task_status", { task_id: taskId });
    expect(taskAfter.data.task.state).toBe("COMPLETED");
    expect(taskAfter.data.task.result).toBe("Executed locally: Generate repository summary");
    expect(taskAfter.data.events.some((e: { to_state: string }) => e.to_state === "RUNNING")).toBe(true);

    // 3. Stale streaming companion detection via reconciliation (> 90s stale_threshold_sec)
    const testEnv = env as unknown as RelayEnv;
    await testEnv.RELAY_DB
      .prepare("UPDATE agents SET last_heartbeat_at = ? WHERE workspace_id = ? AND agent_id = ?")
      .bind(Date.now() - 120_000, ws.workspaceId, "cmp_daemon")
      .run();

    const recRes = await SELF.fetch(`https://relay.example/api/v1/workspaces/${ws.workspaceId}/reconcile`, {
      method: "POST",
      headers: { Cookie: ws.cookie },
    });
    expect(recRes.status).toBe(200);

    statusCheck = await callTool(sender.bearer_token, "get_agent_status", { agent_id: "cmp_daemon" });
    expect(statusCheck.data.agent.status).toBe("STALE");
    expect(statusCheck.data.agent.disconnect_count_24h).toBe(1);

    // Fresh heartbeat restores STALE companion back to AVAILABLE
    await runner.sendHeartbeat("AVAILABLE");
    statusCheck = await callTool(sender.bearer_token, "get_agent_status", { agent_id: "cmp_daemon" });
    expect(statusCheck.data.agent.status).toBe("AVAILABLE");

    // 4. UNKNOWN safety + status probe reply without re-executing UNKNOWN task
    const cmdUnknown = await callTool(sender.bearer_token, "send_command", {
      recipient_agent_id: "cmp_daemon",
      instruction: "Stall simulation",
    });
    const unknownTaskId = cmdUnknown.data.task_id as string;
    await callTool(companion.bearer_token, "check_inbox", {});
    await callTool(companion.bearer_token, "acknowledge_message", { message_or_delivery_id: unknownTaskId });
    await callTool(companion.bearer_token, "update_task_status", { task_id: unknownTaskId, state: "RUNNING" });

    await testEnv.RELAY_DB
      .prepare("UPDATE tasks SET last_progress_at = ?, started_at = ? WHERE task_id = ?")
      .bind(Date.now() - 600_000, Date.now() - 600_000, unknownTaskId)
      .run();
    const doNs = (env as unknown as { RELAY_WORKSPACE_DO: DurableObjectNamespace<WorkspaceCoordinatorDO> }).RELAY_WORKSPACE_DO;
    const stub = doNs.getByName(ws.workspaceId);
    await stub.scheduleWatchdog(ws.workspaceId, Date.now() + 60_000);
    await runDurableObjectAlarm(stub);

    const probeRes = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${ws.workspaceId}/tasks/${unknownTaskId}/status-probe`,
      { method: "POST", headers: { Cookie: ws.cookie } },
    );
    expect(probeRes.status).toBe(200);

    // Companion answers status probe without altering UNKNOWN state
    await runner.pollOnce();
    const afterProbeTask = await callTool(sender.bearer_token, "get_task_status", { task_id: unknownTaskId });
    expect(afterProbeTask.data.task.state).toBe("UNKNOWN");

    const senderInbox = await callTool(sender.bearer_token, "check_inbox", {});
    expect(senderInbox.data.items.some((i: { body: string }) => i.body.includes("Companion healthy in session"))).toBe(true);

    // unused variable guard cleanly checking manual worker still offline/registered
    const manStatus = await callTool(sender.bearer_token, "get_agent_status", { agent_id: manualWorker.bearer_token ? "cmp_manual" : "cmp_manual" });
    expect(manStatus.data.agent.status).toBe("REGISTERED");
  });
});
