import { SELF } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import { D1RelayStore } from "../src/adapters/d1/store";
import { dispatchCloudExecutionTask } from "../src/core/governance";
import type { CloudExecutionAdapter } from "../src/ports/cloud";
import { callTool, migrateTestDb, signupUser } from "./helpers";
import { env } from "cloudflare:test";
import type { RelayEnv } from "../src/env";

beforeAll(async () => {
  await migrateTestDb();
});

describe("Post-Beta: Enterprise Governance Policies & Opt-In Managed Cloud Execution", () => {
  it("enforces host allowlists, automatic command approval escalation, and opt-in signed cloud task dispatch", async () => {
    const owner = await signupUser({
      email: "gov-owner@relay.test",
      password: "Password123!",
      displayName: "Enterprise Owner",
    });
    const member = await signupUser({
      email: "gov-member@relay.test",
      password: "Password123!",
      displayName: "Enterprise Member",
    });

    await SELF.fetch(`https://relay.example/api/v1/workspaces/${owner.workspaceId}/members`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: owner.cookie },
      body: JSON.stringify({ email: "gov-member@relay.test", role: "member" }),
    });

    // 1. By default cloud execution_mode is blocked until explicitly opted-in
    const blockedCloudAgent = await SELF.fetch(`https://relay.example/api/v1/workspaces/${owner.workspaceId}/agents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: owner.cookie },
      body: JSON.stringify({
        agent_id: "cloud_runner",
        host_type: "custom",
        display_name: "Cloud Runner",
        execution_mode: "cloud",
      }),
    });
    expect(blockedCloudAgent.status).toBe(403);

    // Non-owner member cannot modify workspace governance policy
    const memberPatch = await SELF.fetch(`https://relay.example/api/v1/workspaces/${owner.workspaceId}/policy`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: member.cookie },
      body: JSON.stringify({ allow_cloud_execution: true }),
    });
    expect(memberPatch.status).toBe(403);

    // 2. Owner enables allowed_hosts=['chatgpt', 'custom'], forced approval gate, and opt-in cloud adapter
    const policyRes = await SELF.fetch(`https://relay.example/api/v1/workspaces/${owner.workspaceId}/policy`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: owner.cookie },
      body: JSON.stringify({
        allow_cloud_execution: true,
        cloud_webhook_url: "https://cloud-runner.relay.test/execute",
        require_approval_for_commands: true,
        allowed_hosts: ["chatgpt", "custom"],
        audit_retention_days: 365,
      }),
    });
    expect(policyRes.status).toBe(200);
    const policyJson = (await policyRes.json()) as {
      policy: { allowCloudExecution: boolean; requireApprovalForCommands: boolean; auditRetentionDays: number };
    };
    expect(policyJson.policy.allowCloudExecution).toBe(true);
    expect(policyJson.policy.requireApprovalForCommands).toBe(true);
    expect(policyJson.policy.auditRetentionDays).toBe(365);

    // Disallowed host rejected with 403
    const disallowedHost = await SELF.fetch(`https://relay.example/api/v1/workspaces/${owner.workspaceId}/agents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: owner.cookie },
      body: JSON.stringify({ agent_id: "blocked_claude", host_type: "claude", display_name: "Claude" }),
    });
    expect(disallowedHost.status).toBe(403);

    // Allowed chatgpt caller & cloud executor succeed
    const callerRes = await SELF.fetch(`https://relay.example/api/v1/workspaces/${owner.workspaceId}/agents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: owner.cookie },
      body: JSON.stringify({ agent_id: "gov_caller", host_type: "chatgpt", display_name: "Caller" }),
    });
    expect(callerRes.status).toBe(201);
    const callerTok = ((await callerRes.json()) as { bearer_token: string }).bearer_token;

    const cloudRes = await SELF.fetch(`https://relay.example/api/v1/workspaces/${owner.workspaceId}/agents`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: owner.cookie },
      body: JSON.stringify({
        agent_id: "cloud_exec",
        host_type: "custom",
        display_name: "Managed Cloud",
        execution_mode: "cloud",
      }),
    });
    expect(cloudRes.status).toBe(201);

    // 3. Even when caller passes requires_approval=false, enterprise policy forces approval gate (VALIDATED + PENDING)!
    const cmd = await callTool(callerTok, "send_command", {
      recipient_agent_id: "cloud_exec",
      instruction: "Run enterprise cloud job",
      requires_approval: false,
    });
    expect(cmd.data.state).toBe("VALIDATED");
    expect(cmd.data.approval_status).toBe("PENDING");
    const taskId = cmd.data.task_id as string;
    const approvalId = cmd.data.approval_id as string;

    // Cloud dispatch is refused while task is not yet approved / QUEUED
    const testEnv = env as unknown as RelayEnv;
    const store = new D1RelayStore(testEnv.RELAY_DB);
    const captured: Array<{ url: string; sig: string; taskId: string }> = [];
    const mockAdapter: CloudExecutionAdapter = {
      async dispatch(input) {
        captured.push({ url: input.endpointUrl, sig: input.signingSecret, taskId: input.payload.taskId });
        return { accepted: true, statusCode: 202 };
      },
    };

    await expect(
      dispatchCloudExecutionTask(store, mockAdapter, {
        workspaceId: owner.workspaceId,
        actorUserId: owner.userId,
        taskId,
      }),
    ).rejects.toThrow(/QUEUED/);

    // Approve task -> moves to QUEUED -> signed cloud dispatch succeeds once!
    const approveRes = await SELF.fetch(
      `https://relay.example/api/v1/workspaces/${owner.workspaceId}/approvals/${approvalId}/decide`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: owner.cookie },
        body: JSON.stringify({ decision: "APPROVED", reason: "Policy approved" }),
      },
    );
    expect(approveRes.status).toBe(200);

    const dispatched = await dispatchCloudExecutionTask(store, mockAdapter, {
      workspaceId: owner.workspaceId,
      actorUserId: owner.userId,
      taskId,
    });
    expect(dispatched.dispatched).toBe(true);
    expect(dispatched.status_code).toBe(202);
    expect(captured).toHaveLength(1);
    expect(captured[0].url).toBe("https://cloud-runner.relay.test/execute");
    expect(captured[0].sig.length).toBeGreaterThan(16);
  });
});
