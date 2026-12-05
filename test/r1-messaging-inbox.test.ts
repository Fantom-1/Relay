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
    body: JSON.stringify({
      agent_id: agentId,
      host_type: hostType,
      display_name: agentId,
    }),
  });
  expect(res.status).toBe(201);
  return (await res.json()) as { bearer_token: string };
}

describe("R1 FR-07, FR-08 & Tenant Isolation: Messaging, Durable Inbox, Acks & Cross-Workspace Security", () => {
  it("persists messages before acceptance, handles idempotency & offline recipients, separates DELIVERED from ACKNOWLEDGED, and blocks cross-tenant access", async () => {
    const wsA = await signupUser({
      email: "tenant-a@relay.test",
      password: "Password123!",
      displayName: "Tenant A",
    });
    const wsB = await signupUser({
      email: "tenant-b@relay.test",
      password: "Password123!",
      displayName: "Tenant B",
    });

    const aSender = await registerAgent(wsA.workspaceId, wsA.cookie, "agent_a_sender", "chatgpt");
    const aRecipient = await registerAgent(wsA.workspaceId, wsA.cookie, "agent_a_recip", "antigravity");
    const aBystander = await registerAgent(wsA.workspaceId, wsA.cookie, "agent_a_bystander", "claude");
    const bAgent = await registerAgent(wsB.workspaceId, wsB.cookie, "agent_b_only", "chatgpt");

    // Mark recipient OFFLINE and send message with idempotency_key
    await SELF.fetch(`https://relay.example/api/v1/workspaces/${wsA.workspaceId}/agents/agent_a_recip`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: wsA.cookie },
      body: JSON.stringify({ status: "OFFLINE" }),
    });

    const send1 = await callTool(aSender.bearer_token, "send_message", {
      recipient_agent_id: "agent_a_recip",
      kind: "message",
      body: "SECRET_MSG_ONE",
      idempotency_key: "msg-idem-1",
    });
    expect(send1.isError).toBe(false);
    expect(send1.data.delivery_state).toBe("QUEUED");
    expect(send1.data.recipient_statuses.agent_a_recip).toBe("OFFLINE");
    expect(send1.data.notice).toContain("Offline");

    // Duplicate idempotency_key with identical payload deduplicates
    const dup = await callTool(aSender.bearer_token, "send_message", {
      recipient_agent_id: "agent_a_recip",
      kind: "message",
      body: "SECRET_MSG_ONE",
      idempotency_key: "msg-idem-1",
    });
    expect(dup.data.deduplicated).toBe(true);
    expect(dup.data.message_id).toBe(send1.data.message_id);

    // Same idempotency_key with DIFFERENT body returns IDEMPOTENCY_CONFLICT
    const conflict = await callTool(aSender.bearer_token, "send_message", {
      recipient_agent_id: "agent_a_recip",
      kind: "message",
      body: "DIFFERENT_BODY",
      idempotency_key: "msg-idem-1",
    });
    expect(conflict.isError).toBe(true);
    expect(conflict.data.error.code).toBe("IDEMPOTENCY_CONFLICT");

    // Send 2 more messages to test bounded cursor pagination on check_inbox and history
    const send2 = await callTool(aSender.bearer_token, "send_message", {
      session_id: send1.data.session_id,
      body: "SECRET_MSG_TWO",
    });
    expect(send2.data.seq).toBe(2);
    const send3 = await callTool(aSender.bearer_token, "send_message", {
      session_id: send1.data.session_id,
      body: "SECRET_MSG_THREE",
    });
    expect(send3.data.seq).toBe(3);

    // Cannot acknowledge before retrieving via check_inbox
    const ackEarly = await callTool(aRecipient.bearer_token, "acknowledge_message", {
      message_or_delivery_id: send1.data.message_id,
    });
    expect(ackEarly.isError).toBe(true);
    expect(ackEarly.data.error.code).toBe("INVALID_STATE_TRANSITION");

    // Retrieve first page of 2 items from inbox (QUEUED -> DELIVERED, NOT ACKNOWLEDGED)
    const inboxPage1 = await callTool(aRecipient.bearer_token, "check_inbox", { limit: 2 });
    expect(inboxPage1.data.newly_delivered_count).toBe(2);
    expect(inboxPage1.data.unacknowledged_count).toBe(2);
    expect(inboxPage1.data.items).toHaveLength(2);
    expect(inboxPage1.data.items[0].delivery_state).toBe("DELIVERED");
    expect(inboxPage1.data.next_cursor).toBeTruthy();

    // Retrieve remaining 1 item
    const inboxPage2 = await callTool(aRecipient.bearer_token, "check_inbox", {
      limit: 2,
      cursor: inboxPage1.data.next_cursor,
    });
    expect(inboxPage2.data.newly_delivered_count).toBe(1);
    expect(inboxPage2.data.items).toHaveLength(1);
    expect(inboxPage2.data.unacknowledged_count).toBe(3);

    // Acknowledge message 1 (DELIVERED -> ACKNOWLEDGED)
    const ack1 = await callTool(aRecipient.bearer_token, "acknowledge_message", {
      message_or_delivery_id: send1.data.message_id,
    });
    expect(ack1.isError).toBe(false);
    expect(ack1.data.item.delivery_state).toBe("ACKNOWLEDGED");
    expect(ack1.data.already_acknowledged).toBe(false);

    // Idempotent second ack
    const ack1Repeat = await callTool(aRecipient.bearer_token, "acknowledge_message", {
      message_or_delivery_id: send1.data.message_id,
    });
    expect(ack1Repeat.data.already_acknowledged).toBe(true);

    // Cursor-paginated session history
    const hist1 = await callTool(aSender.bearer_token, "get_message_history", {
      session_id: send1.data.session_id,
      limit: 2,
    });
    expect(hist1.data.messages.map((m: any) => m.seq)).toEqual([2, 3]);
    expect(hist1.data.next_cursor).toBe("2");

    const hist2 = await callTool(aSender.bearer_token, "get_message_history", {
      session_id: send1.data.session_id,
      limit: 2,
      cursor: hist1.data.next_cursor,
    });
    expect(hist2.data.messages.map((m: any) => m.seq)).toEqual([1]);
    expect(hist2.data.next_cursor).toBeNull();

    // Security & Tenant Isolation checks:
    // 1. Agent in Workspace B cannot see Workspace A agents or message Workspace A agents
    const bList = await callTool(bAgent.bearer_token, "list_agents");
    expect(bList.data.agents.map((a: any) => a.agent_id)).toEqual(["agent_b_only"]);

    const bSendToA = await callTool(bAgent.bearer_token, "send_message", {
      recipient_agent_id: "agent_a_recip",
      body: "cross-tenant intrusion",
    });
    expect(bSendToA.isError).toBe(true);
    expect(bSendToA.data.error.code).toBe("NOT_FOUND");

    const bReadASession = await callTool(bAgent.bearer_token, "get_message_history", {
      session_id: send1.data.session_id,
    });
    expect(bReadASession.isError).toBe(true);

    // 2. Non-participant agent in Workspace A cannot read or post to private direct session
    const bystanderRead = await callTool(aBystander.bearer_token, "get_message_history", {
      session_id: send1.data.session_id,
    });
    expect(bystanderRead.isError).toBe(true);
    expect(bystanderRead.data.error.code).toBe("FORBIDDEN_SESSION");

    const bystanderPost = await callTool(aBystander.bearer_token, "send_message", {
      session_id: send1.data.session_id,
      body: "uninvited post",
    });
    expect(bystanderPost.isError).toBe(true);
    expect(bystanderPost.data.error.code).toBe("FORBIDDEN_SESSION");

    // 3. Audit log does not expose private message body text
    const auditRes = await SELF.fetch(`https://relay.example/api/v1/workspaces/${wsA.workspaceId}/audit`, {
      headers: { Cookie: wsA.cookie },
    });
    const auditText = await auditRes.text();
    expect(auditText).not.toContain("SECRET_MSG_ONE");
  });
});
