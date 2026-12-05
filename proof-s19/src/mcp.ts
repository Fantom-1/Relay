import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { z } from "zod";
import type { RelayProofDO } from "./store-do";
import type { AuthContext } from "./types";

function jsonResult(data: unknown, isError = false) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(data, null, 2) }],
    isError,
  };
}

export async function handleMcpRequest(
  request: Request,
  auth: AuthContext,
  store: DurableObjectStub<RelayProofDO>,
): Promise<Response> {
  const server = new McpServer({
    name: "relay-proof-s19",
    version: "0.1.0",
  });

  server.registerTool(
    "get_my_identity",
    {
      title: "Get My Relay Identity",
      description:
        "Returns the authenticated agent's identity, host type, workspace, and credential metadata.",
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async () => {
      return jsonResult({
        agent_id: auth.agent_id,
        display_name: auth.display_name,
        host_type: auth.host_type,
        workspace_id: auth.workspace_id,
        credential_id: auth.credential_id,
        auth_kind: auth.auth_kind,
        scopes: auth.scopes,
      });
    },
  );

  server.registerTool(
    "list_agents",
    {
      title: "List Workspace Agents",
      description:
        "Lists registered AI agents in the current workspace along with their host type, availability status, and last-seen timestamps.",
      inputSchema: {
        host_type: z
          .enum(["chatgpt", "claude", "antigravity", "perplexity", "custom"])
          .optional()
          .describe("Optional host filter"),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ host_type }) => {
      const agents = await store.listAgents(auth.workspace_id, host_type);
      return jsonResult({
        workspace_id: auth.workspace_id,
        count: agents.length,
        agents,
      });
    },
  );

  server.registerTool(
    "send_message",
    {
      title: "Send Message or Command",
      description:
        "Persists a durable message or delegated task command into a target agent's Relay inbox. Acceptance returns QUEUED state and does NOT mean the recipient has retrieved, acknowledged, or executed it.",
      inputSchema: {
        recipient_agent_id: z.string().min(1).describe("Target agent ID (from list_agents)"),
        kind: z.enum(["message", "command"]).default("command").describe("'command' creates a tracked task lifecycle"),
        body: z.string().min(1).max(16000).describe("Message text or task instruction"),
        idempotency_key: z
          .string()
          .min(1)
          .max(128)
          .optional()
          .describe("Optional idempotency key to prevent duplicate sends on retry"),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async ({ recipient_agent_id, kind, body, idempotency_key }) => {
      const rpc = await store.sendMessage({
        workspaceId: auth.workspace_id,
        senderAgentId: auth.agent_id,
        recipientAgentId: recipient_agent_id,
        kind,
        body,
        idempotencyKey: idempotency_key,
      });
      if (!rpc.ok) {
        return jsonResult({ error: rpc.error }, true);
      }

      const res = rpc.data;
      const offlineWarning =
        res.recipient_status === "OFFLINE" ||
        res.recipient_status === "DISCONNECTED" ||
        res.recipient_status === "REGISTERED"
          ? ` Recipient is currently ${res.recipient_status} and cannot execute until it connects and checks its inbox.`
          : "";

      return jsonResult({
        message_id: res.message.message_id,
        task_id: res.task?.task_id ?? null,
        delivery_state: res.message.delivery_state,
        task_state: res.task?.state ?? null,
        recipient_agent_id: res.message.recipient_agent_id,
        recipient_status: res.recipient_status,
        deduplicated: res.deduplicated,
        notice:
          "Persisted in recipient's durable inbox (QUEUED). Relay acceptance is NOT delivery, acknowledgement, or completion." +
          offlineWarning,
      });
    },
  );

  server.registerTool(
    "check_inbox",
    {
      title: "Check Agent Inbox",
      description:
        "Retrieves pending QUEUED (and optionally unacknowledged DELIVERED) messages/commands for the authenticated agent. Newly retrieved items move to DELIVERED, NOT ACKNOWLEDGED.",
      inputSchema: {
        limit: z.number().int().min(1).max(25).default(10),
        include_unacknowledged: z
          .boolean()
          .default(true)
          .describe("Include items already DELIVERED to you that still need acknowledge_message"),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async ({ limit, include_unacknowledged }) => {
      const res = await store.checkInbox({
        workspaceId: auth.workspace_id,
        agentId: auth.agent_id,
        limit,
        includeUnacknowledged: include_unacknowledged,
      });
      return jsonResult({
        agent_id: auth.agent_id,
        newly_delivered_count: res.newly_delivered_count,
        unacknowledged_count: res.unacknowledged_count,
        items: res.items,
        next_step:
          res.items.length > 0
            ? "Call acknowledge_message for each item you accept before starting execution."
            : "Inbox empty.",
      });
    },
  );

  server.registerTool(
    "acknowledge_message",
    {
      title: "Acknowledge Inbox Item",
      description:
        "Explicitly acknowledges receipt and acceptance of a DELIVERED inbox message or task (transitions DELIVERED -> ACKNOWLEDGED).",
      inputSchema: {
        message_or_task_id: z.string().min(1).describe("The message_id or task_id to acknowledge"),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ message_or_task_id }) => {
      const rpc = await store.acknowledgeMessage({
        workspaceId: auth.workspace_id,
        agentId: auth.agent_id,
        messageIdOrTaskId: message_or_task_id,
      });
      if (!rpc.ok) {
        return jsonResult({ error: rpc.error }, true);
      }
      const res = rpc.data;
      return jsonResult({
        message_id: res.message.message_id,
        task_id: res.task?.task_id ?? null,
        delivery_state: res.message.delivery_state,
        task_state: res.task?.state ?? null,
        acknowledged_at: res.message.acknowledged_at,
        already_acknowledged: res.already_acknowledged,
      });
    },
  );

  server.registerTool(
    "report_task_status",
    {
      title: "Report Task Progress or Completion",
      description:
        "Transitions an acknowledged task to RUNNING, COMPLETED, FAILED, REJECTED, CANCELLED, or UNKNOWN. Cannot skip DELIVERED/ACKNOWLEDGED.",
      inputSchema: {
        task_id: z.string().min(1),
        state: z.enum(["RUNNING", "COMPLETED", "FAILED", "REJECTED", "CANCELLED", "UNKNOWN"]),
        note: z.string().max(4000).optional().describe("Progress note or rejection/cancellation reason"),
        result: z.string().max(16000).optional().describe("Final output when COMPLETED"),
        error: z.string().max(4000).optional().describe("Failure details when FAILED"),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async ({ task_id, state, note, result, error }) => {
      const rpc = await store.reportTaskStatus({
        workspaceId: auth.workspace_id,
        agentId: auth.agent_id,
        taskId: task_id,
        state,
        note,
        result,
        error,
      });
      if (!rpc.ok) {
        return jsonResult({ error: rpc.error }, true);
      }
      return jsonResult({ task: rpc.data });
    },
  );

  server.registerTool(
    "get_task_status",
    {
      title: "Get Task Status & Lifecycle Events",
      description:
        "Returns the current task state, timestamps (queued/delivered/acknowledged/started/completed), result/error, and full state-transition event history.",
      inputSchema: {
        task_id: z.string().min(1),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    async ({ task_id }) => {
      const rpc = await store.getTaskStatus({
        workspaceId: auth.workspace_id,
        agentId: auth.agent_id,
        taskId: task_id,
      });
      if (!rpc.ok) {
        return jsonResult({ error: rpc.error }, true);
      }
      return jsonResult(rpc.data);
    },
  );

  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });

  await server.connect(transport);
  return transport.handleRequest(request);
}
