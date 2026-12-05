import { DurableObject } from "cloudflare:workers";
import { generateId } from "./crypto";
import {
  AgentHost,
  AgentRecord,
  AgentStatus,
  AuditLogRecord,
  AuthContext,
  CredentialRecord,
  MessageRecord,
  TaskEventRecord,
  TaskRecord,
  TaskState,
  canTransitionTask,
} from "./types";

export interface ProofEnv {
  RELAY_PROOF_DO: DurableObjectNamespace<RelayProofDO>;
  RELAY_ADMIN_SECRET?: string;
  RELAY_ENVIRONMENT?: string;
}

export interface SendMessageInput {
  workspaceId: string;
  senderAgentId: string;
  recipientAgentId: string;
  kind: "message" | "command";
  body: string;
  idempotencyKey?: string;
}

export type RpcResult<T> = { ok: true; data: T } | { ok: false; error: string };

export type SendMessageResult = {
  message: MessageRecord;
  task: TaskRecord | null;
  recipient_status: AgentStatus;
  deduplicated: boolean;
};

export class RelayProofDO extends DurableObject<ProofEnv> {
  constructor(ctx: DurableObjectState, env: ProofEnv) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS agents (
          agent_id TEXT PRIMARY KEY,
          workspace_id TEXT NOT NULL,
          display_name TEXT NOT NULL,
          host_type TEXT NOT NULL,
          status TEXT NOT NULL,
          last_seen_at INTEGER,
          last_inbox_check_at INTEGER,
          created_at INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_agents_ws ON agents(workspace_id);

        CREATE TABLE IF NOT EXISTS credentials (
          credential_id TEXT PRIMARY KEY,
          agent_id TEXT NOT NULL,
          workspace_id TEXT NOT NULL,
          auth_kind TEXT NOT NULL,
          token_hash TEXT NOT NULL UNIQUE,
          refresh_token_hash TEXT UNIQUE,
          scopes TEXT NOT NULL,
          client_id TEXT,
          revoked_at INTEGER,
          created_at INTEGER NOT NULL,
          expires_at INTEGER
        );

        CREATE INDEX IF NOT EXISTS idx_creds_ws ON credentials(workspace_id, agent_id);

        CREATE TABLE IF NOT EXISTS oauth_clients (
          client_id TEXT PRIMARY KEY,
          client_name TEXT,
          redirect_uris TEXT NOT NULL,
          grant_types TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS oauth_codes (
          code_hash TEXT PRIMARY KEY,
          client_id TEXT NOT NULL,
          redirect_uri TEXT NOT NULL,
          code_challenge TEXT NOT NULL,
          agent_id TEXT NOT NULL,
          workspace_id TEXT NOT NULL,
          scopes TEXT NOT NULL,
          expires_at INTEGER NOT NULL,
          used_at INTEGER
        );

        CREATE TABLE IF NOT EXISTS messages (
          message_id TEXT PRIMARY KEY,
          workspace_id TEXT NOT NULL,
          sender_agent_id TEXT NOT NULL,
          recipient_agent_id TEXT NOT NULL,
          kind TEXT NOT NULL,
          body TEXT NOT NULL,
          idempotency_key TEXT,
          task_id TEXT,
          delivery_state TEXT NOT NULL,
          delivered_at INTEGER,
          acknowledged_at INTEGER,
          created_at INTEGER NOT NULL
        );

        CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_idem
          ON messages(workspace_id, sender_agent_id, idempotency_key)
          WHERE idempotency_key IS NOT NULL;

        CREATE INDEX IF NOT EXISTS idx_messages_inbox
          ON messages(workspace_id, recipient_agent_id, delivery_state, created_at);

        CREATE TABLE IF NOT EXISTS tasks (
          task_id TEXT PRIMARY KEY,
          workspace_id TEXT NOT NULL,
          message_id TEXT NOT NULL,
          sender_agent_id TEXT NOT NULL,
          recipient_agent_id TEXT NOT NULL,
          instruction TEXT NOT NULL,
          state TEXT NOT NULL,
          progress_note TEXT,
          result TEXT,
          error TEXT,
          created_at INTEGER NOT NULL,
          delivered_at INTEGER,
          acknowledged_at INTEGER,
          started_at INTEGER,
          completed_at INTEGER,
          updated_at INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_tasks_ws ON tasks(workspace_id, state, updated_at);

        CREATE TABLE IF NOT EXISTS task_events (
          event_id INTEGER PRIMARY KEY AUTOINCREMENT,
          task_id TEXT NOT NULL,
          workspace_id TEXT NOT NULL,
          actor_agent_id TEXT NOT NULL,
          from_state TEXT,
          to_state TEXT NOT NULL,
          note TEXT,
          created_at INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_task_events_task ON task_events(task_id, event_id);

        CREATE TABLE IF NOT EXISTS audit_log (
          log_id INTEGER PRIMARY KEY AUTOINCREMENT,
          event_type TEXT NOT NULL,
          agent_id TEXT,
          host_type TEXT,
          detail TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
      `);
    });
  }

  private logAudit(eventType: string, agentId: string | null, hostType: string | null, detail: string): void {
    this.ctx.storage.sql.exec(
      "INSERT INTO audit_log (event_type, agent_id, host_type, detail, created_at) VALUES (?, ?, ?, ?, ?)",
      eventType,
      agentId,
      hostType,
      detail,
      Date.now(),
    );
  }

  async ping(): Promise<{ ok: boolean; now: number; agentCount: number }> {
    const row = this.ctx.storage.sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM agents").one();
    return { ok: true, now: Date.now(), agentCount: row.cnt };
  }

  async upsertAgent(input: {
    workspaceId: string;
    agentId: string;
    displayName: string;
    hostType: AgentHost;
    status?: AgentStatus;
  }): Promise<AgentRecord> {
    const now = Date.now();
    const existing = this.ctx.storage.sql
      .exec<AgentRecord>(
        "SELECT * FROM agents WHERE agent_id = ? AND workspace_id = ?",
        input.agentId,
        input.workspaceId,
      )
      .toArray();

    if (existing.length > 0) {
      this.ctx.storage.sql.exec(
        "UPDATE agents SET display_name = ?, host_type = ?, status = ? WHERE agent_id = ? AND workspace_id = ?",
        input.displayName,
        input.hostType,
        input.status ?? existing[0].status,
        input.agentId,
        input.workspaceId,
      );
    } else {
      this.ctx.storage.sql.exec(
        `INSERT INTO agents (agent_id, workspace_id, display_name, host_type, status, last_seen_at, last_inbox_check_at, created_at)
         VALUES (?, ?, ?, ?, ?, NULL, NULL, ?)`,
        input.agentId,
        input.workspaceId,
        input.displayName,
        input.hostType,
        input.status ?? "REGISTERED",
        now,
      );
      this.logAudit("agent.registered", input.agentId, input.hostType, `Registered ${input.displayName}`);
    }

    return this.ctx.storage.sql
      .exec<AgentRecord>("SELECT * FROM agents WHERE agent_id = ?", input.agentId)
      .one();
  }

  async createBearerCredential(input: {
    workspaceId: string;
    agentId: string;
    tokenHash: string;
    scopes: string[];
  }): Promise<CredentialRecord> {
    const now = Date.now();
    const credentialId = generateId("cred");
    this.ctx.storage.sql.exec(
      `INSERT INTO credentials (credential_id, agent_id, workspace_id, auth_kind, token_hash, refresh_token_hash, scopes, client_id, revoked_at, created_at, expires_at)
       VALUES (?, ?, ?, 'bearer_token', ?, NULL, ?, NULL, NULL, ?, NULL)`,
      credentialId,
      input.agentId,
      input.workspaceId,
      input.tokenHash,
      input.scopes.join(" "),
      now,
    );
    this.logAudit("credential.issued", input.agentId, null, `Issued bearer credential ${credentialId}`);
    return this.ctx.storage.sql
      .exec<CredentialRecord>(
        `SELECT credential_id, agent_id, workspace_id, auth_kind, scopes, client_id, revoked_at, created_at, expires_at
         FROM credentials WHERE credential_id = ?`,
        credentialId,
      )
      .one();
  }

  async registerOAuthClient(input: {
    clientId: string;
    clientName?: string;
    redirectUris: string[];
    grantTypes: string[];
  }): Promise<{ client_id: string; client_name: string | null; redirect_uris: string[]; grant_types: string[] }> {
    const now = Date.now();
    this.ctx.storage.sql.exec(
      `INSERT OR REPLACE INTO oauth_clients (client_id, client_name, redirect_uris, grant_types, created_at)
       VALUES (?, ?, ?, ?, ?)`,
      input.clientId,
      input.clientName ?? null,
      JSON.stringify(input.redirectUris),
      JSON.stringify(input.grantTypes),
      now,
    );
    this.logAudit("oauth.client_registered", null, null, `Registered client ${input.clientId}`);
    return {
      client_id: input.clientId,
      client_name: input.clientName ?? null,
      redirect_uris: input.redirectUris,
      grant_types: input.grantTypes,
    };
  }

  async getOAuthClient(
    clientId: string,
  ): Promise<{ client_id: string; client_name: string | null; redirect_uris: string[]; grant_types: string[] } | null> {
    const rows = this.ctx.storage.sql
      .exec<{ client_id: string; client_name: string | null; redirect_uris: string; grant_types: string }>(
        "SELECT client_id, client_name, redirect_uris, grant_types FROM oauth_clients WHERE client_id = ?",
        clientId,
      )
      .toArray();
    if (rows.length === 0) return null;
    const row = rows[0];
    return {
      client_id: row.client_id,
      client_name: row.client_name,
      redirect_uris: JSON.parse(row.redirect_uris) as string[],
      grant_types: JSON.parse(row.grant_types) as string[],
    };
  }

  async createOAuthCode(input: {
    codeHash: string;
    clientId: string;
    redirectUri: string;
    codeChallenge: string;
    agentId: string;
    workspaceId: string;
    scopes: string[];
    expiresAt: number;
  }): Promise<void> {
    this.ctx.storage.sql.exec(
      `INSERT INTO oauth_codes (code_hash, client_id, redirect_uri, code_challenge, agent_id, workspace_id, scopes, expires_at, used_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      input.codeHash,
      input.clientId,
      input.redirectUri,
      input.codeChallenge,
      input.agentId,
      input.workspaceId,
      input.scopes.join(" "),
      input.expiresAt,
    );
  }

  async consumeOAuthCode(input: {
    codeHash: string;
    clientId: string;
    redirectUri: string;
  }): Promise<{
    code_challenge: string;
    agent_id: string;
    workspace_id: string;
    scopes: string;
  } | null> {
    const now = Date.now();
    const rows = this.ctx.storage.sql
      .exec<{
        code_challenge: string;
        agent_id: string;
        workspace_id: string;
        scopes: string;
        client_id: string;
        redirect_uri: string;
        expires_at: number;
        used_at: number | null;
      }>("SELECT * FROM oauth_codes WHERE code_hash = ?", input.codeHash)
      .toArray();

    if (rows.length === 0) return null;
    const row = rows[0];
    if (
      row.used_at !== null ||
      row.expires_at < now ||
      row.client_id !== input.clientId ||
      row.redirect_uri !== input.redirectUri
    ) {
      return null;
    }

    this.ctx.storage.sql.exec("UPDATE oauth_codes SET used_at = ? WHERE code_hash = ?", now, input.codeHash);
    return {
      code_challenge: row.code_challenge,
      agent_id: row.agent_id,
      workspace_id: row.workspace_id,
      scopes: row.scopes,
    };
  }

  async issueOAuthCredential(input: {
    workspaceId: string;
    agentId: string;
    clientId: string;
    tokenHash: string;
    refreshTokenHash: string;
    scopes: string[];
    expiresAt: number;
  }): Promise<CredentialRecord> {
    const now = Date.now();
    const credentialId = generateId("cred");
    this.ctx.storage.sql.exec(
      `INSERT INTO credentials (credential_id, agent_id, workspace_id, auth_kind, token_hash, refresh_token_hash, scopes, client_id, revoked_at, created_at, expires_at)
       VALUES (?, ?, ?, 'oauth', ?, ?, ?, ?, NULL, ?, ?)`,
      credentialId,
      input.agentId,
      input.workspaceId,
      input.tokenHash,
      input.refreshTokenHash,
      input.scopes.join(" "),
      input.clientId,
      now,
      input.expiresAt,
    );
    this.logAudit("oauth.token_issued", input.agentId, null, `Issued OAuth credential ${credentialId}`);
    return this.ctx.storage.sql
      .exec<CredentialRecord>(
        `SELECT credential_id, agent_id, workspace_id, auth_kind, scopes, client_id, revoked_at, created_at, expires_at
         FROM credentials WHERE credential_id = ?`,
        credentialId,
      )
      .one();
  }

  async rotateOAuthToken(input: {
    oldRefreshHash: string;
    newTokenHash: string;
    newRefreshHash: string;
    newExpiresAt: number;
    clientId?: string;
  }): Promise<{ credential_id: string; scopes: string } | null> {
    const rows = this.ctx.storage.sql
      .exec<{ credential_id: string; agent_id: string; client_id: string | null; scopes: string; revoked_at: number | null }>(
        "SELECT credential_id, agent_id, client_id, scopes, revoked_at FROM credentials WHERE refresh_token_hash = ?",
        input.oldRefreshHash,
      )
      .toArray();
    if (rows.length === 0) return null;
    const row = rows[0];
    if (row.revoked_at !== null) return null;
    if (input.clientId && row.client_id && row.client_id !== input.clientId) return null;

    this.ctx.storage.sql.exec(
      "UPDATE credentials SET token_hash = ?, refresh_token_hash = ?, expires_at = ? WHERE credential_id = ?",
      input.newTokenHash,
      input.newRefreshHash,
      input.newExpiresAt,
      row.credential_id,
    );
    this.logAudit("oauth.token_refreshed", row.agent_id, null, `Refreshed credential ${row.credential_id}`);
    return { credential_id: row.credential_id, scopes: row.scopes };
  }

  async authenticateTokenHash(tokenHash: string): Promise<AuthContext | null> {
    const now = Date.now();
    const rows = this.ctx.storage.sql
      .exec<{
        credential_id: string;
        agent_id: string;
        workspace_id: string;
        auth_kind: "oauth" | "bearer_token";
        scopes: string;
        revoked_at: number | null;
        expires_at: number | null;
        host_type: AgentHost;
        display_name: string;
        agent_status: AgentStatus;
      }>(
        `SELECT c.credential_id, c.agent_id, c.workspace_id, c.auth_kind, c.scopes, c.revoked_at, c.expires_at,
                a.host_type, a.display_name, a.status AS agent_status
         FROM credentials c
         JOIN agents a ON a.agent_id = c.agent_id AND a.workspace_id = c.workspace_id
         WHERE c.token_hash = ?`,
        tokenHash,
      )
      .toArray();

    if (rows.length === 0) return null;
    const row = rows[0];
    if (row.revoked_at !== null) {
      this.logAudit("auth.rejected_revoked", row.agent_id, row.host_type, `Rejected revoked credential ${row.credential_id}`);
      return null;
    }
    if (row.expires_at !== null && row.expires_at < now) {
      this.logAudit("auth.rejected_expired", row.agent_id, row.host_type, `Rejected expired credential ${row.credential_id}`);
      return null;
    }

    const nextStatus: AgentStatus =
      row.agent_status === "REGISTERED" || row.agent_status === "OFFLINE" || row.agent_status === "DISCONNECTED"
        ? "AVAILABLE"
        : row.agent_status;

    this.ctx.storage.sql.exec(
      "UPDATE agents SET last_seen_at = ?, status = ? WHERE agent_id = ?",
      now,
      nextStatus,
      row.agent_id,
    );

    return {
      credential_id: row.credential_id,
      agent_id: row.agent_id,
      workspace_id: row.workspace_id,
      host_type: row.host_type,
      display_name: row.display_name,
      auth_kind: row.auth_kind,
      scopes: row.scopes.split(/\s+/).filter(Boolean),
    };
  }

  async revokeCredential(workspaceId: string, credentialId: string): Promise<boolean> {
    const rows = this.ctx.storage.sql
      .exec<{ credential_id: string; agent_id: string; revoked_at: number | null }>(
        "SELECT credential_id, agent_id, revoked_at FROM credentials WHERE credential_id = ? AND workspace_id = ?",
        credentialId,
        workspaceId,
      )
      .toArray();
    if (rows.length === 0) return false;
    const now = Date.now();
    this.ctx.storage.sql.exec(
      "UPDATE credentials SET revoked_at = ? WHERE credential_id = ? AND revoked_at IS NULL",
      now,
      credentialId,
    );
    this.logAudit("credential.revoked", rows[0].agent_id, null, `Revoked credential ${credentialId}`);
    return true;
  }

  async setAgentStatus(workspaceId: string, agentId: string, status: AgentStatus): Promise<AgentRecord | null> {
    const rows = this.ctx.storage.sql
      .exec<AgentRecord>("SELECT * FROM agents WHERE agent_id = ? AND workspace_id = ?", agentId, workspaceId)
      .toArray();
    if (rows.length === 0) return null;
    this.ctx.storage.sql.exec(
      "UPDATE agents SET status = ? WHERE agent_id = ? AND workspace_id = ?",
      status,
      agentId,
      workspaceId,
    );
    this.logAudit("agent.status_changed", agentId, rows[0].host_type, `Status manually set to ${status}`);
    return this.ctx.storage.sql
      .exec<AgentRecord>("SELECT * FROM agents WHERE agent_id = ?", agentId)
      .one();
  }

  async listAgents(workspaceId: string, hostType?: AgentHost): Promise<AgentRecord[]> {
    if (hostType) {
      return this.ctx.storage.sql
        .exec<AgentRecord>(
          "SELECT * FROM agents WHERE workspace_id = ? AND host_type = ? ORDER BY created_at ASC",
          workspaceId,
          hostType,
        )
        .toArray();
    }
    return this.ctx.storage.sql
      .exec<AgentRecord>("SELECT * FROM agents WHERE workspace_id = ? ORDER BY created_at ASC", workspaceId)
      .toArray();
  }

  async sendMessage(input: SendMessageInput): Promise<RpcResult<SendMessageResult>> {
    if (input.idempotencyKey) {
      const existingMsg = this.ctx.storage.sql
        .exec<MessageRecord>(
          "SELECT * FROM messages WHERE workspace_id = ? AND sender_agent_id = ? AND idempotency_key = ?",
          input.workspaceId,
          input.senderAgentId,
          input.idempotencyKey,
        )
        .toArray();

      if (existingMsg.length > 0) {
        const msg = existingMsg[0];
        const existingTask = msg.task_id
          ? this.ctx.storage.sql.exec<TaskRecord>("SELECT * FROM tasks WHERE task_id = ?", msg.task_id).toArray()[0] ??
            null
          : null;
        const recipient = this.ctx.storage.sql
          .exec<{ status: AgentStatus }>("SELECT status FROM agents WHERE agent_id = ?", msg.recipient_agent_id)
          .toArray();
        return {
          ok: true,
          data: {
            message: msg,
            task: existingTask,
            recipient_status: recipient[0]?.status ?? "OFFLINE",
            deduplicated: true,
          },
        };
      }
    }

    const recipients = this.ctx.storage.sql
      .exec<AgentRecord>(
        "SELECT * FROM agents WHERE agent_id = ? AND workspace_id = ?",
        input.recipientAgentId,
        input.workspaceId,
      )
      .toArray();
    if (recipients.length === 0) {
      return {
        ok: false,
        error: `Recipient agent '${input.recipientAgentId}' not found in workspace '${input.workspaceId}'.`,
      };
    }
    const recipient = recipients[0];

    const now = Date.now();
    const messageId = generateId("msg");
    const taskId = input.kind === "command" ? generateId("task") : null;

    this.ctx.storage.sql.exec(
      `INSERT INTO messages (message_id, workspace_id, sender_agent_id, recipient_agent_id, kind, body, idempotency_key, task_id, delivery_state, delivered_at, acknowledged_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'QUEUED', NULL, NULL, ?)`,
      messageId,
      input.workspaceId,
      input.senderAgentId,
      input.recipientAgentId,
      input.kind,
      input.body,
      input.idempotencyKey ?? null,
      taskId,
      now,
    );

    let task: TaskRecord | null = null;
    if (taskId) {
      this.ctx.storage.sql.exec(
        `INSERT INTO tasks (task_id, workspace_id, message_id, sender_agent_id, recipient_agent_id, instruction, state, progress_note, result, error, created_at, delivered_at, acknowledged_at, started_at, completed_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 'QUEUED', NULL, NULL, NULL, ?, NULL, NULL, NULL, NULL, ?)`,
        taskId,
        input.workspaceId,
        messageId,
        input.senderAgentId,
        input.recipientAgentId,
        input.body,
        now,
        now,
      );
      this.ctx.storage.sql.exec(
        "INSERT INTO task_events (task_id, workspace_id, actor_agent_id, from_state, to_state, note, created_at) VALUES (?, ?, ?, NULL, 'CREATED', 'Command created', ?)",
        taskId,
        input.workspaceId,
        input.senderAgentId,
        now,
      );
      this.ctx.storage.sql.exec(
        "INSERT INTO task_events (task_id, workspace_id, actor_agent_id, from_state, to_state, note, created_at) VALUES (?, ?, ?, 'CREATED', 'QUEUED', 'Persisted in durable inbox', ?)",
        taskId,
        input.workspaceId,
        input.senderAgentId,
        now,
      );
      task = this.ctx.storage.sql.exec<TaskRecord>("SELECT * FROM tasks WHERE task_id = ?", taskId).one();
    }

    this.logAudit(
      input.kind === "command" ? "task.queued" : "message.queued",
      input.senderAgentId,
      null,
      `Queued ${messageId}${taskId ? ` (${taskId})` : ""} -> ${input.recipientAgentId} (recipient status: ${recipient.status})`,
    );

    const message = this.ctx.storage.sql
      .exec<MessageRecord>("SELECT * FROM messages WHERE message_id = ?", messageId)
      .one();

    return {
      ok: true,
      data: {
        message,
        task,
        recipient_status: recipient.status,
        deduplicated: false,
      },
    };
  }

  async checkInbox(input: {
    workspaceId: string;
    agentId: string;
    limit: number;
    includeUnacknowledged: boolean;
  }): Promise<{ items: MessageRecord[]; newly_delivered_count: number; unacknowledged_count: number }> {
    const now = Date.now();
    this.ctx.storage.sql.exec(
      "UPDATE agents SET last_inbox_check_at = ?, last_seen_at = ?, status = 'AVAILABLE' WHERE agent_id = ? AND workspace_id = ?",
      now,
      now,
      input.agentId,
      input.workspaceId,
    );

    const statesClause = input.includeUnacknowledged ? "('QUEUED', 'DELIVERED')" : "('QUEUED')";
    const rows = this.ctx.storage.sql
      .exec<MessageRecord>(
        `SELECT * FROM messages
         WHERE workspace_id = ? AND recipient_agent_id = ? AND delivery_state IN ${statesClause}
         ORDER BY created_at ASC
         LIMIT ?`,
        input.workspaceId,
        input.agentId,
        input.limit,
      )
      .toArray();

    let newlyDelivered = 0;
    const updatedItems: MessageRecord[] = [];
    for (const row of rows) {
      if (row.delivery_state === "QUEUED") {
        newlyDelivered += 1;
        this.ctx.storage.sql.exec(
          "UPDATE messages SET delivery_state = 'DELIVERED', delivered_at = ? WHERE message_id = ? AND delivery_state = 'QUEUED'",
          now,
          row.message_id,
        );
        if (row.task_id) {
          this.ctx.storage.sql.exec(
            "UPDATE tasks SET state = 'DELIVERED', delivered_at = ?, updated_at = ? WHERE task_id = ? AND state = 'QUEUED'",
            now,
            now,
            row.task_id,
          );
          this.ctx.storage.sql.exec(
            "INSERT INTO task_events (task_id, workspace_id, actor_agent_id, from_state, to_state, note, created_at) VALUES (?, ?, ?, 'QUEUED', 'DELIVERED', 'Retrieved via check_inbox (not yet acknowledged)', ?)",
            row.task_id,
            input.workspaceId,
            input.agentId,
            now,
          );
        }
        updatedItems.push({ ...row, delivery_state: "DELIVERED", delivered_at: now });
      } else {
        updatedItems.push(row);
      }
    }

    const unackRow = this.ctx.storage.sql
      .exec<{ cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM messages WHERE workspace_id = ? AND recipient_agent_id = ? AND delivery_state = 'DELIVERED'",
        input.workspaceId,
        input.agentId,
      )
      .one();

    if (newlyDelivered > 0) {
      this.logAudit("inbox.delivered", input.agentId, null, `Delivered ${newlyDelivered} item(s) on check_inbox`);
    }

    return {
      items: updatedItems,
      newly_delivered_count: newlyDelivered,
      unacknowledged_count: unackRow.cnt,
    };
  }

  async acknowledgeMessage(input: {
    workspaceId: string;
    agentId: string;
    messageIdOrTaskId: string;
  }): Promise<RpcResult<{ message: MessageRecord; task: TaskRecord | null; already_acknowledged: boolean }>> {
    const rows = this.ctx.storage.sql
      .exec<MessageRecord>(
        `SELECT * FROM messages
         WHERE workspace_id = ? AND recipient_agent_id = ? AND (message_id = ? OR task_id = ?)`,
        input.workspaceId,
        input.agentId,
        input.messageIdOrTaskId,
        input.messageIdOrTaskId,
      )
      .toArray();

    if (rows.length === 0) {
      return {
        ok: false,
        error: `Inbox item '${input.messageIdOrTaskId}' not found for agent '${input.agentId}'.`,
      };
    }

    const msg = rows[0];
    if (msg.delivery_state === "ACKNOWLEDGED") {
      const task = msg.task_id
        ? this.ctx.storage.sql.exec<TaskRecord>("SELECT * FROM tasks WHERE task_id = ?", msg.task_id).toArray()[0] ?? null
        : null;
      return { ok: true, data: { message: msg, task, already_acknowledged: true } };
    }

    if (msg.delivery_state !== "DELIVERED") {
      return {
        ok: false,
        error: `Cannot acknowledge item '${msg.message_id}' in state '${msg.delivery_state}'. Retrieve it via check_inbox first.`,
      };
    }

    const now = Date.now();
    this.ctx.storage.sql.exec(
      "UPDATE messages SET delivery_state = 'ACKNOWLEDGED', acknowledged_at = ? WHERE message_id = ?",
      now,
      msg.message_id,
    );

    let task: TaskRecord | null = null;
    if (msg.task_id) {
      const existingTask = this.ctx.storage.sql
        .exec<TaskRecord>("SELECT * FROM tasks WHERE task_id = ?", msg.task_id)
        .one();
      if (!canTransitionTask(existingTask.state, "ACKNOWLEDGED")) {
        return {
          ok: false,
          error: `Cannot acknowledge task '${existingTask.task_id}' from state '${existingTask.state}'.`,
        };
      }
      this.ctx.storage.sql.exec(
        "UPDATE tasks SET state = 'ACKNOWLEDGED', acknowledged_at = ?, updated_at = ? WHERE task_id = ?",
        now,
        now,
        msg.task_id,
      );
      this.ctx.storage.sql.exec(
        "INSERT INTO task_events (task_id, workspace_id, actor_agent_id, from_state, to_state, note, created_at) VALUES (?, ?, ?, ?, 'ACKNOWLEDGED', 'Recipient accepted responsibility', ?)",
        msg.task_id,
        input.workspaceId,
        input.agentId,
        existingTask.state,
        now,
      );
      task = this.ctx.storage.sql.exec<TaskRecord>("SELECT * FROM tasks WHERE task_id = ?", msg.task_id).one();
    }

    this.logAudit("message.acknowledged", input.agentId, null, `Acknowledged ${msg.message_id}`);
    const updatedMsg = this.ctx.storage.sql
      .exec<MessageRecord>("SELECT * FROM messages WHERE message_id = ?", msg.message_id)
      .one();

    return { ok: true, data: { message: updatedMsg, task, already_acknowledged: false } };
  }

  async reportTaskStatus(input: {
    workspaceId: string;
    agentId: string;
    taskId: string;
    state: "RUNNING" | "COMPLETED" | "FAILED" | "REJECTED" | "CANCELLED" | "UNKNOWN";
    note?: string;
    result?: string;
    error?: string;
  }): Promise<RpcResult<TaskRecord>> {
    const rows = this.ctx.storage.sql
      .exec<TaskRecord>("SELECT * FROM tasks WHERE task_id = ? AND workspace_id = ?", input.taskId, input.workspaceId)
      .toArray();
    if (rows.length === 0) {
      return { ok: false, error: `Task '${input.taskId}' not found.` };
    }
    const task = rows[0];

    const isRecipient = task.recipient_agent_id === input.agentId;
    const isSender = task.sender_agent_id === input.agentId;
    if (input.state === "CANCELLED") {
      if (!isSender && !isRecipient) {
        return { ok: false, error: `Agent '${input.agentId}' is not authorized to cancel task '${input.taskId}'.` };
      }
    } else if (!isRecipient) {
      return { ok: false, error: `Only recipient '${task.recipient_agent_id}' may report status '${input.state}'.` };
    }

    if (!canTransitionTask(task.state, input.state)) {
      return {
        ok: false,
        error: `Invalid task state transition '${task.state}' -> '${input.state}'. Delivery/acknowledgement cannot be skipped.`,
      };
    }

    const now = Date.now();
    const startedAt = input.state === "RUNNING" && task.started_at === null ? now : task.started_at;
    const isTerminal =
      input.state === "COMPLETED" ||
      input.state === "FAILED" ||
      input.state === "REJECTED" ||
      input.state === "CANCELLED";
    const completedAt = isTerminal ? now : task.completed_at;

    this.ctx.storage.sql.exec(
      `UPDATE tasks
       SET state = ?, progress_note = COALESCE(?, progress_note), result = COALESCE(?, result), error = COALESCE(?, error),
           started_at = ?, completed_at = ?, updated_at = ?
       WHERE task_id = ?`,
      input.state,
      input.note ?? null,
      input.result ?? null,
      input.error ?? null,
      startedAt,
      completedAt,
      now,
      task.task_id,
    );

    this.ctx.storage.sql.exec(
      "INSERT INTO task_events (task_id, workspace_id, actor_agent_id, from_state, to_state, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
      task.task_id,
      input.workspaceId,
      input.agentId,
      task.state,
      input.state,
      input.note ?? input.result ?? input.error ?? null,
      now,
    );

    this.logAudit("task.status_updated", input.agentId, null, `Task ${task.task_id}: ${task.state} -> ${input.state}`);
    const updatedTask = this.ctx.storage.sql.exec<TaskRecord>("SELECT * FROM tasks WHERE task_id = ?", task.task_id).one();
    return { ok: true, data: updatedTask };
  }

  async getTaskStatus(input: {
    workspaceId: string;
    agentId: string;
    taskId: string;
  }): Promise<RpcResult<{ task: TaskRecord; events: TaskEventRecord[] }>> {
    const rows = this.ctx.storage.sql
      .exec<TaskRecord>("SELECT * FROM tasks WHERE task_id = ? AND workspace_id = ?", input.taskId, input.workspaceId)
      .toArray();
    if (rows.length === 0) {
      return { ok: false, error: `Task '${input.taskId}' not found.` };
    }
    const task = rows[0];
    if (task.sender_agent_id !== input.agentId && task.recipient_agent_id !== input.agentId) {
      return {
        ok: false,
        error: `Agent '${input.agentId}' is not authorized to inspect task '${input.taskId}'.`,
      };
    }
    const events = this.ctx.storage.sql
      .exec<TaskEventRecord>("SELECT * FROM task_events WHERE task_id = ? ORDER BY event_id ASC", task.task_id)
      .toArray();
    return { ok: true, data: { task, events } };
  }

  async getSnapshot(workspaceId: string): Promise<{
    agents: AgentRecord[];
    credentials: CredentialRecord[];
    messages: MessageRecord[];
    tasks: TaskRecord[];
    auditLogs: AuditLogRecord[];
  }> {
    return {
      agents: this.ctx.storage.sql
        .exec<AgentRecord>("SELECT * FROM agents WHERE workspace_id = ? ORDER BY created_at DESC", workspaceId)
        .toArray(),
      credentials: this.ctx.storage.sql
        .exec<CredentialRecord>(
          `SELECT credential_id, agent_id, workspace_id, auth_kind, scopes, client_id, revoked_at, created_at, expires_at
           FROM credentials WHERE workspace_id = ? ORDER BY created_at DESC`,
          workspaceId,
        )
        .toArray(),
      messages: this.ctx.storage.sql
        .exec<MessageRecord>(
          "SELECT * FROM messages WHERE workspace_id = ? ORDER BY created_at DESC LIMIT 50",
          workspaceId,
        )
        .toArray(),
      tasks: this.ctx.storage.sql
        .exec<TaskRecord>("SELECT * FROM tasks WHERE workspace_id = ? ORDER BY updated_at DESC LIMIT 50", workspaceId)
        .toArray(),
      auditLogs: this.ctx.storage.sql
        .exec<AuditLogRecord>("SELECT * FROM audit_log ORDER BY log_id DESC LIMIT 50")
        .toArray(),
    };
  }
}
