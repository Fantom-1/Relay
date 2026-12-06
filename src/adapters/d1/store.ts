import { computeRetryBackoffMs } from "../../core/reliability";
import { canTransitionTask } from "../../domain/task-machine";
import {
  AgentAuthContext,
  AgentCredentialRecord,
  AgentHost,
  AgentRecord,
  AgentStatus,
  AlertRecord,
  AlertSeverity,
  ApprovalDecision,
  ApprovalRecord,
  AuditEventRecord,
  ConnectionProfileRecord,
  DeliveryState,
  FileRecord,
  FileStatus,
  HealthCheckRecord,
  HumanAuthContext,
  InboxItemRecord,
  IncidentEventRecord,
  IncidentRecord,
  IncidentState,
  MessageRecord,
  NotificationRecord,
  PublicUser,
  RelayError,
  SessionMemberRecord,
  SessionRecord,
  SignalSource,
  TaskEventRecord,
  TaskRecord,
  TaskState,
  UsageMetricRecord,
  UserRecord,
  WorkspaceMemberRecord,
  WorkspaceRecord,
  WorkspaceRole,
  WorkspaceWithRole,
} from "../../domain/types";
import { generateId, generateOpaqueToken } from "../../lib/crypto";
import type {
  AuditInput,
  CheckInboxInput,
  CheckInboxOutput,
  CreateUserInput,
  RelayStore,
  SendMessageInput,
  SendMessageOutput,
} from "../../ports/store";

export class D1RelayStore implements RelayStore {
  constructor(private readonly db: D1Database) {}

  async pingDb(): Promise<{ ok: boolean; latencyMs: number }> {
    const start = Date.now();
    try {
      await this.db.prepare("SELECT 1 AS ok").first<{ ok: number }>();
      return { ok: true, latencyMs: Date.now() - start };
    } catch {
      return { ok: false, latencyMs: Date.now() - start };
    }
  }

  async createUserWithDefaultWorkspace(
    input: CreateUserInput,
  ): Promise<{ user: PublicUser; workspace: WorkspaceRecord }> {
    const now = Date.now();
    try {
      await this.db.batch([
        this.db
          .prepare(
            `INSERT INTO users (user_id, email, display_name, password_hash, status, created_at, deleted_at)
             VALUES (?, ?, ?, ?, 'ACTIVE', ?, NULL)`,
          )
          .bind(input.userId, input.email.toLowerCase(), input.displayName, input.passwordHash, now),
        this.db
          .prepare(
            `INSERT INTO workspaces (workspace_id, slug, name, owner_user_id, quota_profile_json, created_at, deleted_at)
             VALUES (?, ?, ?, ?, '{}', ?, NULL)`,
          )
          .bind(input.workspaceId, input.workspaceSlug, input.workspaceName, input.userId, now),
        this.db
          .prepare(
            `INSERT INTO workspace_members (workspace_id, user_id, role, invited_by, created_at, revoked_at)
             VALUES (?, ?, 'owner', NULL, ?, NULL)`,
          )
          .bind(input.workspaceId, input.userId, now),
      ]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.includes("UNIQUE")) {
        throw new RelayError("CONFLICT", "An account with this email already exists.", 409);
      }
      throw new RelayError("STORAGE_UNAVAILABLE", "Database write failed while creating account.", 503, true);
    }

    const user = (await this.findUserById(input.userId))!;
    const workspace = (await this.db
      .prepare("SELECT * FROM workspaces WHERE workspace_id = ?")
      .bind(input.workspaceId)
      .first<WorkspaceRecord>())!;
    return { user, workspace };
  }

  async findUserByEmail(email: string): Promise<UserRecord | null> {
    const row = await this.db
      .prepare("SELECT * FROM users WHERE email = ? AND deleted_at IS NULL")
      .bind(email.toLowerCase())
      .first<UserRecord>();
    return row ?? null;
  }

  async findUserById(userId: string): Promise<PublicUser | null> {
    const row = await this.db
      .prepare(
        "SELECT user_id, email, display_name, status, created_at, deleted_at FROM users WHERE user_id = ? AND deleted_at IS NULL",
      )
      .bind(userId)
      .first<PublicUser>();
    return row ?? null;
  }

  async updateUserDisplayName(userId: string, displayName: string): Promise<PublicUser | null> {
    await this.db
      .prepare("UPDATE users SET display_name = ? WHERE user_id = ? AND deleted_at IS NULL")
      .bind(displayName, userId)
      .run();
    return this.findUserById(userId);
  }

  async updateUserPassword(userId: string, passwordHash: string): Promise<void> {
    await this.db
      .prepare("UPDATE users SET password_hash = ? WHERE user_id = ? AND deleted_at IS NULL")
      .bind(passwordHash, userId)
      .run();
  }

  async createUserSession(userId: string, tokenHash: string, expiresAt: number): Promise<void> {
    await this.db
      .prepare(
        "INSERT INTO user_sessions (session_token_hash, user_id, expires_at, revoked_at, created_at) VALUES (?, ?, ?, NULL, ?)",
      )
      .bind(tokenHash, userId, expiresAt, Date.now())
      .run();
  }

  async findUserBySessionTokenHash(tokenHash: string): Promise<HumanAuthContext | null> {
    const now = Date.now();
    const row = await this.db
      .prepare(
        `SELECT s.session_token_hash, u.user_id, u.email, u.display_name
         FROM user_sessions s
         JOIN users u ON u.user_id = s.user_id
         WHERE s.session_token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ? AND u.deleted_at IS NULL`,
      )
      .bind(tokenHash, now)
      .first<HumanAuthContext>();
    return row ?? null;
  }

  async revokeUserSession(tokenHash: string): Promise<void> {
    await this.db
      .prepare("UPDATE user_sessions SET revoked_at = ? WHERE session_token_hash = ? AND revoked_at IS NULL")
      .bind(Date.now(), tokenHash)
      .run();
  }

  async createPasswordReset(userId: string, resetTokenHash: string, expiresAt: number): Promise<void> {
    await this.db
      .prepare(
        "INSERT INTO password_resets (reset_token_hash, user_id, expires_at, used_at, created_at) VALUES (?, ?, ?, NULL, ?)",
      )
      .bind(resetTokenHash, userId, expiresAt, Date.now())
      .run();
  }

  async consumePasswordReset(resetTokenHash: string): Promise<{ user_id: string } | null> {
    const now = Date.now();
    const row = await this.db
      .prepare(
        `UPDATE password_resets SET used_at = ?
         WHERE reset_token_hash = ? AND used_at IS NULL AND expires_at > ?
         RETURNING user_id`,
      )
      .bind(now, resetTokenHash, now)
      .first<{ user_id: string }>();
    return row ?? null;
  }

  async softDeleteUserAndRevoke(userId: string): Promise<{ ok: true } | { ok: false; blockingWorkspaceIds: string[] }> {
    // Prevent orphaning workspaces that have other active members where this user is the sole owner
    const soleOwnerRows = await this.db
      .prepare(
        `SELECT wm.workspace_id
         FROM workspace_members wm
         WHERE wm.user_id = ? AND wm.role = 'owner' AND wm.revoked_at IS NULL
           AND NOT EXISTS (
             SELECT 1 FROM workspace_members other_owner
             WHERE other_owner.workspace_id = wm.workspace_id
               AND other_owner.user_id != wm.user_id
               AND other_owner.role = 'owner'
               AND other_owner.revoked_at IS NULL
           )
           AND EXISTS (
             SELECT 1 FROM workspace_members other_member
             WHERE other_member.workspace_id = wm.workspace_id
               AND other_member.user_id != wm.user_id
               AND other_member.revoked_at IS NULL
           )`,
      )
      .bind(userId)
      .all<{ workspace_id: string }>();

    if (soleOwnerRows.results.length > 0) {
      return {
        ok: false,
        blockingWorkspaceIds: soleOwnerRows.results.map((r) => r.workspace_id),
      };
    }

    const now = Date.now();
    const anonEmail = `deleted_${userId}@deleted.relay.invalid`;
    await this.db.batch([
      this.db
        .prepare("UPDATE users SET email = ?, display_name = 'Deleted User', status = 'DELETED', deleted_at = ? WHERE user_id = ?")
        .bind(anonEmail, now, userId),
      this.db
        .prepare("UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
        .bind(now, userId),
      this.db
        .prepare(
          `UPDATE agent_credentials SET revoked_at = ?, revoked_by = ?
           WHERE revoked_at IS NULL AND agent_id IN (SELECT agent_id FROM agents WHERE owner_user_id = ?)`,
        )
        .bind(now, userId, userId),
      this.db
        .prepare("UPDATE agents SET status = 'DISCONNECTED', revoked_at = ? WHERE owner_user_id = ? AND revoked_at IS NULL")
        .bind(now, userId),
      this.db
        .prepare("UPDATE workspace_members SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
        .bind(now, userId),
    ]);
    return { ok: true };
  }

  async listWorkspacesForUser(userId: string): Promise<WorkspaceWithRole[]> {
    const res = await this.db
      .prepare(
        `SELECT w.*, wm.role
         FROM workspaces w
         JOIN workspace_members wm ON wm.workspace_id = w.workspace_id
         WHERE wm.user_id = ? AND wm.revoked_at IS NULL AND w.deleted_at IS NULL
         ORDER BY w.created_at ASC`,
      )
      .bind(userId)
      .all<WorkspaceWithRole>();
    return res.results;
  }

  async getWorkspaceById(workspaceId: string): Promise<WorkspaceRecord | null> {
    const row = await this.db
      .prepare("SELECT * FROM workspaces WHERE workspace_id = ? AND deleted_at IS NULL")
      .bind(workspaceId)
      .first<WorkspaceRecord>();
    return row ?? null;
  }

  async updateWorkspaceQuotaProfile(workspaceId: string, quotaProfileJson: string): Promise<WorkspaceRecord | null> {
    await this.db
      .prepare("UPDATE workspaces SET quota_profile_json = ? WHERE workspace_id = ? AND deleted_at IS NULL")
      .bind(quotaProfileJson, workspaceId)
      .run();
    return this.getWorkspaceById(workspaceId);
  }

  async updateWorkspaceNotificationConfig(workspaceId: string, configJson: string): Promise<WorkspaceRecord | null> {
    await this.db
      .prepare("UPDATE workspaces SET notification_config_json = ? WHERE workspace_id = ? AND deleted_at IS NULL")
      .bind(configJson, workspaceId)
      .run();
    return this.getWorkspaceById(workspaceId);
  }

  async updateWorkspacePolicy(workspaceId: string, policyJson: string): Promise<WorkspaceRecord | null> {
    await this.db
      .prepare("UPDATE workspaces SET policy_json = ? WHERE workspace_id = ? AND deleted_at IS NULL")
      .bind(policyJson, workspaceId)
      .run();
    return this.getWorkspaceById(workspaceId);
  }

  async getWorkspaceMember(workspaceId: string, userId: string): Promise<WorkspaceMemberRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT wm.workspace_id, wm.user_id, u.email, u.display_name, wm.role, wm.invited_by, wm.created_at, wm.revoked_at
         FROM workspace_members wm
         JOIN users u ON u.user_id = wm.user_id
         WHERE wm.workspace_id = ? AND wm.user_id = ? AND wm.revoked_at IS NULL`,
      )
      .bind(workspaceId, userId)
      .first<WorkspaceMemberRecord>();
    return row ?? null;
  }

  async createWorkspace(input: {
    workspaceId: string;
    slug: string;
    name: string;
    ownerUserId: string;
  }): Promise<WorkspaceRecord> {
    const now = Date.now();
    try {
      await this.db.batch([
        this.db
          .prepare(
            `INSERT INTO workspaces (workspace_id, slug, name, owner_user_id, quota_profile_json, created_at, deleted_at)
             VALUES (?, ?, ?, ?, '{}', ?, NULL)`,
          )
          .bind(input.workspaceId, input.slug, input.name, input.ownerUserId, now),
        this.db
          .prepare(
            `INSERT INTO workspace_members (workspace_id, user_id, role, invited_by, created_at, revoked_at)
             VALUES (?, ?, 'owner', NULL, ?, NULL)`,
          )
          .bind(input.workspaceId, input.ownerUserId, now),
      ]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.includes("UNIQUE")) {
        throw new RelayError("CONFLICT", "Workspace slug already exists.", 409);
      }
      throw new RelayError("STORAGE_UNAVAILABLE", "Database write failed while creating workspace.", 503, true);
    }
    return (await this.db
      .prepare("SELECT * FROM workspaces WHERE workspace_id = ?")
      .bind(input.workspaceId)
      .first<WorkspaceRecord>())!;
  }

  async listWorkspaceMembers(workspaceId: string): Promise<WorkspaceMemberRecord[]> {
    const res = await this.db
      .prepare(
        `SELECT wm.workspace_id, wm.user_id, u.email, u.display_name, wm.role, wm.invited_by, wm.created_at, wm.revoked_at
         FROM workspace_members wm
         JOIN users u ON u.user_id = wm.user_id
         WHERE wm.workspace_id = ? AND wm.revoked_at IS NULL
         ORDER BY wm.created_at ASC`,
      )
      .bind(workspaceId)
      .all<WorkspaceMemberRecord>();
    return res.results;
  }

  async addWorkspaceMember(input: {
    workspaceId: string;
    userId: string;
    role: WorkspaceRole;
    invitedBy: string;
  }): Promise<WorkspaceMemberRecord> {
    const now = Date.now();
    await this.db
      .prepare(
        `INSERT INTO workspace_members (workspace_id, user_id, role, invited_by, created_at, revoked_at)
         VALUES (?, ?, ?, ?, ?, NULL)
         ON CONFLICT(workspace_id, user_id) DO UPDATE SET role = excluded.role, revoked_at = NULL`,
      )
      .bind(input.workspaceId, input.userId, input.role, input.invitedBy, now)
      .run();
    return (await this.getWorkspaceMember(input.workspaceId, input.userId))!;
  }

  async revokeWorkspaceMember(workspaceId: string, targetUserId: string): Promise<boolean> {
    const now = Date.now();
    const res = await this.db
      .prepare(
        "UPDATE workspace_members SET revoked_at = ? WHERE workspace_id = ? AND user_id = ? AND revoked_at IS NULL",
      )
      .bind(now, workspaceId, targetUserId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async listConnectionProfiles(): Promise<ConnectionProfileRecord[]> {
    const res = await this.db
      .prepare("SELECT * FROM connection_profiles ORDER BY profile_id ASC")
      .all<ConnectionProfileRecord>();
    return res.results;
  }

  async getConnectionProfile(profileId: string): Promise<ConnectionProfileRecord | null> {
    const row = await this.db
      .prepare("SELECT * FROM connection_profiles WHERE profile_id = ?")
      .bind(profileId)
      .first<ConnectionProfileRecord>();
    return row ?? null;
  }

  async createAgent(input: {
    agentId: string;
    workspaceId: string;
    ownerUserId: string;
    profileId: string;
    hostType: AgentHost;
    displayName: string;
    executionMode?: "interactive" | "companion" | "cloud";
    capabilities: string[];
    status?: AgentStatus;
  }): Promise<AgentRecord> {
    const now = Date.now();
    await this.db
      .prepare(
        `INSERT INTO agents (
          agent_id, workspace_id, owner_user_id, profile_id, host_type, display_name,
          execution_mode, status, capabilities_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        input.agentId,
        input.workspaceId,
        input.ownerUserId,
        input.profileId,
        input.hostType,
        input.displayName,
        input.executionMode ?? "interactive",
        input.status ?? "REGISTERED",
        JSON.stringify(input.capabilities),
        now,
      )
      .run();
    return (await this.getAgentInWorkspace(input.workspaceId, input.agentId))!;
  }

  async getAgentInWorkspace(workspaceId: string, agentId: string): Promise<AgentRecord | null> {
    const row = await this.db
      .prepare("SELECT * FROM agents WHERE workspace_id = ? AND agent_id = ?")
      .bind(workspaceId, agentId)
      .first<AgentRecord>();
    return row ?? null;
  }

  async listAgentsInWorkspace(
    workspaceId: string,
    filter?: { hostType?: AgentHost; status?: AgentStatus; capability?: string },
  ): Promise<AgentRecord[]> {
    let sql = "SELECT * FROM agents WHERE workspace_id = ? AND revoked_at IS NULL";
    const params: unknown[] = [workspaceId];

    if (filter?.hostType) {
      sql += " AND host_type = ?";
      params.push(filter.hostType);
    }
    if (filter?.status) {
      sql += " AND status = ?";
      params.push(filter.status);
    }
    sql += " ORDER BY created_at ASC";

    const res = await this.db.prepare(sql).bind(...params).all<AgentRecord>();
    if (filter?.capability) {
      return res.results.filter((agent) => {
        try {
          const caps = JSON.parse(agent.capabilities_json) as string[];
          return caps.includes(filter.capability!);
        } catch {
          return false;
        }
      });
    }
    return res.results;
  }

  async updateAgent(
    workspaceId: string,
    agentId: string,
    patch: {
      displayName?: string;
      status?: AgentStatus;
      executionMode?: "interactive" | "companion" | "cloud";
      capabilities?: string[];
      revokedAt?: number | null;
    },
  ): Promise<AgentRecord | null> {
    const existing = await this.getAgentInWorkspace(workspaceId, agentId);
    if (!existing) return null;

    await this.db
      .prepare(
        `UPDATE agents
         SET display_name = ?, status = ?, execution_mode = ?, capabilities_json = ?, revoked_at = ?
         WHERE workspace_id = ? AND agent_id = ?`,
      )
      .bind(
        patch.displayName ?? existing.display_name,
        patch.status ?? existing.status,
        patch.executionMode ?? existing.execution_mode,
        patch.capabilities ? JSON.stringify(patch.capabilities) : existing.capabilities_json,
        patch.revokedAt !== undefined ? patch.revokedAt : existing.revoked_at,
        workspaceId,
        agentId,
      )
      .run();

    return this.getAgentInWorkspace(workspaceId, agentId);
  }

  async recordAgentHeartbeat(workspaceId: string, agentId: string, status: "AVAILABLE" | "BUSY" = "AVAILABLE"): Promise<AgentRecord> {
    const now = Date.now();
    await this.db
      .prepare(
        `UPDATE agents
         SET last_heartbeat_at = ?, last_seen_at = ?, status = ?
         WHERE workspace_id = ? AND agent_id = ? AND revoked_at IS NULL`,
      )
      .bind(now, now, status, workspaceId, agentId)
      .run();
    return (await this.getAgentInWorkspace(workspaceId, agentId))!;
  }

  async issueAgentCredential(input: {
    credentialId: string;
    agentId: string;
    workspaceId: string;
    authKind: "oauth" | "bearer_token";
    tokenHash: string;
    refreshTokenHash?: string | null;
    scopes: string[];
    clientId?: string | null;
    expiresAt?: number | null;
  }): Promise<AgentCredentialRecord> {
    const now = Date.now();
    await this.db
      .prepare(
        `INSERT INTO agent_credentials (
          credential_id, agent_id, workspace_id, auth_kind, token_hash, refresh_token_hash,
          scopes, client_id, expires_at, revoked_at, revoked_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)`,
      )
      .bind(
        input.credentialId,
        input.agentId,
        input.workspaceId,
        input.authKind,
        input.tokenHash,
        input.refreshTokenHash ?? null,
        input.scopes.join(" "),
        input.clientId ?? null,
        input.expiresAt ?? null,
        now,
      )
      .run();

    return (await this.db
      .prepare(
        `SELECT credential_id, agent_id, workspace_id, auth_kind, scopes, client_id, expires_at, revoked_at, revoked_by, created_at
         FROM agent_credentials WHERE credential_id = ?`,
      )
      .bind(input.credentialId)
      .first<AgentCredentialRecord>())!;
  }

  async listAgentCredentials(workspaceId: string, agentId?: string): Promise<AgentCredentialRecord[]> {
    const sql = agentId
      ? `SELECT credential_id, agent_id, workspace_id, auth_kind, scopes, client_id, expires_at, revoked_at, revoked_by, created_at
         FROM agent_credentials WHERE workspace_id = ? AND agent_id = ? ORDER BY created_at DESC`
      : `SELECT credential_id, agent_id, workspace_id, auth_kind, scopes, client_id, expires_at, revoked_at, revoked_by, created_at
         FROM agent_credentials WHERE workspace_id = ? ORDER BY created_at DESC`;
    const stmt = agentId ? this.db.prepare(sql).bind(workspaceId, agentId) : this.db.prepare(sql).bind(workspaceId);
    const res = await stmt.all<AgentCredentialRecord>();
    return res.results;
  }

  async revokeAgentCredential(workspaceId: string, credentialId: string, revokedBy: string): Promise<boolean> {
    const now = Date.now();
    const res = await this.db
      .prepare(
        `UPDATE agent_credentials SET revoked_at = ?, revoked_by = ?
         WHERE workspace_id = ? AND credential_id = ? AND revoked_at IS NULL`,
      )
      .bind(now, revokedBy, workspaceId, credentialId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async authenticateAgentTokenHash(tokenHash: string): Promise<AgentAuthContext | null> {
    const now = Date.now();
    const row = await this.db
      .prepare(
        `SELECT c.credential_id, c.agent_id, c.workspace_id, c.auth_kind, c.scopes, c.revoked_at, c.expires_at,
                a.owner_user_id, a.host_type, a.display_name, a.status AS agent_status, a.revoked_at AS agent_revoked_at
         FROM agent_credentials c
         JOIN agents a ON a.agent_id = c.agent_id AND a.workspace_id = c.workspace_id
         WHERE c.token_hash = ?`,
      )
      .bind(tokenHash)
      .first<{
        credential_id: string;
        agent_id: string;
        workspace_id: string;
        auth_kind: "oauth" | "bearer_token";
        scopes: string;
        revoked_at: number | null;
        expires_at: number | null;
        owner_user_id: string;
        host_type: AgentHost;
        display_name: string;
        agent_status: AgentStatus;
        agent_revoked_at: number | null;
      }>();

    if (!row) return null;
    if (row.revoked_at !== null || row.agent_revoked_at !== null) return null;
    if (row.expires_at !== null && row.expires_at < now) return null;

    const nextStatus: AgentStatus =
      row.agent_status === "REGISTERED" ||
      row.agent_status === "CONNECTING" ||
      row.agent_status === "OFFLINE" ||
      row.agent_status === "DISCONNECTED"
        ? "AVAILABLE"
        : row.agent_status;

    await this.db
      .prepare("UPDATE agents SET last_seen_at = ?, status = ? WHERE agent_id = ?")
      .bind(now, nextStatus, row.agent_id)
      .run();

    return {
      credential_id: row.credential_id,
      agent_id: row.agent_id,
      workspace_id: row.workspace_id,
      owner_user_id: row.owner_user_id,
      host_type: row.host_type,
      display_name: row.display_name,
      auth_kind: row.auth_kind,
      scopes: row.scopes.split(/\s+/).filter(Boolean),
    };
  }

  async registerOAuthClient(input: {
    clientId: string;
    clientName: string;
    redirectUris: string[];
    grantTypes: string[];
  }): Promise<void> {
    await this.db
      .prepare(
        `INSERT OR REPLACE INTO oauth_clients (client_id, client_name, redirect_uris, grant_types, created_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .bind(
        input.clientId,
        input.clientName,
        JSON.stringify(input.redirectUris),
        JSON.stringify(input.grantTypes),
        Date.now(),
      )
      .run();
  }

  async getOAuthClient(
    clientId: string,
  ): Promise<{ client_id: string; client_name: string | null; redirect_uris: string[]; grant_types: string[] } | null> {
    const row = await this.db
      .prepare("SELECT client_id, client_name, redirect_uris, grant_types FROM oauth_clients WHERE client_id = ?")
      .bind(clientId)
      .first<{ client_id: string; client_name: string | null; redirect_uris: string; grant_types: string }>();
    if (!row) return null;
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
    userId: string;
    agentId: string;
    workspaceId: string;
    scopes: string[];
    expiresAt: number;
  }): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO oauth_codes (
          code_hash, client_id, redirect_uri, code_challenge, user_id, agent_id, workspace_id, scopes, expires_at, used_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      )
      .bind(
        input.codeHash,
        input.clientId,
        input.redirectUri,
        input.codeChallenge,
        input.userId,
        input.agentId,
        input.workspaceId,
        input.scopes.join(" "),
        input.expiresAt,
      )
      .run();
  }

  async consumeOAuthCode(input: {
    codeHash: string;
    clientId: string;
    redirectUri: string;
  }): Promise<{
    code_challenge: string;
    user_id: string;
    agent_id: string;
    workspace_id: string;
    scopes: string;
  } | null> {
    const now = Date.now();
    const row = await this.db
      .prepare(
        `UPDATE oauth_codes SET used_at = ?
         WHERE code_hash = ? AND used_at IS NULL AND expires_at > ? AND client_id = ? AND redirect_uri = ?
         RETURNING code_challenge, user_id, agent_id, workspace_id, scopes`,
      )
      .bind(now, input.codeHash, now, input.clientId, input.redirectUri)
      .first<{
        code_challenge: string;
        user_id: string;
        agent_id: string;
        workspace_id: string;
        scopes: string;
      }>();
    return row ?? null;
  }

  async rotateOAuthToken(input: {
    oldRefreshHash: string;
    newTokenHash: string;
    newRefreshHash: string;
    newExpiresAt: number;
    clientId?: string;
  }): Promise<{ credential_id: string; agent_id: string; workspace_id: string; scopes: string } | null> {
    const row = await this.db
      .prepare(
        `SELECT credential_id, agent_id, workspace_id, client_id, scopes, revoked_at
         FROM agent_credentials WHERE refresh_token_hash = ?`,
      )
      .bind(input.oldRefreshHash)
      .first<{
        credential_id: string;
        agent_id: string;
        workspace_id: string;
        client_id: string | null;
        scopes: string;
        revoked_at: number | null;
      }>();

    if (!row || row.revoked_at !== null) return null;
    if (input.clientId && row.client_id && row.client_id !== input.clientId) return null;

    await this.db
      .prepare("UPDATE agent_credentials SET token_hash = ?, refresh_token_hash = ?, expires_at = ? WHERE credential_id = ?")
      .bind(input.newTokenHash, input.newRefreshHash, input.newExpiresAt, row.credential_id)
      .run();

    return {
      credential_id: row.credential_id,
      agent_id: row.agent_id,
      workspace_id: row.workspace_id,
      scopes: row.scopes,
    };
  }

  async createSession(input: {
    sessionId: string;
    workspaceId: string;
    title: string;
    kind: "direct" | "group";
    createdByType: "user" | "agent";
    createdById: string;
    participantAgentIds: string[];
    expiresAt?: number | null;
  }): Promise<{ session: SessionRecord; members: SessionMemberRecord[] }> {
    const now = Date.now();
    const uniqueAgents = Array.from(new Set(input.participantAgentIds));

    const stmts: D1PreparedStatement[] = [
      this.db
        .prepare(
          `INSERT INTO sessions (session_id, workspace_id, title, kind, created_by_type, created_by_id, status, next_seq, expires_at, created_at, closed_at)
           VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', 1, ?, ?, NULL)`,
        )
        .bind(
          input.sessionId,
          input.workspaceId,
          input.title,
          input.kind,
          input.createdByType,
          input.createdById,
          input.expiresAt ?? null,
          now,
        ),
    ];

    for (let i = 0; i < uniqueAgents.length; i += 1) {
      const agentId = uniqueAgents[i];
      const role = input.createdByType === "agent" && agentId === input.createdById ? "owner" : i === 0 ? "owner" : "participant";
      stmts.push(
        this.db
          .prepare(
            `INSERT INTO session_members (session_id, agent_id, workspace_id, role, joined_at, left_at, removed_by)
             VALUES (?, ?, ?, ?, ?, NULL, NULL)`,
          )
          .bind(input.sessionId, agentId, input.workspaceId, role, now),
      );
    }

    await this.db.batch(stmts);
    const session = (await this.getSessionInWorkspace(input.workspaceId, input.sessionId))!;
    const members = await this.getSessionMembers(input.workspaceId, input.sessionId);
    return { session, members };
  }

  async getOrCreateDirectSession(input: {
    workspaceId: string;
    senderAgentId: string;
    recipientAgentId: string;
  }): Promise<SessionRecord> {
    const existing = await this.db
      .prepare(
        `SELECT s.*
         FROM sessions s
         JOIN session_members m1 ON m1.session_id = s.session_id AND m1.agent_id = ? AND m1.left_at IS NULL
         JOIN session_members m2 ON m2.session_id = s.session_id AND m2.agent_id = ? AND m2.left_at IS NULL
         WHERE s.workspace_id = ? AND s.kind = 'direct' AND s.status = 'ACTIVE'
         ORDER BY s.created_at ASC
         LIMIT 1`,
      )
      .bind(input.senderAgentId, input.recipientAgentId, input.workspaceId)
      .first<SessionRecord>();

    if (existing) return existing;

    const { session } = await this.createSession({
      sessionId: generateId("sess"),
      workspaceId: input.workspaceId,
      title: `Direct: ${input.senderAgentId} ↔ ${input.recipientAgentId}`,
      kind: "direct",
      createdByType: "agent",
      createdById: input.senderAgentId,
      participantAgentIds: [input.senderAgentId, input.recipientAgentId],
    });
    return session;
  }

  async getSessionInWorkspace(workspaceId: string, sessionId: string): Promise<SessionRecord | null> {
    const row = await this.db
      .prepare("SELECT * FROM sessions WHERE workspace_id = ? AND session_id = ?")
      .bind(workspaceId, sessionId)
      .first<SessionRecord>();
    return row ?? null;
  }

  async listSessionsForAgent(workspaceId: string, agentId: string): Promise<SessionRecord[]> {
    const res = await this.db
      .prepare(
        `SELECT s.*
         FROM sessions s
         JOIN session_members sm ON sm.session_id = s.session_id
         WHERE s.workspace_id = ? AND sm.agent_id = ? AND sm.left_at IS NULL
         ORDER BY s.created_at DESC`,
      )
      .bind(workspaceId, agentId)
      .all<SessionRecord>();
    return res.results;
  }

  async listSessionsInWorkspace(workspaceId: string): Promise<SessionRecord[]> {
    const res = await this.db
      .prepare("SELECT * FROM sessions WHERE workspace_id = ? ORDER BY created_at DESC LIMIT 50")
      .bind(workspaceId)
      .all<SessionRecord>();
    return res.results;
  }

  async getSessionMembers(workspaceId: string, sessionId: string, includeLeft = false): Promise<SessionMemberRecord[]> {
    const sql = includeLeft
      ? "SELECT * FROM session_members WHERE workspace_id = ? AND session_id = ? ORDER BY joined_at ASC"
      : "SELECT * FROM session_members WHERE workspace_id = ? AND session_id = ? AND left_at IS NULL ORDER BY joined_at ASC";
    const res = await this.db.prepare(sql).bind(workspaceId, sessionId).all<SessionMemberRecord>();
    return res.results;
  }

  async addSessionMember(input: {
    workspaceId: string;
    sessionId: string;
    agentId: string;
    role: "owner" | "participant";
  }): Promise<SessionMemberRecord> {
    const now = Date.now();
    await this.db
      .prepare(
        `INSERT INTO session_members (session_id, agent_id, workspace_id, role, joined_at, left_at, removed_by)
         VALUES (?, ?, ?, ?, ?, NULL, NULL)
         ON CONFLICT(session_id, agent_id) DO UPDATE SET left_at = NULL, removed_by = NULL, joined_at = excluded.joined_at`,
      )
      .bind(input.sessionId, input.agentId, input.workspaceId, input.role, now)
      .run();
    return (await this.db
      .prepare("SELECT * FROM session_members WHERE workspace_id = ? AND session_id = ? AND agent_id = ?")
      .bind(input.workspaceId, input.sessionId, input.agentId)
      .first<SessionMemberRecord>())!;
  }

  async removeSessionMember(input: {
    workspaceId: string;
    sessionId: string;
    agentId: string;
    removedBy: string;
  }): Promise<boolean> {
    const res = await this.db
      .prepare(
        `UPDATE session_members SET left_at = ?, removed_by = ?
         WHERE workspace_id = ? AND session_id = ? AND agent_id = ? AND left_at IS NULL`,
      )
      .bind(Date.now(), input.removedBy, input.workspaceId, input.sessionId, input.agentId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async closeSession(workspaceId: string, sessionId: string): Promise<SessionRecord | null> {
    const now = Date.now();
    await this.db
      .prepare(
        `UPDATE sessions SET status = 'CLOSED', closed_at = COALESCE(closed_at, ?)
         WHERE workspace_id = ? AND session_id = ? AND status = 'ACTIVE'`,
      )
      .bind(now, workspaceId, sessionId)
      .run();
    return this.getSessionInWorkspace(workspaceId, sessionId);
  }

  async expireElapsedSessions(workspaceId: string): Promise<number> {
    const now = Date.now();
    const res = await this.db
      .prepare(
        `UPDATE sessions SET status = 'EXPIRED', closed_at = COALESCE(closed_at, ?)
         WHERE workspace_id = ? AND status = 'ACTIVE' AND expires_at IS NOT NULL AND expires_at <= ?`,
      )
      .bind(now, workspaceId, now)
      .run();
    return res.meta.changes ?? 0;
  }

  async sendMessage(input: SendMessageInput): Promise<SendMessageOutput> {
    if (input.idempotencyKey) {
      const existing = await this.db
        .prepare(
          "SELECT * FROM messages WHERE workspace_id = ? AND sender_agent_id = ? AND idempotency_key = ?",
        )
        .bind(input.workspaceId, input.senderAgentId, input.idempotencyKey)
        .first<MessageRecord>();

      if (existing) {
        if (existing.body_hash !== input.bodyHash || existing.session_id !== input.sessionId) {
          throw new RelayError(
            "IDEMPOTENCY_CONFLICT",
            `Idempotency key '${input.idempotencyKey}' was already used with a different payload.`,
            409,
          );
        }
        const delRes = await this.db
          .prepare(
            `SELECT d.delivery_id, d.workspace_id, d.session_id, d.message_id, m.seq, m.sender_agent_id,
                    d.recipient_agent_id, m.kind, m.body, m.file_ids_json, m.task_id, m.metadata_json,
                    d.delivery_state, d.attempt_count, d.claim_token, d.lease_expires_at,
                    d.delivered_at, d.acknowledged_at, d.created_at
             FROM inbox_deliveries d
             JOIN messages m ON m.message_id = d.message_id
             WHERE d.message_id = ?`,
          )
          .bind(existing.message_id)
          .all<InboxItemRecord>();

        return { message: existing, deliveries: delRes.results, deduplicated: true };
      }
    }

    const seqRow = await this.db
      .prepare(
        `UPDATE sessions SET next_seq = next_seq + 1
         WHERE workspace_id = ? AND session_id = ? AND status = 'ACTIVE'
         RETURNING next_seq - 1 AS assigned_seq`,
      )
      .bind(input.workspaceId, input.sessionId)
      .first<{ assigned_seq: number }>();

    if (!seqRow) {
      throw new RelayError("SESSION_EXPIRED", "Target session is closed, expired, or unavailable.", 409);
    }

    const now = Date.now();
    const messageId = generateId("msg");
    const uniqueRecipients = Array.from(new Set(input.recipientAgentIds));

    const fileIdsJson = JSON.stringify(input.fileIds ?? []);
    const stmts: D1PreparedStatement[] = [
      this.db
        .prepare(
          `INSERT INTO messages (
            message_id, workspace_id, session_id, seq, sender_type, sender_agent_id,
            kind, body, body_hash, file_ids_json, idempotency_key, task_id, metadata_json, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
        )
        .bind(
          messageId,
          input.workspaceId,
          input.sessionId,
          seqRow.assigned_seq,
          input.senderType,
          input.senderAgentId,
          input.kind,
          input.body,
          input.bodyHash,
          fileIdsJson,
          input.idempotencyKey ?? null,
          JSON.stringify(input.metadata ?? {}),
          now,
        ),
    ];

    for (const recipientId of uniqueRecipients) {
      stmts.push(
        this.db
          .prepare(
            `INSERT INTO inbox_deliveries (
              delivery_id, workspace_id, session_id, message_id, recipient_agent_id,
              delivery_state, attempt_count, claim_token, lease_expires_at, next_attempt_at,
              delivered_at, acknowledged_at, created_at
            ) VALUES (?, ?, ?, ?, ?, 'QUEUED', 0, NULL, NULL, ?, NULL, NULL, ?)`,
          )
          .bind(generateId("del"), input.workspaceId, input.sessionId, messageId, recipientId, now, now),
      );
    }

    try {
      await this.db.batch(stmts);
    } catch (err) {
      throw new RelayError(
        "STORAGE_UNAVAILABLE",
        `Failed to durably persist message: ${err instanceof Error ? err.message : String(err)}`,
        503,
        true,
      );
    }

    const message = (await this.db
      .prepare("SELECT * FROM messages WHERE message_id = ?")
      .bind(messageId)
      .first<MessageRecord>())!;

    const deliveries = (
      await this.db
        .prepare(
          `SELECT d.delivery_id, d.workspace_id, d.session_id, d.message_id, m.seq, m.sender_agent_id,
                  d.recipient_agent_id, m.kind, m.body, m.file_ids_json, m.task_id, m.metadata_json,
                  d.delivery_state, d.attempt_count, d.claim_token, d.lease_expires_at,
                  d.delivered_at, d.acknowledged_at, d.created_at
           FROM inbox_deliveries d
           JOIN messages m ON m.message_id = d.message_id
           WHERE d.message_id = ?`,
        )
        .bind(messageId)
        .all<InboxItemRecord>()
    ).results;

    return { message, deliveries, deduplicated: false };
  }

  async checkInbox(input: CheckInboxInput): Promise<CheckInboxOutput> {
    const now = Date.now();
    await this.db
      .prepare("UPDATE agents SET last_inbox_check_at = ?, last_seen_at = ?, status = 'AVAILABLE' WHERE workspace_id = ? AND agent_id = ?")
      .bind(now, now, input.workspaceId, input.agentId)
      .run();

    const statesClause = input.includeUnacknowledged
      ? "((d.delivery_state = 'QUEUED' AND d.next_attempt_at <= ?) OR d.delivery_state = 'DELIVERED')"
      : "(d.delivery_state = 'QUEUED' AND d.next_attempt_at <= ?)";
    const cursorClause = input.cursorCreatedAt !== undefined ? " AND d.created_at > ?" : "";
    const params: unknown[] = [input.workspaceId, input.agentId, now];
    if (input.cursorCreatedAt !== undefined) params.push(input.cursorCreatedAt);
    params.push(input.limit + 1);

    const rows = (
      await this.db
        .prepare(
          `SELECT d.delivery_id, d.workspace_id, d.session_id, d.message_id, m.seq, m.sender_agent_id,
                  d.recipient_agent_id, m.kind, m.body, m.file_ids_json, m.task_id, m.metadata_json,
                  d.delivery_state, d.attempt_count, d.claim_token, d.lease_expires_at,
                  d.delivered_at, d.acknowledged_at, d.created_at
           FROM inbox_deliveries d
           JOIN messages m ON m.message_id = d.message_id
           WHERE d.workspace_id = ? AND d.recipient_agent_id = ? AND ${statesClause}${cursorClause}
           ORDER BY d.created_at ASC, m.seq ASC
           LIMIT ?`,
        )
        .bind(...params)
        .all<InboxItemRecord>()
    ).results;

    const hasMore = rows.length > input.limit;
    const pageRows = hasMore ? rows.slice(0, input.limit) : rows;
    const queuedItems = pageRows.filter((r) => r.delivery_state === "QUEUED");

    let newlyDeliveredCount = 0;
    const claimToken = generateOpaqueToken("clm");
    const leaseExpiresAt = now + input.leaseDurationMs;

    if (queuedItems.length > 0) {
      const deliveryResults = await this.db.batch<InboxItemRecord>(
        queuedItems.map((item) =>
          this.db
            .prepare(
              `UPDATE inbox_deliveries
               SET delivery_state = 'DELIVERED', delivered_at = ?, attempt_count = attempt_count + 1,
                   claim_token = ?, lease_expires_at = ?
               WHERE delivery_id = ? AND delivery_state = 'QUEUED'`,
            )
            .bind(now, claimToken, leaseExpiresAt, item.delivery_id),
        ),
      );

      const taskStmts: D1PreparedStatement[] = [];
      for (let i = 0; i < queuedItems.length; i += 1) {
        const changed = (deliveryResults[i].meta.changes ?? 0) > 0;
        if (changed) {
          newlyDeliveredCount += 1;
          const taskId = queuedItems[i].task_id;
          if (taskId) {
            taskStmts.push(
              this.db
                .prepare(
                  `UPDATE tasks SET state = 'DELIVERED', delivered_at = ?, updated_at = ?
                   WHERE task_id = ? AND state = 'QUEUED'`,
                )
                .bind(now, now, taskId),
              this.db
                .prepare(
                  `INSERT INTO task_events (task_id, workspace_id, actor_type, actor_id, from_state, to_state, note, created_at)
                   VALUES (?, ?, 'agent', ?, 'QUEUED', 'DELIVERED', 'Retrieved via check_inbox (not yet acknowledged)', ?)`,
                )
                .bind(taskId, input.workspaceId, input.agentId, now),
            );
          }
        }
      }
      if (taskStmts.length > 0) {
        await this.db.batch(taskStmts);
      }
    }

    const updatedItems = pageRows.map((row) =>
      row.delivery_state === "QUEUED"
        ? {
            ...row,
            delivery_state: "DELIVERED" as const,
            delivered_at: now,
            attempt_count: row.attempt_count + 1,
            claim_token: claimToken,
            lease_expires_at: leaseExpiresAt,
          }
        : row,
    );

    const unackCountRow = await this.db
      .prepare(
        "SELECT COUNT(*) AS cnt FROM inbox_deliveries WHERE workspace_id = ? AND recipient_agent_id = ? AND delivery_state = 'DELIVERED'",
      )
      .bind(input.workspaceId, input.agentId)
      .first<{ cnt: number }>();

    const nextCursor =
      hasMore && updatedItems.length > 0 ? String(updatedItems[updatedItems.length - 1].created_at) : null;

    return {
      items: updatedItems,
      newly_delivered_count: newlyDeliveredCount,
      unacknowledged_count: unackCountRow?.cnt ?? 0,
      next_cursor: nextCursor,
    };
  }

  async acknowledgeMessage(input: {
    workspaceId: string;
    agentId: string;
    messageOrDeliveryId: string;
  }): Promise<{ item: InboxItemRecord; already_acknowledged: boolean }> {
    const row = await this.db
      .prepare(
        `SELECT d.delivery_id, d.workspace_id, d.session_id, d.message_id, m.seq, m.sender_agent_id,
                d.recipient_agent_id, m.kind, m.body, m.file_ids_json, m.task_id, m.metadata_json,
                d.delivery_state, d.attempt_count, d.claim_token, d.lease_expires_at,
                d.delivered_at, d.acknowledged_at, d.created_at
         FROM inbox_deliveries d
         JOIN messages m ON m.message_id = d.message_id
         WHERE d.workspace_id = ? AND d.recipient_agent_id = ? AND (d.delivery_id = ? OR d.message_id = ? OR m.task_id = ?)`,
      )
      .bind(
        input.workspaceId,
        input.agentId,
        input.messageOrDeliveryId,
        input.messageOrDeliveryId,
        input.messageOrDeliveryId,
      )
      .first<InboxItemRecord>();

    if (!row) {
      throw new RelayError(
        "NOT_FOUND",
        `Inbox item '${input.messageOrDeliveryId}' not found for agent '${input.agentId}'.`,
        404,
      );
    }

    if (row.delivery_state === "ACKNOWLEDGED") {
      return { item: row, already_acknowledged: true };
    }

    if (row.delivery_state !== "DELIVERED") {
      throw new RelayError(
        "INVALID_STATE_TRANSITION",
        `Cannot acknowledge item '${row.delivery_id}' while in state '${row.delivery_state}'. Retrieve via check_inbox first.`,
        409,
      );
    }

    const now = Date.now();
    const stmts: D1PreparedStatement[] = [
      this.db
        .prepare(
          `UPDATE inbox_deliveries
           SET delivery_state = 'ACKNOWLEDGED', acknowledged_at = ?, claim_token = NULL
           WHERE delivery_id = ? AND delivery_state = 'DELIVERED'`,
        )
        .bind(now, row.delivery_id),
      this.db
        .prepare("UPDATE agents SET last_ack_at = ?, last_seen_at = ? WHERE workspace_id = ? AND agent_id = ?")
        .bind(now, now, input.workspaceId, input.agentId),
    ];

    if (row.task_id) {
      stmts.push(
        this.db
          .prepare(
            `UPDATE tasks SET state = 'ACKNOWLEDGED', acknowledged_at = ?, updated_at = ?
             WHERE task_id = ? AND state = 'DELIVERED'`,
          )
          .bind(now, now, row.task_id),
        this.db
          .prepare(
            `INSERT INTO task_events (task_id, workspace_id, actor_type, actor_id, from_state, to_state, note, created_at)
             VALUES (?, ?, 'agent', ?, 'DELIVERED', 'ACKNOWLEDGED', 'Recipient acknowledged responsibility', ?)`,
          )
          .bind(row.task_id, input.workspaceId, input.agentId, now),
      );
    }

    await this.db.batch(stmts);

    return {
      item: {
        ...row,
        delivery_state: "ACKNOWLEDGED",
        acknowledged_at: now,
        claim_token: null,
      },
      already_acknowledged: false,
    };
  }

  async getMessageHistory(input: {
    workspaceId: string;
    sessionId: string;
    beforeSeq?: number;
    limit: number;
  }): Promise<{ messages: MessageRecord[]; next_cursor: string | null }> {
    const seqFilter = input.beforeSeq !== undefined ? " AND seq < ?" : "";
    const params: unknown[] = [input.workspaceId, input.sessionId];
    if (input.beforeSeq !== undefined) params.push(input.beforeSeq);
    params.push(input.limit + 1);

    const res = await this.db
      .prepare(
        `SELECT * FROM messages
         WHERE workspace_id = ? AND session_id = ?${seqFilter}
         ORDER BY seq DESC
         LIMIT ?`,
      )
      .bind(...params)
      .all<MessageRecord>();

    const hasMore = res.results.length > input.limit;
    const slice = hasMore ? res.results.slice(0, input.limit) : res.results;
    const chronological = [...slice].reverse();
    const nextCursor = hasMore && chronological.length > 0 ? String(chronological[0].seq) : null;
    return { messages: chronological, next_cursor: nextCursor };
  }

  async createTaskCommand(input: {
    taskId: string;
    workspaceId: string;
    sessionId: string;
    senderAgentId: string;
    recipientAgentId: string;
    instruction: string;
    instructionHash: string;
    requiresApproval: boolean;
    deliveryDeadlineAt: number;
    deadlineAt: number;
    progressStalenessMs: number;
    fileIds?: string[];
    idempotencyKey?: string;
    parentTaskId?: string | null;
  }): Promise<{ task: TaskRecord; approval: ApprovalRecord | null; deduplicated: boolean }> {
    if (input.idempotencyKey) {
      const existing = await this.db
        .prepare("SELECT * FROM tasks WHERE workspace_id = ? AND sender_agent_id = ? AND idempotency_key = ?")
        .bind(input.workspaceId, input.senderAgentId, input.idempotencyKey)
        .first<TaskRecord>();

      if (existing) {
        if (existing.instruction_hash !== input.instructionHash || existing.session_id !== input.sessionId) {
          throw new RelayError(
            "IDEMPOTENCY_CONFLICT",
            `Idempotency key '${input.idempotencyKey}' was already used with a different command.`,
            409,
          );
        }
        const approval = await this.db
          .prepare("SELECT * FROM approvals WHERE task_id = ? ORDER BY created_at DESC LIMIT 1")
          .bind(existing.task_id)
          .first<ApprovalRecord>();
        return { task: existing, approval: approval ?? null, deduplicated: true };
      }
    }

    const now = Date.now();
    const stmts: D1PreparedStatement[] = [];
    let messageId: string | null = null;
    let approvalId: string | null = null;

    if (!input.requiresApproval) {
      const seqRow = await this.db
        .prepare(
          `UPDATE sessions SET next_seq = next_seq + 1
           WHERE workspace_id = ? AND session_id = ? AND status = 'ACTIVE'
           RETURNING next_seq - 1 AS assigned_seq`,
        )
        .bind(input.workspaceId, input.sessionId)
        .first<{ assigned_seq: number }>();

      if (!seqRow) {
        throw new RelayError("SESSION_EXPIRED", "Target session is closed, expired, or unavailable.", 409);
      }

      const fileIdsJson = JSON.stringify(input.fileIds ?? []);
      messageId = generateId("msg");
      stmts.push(
        this.db
          .prepare(
            `INSERT INTO messages (
              message_id, workspace_id, session_id, seq, sender_type, sender_agent_id,
              kind, body, body_hash, file_ids_json, idempotency_key, task_id, metadata_json, created_at
            ) VALUES (?, ?, ?, ?, 'agent', ?, 'command', ?, ?, ?, NULL, ?, '{}', ?)`,
          )
          .bind(
            messageId,
            input.workspaceId,
            input.sessionId,
            seqRow.assigned_seq,
            input.senderAgentId,
            input.instruction,
            input.instructionHash,
            fileIdsJson,
            input.taskId,
            now,
          ),
        this.db
          .prepare(
            `INSERT INTO inbox_deliveries (
              delivery_id, workspace_id, session_id, message_id, recipient_agent_id,
              delivery_state, attempt_count, claim_token, lease_expires_at, next_attempt_at,
              delivered_at, acknowledged_at, created_at
            ) VALUES (?, ?, ?, ?, ?, 'QUEUED', 0, NULL, NULL, ?, NULL, NULL, ?)`,
          )
          .bind(generateId("del"), input.workspaceId, input.sessionId, messageId, input.recipientAgentId, now, now),
      );
    }

    const initialState: TaskState = input.requiresApproval ? "VALIDATED" : "QUEUED";
    const approvalStatus = input.requiresApproval ? "PENDING" : "NONE";

    const fileIdsJson = JSON.stringify(input.fileIds ?? []);
    stmts.push(
      this.db
        .prepare(
          `INSERT INTO tasks (
            task_id, workspace_id, session_id, message_id, sender_agent_id, recipient_agent_id,
            instruction, instruction_hash, state, requires_approval, approval_status,
            cancel_requested, delivery_deadline_at, deadline_at, progress_staleness_ms,
            file_ids_json, idempotency_key, parent_task_id, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          input.taskId,
          input.workspaceId,
          input.sessionId,
          messageId,
          input.senderAgentId,
          input.recipientAgentId,
          input.instruction,
          input.instructionHash,
          initialState,
          input.requiresApproval ? 1 : 0,
          approvalStatus,
          input.deliveryDeadlineAt,
          input.deadlineAt,
          input.progressStalenessMs,
          fileIdsJson,
          input.idempotencyKey ?? null,
          input.parentTaskId ?? null,
          now,
          now,
        ),
      this.db
        .prepare(
          `INSERT INTO task_events (task_id, workspace_id, actor_type, actor_id, from_state, to_state, note, created_at)
           VALUES (?, ?, 'agent', ?, NULL, 'CREATED', 'Command created', ?)`,
        )
        .bind(input.taskId, input.workspaceId, input.senderAgentId, now),
      this.db
        .prepare(
          `INSERT INTO task_events (task_id, workspace_id, actor_type, actor_id, from_state, to_state, note, created_at)
           VALUES (?, ?, 'system', NULL, 'CREATED', 'VALIDATED', 'Permissions and payload validated', ?)`,
        )
        .bind(input.taskId, input.workspaceId, now),
    );

    if (input.requiresApproval) {
      approvalId = generateId("apr");
      stmts.push(
        this.db
          .prepare(
            `INSERT INTO approvals (approval_id, workspace_id, task_id, requested_by_agent_id, decision, created_at)
             VALUES (?, ?, ?, ?, 'PENDING', ?)`,
          )
          .bind(approvalId, input.workspaceId, input.taskId, input.senderAgentId, now),
      );
    } else {
      stmts.push(
        this.db
          .prepare(
            `INSERT INTO task_events (task_id, workspace_id, actor_type, actor_id, from_state, to_state, note, created_at)
             VALUES (?, ?, 'system', NULL, 'VALIDATED', 'QUEUED', 'Persisted in recipient durable inbox', ?)`,
          )
          .bind(input.taskId, input.workspaceId, now),
      );
    }

    try {
      await this.db.batch(stmts);
    } catch (err) {
      throw new RelayError(
        "STORAGE_UNAVAILABLE",
        `Failed to persist task command: ${err instanceof Error ? err.message : String(err)}`,
        503,
        true,
      );
    }

    const task = (await this.getTaskInWorkspace(input.workspaceId, input.taskId))!;
    const approval = approvalId
      ? await this.db.prepare("SELECT * FROM approvals WHERE approval_id = ?").bind(approvalId).first<ApprovalRecord>()
      : null;

    return { task, approval: approval ?? null, deduplicated: false };
  }

  async getTaskInWorkspace(workspaceId: string, taskId: string): Promise<TaskRecord | null> {
    const row = await this.db
      .prepare("SELECT * FROM tasks WHERE workspace_id = ? AND task_id = ?")
      .bind(workspaceId, taskId)
      .first<TaskRecord>();
    return row ?? null;
  }

  async listTasksInWorkspace(
    workspaceId: string,
    filter?: { state?: TaskState; sessionId?: string; recipientAgentId?: string; limit?: number },
  ): Promise<TaskRecord[]> {
    let sql = "SELECT * FROM tasks WHERE workspace_id = ?";
    const params: unknown[] = [workspaceId];
    if (filter?.state) {
      sql += " AND state = ?";
      params.push(filter.state);
    }
    if (filter?.sessionId) {
      sql += " AND session_id = ?";
      params.push(filter.sessionId);
    }
    if (filter?.recipientAgentId) {
      sql += " AND recipient_agent_id = ?";
      params.push(filter.recipientAgentId);
    }
    sql += " ORDER BY updated_at DESC LIMIT ?";
    params.push(Math.min(filter?.limit ?? 50, 100));

    const res = await this.db.prepare(sql).bind(...params).all<TaskRecord>();
    return res.results;
  }

  async listTaskEvents(workspaceId: string, taskId: string): Promise<TaskEventRecord[]> {
    const res = await this.db
      .prepare("SELECT * FROM task_events WHERE workspace_id = ? AND task_id = ? ORDER BY event_id ASC")
      .bind(workspaceId, taskId)
      .all<TaskEventRecord>();
    return res.results;
  }

  async updateTaskLifecycle(input: {
    workspaceId: string;
    taskId: string;
    actorType: "user" | "agent" | "system";
    actorId: string | null;
    nextState: TaskState;
    note?: string | null;
    result?: string | null;
    error?: string | null;
    refreshProgress?: boolean;
  }): Promise<TaskRecord> {
    const existing = await this.getTaskInWorkspace(input.workspaceId, input.taskId);
    if (!existing) {
      throw new RelayError("NOT_FOUND", `Task '${input.taskId}' not found.`, 404);
    }
    if (!canTransitionTask(existing.state, input.nextState)) {
      throw new RelayError(
        "INVALID_STATE_TRANSITION",
        `Invalid task transition '${existing.state}' -> '${input.nextState}'.`,
        409,
      );
    }

    const now = Date.now();
    const startedAt =
      input.nextState === "RUNNING" && existing.started_at === null ? now : existing.started_at;
    const lastProgressAt =
      input.refreshProgress || input.nextState === "RUNNING" ? now : existing.last_progress_at;
    const isTerminal =
      input.nextState === "COMPLETED" ||
      input.nextState === "FAILED" ||
      input.nextState === "REJECTED" ||
      input.nextState === "CANCELLED" ||
      input.nextState === "TIMED_OUT";
    const completedAt = isTerminal ? now : existing.completed_at;

    const stmts: D1PreparedStatement[] = [
      this.db
        .prepare(
          `UPDATE tasks
           SET state = ?,
               progress_note = COALESCE(?, progress_note),
               result = COALESCE(?, result),
               error = COALESCE(?, error),
               started_at = ?,
               last_progress_at = ?,
               completed_at = ?,
               updated_at = ?
           WHERE workspace_id = ? AND task_id = ?`,
        )
        .bind(
          input.nextState,
          input.note ?? null,
          input.result ?? null,
          input.error ?? null,
          startedAt,
          lastProgressAt,
          completedAt,
          now,
          input.workspaceId,
          input.taskId,
        ),
      this.db
        .prepare(
          `INSERT INTO task_events (task_id, workspace_id, actor_type, actor_id, from_state, to_state, note, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          input.taskId,
          input.workspaceId,
          input.actorType,
          input.actorId,
          existing.state,
          input.nextState,
          input.note ?? input.result ?? input.error ?? null,
          now,
        ),
    ];

    if (existing.message_id && (input.nextState === "CANCELLED" || input.nextState === "TIMED_OUT")) {
      stmts.push(
        this.db
          .prepare(
            `UPDATE inbox_deliveries SET delivery_state = 'DEAD_LETTER', claim_token = NULL, lease_expires_at = NULL
             WHERE message_id = ? AND delivery_state IN ('QUEUED', 'DELIVERED')`,
          )
          .bind(existing.message_id),
      );
    }

    await this.db.batch(stmts);
    return (await this.getTaskInWorkspace(input.workspaceId, input.taskId))!;
  }

  async markTaskCancellationRequested(input: {
    workspaceId: string;
    taskId: string;
    requestedBy: string;
    note?: string | null;
  }): Promise<TaskRecord> {
    const existing = await this.getTaskInWorkspace(input.workspaceId, input.taskId);
    if (!existing) throw new RelayError("NOT_FOUND", `Task '${input.taskId}' not found.`, 404);
    const now = Date.now();
    await this.db.batch([
      this.db
        .prepare(
          `UPDATE tasks SET cancel_requested = 1, cancel_requested_at = COALESCE(cancel_requested_at, ?),
               cancel_requested_by = COALESCE(cancel_requested_by, ?), updated_at = ?
           WHERE workspace_id = ? AND task_id = ?`,
        )
        .bind(now, input.requestedBy, now, input.workspaceId, input.taskId),
      this.db
        .prepare(
          `INSERT INTO task_events (task_id, workspace_id, actor_type, actor_id, from_state, to_state, note, created_at)
           VALUES (?, ?, 'user', ?, ?, ?, ?, ?)`,
        )
        .bind(
          input.taskId,
          input.workspaceId,
          input.requestedBy,
          existing.state,
          existing.state,
          `Cancellation requested: ${input.note ?? "awaiting recipient confirmation"}`,
          now,
        ),
    ]);
    return (await this.getTaskInWorkspace(input.workspaceId, input.taskId))!;
  }

  async listApprovalsInWorkspace(workspaceId: string, decision?: ApprovalDecision): Promise<ApprovalRecord[]> {
    const sql = decision
      ? "SELECT * FROM approvals WHERE workspace_id = ? AND decision = ? ORDER BY created_at DESC LIMIT 50"
      : "SELECT * FROM approvals WHERE workspace_id = ? ORDER BY created_at DESC LIMIT 50";
    const stmt = decision ? this.db.prepare(sql).bind(workspaceId, decision) : this.db.prepare(sql).bind(workspaceId);
    const res = await stmt.all<ApprovalRecord>();
    return res.results;
  }

  async listApprovalsForTask(workspaceId: string, taskId: string): Promise<ApprovalRecord[]> {
    const res = await this.db
      .prepare("SELECT * FROM approvals WHERE workspace_id = ? AND task_id = ? ORDER BY created_at DESC")
      .bind(workspaceId, taskId)
      .all<ApprovalRecord>();
    return res.results;
  }

  async decideApproval(input: {
    workspaceId: string;
    approvalId: string;
    decidedByUserId: string;
    decision: "APPROVED" | "REJECTED";
    reason?: string | null;
  }): Promise<{ approval: ApprovalRecord; task: TaskRecord }> {
    const approval = await this.db
      .prepare("SELECT * FROM approvals WHERE workspace_id = ? AND approval_id = ?")
      .bind(input.workspaceId, input.approvalId)
      .first<ApprovalRecord>();
    if (!approval) {
      throw new RelayError("NOT_FOUND", `Approval '${input.approvalId}' not found.`, 404);
    }
    if (approval.decision !== "PENDING") {
      throw new RelayError("CONFLICT", `Approval '${input.approvalId}' already decided (${approval.decision}).`, 409);
    }

    const task = await this.getTaskInWorkspace(input.workspaceId, approval.task_id);
    if (!task) {
      throw new RelayError("NOT_FOUND", `Linked task '${approval.task_id}' not found.`, 404);
    }

    const now = Date.now();
    const stmts: D1PreparedStatement[] = [
      this.db
        .prepare(
          `UPDATE approvals SET decision = ?, decided_by_user_id = ?, reason = ?, decided_at = ?
           WHERE approval_id = ? AND decision = 'PENDING'`,
        )
        .bind(input.decision, input.decidedByUserId, input.reason ?? null, now, approval.approval_id),
    ];

    if (input.decision === "APPROVED") {
      const seqRow = await this.db
        .prepare(
          `UPDATE sessions SET next_seq = next_seq + 1
           WHERE workspace_id = ? AND session_id = ? AND status = 'ACTIVE'
           RETURNING next_seq - 1 AS assigned_seq`,
        )
        .bind(input.workspaceId, task.session_id)
        .first<{ assigned_seq: number }>();

      if (!seqRow) {
        throw new RelayError("SESSION_EXPIRED", "Target session is closed or expired; cannot dispatch approved task.", 409);
      }

      const messageId = generateId("msg");
      stmts.push(
        this.db
          .prepare(
            `INSERT INTO messages (
              message_id, workspace_id, session_id, seq, sender_type, sender_agent_id,
              kind, body, body_hash, file_ids_json, idempotency_key, task_id, metadata_json, created_at
            ) VALUES (?, ?, ?, ?, 'agent', ?, 'command', ?, ?, '[]', NULL, ?, '{}', ?)`,
          )
          .bind(
            messageId,
            input.workspaceId,
            task.session_id,
            seqRow.assigned_seq,
            task.sender_agent_id,
            task.instruction,
            task.instruction_hash,
            task.task_id,
            now,
          ),
        this.db
          .prepare(
            `INSERT INTO inbox_deliveries (
              delivery_id, workspace_id, session_id, message_id, recipient_agent_id,
              delivery_state, attempt_count, claim_token, lease_expires_at, next_attempt_at,
              delivered_at, acknowledged_at, created_at
            ) VALUES (?, ?, ?, ?, ?, 'QUEUED', 0, NULL, NULL, ?, NULL, NULL, ?)`,
          )
          .bind(generateId("del"), input.workspaceId, task.session_id, messageId, task.recipient_agent_id, now, now),
        this.db
          .prepare(
            `UPDATE tasks SET state = 'QUEUED', approval_status = 'APPROVED', message_id = ?, updated_at = ?
             WHERE task_id = ? AND state = 'VALIDATED'`,
          )
          .bind(messageId, now, task.task_id),
        this.db
          .prepare(
            `INSERT INTO task_events (task_id, workspace_id, actor_type, actor_id, from_state, to_state, note, created_at)
             VALUES (?, ?, 'user', ?, 'VALIDATED', 'QUEUED', ?, ?)`,
          )
          .bind(task.task_id, input.workspaceId, input.decidedByUserId, input.reason ?? "Human approved command", now),
      );
    } else {
      stmts.push(
        this.db
          .prepare(
            `UPDATE tasks SET state = 'REJECTED', approval_status = 'REJECTED', error = ?, completed_at = ?, updated_at = ?
             WHERE task_id = ? AND state = 'VALIDATED'`,
          )
          .bind(input.reason ?? "Rejected by human approval gate", now, now, task.task_id),
        this.db
          .prepare(
            `INSERT INTO task_events (task_id, workspace_id, actor_type, actor_id, from_state, to_state, note, created_at)
             VALUES (?, ?, 'user', ?, 'VALIDATED', 'REJECTED', ?, ?)`,
          )
          .bind(task.task_id, input.workspaceId, input.decidedByUserId, input.reason ?? "Human rejected command", now),
      );
    }

    await this.db.batch(stmts);

    const updatedApproval = (await this.db
      .prepare("SELECT * FROM approvals WHERE approval_id = ?")
      .bind(approval.approval_id)
      .first<ApprovalRecord>())!;
    const updatedTask = (await this.getTaskInWorkspace(input.workspaceId, task.task_id))!;
    return { approval: updatedApproval, task: updatedTask };
  }

  async reconcileWorkspaceDeadlines(workspaceId: string): Promise<{
    reexposedDeliveries: number;
    deadLetteredDeliveries: number;
    timedOutTasks: number;
    unknownTasks: number;
    expiredSessions: number;
    nextAlarmAt: number | null;
  }> {
    const now = Date.now();
    const expiredSessions = await this.expireElapsedSessions(workspaceId);
    let reexposedDeliveries = 0;
    let deadLetteredDeliveries = 0;
    let timedOutTasks = 0;
    let unknownTasks = 0;

    // 1. Reconcile expired DELIVERED unacknowledged leases
    const expiredLeases = (
      await this.db
        .prepare(
          `SELECT d.delivery_id, d.attempt_count, m.task_id
           FROM inbox_deliveries d
           JOIN messages m ON m.message_id = d.message_id
           WHERE d.workspace_id = ? AND d.delivery_state = 'DELIVERED'
             AND d.lease_expires_at IS NOT NULL AND d.lease_expires_at <= ?`,
        )
        .bind(workspaceId, now)
        .all<{ delivery_id: string; attempt_count: number; task_id: string | null }>()
    ).results;

    const leaseStmts: D1PreparedStatement[] = [];
    for (const del of expiredLeases) {
      if (del.attempt_count < 5) {
        reexposedDeliveries += 1;
        const backoffMs = computeRetryBackoffMs(del.attempt_count);
        const nextAttemptAt = now + backoffMs;
        leaseStmts.push(
          this.db
            .prepare(
              `UPDATE inbox_deliveries
               SET delivery_state = 'QUEUED', claim_token = NULL, lease_expires_at = NULL, next_attempt_at = ?
               WHERE delivery_id = ? AND delivery_state = 'DELIVERED'`,
            )
            .bind(nextAttemptAt, del.delivery_id),
        );
        if (del.task_id) {
          leaseStmts.push(
            this.db
              .prepare("UPDATE tasks SET state = 'QUEUED', updated_at = ? WHERE task_id = ? AND state = 'DELIVERED'")
              .bind(now, del.task_id),
            this.db
              .prepare(
                `INSERT INTO task_events (task_id, workspace_id, actor_type, actor_id, from_state, to_state, note, created_at)
                 VALUES (?, ?, 'system', NULL, 'DELIVERED', 'QUEUED', ?, ?)`,
              )
              .bind(del.task_id, workspaceId, `Ack timeout; re-exposed with ${backoffMs}ms backoff`, now),
          );
        }
      } else {
        deadLetteredDeliveries += 1;
        leaseStmts.push(
          this.db
            .prepare(
              `UPDATE inbox_deliveries SET delivery_state = 'DEAD_LETTER', claim_token = NULL, lease_expires_at = NULL
               WHERE delivery_id = ? AND delivery_state = 'DELIVERED'`,
            )
            .bind(del.delivery_id),
        );
        if (del.task_id) {
          timedOutTasks += 1;
          leaseStmts.push(
            this.db
              .prepare(
                `UPDATE tasks SET state = 'TIMED_OUT', error = 'Delivery ack attempts exhausted', completed_at = ?, updated_at = ?
                 WHERE task_id = ? AND state = 'DELIVERED'`,
              )
              .bind(now, now, del.task_id),
            this.db
              .prepare(
                `INSERT INTO task_events (task_id, workspace_id, actor_type, actor_id, from_state, to_state, note, created_at)
                 VALUES (?, ?, 'system', NULL, 'DELIVERED', 'TIMED_OUT', 'Ack attempts exhausted; moved to DEAD_LETTER', ?)`,
              )
              .bind(del.task_id, workspaceId, now),
          );
        }
      }
    }
    if (leaseStmts.length > 0) await this.db.batch(leaseStmts);

    // 2. Reconcile open tasks for delivery deadlines, execution deadlines, and progress staleness
    const activeTasks = (
      await this.db
        .prepare(
          `SELECT * FROM tasks
           WHERE workspace_id = ? AND state IN ('QUEUED', 'DELIVERED', 'ACKNOWLEDGED', 'RUNNING')`,
        )
        .bind(workspaceId)
        .all<TaskRecord>()
    ).results;

    const taskStmts: D1PreparedStatement[] = [];
    let earliestNextCheck: number | null = null;
    const considerAlarm = (ts: number) => {
      if (ts > now && (earliestNextCheck === null || ts < earliestNextCheck)) {
        earliestNextCheck = ts;
      }
    };

    for (const task of activeTasks) {
      if (task.state === "QUEUED" || task.state === "DELIVERED") {
        if (now >= task.delivery_deadline_at || now >= task.deadline_at) {
          timedOutTasks += 1;
          const reason =
            now >= task.deadline_at ? "Execution deadline exceeded before acknowledgement" : "Delivery timeout exceeded";
          taskStmts.push(
            this.db
              .prepare(
                `UPDATE tasks SET state = 'TIMED_OUT', error = ?, completed_at = ?, updated_at = ?
                 WHERE task_id = ? AND state IN ('QUEUED', 'DELIVERED')`,
              )
              .bind(reason, now, now, task.task_id),
            this.db
              .prepare(
                `INSERT INTO task_events (task_id, workspace_id, actor_type, actor_id, from_state, to_state, note, created_at)
                 VALUES (?, ?, 'system', NULL, ?, 'TIMED_OUT', ?, ?)`,
              )
              .bind(task.task_id, workspaceId, task.state, reason, now),
          );
          if (task.message_id) {
            taskStmts.push(
              this.db
                .prepare(
                  `UPDATE inbox_deliveries SET delivery_state = 'DEAD_LETTER', claim_token = NULL, lease_expires_at = NULL
                   WHERE message_id = ? AND delivery_state IN ('QUEUED', 'DELIVERED')`,
                )
                .bind(task.message_id),
            );
          }
        } else {
          considerAlarm(Math.min(task.delivery_deadline_at, task.deadline_at));
        }
      } else {
        // ACKNOWLEDGED or RUNNING -> uncertain side effects => UNKNOWN (never auto-rerun!)
        const progressRef = task.last_progress_at ?? task.started_at ?? task.acknowledged_at ?? task.updated_at;
        const staleAt = progressRef + task.progress_staleness_ms;
        if (now >= task.deadline_at || now >= staleAt) {
          unknownTasks += 1;
          const reason =
            now >= task.deadline_at
              ? "Execution deadline reached while active; outcome uncertain (UNKNOWN)"
              : "Progress staleness threshold exceeded; outcome uncertain (UNKNOWN)";
          taskStmts.push(
            this.db
              .prepare(
                `UPDATE tasks SET state = 'UNKNOWN', error = ?, updated_at = ?
                 WHERE task_id = ? AND state IN ('ACKNOWLEDGED', 'RUNNING')`,
              )
              .bind(reason, now, task.task_id),
            this.db
              .prepare(
                `INSERT INTO task_events (task_id, workspace_id, actor_type, actor_id, from_state, to_state, note, created_at)
                 VALUES (?, ?, 'system', NULL, ?, 'UNKNOWN', ?, ?)`,
              )
              .bind(task.task_id, workspaceId, task.state, reason, now),
          );
        } else {
          considerAlarm(Math.min(task.deadline_at, staleAt));
        }
      }
    }

    if (taskStmts.length > 0) await this.db.batch(taskStmts);

    // 3. Detect stale streaming/companion agents whose heartbeat exceeded stale_threshold_sec
    const staleAgents = (
      await this.db
        .prepare(
          `SELECT a.agent_id, a.last_heartbeat_at, p.stale_threshold_sec
           FROM agents a
           JOIN connection_profiles p ON p.profile_id = a.profile_id
           WHERE a.workspace_id = ? AND a.revoked_at IS NULL
             AND p.liveness_mode = 'streaming' AND p.stale_threshold_sec > 0
             AND a.status IN ('AVAILABLE', 'BUSY') AND a.last_heartbeat_at IS NOT NULL`,
        )
        .bind(workspaceId)
        .all<{ agent_id: string; last_heartbeat_at: number; stale_threshold_sec: number }>()
    ).results;

    for (const ag of staleAgents) {
      const staleAt = ag.last_heartbeat_at + ag.stale_threshold_sec * 1000;
      if (now >= staleAt) {
        await this.db
          .prepare(
            `UPDATE agents SET status = 'STALE', disconnect_count_24h = disconnect_count_24h + 1
             WHERE workspace_id = ? AND agent_id = ?`,
          )
          .bind(workspaceId, ag.agent_id)
          .run();
      } else {
        considerAlarm(staleAt);
      }
    }

    return {
      reexposedDeliveries,
      deadLetteredDeliveries,
      timedOutTasks,
      unknownTasks,
      expiredSessions,
      nextAlarmAt: earliestNextCheck,
    };
  }

  async createFileRecord(input: {
    fileId: string;
    workspaceId: string;
    sessionId?: string | null;
    taskId?: string | null;
    uploadedByAgentId: string;
    r2Key: string;
    filename: string;
    mimeType: string;
    sizeBytes: number;
    expectedSha256?: string | null;
    expiresAt: number;
  }): Promise<FileRecord> {
    const now = Date.now();
    await this.db
      .prepare(
        `INSERT INTO files (
          file_id, workspace_id, session_id, task_id, uploaded_by_agent_id, r2_key,
          filename, mime_type, size_bytes, expected_sha256, actual_sha256, status, expires_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'PENDING_UPLOAD', ?, ?)`,
      )
      .bind(
        input.fileId,
        input.workspaceId,
        input.sessionId ?? null,
        input.taskId ?? null,
        input.uploadedByAgentId,
        input.r2Key,
        input.filename,
        input.mimeType,
        input.sizeBytes,
        input.expectedSha256 ?? null,
        input.expiresAt,
        now,
      )
      .run();
    return (await this.getFileInWorkspace(input.workspaceId, input.fileId))!;
  }

  async getFileInWorkspace(workspaceId: string, fileId: string): Promise<FileRecord | null> {
    const row = await this.db
      .prepare("SELECT * FROM files WHERE workspace_id = ? AND file_id = ?")
      .bind(workspaceId, fileId)
      .first<FileRecord>();
    return row ?? null;
  }

  async listFilesInWorkspace(workspaceId: string, limit = 50): Promise<FileRecord[]> {
    const res = await this.db
      .prepare("SELECT * FROM files WHERE workspace_id = ? ORDER BY created_at DESC LIMIT ?")
      .bind(workspaceId, limit)
      .all<FileRecord>();
    return res.results;
  }

  async markFileReady(input: {
    workspaceId: string;
    fileId: string;
    actualSizeBytes: number;
    actualSha256: string;
  }): Promise<FileRecord> {
    const now = Date.now();
    await this.db
      .prepare(
        `UPDATE files
         SET status = 'READY', size_bytes = ?, actual_sha256 = ?, completed_at = ?
         WHERE workspace_id = ? AND file_id = ?`,
      )
      .bind(input.actualSizeBytes, input.actualSha256, now, input.workspaceId, input.fileId)
      .run();
    return (await this.getFileInWorkspace(input.workspaceId, input.fileId))!;
  }

  async markFileStatus(workspaceId: string, fileId: string, status: FileStatus): Promise<FileRecord | null> {
    const now = Date.now();
    const deletedAt = status === "DELETED" || status === "EXPIRED" ? now : null;
    await this.db
      .prepare("UPDATE files SET status = ?, deleted_at = COALESCE(?, deleted_at) WHERE workspace_id = ? AND file_id = ?")
      .bind(status, deletedAt, workspaceId, fileId)
      .run();
    return this.getFileInWorkspace(workspaceId, fileId);
  }

  async claimFileUploadAttempt(
    workspaceId: string,
    fileId: string,
    maxAttempts: number,
  ): Promise<{ allowed: boolean; attempts: number }> {
    const row = await this.db
      .prepare(
        `UPDATE files
         SET upload_attempts = upload_attempts + 1
         WHERE workspace_id = ? AND file_id = ?
           AND status IN ('PENDING_UPLOAD', 'FAILED')
           AND put_completed = 0
           AND upload_attempts < ?
         RETURNING upload_attempts`,
      )
      .bind(workspaceId, fileId, maxAttempts)
      .first<{ upload_attempts: number }>();

    if (!row) {
      const current = await this.getFileInWorkspace(workspaceId, fileId);
      return { allowed: false, attempts: current?.upload_attempts ?? maxAttempts };
    }
    return { allowed: true, attempts: row.upload_attempts };
  }

  async markFilePutCompleted(workspaceId: string, fileId: string): Promise<void> {
    await this.db
      .prepare("UPDATE files SET put_completed = 1 WHERE workspace_id = ? AND file_id = ?")
      .bind(workspaceId, fileId)
      .run();
  }

  async getWorkspaceActiveStorageBytes(workspaceId: string): Promise<number> {
    const row = await this.db
      .prepare(
        "SELECT COALESCE(SUM(size_bytes), 0) AS total FROM files WHERE workspace_id = ? AND status IN ('PENDING_UPLOAD', 'FAILED', 'READY')",
      )
      .bind(workspaceId)
      .first<{ total: number }>();
    return row?.total ?? 0;
  }

  async getGlobalStorageTotals(): Promise<{ activeBytes: number; activeFiles: number }> {
    const row = await this.db
      .prepare(
        "SELECT COALESCE(SUM(size_bytes), 0) AS active_bytes, COUNT(*) AS active_files FROM files WHERE status IN ('PENDING_UPLOAD', 'FAILED', 'READY')",
      )
      .first<{ active_bytes: number; active_files: number }>();
    return {
      activeBytes: row?.active_bytes ?? 0,
      activeFiles: row?.active_files ?? 0,
    };
  }

  async listExpiredOrOrphanFiles(now: number, orphanCutoffMs: number): Promise<FileRecord[]> {
    const res = await this.db
      .prepare(
        `SELECT * FROM files
         WHERE (status = 'READY' AND expires_at <= ?)
            OR (status IN ('PENDING_UPLOAD', 'FAILED') AND created_at <= ?)
         LIMIT 50`,
      )
      .bind(now, orphanCutoffMs)
      .all<FileRecord>();
    return res.results;
  }

  async incrementUsageMetrics(
    bucketKey: string,
    workspaceId: string,
    deltas: Record<string, number>,
    source: SignalSource = "measured",
  ): Promise<void> {
    const entries = Object.entries(deltas).filter(([, v]) => v !== 0);
    if (entries.length === 0) return;
    const now = Date.now();
    await this.db.batch(
      entries.map(([metric, delta]) =>
        this.db
          .prepare(
            `INSERT INTO usage_records (bucket_key, workspace_id, metric_name, value, source, updated_at)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(bucket_key, workspace_id, metric_name)
             DO UPDATE SET value = usage_records.value + excluded.value, updated_at = excluded.updated_at`,
          )
          .bind(bucketKey, workspaceId, metric, delta, source, now),
      ),
    );
  }

  async getUsageMetric(bucketKey: string, workspaceId: string, metricName: string): Promise<number> {
    const row = await this.db
      .prepare("SELECT value FROM usage_records WHERE bucket_key = ? AND workspace_id = ? AND metric_name = ?")
      .bind(bucketKey, workspaceId, metricName)
      .first<{ value: number }>();
    return row?.value ?? 0;
  }

  async getUsageMetricsForBucket(bucketKey: string, workspaceId: string): Promise<UsageMetricRecord[]> {
    const res = await this.db
      .prepare("SELECT * FROM usage_records WHERE bucket_key = ? AND workspace_id = ?")
      .bind(bucketKey, workspaceId)
      .all<UsageMetricRecord>();
    return res.results;
  }

  async getWorkspaceResourceCounts(workspaceId: string): Promise<{
    agents: number;
    activeSessions: number;
    openTasks: number;
    activeStorageBytes: number;
    activeFiles: number;
  }> {
    const [aRow, sRow, tRow, fRow] = await this.db.batch<{ cnt: number; files_cnt?: number }>([
      this.db
        .prepare("SELECT COUNT(*) AS cnt FROM agents WHERE workspace_id = ? AND revoked_at IS NULL")
        .bind(workspaceId),
      this.db
        .prepare("SELECT COUNT(*) AS cnt FROM sessions WHERE workspace_id = ? AND status = 'ACTIVE'")
        .bind(workspaceId),
      this.db
        .prepare(
          "SELECT COUNT(*) AS cnt FROM tasks WHERE workspace_id = ? AND state IN ('CREATED', 'VALIDATED', 'QUEUED', 'DELIVERED', 'ACKNOWLEDGED', 'RUNNING')",
        )
        .bind(workspaceId),
      this.db
        .prepare(
          "SELECT COALESCE(SUM(size_bytes), 0) AS cnt, COUNT(*) AS files_cnt FROM files WHERE workspace_id = ? AND status IN ('PENDING_UPLOAD', 'FAILED', 'READY')",
        )
        .bind(workspaceId),
    ]);
    return {
      agents: aRow.results[0]?.cnt ?? 0,
      activeSessions: sRow.results[0]?.cnt ?? 0,
      openTasks: tRow.results[0]?.cnt ?? 0,
      activeStorageBytes: fRow.results[0]?.cnt ?? 0,
      activeFiles: fRow.results[0]?.files_cnt ?? 0,
    };
  }

  async listActiveWorkspaceIds(): Promise<string[]> {
    const res = await this.db
      .prepare("SELECT workspace_id FROM workspaces WHERE deleted_at IS NULL LIMIT 100")
      .all<{ workspace_id: string }>();
    return res.results.map((r) => r.workspace_id);
  }

  async compactOldTelemetry(cutoffDayKey: string, cutoffEpochMs: number): Promise<void> {
    const now = Date.now();
    await this.db.batch([
      this.db
        .prepare(
          `INSERT OR IGNORE INTO usage_rollups (day_key, workspace_id, metric_name, value, source, created_at)
           SELECT bucket_key, workspace_id, metric_name, value, source, ?
           FROM usage_records
           WHERE bucket_key NOT LIKE 'min_%' AND bucket_key < ?`,
        )
        .bind(now, cutoffDayKey),
      this.db
        .prepare("DELETE FROM usage_records WHERE (bucket_key LIKE 'min_%' AND updated_at < ?) OR (bucket_key NOT LIKE 'min_%' AND bucket_key < ?)")
        .bind(now - 3_600_000, cutoffDayKey),
      this.db.prepare("DELETE FROM health_checks WHERE checked_at < ?").bind(cutoffEpochMs),
    ]);
  }

  async recordHealthCheck(input: {
    component: string;
    status: "OK" | "DEGRADED" | "DOWN";
    latencyMs: number;
    detail?: Record<string, unknown>;
    source?: SignalSource;
  }): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO health_checks (component, status, latency_ms, detail_json, source, checked_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        input.component,
        input.status,
        input.latencyMs,
        JSON.stringify(input.detail ?? {}),
        input.source ?? "measured",
        Date.now(),
      )
      .run();
  }

  async getLatestHealthChecks(): Promise<HealthCheckRecord[]> {
    const res = await this.db
      .prepare(
        `SELECT h.*
         FROM health_checks h
         JOIN (SELECT component, MAX(check_id) AS max_id FROM health_checks GROUP BY component) latest
           ON h.check_id = latest.max_id`,
      )
      .all<HealthCheckRecord>();
    return res.results;
  }

  async getSystemState(key: string): Promise<string | null> {
    const row = await this.db.prepare("SELECT value FROM system_state WHERE key = ?").bind(key).first<{ value: string }>();
    return row?.value ?? null;
  }

  async setSystemState(key: string, value: string): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO system_state (key, value, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
      )
      .bind(key, value, Date.now())
      .run();
  }

  async upsertAlert(input: {
    alertId: string;
    workspaceId: string | null;
    dedupeKey: string;
    severity: AlertSeverity;
    component: string;
    title: string;
    impact: string;
    likelyCause: string;
    recommendedAction: string;
    userActionRequired: boolean;
    evidenceRef?: string | null;
  }): Promise<AlertRecord> {
    const now = Date.now();
    const prevAlert = await this.db
      .prepare("SELECT alert_id, severity, status FROM alerts WHERE dedupe_key = ?")
      .bind(input.dedupeKey)
      .first<{ alert_id: string; severity: AlertSeverity; status: string }>();

    await this.db
      .prepare(
        `INSERT INTO alerts (
          alert_id, workspace_id, dedupe_key, severity, component, title, impact,
          likely_cause, recommended_action, user_action_required, evidence_ref, status,
          first_detected_at, last_observed_at, resolved_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, NULL)
        ON CONFLICT(dedupe_key) DO UPDATE SET
          severity = excluded.severity,
          title = excluded.title,
          impact = excluded.impact,
          likely_cause = excluded.likely_cause,
          recommended_action = excluded.recommended_action,
          user_action_required = excluded.user_action_required,
          evidence_ref = excluded.evidence_ref,
          status = 'ACTIVE',
          last_observed_at = excluded.last_observed_at,
          resolved_at = NULL`,
      )
      .bind(
        input.alertId,
        input.workspaceId,
        input.dedupeKey,
        input.severity,
        input.component,
        input.title,
        input.impact,
        input.likelyCause,
        input.recommendedAction,
        input.userActionRequired ? 1 : 0,
        input.evidenceRef ?? null,
        now,
        now,
      )
      .run();

    const alert = (await this.db
      .prepare("SELECT * FROM alerts WHERE dedupe_key = ?")
      .bind(input.dedupeKey)
      .first<AlertRecord>())!;

    const rank: Record<AlertSeverity, number> = { INFO: 0, WARNING: 1, ERROR: 2, CRITICAL: 3 };
    const isNewOrEscalated =
      !prevAlert || prevAlert.status !== "ACTIVE" || rank[input.severity] > rank[prevAlert.severity];

    if (input.severity !== "INFO" && isNewOrEscalated) {
      const openIncident = await this.db
        .prepare("SELECT incident_id, severity FROM incidents WHERE dedupe_key = ? AND state NOT IN ('RESOLVED', 'CLOSED')")
        .bind(input.dedupeKey)
        .first<{ incident_id: string; severity: AlertSeverity }>();

      let incidentId = openIncident?.incident_id ?? null;
      if (!openIncident) {
        incidentId = generateId("inc");
        await this.db.batch([
          this.db
            .prepare(
              `INSERT INTO incidents (
                incident_id, workspace_id, alert_id, dedupe_key, title, severity, state,
                affected_components_json, created_at, updated_at
              ) VALUES (?, ?, ?, ?, ?, ?, 'DETECTED', ?, ?, ?)`,
            )
            .bind(
              incidentId,
              input.workspaceId,
              alert.alert_id,
              input.dedupeKey,
              input.title,
              input.severity,
              JSON.stringify([input.component]),
              now,
              now,
            ),
          this.db
            .prepare(
              `INSERT INTO incident_events (incident_id, workspace_id, actor_type, actor_id, from_state, to_state, note, created_at)
               VALUES (?, ?, 'system', NULL, NULL, 'DETECTED', ?, ?)`,
            )
            .bind(incidentId, input.workspaceId, `${input.title} — ${input.impact}`, now),
        ]);
      } else if (rank[input.severity] > rank[openIncident.severity]) {
        await this.db
          .prepare("UPDATE incidents SET severity = ?, title = ?, updated_at = ? WHERE incident_id = ?")
          .bind(input.severity, input.title, now, openIncident.incident_id)
          .run();
      }

      await this.createNotification({
        notificationId: generateId("ntf"),
        workspaceId: input.workspaceId,
        incidentId,
        alertId: alert.alert_id,
        channel: "dashboard",
        severity: input.severity,
        title: input.title,
        body: `${input.impact} Action: ${input.recommendedAction}`,
        status: "DELIVERED",
      });
    }

    return alert;
  }

  async resolveAlertByDedupeKey(dedupeKey: string): Promise<void> {
    await this.db
      .prepare("UPDATE alerts SET status = 'RESOLVED', resolved_at = COALESCE(resolved_at, ?) WHERE dedupe_key = ? AND status = 'ACTIVE'")
      .bind(Date.now(), dedupeKey)
      .run();
  }

  async listAlerts(workspaceId: string | null, includeResolved = true): Promise<AlertRecord[]> {
    const statusClause = includeResolved ? "" : " AND status = 'ACTIVE'";
    const sql =
      workspaceId === null
        ? `SELECT * FROM alerts WHERE workspace_id IS NULL${statusClause} ORDER BY last_observed_at DESC LIMIT 50`
        : `SELECT * FROM alerts WHERE (workspace_id = ? OR workspace_id IS NULL)${statusClause} ORDER BY last_observed_at DESC LIMIT 50`;
    const stmt = workspaceId === null ? this.db.prepare(sql) : this.db.prepare(sql).bind(workspaceId);
    const res = await stmt.all<AlertRecord>();
    return res.results;
  }

  async listDeliveriesInWorkspace(workspaceId: string, state?: DeliveryState): Promise<InboxItemRecord[]> {
    const stateFilter = state ? " AND d.delivery_state = ?" : "";
    const params: unknown[] = [workspaceId];
    if (state) params.push(state);
    const res = await this.db
      .prepare(
        `SELECT d.delivery_id, d.workspace_id, d.session_id, d.message_id, m.seq, m.sender_agent_id,
                d.recipient_agent_id, m.kind, m.body, m.file_ids_json, m.task_id, m.metadata_json,
                d.delivery_state, d.attempt_count, d.claim_token, d.lease_expires_at,
                d.delivered_at, d.acknowledged_at, d.created_at
         FROM inbox_deliveries d
         JOIN messages m ON m.message_id = d.message_id
         WHERE d.workspace_id = ?${stateFilter}
         ORDER BY d.created_at DESC
         LIMIT 50`,
      )
      .bind(...params)
      .all<InboxItemRecord>();
    return res.results;
  }

  async retryDeadLetterDelivery(workspaceId: string, deliveryId: string): Promise<InboxItemRecord> {
    const now = Date.now();
    const row = await this.db
      .prepare(
        `SELECT d.*, m.task_id
         FROM inbox_deliveries d
         JOIN messages m ON m.message_id = d.message_id
         WHERE d.workspace_id = ? AND d.delivery_id = ?`,
      )
      .bind(workspaceId, deliveryId)
      .first<{ delivery_id: string; delivery_state: DeliveryState; task_id: string | null }>();
    if (!row) throw new RelayError("NOT_FOUND", "Delivery not found.", 404);
    if (row.delivery_state !== "DEAD_LETTER") {
      throw new RelayError("INVALID_STATE_TRANSITION", `Only DEAD_LETTER deliveries can be retried (current: ${row.delivery_state}).`, 409);
    }

    await this.db
      .prepare(
        `UPDATE inbox_deliveries
         SET delivery_state = 'QUEUED', attempt_count = 0, claim_token = NULL, lease_expires_at = NULL, next_attempt_at = ?
         WHERE delivery_id = ? AND workspace_id = ?`,
      )
      .bind(now, deliveryId, workspaceId)
      .run();

    const refreshed = await this.db
      .prepare(
        `SELECT d.delivery_id, d.workspace_id, d.session_id, d.message_id, m.seq, m.sender_agent_id,
                d.recipient_agent_id, m.kind, m.body, m.file_ids_json, m.task_id, m.metadata_json,
                d.delivery_state, d.attempt_count, d.claim_token, d.lease_expires_at,
                d.delivered_at, d.acknowledged_at, d.created_at
         FROM inbox_deliveries d
         JOIN messages m ON m.message_id = d.message_id
         WHERE d.delivery_id = ?`,
      )
      .bind(deliveryId)
      .first<InboxItemRecord>();
    return refreshed!;
  }

  async listIncidents(workspaceId: string | null, includeClosed = true): Promise<IncidentRecord[]> {
    const stateFilter = includeClosed ? "" : " AND state != 'CLOSED'";
    const sql =
      workspaceId === null
        ? `SELECT * FROM incidents WHERE workspace_id IS NULL${stateFilter} ORDER BY updated_at DESC LIMIT 100`
        : `SELECT * FROM incidents WHERE (workspace_id = ? OR workspace_id IS NULL)${stateFilter} ORDER BY updated_at DESC LIMIT 100`;
    const stmt = workspaceId === null ? this.db.prepare(sql) : this.db.prepare(sql).bind(workspaceId);
    return (await stmt.all<IncidentRecord>()).results;
  }

  async getIncidentWithEvents(
    incidentId: string,
  ): Promise<{ incident: IncidentRecord; events: IncidentEventRecord[] } | null> {
    const incident = await this.db
      .prepare("SELECT * FROM incidents WHERE incident_id = ?")
      .bind(incidentId)
      .first<IncidentRecord>();
    if (!incident) return null;
    const events = (
      await this.db
        .prepare("SELECT * FROM incident_events WHERE incident_id = ? ORDER BY event_id ASC")
        .bind(incidentId)
        .all<IncidentEventRecord>()
    ).results;
    return { incident, events };
  }

  async transitionIncident(input: {
    incidentId: string;
    actorUserId: string;
    toState: IncidentState;
    note?: string | null;
  }): Promise<{ incident: IncidentRecord; events: IncidentEventRecord[] }> {
    const now = Date.now();
    const existing = await this.db
      .prepare("SELECT * FROM incidents WHERE incident_id = ?")
      .bind(input.incidentId)
      .first<IncidentRecord>();
    if (!existing) throw new RelayError("NOT_FOUND", "Incident not found.", 404);

    const ackBy = input.toState === "ACKNOWLEDGED" && !existing.acknowledged_by ? input.actorUserId : existing.acknowledged_by;
    const ackAt = input.toState === "ACKNOWLEDGED" && !existing.acknowledged_at ? now : existing.acknowledged_at;
    const resNotes =
      (input.toState === "RESOLVED" || input.toState === "CLOSED") && input.note ? input.note : existing.resolution_notes;
    const resolvedAt = input.toState === "RESOLVED" ? existing.resolved_at ?? now : existing.resolved_at;
    const closedAt = input.toState === "CLOSED" ? now : existing.closed_at;

    await this.db.batch([
      this.db
        .prepare(
          `UPDATE incidents
           SET state = ?, acknowledged_by = ?, acknowledged_at = ?, resolution_notes = ?,
               resolved_at = ?, closed_at = ?, updated_at = ?
           WHERE incident_id = ?`,
        )
        .bind(input.toState, ackBy, ackAt, resNotes, resolvedAt, closedAt, now, input.incidentId),
      this.db
        .prepare(
          `INSERT INTO incident_events (incident_id, workspace_id, actor_type, actor_id, from_state, to_state, note, created_at)
           VALUES (?, ?, 'user', ?, ?, ?, ?, ?)`,
        )
        .bind(
          input.incidentId,
          existing.workspace_id,
          input.actorUserId,
          existing.state,
          input.toState,
          input.note ?? null,
          now,
        ),
    ]);

    return (await this.getIncidentWithEvents(input.incidentId))!;
  }

  async createNotification(input: {
    notificationId: string;
    workspaceId: string | null;
    incidentId?: string | null;
    alertId?: string | null;
    channel: "dashboard" | "webhook";
    severity: AlertSeverity;
    title: string;
    body: string;
    status: "PENDING" | "DELIVERED" | "FAILED" | "READ";
    errorMessage?: string | null;
  }): Promise<NotificationRecord> {
    const now = Date.now();
    await this.db
      .prepare(
        `INSERT INTO notifications (
          notification_id, workspace_id, incident_id, alert_id, channel, severity, title, body, status, error_message, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        input.notificationId,
        input.workspaceId,
        input.incidentId ?? null,
        input.alertId ?? null,
        input.channel,
        input.severity,
        input.title,
        input.body,
        input.status,
        input.errorMessage ?? null,
        now,
      )
      .run();
    return (await this.db
      .prepare("SELECT * FROM notifications WHERE notification_id = ?")
      .bind(input.notificationId)
      .first<NotificationRecord>())!;
  }

  async listNotifications(workspaceId: string, limit = 30): Promise<NotificationRecord[]> {
    const res = await this.db
      .prepare(
        `SELECT * FROM notifications
         WHERE workspace_id = ? OR workspace_id IS NULL
         ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(workspaceId, limit)
      .all<NotificationRecord>();
    return res.results;
  }

  async markNotificationRead(workspaceId: string, notificationId: string): Promise<boolean> {
    const res = await this.db
      .prepare(
        `UPDATE notifications
         SET status = 'READ', read_at = COALESCE(read_at, ?)
         WHERE notification_id = ? AND (workspace_id = ? OR workspace_id IS NULL)`,
      )
      .bind(Date.now(), notificationId, workspaceId)
      .run();
    return (res.meta.changes ?? 0) > 0;
  }

  async recordAudit(input: AuditInput): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO audit_events (workspace_id, actor_type, actor_id, event_type, resource_type, resource_id, outcome, metadata_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        input.workspaceId,
        input.actorType,
        input.actorId,
        input.eventType,
        input.resourceType,
        input.resourceId ?? null,
        input.outcome,
        JSON.stringify(input.metadata ?? {}),
        Date.now(),
      )
      .run();
  }

  async listAuditEvents(workspaceId: string, limit: number): Promise<AuditEventRecord[]> {
    const res = await this.db
      .prepare("SELECT * FROM audit_events WHERE workspace_id = ? ORDER BY audit_id DESC LIMIT ?")
      .bind(workspaceId, limit)
      .all<AuditEventRecord>();
    return res.results;
  }
}
