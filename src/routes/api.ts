import { Hono } from "hono";
import { z } from "zod";
import { D1RelayStore } from "../adapters/d1/store";
import { R2BlobStore } from "../adapters/r2/blob";
import {
  completePasswordRecovery,
  deleteAccount,
  loginAccount,
  logoutAccount,
  registerAccount,
  requestPasswordRecovery,
} from "../core/accounts";
import {
  issueAgentBearerCredential,
  registerWorkspaceAgent,
  revokeAgentCredential,
  updateWorkspaceAgent,
} from "../core/agents";
import { deleteWorkspaceFile, handleSignedDownload, handleSignedUpload } from "../core/files";
import { getWorkspaceQuotaLimits, getWorkspaceUsageSummary } from "../core/quotas";
import { checkMonitoringFreshness, runScheduledMaintenance } from "../core/reliability";
import { decideTaskApproval, requestTaskCancellation, resolveUnknownTask } from "../core/tasks";
import {
  createUserWorkspace,
  inviteWorkspaceMember,
  listUserWorkspaces,
  removeWorkspaceMember,
  requireWorkspaceAccess,
  updateWorkspaceQuotas,
} from "../core/workspaces";
import { DeliveryState, HumanAuthContext, RelayError, TaskState } from "../domain/types";
import {
  buildSessionCookie,
  clearSessionCookie,
  errorResponse,
  notifyWorkspace,
  parseCookies,
  RelayEnv,
  scheduleWorkspaceWatchdog,
  SESSION_COOKIE_NAME,
} from "../env";
import { generateId, sha256Hex } from "../lib/crypto";

async function resolveHumanAuth(request: Request, store: D1RelayStore): Promise<HumanAuthContext> {
  const cookies = parseCookies(request.headers.get("cookie") ?? undefined);
  let rawToken = cookies[SESSION_COOKIE_NAME];

  if (!rawToken) {
    const authHeader = request.headers.get("Authorization") ?? "";
    if (authHeader.startsWith("Bearer rly_ses_")) {
      rawToken = authHeader.slice("Bearer ".length).trim();
    }
  }

  if (!rawToken) {
    throw new RelayError("UNAUTHORIZED", "Authentication required.", 401);
  }

  const human = await store.findUserBySessionTokenHash(await sha256Hex(rawToken));
  if (!human) {
    throw new RelayError("UNAUTHORIZED", "Session expired or invalid.", 401);
  }
  return human;
}

function parseOrThrow<T>(schema: z.ZodType<T>, data: unknown): T {
  const res = schema.safeParse(data);
  if (!res.success) {
    throw new RelayError(
      "VALIDATION_ERROR",
      res.error.issues.map((i) => `${i.path.join(".") || "body"}: ${i.message}`).join("; "),
      400,
    );
  }
  return res.data;
}

export function createApiRoutes(): Hono<{ Bindings: RelayEnv }> {
  const api = new Hono<{ Bindings: RelayEnv }>();

  api.get("/health/live", (c) =>
    c.json({
      status: "ok",
      service: "relay-gateway",
      environment: c.env.RELAY_ENVIRONMENT ?? "beta",
      timestamp: new Date().toISOString(),
    }),
  );

  api.get("/health/ready", async (c) => {
    const store = new D1RelayStore(c.env.RELAY_DB);
    const db = await store.pingDb();
    let r2Ok = false;
    const r2Start = Date.now();
    try {
      const blobStore = new R2BlobStore(c.env.RELAY_FILES);
      await blobStore.head("__health_probe_nonexistent__");
      r2Ok = true;
    } catch {
      r2Ok = false;
    }
    const r2LatencyMs = Date.now() - r2Start;
    const monitoring = await checkMonitoringFreshness(store);
    const activeGlobalAlerts = await store.listAlerts(null, false);
    const observedAt = new Date().toISOString();
    const ok = db.ok && r2Ok && monitoring.fresh;

    return c.json(
      {
        status: ok ? "ready" : "degraded",
        service: "relay-gateway",
        observed_at: observedAt,
        checks: {
          database: {
            status: db.ok ? "ok" : "down",
            latency_ms: db.latencyMs,
            source: "measured",
            observed_at: observedAt,
          },
          object_storage: {
            status: r2Ok ? "ok" : "down",
            latency_ms: r2LatencyMs,
            source: "measured",
            observed_at: observedAt,
          },
          monitoring_pipeline: {
            status: monitoring.fresh ? "ok" : "stale",
            last_checked_at: monitoring.lastCheckedAt ? new Date(monitoring.lastCheckedAt).toISOString() : null,
            age_ms: monitoring.ageMs,
            source: "measured",
            observed_at: observedAt,
          },
        },
        active_global_alerts: activeGlobalAlerts,
      },
      ok ? 200 : 503,
    );
  });

  // FR-01 User Accounts
  api.post("/api/v1/auth/register", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const body = parseOrThrow(
        z.object({
          email: z.string().email(),
          password: z.string().min(8).max(128),
          display_name: z.string().min(1).max(80),
          workspace_name: z.string().min(2).max(80).optional(),
        }),
        await c.req.json(),
      );
      const result = await registerAccount(store, {
        email: body.email,
        password: body.password,
        displayName: body.display_name,
        workspaceName: body.workspace_name,
      });
      return new Response(JSON.stringify({ user: result.user, workspace: result.workspace }), {
        status: 201,
        headers: {
          "Content-Type": "application/json",
          "Set-Cookie": buildSessionCookie(result.sessionToken, c.req.url),
        },
      });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.post("/api/v1/auth/login", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const body = parseOrThrow(
        z.object({ email: z.string().email(), password: z.string().min(1) }),
        await c.req.json(),
      );
      const result = await loginAccount(store, body);
      const workspaces = await listUserWorkspaces(store, result.user.user_id);
      return new Response(JSON.stringify({ user: result.user, workspaces }), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Set-Cookie": buildSessionCookie(result.sessionToken, c.req.url),
        },
      });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.post("/api/v1/auth/logout", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      await logoutAccount(store, human.user_id, human.session_token_hash);
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Set-Cookie": clearSessionCookie(c.req.url),
        },
      });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.get("/api/v1/auth/me", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const user = await store.findUserById(human.user_id);
      const workspaces = await listUserWorkspaces(store, human.user_id);
      return c.json({ user, workspaces });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.patch("/api/v1/auth/profile", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const body = parseOrThrow(z.object({ display_name: z.string().min(1).max(80) }), await c.req.json());
      const user = await store.updateUserDisplayName(human.user_id, body.display_name.trim());
      return c.json({ user });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.post("/api/v1/auth/recover", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const body = parseOrThrow(z.object({ email: z.string().email() }), await c.req.json());
      const res = await requestPasswordRecovery(store, body.email);
      // Never expose raw reset tokens over public HTTP outside explicit local/test environments
      if (c.env.RELAY_ENVIRONMENT === "test" && res.resetToken) {
        return c.json({ accepted: true, test_reset_token: res.resetToken });
      }
      return c.json({ accepted: true });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.post("/api/v1/auth/reset", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const body = parseOrThrow(
        z.object({ reset_token: z.string().min(10), new_password: z.string().min(8).max(128) }),
        await c.req.json(),
      );
      await completePasswordRecovery(store, { resetToken: body.reset_token, newPassword: body.new_password });
      return c.json({ ok: true });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.delete("/api/v1/auth/account", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      await deleteAccount(store, human.user_id);
      return new Response(JSON.stringify({ ok: true, deleted: true }), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Set-Cookie": clearSessionCookie(c.req.url),
        },
      });
    } catch (err) {
      return errorResponse(err);
    }
  });

  // Connection Profiles
  api.get("/api/v1/profiles", async (c) => {
    const store = new D1RelayStore(c.env.RELAY_DB);
    return c.json({ profiles: await store.listConnectionProfiles() });
  });

  // FR-02 Workspaces & Members
  api.get("/api/v1/workspaces", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      return c.json({ workspaces: await listUserWorkspaces(store, human.user_id) });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.post("/api/v1/workspaces", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const body = parseOrThrow(
        z.object({ name: z.string().min(2).max(80), slug: z.string().min(2).max(64).optional() }),
        await c.req.json(),
      );
      const workspace = await createUserWorkspace(store, human.user_id, body);
      return c.json({ workspace }, 201);
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.get("/api/v1/workspaces/:workspaceId/members", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);
      return c.json({ members: await store.listWorkspaceMembers(workspaceId) });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.post("/api/v1/workspaces/:workspaceId/members", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      const body = parseOrThrow(
        z.object({ email: z.string().email(), role: z.enum(["owner", "member"]).default("member") }),
        await c.req.json(),
      );
      const member = await inviteWorkspaceMember(store, workspaceId, human.user_id, body);
      return c.json({ member }, 201);
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.delete("/api/v1/workspaces/:workspaceId/members/:userId", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      await removeWorkspaceMember(store, c.req.param("workspaceId"), human.user_id, c.req.param("userId"));
      return c.json({ ok: true });
    } catch (err) {
      return errorResponse(err);
    }
  });

  // FR-03..FR-05 Agents & Credentials
  api.get("/api/v1/workspaces/:workspaceId/agents", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);
      const [agents, credentials] = await Promise.all([
        store.listAgentsInWorkspace(workspaceId),
        store.listAgentCredentials(workspaceId),
      ]);
      return c.json({ agents, credentials });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.post("/api/v1/workspaces/:workspaceId/agents", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      const body = parseOrThrow(
        z.object({
          agent_id: z.string().min(3).max(64).optional(),
          host_type: z.enum(["chatgpt", "claude", "antigravity", "perplexity", "vscode", "custom"]),
          display_name: z.string().min(1).max(80),
          profile_id: z.string().optional(),
          capabilities: z.array(z.string()).optional(),
          issue_bearer_token: z.boolean().default(true),
        }),
        await c.req.json(),
      );
      const res = await registerWorkspaceAgent(store, {
        workspaceId,
        actorUserId: human.user_id,
        agentId: body.agent_id,
        hostType: body.host_type,
        displayName: body.display_name,
        profileId: body.profile_id,
        capabilities: body.capabilities,
        issueBearerToken: body.issue_bearer_token,
      });

      const url = new URL(c.req.url);
      const mcpEndpoint = `${url.protocol}//${url.host}/mcp`;
      return c.json(
        {
          agent: res.agent,
          credential: res.credential,
          bearer_token: res.bearerToken,
          mcp_config_snippet: res.bearerToken
            ? {
                mcpServers: {
                  relay: {
                    serverUrl: mcpEndpoint,
                    headers: { Authorization: `Bearer ${res.bearerToken}` },
                  },
                },
              }
            : null,
        },
        201,
      );
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.patch("/api/v1/workspaces/:workspaceId/agents/:agentId", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const body = parseOrThrow(
        z.object({
          display_name: z.string().min(1).max(80).optional(),
          status: z.enum(["REGISTERED", "CONNECTING", "AVAILABLE", "BUSY", "OFFLINE", "STALE", "DISCONNECTED"]).optional(),
          capabilities: z.array(z.string()).optional(),
        }),
        await c.req.json(),
      );
      const agent = await updateWorkspaceAgent(
        store,
        c.req.param("workspaceId"),
        human.user_id,
        c.req.param("agentId"),
        {
          displayName: body.display_name,
          status: body.status,
          capabilities: body.capabilities,
        },
      );
      return c.json({ agent });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.post("/api/v1/workspaces/:workspaceId/agents/:agentId/credentials", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const res = await issueAgentBearerCredential(store, {
        workspaceId: c.req.param("workspaceId"),
        actorUserId: human.user_id,
        agentId: c.req.param("agentId"),
      });
      return c.json({ credential: res.credential, bearer_token: res.bearerToken }, 201);
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.post("/api/v1/workspaces/:workspaceId/credentials/:credentialId/revoke", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      await revokeAgentCredential(store, c.req.param("workspaceId"), human.user_id, c.req.param("credentialId"));
      return c.json({ ok: true, revoked: true });
    } catch (err) {
      return errorResponse(err);
    }
  });

  // Sessions, Tasks, Approvals & Audit (R1/R2)
  api.get("/api/v1/workspaces/:workspaceId/sessions", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);
      return c.json({ sessions: await store.listSessionsInWorkspace(workspaceId) });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.post("/api/v1/workspaces/:workspaceId/sessions", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);
      const body = parseOrThrow(
        z.object({
          title: z.string().min(1).max(120),
          kind: z.enum(["direct", "group"]).default("group"),
          participant_agent_ids: z.array(z.string().min(1)).min(1).max(20),
          expires_in_sec: z.number().int().min(60).max(2_592_000).optional(),
        }),
        await c.req.json(),
      );
      for (const agentId of body.participant_agent_ids) {
        const agent = await store.getAgentInWorkspace(workspaceId, agentId);
        if (!agent || agent.revoked_at !== null) {
          throw new RelayError("NOT_FOUND", `Agent '${agentId}' not found in workspace.`, 404);
        }
      }
      const res = await store.createSession({
        sessionId: generateId("sess"),
        workspaceId,
        title: body.title,
        kind: body.kind,
        createdByType: "user",
        createdById: human.user_id,
        participantAgentIds: body.participant_agent_ids,
        expiresAt: body.expires_in_sec ? Date.now() + body.expires_in_sec * 1000 : null,
      });
      notifyWorkspace(c.env, c.executionCtx, workspaceId, "session.created", {
        session_id: res.session.session_id,
      });
      return c.json(res, 201);
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.get("/api/v1/workspaces/:workspaceId/sessions/:sessionId", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      const sessionId = c.req.param("sessionId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);
      const session = await store.getSessionInWorkspace(workspaceId, sessionId);
      if (!session) throw new RelayError("NOT_FOUND", "Session not found.", 404);
      const members = await store.getSessionMembers(workspaceId, sessionId, true);
      return c.json({ session, members });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.post("/api/v1/workspaces/:workspaceId/sessions/:sessionId/close", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      const sessionId = c.req.param("sessionId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);
      const session = await store.closeSession(workspaceId, sessionId);
      if (!session) throw new RelayError("NOT_FOUND", "Session not found.", 404);
      await store.recordAudit({
        workspaceId,
        actorType: "user",
        actorId: human.user_id,
        eventType: "session.closed",
        resourceType: "session",
        resourceId: sessionId,
        outcome: "allow",
      });
      return c.json({ session });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.get("/api/v1/workspaces/:workspaceId/tasks", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);
      const state = c.req.query("state") as TaskState | undefined;
      const sessionId = c.req.query("session_id");
      const recipientAgentId = c.req.query("recipient_agent_id");
      const tasks = await store.listTasksInWorkspace(workspaceId, { state, sessionId, recipientAgentId });
      return c.json({ tasks });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.get("/api/v1/workspaces/:workspaceId/tasks/:taskId", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      const taskId = c.req.param("taskId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);
      const task = await store.getTaskInWorkspace(workspaceId, taskId);
      if (!task) throw new RelayError("NOT_FOUND", "Task not found.", 404);
      const [events, approvals] = await Promise.all([
        store.listTaskEvents(workspaceId, taskId),
        store.listApprovalsForTask(workspaceId, taskId),
      ]);
      return c.json({ task, events, approvals });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.post("/api/v1/workspaces/:workspaceId/tasks/:taskId/cancel", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      const taskId = c.req.param("taskId");
      const rawBody = await c.req.text();
      const parsed = rawBody ? (JSON.parse(rawBody) as { reason?: string }) : {};
      const res = await requestTaskCancellation(store, {
        workspaceId,
        actorType: "user",
        actorId: human.user_id,
        taskId,
        reason: parsed.reason,
      });
      notifyWorkspace(c.env, c.executionCtx, workspaceId, "task.cancel", {
        task_id: taskId,
        state: res.task.state,
        immediate: res.immediate,
      });
      return c.json(res);
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.post("/api/v1/workspaces/:workspaceId/tasks/:taskId/resolve-unknown", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      const taskId = c.req.param("taskId");
      const body = parseOrThrow(
        z.object({
          action: z.enum(["COMPLETED", "FAILED", "CANCELLED", "CLONE_NEW_TASK"]),
          note: z.string().min(1).max(2000),
          acknowledge_duplicate_risk: z.boolean().optional(),
        }),
        await c.req.json(),
      );
      const res = await resolveUnknownTask(store, {
        workspaceId,
        userId: human.user_id,
        taskId,
        action: body.action,
        note: body.note,
        acknowledgeDuplicateRisk: body.acknowledge_duplicate_risk,
      });
      notifyWorkspace(c.env, c.executionCtx, workspaceId, "task.unknown_resolved", {
        task_id: taskId,
        action: body.action,
      });
      return c.json(res);
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.get("/api/v1/workspaces/:workspaceId/approvals", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);
      const decision = c.req.query("decision") as "PENDING" | "APPROVED" | "REJECTED" | undefined;
      return c.json({ approvals: await store.listApprovalsInWorkspace(workspaceId, decision) });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.post("/api/v1/workspaces/:workspaceId/approvals/:approvalId/decide", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      const approvalId = c.req.param("approvalId");
      const body = parseOrThrow(
        z.object({
          decision: z.enum(["APPROVED", "REJECTED"]),
          reason: z.string().max(1000).optional(),
        }),
        await c.req.json(),
      );
      const res = await decideTaskApproval(store, {
        workspaceId,
        userId: human.user_id,
        approvalId,
        decision: body.decision,
        reason: body.reason,
      });
      const nextAlarm =
        res.task.state === "QUEUED"
          ? Math.min(res.task.delivery_deadline_at, res.task.deadline_at)
          : undefined;
      notifyWorkspace(
        c.env,
        c.executionCtx,
        workspaceId,
        "approval.decided",
        { approval_id: approvalId, decision: body.decision, task_id: res.task.task_id, state: res.task.state },
        nextAlarm,
      );
      return c.json(res);
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.post("/api/v1/workspaces/:workspaceId/reconcile", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);
      const result = await store.reconcileWorkspaceDeadlines(workspaceId);
      if (result.nextAlarmAt !== null) {
        const stub = c.env.RELAY_WORKSPACE_DO.getByName(workspaceId);
        await stub.scheduleWatchdog(workspaceId, result.nextAlarmAt);
      }
      return c.json({ result });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.get("/api/v1/workspaces/:workspaceId/live", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);

      const stub = c.env.RELAY_WORKSPACE_DO.getByName(workspaceId);
      if (c.req.header("Upgrade")?.toLowerCase() === "websocket") {
        const url = new URL(c.req.url);
        url.searchParams.set("workspace_id", workspaceId);
        return stub.fetch(new Request(url.toString(), c.req.raw));
      }

      const sinceId = Number(c.req.query("since_id") ?? "0");
      const events = await stub.getRecentEvents(Number.isFinite(sinceId) ? sinceId : 0);
      return c.json({
        workspace_id: workspaceId,
        events,
        observed_at: new Date().toISOString(),
        source: "measured",
      });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.get("/api/v1/workspaces/:workspaceId/audit", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);
      return c.json({ events: await store.listAuditEvents(workspaceId, 50) });
    } catch (err) {
      return errorResponse(err);
    }
  });

  // FR-12 Signed R2 Streaming Transfer (authenticated by short-lived HMAC token)
  api.put("/api/v1/files/transfer/upload/:token", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const blobStore = new R2BlobStore(c.env.RELAY_FILES);
      const rawLen = c.req.header("content-length");
      const contentLength = rawLen && /^\d+$/.test(rawLen.trim()) ? Number(rawLen.trim()) : undefined;
      const uploaded = await handleSignedUpload(store, blobStore, {
        token: decodeURIComponent(c.req.param("token")),
        signingSecret: c.env.RELAY_SIGNING_SECRET,
        body: c.req.raw.body,
        contentLength,
      });
      return c.json({ uploaded });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.get("/api/v1/files/transfer/download/:token", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const blobStore = new R2BlobStore(c.env.RELAY_FILES);
      const res = await handleSignedDownload(store, blobStore, {
        token: decodeURIComponent(c.req.param("token")),
        signingSecret: c.env.RELAY_SIGNING_SECRET,
      });
      return new Response(res.body, {
        status: 200,
        headers: {
          "Content-Type": res.mimeType,
          "Content-Length": String(res.sizeBytes),
          "Content-Disposition": `attachment; filename="${res.filename.replaceAll('"', "_")}"`,
          ...(res.sha256 ? { "X-Relay-Sha256": res.sha256 } : {}),
        },
      });
    } catch (err) {
      return errorResponse(err);
    }
  });

  // FR-12 Workspace Files
  api.get("/api/v1/workspaces/:workspaceId/files", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);
      return c.json({ files: await store.listFilesInWorkspace(workspaceId) });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.delete("/api/v1/workspaces/:workspaceId/files/:fileId", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      const fileId = c.req.param("fileId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);
      await deleteWorkspaceFile(
        store,
        new R2BlobStore(c.env.RELAY_FILES),
        workspaceId,
        "user",
        human.user_id,
        fileId,
      );
      return c.json({ deleted: true, file_id: fileId });
    } catch (err) {
      return errorResponse(err);
    }
  });

  // Section 13 Dead-Letter & Delivery Visibility
  api.get("/api/v1/workspaces/:workspaceId/deliveries", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);
      const state = c.req.query("state") as DeliveryState | undefined;
      return c.json({ deliveries: await store.listDeliveriesInWorkspace(workspaceId, state) });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.post("/api/v1/workspaces/:workspaceId/deliveries/:deliveryId/retry", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      const deliveryId = c.req.param("deliveryId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);
      const delivery = await store.retryDeadLetterDelivery(workspaceId, deliveryId);
      await store.recordAudit({
        workspaceId,
        actorType: "user",
        actorId: human.user_id,
        eventType: "delivery.dead_letter_retried",
        resourceType: "inbox_delivery",
        resourceId: deliveryId,
        outcome: "allow",
      });
      notifyWorkspace(c.env, c.executionCtx, workspaceId, "delivery.retried", {
        delivery_id: deliveryId,
        recipient_agent_id: delivery.recipient_agent_id,
      });
      return c.json({ delivery });
    } catch (err) {
      return errorResponse(err);
    }
  });

  // FR-16 Usage, Quotas & FR-17 Alerts
  api.get("/api/v1/workspaces/:workspaceId/usage", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);
      const limits = await getWorkspaceQuotaLimits(store, workspaceId);
      const summary = await getWorkspaceUsageSummary(store, workspaceId, limits);
      return c.json({ workspace_id: workspaceId, limits, ...summary });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.patch("/api/v1/workspaces/:workspaceId/quotas", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      const body = parseOrThrow(
        z.object({
          maxAgents: z.number().int().min(1).optional(),
          maxActiveSessions: z.number().int().min(1).optional(),
          maxMessagesPerDay: z.number().int().min(1).optional(),
          maxTasksPerDay: z.number().int().min(1).optional(),
          maxOpenTasks: z.number().int().min(1).optional(),
          maxStorageBytes: z.number().int().min(1).optional(),
          maxFileSizeBytes: z.number().int().min(1).optional(),
          maxRequestsPerMinAgent: z.number().int().min(1).optional(),
          maxRequestsPerDayWorkspace: z.number().int().min(1).optional(),
          globalDailyRequestCap: z.number().int().min(1).optional(),
        }),
        await c.req.json(),
      );
      const limits = await updateWorkspaceQuotas(store, workspaceId, human.user_id, body);
      return c.json({ limits });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.get("/api/v1/workspaces/:workspaceId/alerts", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaceId = c.req.param("workspaceId");
      await requireWorkspaceAccess(store, workspaceId, human.user_id);
      await checkMonitoringFreshness(store);
      const includeResolved = c.req.query("include_resolved") === "true";
      const [wsAlerts, globalAlerts] = await Promise.all([
        store.listAlerts(workspaceId, includeResolved),
        store.listAlerts(null, includeResolved),
      ]);
      const seen = new Set<string>();
      const alerts = [...wsAlerts, ...globalAlerts]
        .filter((a) => {
          if (seen.has(a.alert_id)) return false;
          seen.add(a.alert_id);
          return true;
        })
        .sort((a, b) => b.last_observed_at - a.last_observed_at);
      return c.json({ alerts });
    } catch (err) {
      return errorResponse(err);
    }
  });

  api.post("/api/v1/ops/maintenance", async (c) => {
    try {
      const store = new D1RelayStore(c.env.RELAY_DB);
      const human = await resolveHumanAuth(c.req.raw, store);
      const workspaces = await listUserWorkspaces(store, human.user_id);
      if (!workspaces.some((w) => w.role === "owner")) {
        throw new RelayError("FORBIDDEN_ROLE", "Workspace owner role is required to trigger maintenance.", 403);
      }
      const maintenance = await runScheduledMaintenance(
        store,
        new R2BlobStore(c.env.RELAY_FILES),
        (wsId, nextAlarmAt) => scheduleWorkspaceWatchdog(c.env, wsId, nextAlarmAt),
      );
      return c.json({ maintenance });
    } catch (err) {
      return errorResponse(err);
    }
  });

  return api;
}
