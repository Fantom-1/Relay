import { Hono } from "hono";
import { z } from "zod";
import { D1RelayStore } from "../adapters/d1/store";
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
import {
  createUserWorkspace,
  inviteWorkspaceMember,
  listUserWorkspaces,
  removeWorkspaceMember,
  requireWorkspaceAccess,
} from "../core/workspaces";
import { HumanAuthContext, RelayError } from "../domain/types";
import {
  buildSessionCookie,
  clearSessionCookie,
  errorResponse,
  parseCookies,
  RelayEnv,
  SESSION_COOKIE_NAME,
} from "../env";
import { sha256Hex } from "../lib/crypto";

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
    const ok = db.ok;
    return c.json(
      {
        status: ok ? "ready" : "degraded",
        service: "relay-gateway",
        checks: {
          database: {
            status: db.ok ? "ok" : "down",
            latency_ms: db.latencyMs,
            source: "measured",
            observed_at: new Date().toISOString(),
          },
        },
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

  // Sessions & Audit (R1 visibility)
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

  return api;
}
