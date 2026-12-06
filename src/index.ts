import { Context, Hono } from "hono";
import { cors } from "hono/cors";
import { D1RelayStore } from "./adapters/d1/store";
import { getOptionalBlobStore } from "./adapters/r2/blob";
import { runScheduledMaintenance } from "./core/reliability";
import { WorkspaceCoordinatorDO } from "./do/workspace-coordinator";
import { RelayEnv, scheduleWorkspaceWatchdog } from "./env";
import { sha256Hex } from "./lib/crypto";
import { handleMcpGateway } from "./mcp/gateway";
import { createApiRoutes } from "./routes/api";
import { createOAuthRoutes } from "./routes/oauth";
import { createUiRoutes } from "./ui/home";

export { WorkspaceCoordinatorDO };

const app = new Hono<{ Bindings: RelayEnv }>();

app.use(
  "*",
  cors({
    origin: "*",
    allowMethods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowHeaders: ["Content-Type", "Authorization", "Mcp-Session-Id", "MCP-Protocol-Version"],
    exposeHeaders: ["Mcp-Session-Id"],
  }),
);

app.use("*", async (c, next) => {
  await next();
  c.res.headers.set("X-Content-Type-Options", "nosniff");
  c.res.headers.set("X-Frame-Options", "DENY");
  c.res.headers.set("Referrer-Policy", "same-origin");
});

app.route("/", createOAuthRoutes());
app.route("/", createApiRoutes());
app.route("/", createUiRoutes());

const mcpEndpoint = async (c: Context<{ Bindings: RelayEnv }>) => {
  const url = new URL(c.req.raw.url);
  const origin = `${url.protocol}//${url.host}`;
  const authHeader = c.req.raw.headers.get("Authorization") ?? "";

  if (!authHeader.startsWith("Bearer ")) {
    return new Response(
      JSON.stringify({
        error: {
          code: "UNAUTHORIZED",
          message: "Missing Bearer token. Authenticate via OAuth 2.1 or a scoped agent Bearer token.",
          retryable: false,
        },
      }),
      {
        status: 401,
        headers: {
          "Content-Type": "application/json",
          "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource", scope="relay:mcp relay:messages relay:sessions"`,
        },
      },
    );
  }

  const rawToken = authHeader.slice("Bearer ".length).trim();
  if (!rawToken) {
    return new Response(JSON.stringify({ error: { code: "UNAUTHORIZED", message: "Empty Bearer token" } }), {
      status: 401,
      headers: {
        "Content-Type": "application/json",
        "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource", error="invalid_token"`,
      },
    });
  }

  const store = new D1RelayStore(c.env.RELAY_DB);
  const auth = await store.authenticateAgentTokenHash(await sha256Hex(rawToken));
  if (!auth) {
    await store.recordAudit({
      workspaceId: null,
      actorType: "system",
      actorId: null,
      eventType: "mcp.auth_rejected",
      resourceType: "mcp_gateway",
      resourceId: null,
      outcome: "deny",
      metadata: { method: c.req.raw.method, path: url.pathname },
    });
    return new Response(
      JSON.stringify({
        error: {
          code: "CREDENTIAL_REVOKED",
          message: "Credential is invalid, expired, or revoked.",
          retryable: false,
        },
      }),
      {
        status: 401,
        headers: {
          "Content-Type": "application/json",
          "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource", error="invalid_token"`,
        },
      },
    );
  }

  console.log(
    JSON.stringify({
      level: "info",
      event: "mcp.request",
      method: c.req.raw.method,
      workspace_id: auth.workspace_id,
      agent_id: auth.agent_id,
      host_type: auth.host_type,
      auth_kind: auth.auth_kind,
    }),
  );

  return handleMcpGateway(c.req.raw, auth, store, c.env, c.executionCtx);
};

app.all("/mcp", mcpEndpoint);
app.all("/mcp/*", mcpEndpoint);

app.onError((err, c) => {
  console.error(
    JSON.stringify({
      level: "error",
      event: "worker.unhandled_error",
      message: err instanceof Error ? err.message : String(err),
      path: new URL(c.req.url).pathname,
    }),
  );
  return c.json({ error: { code: "INTERNAL_ERROR", message: "Internal server error" } }, 500);
});

export default {
  fetch: app.fetch,
  async scheduled(_controller: ScheduledController, env: RelayEnv, ctx: ExecutionContext): Promise<void> {
    const store = new D1RelayStore(env.RELAY_DB);
    const blobStore = getOptionalBlobStore(env);
    ctx.waitUntil(
      runScheduledMaintenance(store, blobStore, (workspaceId, nextAlarmAt) =>
        scheduleWorkspaceWatchdog(env, workspaceId, nextAlarmAt),
      ),
    );
  },
};
