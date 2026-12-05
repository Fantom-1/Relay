import { Hono } from "hono";
import { cors } from "hono/cors";
import { createAdminRoutes } from "./admin";
import { sha256Hex } from "./crypto";
import { handleMcpRequest } from "./mcp";
import { createOAuthRoutes } from "./oauth";
import { ProofEnv, RelayProofDO } from "./store-do";

export { RelayProofDO };

const DEFAULT_WORKSPACE_ID = "ws_default";

const app = new Hono<{ Bindings: ProofEnv }>();

app.use(
  "*",
  cors({
    origin: "*",
    allowMethods: ["GET", "POST", "DELETE", "OPTIONS"],
    allowHeaders: [
      "Content-Type",
      "Authorization",
      "Mcp-Session-Id",
      "MCP-Protocol-Version",
      "x-admin-secret",
    ],
    exposeHeaders: ["Mcp-Session-Id"],
  }),
);

app.route("/", createOAuthRoutes());
app.route("/", createAdminRoutes());

const mcpHandler = async (c: { req: { raw: Request }; env: ProofEnv; json: (d: unknown, s?: number) => Response }) => {
  const url = new URL(c.req.raw.url);
  const origin = `${url.protocol}//${url.host}`;
  const authHeader = c.req.raw.headers.get("Authorization") ?? "";

  if (!authHeader.startsWith("Bearer ")) {
    return new Response(
      JSON.stringify({
        error: "unauthorized",
        error_description: "Missing Bearer token. Authenticate via OAuth 2.1 or scoped agent Bearer token.",
      }),
      {
        status: 401,
        headers: {
          "Content-Type": "application/json",
          "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource", scope="relay:mcp relay:messages relay:tasks"`,
        },
      },
    );
  }

  const rawToken = authHeader.slice("Bearer ".length).trim();
  if (!rawToken) {
    return new Response(JSON.stringify({ error: "unauthorized" }), {
      status: 401,
      headers: {
        "Content-Type": "application/json",
        "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource", error="invalid_token"`,
      },
    });
  }

  const tokenHash = await sha256Hex(rawToken);
  const store = c.env.RELAY_PROOF_DO.getByName(DEFAULT_WORKSPACE_ID);
  const auth = await store.authenticateTokenHash(tokenHash);

  if (!auth) {
    console.log(
      JSON.stringify({
        level: "warn",
        event: "mcp.auth_rejected",
        method: c.req.raw.method,
        path: url.pathname,
      }),
    );
    return new Response(
      JSON.stringify({
        error: "invalid_token",
        error_description: "Token is invalid, expired, or revoked.",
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
      agent_id: auth.agent_id,
      host_type: auth.host_type,
      auth_kind: auth.auth_kind,
    }),
  );

  return handleMcpRequest(c.req.raw, auth, store);
};

app.all("/mcp", mcpHandler);
app.all("/mcp/*", mcpHandler);

app.onError((err, c) => {
  console.error(
    JSON.stringify({
      level: "error",
      event: "worker.unhandled_error",
      message: err instanceof Error ? err.message : String(err),
      path: new URL(c.req.url).pathname,
    }),
  );
  return c.json({ error: "internal_server_error" }, 500);
});

export default app;
