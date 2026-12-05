import { applyD1Migrations, env, SELF } from "cloudflare:test";

export async function migrateTestDb(): Promise<void> {
  const testEnv = env as unknown as {
    RELAY_DB: D1Database;
    TEST_MIGRATIONS: Array<{ name: string; queries: string[] }>;
  };
  await applyD1Migrations(testEnv.RELAY_DB, testEnv.TEST_MIGRATIONS);
}

export function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get("Set-Cookie") ?? "";
  const match = setCookie.match(/relay_session=([^;]+)/);
  if (!match) throw new Error(`Missing relay_session cookie in response headers: ${setCookie}`);
  return `relay_session=${match[1]}`;
}

export async function signupUser(input: {
  email: string;
  password: string;
  displayName: string;
  workspaceName?: string;
}): Promise<{ cookie: string; userId: string; workspaceId: string }> {
  const res = await SELF.fetch("https://relay.example/api/v1/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email: input.email,
      password: input.password,
      display_name: input.displayName,
      workspace_name: input.workspaceName,
    }),
  });
  if (res.status !== 201) {
    throw new Error(`Signup failed (${res.status}): ${await res.text()}`);
  }
  const cookie = extractSessionCookie(res);
  const data = (await res.json()) as {
    user: { user_id: string };
    workspace: { workspace_id: string };
  };
  return { cookie, userId: data.user.user_id, workspaceId: data.workspace.workspace_id };
}

export async function callMcp(
  token: string | null,
  method: string,
  params: Record<string, unknown> = {},
  id = 1,
): Promise<{ status: number; headers: Headers; body: any }> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
  };
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await SELF.fetch("https://relay.example/mcp", {
    method: "POST",
    headers,
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  const text = await res.text();
  let parsed: any = text;
  try {
    parsed = JSON.parse(text);
  } catch {
    // keep raw text
  }
  return { status: res.status, headers: res.headers, body: parsed };
}

export async function callTool(token: string, name: string, args: Record<string, unknown> = {}, id = 2) {
  const res = await callMcp(token, "tools/call", { name, arguments: args }, id);
  if (res.status !== 200) {
    return { httpStatus: res.status, isError: true, data: res.body };
  }
  const text = res.body?.result?.content?.[0]?.text;
  return {
    httpStatus: res.status,
    isError: Boolean(res.body?.result?.isError),
    data: text ? JSON.parse(text) : res.body,
  };
}
