import { RelayError } from "./domain/types";
import type { WorkspaceCoordinatorDO } from "./do/workspace-coordinator";

export interface RelayEnv {
  RELAY_DB: D1Database;
  RELAY_FILES?: R2Bucket;
  RELAY_WORKSPACE_DO: DurableObjectNamespace<WorkspaceCoordinatorDO>;
  RELAY_ENVIRONMENT?: string;
  RELAY_SIGNING_SECRET?: string;
  RELAY_STORAGE_MODE?: string;
  RELAY_GLOBAL_MAX_STORAGE_BYTES?: string;
}

export function isStorageEnabled(env: Pick<RelayEnv, "RELAY_FILES" | "RELAY_STORAGE_MODE"> | undefined): boolean {
  if (!env) return false;
  if (env.RELAY_STORAGE_MODE?.toLowerCase() === "disabled") return false;
  return Boolean(env.RELAY_FILES);
}

export function resolveGlobalMaxStorageBytes(
  env: Pick<RelayEnv, "RELAY_GLOBAL_MAX_STORAGE_BYTES"> | undefined,
  hardCeilingBytes: number,
): number {
  const raw = env?.RELAY_GLOBAL_MAX_STORAGE_BYTES;
  if (!raw) return hardCeilingBytes;
  const parsed = Number(raw);
  if (!Number.isInteger(parsed) || parsed <= 0) return hardCeilingBytes;
  return Math.min(parsed, hardCeilingBytes);
}

export type WaitUntilContext = {
  waitUntil(promise: Promise<unknown>): void;
};

export async function scheduleWorkspaceWatchdog(
  env: RelayEnv,
  workspaceId: string,
  nextAlarmAt: number,
): Promise<void> {
  try {
    const stub = env.RELAY_WORKSPACE_DO.getByName(workspaceId);
    await stub.scheduleWatchdog(workspaceId, nextAlarmAt);
  } catch {
    // D1 holds durable truth; DO alarm scheduling is best-effort
  }
}

export function notifyWorkspace(
  env: RelayEnv,
  ctx: WaitUntilContext | undefined,
  workspaceId: string,
  eventType: string,
  payload: unknown,
  nextAlarmAt?: number,
): void {
  const work = (async () => {
    try {
      const stub = env.RELAY_WORKSPACE_DO.getByName(workspaceId);
      await stub.publishEvent(workspaceId, eventType, payload, nextAlarmAt);
    } catch {
      // D1 already holds durable truth; DO live fan-out is best-effort
    }
  })();
  if (ctx) {
    ctx.waitUntil(work);
  }
}

export const SESSION_COOKIE_NAME = "relay_session";

export function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  if (!cookieHeader) return {};
  const result: Record<string, string> = {};
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) result[key] = decodeURIComponent(val);
  }
  return result;
}

export function buildSessionCookie(token: string, requestUrl: string, maxAgeSec = 7 * 24 * 60 * 60): string {
  const isHttps = new URL(requestUrl).protocol === "https:";
  const securePart = isHttps ? "; Secure" : "";
  return `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}${securePart}`;
}

export function clearSessionCookie(requestUrl: string): string {
  const isHttps = new URL(requestUrl).protocol === "https:";
  const securePart = isHttps ? "; Secure" : "";
  return `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${securePart}`;
}

export function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function errorResponse(err: unknown): Response {
  if (err instanceof RelayError) {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (err.retryAfterSec !== undefined) {
      headers["Retry-After"] = String(err.retryAfterSec);
    }
    return new Response(
      JSON.stringify({
        error: {
          code: err.code,
          message: err.message,
          retryable: err.retryable,
          retry_after_sec: err.retryAfterSec ?? null,
          resets_at: err.resetsAt ?? null,
        },
      }),
      { status: err.statusCode, headers },
    );
  }
  console.error(
    JSON.stringify({
      level: "error",
      event: "api.unhandled_error",
      message: err instanceof Error ? err.message : String(err),
    }),
  );
  return Response.json(
    {
      error: {
        code: "INTERNAL_ERROR",
        message: "Internal server error",
        retryable: false,
      },
    },
    { status: 500 },
  );
}
