import { RelayError } from "./domain/types";

export interface RelayEnv {
  RELAY_DB: D1Database;
  RELAY_ENVIRONMENT?: string;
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
    return Response.json(
      {
        error: {
          code: err.code,
          message: err.message,
          retryable: err.retryable,
        },
      },
      { status: err.statusCode },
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
