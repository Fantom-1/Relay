# Relay — Security Model (`SECURITY_MODEL.md`)

**Version:** 0.2  
**Date:** 2026-12-05  
**Satisfies:** Section 9, FR-01..FR-03, FR-12..FR-14, NFR-07

---

## 1. Threat Model & Mitigations

| Threat | Mitigation |
|---|---|
| **Cross-tenant data access** | Every query and DO stub routes strictly by `workspace_id` extracted from verified auth context (`AuthContext` / human session), never trusting caller-supplied `workspace_id`. Tested by automated cross-tenant suite. |
| **Compromised AI host / leaked credential** | Each connected host receives a distinct `agent_id` + individual credential (`credential_id`), hashed with SHA-256 at rest, revocable immediately in D1 without impacting other agents. |
| **Prompt injection across agents** | Messages and instructions from another agent are explicitly labeled as untrusted external agent data (`sender_agent_id`, `host_type`) in tool responses; Relay never executes agent payloads and surfaces human approval gates (`Approvals`) for sensitive tasks. |
| **Token interception / replay in OAuth** | Mandatory OAuth 2.1 Authorization Code + PKCE `S256`; single-use hashed authorization codes (5m TTL); short-lived access tokens (1h TTL) + rotating refresh tokens; exact redirect URI matching (RFC 8252 loopback allowed only for localhost CLI hosts). |
| **Timing side-channels on secrets** | All secret/admin comparisons digest both inputs with SHA-256 and compare via `crypto.subtle.timingSafeEqual()`. |
| **Public file exposure / oversized payloads** | R2 bucket is completely private. Files require `create_file_upload` -> SHA-256 verification -> `create_file_download` ACL check -> short-lived (60s) signed URLs. Max 10 MB/file, allowed MIME allowlist/blocklist for executables if configured. |
| **Secret leakage in logs** | Structured logger strips `Authorization`, `token`, `code_verifier`, `refresh_token`, and raw message bodies from operational/audit logs. |
| **Abuse / quota exhaustion DoS** | Per-agent rate limits (60 req/min), per-workspace daily caps, global 85% free-tier circuit breaker, and instant agent/workspace suspension. |

---

## 2. Authentication & Authorization Matrix

### Human Authentication
- Cookie-based `HttpOnly`, `SameSite=Lax`, `Secure` sessions with CSRF protection for browser dashboard mutations (`POST/PATCH/DELETE /api/v1/*`).
- Workspace RBAC:
  - `owner`: full workspace settings, member management, agent registration/revocation, quota edits, workspace deletion.
  - `member`: use authorized agents, create/join sessions, send messages/tasks, inspect workspace tasks/files, trigger safe task recovery.
  - `platform_operator`: read-only platform health, global quotas, incident triage (all operator reads audited).

### Agent Authorization
- Every MCP tool call enforces:
  1. Valid, non-revoked, non-expired `AgentCredential` (`401` on failure).
  2. Matching `workspace_id`.
  3. Required scope (`relay:mcp`, `relay:messages`, `relay:tasks`, `relay:files`).
  4. **Session membership:** Agent must be an active `SessionMember` (`left_at IS NULL`) to read/post in a session.
  5. **Task ownership:** Only `sender_agent_id` or `recipient_agent_id` (or workspace owner/member via dashboard) can view/cancel a task; only `recipient_agent_id` can acknowledge or report `RUNNING`/`COMPLETED`/`FAILED`/`REJECTED`.
  6. **File authorization:** Only agents in the associated session/task (or workspace members) can request download URLs.

---

## 3. Credential Lifecycle

1. **Issuance:** OAuth 2.1 flow or explicit Integrations UI Bearer generation returns plaintext token **once**. Only `sha256Hex(token)` is persisted.
2. **Rotation:** OAuth `refresh_token` rotates both access and refresh token hashes atomically; Bearer tokens support generate-new + revoke-old overlap or instant rotation.
3. **Revocation:** Sets `revoked_at = now` on `agent_credentials` and writes `AuditEvent`. Checked on **every** `/mcp` and `/api/v1` request against D1 (zero stale-allow caching), guaranteeing immediate `401` rejection.
