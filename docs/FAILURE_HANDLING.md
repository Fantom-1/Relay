# Relay — Failure Handling & Recovery (`FAILURE_HANDLING.md`)

**Version:** 0.2  
**Date:** 2026-12-05  
**Satisfies:** Section 8, Section 13 (all 15 scenarios), Section 6.6 & 6.11, Section 16 (#7, #13)

---

## 1. Failure Matrix (Section 13)

| # | Failure Scenario | Required Relay Behavior |
|---|---|---|
| 1 | **Recipient offline** | Persist command/message in D1 (`QUEUED`); return `QUEUED` + explicit `recipient_status: OFFLINE` warning; deliver later when recipient calls `check_inbox`. |
| 2 | **No inbox retrieval** | Track pending age in `InboxDeliveries`. If `delivery_timeout` (15m) expires before `check_inbox`, mark task `TIMED_OUT` + raise `WARNING` alert. |
| 3 | **Retrieved, not acknowledged** | `check_inbox` sets `DELIVERED` with `ack_timeout` (2m). If unacked past 2m, DO Alarm re-exposes (`DELIVERED -> QUEUED`) up to 5 attempts with exponential backoff + jitter (`30s, 60s, 120s, 240s, 480s`), else `DEAD_LETTER` / `TIMED_OUT` + `ERROR` alert. |
| 4 | **Disconnect during execution** | If agent disconnects or `progress_staleness` (5m) expires while `ACKNOWLEDGED`/`RUNNING`, transition task to **`UNKNOWN`**. Never auto-rerun. Expose last progress/heartbeat and prompt human decision. |
| 5 | **Duplicate send** | Unique index `(workspace_id, sender_agent_id, idempotency_key)` returns existing `message_id`/`task_id` with `deduplicated: true` (or `IDEMPOTENCY_CONFLICT` if body differs). |
| 6 | **Invalid or revoked credential** | Reject immediately with `401` + `WWW-Authenticate` challenge and log `auth.rejected` `AuditEvent` (no token material logged). |
| 7 | **Unauthorized session/file access** | Reject with `403 FORBIDDEN_*` and log security `AuditEvent`. |
| 8 | **Interrupted file upload** | `Files` stays `PENDING_UPLOAD`. Safe to restart via new `create_file_upload` or resume; `complete_file_upload` verifies R2 object existence, size, and SHA-256 checksum before marking `READY`. Orphaned `PENDING_UPLOAD` objects older than 1h are purged by Cron. |
| 9 | **Database (D1) unavailable** | Never return `QUEUED`/accepted. Return `503 STORAGE_UNAVAILABLE`, emit `CRITICAL` health state on `/health`, and preserve any DO alarm retry state. |
| 10 | **Service / DO restart** | All durable messages, tasks, and pending deliveries live in D1. On DO wake or Cron reconciliation, re-arm DO Alarms for any open `DELIVERED`/`RUNNING`/`PENDING` tasks. |
| 11 | **Cancellation during execution** | Record `cancel_requested = true` + timestamp immediately; reflect *"Cancellation requested; awaiting recipient confirmation"* separately from confirmed `CANCELLED` outcome. |
| 12 | **Provider rate limit (`429`)** | Honor `Retry-After` header for outbound calls (e.g., CIMD fetch, optional webhooks) using bounded exponential backoff + jitter; record provider `429` signal in operational health. |
| 13 | **Session expired** | Reject new messages/commands with `SESSION_EXPIRED`; allow read-only `get_message_history` / `get_task_status` until workspace retention purge. |
| 14 | **Quota exhausted** | Return `429 QUOTA_EXCEEDED` with reset timestamp; preserve all stored data; raise workspace alert; keep completion/recovery/revocation endpoints active. |
| 15 | **Monitoring pipeline fails** | Live API/UI checks `Date.now() - last_cron_health_check_at`; if > 5m, immediately raise independent `monitoring_staleness` alert and display `STALE` banner. |

---

## 2. Retry & Reconciliation Policy

- **Delivery Retries (Safe):** Bounded (`max_delivery_attempts = 5`), exponential backoff `base * 2^(attempt-1)` + ±20% random jitter, capped before `execution_deadline`. Applies **only** to `QUEUED` / unacknowledged `DELIVERED` items.
- **Execution Retries (Human-Gated):** Relay **never** automatically re-runs a side-effecting task in `ACKNOWLEDGED`, `RUNNING`, or `UNKNOWN`.
- **Restart Reconciliation:** Every 2-minute Cron runs `reconcilePendingWork()`: scans D1 for overdue `DELIVERED` leases, stale `RUNNING` tasks, expired `Files`, and ensures each affected workspace's DO Alarm is armed.

---

## 3. Authorized Human Recovery Actions (Section 6.11)

Every high-impact recovery action requires UI confirmation and writes an `AuditEvent`:
1. **Retry delivery** (only if `QUEUED`/`DELIVERED`/`DEAD_LETTER` and never acknowledged).
2. **Send status probe** (queues a read-only check message for `UNKNOWN` tasks).
3. **Clone as new task** (explicitly warns user of potential duplicate execution).
4. **Resolve `UNKNOWN` manually** (`COMPLETED` / `FAILED` / `CANCELLED` with required reason).
5. **Revoke credential / Disconnect agent** (immediate effect).
6. **Export workspace diagnostics bundle** (sanitized JSON—zero secrets or private message bodies unless explicitly requested by owner).
