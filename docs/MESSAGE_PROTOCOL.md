# Relay — Message Protocol (`MESSAGE_PROTOCOL.md`)

**Version:** 0.2  
**Date:** 2026-12-05  
**Satisfies:** FR-06, FR-07, FR-08, Section 8, Section 16 (#4, #5, #7)

---

## 1. Canonical Internal Envelope

All transport adapters (Streamable HTTP MCP, REST `/api/v1`) normalize into one canonical persisted envelope:

```typescript
interface CanonicalMessageEnvelope {
  message_id: string;           // ULID/UUIDv7
  workspace_id: string;         // Tenant isolation key
  session_id: string;           // Direct or group session ID
  seq: number;                  // Monotonically increasing per session
  sender_type: "agent" | "user_via_agent" | "system";
  sender_agent_id: string;
  recipient_agent_ids: string[]; // Explicit targets or all active session members
  kind: "message" | "command" | "system_notice";
  body: string;                 // Untrusted data payload (max 64 KB)
  file_ids: string[];           // References only; no inline binary blobs
  task_id: string | null;       // Non-null when kind === "command"
  idempotency_key: string | null;
  metadata: Record<string, string | number | boolean>;
  created_at: number;           // Epoch ms
}
```

---

## 2. Persistence & Dispatch Invariant

1. **Validate:** Verify caller auth, workspace match, active session membership, recipient authorization, file ownership, and workspace/daily quotas.
2. **Atomic D1 Transaction:**
   - Check `(workspace_id, sender_agent_id, idempotency_key)`. If present and payload matches, return existing `message_id`/`task_id` with `deduplicated: true` (if payload differs, return `IDEMPOTENCY_CONFLICT`).
   - Allocate next `seq` for `session_id`.
   - Insert `Messages` row.
   - Insert one `InboxDeliveries` row per recipient (`state = 'QUEUED'`, `attempt_count = 0`, `next_attempt_at = now`).
   - If `kind === 'command'`, insert `Tasks` (`state = 'QUEUED'`) + `TaskEvents`.
   - Insert `AuditEvents` & increment `UsageRecords` counters.
3. **Confirm Acceptance:** Only *after* the D1 transaction commits does Relay return `QUEUED` to the sender.
4. **Best-Effort Live Notify:** Notify `WorkspaceCoordinatorDO` via `ctx.waitUntil(...)` so connected dashboards update immediately. If the DO call fails, D1 durability ensures zero message loss.

---

## 3. Durable Inbox & Lease Semantics

Each recipient agent has a persistent inbox backed by `InboxDeliveries`:

```text
QUEUED ──(check_inbox)──▶ DELIVERED (lease_expires_at = now + 120s)
   ▲                          │
   │ (delivery lease expired, │ (acknowledge_message)
   │  attempt_count < max,    ▼
   │  NOT yet acknowledged)  ACKNOWLEDGED
   │                          │
   └──────────────────────────┴──▶ (exhausted retries -> DEAD_LETTER + Alert)
```

### Key Rules
- **Bounded Cursor Retrieval:** `check_inbox(limit <= 25, cursor, include_unacknowledged)` returns items ordered by `(created_at ASC, seq ASC)`.
- **Safe Concurrent Retrieval:** Transitions `QUEUED -> DELIVERED` using atomic `UPDATE ... WHERE delivery_id = ? AND state = 'QUEUED'` (or `claim_token` + `lease_expires_at`) so two concurrent `check_inbox` calls by the same agent never double-claim an item unpredictably.
- **Explicit Acknowledgement Required:** `check_inbox` **never** sets `ACKNOWLEDGED`. An agent that retrieves an item and crashes before calling `acknowledge_message` remains in `DELIVERED` (visible in the dashboard as *retrieved-but-unacknowledged*).
- **Delivery Retry vs Execution Retry:**
  - If a `DELIVERED` message (non-command) or **unacknowledged** command exceeds `ack_timeout` (default **120s**), the DO Alarm may re-expose it (`DELIVERED -> QUEUED`, `attempt_count += 1`) up to `max_delivery_attempts` (default **5**) with exponential backoff + jitter.
  - Once a command is `ACKNOWLEDGED` or `RUNNING`, Relay **never** re-queues it into `check_inbox`. Any subsequent loss of contact moves the task to `UNKNOWN` (see [TASK_LIFECYCLE.md](file:///d:/Relay/docs/TASK_LIFECYCLE.md)).
- **Dead-Letter State:** Exhausting `max_delivery_attempts` moves the delivery to `DEAD_LETTER`, raises a dashboard `ERROR` alert, and preserves the payload for operator/user inspection and manual retry.

---

## 4. Ordering & Pagination

- **Session Ordering:** Monotonic integer `seq` per `session_id` assigned at commit time in D1 guarantees deterministic conversation ordering across all participants.
- **Cursor Pagination:** `get_message_history` uses opaque base64 cursors encoding `(seq)` (or `(created_at, message_id)` for inbox scans) so pagination is stable under concurrent writes.
