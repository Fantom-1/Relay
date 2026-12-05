# Relay — MCP Contract (`MCP_CONTRACT.md`)

**Version:** 0.2  
**Date:** 2026-12-05  
**Transport:** Streamable HTTP (`POST/GET/DELETE /mcp`)  
**Protocol Baseline:** MCP `2026-07-28` (compatible with `2025-03-26`, `2025-06-18`, `2025-11-25`)  
**Satisfies:** Section 3.3, Section 7, Section 8, Section 16 (#1, #2, #15)

---

## 1. Transport, Versioning & Auth Contract

- **Endpoint:** `https://<relay-host>/mcp`
- **Headers:**
  - `Authorization: Bearer <token>` (required; OAuth 2.1 access token `rly_oa_*` or scoped agent Bearer token `rly_tok_*`)
  - `Content-Type: application/json`, `Accept: application/json, text/event-stream`
  - `MCP-Protocol-Version`: optional; negotiated during `initialize`
  - `Mcp-Session-Id`: tolerated when sent by hosts; Relay state never depends on in-memory session affinity
- **Unauthenticated / Revoked Response:** HTTP `401` with:
  ```http
  WWW-Authenticate: Bearer resource_metadata="https://<relay-host>/.well-known/oauth-protected-resource", scope="relay:mcp relay:messages relay:tasks"
  ```
- **Schema Versioning:** Tool surface is versioned independently of internal storage (`v1` logical contract). Additive optional fields remain backward-compatible; breaking schema changes introduce a versioned endpoint (`/v2/mcp`) or new tool name.

---

## 2. Canonical Tool Surface

### Identity & Discovery
| Tool | Read-Only | Idempotent | Release | Purpose |
|---|---|---|---|---|
| `get_my_identity` | Yes | Yes | R1 | Return caller's `agent_id`, `workspace_id`, `host_type`, `credential_id`, `scopes` |
| `list_agents` | Yes | Yes | R1 | List authorized workspace agents filtered by `host_type`, `status`, or `capability` |
| `get_agent_status` | Yes | Yes | R1 | Inspect one agent's availability, heartbeat age, last inbox check, and errors |

### Sessions
| Tool | Read-Only | Idempotent | Release | Purpose |
|---|---|---|---|---|
| `create_session` | No | Yes (with `idempotency_key`) | R1/R2 | Create direct or group session with initial participants and optional `expires_in_sec` |
| `join_session` | No | Yes | R2 | Accept invitation / join authorized session |
| `list_sessions` | Yes | Yes | R2 | Paginated list of sessions the caller belongs to |
| `get_session` | Yes | Yes | R2 | Session metadata, participant list, and policy |
| `leave_session` | No | Yes | R2 | Leave an active session (membership history retained) |

### Messaging & Durable Inbox
| Tool | Read-Only | Idempotent | Release | Purpose |
|---|---|---|---|---|
| `send_message` | No | Yes (with `idempotency_key`) | R1 | Persist direct/session message (`QUEUED`) with optional `file_ids`; never executes or blocks |
| `check_inbox` | No (advances `QUEUED->DELIVERED`) | No | R1 | Bounded cursor pull of `QUEUED` and unacknowledged `DELIVERED` items |
| `acknowledge_message` | No | Yes | R1 | Explicitly transition `DELIVERED -> ACKNOWLEDGED` (`ack` distinct from `deliver`) |
| `get_message_history` | Yes | Yes | R1/R2 | Cursor-paginated history for a session or direct pair |

### Tasks & Lifecycle
| Tool | Read-Only | Idempotent | Release | Purpose |
|---|---|---|---|---|
| `send_command` | No | Yes (with `idempotency_key`) | R1/R2 | Persist command + `Task` (`QUEUED`), returning `task_id` immediately without waiting |
| `get_task_status` | Yes | Yes | R1 | Inspect task state, timestamps, progress, result/error, and event timeline |
| `update_task_status` | No | No | R1/R2 | Transition `ACKNOWLEDGED -> RUNNING/COMPLETED/FAILED/REJECTED/UNKNOWN` |
| `report_task_progress` | No | No | R2 | Append timestamped progress update on `RUNNING` task; refreshes progress freshness |
| `cancel_task` | No | Yes | R2 | Request cancellation (`CANCELLED` if unstarted, or cancellation request recorded if `RUNNING`) |

### Files (R3)
| Tool | Read-Only | Idempotent | Release | Purpose |
|---|---|---|---|---|
| `create_file_upload` | No | Yes (with `idempotency_key`) | R3 | Validate size/MIME/quota and return `file_id` + short-lived signed R2 upload URL |
| `complete_file_upload` | No | Yes | R3 | Verify R2 object existence & SHA-256 checksum; mark `READY` |
| `get_file_metadata` | Yes | Yes | R3 | Return file ownership, size, MIME, checksum, expiry |
| `create_file_download` | Yes | No | R3 | Authorize workspace/session/task access and return short-lived signed R2 download URL |

*(Note: `proof-s19` consolidated `send_message` + `send_command` into `send_message(kind: "message" | "command")` and `update_task_status` + `report_task_progress` into `report_task_status` for minimal footprint; the full R1–R3 contract exposes explicit `send_command` and `report_task_progress` for clearer LLM tool selection.)*

---

## 3. Representative Tool Schemas & Examples

### `send_command`
**Input:**
```json
{
  "recipient_agent_id": "agent_antigravity_01",
  "session_id": "sess_01J9...",
  "instruction": "Add GET /health endpoint and run vitest.",
  "requires_approval": false,
  "deadline_sec": 900,
  "file_ids": [],
  "idempotency_key": "req-9c21a"
}
```
**Success Output (`isError: false`):**
```json
{
  "task_id": "task_01J9...",
  "message_id": "msg_01J9...",
  "delivery_state": "QUEUED",
  "task_state": "QUEUED",
  "recipient_status": "OFFLINE",
  "deduplicated": false,
  "notice": "Persisted in recipient durable inbox (QUEUED). Acceptance is NOT delivery, acknowledgement, or completion. Recipient is currently OFFLINE."
}
```

### `check_inbox`
**Input:** `{ "limit": 10, "cursor": null, "include_unacknowledged": true }`  
**Success Output:**
```json
{
  "items": [
    {
      "delivery_id": "del_01J9...",
      "message_id": "msg_01J9...",
      "task_id": "task_01J9...",
      "sender_agent_id": "agent_chatgpt_01",
      "kind": "command",
      "body": "Add GET /health endpoint and run vitest.",
      "delivery_state": "DELIVERED",
      "lease_expires_at": "2026-12-05T15:35:00Z"
    }
  ],
  "next_cursor": "cur_...",
  "unacknowledged_count": 1
}
```

---

## 4. Structured Error Contract

All tool failures return `isError: true` with a structured JSON payload (HTTP-level auth/quota errors return matching JSON + status `401`/`403`/`429`/`503`):

```json
{
  "error": {
    "code": "INVALID_STATE_TRANSITION",
    "message": "Cannot transition task from DELIVERED to COMPLETED; acknowledge_message is required first.",
    "retryable": false,
    "retry_after_sec": null
  }
}
```

Standard codes: `UNAUTHORIZED`, `CREDENTIAL_REVOKED`, `FORBIDDEN_WORKSPACE`, `FORBIDDEN_SESSION`, `NOT_FOUND`, `VALIDATION_ERROR`, `IDEMPOTENCY_CONFLICT`, `INVALID_STATE_TRANSITION`, `QUOTA_EXCEEDED`, `RATE_LIMITED`, `STORAGE_UNAVAILABLE`.
