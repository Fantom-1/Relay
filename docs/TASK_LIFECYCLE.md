# Relay — Task Lifecycle (`TASK_LIFECYCLE.md`)

**Version:** 0.2  
**Date:** 2026-12-05  
**Satisfies:** FR-09, FR-10, FR-11, FR-13, Section 8, Section 16 (#7, #8)

---

## 1. State Machine (12 States)

`DELIVERED`, `ACKNOWLEDGED`, `RUNNING`, and `COMPLETED` are strictly distinct persisted states.

```mermaid
stateDiagram-v2
    [*] --> CREATED
    CREATED --> VALIDATED: Auth & schema valid
    VALIDATED --> QUEUED: Persisted in D1
    QUEUED --> DELIVERED: Recipient check_inbox
    QUEUED --> TIMED_OUT: Delivery deadline exceeded
    QUEUED --> CANCELLED: Authorized cancel

    DELIVERED --> ACKNOWLEDGED: Recipient acknowledge_message
    DELIVERED --> REJECTED: Recipient declines
    DELIVERED --> QUEUED: Unacked lease expired (retry < max)
    DELIVERED --> TIMED_OUT: Ack timeout / deadline exceeded
    DELIVERED --> CANCELLED: Authorized cancel

    ACKNOWLEDGED --> RUNNING: report_task_status / progress
    ACKNOWLEDGED --> COMPLETED: Fast completion (explicitly acked)
    ACKNOWLEDGED --> FAILED: Execution failed
    ACKNOWLEDGED --> REJECTED: Declined after ack
    ACKNOWLEDGED --> UNKNOWN: Progress/heartbeat lost or disconnect
    ACKNOWLEDGED --> TIMED_OUT: Execution deadline exceeded
    ACKNOWLEDGED --> CANCELLED: Authorized cancel

    RUNNING --> RUNNING: report_task_progress
    RUNNING --> COMPLETED: Final result reported
    RUNNING --> FAILED: Execution error reported
    RUNNING --> UNKNOWN: Disconnect / progress stale > threshold
    RUNNING --> TIMED_OUT: Execution deadline exceeded
    RUNNING --> CANCELLED: Confirmed cancelled

    UNKNOWN --> CANCELLED: Human operator/owner cancels
    UNKNOWN --> COMPLETED: Verified outcome by human/recipient
    UNKNOWN --> FAILED: Verified failure by human/recipient
```

---

## 2. Allowed Transitions & Actor Authorization

| From | Allowed To | Permitted Actor |
|---|---|---|
| `CREATED` | `VALIDATED`, `CANCELLED` | Relay Core |
| `VALIDATED` | `QUEUED`, `CANCELLED` | Relay Core |
| `QUEUED` | `DELIVERED`, `TIMED_OUT`, `CANCELLED` | Recipient (`check_inbox`), System Timer, Sender/Owner |
| `DELIVERED` | `ACKNOWLEDGED`, `REJECTED`, `QUEUED` (re-expose if unacked), `TIMED_OUT`, `CANCELLED` | Recipient, System Retry, Sender/Owner |
| `ACKNOWLEDGED` | `RUNNING`, `COMPLETED`, `FAILED`, `REJECTED`, `UNKNOWN`, `TIMED_OUT`, `CANCELLED` | Recipient, System Watchdog, Sender/Owner |
| `RUNNING` | `RUNNING`, `COMPLETED`, `FAILED`, `UNKNOWN`, `TIMED_OUT`, `CANCELLED` | Recipient, System Watchdog, Sender/Owner |
| `UNKNOWN` | `CANCELLED`, `COMPLETED`, `FAILED` | Authorized Human Owner/Member (or explicit verified recovery) |
| `COMPLETED`, `FAILED`, `REJECTED`, `CANCELLED`, `TIMED_OUT` | *(Terminal — no auto transitions)* | — |

**Invariant:** Jumping `QUEUED -> COMPLETED` or `DELIVERED -> COMPLETED` is always rejected with `INVALID_STATE_TRANSITION`.

---

## 3. Distinct Timeouts (ADR-008)

| Timeout | Default | Configurable Range | Applies From State | On Expiry |
|---|---|---|---|---|
| **Delivery timeout** | 15 min | 1 min – 24 hr | `QUEUED` | If recipient never checks inbox, mark `TIMED_OUT` + alert |
| **Acknowledgement timeout** | 2 min | 30 sec – 30 min | `DELIVERED` | Re-expose to `QUEUED` (bounded backoff) or `TIMED_OUT` after max retries |
| **Progress-staleness timeout** | 5 min | 1 min – 60 min | `ACKNOWLEDGED` / `RUNNING` | Transition to `UNKNOWN` (for streaming/stalled tasks) + `WARNING`/`ERROR` alert |
| **Execution deadline** | 15 min | 1 min – 24 hr | Overall task | Transition to `TIMED_OUT` (or `UNKNOWN` if already `RUNNING` with uncertain side effects) |
| **Session expiry** | 7 days | 1 hr – 30 days | Session | Closes session for new messages; active tasks retain independent deadlines |

---

## 4. Cancellation Semantics

- **Before `ACKNOWLEDGED` (`QUEUED` / `DELIVERED`):** Relay atomically marks the task `CANCELLED` and removes it from future inbox deliveries.
- **During `ACKNOWLEDGED` / `RUNNING`:** Because Relay cannot remotely kill processes inside ChatGPT/Claude/Antigravity (Section 2.1, Rule #8), `cancel_task` records `cancellation_requested_at` + `cancellation_requested_by` and sets `cancel_requested = true` **without pretending the remote execution already stopped**. The task moves to `CANCELLED` only when the recipient confirms cancellation via `update_task_status`, or the human owner explicitly resolves it after inspecting evidence.

---

## 5. `UNKNOWN` Execution & Safe Recovery (Section 8.5)

When a task enters `UNKNOWN`:
1. Relay records the exact trigger (e.g., `recipient_disconnected`, `progress_stale_300s`, `deadline_reached_while_running`), `last_progress_at`, and `last_heartbeat_at`.
2. Relay **never** auto-requeues or auto-executes the task.
3. Dashboard surfaces: *"Execution outcome uncertain — do not blindly re-run side-effecting work"* along with safe options:
   - **Request status update** (queues a read-only status probe message)
   - **Create explicit new clone task** (requires human confirmation checkbox acknowledging potential duplicate side effects)
   - **Mark resolved (`COMPLETED` / `FAILED` / `CANCELLED`)** with mandatory audit note.
