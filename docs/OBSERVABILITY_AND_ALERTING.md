# Relay — Observability & Alerting (`OBSERVABILITY_AND_ALERTING.md`)

**Version:** 0.2  
**Date:** 2026-12-05  
**Satisfies:** FR-14..FR-18, Section 6 (all subsections & Section 6.13 checklist), NFR-05, NFR-09

---

## 1. Monitoring Architecture & Freshness Model

Combines three complementary telemetry paths:
1. **Event-Driven Telemetry:** Middleware and domain services emit structured JSON logs (Workers Logs + Traces enabled) and push workspace deltas (`agent.state`, `delivery.updated`, `task.transition`, `quota.threshold`, `alert.raised`) to `WorkspaceCoordinatorDO`, which broadcasts over WebSocket/SSE to open dashboards.
2. **Scheduled Health & Quota Cron (every 2 minutes):** Probes D1 (`SELECT 1` + write/delete probe row or latency check), R2 (`head` check), DO (`ping`), evaluates delivery/task staleness, aggregates usage counters, and writes `HealthChecks` + updates `monitoring_heartbeat_at`.
3. **On-Demand Diagnostics:** Authorized users/operators can click **Run Diagnostics** (`POST /api/v1/ops/diagnostics`) to bypass cache and inspect live dependency latency.

### Freshness & Staleness Contract (NFR-09)
- Every API response and UI widget carries `{ observed_at, stale_after, source: "measured" | "provider_reported" | "estimated" | "unavailable" }`.
- **Dashboard Live Indicator:**
  - `LIVE` (green): WebSocket/SSE connected and heartbeat received within 30s.
  - `POLLING_FALLBACK` (yellow): WebSocket disconnected; 20s HTTP polling active with missed-event cursor replay.
  - `STALE` (red banner): No successful check in > 60s or Cron `monitoring_heartbeat_at` > 5m old. **Stale numbers are visibly dimmed/badged and never rendered as current.**
- **Independent Monitoring-Pipeline Failure Check:** The dashboard API computes `Date.now() - last_cron_health_check_at`; if the scheduled Cron pipeline misses 2 consecutive runs (> 5 min), the live request path immediately surfaces a `monitoring_staleness` `ERROR` alert even though the Cron itself failed.

---

## 2. Health Checks Matrix

| Component | Liveness vs Readiness / Dependency Signal | Failure Threshold |
|---|---|---|
| **API / MCP Gateway** | `/health/live` (process up), `/health/ready` (D1+DO reachable), 5xx rate, p95 latency, auth error spikes, `version` | Error rate > 5% over 5m or `/health/ready` fails |
| **Database (D1)** | Query latency, failed SQL count, estimated DB size vs 500 MB cap, migration version | Query error or latency > 1000ms or storage >= 85% |
| **Object Storage (R2)** | `head` probe latency, upload/download failure rate, checksum mismatches, bytes vs 10 GB cap | Checksum error (`CRITICAL`) or storage >= 85% |
| **Message Delivery** | `QUEUED` depth, oldest pending age, `DELIVERED` unacked age, `DEAD_LETTER` count | Oldest pending > 5m or `DEAD_LETTER` > 0 |
| **Tasks** | Counts by state, stale `RUNNING` (> 5m no progress), `TIMED_OUT`, `UNKNOWN` count | Any new `UNKNOWN` or stale `RUNNING` |
| **Agents** | State, heartbeat age (streaming), last tool call, last inbox check, last ack, repeated disconnects | Streaming heartbeat > 90s (`STALE`) or unacked task > 2m |
| **Background Jobs (Cron)** | Last successful run timestamp, duration, consecutive failures | Age > 5m -> `monitoring_staleness` alert |

---

## 3. Alert Tiers, Payload & Incident Lifecycle

- **Quota Warning Tiers (Section 6.7):**
  - **70%:** `WARNING` — Early consumption notice + projected exhaustion time.
  - **85%:** `WARNING` — High consumption alert; advise reducing polling/uploads.
  - **95%:** `ERROR` — Imminent cap; non-critical features degraded soon.
  - **100% / Core Blocked:** `CRITICAL` — Core operations throttled/blocked; explicit reset time shown.
- **Required Alert Fields (Section 6.9):** `severity` (`INFO` | `WARNING` | `ERROR` | `CRITICAL`), `title`, `component`, `first_detected_at`, `last_observed_at`, `status`, `impact`, `evidence_ref`, `likely_cause` (or `"cause unknown"`), `recommended_action`, `user_action_required`.
- **Incident Lifecycle (Section 6.10):** `DETECTED` → `ACKNOWLEDGED` → `INVESTIGATING` → `MITIGATING` → `RESOLVED` → `CLOSED`. History is immutable and retained (>= 90 days).

---

## 4. Operational Control Centre Areas (Section 6.2)

1. **Overview / Live Operations:** Health summary, active incidents, agent status counts, task state breakdown, recent events, telemetry freshness badge.
2. **Integrations & Agents:** Connection profiles, onboarding generator, heartbeat/last-tool/last-inbox/last-ack ages, active task, disconnect history, reconnect & one-click revoke.
3. **Sessions:** Create/manage direct & group sessions, participants, pending counts, expiry controls.
4. **Task Monitor:** Filterable task list, full `TaskEvents` timeline, deadlines, `UNKNOWN` safety triage, safe cancel/clone actions.
5. **Message Delivery:** Queue depth, oldest pending age, unacknowledged `DELIVERED` leases, `DEAD_LETTER` inspection & safe redelivery.
6. **Files & Storage:** File count, workspace bytes vs 250 MB cap, checksum status, expiring files, manual delete.
7. **System Health:** Gateway, D1, R2, DO, Cron status, deployment version, on-demand diagnostics button.
8. **Usage & Limits:** Measured vs estimated vs unavailable counters, 70/85/95% bars, simple linear burn-rate forecast (`estimated_exhaustion_at`), reset countdown.
9. **Alerts & Incidents:** Triage workflow (`Acknowledge` / `Investigate` / `Mitigate` / `Resolve` / `Close` with notes).
10. **Audit & Settings:** Security audit log, workspace policies, retention, quota thresholds, notification preferences.
