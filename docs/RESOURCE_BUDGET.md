# Relay — Resource Budget & Free-Tier Guardrails (`RESOURCE_BUDGET.md`)

**Version:** 0.2  
**Date:** 2026-12-05  
**Satisfies:** Non-negotiable Rule #12, FR-16, NFR-10, Section 6.7–6.8, Section 12, Section 16 (#9, #12, #14)

---

## 1. Verified Cloudflare Free-Tier Envelope

| Service | Free-Tier Cap | Relay Beta Safe Target (80–85% Circuit Breaker) |
|---|---|---|
| **Cloudflare Workers** | 100,000 requests/day (UTC+0), 10 ms CPU/invocation, 128 MB RAM, 50 subrequests/req | **85,000 req/day** for normal MCP/API traffic; remaining **15,000 req/day** reserved for `/health`, `/api/v1/ops/*`, and dashboard recovery |
| **Cloudflare D1** | 10 DBs/account, **500 MB/DB**, 5 GB total, 50 queries/invocation, 2 MB max row, 7-day Time Travel | Keep primary DB < **400 MB** via 14-day raw telemetry retention + 90-day daily rollups |
| **Cloudflare R2** | **10 GB-month**, 1M Class A writes/mo, 10M Class B reads/mo, **$0 egress** | Keep active files < **8 GB** (up to ~32 active workspaces at 250 MB cap, plus daily backup snapshots) |
| **SQLite Durable Objects** | SQLite backend only on Free, 5 GB total storage/account, 100 classes | Use 1 DO class (`WorkspaceCoordinatorDO`) for transient live coordination + alarms (tiny footprint) |

---

## 2. Initial Beta Workspace Quotas (Configurable)

| Resource | Per-Workspace Default Cap | Warning Thresholds | Exhaustion Behavior |
|---|---|---|---|
| **Registered Agents** | 5 | 80% (4/5) | Reject new registration with `QUOTA_EXCEEDED` |
| **Active Sessions** | 10 | 70%, 85%, 95% | Reject `create_session`; existing sessions continue |
| **Messages / Day** | 500 | 70%, 85%, 95% | Return `QUOTA_EXCEEDED` + UTC midnight reset timestamp |
| **Tasks / Day** | 100 | 70%, 85%, 95% | Return `QUOTA_EXCEEDED`; existing tasks can still complete! |
| **Concurrent Open Tasks** | 50 | 70%, 85%, 95% | Reject new `send_command` until tasks complete/cancel |
| **File Storage** | 250 MB | 70%, 85%, 95% | Reject `create_file_upload`; downloads/deletes stay allowed |
| **Max Single File Size** | 10 MB | — | Rejected at `create_file_upload` before R2 touch |
| **File Retention** | 7 days (1–30d) | — | Auto-purged by Cron |
| **Rate Limits** | 60 req/min/agent; 2,000 req/day/workspace | 85%, 95% | HTTP `429` + `Retry-After` header |

---

## 3. Signal Provenance Classification (ADR-014)

| Metric | Provenance (`source`) | Method |
|---|---|---|
| API requests, 4xx/5xx, latencies | `measured` | Worker middleware + D1 atomic `usage_records` |
| Workspace messages, tasks, active sessions | `measured` | D1 transactional counters |
| Workspace & total file bytes / transfers | `measured` | Tracked on `complete_file_upload` & `delete` + R2 verification |
| D1 row counts & estimated DB MB | `estimated` / `provider_reported` | SQLite `pragma_page_count * pragma_page_size` (or CF API if token configured) |
| Cloudflare account-wide remaining daily requests | `provider_reported` or `estimated` | CF GraphQL API if `CF_OBSERVABILITY_TOKEN` configured; otherwise `estimated` from internal request counter |
| External AI host (ChatGPT/Claude) plan limits | `unavailable` (unless `429`/`Retry-After` observed) | Clearly labeled `"unavailable (host-managed)"` in dashboard |

---

## 4. Graceful Degradation Rules (Section 12.3)

1. **Never drop accepted work:** If global or workspace quota is reached, reject *new* mutations up front (`429` / `QUOTA_EXCEEDED` with `retry_after_sec` and `resets_at`) rather than returning `200` and dropping messages.
2. **Allow completion & recovery:** Even when `tasks/day` or `messages/day` quota is exhausted, **`acknowledge_message`, `update_task_status`, `report_task_progress`, `cancel_task`, `check_inbox`, file downloads/deletes, `/health`, and credential revocation remain allowed** so in-flight work finishes cleanly.
3. **Database unavailability:** If D1 write fails, immediately return `503 STORAGE_UNAVAILABLE`—never report `QUEUED` or accepted.
4. **Burn-rate forecasting:** When >= 24 hours of history exists, compute linear projection `projected_exhaustion_at` and surface early `WARNING` alerts before hard cutoff.
