# Relay — Development Roadmap (`DEVELOPMENT_ROADMAP.md`)

**Version:** 0.2  
**Date:** 2026-12-05  
**Satisfies:** Section 15 (Release Boundaries), Section 17 (Definition of Done), Section 20

---

## 1. Phase Sequence & Dependencies

```mermaid
flowchart LR
    S19["Phase 0: Section 19 Proof (Local Done; Live Host Gate)"] --> R1["R1: Communication Foundation"]
    R1 --> R2["R2: Collaboration & Task Safety"]
    R2 --> R3["R3: Files, Reliability & Quotas"]
    R3 --> R4["R4: Operational Control Centre & Public Beta"]
    R4 --> FUT["Future: Local Companion & Cloud Execution"]
```

---

## 2. Detailed Release Plan

### Phase 0 — Section 19 Compatibility Validation & Architecture Approval (Current)
- [x] Disposable `proof-s19` built and verified locally (`tsc --noEmit`, `cf build`, `vitest` inside `workerd`).
- [x] All 12 Section 20 architecture & design documents + 15 ADRs drafted.
- [ ] **Gate:** Deploy `proof-s19` to public HTTPS (`cf deploy`) and complete live host checks for **ChatGPT, Claude, Antigravity** (then **Perplexity**), updating `INTEGRATION_MATRIX.md` with any host quirks.
- [ ] **Gate:** Architecture & development plan reviewed/approved before full R1 implementation begins.

### Release R1 — Communication Foundation (`Implemented & Verified`)
- **Scope:** FR-01 (User accounts), FR-02 (Workspaces), FR-03 (Agent registration + OAuth 2.1 + Bearer), FR-04 (Discovery), FR-05 (Availability), FR-07 (Direct messaging + idempotency), FR-08 (Durable inbox + explicit ack), FR-14 (Basic audit events), `/mcp` Streamable HTTP gateway.
- **Deliverables:** Hexagonal domain core + D1 schema migrations (`0001_r1_foundation.sql`) + OAuth 2.1 server + Antigravity/Claude/ChatGPT onboarding profiles + R1 test suite.
- **Acceptance Gate:** Two+ distinct AI hosts connect independently to `/mcp`, exchange durable messages across restarts/offline periods, and isolate credential revocation.

### Release R2 — Collaboration & Task Lifecycle (`Implemented & Verified`)
- **Scope:** FR-06 (Group sessions, invites, leaving, expiry), FR-09 (Task delegation), FR-10 (Full 12-state machine), FR-11 (Timestamped progress updates), FR-13 (Human approvals & safe cancellation), `WorkspaceCoordinatorDO` alarms for ack/progress/deadline watchdogs (`UNKNOWN` handling).
- **Acceptance Gate:** Full lifecycle (`CREATED`..`COMPLETED`/`UNKNOWN`) verified; non-auto-rerun invariant and session/task ACL tests pass.

### Release R3 — Files, Reliability & Resource Protection (`Implemented & Verified`)
- **Scope:** FR-12 (R2 signed file upload/download, SHA-256 verification, 10 MB / 250 MB / 7-day retention & Cron purge), FR-16 (Measured/estimated usage accounting), Section 13 failure handling (bounded backoff, `DEAD_LETTER`, restart reconciliation, D1 outage handling, 85% global circuit breaker).
- **Acceptance Gate:** R2 streaming transfer, quota tiers, rate limits, graceful degradation, dead-letter recovery, and monitoring staleness tests pass in `workerd`.

### Release R4 — Operational Control Centre & Public Beta (`Implemented Locally; Live Deployment & Host Gate Pending Auth`)
- **Scope:** FR-15 (Notifications with failure resilience), FR-17 (Health checks & independent staleness detector), FR-18 (Full 10-area Control Centre UI with live DO WebSocket/SSE + polling fallback + cursor replay + `STALE` indicators + 70/85/95/100% quota alerts + burn-rate forecast + `DETECTED`..`CLOSED` incident workflow + safe recovery/status-probe/diagnostics actions), NFR-08 (accessible UI), CSRF/security headers, `OPERATIONS_RUNBOOK.md`.
- **Remaining Production Gate:** Cloudflare account sign-in (`cf auth login`), live D1/R2 provisioning & `cf deploy`, and live multi-host verification across ChatGPT, Claude, Antigravity, and Perplexity (see `OPERATIONS_RUNBOOK.md` & `INTEGRATION_MATRIX.md`).

### Post-Beta Extensions
- [x] **Local companion runtime (`src/companion/runner.ts`, `bin/relay-companion.mjs`):** Persistent local runner maintaining `report_heartbeat`, polling durable inbox safely, verifying `UNKNOWN` / `COMPLETED` / `cancel_requested` states before execution, answering `STATUS PROBE` notices, and auto-detecting stale streaming heartbeats (> 90s) during reconciliation.
- [x] **Additional P1/P2 Host Profiles (`0005_post_beta_companion_hosts.sql`):** Connection profiles and filters for `codex`, `cursor`, `gemini_cli`, and `companion` (`execution_mode: "companion"`).
- [x] **Opt-in Managed Cloud Execution & Enterprise Governance (`0006_enterprise_governance_cloud.sql`):** Owner-managed `WorkspacePolicy` (`allowCloudExecution`, `cloudWebhookUrl`, `requireApprovalForCommands`, `allowedHosts`, `auditRetentionDays`) plus signed `HttpCloudExecutionAdapter` task dispatch (`QUEUED`-only, non-auto-rerun safe).
