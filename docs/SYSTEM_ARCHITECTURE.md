# Relay — System Architecture (`SYSTEM_ARCHITECTURE.md`)

**Version:** 0.2  
**Date:** 2026-12-05  
**Status:** Proposed baseline for review  
**Satisfies:** Vision, Operating Model, NFR-01..NFR-10, Section 16 (ADR-001..ADR-015)

---

## 1. Architectural Principles

1. **Communication bridge, not an AI host:** Relay never hosts LLMs, plans work, or reasons over message meaning. Connected AI applications retain reasoning and execution responsibility.
2. **Speed, execution, and resource discipline:** Stateless edge compute on Cloudflare Workers (TypeScript + Hono + `@modelcontextprotocol/sdk`) keeps latency low and avoids idle cold-start penalties on free tiers.
3. **Persist before confirming:** Every message, command, state transition, and audit event commits to durable storage (D1 / SQLite DO) *before* Relay returns accepted/ok.
4. **Never conflate states:** `QUEUED`, `DELIVERED`, `ACKNOWLEDGED`, `RUNNING`, `COMPLETED`, and `UNKNOWN` are strictly separate persisted states.
5. **Portability boundary (NFR-06):** Domain services depend on TypeScript repository/storage/event ports (`MessageStore`, `TaskStore`, `BlobStore`, `LiveNotifier`), isolating Cloudflare-specific bindings (`D1Database`, `R2Bucket`, `DurableObjectNamespace`).

---

## 2. System Context & Trust Boundaries

```mermaid
flowchart LR
    subgraph Hosts["Untrusted External AI Applications"]
        CGPT["ChatGPT (OAuth 2.1)"]
        CLAUDE["Claude (OAuth 2.1)"]
        AG["Google Antigravity (Bearer Token)"]
        PPLX["Perplexity (OAuth 2.1 / API)"]
    end

    Human["Human Owner / Member (Browser)"]

    subgraph Edge["Relay Edge Boundary (Cloudflare Workers HTTPS)"]
        GW["MCP Gateway (/mcp)"]
        OAUTH["OAuth 2.1 AS (/.well-known, /oauth/*)"]
        API["Dashboard & Control REST API (/api/v1/*)"]
        UI["Operational Control Centre UI (/)"]
    end

    subgraph Core["Relay Durable Core"]
        DO["Workspace Coordinator DO (SQLite + WebSocket/SSE + Alarms)"]
        D1[("Cloudflare D1 (Relational Source of Truth)")]
        R2[("Cloudflare R2 (Object Storage)")]
        CRON["Scheduled Cron Monitor (2m health, 5m quotas, cleanup)"]
    end

    CGPT & CLAUDE & PPLX -->|"HTTPS Streamable HTTP + Bearer"| GW
    CGPT & CLAUDE & PPLX -->|"PKCE S256 / DCR / CIMD"| OAUTH
    AG -->|"HTTPS Streamable HTTP + Scoped Bearer"| GW
    Human -->|"HTTPS Session Cookie"| UI
    UI --> API
    GW & OAUTH & API --> D1
    GW & API --> DO
    API -->|"Signed / Bounded Transfer"| R2
    CRON --> D1 & R2 & DO
```

### Trust Boundaries
- **Boundary 1 (External Hosts → MCP Gateway):** All incoming AI host requests are untrusted. Credentials identify *one specific agent instance* in *one workspace*. Message payloads from other agents are treated as untrusted data, never trusted system instructions.
- **Boundary 2 (Human Browser → Control API):** Authenticated human session (cookie/CSRF-protected) scoped by `WorkspaceMembers` role (`owner` | `member`) or `platform_operator` (audited read/health access).
- **Boundary 3 (Relay Core → Storage):** Parameterized SQL queries on D1/DO SQLite; R2 objects are private with zero public bucket access, accessed only via short-lived signed URLs or authorized Worker streaming after workspace/session/task ACL checks.

---

## 3. Container & Component Architecture

| Component | Runtime / Tech | Responsibility |
|---|---|---|
| **MCP Gateway (`src/gateway/mcp`)** | Cloudflare Worker + Hono + `WebStandardStreamableHTTPServerTransport` | Protocol negotiation, auth token validation, workspace/agent context resolution, MCP tool dispatch, structured error mapping |
| **OAuth 2.1 Server (`src/auth/oauth`)** | Cloudflare Worker + D1 | RFC 9728 PRM, RFC 8414 AS Metadata, RFC 7591 DCR, CIMD client resolution, PKCE `S256` authorize/token/refresh |
| **Domain Core (`src/core/*`)** | Pure TypeScript modules | Agent registry, session ACLs, message/inbox engine, task state machine, approval gates, quota enforcement, audit logger |
| **Workspace Coordinator (`src/do/workspace`)** | SQLite-backed Durable Object (`getByName(workspaceId)`) | Live dashboard WebSocket/SSE fan-out, real-time presence/heartbeat cache, DO Alarms for ack/progress/task-deadline checks |
| **Relational Store (`D1`)** | Cloudflare D1 (SQLite) | Durable multi-table persistence for users, workspaces, agents, credentials, sessions, messages, inbox deliveries, tasks, events, files, audits, quotas, incidents |
| **Blob Store (`R2`)** | Cloudflare R2 | Encrypted-at-rest file bytes, checksum verification, automatic expiry cleanup |
| **Operational Monitor (`src/ops/cron`)** | Cloudflare Cron Triggers | Periodic D1/R2/DO health probes, monitoring-pipeline freshness checks, quota rollups, expired file/session/token cleanup |
| **Control Centre (`src/ui`)** | Lightweight SSR/SPA Web UI | Live operational dashboard (Section 6), onboarding/profiles, agent & credential management, incident & recovery controls |

---

## 4. Deployment Topology

- **Single unified Worker bundle** (proven in `proof-s19` at ~197 KB gzipped) containing MCP Gateway, OAuth 2.1 endpoints, Control REST API, Dashboard UI, Cron handler, and `WorkspaceCoordinatorDO` export.
- **Why single Worker first:** Zero inter-worker HTTP hops, zero extra Worker scripts sharing the free-tier 100k/day quota unnecessarily, simple `cf deploy` and atomic `wrangler rollback`.
- **Clean split path (NFR-03):** Domain services communicate through typed interfaces, allowing MCP Gateway, File Proxy, or Monitoring Worker to be split into separate Workers via Service Bindings if scale later demands it.

---

## 5. Architecture Decision Records (Section 16)

### ADR-001 — MCP Protocol Version & Compatibility Policy
- **Context:** Relay targets ChatGPT, Claude, Antigravity, Perplexity, VS Code, and custom agents over remote HTTPS.
- **Options:** (A) Pin strictly to a single MCP spec date; (B) Support Streamable HTTP (`2026-07-28` baseline) with backward compatibility for `2025-03-26` / `2025-06-18` / `2025-11-25` negotiation and optional `Mcp-Session-Id` handling.
- **Decision:** Option B. Single `/mcp` endpoint using `WebStandardStreamableHTTPServerTransport`.
- **Rationale:** Hosts adopt spec revisions asynchronously; stateless request handling + tolerating `Mcp-Session-Id` prevents breaking clients like Claude while staying edge-compatible.
- **Consequences:** Gateway validates `MCP-Protocol-Version` when sent and returns JSON-RPC/SSE compatibly.
- **Requirements satisfied:** FR-03, Section 3.3, Section 16 #1.
- **Date / Status:** 2026-12-05 / Accepted.

### ADR-002 — OAuth 2.1 Authorization Server & Fallback Credential Lifecycle
- **Context:** ChatGPT, Claude, and Perplexity require OAuth 2.1; Antigravity and CLI agents configure static `Authorization: Bearer` headers in `mcp_config.json`.
- **Options:** (A) External third-party IdP only; (B) Relay-hosted OAuth 2.1 AS (PKCE `S256`, RFC 9728, RFC 8414, RFC 7591 DCR, CIMD) + individually scoped revocable Bearer tokens (`rly_tok_*`).
- **Decision:** Option B.
- **Rationale:** Binds human workspace authorization directly to distinct per-agent identities (`agent_*`) with instant revocation in D1 and zero third-party MAU limits. Verified in `proof-s19`.
- **Consequences:** Relay must maintain OAuth security invariants (PKCE `S256` mandatory, short-lived access tokens + rotating refresh tokens, hashed storage).
- **Requirements satisfied:** FR-01, FR-03, Section 3.6, Section 9, Section 16 #2.
- **Date / Status:** 2026-12-05 / Accepted.

### ADR-003 — Database, Object Storage, and Durable Queue
- **Context:** Relay requires zero-cost public beta hosting without sleeping containers, plus durable queues, relational integrity, and file storage.
- **Options:** (A) Node/Postgres + S3 on PaaS free tiers (sleep/pause limits); (B) Cloudflare Workers + D1 + SQLite Durable Objects + R2.
- **Decision:** Option B behind hexagonal port interfaces.
- **Rationale:** Always-on public HTTPS, 100k req/day free, D1 5 GB + 7-day Time Travel, R2 10 GB + $0 egress, SQLite DO 5 GB free. D1 acts as both relational store and transactional durable inbox/outbox—no Redis or Kafka needed.
- **Consequences:** Worker requests must stay under 10 ms CPU (no heavy in-Worker compute) and <= 50 D1 queries/request.
- **Requirements satisfied:** FR-07, FR-08, FR-12, NFR-06, Section 12, Section 16 #3.
- **Date / Status:** 2026-12-05 / Accepted.

### ADR-004 — Session Coordination & Message Delivery
- **Context:** Messages and commands must survive restarts and never dispatch uncommitted work.
- **Options:** (A) In-memory DO queue flushed async to DB; (B) D1 transactional write first, then best-effort DO wake/fan-out for live dashboards.
- **Decision:** Option B.
- **Rationale:** D1 is the single source of truth; DO eviction never loses messages, and `check_inbox` always reads durably from D1.
- **Consequences:** Slight D1 write latency per message (~few ms), acceptable for command/message rates.
- **Requirements satisfied:** Section 8.1, FR-07, FR-08, Section 16 #4.
- **Date / Status:** 2026-12-05 / Accepted.

### ADR-005 — Real-Time Updates & Notification Strategy
- **Context:** Idle MCP clients cannot be pushed to; the operational dashboard needs live updates without full page reloads.
- **Options:** (A) Push-only everywhere; (B) Pull (`check_inbox`) for MCP agents + optional active-request SSE, and WebSocket/SSE via `WorkspaceCoordinatorDO` with 15–30s polling fallback + cursor replay for the dashboard.
- **Decision:** Option B.
- **Rationale:** Respects MCP protocol reality (Rule #8) while meeting Section 6.3 live dashboard freshness requirements.
- **Consequences:** Dashboard tracks `last_event_at` / `last_check_at` and explicitly flags stale UI state if the WebSocket/poll drops.
- **Requirements satisfied:** Rule #8, Section 6.3, FR-15, Section 16 #5.
- **Date / Status:** 2026-12-05 / Accepted.

### ADR-006 — Background Execution & Future Companion Interface
- **Context:** Initial release is interactive MCP; future releases add local companions and cloud execution.
- **Options:** (A) Build companion runtime in R1; (B) Interactive mode only for R1–R4, reserving `execution_mode` (`interactive` | `companion` | `cloud`) and capability flags in `Agents`.
- **Decision:** Option B.
- **Rationale:** Matches Section 2.3 and Section 15 release boundaries without inflating scope or compute cost.
- **Consequences:** No schema break when adding local companion WebSocket/HTTPS workers later.
- **Requirements satisfied:** Section 2.3, Section 15, Section 16 #6.
- **Date / Status:** 2026-12-05 / Accepted.

### ADR-007 — Message Ordering & Delivery Guarantees
- **Context:** Retries and concurrent inbox checks must neither drop messages nor re-execute uncertain side-effecting tasks.
- **Options:** (A) Best-effort at-most-once; (B) At-least-once delivery with `(workspace_id, sender_agent_id, idempotency_key)` deduplication, per-session monotonic `seq`, and lease-based delivery (`DELIVERED` lease vs non-auto-requeued `ACKNOWLEDGED`/`RUNNING`).
- **Decision:** Option B.
- **Rationale:** Prevents duplicate task creation on network retry and guarantees uncertain execution moves to `UNKNOWN` rather than silent rerun.
- **Consequences:** Senders are encouraged to supply `idempotency_key`; recipients must explicitly call `acknowledge_message`.
- **Requirements satisfied:** Rule #6, Rule #7, FR-07..FR-10, Section 8.2, Section 16 #7.
- **Date / Status:** 2026-12-05 / Accepted.

### ADR-008 — Heartbeat, Task Deadline & Session Expiration Defaults
- **Context:** Streaming agents report heartbeats while on-demand chat hosts (ChatGPT/Claude) only connect during user turns.
- **Options:** (A) Uniform 90s stale threshold for all agents; (B) Connection-profile-aware liveness (`on_demand` vs `streaming` heartbeat: 30s heartbeat / 90s `STALE` / 5m `OFFLINE` for streaming; tool-activity tracking without false `STALE` alerts for on-demand), plus distinct delivery (15m), ack (2m), execution (15m default), progress-staleness (5m), and session expiry (7d) timeouts.
- **Decision:** Option B.
- **Rationale:** Avoids false `STALE` incident noise for ChatGPT/Claude while accurately catching dropped streaming/companion agents and stuck tasks.
- **Consequences:** Each `ConnectionProfile` specifies `liveness_mode`.
- **Requirements satisfied:** FR-05, FR-10, Section 6.12, Section 8.3, Section 16 #8.
- **Date / Status:** 2026-12-05 / Accepted.

### ADR-009 — File Size, Storage & Retention Quotas
- **Context:** FR-12 requires secure file transfer on R2 free tier (10 GB total).
- **Options:** (A) Unlimited files in DB; (B) R2-only bytes, 10 MB max single file, 250 MB workspace quota, 7-day default retention (1–30d configurable), SHA-256 checksums.
- **Decision:** Option B.
- **Rationale:** Keeps binary bytes out of D1 and MCP JSON messages while leaving ample R2 free-tier headroom across beta workspaces.
- **Consequences:** Scheduled Cron job purges expired R2 objects and updates storage accounting.
- **Requirements satisfied:** FR-12, Section 9, Section 10, Section 16 #9.
- **Date / Status:** 2026-12-05 / Accepted.

### ADR-010 — Alert Thresholds, Health Cadence & Escalation Policy
- **Context:** Dashboard must detect degradations and quota exhaustion early (Section 6.7–6.12).
- **Options:** (A) Alert only on 100% failure; (B) 70% (`WARNING`), 85% (`WARNING`), 95% (`ERROR`), 100%/blocked (`CRITICAL`) tiers; 2-min dependency health Cron; immediate event-driven critical incident creation with `DETECTED`..`CLOSED` lifecycle.
- **Decision:** Option B.
- **Rationale:** Gives operators and workspace owners actionable lead time before free-tier caps block writes.
- **Consequences:** Deduplication keys prevent alert storms for ongoing conditions.
- **Requirements satisfied:** FR-17, FR-18, Section 6.7–6.12, Section 16 #10.
- **Date / Status:** 2026-12-05 / Accepted.

### ADR-011 — Monitoring Retention & Access Controls
- **Context:** D1 free tier caps each database at 500 MB. Unbounded raw telemetry would exhaust storage.
- **Options:** (A) Retain all raw checks forever; (B) Retain fine-grained `HealthChecks` & `UsageRecords` for 14 days, daily rollups for 90 days, and `AuditEvents` / `Incidents` for 90 days (never auto-deleting unresolved or beta incident history). Enforce workspace isolation on telemetry APIs.
- **Decision:** Option B.
- **Rationale:** Preserves auditability and forecasting while bounding D1 growth.
- **Consequences:** Daily Cron compacts telemetry older than 14 days into `UsageRollups`.
- **Requirements satisfied:** FR-14, FR-16, NFR-07, Section 6.10, Section 16 #11.
- **Date / Status:** 2026-12-05 / Accepted.

### ADR-012 — Initial Beta Quotas & Free-Tier Guardrails
- **Context:** Workers free plan allows 100k req/day shared across the platform.
- **Options:** (A) Unthrottled workspaces; (B) Configurable workspace defaults (5 agents, 10 active sessions, 500 msgs/day, 100 tasks/day, 50 concurrent open tasks, 60 req/min/agent, 2,000 req/day/workspace) + global 85% daily request circuit breaker reserving 15% for health/dashboard/recovery.
- **Decision:** Option B.
- **Rationale:** Prevents one runaway agent loop from taking down the entire beta platform while ensuring recovery endpoints stay reachable.
- **Consequences:** Exhausted quotas return structured `429` / MCP error with `retry_after` and reset timestamp; existing data is always preserved.
- **Requirements satisfied:** Rule #12, NFR-10, Section 12.3, Section 16 #12.
- **Date / Status:** 2026-12-05 / Accepted.

### ADR-013 — Backup, Disaster Recovery, Deployment & Rollback
- **Context:** Beta needs reproducible deploys and safe rollbacks without paid enterprise backup tooling.
- **Options:** (A) Ad-hoc manual deploys; (B) `cf deploy` CI/CD + expand/contract D1 migrations + D1 7-day Time Travel + daily logical snapshot export of core tables to R2 backup prefix + `wrangler rollback` for Worker code.
- **Decision:** Option B.
- **Rationale:** Expand/contract migrations guarantee a Worker code rollback never breaks on newer DB columns.
- **Consequences:** Destructive column drops wait one release cycle after code stops reading them.
- **Requirements satisfied:** NFR-04, Section 14, Section 16 #13.
- **Date / Status:** 2026-12-05 / Accepted.

### ADR-014 — Signal Provenance Classification
- **Context:** Cloudflare free-tier account quotas are partially internal and partially API-exposed.
- **Options:** (A) Present estimates as exact measurements; (B) Tag every telemetry/quota metric with `source`: `'measured' | 'provider_reported' | 'estimated' | 'unavailable'` plus `observed_at` and `stale_after`.
- **Decision:** Option B.
- **Rationale:** Enforces Section 6.7 and NFR-09 honesty—stale or estimated data is never disguised as live exact measurements.
- **Consequences:** All dashboard widgets render source badges and observation ages.
- **Requirements satisfied:** Section 6.7, NFR-09, Section 16 #14.
- **Date / Status:** 2026-12-05 / Accepted.

### ADR-015 — Public REST API Alongside MCP
- **Context:** Dashboard UI, file transfers, and custom/P2 non-MCP agents need HTTP endpoints.
- **Options:** (A) MCP-only JSON-RPC for everything; (B) Canonical MCP (`/mcp`) + versioned REST API (`/api/v1/*`) backed by the identical domain & authorization services.
- **Decision:** Option B.
- **Rationale:** Keeps large file bytes out of MCP payloads (FR-12), powers the operational control centre cleanly, and enforces identical tenant/RBAC checks across both surfaces.
- **Consequences:** Every REST and MCP endpoint invokes the exact same domain service + policy gate.
- **Requirements satisfied:** FR-12, FR-18, Section 7.3, Section 16 #15.
- **Date / Status:** 2026-12-05 / Accepted.
