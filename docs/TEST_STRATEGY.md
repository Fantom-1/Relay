# Relay — Test Strategy (`TEST_STRATEGY.md`)

**Version:** 0.2  
**Date:** 2026-12-05  
**Satisfies:** Section 14 (Acceptance Criteria), Section 19, NFR-04

---

## 1. Test Pyramid & Runtime Environment

All Workers, Durable Object, D1, and R2 integration tests execute inside the real Cloudflare Workers runtime (`workerd`) via **`vitest` + `@cloudflare/vitest-plugin`**, complemented by pure unit tests for state machines/parsers and Playwright/browser verification for the dashboard UI.

| Layer | Scope | Tooling | Target Cadence |
|---|---|---|---|
| **Unit Tests** | Task state transition table, cursor encoding, quota math, burn-rate forecasting, PKCE/crypto helpers | `vitest` | Every commit / PR |
| **Workers Runtime Integration** | Hono routes, D1 migrations & transactions, `WorkspaceCoordinatorDO` SQLite + Alarms + WebSockets, R2 upload/checksum/expiry | `@cloudflare/vitest-plugin` | Every commit / PR |
| **MCP Contract Tests** | `tools/list`, schema validation, tool annotations, structured errors, idempotency, REST/MCP parity | `@cloudflare/vitest-plugin` + JSON-RPC client | Every commit / PR |
| **Security & Tenant Isolation** | Cross-workspace denial on every tool & REST route, session non-member denial, third-party task read denial, instant `401` after revocation, secret-free log assertions, timing-safe auth checks | `@cloudflare/vitest-plugin` | Every PR + release gate |
| **Failure, Restart & Quota Tests** | Offline recipient queuing, unacked lease expiry, `UNKNOWN` transition & non-auto-rerun, D1 error -> `503` (never `QUEUED`), quota `70%/85%/95%/100%` alerts & graceful degradation, DO restart recovery | `@cloudflare/vitest-plugin` + DO alarm helpers | Every PR + release gate |
| **Load & Budget Tests** | Free-tier budget compliance: <= 10ms CPU/req, < 50 D1 queries/req, bounded cursor scans under 10k messages | Local benchmark script + Miniflare metrics | Pre-release (R3/R4) |
| **Dashboard E2E & A11y** | Live WS updates, fallback polling, `STALE` banner on pipeline stop, keyboard navigation, contrast | Playwright + axe-core | R4 release gate |
| **Provider Compatibility** | Live hosted `/mcp` verification with ChatGPT, Claude, Antigravity, Perplexity (consumer + API), VS Code | Manual/guided host checklist (`INTEGRATION_MATRIX.md`) | R1 & every MCP contract change |

---

## 2. Release Acceptance Gates

- **Gate R1:** `proof-s19` live host matrix passed for ChatGPT, Claude, and Antigravity; R1 communication tests (auth, discovery, direct messages, durable inbox, acks, revocation) 100% green.
- **Gate R2:** Group sessions, full 12-state task lifecycle, `UNKNOWN` safety tests, approval gates, and cross-workspace isolation suite 100% green.
- **Gate R3:** R2 file upload/download/checksum/expiry tests, all 15 Section 13 failure-scenario tests, and quota degradation tests 100% green.
- **Gate R4:** Dashboard Section 6.13 checklist, monitoring-staleness independent alert test, accessibility audit, backup/restore drill, and Perplexity validation complete.
