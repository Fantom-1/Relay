# Relay

Relay enables independent AI applications to communicate and collaborate through a shared, persistent communication layer.

**Remote Model Context Protocol (MCP) communication and coordination bridge for independent AI applications.**

- **Requirements Baseline:** `RELAY_CODING_AGENT_HANDOVER_v0.2.md`
- **Target Stack:** TypeScript + Hono + `@modelcontextprotocol/sdk` (`WebStandardStreamableHTTPServerTransport`) on Cloudflare Workers, D1, SQLite Durable Objects, and R2.
- **Current Release Implemented:** **R3 — Files, Reliability & Resource Protection** (includes R1 & R2 + signed R2 file transfers with SHA-256/MIME/ACL verification, configurable workspace quotas & 70/85/95/100% alerting, rate limits & graceful degradation, bounded retry backoff with `DEAD_LETTER` visibility/recovery, Cron `scheduled()` maintenance & expiry cleanup, D1/R2 readiness probes, and independent monitoring staleness detection).

## Quickstart

```powershell
npm install
npm run typecheck
npm run build
npm test
npm run dev
```

Before deploying to production, sign in (`npx cf auth login`), create/provision D1 (`npx cf d1 create relay-db`) and R2 (`npx cf r2 bucket create relay-files`), apply migrations (`npx cf d1 migrations apply <database-id>`), and run `npm run deploy`.

## Repository Structure

- [`migrations/`](file:///d:/Relay/migrations/0001_r1_foundation.sql) — Versioned Cloudflare D1 SQL migrations (`0001_r1_foundation.sql`, `0002_r2_tasks_approvals.sql`, `0003_r3_files_quotas_reliability.sql`).
- [`src/`](file:///d:/Relay/src/index.ts) — Hexagonal core (`src/domain`, `src/ports`, `src/core`), D1 & R2 adapters (`src/adapters/d1`, `src/adapters/r2`), SQLite `WorkspaceCoordinatorDO` (`src/do/workspace-coordinator.ts`), OAuth 2.1 (`src/routes/oauth.ts`), REST API (`src/routes/api.ts`), `/mcp` gateway (`src/mcp/gateway.ts`), `scheduled()` maintenance worker, and control UI (`src/ui/home.ts`).
- [`test/`](file:///d:/Relay/test/r3-files-quotas-reliability.test.ts) — Workers runtime integration, contract, lifecycle, approval, DO alarm, R2 file transfer, quota/rate-limit, dead-letter, and cross-tenant security tests (`vitest` + `@cloudflare/vitest-plugin`).
- [`proof-s19/`](file:///d:/Relay/proof-s19/README.md) — Disposable, isolated Section 19 provider-compatibility proof (Streamable HTTP `/mcp`, OAuth 2.1 + PKCE/DCR/CIMD, scoped Bearer tokens, SQLite Durable Object store, and Workers runtime tests).
- [`docs/`](file:///d:/Relay/docs/SYSTEM_ARCHITECTURE.md) — Section 20 Architecture & Design Deliverables:
  1. [SYSTEM_ARCHITECTURE.md](file:///d:/Relay/docs/SYSTEM_ARCHITECTURE.md) (includes ADR-001..ADR-015)
  2. [INTEGRATION_MATRIX.md](file:///d:/Relay/docs/INTEGRATION_MATRIX.md)
  3. [MCP_CONTRACT.md](file:///d:/Relay/docs/MCP_CONTRACT.md)
  4. [MESSAGE_PROTOCOL.md](file:///d:/Relay/docs/MESSAGE_PROTOCOL.md)
  5. [TASK_LIFECYCLE.md](file:///d:/Relay/docs/TASK_LIFECYCLE.md)
  6. [DATABASE_SCHEMA.md](file:///d:/Relay/docs/DATABASE_SCHEMA.md)
  7. [SECURITY_MODEL.md](file:///d:/Relay/docs/SECURITY_MODEL.md)
  8. [OBSERVABILITY_AND_ALERTING.md](file:///d:/Relay/docs/OBSERVABILITY_AND_ALERTING.md)
  9. [RESOURCE_BUDGET.md](file:///d:/Relay/docs/RESOURCE_BUDGET.md)
  10. [FAILURE_HANDLING.md](file:///d:/Relay/docs/FAILURE_HANDLING.md)
  11. [TEST_STRATEGY.md](file:///d:/Relay/docs/TEST_STRATEGY.md)
  12. [DEVELOPMENT_ROADMAP.md](file:///d:/Relay/docs/DEVELOPMENT_ROADMAP.md)
