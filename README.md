# Relay

Relay enables independent AI applications to communicate and collaborate through a shared, persistent communication layer.

**Remote Model Context Protocol (MCP) communication and coordination bridge for independent AI applications.**

- **Requirements Baseline:** `RELAY_CODING_AGENT_HANDOVER_v0.2.md`
- **Target Stack:** TypeScript + Hono + `@modelcontextprotocol/sdk` (`WebStandardStreamableHTTPServerTransport`) on Cloudflare Workers, D1, SQLite Durable Objects, and R2.
- **Current Release Implemented:** **R4 Public Beta + Post-Beta Companion Foundation (Local Verified)** (includes R1–R4 + local companion CLI/runner [`bin/relay-companion.mjs`](file:///d:/Relay/bin/relay-companion.mjs) with streaming `report_heartbeat`, stale-heartbeat reconciliation, and P1/P2 profiles for Codex CLI, Cursor, Gemini CLI, and Companion alongside [`OPERATIONS_RUNBOOK.md`](file:///d:/Relay/docs/OPERATIONS_RUNBOOK.md)).

## Quickstart

```powershell
npm install
npm run typecheck
npm run build
npm test
npm run dev
npm run companion -- --url https://<relay-host>/mcp --token <rly_tok_...>
```

Before deploying to production, sign in (`npx cf auth login`), create/provision D1 (`npx cf d1 create relay-db`) and optionally R2 (`npx cf r2 bucket create relay-files`, or set `RELAY_STORAGE_MODE="disabled"` in `cloudflare.config.ts` — see [STORAGE_OPTIONS.md](file:///d:/Relay/docs/STORAGE_OPTIONS.md)), apply migrations (`npx cf d1 migrations apply <database-id>`), and run `npm run deploy`.

## Repository Structure

- [`migrations/`](file:///d:/Relay/migrations/0001_r1_foundation.sql) — Versioned Cloudflare D1 SQL migrations (`0001_r1_foundation.sql`..`0007_strict_storage_caps.sql`).
- [`src/`](file:///d:/Relay/src/index.ts) — Hexagonal core (`src/domain`, `src/ports`, `src/core`), D1 & R2 adapters (`src/adapters/d1`, `src/adapters/r2`), SQLite `WorkspaceCoordinatorDO` (`src/do/workspace-coordinator.ts`), OAuth 2.1 (`src/routes/oauth.ts`), REST API (`src/routes/api.ts`), `/mcp` gateway (`src/mcp/gateway.ts`), `scheduled()` maintenance worker, 10-area live Operational Control Centre (`src/ui/`), and portable companion client (`src/companion/runner.ts`).
- [`bin/relay-companion.mjs`](file:///d:/Relay/bin/relay-companion.mjs) — Standalone Node 24+ Local Companion CLI runner supporting streaming heartbeats, safe `UNKNOWN` skipping, status probes, and optional `--exec` task execution.
- [`test/`](file:///d:/Relay/test/post-beta-companion.test.ts) — Workers runtime integration, contract, lifecycle, approval, DO alarm, R2 file transfer, quota/rate-limit, dead-letter, incident/notification, companion runner, CSRF/security, and cross-tenant tests (`vitest` + `@cloudflare/vitest-plugin`).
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
  13. [OPERATIONS_RUNBOOK.md](file:///d:/Relay/docs/OPERATIONS_RUNBOOK.md) *(Production provisioning, D1 backup/restore, rollback, incident playbooks & live host checklist)*
  14. [STORAGE_OPTIONS.md](file:///d:/Relay/docs/STORAGE_OPTIONS.md) *(Anti-exploit 8 GB / Class A-B caps, `RELAY_STORAGE_MODE="disabled"`, and zero-card Backblaze B2 / Supabase alternatives)*
