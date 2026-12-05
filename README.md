# Relay

Relay enables independent AI applications to communicate and collaborate through a shared, persistent communication layer.

**Remote Model Context Protocol (MCP) communication and coordination bridge for independent AI applications.**

- **Requirements Baseline:** `RELAY_CODING_AGENT_HANDOVER_v0.2.md`
- **Target Stack:** TypeScript + Hono + `@modelcontextprotocol/sdk` (`WebStandardStreamableHTTPServerTransport`) on Cloudflare Workers, D1, SQLite Durable Objects, and R2.

## Repository Structure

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
