# Relay — Integration Matrix (`INTEGRATION_MATRIX.md`)

**Version:** 0.2  
**Date:** 2026-12-05  
**Satisfies:** Section 3, Section 18, Section 19, FR-03, FR-04

---

## 1. Canonical Endpoint Strategy

All MCP-capable hosts connect to a **single HTTPS Streamable HTTP endpoint**:

```text
https://<relay-host>/mcp
```

Provider differences are isolated in **Connection Profiles** (`ConnectionProfiles` entity) rather than separate messaging backends:
- **OAuth 2.1 Discovery (RFC 9728 / RFC 8414):** `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`
- **Dynamic Registration & Metadata:** `POST /oauth/register` (RFC 7591) + CIMD (`https://` `client_id` metadata document fetch)
- **Fallback Scoped Bearer Auth:** `Authorization: Bearer rly_tok_...` generated per agent in Relay's Integrations UI

---

## 2. Host Compatibility Matrix

| Platform | Priority | Transport | Auth Mechanism | Liveness Mode | Known Host Caveats / Confirmations | Verification Status |
|---|---|---|---|---|---|---|
| **Google Antigravity** | P0 | Streamable HTTP (`serverUrl` in `mcp_config.json`) | Scoped Bearer Token (`headers.Authorization`) | `on_demand` (tool-call activity; no idle background heartbeat) | Configured via `~/.gemini/config/mcp_config.json` or `.agents/mcp_config.json`. Cannot wake when host session is idle. | **Local runtime verified** (`proof-s19`); live IDE connection pending public deploy |
| **Claude** (Web / Desktop / Code) | P0 | Streamable HTTP (`/mcp`) | OAuth 2.1 + PKCE `S256` (CIMD preferred, DCR supported) | `on_demand` | Callbacks: `https://claude.ai/api/mcp/auth_callback` (Web/Desktop) and `http://127.0.0.1/callback` / `localhost` ephemeral ports (Claude Code). DCR may send extra `grant_types` (e.g. `jwt-bearer`)—server must ignore unknown grant types gracefully. May send `Mcp-Session-Id`. Write tools (`readOnlyHint: false`) trigger host user confirmation prompts. | **Local runtime verified** (`proof-s19` OAuth + DCR + MCP); live Claude.ai connector test pending public deploy |
| **ChatGPT** | P0 | Streamable HTTP (`/mcp`) | OAuth 2.1 + PKCE `S256` (CIMD / DCR / static) | `on_demand` | Custom remote MCP app/connector support & write-tool availability depend on ChatGPT plan/workspace policy. Uses `readOnlyHint` / `destructiveHint` annotations to gate confirmation prompts on write tools (`send_message`, `acknowledge_message`, `report_task_status`). | **Local runtime verified** (`proof-s19` OAuth + DCR + MCP); live ChatGPT connector test pending public deploy |
| **Perplexity** | P1 | Streamable HTTP (`/mcp`) | OAuth 2.1 + PKCE `S256` (callback `https://www.perplexity.ai/rest/connections/oauth_callback`) or Bearer API key | `on_demand` | Custom connectors require eligible plan (Pro/Max/Enterprise). Consumer connector and Agent API behave differently and must be verified separately. | **PKCE rejection & metadata tested** in `proof-s19`; live Perplexity consumer + API validation pending |
| **VS Code / Copilot** | P1 | Streamable HTTP (`servers` in `.vscode/mcp.json`) | OAuth 2.1 or Bearer header input | `on_demand` | Host/agent-mode tool confirmation and OAuth support vary by VS Code release. | Planned (R2/R4) |
| **Codex / Cursor / Gemini CLI** | P1/P2 | Streamable HTTP | OAuth 2.1 or Bearer header | `on_demand` | Validate per host CLI config format individually. | Planned (P1/P2) |
| **Custom Agents / Companion** | P2 | Streamable HTTP MCP or `/api/v1/*` REST + WS | Scoped Bearer Token (`rly_tok_*`) | `streaming` (30s heartbeat) or `on_demand` | Can maintain persistent heartbeat & pull loop. | Planned (P2 / Future) |

---

## 3. Empirical Findings from `proof-s19` (Section 19 Spike)

The disposable `proof-s19` Workers + SQLite DO implementation (`d:\Relay\proof-s19`) validated the following protocol behaviors inside the Cloudflare Workers runtime (`vitest` + `@cloudflare/vitest-plugin`):

1. **Unauthenticated Challenge:** `POST /mcp` without a token returns `401` with `WWW-Authenticate: Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource", scope="..."`, matching RFC 9728 discovery required by ChatGPT/Claude/Perplexity.
2. **DCR Tolerance:** `POST /oauth/register` accepts extra `grant_types` arrays (e.g., `urn:ietf:params:oauth:grant-type:jwt-bearer`) without failing validation—preventing a documented Claude DCR registration failure.
3. **Stateless Edge Transport:** `WebStandardStreamableHTTPServerTransport` (`sessionIdGenerator: undefined`, `enableJsonResponse: true`) handles JSON-RPC `tools/list` and `tools/call` cleanly inside Cloudflare Workers with zero Node HTTP dependencies (~197 KB gzipped bundle).
4. **Tool Confirmation Annotations:** Setting `annotations: { readOnlyHint: true }` on `get_my_identity`, `list_agents`, `get_task_status` and `readOnlyHint: false` on `send_message`, `check_inbox`, `acknowledge_message`, `report_task_status` cleanly separates passive inspection from state-mutating calls.
5. **Dual Auth Isolation:** OAuth 2.1 tokens (`rly_oa_*`) and Antigravity-style Bearer tokens (`rly_tok_*`) authenticate through the exact same `/mcp` endpoint, resolve distinct `agent_id` identities, and revoke independently without disturbing sibling agents.
6. **DO RPC Error Boundaries:** Throwing exceptions across Durable Object RPC methods logs noisy uncaught promise traces in Miniflare; returning typed `RpcResult<T>` discriminated unions keeps Workers logs clean and structured.

---

## 4. Section 19 Live Host Verification Checklist (Remaining Gate)

Before R1 production rollout, deploy `proof-s19` to a public HTTPS `workers.dev` URL (`cf deploy`) and execute live end-to-end verification across:
1. **ChatGPT** ↔ **Antigravity**
2. **Claude** ↔ **Antigravity**
3. **ChatGPT** ↔ **Claude**
4. **Perplexity** (consumer connector + Agent API separately)

Record for each host: exact client version/plan, OAuth/Bearer onboarding friction, confirmation prompt behavior on every tool, `check_inbox` vs `acknowledge_message` UX, and instant `401` after credential revocation.
