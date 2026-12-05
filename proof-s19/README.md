# Relay — Section 19 Provider Compatibility Proof (`proof-s19`)

Disposable, isolated MCP Streamable HTTP + OAuth 2.1 compatibility proof built to validate Section 19 of `RELAY_CODING_AGENT_HANDOVER_v0.2.md` before full implementation.

## What this verifies

- **Single remote Streamable HTTP endpoint:** `/mcp`
- **Dual authentication on `/mcp`:**
  - **OAuth 2.1 + PKCE (`S256`)** with RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`), RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server`), RFC 7591 Dynamic Client Registration (`/oauth/register`), and Client ID Metadata Documents (CIMD) for **ChatGPT**, **Claude**, and **Perplexity**.
  - **Individually scoped, revocable Bearer tokens (`rly_tok_...`)** for **Google Antigravity** (`mcp_config.json`) and custom/CLI clients.
- **Canonical 7-tool MCP surface:**
  - `get_my_identity` (read-only)
  - `list_agents` (read-only)
  - `send_message` (persists `QUEUED` command/message with optional `idempotency_key`; warns if recipient is offline)
  - `check_inbox` (transitions `QUEUED -> DELIVERED`; does **not** auto-acknowledge)
  - `acknowledge_message` (transitions `DELIVERED -> ACKNOWLEDGED`)
  - `report_task_status` (enforces `ACKNOWLEDGED -> RUNNING -> COMPLETED/FAILED/REJECTED/CANCELLED/UNKNOWN`)
  - `get_task_status` (read-only; sender/recipient authorized only; full event timeline)
- **Control & verification console (`/` + `/health` + `/admin/*`):**
  - Register Bearer-token agents, toggle agent status (`OFFLINE` / `AVAILABLE`), revoke individual credentials without affecting other agents, inspect tasks/audit logs.

## Commands

```powershell
cd d:\Relay\proof-s19
npm run typecheck
npm test
npm run dev       # Local Workers dev server (cf dev)
```

## Public deployment for live host testing

1. Sign in to Cloudflare CLI (`npx cf auth login`) or set `CLOUDFLARE_API_TOKEN`, then deploy:
   ```powershell
   npx cf deploy
   ```
   *(Or for a 60-minute unauthenticated temporary preview URL: `npx cf deploy --temporary-account`.)*
2. Optional admin protection on `/` and `/oauth/authorize`:
   Set `RELAY_ADMIN_SECRET` via `npx wrangler secret put RELAY_ADMIN_SECRET --name relay-proof-s19`.

## Host Setup & Section 19 Checklist

1. **Google Antigravity:**
   - Open `https://<your-worker-url>/`, register `agent_antigravity_01` (`antigravity`), copy the generated `mcp_config.json` snippet into `~/.gemini/config/mcp_config.json` (or `<workspace>/.agents/mcp_config.json`).
2. **ChatGPT & Claude:**
   - Add Custom Remote Connector pointing to `https://<your-worker-url>/mcp` with OAuth authentication and complete the `/oauth/authorize` consent prompt to bind `agent_chatgpt_01` / `agent_claude_01`.
3. **Perplexity (after ChatGPT, Claude, Antigravity):**
   - Test consumer connector (`https://<your-worker-url>/mcp`, Streamable HTTP + OAuth) and Agent API separately.
4. **Verify for each host:**
   - Remote connection to `/mcp`
   - Independent authentication & `get_my_identity`
   - Tool discovery (`tools/list`) & host confirmation prompts (read-only vs write tools)
   - `send_message` → `check_inbox` (`DELIVERED`) → verify retrieved-but-unacknowledged state → `acknowledge_message` → `report_task_status` (`RUNNING` → `COMPLETED`) → `get_task_status`
   - Offline recipient warning (`Mark OFFLINE` in UI → `send_message` → reconnect → `check_inbox`)
   - Individual credential revocation (`Revoke` in UI → `401` on revoked agent, `200` on other agents)
