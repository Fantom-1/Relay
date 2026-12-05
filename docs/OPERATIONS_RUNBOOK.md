# Relay — Operations, Backup, Restore & Rollback Runbook (`OPERATIONS_RUNBOOK.md`)

**Version:** 0.4  
**Date:** 2026-12-05  
**Satisfies:** R4 Public Beta Readiness, Section 16 (#13), Section 17, `SECURITY_MODEL.md`

---

## 1. Production Provisioning & Deployment

1. **Authenticate with Cloudflare:**
   ```powershell
   npx cf auth login
   ```
2. **Create Durable Bindings (first deploy only):**
   ```powershell
   npx cf d1 create relay-db
   npx cf r2 bucket create relay-files
   ```
   Verify `database_id` in `cloudflare.config.ts` matches your provisioned D1 database.
3. **Configure Signing Secret (recommended for multi-key rotation):**
   ```powershell
   npx wrangler secret put RELAY_SIGNING_SECRET
   ```
   *(If unset, Relay generates and persists an HMAC signing key in `system_state` inside D1 on first signed upload/download.)*
4. **Apply D1 Migrations (Additive Expand-Contract):**
   ```powershell
   npx cf d1 migrations apply relay-db
   ```
   Applies `0001_r1_foundation.sql` through `0004_r4_incidents_notifications.sql` idempotently.
5. **Typecheck, Build, Test & Deploy:**
   ```powershell
   npm run typecheck
   npm test
   npm run build
   npm run deploy
   ```
6. **Verify Live Readiness:**
   ```powershell
   curl -fsS https://<your-worker-url>/health/live
   curl -fsS https://<your-worker-url>/health/ready
   ```

---

## 2. Backup, Snapshot & Restore Procedure

### Cloudflare D1 Relational Backup
- **Daily / Pre-Release Logical Export:**
  ```powershell
  npx cf d1 export relay-db --remote --output "./backups/relay-db-$(Get-Date -Format yyyyMMdd-HHmmss).sql"
  ```
- **Restore from Logical Snapshot:**
  ```powershell
  npx cf d1 execute relay-db --remote --file "./backups/relay-db-<timestamp>.sql"
  ```
  *(Always test restore against a staging D1 database first before overwriting production.)*

### Workspace Sanitized Diagnostics Export (Operator Self-Service)
- In **Control Centre → Audit & Settings**, click **Export Diagnostics JSON** (`GET /api/v1/workspaces/:workspaceId/diagnostics`).
- Output includes health checks, monitoring freshness, agent liveness timestamps, task/delivery state breakdowns, usage/quotas, alerts, incidents, and audit events—automatically excluding tokens, password hashes, and private message bodies.

### R2 File Retention
- All uploaded file blobs live in the private `relay-files` bucket and expire automatically per workspace retention policy (default 7 days, max 30 days) via the 2-minute `scheduled()` Cron purge.

---

## 3. Safe Rollback Procedure

1. **Code Rollback (Zero-Downtime Worker Revision):**
   ```powershell
   npx wrangler rollback
   ```
   *(All R1–R4 schema migrations follow expand-contract additive rules—previous Worker releases continue running safely against newer additive D1 tables/columns.)*
2. **Database Schema Rollback Rule:**
   Never run destructive `DROP TABLE` / `DROP COLUMN` in production during rollback; roll back application code first, keep additive columns intact, and reconcile pending work via `POST /api/v1/ops/maintenance`.

---

## 4. Incident Triage & Recovery Playbook

| Scenario | Signal / Alert | Safe Operator Action |
|---|---|---|
| **Monitoring Staleness (`monitoring_staleness:global`)** | `/health/ready` returns `503` (`monitoring_pipeline: stale`); Control Centre shows red `STALE` banner | Click **Run Diagnostics** (`POST /api/v1/ops/diagnostics`) or run `POST /api/v1/ops/maintenance`, verify Cron trigger `*/2 * * * *` in Cloudflare dashboard, then acknowledge/resolve incident with resolution note. |
| **Dead-Letter Deliveries (`DEAD_LETTER`)** | `delivery_dead_letter:<ws>` incident `DETECTED`; delivery stopped after 5 unacked attempts | Inspect recipient agent health (`last_seen_at`, `last_inbox_check_at`). Once recipient is healthy, use **Message Delivery → Retry Delivery** (`POST .../deliveries/:id/retry`). |
| **Stale / Uncertain Task (`UNKNOWN`)** | `task_unknown:<ws>` alert; task stopped reporting progress or timed out while active | **Never auto-rerun.** Send a read-only **Probe** (`POST .../tasks/:id/status-probe`), check external side effects, then either mark `CANCELLED`/`FAILED`/`COMPLETED` manually or confirm duplicate risk explicitly before cloning. |
| **Quota Exhaustion (`QUOTA_EXCEEDED`)** | Workspace alert hits `100%` (`CRITICAL`); new mutations return `429` | In-flight task completions, inbox acks, downloads, `/health/*`, and credential revocation stay active. Clean expired files or update owner quota limits (`PATCH .../quotas`). |
| **Compromised Agent Credential** | Unexpected tool calls in **Audit & Settings** | Immediately click **Revoke** on the credential (`POST .../credentials/:id/revoke`). Takes effect immediately on next request (`401`). |

---

## 5. Live Multi-Host Verification Protocol (Pre-Beta Sign-Off)

After deploying to public HTTPS (`https://<relay-domain>`), verify end-to-end across independent AI applications:
1. **ChatGPT + Antigravity:** Register workspace, connect ChatGPT via OAuth 2.1 (`https://<relay-domain>/mcp`) and Antigravity via scoped Bearer token, create group session, exchange `send_command` + `check_inbox` + `acknowledge_message` + progress + R2 file attachment + confirmed `COMPLETED`.
2. **Claude + Antigravity:** Connect Claude via OAuth 2.1 PKCE/DCR, verify tool confirmation prompts (`readOnlyHint`), complete message/task round-trip, and confirm instant `401` after revoking Claude's credential without disrupting Antigravity.
3. **Perplexity:** Verify OAuth 2.1 callback / Bearer connector onboarding separately for consumer connector and Agent API per `INTEGRATION_MATRIX.md`, documenting any host quirks observed.
