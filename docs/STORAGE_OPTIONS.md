# Relay Storage Security & Zero-Charge Architecture Options

Relay is engineered to run **strictly inside free-tier limits** with zero surprise storage or egress bills, and can also run with object storage completely disabled (`RELAY_STORAGE_MODE="disabled"`) or shifted to an alternative S3-compatible provider via [`BlobStore`](file:///d:/Relay/src/ports/blob.ts).

---

## 1. Strict Anti-Exploit Storage & Operation Caps (Default R2 Mode)

All enforcement runs **fail-closed in D1 BEFORE invoking Cloudflare R2**, so abusive or replayed requests never generate billable R2 Class A/B operations or excess GB-month storage:

| Control | Hard Limit | Where Enforced |
|---|---|---|
| **Global Storage Cap (All Workspaces)** | **8 GB** (80% of R2's 10 GB/mo free tier) | [`PLATFORM_HARD_STORAGE_CEILINGS`](file:///d:/Relay/src/core/quotas.ts#L22-L31), [`getGlobalStorageTotals`](file:///d:/Relay/src/adapters/d1/store.ts#L2129-L2139) |
| **Env Override Ceiling** | `RELAY_GLOBAL_MAX_STORAGE_BYTES` (can only lower below 8 GB) | [`resolveGlobalMaxStorageBytes`](file:///d:/Relay/src/env.ts#L19-L27) |
| **Per-Workspace Storage Cap** | **50 MB** (counts `PENDING_UPLOAD` + `FAILED` + `READY`) | [`DEFAULT_BETA_QUOTAS`](file:///d:/Relay/src/core/quotas.ts#L33-L47) |
| **Max Single File Size** | **5 MB** (`FixedLengthStream` / bounded reader) | [`enforceAndTrackMutationQuota`](file:///d:/Relay/src/core/quotas.ts#L447-L460), [`R2BlobStore.putStream`](file:///d:/Relay/src/adapters/r2/blob.ts#L33-L69) |
| **Max Active Files / Workspace** | **50 files** | [`enforceAndTrackMutationQuota`](file:///d:/Relay/src/core/quotas.ts#L482-L497) |
| **Daily Upload / Download Caps** | **50 uploads/day**, **200 downloads/day** per workspace | [`checkWorkspaceDownloadBudget`](file:///d:/Relay/src/core/quotas.ts#L280-L303) |
| **Monthly R2 Class A Ops Cap** | **250,000 / mo** (25% of R2 1M/mo free tier) | [`enforceAndTrackStorageOps`](file:///d:/Relay/src/core/quotas.ts#L259-L278) |
| **Monthly R2 Class B Ops Cap** | **2,500,000 / mo** (25% of R2 10M/mo free tier) | [`enforceAndTrackStorageOps`](file:///d:/Relay/src/core/quotas.ts#L259-L278) |
| **Single-Use Upload Lock** | `put_completed = 1` + max **3 PUT attempts** per slot | [`claimFileUploadAttempt`](file:///d:/Relay/src/adapters/d1/store.ts#L2091-L2117), [`handleSignedUpload`](file:///d:/Relay/src/core/files.ts#L219-L245) |
| **Self-Escalation Prevention** | Workspace owners **cannot raise** quotas above platform ceilings (`403`); `parseQuotaProfile` clamps JSON defense-in-depth | [`updateWorkspaceQuotas`](file:///d:/Relay/src/core/workspaces.ts#L168-L180), [`parseQuotaProfile`](file:///d:/Relay/src/core/quotas.ts#L71-L86) |
| **Short Transfer URL TTLs** | **5 min** upload URLs · **2 min** download URLs | [`createFileUploadSession`](file:///d:/Relay/src/core/files.ts#L10-L12) |
| **Active Content Defense** | Blocks `.exe`, `.ps1`, `.sh`, `.html`, `.svg`, `.js`, etc.; serves downloads with `Content-Security-Policy: sandbox`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` | [`BLOCKED_FILE_EXTENSIONS`](file:///d:/Relay/src/core/files.ts#L32-L59), [`api.ts`](file:///d:/Relay/src/routes/api.ts#L816-L838) |
| **Auto-Purge Cron (`*/2 * * * *`)** | Deletes expired `READY` objects & >1h orphaned `PENDING_UPLOAD`/`FAILED` slots automatically | [`runScheduledMaintenance`](file:///d:/Relay/src/core/reliability.ts#L131-L150) |

---

## 2. Deployment & Storage Alternatives (Zero Unexpected Billing)

Because Cloudflare may require enabling R2 in the dashboard (and payment verification even for the 10 GB free tier), Relay supports four clean options:

### Option A — Deploy Immediately with Storage Disabled (100% Free, Zero Card Required)
Relay's core coordination layer (OAuth 2.1, `/mcp`, direct/group sessions, durable inbox/ack, 12-state task orchestration, approvals, DO alarms & WebSockets, Operational Control Centre UI, companion CLI) uses **only Workers + D1 + Durable Objects** and requires **zero R2 bucket**.

In [`cloudflare.config.ts`](file:///d:/Relay/cloudflare.config.ts):
1. Remove or comment out the `RELAY_FILES` binding.
2. Add `RELAY_STORAGE_MODE: bindings.text("disabled")` under `worker.env`.
3. Run `npm run deploy`.

Behavior in disabled mode:
- `GET /health/ready` reports `checks.object_storage.status = "disabled"` and HTTP **`200 ready`**.
- `scheduled()` cron runs D1/DO reconciliation normally and skips R2 purge (`filesPurged: 0`).
- File upload/download MCP tools (`create_file_upload`, `complete_file_upload`, `create_file_download`) and `/api/v1/files/transfer/*` cleanly return **`503 STORAGE_UNAVAILABLE`**.

### Option B — Cloudflare R2 with Hard 8 GB Safety Ceiling (Default)
1. Enable R2 once in **Cloudflare Dashboard -> R2 Object Storage**.
2. Create the bucket: `npx cf r2 bucket create relay-files` (or via dashboard).
3. Keep [`cloudflare.config.ts`](file:///d:/Relay/cloudflare.config.ts) as-is (optional: set `RELAY_GLOBAL_MAX_STORAGE_BYTES: bindings.text("1073741824")` for a 1 GB ceiling).
4. Quota enforcement guarantees Relay stops accepting uploads at **8 GB** and **250k Class A / 2.5M Class B ops**, staying comfortably inside R2's free monthly allowance.

### Option C — Backblaze B2 (10 GB Free, Zero Credit Card Required, S3-Compatible)
If you want free object storage without activating Cloudflare R2, [`BlobStore`](file:///d:/Relay/src/ports/blob.ts) is already abstracted behind a 4-method hexagonal port (`putStream`, `head`, `getStream`, `delete`).
- Backblaze B2 provides **10 GB free storage + 1 GB/day free egress** with **no credit card required**.
- Because B2 exposes an S3-compatible endpoint, an adapter (`S3PresignedBlobStore` using SigV4 `fetch()` or `aws4fetch` with Cloudflare Secrets `B2_KEY_ID` / `B2_APP_KEY` / `B2_ENDPOINT`) can drop directly into `src/adapters/s3/blob.ts`, OR mint direct presigned client-to-B2 PUT/GET URLs so binary bytes don't even traverse Worker CPU/memory!

### Option D — Supabase Storage / BYO-Storage
- **Supabase Storage:** 1 GB free tier (no card) via REST + signed upload/download URLs behind the same [`BlobStore`](file:///d:/Relay/src/ports/blob.ts) interface.
- **Text/Artifact Pass-Through (No Blob Server):** For code diffs, logs, and small reports, agents can pass URLs (GitHub Gists/Releases, Drive links) inside MCP `send_message` / `send_command` payloads with `RELAY_STORAGE_MODE="disabled"`.
