# Relay — Database & Storage Schema (`DATABASE_SCHEMA.md`)

**Version:** 0.2  
**Date:** 2026-12-05  
**Engine:** Cloudflare D1 (SQLite) + Workspace Coordinator DO SQLite + Cloudflare R2  
**Satisfies:** Section 10, Section 16 (#3, #4, #11, #13), FR-01..FR-18

---

## 1. Storage Split

- **Cloudflare D1 (Primary Relational DB):** All durable entities, tenant boundaries, messages, inbox deliveries, tasks, events, file metadata, approvals, audits, usage counters, health checks, alerts, and incidents.
- **Workspace Coordinator DO (SQLite):** Transient/ephemeral workspace live state (active dashboard WebSocket client IDs, recent event ring buffer for cursor replay, next scheduled alarm timestamp).
- **Cloudflare R2:** Binary file blobs (`workspaces/{workspace_id}/files/{file_id}`) and daily logical DB backup snapshots (`_backups/YYYY-MM-DD/...`). **Zero binary file bytes in D1.**

---

## 2. Entity Relationship Overview

```mermaid
erDiagram
    Users ||--o{ WorkspaceMembers : belongs
    Workspaces ||--o{ WorkspaceMembers : has
    Workspaces ||--o{ Agents : owns
    Agents ||--o{ AgentCredentials : authenticates_with
    Agents }o--|| ConnectionProfiles : uses
    Workspaces ||--o{ Sessions : scopes
    Sessions ||--o{ SessionMembers : includes
    Sessions ||--o{ Messages : orders
    Messages ||--o{ InboxDeliveries : fans_out
    Messages ||--o| Tasks : spawns
    Tasks ||--o{ TaskEvents : records
    Workspaces ||--o{ Files : owns
    Tasks ||--o{ Approvals : gates
    Workspaces ||--o{ AuditEvents : logs
    Workspaces ||--o{ UsageRecords : meters
    Workspaces ||--o{ Alerts : raises
    Alerts ||--o{ Incidents : escalates
```

---

## 3. Physical D1 Tables & Indexes

### Identity & Tenancy
- **`users`**: `user_id PK`, `email UNIQUE`, `display_name`, `password_hash` (PBKDF2/Argon2 or external OAuth sub), `status`, `created_at`, `deleted_at`.
- **`workspaces`**: `workspace_id PK`, `slug UNIQUE`, `name`, `owner_user_id FK`, `quota_profile_json`, `created_at`, `deleted_at`.
- **`workspace_members`**: `(workspace_id, user_id) PK`, `role ('owner' | 'member')`, `invited_by`, `created_at`, `revoked_at`.
- **`platform_operators`**: `user_id PK`, `granted_by`, `created_at` (for audited cross-platform health views).

### Agents, Profiles & Credentials
- **`connection_profiles`**: `profile_id PK`, `host_type`, `transport`, `auth_mode`, `liveness_mode ('on_demand' | 'streaming')`, `stale_threshold_sec`, `capabilities_json`.
- **`agents`**: `agent_id PK`, `workspace_id FK`, `owner_user_id FK`, `profile_id FK`, `host_type`, `display_name`, `execution_mode ('interactive' | 'companion' | 'cloud')`, `status`, `capabilities_json`, `last_seen_at`, `last_heartbeat_at`, `last_inbox_check_at`, `last_ack_at`, `disconnect_count_24h`, `created_at`, `revoked_at`. Index: `(workspace_id, status)`.
- **`agent_credentials`**: `credential_id PK`, `agent_id FK`, `workspace_id FK`, `auth_kind ('oauth' | 'bearer_token')`, `token_hash UNIQUE`, `refresh_token_hash UNIQUE`, `scopes`, `client_id`, `expires_at`, `revoked_at`, `revoked_by`, `created_at`. *(Secrets never stored in plaintext or returned after issuance.)*
- **`oauth_clients`** & **`oauth_codes`**: DCR/CIMD client registrations + short-lived single-use PKCE `code_hash` records.

### Sessions, Messaging & Durable Inbox
- **`sessions`**: `session_id PK`, `workspace_id FK`, `title`, `kind ('direct' | 'group')`, `created_by_user_id`, `status ('ACTIVE' | 'CLOSED' | 'EXPIRED')`, `next_seq INTEGER DEFAULT 1`, `expires_at`, `created_at`, `closed_at`. Index: `(workspace_id, status)`.
- **`session_members`**: `(session_id, agent_id) PK`, `workspace_id`, `role ('owner' | 'participant')`, `joined_at`, `left_at`, `removed_by`. *(Retains membership history via `left_at` instead of hard delete.)*
- **`messages`**: `message_id PK`, `workspace_id`, `session_id`, `seq INTEGER`, `sender_agent_id`, `kind`, `body`, `file_ids_json`, `idempotency_key`, `task_id`, `metadata_json`, `created_at`.
  - Unique index: `(workspace_id, sender_agent_id, idempotency_key) WHERE idempotency_key IS NOT NULL`.
  - Index: `(session_id, seq)`.
- **`inbox_deliveries`**: `delivery_id PK`, `workspace_id`, `message_id FK`, `recipient_agent_id FK`, `delivery_state ('QUEUED' | 'DELIVERED' | 'ACKNOWLEDGED' | 'DEAD_LETTER')`, `attempt_count`, `claim_token`, `lease_expires_at`, `next_attempt_at`, `delivered_at`, `acknowledged_at`, `created_at`.
  - Index: `(workspace_id, recipient_agent_id, delivery_state, created_at)`.

### Tasks, Approvals & Files
- **`tasks`**: `task_id PK`, `workspace_id`, `session_id`, `message_id FK`, `sender_agent_id`, `recipient_agent_id`, `instruction`, `state`, `requires_approval`, `cancel_requested`, `cancel_requested_at`, `deadline_at`, `progress_note`, `result`, `error`, `created_at`, `delivered_at`, `acknowledged_at`, `started_at`, `last_progress_at`, `completed_at`, `updated_at`.
  - Indexes: `(workspace_id, state, updated_at)`, `(recipient_agent_id, state)`.
- **`task_events`**: `event_id PK AUTOINCREMENT`, `task_id FK`, `workspace_id`, `actor_type`, `actor_id`, `from_state`, `to_state`, `note`, `created_at`. Index: `(task_id, event_id)`.
- **`approvals`**: `approval_id PK`, `workspace_id`, `task_id FK`, `requested_by_agent_id`, `decision ('PENDING' | 'APPROVED' | 'REJECTED')`, `decided_by_user_id`, `reason`, `created_at`, `decided_at`.
- **`files`**: `file_id PK`, `workspace_id`, `session_id`, `task_id`, `uploaded_by_agent_id`, `r2_key UNIQUE`, `filename`, `mime_type`, `size_bytes`, `sha256`, `status ('PENDING_UPLOAD' | 'READY' | 'EXPIRED' | 'DELETED')`, `expires_at`, `created_at`, `deleted_at`. Index: `(workspace_id, status, expires_at)`.

### Observability, Quotas, Alerts & Audit
- **`audit_events`**: `audit_id PK AUTOINCREMENT`, `workspace_id`, `actor_type`, `actor_id`, `event_type`, `resource_type`, `resource_id`, `outcome ('allow' | 'deny' | 'error')`, `metadata_json`, `created_at`. Index: `(workspace_id, created_at)`.
- **`usage_records`**: `(bucket_key, workspace_id, metric_name) PK`, `value INTEGER`, `source`, `updated_at` (daily/minute atomic counters + 14-day retention; compacted into **`usage_rollups`** for 90 days).
- **`health_checks`**: `check_id PK AUTOINCREMENT`, `component`, `status ('OK' | 'DEGRADED' | 'DOWN')`, `latency_ms`, `detail_json`, `source`, `checked_at` (14-day retention).
- **`alerts`**: `alert_id PK`, `workspace_id` (nullable for platform alerts), `dedupe_key UNIQUE`, `severity`, `component`, `title`, `impact`, `likely_cause`, `recommended_action`, `user_action_required`, `evidence_ref`, `status ('ACTIVE' | 'RESOLVED')`, `first_detected_at`, `last_observed_at`, `resolved_at`.
- **`incidents`**: `incident_id PK`, `workspace_id`, `alert_id`, `state ('DETECTED' | 'ACKNOWLEDGED' | 'INVESTIGATING' | 'MITIGATING' | 'RESOLVED' | 'CLOSED')`, `affected_components_json`, `acknowledged_by`, `resolution_notes`, `created_at`, `updated_at`, `closed_at`. *(Never auto-deleted during beta.)*

---

## 4. Tenant Isolation & Migrations

- **Mandatory `workspace_id` Scoping:** Every repository query for agents, sessions, messages, deliveries, tasks, files, audits, and workspace alerts includes `WHERE workspace_id = ?` derived exclusively from the verified `AuthContext`—never from unverified request body parameters.
- **Expand/Contract Migrations:** All D1 schema changes are additive (`ALTER TABLE ... ADD COLUMN` with defaults or new tables) before deploying Worker code that writes them; column removals happen only after rollback window expires (ADR-013).
