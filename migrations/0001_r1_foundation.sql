-- Relay R1: Communication Foundation Schema (Cloudflare D1 / SQLite)

CREATE TABLE IF NOT EXISTS users (
  user_id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  created_at INTEGER NOT NULL,
  deleted_at INTEGER
);

CREATE TABLE IF NOT EXISTS user_sessions (
  session_token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id);

CREATE TABLE IF NOT EXISTS password_resets (
  reset_token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS workspaces (
  workspace_id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  owner_user_id TEXT NOT NULL REFERENCES users(user_id),
  quota_profile_json TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL,
  deleted_at INTEGER
);

CREATE TABLE IF NOT EXISTS workspace_members (
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('owner', 'member')),
  invited_by TEXT,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER,
  PRIMARY KEY (workspace_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_ws_members_user ON workspace_members(user_id, revoked_at);

CREATE TABLE IF NOT EXISTS connection_profiles (
  profile_id TEXT PRIMARY KEY,
  host_type TEXT NOT NULL,
  display_name TEXT NOT NULL,
  transport TEXT NOT NULL,
  auth_mode TEXT NOT NULL,
  liveness_mode TEXT NOT NULL CHECK (liveness_mode IN ('on_demand', 'streaming')),
  stale_threshold_sec INTEGER NOT NULL,
  capabilities_json TEXT NOT NULL,
  setup_notes TEXT NOT NULL
);

INSERT OR IGNORE INTO connection_profiles (
  profile_id, host_type, display_name, transport, auth_mode, liveness_mode, stale_threshold_sec, capabilities_json, setup_notes
) VALUES
  ('prof_antigravity', 'antigravity', 'Google Antigravity', 'streamable_http', 'bearer_token', 'on_demand', 0, '["messaging","inbox","tasks","files"]', 'Configure serverUrl and Authorization Bearer header in mcp_config.json.'),
  ('prof_chatgpt', 'chatgpt', 'ChatGPT', 'streamable_http', 'oauth21', 'on_demand', 0, '["messaging","inbox","tasks"]', 'Connect as Custom Remote MCP App using OAuth 2.1.'),
  ('prof_claude', 'claude', 'Claude', 'streamable_http', 'oauth21', 'on_demand', 0, '["messaging","inbox","tasks"]', 'Add as Custom Connector using Streamable HTTP + OAuth 2.1.'),
  ('prof_perplexity', 'perplexity', 'Perplexity', 'streamable_http', 'oauth21', 'on_demand', 0, '["messaging","inbox","tasks"]', 'Connect via Custom Remote Connector (Streamable HTTP + OAuth 2.1).'),
  ('prof_vscode', 'vscode', 'VS Code / Copilot', 'streamable_http', 'oauth21_or_bearer', 'on_demand', 0, '["messaging","inbox","tasks"]', 'Configure in .vscode/mcp.json with type: http.'),
  ('prof_custom', 'custom', 'Custom / Companion Agent', 'streamable_http', 'bearer_token', 'streaming', 90, '["messaging","inbox","tasks","heartbeat"]', 'Use scoped Bearer token and optional 30s heartbeat calls.');

CREATE TABLE IF NOT EXISTS agents (
  agent_id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES users(user_id),
  profile_id TEXT NOT NULL REFERENCES connection_profiles(profile_id),
  host_type TEXT NOT NULL,
  display_name TEXT NOT NULL,
  execution_mode TEXT NOT NULL DEFAULT 'interactive' CHECK (execution_mode IN ('interactive', 'companion', 'cloud')),
  status TEXT NOT NULL CHECK (status IN ('REGISTERED', 'CONNECTING', 'AVAILABLE', 'BUSY', 'OFFLINE', 'STALE', 'DISCONNECTED')),
  capabilities_json TEXT NOT NULL DEFAULT '[]',
  last_seen_at INTEGER,
  last_heartbeat_at INTEGER,
  last_inbox_check_at INTEGER,
  last_ack_at INTEGER,
  disconnect_count_24h INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_agents_ws ON agents(workspace_id, status, revoked_at);

CREATE TABLE IF NOT EXISTS agent_credentials (
  credential_id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
  auth_kind TEXT NOT NULL CHECK (auth_kind IN ('oauth', 'bearer_token')),
  token_hash TEXT NOT NULL UNIQUE,
  refresh_token_hash TEXT UNIQUE,
  scopes TEXT NOT NULL,
  client_id TEXT,
  expires_at INTEGER,
  revoked_at INTEGER,
  revoked_by TEXT,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_creds_ws_agent ON agent_credentials(workspace_id, agent_id, revoked_at);

CREATE TABLE IF NOT EXISTS oauth_clients (
  client_id TEXT PRIMARY KEY,
  client_name TEXT,
  redirect_uris TEXT NOT NULL,
  grant_types TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_codes (
  code_hash TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(user_id),
  agent_id TEXT NOT NULL REFERENCES agents(agent_id),
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id),
  scopes TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);

CREATE TABLE IF NOT EXISTS sessions (
  session_id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('direct', 'group')),
  created_by_type TEXT NOT NULL CHECK (created_by_type IN ('user', 'agent')),
  created_by_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'CLOSED', 'EXPIRED')),
  next_seq INTEGER NOT NULL DEFAULT 1,
  expires_at INTEGER,
  created_at INTEGER NOT NULL,
  closed_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_sessions_ws ON sessions(workspace_id, status, created_at);

CREATE TABLE IF NOT EXISTS session_members (
  session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
  agent_id TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('owner', 'participant')),
  joined_at INTEGER NOT NULL,
  left_at INTEGER,
  removed_by TEXT,
  PRIMARY KEY (session_id, agent_id)
);

CREATE INDEX IF NOT EXISTS idx_session_members_agent ON session_members(workspace_id, agent_id, left_at);

CREATE TABLE IF NOT EXISTS messages (
  message_id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
  session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  sender_type TEXT NOT NULL CHECK (sender_type IN ('agent', 'user_via_agent', 'system')),
  sender_agent_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('message', 'command', 'system_notice')),
  body TEXT NOT NULL,
  body_hash TEXT NOT NULL,
  file_ids_json TEXT NOT NULL DEFAULT '[]',
  idempotency_key TEXT,
  task_id TEXT,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_idem
  ON messages(workspace_id, sender_agent_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_session_seq
  ON messages(session_id, seq);

CREATE TABLE IF NOT EXISTS inbox_deliveries (
  delivery_id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
  session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
  message_id TEXT NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
  recipient_agent_id TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
  delivery_state TEXT NOT NULL CHECK (delivery_state IN ('QUEUED', 'DELIVERED', 'ACKNOWLEDGED', 'DEAD_LETTER')),
  attempt_count INTEGER NOT NULL DEFAULT 0,
  claim_token TEXT,
  lease_expires_at INTEGER,
  next_attempt_at INTEGER NOT NULL,
  delivered_at INTEGER,
  acknowledged_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_deliveries_inbox
  ON inbox_deliveries(workspace_id, recipient_agent_id, delivery_state, created_at);

CREATE TABLE IF NOT EXISTS audit_events (
  audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
  workspace_id TEXT,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'agent', 'system')),
  actor_id TEXT,
  event_type TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT,
  outcome TEXT NOT NULL CHECK (outcome IN ('allow', 'deny', 'error')),
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_ws_time ON audit_events(workspace_id, created_at);
