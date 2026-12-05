-- Relay R3: Files (R2 Metadata), Usage Accounting, Quotas, Health Checks & Alerts

ALTER TABLE tasks ADD COLUMN file_ids_json TEXT NOT NULL DEFAULT '[]';

CREATE TABLE IF NOT EXISTS files (
  file_id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
  session_id TEXT REFERENCES sessions(session_id) ON DELETE SET NULL,
  task_id TEXT REFERENCES tasks(task_id) ON DELETE SET NULL,
  uploaded_by_agent_id TEXT NOT NULL,
  r2_key TEXT NOT NULL UNIQUE,
  filename TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  expected_sha256 TEXT,
  actual_sha256 TEXT,
  status TEXT NOT NULL CHECK (status IN ('PENDING_UPLOAD', 'READY', 'EXPIRED', 'DELETED', 'FAILED')),
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  completed_at INTEGER,
  deleted_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_files_ws_status ON files(workspace_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_files_session ON files(session_id);
CREATE INDEX IF NOT EXISTS idx_files_task ON files(task_id);

CREATE TABLE IF NOT EXISTS usage_records (
  bucket_key TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  metric_name TEXT NOT NULL,
  value INTEGER NOT NULL DEFAULT 0,
  source TEXT NOT NULL DEFAULT 'measured' CHECK (source IN ('measured', 'provider_reported', 'estimated', 'unavailable')),
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (bucket_key, workspace_id, metric_name)
);

CREATE INDEX IF NOT EXISTS idx_usage_ws_metric ON usage_records(workspace_id, metric_name, bucket_key);

CREATE TABLE IF NOT EXISTS usage_rollups (
  day_key TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  metric_name TEXT NOT NULL,
  value INTEGER NOT NULL,
  source TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (day_key, workspace_id, metric_name)
);

CREATE TABLE IF NOT EXISTS health_checks (
  check_id INTEGER PRIMARY KEY AUTOINCREMENT,
  component TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('OK', 'DEGRADED', 'DOWN')),
  latency_ms INTEGER NOT NULL,
  detail_json TEXT NOT NULL DEFAULT '{}',
  source TEXT NOT NULL DEFAULT 'measured',
  checked_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_health_component_time ON health_checks(component, checked_at);

CREATE TABLE IF NOT EXISTS alerts (
  alert_id TEXT PRIMARY KEY,
  workspace_id TEXT,
  dedupe_key TEXT NOT NULL UNIQUE,
  severity TEXT NOT NULL CHECK (severity IN ('INFO', 'WARNING', 'ERROR', 'CRITICAL')),
  component TEXT NOT NULL,
  title TEXT NOT NULL,
  impact TEXT NOT NULL,
  likely_cause TEXT NOT NULL,
  recommended_action TEXT NOT NULL,
  user_action_required INTEGER NOT NULL DEFAULT 0,
  evidence_ref TEXT,
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'RESOLVED')),
  first_detected_at INTEGER NOT NULL,
  last_observed_at INTEGER NOT NULL,
  resolved_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_alerts_ws_status ON alerts(workspace_id, status, last_observed_at);

CREATE TABLE IF NOT EXISTS system_state (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
