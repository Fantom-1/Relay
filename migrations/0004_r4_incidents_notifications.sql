-- Relay R4: Operational Control Centre, Incident Lifecycle & Notifications

ALTER TABLE workspaces ADD COLUMN notification_config_json TEXT NOT NULL DEFAULT '{}';

CREATE TABLE IF NOT EXISTS incidents (
  incident_id TEXT PRIMARY KEY,
  workspace_id TEXT,
  alert_id TEXT REFERENCES alerts(alert_id) ON DELETE SET NULL,
  dedupe_key TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('INFO', 'WARNING', 'ERROR', 'CRITICAL')),
  state TEXT NOT NULL CHECK (state IN ('DETECTED', 'ACKNOWLEDGED', 'INVESTIGATING', 'MITIGATING', 'RESOLVED', 'CLOSED')),
  affected_components_json TEXT NOT NULL DEFAULT '[]',
  acknowledged_by TEXT,
  acknowledged_at INTEGER,
  resolution_notes TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  resolved_at INTEGER,
  closed_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_incidents_ws_state ON incidents(workspace_id, state, updated_at);
CREATE INDEX IF NOT EXISTS idx_incidents_dedupe ON incidents(dedupe_key, state);

CREATE TABLE IF NOT EXISTS incident_events (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
  workspace_id TEXT,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'system')),
  actor_id TEXT,
  from_state TEXT,
  to_state TEXT NOT NULL,
  note TEXT,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incident_events_inc ON incident_events(incident_id, event_id);

CREATE TABLE IF NOT EXISTS notifications (
  notification_id TEXT PRIMARY KEY,
  workspace_id TEXT,
  incident_id TEXT REFERENCES incidents(incident_id) ON DELETE SET NULL,
  alert_id TEXT REFERENCES alerts(alert_id) ON DELETE SET NULL,
  channel TEXT NOT NULL CHECK (channel IN ('dashboard', 'webhook')),
  severity TEXT NOT NULL CHECK (severity IN ('INFO', 'WARNING', 'ERROR', 'CRITICAL')),
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'DELIVERED', 'FAILED', 'READ')),
  error_message TEXT,
  created_at INTEGER NOT NULL,
  read_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_notifications_ws_created ON notifications(workspace_id, created_at DESC);
