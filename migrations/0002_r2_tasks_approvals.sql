-- Relay R2: Collaboration Sessions, 12-State Tasks, Task Events & Human Approvals

CREATE TABLE IF NOT EXISTS tasks (
  task_id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
  session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
  message_id TEXT REFERENCES messages(message_id) ON DELETE SET NULL,
  sender_agent_id TEXT NOT NULL REFERENCES agents(agent_id),
  recipient_agent_id TEXT NOT NULL REFERENCES agents(agent_id),
  instruction TEXT NOT NULL,
  instruction_hash TEXT NOT NULL,
  state TEXT NOT NULL CHECK (
    state IN (
      'CREATED', 'VALIDATED', 'QUEUED', 'DELIVERED', 'ACKNOWLEDGED',
      'RUNNING', 'COMPLETED', 'FAILED', 'REJECTED', 'CANCELLED', 'TIMED_OUT', 'UNKNOWN'
    )
  ),
  requires_approval INTEGER NOT NULL DEFAULT 0,
  approval_status TEXT NOT NULL DEFAULT 'NONE' CHECK (approval_status IN ('NONE', 'PENDING', 'APPROVED', 'REJECTED')),
  cancel_requested INTEGER NOT NULL DEFAULT 0,
  cancel_requested_at INTEGER,
  cancel_requested_by TEXT,
  delivery_deadline_at INTEGER NOT NULL,
  deadline_at INTEGER NOT NULL,
  progress_staleness_ms INTEGER NOT NULL,
  progress_note TEXT,
  result TEXT,
  error TEXT,
  idempotency_key TEXT,
  parent_task_id TEXT,
  created_at INTEGER NOT NULL,
  delivered_at INTEGER,
  acknowledged_at INTEGER,
  started_at INTEGER,
  last_progress_at INTEGER,
  completed_at INTEGER,
  updated_at INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_idem
  ON tasks(workspace_id, sender_agent_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_tasks_ws_state ON tasks(workspace_id, state, updated_at);
CREATE INDEX IF NOT EXISTS idx_tasks_recip_state ON tasks(recipient_agent_id, state, updated_at);
CREATE INDEX IF NOT EXISTS idx_tasks_message ON tasks(message_id);

CREATE TABLE IF NOT EXISTS task_events (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'agent', 'system')),
  actor_id TEXT,
  from_state TEXT,
  to_state TEXT NOT NULL,
  note TEXT,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_task_events_task ON task_events(task_id, event_id);

CREATE TABLE IF NOT EXISTS approvals (
  approval_id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL REFERENCES workspaces(workspace_id) ON DELETE CASCADE,
  task_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
  requested_by_agent_id TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('PENDING', 'APPROVED', 'REJECTED')),
  decided_by_user_id TEXT,
  reason TEXT,
  created_at INTEGER NOT NULL,
  decided_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_approvals_ws_decision ON approvals(workspace_id, decision, created_at);
CREATE INDEX IF NOT EXISTS idx_approvals_task ON approvals(task_id);
