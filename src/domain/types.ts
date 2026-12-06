export const AGENT_HOST_TYPES = [
  "chatgpt",
  "claude",
  "antigravity",
  "perplexity",
  "vscode",
  "codex",
  "cursor",
  "gemini_cli",
  "companion",
  "custom",
] as const;

export type AgentHost = (typeof AGENT_HOST_TYPES)[number];

export type AgentStatus =
  | "REGISTERED"
  | "CONNECTING"
  | "AVAILABLE"
  | "BUSY"
  | "OFFLINE"
  | "STALE"
  | "DISCONNECTED";

export type DeliveryState = "QUEUED" | "DELIVERED" | "ACKNOWLEDGED" | "DEAD_LETTER";

export type WorkspaceRole = "owner" | "member";

export type ErrorCode =
  | "UNAUTHORIZED"
  | "CREDENTIAL_REVOKED"
  | "FORBIDDEN_WORKSPACE"
  | "FORBIDDEN_SESSION"
  | "FORBIDDEN_ROLE"
  | "NOT_FOUND"
  | "VALIDATION_ERROR"
  | "CONFLICT"
  | "IDEMPOTENCY_CONFLICT"
  | "INVALID_STATE_TRANSITION"
  | "SESSION_EXPIRED"
  | "QUOTA_EXCEEDED"
  | "RATE_LIMITED"
  | "STORAGE_UNAVAILABLE";

export class RelayError extends Error {
  constructor(
    public readonly code: ErrorCode,
    message: string,
    public readonly statusCode: number = 400,
    public readonly retryable: boolean = false,
    public readonly retryAfterSec?: number,
    public readonly resetsAt?: string,
  ) {
    super(message);
    this.name = "RelayError";
  }
}

export type UserRecord = {
  user_id: string;
  email: string;
  display_name: string;
  password_hash: string;
  status: string;
  created_at: number;
  deleted_at: number | null;
};

export type PublicUser = Omit<UserRecord, "password_hash">;

export type WorkspaceRecord = {
  workspace_id: string;
  slug: string;
  name: string;
  owner_user_id: string;
  quota_profile_json: string;
  notification_config_json?: string;
  policy_json?: string;
  created_at: number;
  deleted_at: number | null;
};

export type WorkspaceWithRole = WorkspaceRecord & {
  role: WorkspaceRole;
};

export type WorkspaceMemberRecord = {
  workspace_id: string;
  user_id: string;
  email: string;
  display_name: string;
  role: WorkspaceRole;
  invited_by: string | null;
  created_at: number;
  revoked_at: number | null;
};

export type ConnectionProfileRecord = {
  profile_id: string;
  host_type: AgentHost;
  display_name: string;
  transport: string;
  auth_mode: string;
  liveness_mode: "on_demand" | "streaming";
  stale_threshold_sec: number;
  capabilities_json: string;
  setup_notes: string;
};

export type AgentRecord = {
  agent_id: string;
  workspace_id: string;
  owner_user_id: string;
  profile_id: string;
  host_type: AgentHost;
  display_name: string;
  execution_mode: "interactive" | "companion" | "cloud";
  status: AgentStatus;
  capabilities_json: string;
  last_seen_at: number | null;
  last_heartbeat_at: number | null;
  last_inbox_check_at: number | null;
  last_ack_at: number | null;
  disconnect_count_24h: number;
  created_at: number;
  revoked_at: number | null;
};

export type AgentCredentialRecord = {
  credential_id: string;
  agent_id: string;
  workspace_id: string;
  auth_kind: "oauth" | "bearer_token";
  scopes: string;
  client_id: string | null;
  expires_at: number | null;
  revoked_at: number | null;
  revoked_by: string | null;
  created_at: number;
};

export type AgentAuthContext = {
  credential_id: string;
  agent_id: string;
  workspace_id: string;
  owner_user_id: string;
  host_type: AgentHost;
  display_name: string;
  auth_kind: "oauth" | "bearer_token";
  scopes: string[];
};

export type HumanAuthContext = {
  user_id: string;
  email: string;
  display_name: string;
  session_token_hash: string;
};

export type SessionRecord = {
  session_id: string;
  workspace_id: string;
  title: string;
  kind: "direct" | "group";
  created_by_type: "user" | "agent";
  created_by_id: string;
  status: "ACTIVE" | "CLOSED" | "EXPIRED";
  next_seq: number;
  expires_at: number | null;
  created_at: number;
  closed_at: number | null;
};

export type SessionMemberRecord = {
  session_id: string;
  agent_id: string;
  workspace_id: string;
  role: "owner" | "participant";
  joined_at: number;
  left_at: number | null;
  removed_by: string | null;
};

export type MessageRecord = {
  message_id: string;
  workspace_id: string;
  session_id: string;
  seq: number;
  sender_type: "agent" | "user_via_agent" | "system";
  sender_agent_id: string;
  kind: "message" | "command" | "system_notice";
  body: string;
  body_hash: string;
  file_ids_json: string;
  idempotency_key: string | null;
  task_id: string | null;
  metadata_json: string;
  created_at: number;
};

export type InboxItemRecord = {
  delivery_id: string;
  workspace_id: string;
  session_id: string;
  message_id: string;
  seq: number;
  sender_agent_id: string;
  recipient_agent_id: string;
  kind: "message" | "command" | "system_notice";
  body: string;
  file_ids_json: string;
  task_id: string | null;
  metadata_json: string;
  delivery_state: DeliveryState;
  attempt_count: number;
  claim_token: string | null;
  lease_expires_at: number | null;
  delivered_at: number | null;
  acknowledged_at: number | null;
  created_at: number;
};

export type TaskState =
  | "CREATED"
  | "VALIDATED"
  | "QUEUED"
  | "DELIVERED"
  | "ACKNOWLEDGED"
  | "RUNNING"
  | "COMPLETED"
  | "FAILED"
  | "REJECTED"
  | "CANCELLED"
  | "TIMED_OUT"
  | "UNKNOWN";

export type ApprovalDecision = "PENDING" | "APPROVED" | "REJECTED";

export type TaskRecord = {
  task_id: string;
  workspace_id: string;
  session_id: string;
  message_id: string | null;
  sender_agent_id: string;
  recipient_agent_id: string;
  instruction: string;
  instruction_hash: string;
  file_ids_json: string;
  state: TaskState;
  requires_approval: number;
  approval_status: "NONE" | ApprovalDecision;
  cancel_requested: number;
  cancel_requested_at: number | null;
  cancel_requested_by: string | null;
  delivery_deadline_at: number;
  deadline_at: number;
  progress_staleness_ms: number;
  progress_note: string | null;
  result: string | null;
  error: string | null;
  idempotency_key: string | null;
  parent_task_id: string | null;
  created_at: number;
  delivered_at: number | null;
  acknowledged_at: number | null;
  started_at: number | null;
  last_progress_at: number | null;
  completed_at: number | null;
  updated_at: number;
};

export type TaskEventRecord = {
  event_id: number;
  task_id: string;
  workspace_id: string;
  actor_type: "user" | "agent" | "system";
  actor_id: string | null;
  from_state: string | null;
  to_state: string;
  note: string | null;
  created_at: number;
};

export type ApprovalRecord = {
  approval_id: string;
  workspace_id: string;
  task_id: string;
  requested_by_agent_id: string;
  decision: ApprovalDecision;
  decided_by_user_id: string | null;
  reason: string | null;
  created_at: number;
  decided_at: number | null;
};

export type FileStatus = "PENDING_UPLOAD" | "READY" | "EXPIRED" | "DELETED" | "FAILED";

export type FileRecord = {
  file_id: string;
  workspace_id: string;
  session_id: string | null;
  task_id: string | null;
  uploaded_by_agent_id: string;
  r2_key: string;
  filename: string;
  mime_type: string;
  size_bytes: number;
  expected_sha256: string | null;
  actual_sha256: string | null;
  status: FileStatus;
  upload_attempts?: number;
  put_completed?: number;
  expires_at: number;
  created_at: number;
  completed_at: number | null;
  deleted_at: number | null;
};

export type SignalSource = "measured" | "provider_reported" | "estimated" | "unavailable";

export type AlertSeverity = "INFO" | "WARNING" | "ERROR" | "CRITICAL";

export type AlertRecord = {
  alert_id: string;
  workspace_id: string | null;
  dedupe_key: string;
  severity: AlertSeverity;
  component: string;
  title: string;
  impact: string;
  likely_cause: string;
  recommended_action: string;
  user_action_required: number;
  evidence_ref: string | null;
  status: "ACTIVE" | "RESOLVED";
  first_detected_at: number;
  last_observed_at: number;
  resolved_at: number | null;
};

export type HealthCheckRecord = {
  check_id: number;
  component: string;
  status: "OK" | "DEGRADED" | "DOWN";
  latency_ms: number;
  detail_json: string;
  source: SignalSource;
  checked_at: number;
};

export type UsageMetricRecord = {
  bucket_key: string;
  workspace_id: string;
  metric_name: string;
  value: number;
  source: SignalSource;
  updated_at: number;
};

export type IncidentState =
  | "DETECTED"
  | "ACKNOWLEDGED"
  | "INVESTIGATING"
  | "MITIGATING"
  | "RESOLVED"
  | "CLOSED";

export type IncidentRecord = {
  incident_id: string;
  workspace_id: string | null;
  alert_id: string | null;
  dedupe_key: string;
  title: string;
  severity: AlertSeverity;
  state: IncidentState;
  affected_components_json: string;
  acknowledged_by: string | null;
  acknowledged_at: number | null;
  resolution_notes: string | null;
  created_at: number;
  updated_at: number;
  resolved_at: number | null;
  closed_at: number | null;
};

export type IncidentEventRecord = {
  event_id: number;
  incident_id: string;
  workspace_id: string | null;
  actor_type: "user" | "system";
  actor_id: string | null;
  from_state: string | null;
  to_state: string;
  note: string | null;
  created_at: number;
};

export type NotificationRecord = {
  notification_id: string;
  workspace_id: string | null;
  incident_id: string | null;
  alert_id: string | null;
  channel: "dashboard" | "webhook";
  severity: AlertSeverity;
  title: string;
  body: string;
  status: "PENDING" | "DELIVERED" | "FAILED" | "READ";
  error_message: string | null;
  created_at: number;
  read_at: number | null;
};

export type AuditEventRecord = {
  audit_id: number;
  workspace_id: string | null;
  actor_type: "user" | "agent" | "system";
  actor_id: string | null;
  event_type: string;
  resource_type: string;
  resource_id: string | null;
  outcome: "allow" | "deny" | "error";
  metadata_json: string;
  created_at: number;
};
