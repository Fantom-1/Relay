export type AgentHost = "chatgpt" | "claude" | "antigravity" | "perplexity" | "custom";

export type AgentStatus =
  | "REGISTERED"
  | "CONNECTING"
  | "AVAILABLE"
  | "BUSY"
  | "OFFLINE"
  | "STALE"
  | "DISCONNECTED";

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

export type DeliveryState = "QUEUED" | "DELIVERED" | "ACKNOWLEDGED";

export type AgentRecord = {
  agent_id: string;
  workspace_id: string;
  display_name: string;
  host_type: AgentHost;
  status: AgentStatus;
  last_seen_at: number | null;
  last_inbox_check_at: number | null;
  created_at: number;
};

export type CredentialRecord = {
  credential_id: string;
  agent_id: string;
  workspace_id: string;
  auth_kind: "oauth" | "bearer_token";
  scopes: string;
  client_id: string | null;
  revoked_at: number | null;
  created_at: number;
  expires_at: number | null;
};

export type AuthContext = {
  credential_id: string;
  agent_id: string;
  workspace_id: string;
  host_type: AgentHost;
  display_name: string;
  auth_kind: "oauth" | "bearer_token";
  scopes: string[];
};

export type MessageRecord = {
  message_id: string;
  workspace_id: string;
  sender_agent_id: string;
  recipient_agent_id: string;
  kind: "message" | "command";
  body: string;
  idempotency_key: string | null;
  task_id: string | null;
  delivery_state: DeliveryState;
  delivered_at: number | null;
  acknowledged_at: number | null;
  created_at: number;
};

export type TaskRecord = {
  task_id: string;
  workspace_id: string;
  message_id: string;
  sender_agent_id: string;
  recipient_agent_id: string;
  instruction: string;
  state: TaskState;
  progress_note: string | null;
  result: string | null;
  error: string | null;
  created_at: number;
  delivered_at: number | null;
  acknowledged_at: number | null;
  started_at: number | null;
  completed_at: number | null;
  updated_at: number;
};

export type TaskEventRecord = {
  event_id: number;
  task_id: string;
  workspace_id: string;
  actor_agent_id: string;
  from_state: string | null;
  to_state: string;
  note: string | null;
  created_at: number;
};

export type AuditLogRecord = {
  log_id: number;
  event_type: string;
  agent_id: string | null;
  host_type: string | null;
  detail: string;
  created_at: number;
};

export const ALLOWED_TASK_TRANSITIONS: Record<TaskState, readonly TaskState[]> = {
  CREATED: ["VALIDATED", "CANCELLED"],
  VALIDATED: ["QUEUED", "CANCELLED"],
  QUEUED: ["DELIVERED", "CANCELLED", "TIMED_OUT"],
  DELIVERED: ["ACKNOWLEDGED", "REJECTED", "CANCELLED", "TIMED_OUT"],
  ACKNOWLEDGED: ["RUNNING", "COMPLETED", "FAILED", "REJECTED", "CANCELLED", "TIMED_OUT", "UNKNOWN"],
  RUNNING: ["RUNNING", "COMPLETED", "FAILED", "CANCELLED", "TIMED_OUT", "UNKNOWN"],
  COMPLETED: [],
  FAILED: [],
  REJECTED: [],
  CANCELLED: [],
  TIMED_OUT: [],
  UNKNOWN: ["CANCELLED"],
};

export function canTransitionTask(from: TaskState, to: TaskState): boolean {
  return ALLOWED_TASK_TRANSITIONS[from]?.includes(to) ?? false;
}
