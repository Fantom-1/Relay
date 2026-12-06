import type {
  AgentAuthContext,
  AgentCredentialRecord,
  AgentHost,
  AgentRecord,
  AgentStatus,
  AlertRecord,
  AlertSeverity,
  ApprovalDecision,
  ApprovalRecord,
  AuditEventRecord,
  ConnectionProfileRecord,
  DeliveryState,
  FileRecord,
  FileStatus,
  HealthCheckRecord,
  HumanAuthContext,
  InboxItemRecord,
  IncidentEventRecord,
  IncidentRecord,
  IncidentState,
  MessageRecord,
  NotificationRecord,
  PublicUser,
  SessionMemberRecord,
  SessionRecord,
  SignalSource,
  TaskEventRecord,
  TaskRecord,
  TaskState,
  UsageMetricRecord,
  UserRecord,
  WorkspaceMemberRecord,
  WorkspaceRecord,
  WorkspaceRole,
  WorkspaceWithRole,
} from "../domain/types";

export interface CreateUserInput {
  userId: string;
  email: string;
  displayName: string;
  passwordHash: string;
  workspaceId: string;
  workspaceSlug: string;
  workspaceName: string;
}

export interface SendMessageInput {
  workspaceId: string;
  sessionId: string;
  senderType: "agent" | "user_via_agent" | "system";
  senderAgentId: string;
  recipientAgentIds: string[];
  kind: "message" | "command" | "system_notice";
  body: string;
  bodyHash: string;
  fileIds?: string[];
  idempotencyKey?: string;
  metadata?: Record<string, unknown>;
}

export interface SendMessageOutput {
  message: MessageRecord;
  deliveries: InboxItemRecord[];
  deduplicated: boolean;
}

export interface CheckInboxInput {
  workspaceId: string;
  agentId: string;
  limit: number;
  cursorCreatedAt?: number;
  includeUnacknowledged: boolean;
  leaseDurationMs: number;
}

export interface CheckInboxOutput {
  items: InboxItemRecord[];
  newly_delivered_count: number;
  unacknowledged_count: number;
  next_cursor: string | null;
}

export interface AuditInput {
  workspaceId: string | null;
  actorType: "user" | "agent" | "system";
  actorId: string | null;
  eventType: string;
  resourceType: string;
  resourceId?: string | null;
  outcome: "allow" | "deny" | "error";
  metadata?: Record<string, unknown>;
}

export interface RelayStore {
  pingDb(): Promise<{ ok: boolean; latencyMs: number }>;

  // FR-01 User Accounts
  createUserWithDefaultWorkspace(input: CreateUserInput): Promise<{ user: PublicUser; workspace: WorkspaceRecord }>;
  findUserByEmail(email: string): Promise<UserRecord | null>;
  findUserById(userId: string): Promise<PublicUser | null>;
  updateUserDisplayName(userId: string, displayName: string): Promise<PublicUser | null>;
  updateUserPassword(userId: string, passwordHash: string): Promise<void>;
  createUserSession(userId: string, tokenHash: string, expiresAt: number): Promise<void>;
  findUserBySessionTokenHash(tokenHash: string): Promise<HumanAuthContext | null>;
  revokeUserSession(tokenHash: string): Promise<void>;
  createPasswordReset(userId: string, resetTokenHash: string, expiresAt: number): Promise<void>;
  consumePasswordReset(resetTokenHash: string): Promise<{ user_id: string } | null>;
  softDeleteUserAndRevoke(userId: string): Promise<{ ok: true } | { ok: false; blockingWorkspaceIds: string[] }>;

  // FR-02 Workspaces
  listWorkspacesForUser(userId: string): Promise<WorkspaceWithRole[]>;
  getWorkspaceById(workspaceId: string): Promise<WorkspaceRecord | null>;
  updateWorkspaceQuotaProfile(workspaceId: string, quotaProfileJson: string): Promise<WorkspaceRecord | null>;
  updateWorkspaceNotificationConfig(workspaceId: string, configJson: string): Promise<WorkspaceRecord | null>;
  updateWorkspacePolicy(workspaceId: string, policyJson: string): Promise<WorkspaceRecord | null>;
  getWorkspaceMember(workspaceId: string, userId: string): Promise<WorkspaceMemberRecord | null>;
  createWorkspace(input: {
    workspaceId: string;
    slug: string;
    name: string;
    ownerUserId: string;
  }): Promise<WorkspaceRecord>;
  listWorkspaceMembers(workspaceId: string): Promise<WorkspaceMemberRecord[]>;
  addWorkspaceMember(input: {
    workspaceId: string;
    userId: string;
    role: WorkspaceRole;
    invitedBy: string;
  }): Promise<WorkspaceMemberRecord>;
  revokeWorkspaceMember(workspaceId: string, targetUserId: string): Promise<boolean>;

  // FR-03..FR-05 Connection Profiles, Agents & Credentials
  listConnectionProfiles(): Promise<ConnectionProfileRecord[]>;
  getConnectionProfile(profileId: string): Promise<ConnectionProfileRecord | null>;
  createAgent(input: {
    agentId: string;
    workspaceId: string;
    ownerUserId: string;
    profileId: string;
    hostType: AgentHost;
    displayName: string;
    executionMode?: "interactive" | "companion" | "cloud";
    capabilities: string[];
    status?: AgentStatus;
  }): Promise<AgentRecord>;
  getAgentInWorkspace(workspaceId: string, agentId: string): Promise<AgentRecord | null>;
  listAgentsInWorkspace(
    workspaceId: string,
    filter?: { hostType?: AgentHost; status?: AgentStatus; capability?: string },
  ): Promise<AgentRecord[]>;
  updateAgent(
    workspaceId: string,
    agentId: string,
    patch: {
      displayName?: string;
      status?: AgentStatus;
      executionMode?: "interactive" | "companion" | "cloud";
      capabilities?: string[];
      revokedAt?: number | null;
    },
  ): Promise<AgentRecord | null>;
  recordAgentHeartbeat(workspaceId: string, agentId: string, status?: "AVAILABLE" | "BUSY"): Promise<AgentRecord>;
  issueAgentCredential(input: {
    credentialId: string;
    agentId: string;
    workspaceId: string;
    authKind: "oauth" | "bearer_token";
    tokenHash: string;
    refreshTokenHash?: string | null;
    scopes: string[];
    clientId?: string | null;
    expiresAt?: number | null;
  }): Promise<AgentCredentialRecord>;
  listAgentCredentials(workspaceId: string, agentId?: string): Promise<AgentCredentialRecord[]>;
  revokeAgentCredential(workspaceId: string, credentialId: string, revokedBy: string): Promise<boolean>;
  authenticateAgentTokenHash(tokenHash: string): Promise<AgentAuthContext | null>;

  // OAuth 2.1
  registerOAuthClient(input: {
    clientId: string;
    clientName: string;
    redirectUris: string[];
    grantTypes: string[];
  }): Promise<void>;
  getOAuthClient(
    clientId: string,
  ): Promise<{ client_id: string; client_name: string | null; redirect_uris: string[]; grant_types: string[] } | null>;
  createOAuthCode(input: {
    codeHash: string;
    clientId: string;
    redirectUri: string;
    codeChallenge: string;
    userId: string;
    agentId: string;
    workspaceId: string;
    scopes: string[];
    expiresAt: number;
  }): Promise<void>;
  consumeOAuthCode(input: {
    codeHash: string;
    clientId: string;
    redirectUri: string;
  }): Promise<{
    code_challenge: string;
    user_id: string;
    agent_id: string;
    workspace_id: string;
    scopes: string;
  } | null>;
  rotateOAuthToken(input: {
    oldRefreshHash: string;
    newTokenHash: string;
    newRefreshHash: string;
    newExpiresAt: number;
    clientId?: string;
  }): Promise<{ credential_id: string; agent_id: string; workspace_id: string; scopes: string } | null>;

  // FR-06..FR-08 Sessions, Messaging & Durable Inbox
  createSession(input: {
    sessionId: string;
    workspaceId: string;
    title: string;
    kind: "direct" | "group";
    createdByType: "user" | "agent";
    createdById: string;
    participantAgentIds: string[];
    expiresAt?: number | null;
  }): Promise<{ session: SessionRecord; members: SessionMemberRecord[] }>;
  getOrCreateDirectSession(input: {
    workspaceId: string;
    senderAgentId: string;
    recipientAgentId: string;
  }): Promise<SessionRecord>;
  getSessionInWorkspace(workspaceId: string, sessionId: string): Promise<SessionRecord | null>;
  listSessionsForAgent(workspaceId: string, agentId: string): Promise<SessionRecord[]>;
  listSessionsInWorkspace(workspaceId: string): Promise<SessionRecord[]>;
  getSessionMembers(workspaceId: string, sessionId: string, includeLeft?: boolean): Promise<SessionMemberRecord[]>;
  addSessionMember(input: {
    workspaceId: string;
    sessionId: string;
    agentId: string;
    role: "owner" | "participant";
  }): Promise<SessionMemberRecord>;
  removeSessionMember(input: {
    workspaceId: string;
    sessionId: string;
    agentId: string;
    removedBy: string;
  }): Promise<boolean>;
  closeSession(workspaceId: string, sessionId: string): Promise<SessionRecord | null>;
  expireElapsedSessions(workspaceId: string): Promise<number>;
  sendMessage(input: SendMessageInput): Promise<SendMessageOutput>;
  checkInbox(input: CheckInboxInput): Promise<CheckInboxOutput>;
  acknowledgeMessage(input: {
    workspaceId: string;
    agentId: string;
    messageOrDeliveryId: string;
  }): Promise<{ item: InboxItemRecord; already_acknowledged: boolean }>;
  getMessageHistory(input: {
    workspaceId: string;
    sessionId: string;
    beforeSeq?: number;
    limit: number;
  }): Promise<{ messages: MessageRecord[]; next_cursor: string | null }>;

  // FR-09..FR-13 Tasks, Progress, Human Approvals & Recovery
  createTaskCommand(input: {
    taskId: string;
    workspaceId: string;
    sessionId: string;
    senderAgentId: string;
    recipientAgentId: string;
    instruction: string;
    instructionHash: string;
    requiresApproval: boolean;
    deliveryDeadlineAt: number;
    deadlineAt: number;
    progressStalenessMs: number;
    fileIds?: string[];
    idempotencyKey?: string;
    parentTaskId?: string | null;
  }): Promise<{ task: TaskRecord; approval: ApprovalRecord | null; deduplicated: boolean }>;
  getTaskInWorkspace(workspaceId: string, taskId: string): Promise<TaskRecord | null>;
  listTasksInWorkspace(
    workspaceId: string,
    filter?: { state?: TaskState; sessionId?: string; recipientAgentId?: string; limit?: number },
  ): Promise<TaskRecord[]>;
  listTaskEvents(workspaceId: string, taskId: string): Promise<TaskEventRecord[]>;
  updateTaskLifecycle(input: {
    workspaceId: string;
    taskId: string;
    actorType: "user" | "agent" | "system";
    actorId: string | null;
    nextState: TaskState;
    note?: string | null;
    result?: string | null;
    error?: string | null;
    refreshProgress?: boolean;
  }): Promise<TaskRecord>;
  markTaskCancellationRequested(input: {
    workspaceId: string;
    taskId: string;
    requestedBy: string;
    note?: string | null;
  }): Promise<TaskRecord>;
  listApprovalsInWorkspace(workspaceId: string, decision?: ApprovalDecision): Promise<ApprovalRecord[]>;
  listApprovalsForTask(workspaceId: string, taskId: string): Promise<ApprovalRecord[]>;
  decideApproval(input: {
    workspaceId: string;
    approvalId: string;
    decidedByUserId: string;
    decision: "APPROVED" | "REJECTED";
    reason?: string | null;
  }): Promise<{ approval: ApprovalRecord; task: TaskRecord }>;
  reconcileWorkspaceDeadlines(workspaceId: string): Promise<{
    reexposedDeliveries: number;
    deadLetteredDeliveries: number;
    timedOutTasks: number;
    unknownTasks: number;
    expiredSessions: number;
    nextAlarmAt: number | null;
  }>;

  // FR-12 Files
  createFileRecord(input: {
    fileId: string;
    workspaceId: string;
    sessionId?: string | null;
    taskId?: string | null;
    uploadedByAgentId: string;
    r2Key: string;
    filename: string;
    mimeType: string;
    sizeBytes: number;
    expectedSha256?: string | null;
    expiresAt: number;
  }): Promise<FileRecord>;
  getFileInWorkspace(workspaceId: string, fileId: string): Promise<FileRecord | null>;
  listFilesInWorkspace(workspaceId: string, limit?: number): Promise<FileRecord[]>;
  markFileReady(input: {
    workspaceId: string;
    fileId: string;
    actualSizeBytes: number;
    actualSha256: string;
  }): Promise<FileRecord>;
  markFileStatus(workspaceId: string, fileId: string, status: FileStatus): Promise<FileRecord | null>;
  claimFileUploadAttempt(
    workspaceId: string,
    fileId: string,
    maxAttempts: number,
  ): Promise<{ allowed: boolean; attempts: number }>;
  markFilePutCompleted(workspaceId: string, fileId: string): Promise<void>;
  getWorkspaceActiveStorageBytes(workspaceId: string): Promise<number>;
  getGlobalStorageTotals(): Promise<{ activeBytes: number; activeFiles: number }>;
  listExpiredOrOrphanFiles(now: number, orphanCutoffMs: number): Promise<FileRecord[]>;

  // FR-16, FR-17 & Section 13 Usage, Health, Alerts & Reliability
  incrementUsageMetrics(
    bucketKey: string,
    workspaceId: string,
    deltas: Record<string, number>,
    source?: SignalSource,
  ): Promise<void>;
  getUsageMetric(bucketKey: string, workspaceId: string, metricName: string): Promise<number>;
  getUsageMetricsForBucket(bucketKey: string, workspaceId: string): Promise<UsageMetricRecord[]>;
  getWorkspaceResourceCounts(workspaceId: string): Promise<{
    agents: number;
    activeSessions: number;
    openTasks: number;
    activeStorageBytes: number;
    activeFiles: number;
  }>;
  listActiveWorkspaceIds(): Promise<string[]>;
  compactOldTelemetry(cutoffDayKey: string, cutoffEpochMs: number): Promise<void>;
  recordHealthCheck(input: {
    component: string;
    status: "OK" | "DEGRADED" | "DOWN";
    latencyMs: number;
    detail?: Record<string, unknown>;
    source?: SignalSource;
  }): Promise<void>;
  getLatestHealthChecks(): Promise<HealthCheckRecord[]>;
  getSystemState(key: string): Promise<string | null>;
  setSystemState(key: string, value: string): Promise<void>;
  upsertAlert(input: {
    alertId: string;
    workspaceId: string | null;
    dedupeKey: string;
    severity: AlertSeverity;
    component: string;
    title: string;
    impact: string;
    likelyCause: string;
    recommendedAction: string;
    userActionRequired: boolean;
    evidenceRef?: string | null;
  }): Promise<AlertRecord>;
  resolveAlertByDedupeKey(dedupeKey: string): Promise<void>;
  listAlerts(workspaceId: string | null, includeResolved?: boolean): Promise<AlertRecord[]>;
  listDeliveriesInWorkspace(workspaceId: string, state?: DeliveryState): Promise<InboxItemRecord[]>;
  retryDeadLetterDelivery(workspaceId: string, deliveryId: string): Promise<InboxItemRecord>;

  // R4 FR-15 & FR-17 Incidents & Notifications
  listIncidents(workspaceId: string | null, includeClosed?: boolean): Promise<IncidentRecord[]>;
  getIncidentWithEvents(
    incidentId: string,
  ): Promise<{ incident: IncidentRecord; events: IncidentEventRecord[] } | null>;
  transitionIncident(input: {
    incidentId: string;
    actorUserId: string;
    toState: IncidentState;
    note?: string | null;
  }): Promise<{ incident: IncidentRecord; events: IncidentEventRecord[] }>;
  createNotification(input: {
    notificationId: string;
    workspaceId: string | null;
    incidentId?: string | null;
    alertId?: string | null;
    channel: "dashboard" | "webhook";
    severity: AlertSeverity;
    title: string;
    body: string;
    status: "PENDING" | "DELIVERED" | "FAILED" | "READ";
    errorMessage?: string | null;
  }): Promise<NotificationRecord>;
  listNotifications(workspaceId: string, limit?: number): Promise<NotificationRecord[]>;
  markNotificationRead(workspaceId: string, notificationId: string): Promise<boolean>;

  // FR-14 Audit Events
  recordAudit(input: AuditInput): Promise<void>;
  listAuditEvents(workspaceId: string, limit: number): Promise<AuditEventRecord[]>;
}
