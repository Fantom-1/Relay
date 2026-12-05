import {
  AlertRecord,
  AlertSeverity,
  IncidentEventRecord,
  IncidentRecord,
  IncidentState,
  NotificationRecord,
  RelayError,
} from "../domain/types";
import { generateId, sha256Hex } from "../lib/crypto";
import type { RelayStore } from "../ports/store";
import { getWorkspaceQuotaLimits, getWorkspaceUsageSummary } from "./quotas";
import { checkMonitoringFreshness } from "./reliability";
import { requireWorkspaceAccess } from "./workspaces";

export type NotificationConfig = {
  dashboardEnabled: boolean;
  webhookUrl: string | null;
};

const INCIDENT_TRANSITIONS: Record<IncidentState, ReadonlyArray<IncidentState>> = {
  DETECTED: ["ACKNOWLEDGED", "INVESTIGATING", "MITIGATING", "RESOLVED", "CLOSED"],
  ACKNOWLEDGED: ["INVESTIGATING", "MITIGATING", "RESOLVED", "CLOSED"],
  INVESTIGATING: ["MITIGATING", "RESOLVED", "CLOSED"],
  MITIGATING: ["RESOLVED", "CLOSED"],
  RESOLVED: ["CLOSED", "INVESTIGATING"],
  CLOSED: [],
};

export function parseNotificationConfig(raw?: string | null): NotificationConfig {
  if (!raw) return { dashboardEnabled: true, webhookUrl: null };
  try {
    const parsed = JSON.parse(raw) as Partial<NotificationConfig>;
    return {
      dashboardEnabled: parsed.dashboardEnabled ?? true,
      webhookUrl: typeof parsed.webhookUrl === "string" && parsed.webhookUrl.trim() ? parsed.webhookUrl.trim() : null,
    };
  } catch {
    return { dashboardEnabled: true, webhookUrl: null };
  }
}

export async function updateWorkspaceNotifications(
  store: RelayStore,
  workspaceId: string,
  actorUserId: string,
  patch: { dashboardEnabled?: boolean; webhookUrl?: string | null },
): Promise<NotificationConfig> {
  await requireWorkspaceAccess(store, workspaceId, actorUserId, "owner");
  const ws = await store.getWorkspaceById(workspaceId);
  if (!ws) throw new RelayError("NOT_FOUND", "Workspace not found.", 404);
  const current = parseNotificationConfig(ws.notification_config_json);

  let nextUrl = current.webhookUrl;
  if (patch.webhookUrl !== undefined) {
    if (patch.webhookUrl === null || patch.webhookUrl.trim() === "") {
      nextUrl = null;
    } else {
      let parsedUrl: URL;
      try {
        parsedUrl = new URL(patch.webhookUrl.trim());
      } catch {
        throw new RelayError("VALIDATION_ERROR", "Notification webhook URL must be a valid URL.", 400);
      }
      if (parsedUrl.protocol !== "https:") {
        throw new RelayError("VALIDATION_ERROR", "Notification webhook URL must use HTTPS.", 400);
      }
      nextUrl = parsedUrl.toString();
    }
  }

  const next: NotificationConfig = {
    dashboardEnabled: patch.dashboardEnabled ?? current.dashboardEnabled,
    webhookUrl: nextUrl,
  };
  await store.updateWorkspaceNotificationConfig(workspaceId, JSON.stringify(next));
  await store.recordAudit({
    workspaceId,
    actorType: "user",
    actorId: actorUserId,
    eventType: "workspace.notifications_updated",
    resourceType: "workspace",
    resourceId: workspaceId,
    outcome: "allow",
    metadata: { dashboardEnabled: next.dashboardEnabled, webhookConfigured: Boolean(next.webhookUrl) },
  });
  return next;
}

/**
 * FR-15: Deliver notification over configured channels without ever erasing the source alert/incident on channel error.
 */
export async function dispatchWorkspaceNotification(
  store: RelayStore,
  input: {
    workspaceId: string;
    incidentId?: string | null;
    alertId?: string | null;
    severity: AlertSeverity;
    title: string;
    body: string;
  },
): Promise<{ notifications: NotificationRecord[] }> {
  const ws = await store.getWorkspaceById(input.workspaceId);
  const config = parseNotificationConfig(ws?.notification_config_json);
  const created: NotificationRecord[] = [];

  if (config.dashboardEnabled) {
    created.push(
      await store.createNotification({
        notificationId: generateId("ntf"),
        workspaceId: input.workspaceId,
        incidentId: input.incidentId ?? null,
        alertId: input.alertId ?? null,
        channel: "dashboard",
        severity: input.severity,
        title: input.title,
        body: input.body,
        status: "DELIVERED",
      }),
    );
  }

  if (config.webhookUrl) {
    let status: "DELIVERED" | "FAILED" = "DELIVERED";
    let errorMessage: string | null = null;
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), 3000);
    try {
      const res = await fetch(config.webhookUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          workspace_id: input.workspaceId,
          incident_id: input.incidentId ?? null,
          alert_id: input.alertId ?? null,
          severity: input.severity,
          title: input.title,
          body: input.body,
          timestamp: new Date().toISOString(),
        }),
        signal: ac.signal,
      });
      if (!res.ok) {
        status = "FAILED";
        errorMessage = `Webhook returned HTTP ${res.status}`;
      }
    } catch (err) {
      status = "FAILED";
      errorMessage = err instanceof Error ? err.message : String(err);
    } finally {
      clearTimeout(timer);
    }

    created.push(
      await store.createNotification({
        notificationId: generateId("ntf"),
        workspaceId: input.workspaceId,
        incidentId: input.incidentId ?? null,
        alertId: input.alertId ?? null,
        channel: "webhook",
        severity: input.severity,
        title: input.title,
        body: input.body,
        status,
        errorMessage,
      }),
    );
  }

  return { notifications: created };
}

export async function advanceIncidentLifecycle(
  store: RelayStore,
  input: {
    workspaceId: string;
    actorUserId: string;
    incidentId: string;
    toState: IncidentState;
    note?: string;
  },
): Promise<{ incident: IncidentRecord; events: IncidentEventRecord[] }> {
  await requireWorkspaceAccess(store, input.workspaceId, input.actorUserId);
  const existing = await store.getIncidentWithEvents(input.incidentId);
  if (!existing) {
    throw new RelayError("NOT_FOUND", `Incident '${input.incidentId}' not found.`, 404);
  }
  if (existing.incident.workspace_id !== null && existing.incident.workspace_id !== input.workspaceId) {
    throw new RelayError("FORBIDDEN_WORKSPACE", "Incident does not belong to this workspace.", 403);
  }

  const allowed = INCIDENT_TRANSITIONS[existing.incident.state];
  if (!allowed.includes(input.toState)) {
    throw new RelayError(
      "INVALID_STATE_TRANSITION",
      `Cannot transition incident from '${existing.incident.state}' to '${input.toState}'.`,
      409,
    );
  }
  if ((input.toState === "RESOLVED" || input.toState === "CLOSED") && !input.note?.trim()) {
    throw new RelayError("VALIDATION_ERROR", `Resolution/closure note is required when moving to '${input.toState}'.`, 400);
  }

  const updated = await store.transitionIncident({
    incidentId: input.incidentId,
    actorUserId: input.actorUserId,
    toState: input.toState,
    note: input.note?.trim() ?? null,
  });

  await store.recordAudit({
    workspaceId: input.workspaceId,
    actorType: "user",
    actorId: input.actorUserId,
    eventType: "incident.transitioned",
    resourceType: "incident",
    resourceId: input.incidentId,
    outcome: "allow",
    metadata: { from: existing.incident.state, to: input.toState },
  });

  return updated;
}

/**
 * Section 6.11 & Failure Scenario #2/#4: Sends a read-only status probe message to an UNKNOWN task's
 * recipient without auto-rerunning or mutating the UNKNOWN task state.
 */
export async function sendUnknownTaskStatusProbe(
  store: RelayStore,
  input: { workspaceId: string; actorUserId: string; taskId: string; note?: string },
): Promise<{ probed: true; task_id: string; probe_message_id: string; recipient_agent_id: string }> {
  await requireWorkspaceAccess(store, input.workspaceId, input.actorUserId);
  const task = await store.getTaskInWorkspace(input.workspaceId, input.taskId);
  if (!task) throw new RelayError("NOT_FOUND", `Task '${input.taskId}' not found.`, 404);
  if (task.state !== "UNKNOWN") {
    throw new RelayError("INVALID_STATE_TRANSITION", `Status probe is only needed for UNKNOWN tasks (current: ${task.state}).`, 409);
  }

  const probeBody =
    `STATUS PROBE (read-only check, do NOT re-execute side effects): Please confirm status of task '${task.task_id}'.` +
    (input.note ? ` Operator note: ${input.note}` : "");
  const bodyHash = await sha256Hex(JSON.stringify({ kind: "status_probe", taskId: task.task_id, probeBody, ts: Date.now() }));

  const sent = await store.sendMessage({
    workspaceId: input.workspaceId,
    sessionId: task.session_id,
    senderType: "system",
    senderAgentId: task.sender_agent_id,
    recipientAgentIds: [task.recipient_agent_id],
    kind: "system_notice",
    body: probeBody,
    bodyHash,
    metadata: { probe_for_task_id: task.task_id, requested_by_user_id: input.actorUserId },
  });

  await store.recordAudit({
    workspaceId: input.workspaceId,
    actorType: "user",
    actorId: input.actorUserId,
    eventType: "task.status_probe_sent",
    resourceType: "task",
    resourceId: task.task_id,
    outcome: "allow",
    metadata: { probe_message_id: sent.message.message_id, recipient_agent_id: task.recipient_agent_id },
  });

  return {
    probed: true,
    task_id: task.task_id,
    probe_message_id: sent.message.message_id,
    recipient_agent_id: task.recipient_agent_id,
  };
}

/**
 * Section 6.11: Sanitized diagnostics bundle (excludes tokens, password hashes, and private message bodies).
 */
export async function exportSanitizedDiagnostics(
  store: RelayStore,
  workspaceId: string,
  actorUserId: string,
): Promise<Record<string, unknown>> {
  await requireWorkspaceAccess(store, workspaceId, actorUserId);
  await store.recordAudit({
    workspaceId,
    actorType: "user",
    actorId: actorUserId,
    eventType: "diagnostics.exported",
    resourceType: "workspace",
    resourceId: workspaceId,
    outcome: "allow",
  });

  const now = Date.now();
  const [healthChecks, monitoring, agents, sessions, tasks, files, deliveries, alerts, incidents, limits, audits] =
    await Promise.all([
      store.getLatestHealthChecks(),
      checkMonitoringFreshness(store),
      store.listAgentsInWorkspace(workspaceId),
      store.listSessionsInWorkspace(workspaceId),
      store.listTasksInWorkspace(workspaceId, { limit: 100 }),
      store.listFilesInWorkspace(workspaceId, 50),
      store.listDeliveriesInWorkspace(workspaceId),
      store.listAlerts(workspaceId, true),
      store.listIncidents(workspaceId, true),
      getWorkspaceQuotaLimits(store, workspaceId),
      store.listAuditEvents(workspaceId, 50),
    ]);
  const usage = await getWorkspaceUsageSummary(store, workspaceId, limits);

  const tasksByState: Record<string, number> = {};
  for (const t of tasks) {
    tasksByState[t.state] = (tasksByState[t.state] ?? 0) + 1;
  }
  const deliveriesByState: Record<string, number> = {};
  for (const d of deliveries) {
    deliveriesByState[d.delivery_state] = (deliveriesByState[d.delivery_state] ?? 0) + 1;
  }

  return {
    exported_at: new Date(now).toISOString(),
    workspace_id: workspaceId,
    sanitized: true,
    health_checks: healthChecks,
    monitoring_freshness: monitoring,
    agents: agents.map((a) => ({
      agent_id: a.agent_id,
      host_type: a.host_type,
      status: a.status,
      last_seen_at: a.last_seen_at,
      last_heartbeat_at: a.last_heartbeat_at,
      last_inbox_check_at: a.last_inbox_check_at,
      last_ack_at: a.last_ack_at,
      disconnect_count_24h: a.disconnect_count_24h,
    })),
    sessions_count: sessions.length,
    tasks_by_state: tasksByState,
    deliveries_by_state: deliveriesByState,
    files_summary: {
      total_listed: files.length,
      ready_count: files.filter((f) => f.status === "READY").length,
      failed_count: files.filter((f) => f.status === "FAILED").length,
    },
    usage,
    alerts,
    incidents,
    recent_audit_events: audits,
  };
}
