import { generateId } from "../lib/crypto";
import type { BlobStore } from "../ports/blob";
import type { RelayStore } from "../ports/store";
import { currentDayBucket } from "./quotas";

export const MONITORING_STALE_AFTER_MS = 5 * 60 * 1000; // 5 min per Section 6.12
const ORPHAN_UPLOAD_CUTOFF_MS = 60 * 60 * 1000; // 1 hour
const TELEMETRY_RETENTION_MS = 14 * 24 * 60 * 60 * 1000; // 14 days per ADR-011

/**
 * Bounded exponential backoff with +-20% jitter (max 8 min) per Section 8.3 & FAILURE_HANDLING.md.
 */
export function computeRetryBackoffMs(attemptCount: number, randomFraction = Math.random()): number {
  const baseMs = 30_000;
  const maxMs = 480_000;
  const exp = Math.min(baseMs * 2 ** Math.max(attemptCount - 1, 0), maxMs);
  const jitter = 0.8 + randomFraction * 0.4;
  return Math.round(exp * jitter);
}

export async function probeDependencies(
  store: RelayStore,
  blobStore: BlobStore | null,
  persistChecks = false,
): Promise<{
  dbOk: boolean;
  dbLatencyMs: number;
  r2Ok: boolean;
  r2Disabled: boolean;
  r2LatencyMs: number;
  monitoring: { fresh: boolean; lastCheckedAt: number | null; ageMs: number | null };
  observedAt: string;
}> {
  const dbPing = await store.pingDb();
  const r2Disabled = blobStore === null;
  let r2Ok = r2Disabled;
  const r2Start = Date.now();
  if (blobStore !== null) {
    try {
      await blobStore.head("__health_probe_nonexistent__");
      r2Ok = true;
    } catch {
      r2Ok = false;
    }
  }
  const r2LatencyMs = r2Disabled ? 0 : Date.now() - r2Start;

  if (persistChecks) {
    await Promise.all([
      store.recordHealthCheck({
        component: "database",
        status: dbPing.ok ? "OK" : "DOWN",
        latencyMs: dbPing.latencyMs,
        source: "measured",
      }),
      store.recordHealthCheck({
        component: "object_storage",
        status: r2Disabled ? "OK" : r2Ok ? "OK" : "DOWN",
        latencyMs: r2LatencyMs,
        detail: r2Disabled ? { mode: "disabled" } : { mode: "r2" },
        source: "measured",
      }),
    ]);
  }

  const monitoring = await checkMonitoringFreshness(store);
  return {
    dbOk: dbPing.ok,
    dbLatencyMs: dbPing.latencyMs,
    r2Ok,
    r2Disabled,
    r2LatencyMs,
    monitoring,
    observedAt: new Date().toISOString(),
  };
}

export async function runScheduledMaintenance(
  store: RelayStore,
  blobStore: BlobStore | null,
  scheduleAlarmFn?: (workspaceId: string, nextAlarmAt: number) => Promise<void>,
): Promise<{
  dbOk: boolean;
  r2Ok: boolean;
  r2Disabled: boolean;
  workspacesReconciled: number;
  filesPurged: number;
}> {
  const now = Date.now();

  // 1. Dependency Health Probes (D1 & R2)
  const probes = await probeDependencies(store, blobStore, true);

  // 2. Reconcile deadlines across active workspaces
  const workspaceIds = await store.listActiveWorkspaceIds();
  for (const wsId of workspaceIds) {
    const rec = await store.reconcileWorkspaceDeadlines(wsId);
    if (rec.deadLetteredDeliveries > 0) {
      await store.upsertAlert({
        alertId: generateId("alt"),
        workspaceId: wsId,
        dedupeKey: `delivery_dead_letter:${wsId}`,
        severity: "ERROR",
        component: "message_delivery",
        title: `${rec.deadLetteredDeliveries} delivery moved to DEAD_LETTER`,
        impact: "Recipient failed to acknowledge after maximum bounded delivery retries.",
        likelyCause: "Recipient offline or crashing before acknowledge_message.",
        recommendedAction: "Inspect dead-letter deliveries and trigger safe manual redelivery once recipient is healthy.",
        userActionRequired: true,
      });
    }
    if (rec.unknownTasks > 0) {
      await store.upsertAlert({
        alertId: generateId("alt"),
        workspaceId: wsId,
        dedupeKey: `task_unknown:${wsId}`,
        severity: "WARNING",
        component: "tasks",
        title: `${rec.unknownTasks} active task(s) transitioned to UNKNOWN`,
        impact: "Task stopped reporting progress or passed execution deadline while active; Relay did NOT auto-rerun.",
        likelyCause: "Recipient disconnected or stalled during execution.",
        recommendedAction: "Inspect task evidence and choose status probe, manual resolution, or confirmed clone.",
        userActionRequired: true,
      });
    }
    if (rec.nextAlarmAt !== null && scheduleAlarmFn) {
      await scheduleAlarmFn(wsId, rec.nextAlarmAt);
    }
  }

  // 3. Purge expired READY files and orphaned PENDING_UPLOAD files in R2 + D1 (if storage enabled)
  let filesPurged = 0;
  if (blobStore !== null) {
    const candidates = await store.listExpiredOrOrphanFiles(now, now - ORPHAN_UPLOAD_CUTOFF_MS);
    for (const file of candidates) {
      try {
        await blobStore.delete(file.r2_key);
        const nextStatus = file.status === "READY" ? "EXPIRED" : "DELETED";
        await store.markFileStatus(file.workspace_id, file.file_id, nextStatus);
        filesPurged += 1;
      } catch {
        // Leave for next maintenance cycle if R2 delete temporarily fails
      }
    }
  }

  // 4. Compact telemetry older than 14 days (ADR-011)
  const cutoffEpoch = now - TELEMETRY_RETENTION_MS;
  const cutoffDayKey = currentDayBucket(cutoffEpoch).bucketKey;
  await store.compactOldTelemetry(cutoffDayKey, cutoffEpoch);

  // 5. Record monitoring pipeline freshness heartbeat and resolve any staleness alert
  await store.setSystemState("last_cron_health_check_at", String(now));
  await store.resolveAlertByDedupeKey("monitoring_staleness:global");

  return {
    dbOk: probes.dbOk,
    r2Ok: probes.r2Ok,
    r2Disabled: probes.r2Disabled,
    workspacesReconciled: workspaceIds.length,
    filesPurged,
  };
}

export async function checkMonitoringFreshness(store: RelayStore): Promise<{
  fresh: boolean;
  lastCheckedAt: number | null;
  ageMs: number | null;
}> {
  const raw = await store.getSystemState("last_cron_health_check_at");
  if (!raw) {
    return { fresh: true, lastCheckedAt: null, ageMs: null };
  }
  const lastCheckedAt = Number(raw);
  const ageMs = Date.now() - lastCheckedAt;
  const fresh = ageMs <= MONITORING_STALE_AFTER_MS;
  if (!fresh) {
    await store.upsertAlert({
      alertId: generateId("alt"),
      workspaceId: null,
      dedupeKey: "monitoring_staleness:global",
      severity: "ERROR",
      component: "monitoring_pipeline",
      title: "Scheduled monitoring pipeline is stale",
      impact: "Automated dependency checks and background reconciliations are delayed.",
      likelyCause: "Cron trigger missed recent executions or failed before completion.",
      recommendedAction: "Inspect Workers logs and run on-demand diagnostics.",
      userActionRequired: false,
      evidenceRef: `last_cron_health_check_at=${new Date(lastCheckedAt).toISOString()}`,
    });
  }
  return { fresh, lastCheckedAt, ageMs };
}
