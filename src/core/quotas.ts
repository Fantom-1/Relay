import { AlertSeverity, RelayError, SignalSource } from "../domain/types";
import { generateId } from "../lib/crypto";
import type { RelayStore } from "../ports/store";

export type QuotaLimits = {
  maxAgents: number;
  maxActiveSessions: number;
  maxMessagesPerDay: number;
  maxTasksPerDay: number;
  maxOpenTasks: number;
  maxStorageBytes: number;
  maxFileSizeBytes: number;
  maxActiveFilesPerWorkspace: number;
  maxUploadsPerDayWorkspace: number;
  maxDownloadsPerDayWorkspace: number;
  maxRequestsPerMinAgent: number;
  maxRequestsPerDayWorkspace: number;
  globalDailyRequestCap: number;
};

/**
 * Hard non-bypassable platform safety ceilings designed to keep Relay strictly inside
 * Cloudflare R2 & Workers free-tier limits (zero unexpected billing):
 * - 8 GB global cap across ALL workspaces (under R2 10 GB/mo free tier)
 * - 250k Class A ops/mo (25% of R2 1M/mo Class A free ops)
 * - 2.5M Class B ops/mo (25% of R2 10M/mo Class B free ops)
 */
export const PLATFORM_HARD_STORAGE_CEILINGS = {
  globalMaxStorageBytes: 8 * 1024 * 1024 * 1024, // 8 GB
  globalMonthlyClassAOpsCap: 250_000,
  globalMonthlyClassBOpsCap: 2_500_000,
  maxStorageBytesPerWorkspace: 50 * 1024 * 1024, // 50 MB per workspace
  maxFileSizeBytes: 5 * 1024 * 1024, // 5 MB single file
  maxActiveFilesPerWorkspace: 50,
  maxUploadsPerDayWorkspace: 50,
  maxDownloadsPerDayWorkspace: 200,
} as const;

export const DEFAULT_BETA_QUOTAS: QuotaLimits = {
  maxAgents: 5,
  maxActiveSessions: 10,
  maxMessagesPerDay: 500,
  maxTasksPerDay: 100,
  maxOpenTasks: 50,
  maxStorageBytes: PLATFORM_HARD_STORAGE_CEILINGS.maxStorageBytesPerWorkspace,
  maxFileSizeBytes: PLATFORM_HARD_STORAGE_CEILINGS.maxFileSizeBytes,
  maxActiveFilesPerWorkspace: PLATFORM_HARD_STORAGE_CEILINGS.maxActiveFilesPerWorkspace,
  maxUploadsPerDayWorkspace: PLATFORM_HARD_STORAGE_CEILINGS.maxUploadsPerDayWorkspace,
  maxDownloadsPerDayWorkspace: PLATFORM_HARD_STORAGE_CEILINGS.maxDownloadsPerDayWorkspace,
  maxRequestsPerMinAgent: 60,
  maxRequestsPerDayWorkspace: 2000,
  globalDailyRequestCap: 85_000,
};

export function currentDayBucket(now = Date.now()): { bucketKey: string; resetsAtIso: string; retryAfterSec: number } {
  const d = new Date(now);
  const bucketKey = d.toISOString().slice(0, 10); // YYYY-MM-DD (UTC)
  const nextMidnight = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1, 0, 0, 0);
  return {
    bucketKey,
    resetsAtIso: new Date(nextMidnight).toISOString(),
    retryAfterSec: Math.max(1, Math.ceil((nextMidnight - now) / 1000)),
  };
}

export function currentMonthBucket(now = Date.now()): { bucketKey: string; resetsAtIso: string; retryAfterSec: number } {
  const d = new Date(now);
  const bucketKey = `month_${d.toISOString().slice(0, 7)}`; // month_YYYY-MM (UTC)
  const nextMonth = Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1, 0, 0, 0);
  return {
    bucketKey,
    resetsAtIso: new Date(nextMonth).toISOString(),
    retryAfterSec: Math.max(1, Math.ceil((nextMonth - now) / 1000)),
  };
}

export function currentMinuteBucket(now = Date.now()): { bucketKey: string; retryAfterSec: number } {
  const minuteEpoch = Math.floor(now / 60_000);
  const nextMinute = (minuteEpoch + 1) * 60_000;
  return {
    bucketKey: `min_${minuteEpoch}`,
    retryAfterSec: Math.max(1, Math.ceil((nextMinute - now) / 1000)),
  };
}

export function parseQuotaProfile(quotaProfileJson: string | undefined): QuotaLimits {
  if (!quotaProfileJson) return DEFAULT_BETA_QUOTAS;
  try {
    const parsed = JSON.parse(quotaProfileJson) as Partial<QuotaLimits>;
    const merged: QuotaLimits = { ...DEFAULT_BETA_QUOTAS };
    for (const key of Object.keys(DEFAULT_BETA_QUOTAS) as Array<keyof QuotaLimits>) {
      const candidate = parsed[key];
      if (typeof candidate === "number" && Number.isInteger(candidate) && candidate >= 1) {
        // Defense in depth: tenant JSON cannot exceed platform ceilings
        merged[key] = Math.min(candidate, DEFAULT_BETA_QUOTAS[key]);
      }
    }
    return merged;
  } catch {
    return DEFAULT_BETA_QUOTAS;
  }
}

export async function getWorkspaceQuotaLimits(store: RelayStore, workspaceId: string): Promise<QuotaLimits> {
  const ws = await store.getWorkspaceById(workspaceId);
  return parseQuotaProfile(ws?.quota_profile_json);
}

export async function evaluateQuotaThresholdAlert(
  store: RelayStore,
  input: {
    workspaceId: string | null;
    metricName: string;
    label: string;
    used: number;
    limit: number;
    resetsAt?: string;
  },
): Promise<void> {
  if (input.limit <= 0) return;
  const ratio = input.used / input.limit;
  const dedupeKey = `quota:${input.workspaceId ?? "global"}:${input.metricName}`;

  if (ratio < 0.7) {
    await store.resolveAlertByDedupeKey(dedupeKey);
    return;
  }

  let severity: AlertSeverity = "WARNING";
  let tier = "70%";
  if (ratio >= 1) {
    severity = "CRITICAL";
    tier = "100%";
  } else if (ratio >= 0.95) {
    severity = "ERROR";
    tier = "95%";
  } else if (ratio >= 0.85) {
    severity = "WARNING";
    tier = "85%";
  }

  await store.upsertAlert({
    alertId: generateId("alt"),
    workspaceId: input.workspaceId,
    dedupeKey,
    severity,
    component: "quota",
    title: `${input.label} reached ${tier} (${input.used}/${input.limit})`,
    impact:
      ratio >= 1
        ? `New ${input.label} mutations are blocked until reset or limit increase; existing data and recovery remain available.`
        : `${input.label} is approaching its free-tier beta cap.`,
    likelyCause: "High workspace activity or automated agent loop.",
    recommendedAction: input.resetsAt
      ? `Reduce mutation volume or wait for reset at ${input.resetsAt}.`
      : "Clean up unused resources or adjust workspace quota policy.",
    userActionRequired: ratio >= 0.85,
    evidenceRef: `metric=${input.metricName};used=${input.used};limit=${input.limit}`,
  });
}

export async function checkGlobalMutationBudget(
  store: RelayStore,
  limits: QuotaLimits = DEFAULT_BETA_QUOTAS,
): Promise<void> {
  const day = currentDayBucket();
  const used = await store.getUsageMetric(day.bucketKey, "__global__", "api_requests");
  if (used >= limits.globalDailyRequestCap) {
    await evaluateQuotaThresholdAlert(store, {
      workspaceId: null,
      metricName: "global_daily_requests",
      label: "Global Daily Worker Requests",
      used,
      limit: limits.globalDailyRequestCap,
      resetsAt: day.resetsAtIso,
    });
    throw new RelayError(
      "RATE_LIMITED",
      `Global beta daily safety cap (${limits.globalDailyRequestCap} req/day) reached; recovery and completion routes remain open.`,
      429,
      true,
      day.retryAfterSec,
      day.resetsAtIso,
    );
  }
}

export async function enforceWorkspaceRateLimit(
  store: RelayStore,
  workspaceId: string,
  agentId: string,
  limits: QuotaLimits = DEFAULT_BETA_QUOTAS,
): Promise<void> {
  const min = currentMinuteBucket();
  const day = currentDayBucket();
  const [agentMinUsed, wsDayUsed] = await Promise.all([
    store.getUsageMetric(min.bucketKey, workspaceId, `req_agent:${agentId}`),
    store.getUsageMetric(day.bucketKey, workspaceId, "api_requests"),
  ]);

  if (agentMinUsed >= limits.maxRequestsPerMinAgent) {
    throw new RelayError(
      "RATE_LIMITED",
      `Agent '${agentId}' exceeded ${limits.maxRequestsPerMinAgent} requests/minute.`,
      429,
      true,
      min.retryAfterSec,
    );
  }

  if (wsDayUsed >= limits.maxRequestsPerDayWorkspace) {
    await evaluateQuotaThresholdAlert(store, {
      workspaceId,
      metricName: "api_requests",
      label: "Workspace Daily API Requests",
      used: wsDayUsed,
      limit: limits.maxRequestsPerDayWorkspace,
      resetsAt: day.resetsAtIso,
    });
    throw new RelayError(
      "QUOTA_EXCEEDED",
      `Workspace daily request limit (${limits.maxRequestsPerDayWorkspace}/day) exhausted.`,
      429,
      true,
      day.retryAfterSec,
      day.resetsAtIso,
    );
  }

  await Promise.all([
    store.incrementUsageMetrics(min.bucketKey, workspaceId, { [`req_agent:${agentId}`]: 1 }, "measured"),
    store.incrementUsageMetrics(day.bucketKey, workspaceId, { api_requests: 1 }, "measured"),
    store.incrementUsageMetrics(day.bucketKey, "__global__", { api_requests: 1 }, "measured"),
  ]);
}

export async function checkStorageOpsHeadroom(
  store: RelayStore,
  opClass: "A" | "B",
  count = 1,
  customCaps?: { classACap?: number; classBCap?: number },
): Promise<{ used: number; cap: number; metricName: string; resetsAtIso: string; retryAfterSec: number; bucketKey: string }> {
  const month = currentMonthBucket();
  const metricName = opClass === "A" ? "r2_class_a_ops" : "r2_class_b_ops";
  const cap =
    opClass === "A"
      ? (customCaps?.classACap ?? PLATFORM_HARD_STORAGE_CEILINGS.globalMonthlyClassAOpsCap)
      : (customCaps?.classBCap ?? PLATFORM_HARD_STORAGE_CEILINGS.globalMonthlyClassBOpsCap);
  const used = await store.getUsageMetric(month.bucketKey, "__global__", metricName);
  if (used + count > cap) {
    await evaluateQuotaThresholdAlert(store, {
      workspaceId: null,
      metricName,
      label: `Global Monthly R2 Class ${opClass} Ops`,
      used,
      limit: cap,
      resetsAt: month.resetsAtIso,
    });
    throw new RelayError(
      "QUOTA_EXCEEDED",
      `Global monthly R2 Class ${opClass} operation safety cap (${cap}) reached to prevent billing overage.`,
      429,
      true,
      month.retryAfterSec,
      month.resetsAtIso,
    );
  }
  return { used, cap, metricName, resetsAtIso: month.resetsAtIso, retryAfterSec: month.retryAfterSec, bucketKey: month.bucketKey };
}

export async function enforceAndTrackStorageOps(
  store: RelayStore,
  opClass: "A" | "B",
  count = 1,
  customCaps?: { classACap?: number; classBCap?: number },
): Promise<void> {
  const info = await checkStorageOpsHeadroom(store, opClass, count, customCaps);
  await store.incrementUsageMetrics(info.bucketKey, "__global__", { [info.metricName]: count }, "measured");
  await evaluateQuotaThresholdAlert(store, {
    workspaceId: null,
    metricName: info.metricName,
    label: `Global Monthly R2 Class ${opClass} Ops`,
    used: info.used + count,
    limit: info.cap,
    resetsAt: info.resetsAtIso,
  });
}

export async function checkWorkspaceDownloadBudget(
  store: RelayStore,
  workspaceId: string,
  limits: QuotaLimits = DEFAULT_BETA_QUOTAS,
): Promise<void> {
  const day = currentDayBucket();
  const used = await store.getUsageMetric(day.bucketKey, workspaceId, "file_downloads");
  if (used >= limits.maxDownloadsPerDayWorkspace) {
    await evaluateQuotaThresholdAlert(store, {
      workspaceId,
      metricName: "file_downloads",
      label: "Daily File Downloads",
      used,
      limit: limits.maxDownloadsPerDayWorkspace,
      resetsAt: day.resetsAtIso,
    });
    throw new RelayError(
      "QUOTA_EXCEEDED",
      `Workspace daily file download cap (${limits.maxDownloadsPerDayWorkspace}/day) reached.`,
      429,
      true,
      day.retryAfterSec,
      day.resetsAtIso,
    );
  }
}

export async function enforceAndTrackMutationQuota(
  store: RelayStore,
  workspaceId: string,
  kind: "agent" | "session" | "message" | "task" | "file_upload",
  bytesDelta = 0,
  customLimits?: QuotaLimits,
  globalMaxStorageBytesOverride?: number,
): Promise<void> {
  const limits = customLimits ?? DEFAULT_BETA_QUOTAS;
  const day = currentDayBucket();

  await checkGlobalMutationBudget(store, limits);

  if (kind === "agent") {
    const counts = await store.getWorkspaceResourceCounts(workspaceId);
    if (counts.agents >= limits.maxAgents) {
      await evaluateQuotaThresholdAlert(store, {
        workspaceId,
        metricName: "agents",
        label: "Registered Agents",
        used: counts.agents,
        limit: limits.maxAgents,
      });
      throw new RelayError("QUOTA_EXCEEDED", `Workspace agent cap (${limits.maxAgents}) reached.`, 429);
    }
    await evaluateQuotaThresholdAlert(store, {
      workspaceId,
      metricName: "agents",
      label: "Registered Agents",
      used: counts.agents + 1,
      limit: limits.maxAgents,
    });
    return;
  }

  if (kind === "session") {
    const counts = await store.getWorkspaceResourceCounts(workspaceId);
    if (counts.activeSessions >= limits.maxActiveSessions) {
      await evaluateQuotaThresholdAlert(store, {
        workspaceId,
        metricName: "active_sessions",
        label: "Active Sessions",
        used: counts.activeSessions,
        limit: limits.maxActiveSessions,
      });
      throw new RelayError("QUOTA_EXCEEDED", `Active session cap (${limits.maxActiveSessions}) reached.`, 429);
    }
    await evaluateQuotaThresholdAlert(store, {
      workspaceId,
      metricName: "active_sessions",
      label: "Active Sessions",
      used: counts.activeSessions + 1,
      limit: limits.maxActiveSessions,
    });
    return;
  }

  if (kind === "message") {
    const used = await store.getUsageMetric(day.bucketKey, workspaceId, "messages_sent");
    if (used >= limits.maxMessagesPerDay) {
      await evaluateQuotaThresholdAlert(store, {
        workspaceId,
        metricName: "messages_sent",
        label: "Daily Messages",
        used,
        limit: limits.maxMessagesPerDay,
        resetsAt: day.resetsAtIso,
      });
      throw new RelayError(
        "QUOTA_EXCEEDED",
        `Workspace daily message limit (${limits.maxMessagesPerDay}/day) exhausted.`,
        429,
        true,
        day.retryAfterSec,
        day.resetsAtIso,
      );
    }
    await store.incrementUsageMetrics(day.bucketKey, workspaceId, { messages_sent: 1 }, "measured");
    await evaluateQuotaThresholdAlert(store, {
      workspaceId,
      metricName: "messages_sent",
      label: "Daily Messages",
      used: used + 1,
      limit: limits.maxMessagesPerDay,
      resetsAt: day.resetsAtIso,
    });
    return;
  }

  if (kind === "task") {
    const [usedToday, counts] = await Promise.all([
      store.getUsageMetric(day.bucketKey, workspaceId, "tasks_created"),
      store.getWorkspaceResourceCounts(workspaceId),
    ]);
    if (usedToday >= limits.maxTasksPerDay) {
      await evaluateQuotaThresholdAlert(store, {
        workspaceId,
        metricName: "tasks_created",
        label: "Daily Tasks",
        used: usedToday,
        limit: limits.maxTasksPerDay,
        resetsAt: day.resetsAtIso,
      });
      throw new RelayError(
        "QUOTA_EXCEEDED",
        `Workspace daily task limit (${limits.maxTasksPerDay}/day) exhausted. In-flight tasks can still complete.`,
        429,
        true,
        day.retryAfterSec,
        day.resetsAtIso,
      );
    }
    if (counts.openTasks >= limits.maxOpenTasks) {
      throw new RelayError(
        "QUOTA_EXCEEDED",
        `Workspace concurrent open task limit (${limits.maxOpenTasks}) reached.`,
        429,
      );
    }
    await store.incrementUsageMetrics(day.bucketKey, workspaceId, { tasks_created: 1 }, "measured");
    await evaluateQuotaThresholdAlert(store, {
      workspaceId,
      metricName: "tasks_created",
      label: "Daily Tasks",
      used: usedToday + 1,
      limit: limits.maxTasksPerDay,
      resetsAt: day.resetsAtIso,
    });
    return;
  }

  if (kind === "file_upload") {
    const effectiveMaxFileBytes = Math.min(limits.maxFileSizeBytes, PLATFORM_HARD_STORAGE_CEILINGS.maxFileSizeBytes);
    if (bytesDelta > effectiveMaxFileBytes) {
      throw new RelayError(
        "VALIDATION_ERROR",
        `Single file size (${bytesDelta} bytes) exceeds limit (${effectiveMaxFileBytes} bytes).`,
        413,
      );
    }

    await checkStorageOpsHeadroom(store, "A", 1);

    const [uploadSlotsToday, counts, globalTotals] = await Promise.all([
      store.getUsageMetric(day.bucketKey, workspaceId, "file_upload_slots"),
      store.getWorkspaceResourceCounts(workspaceId),
      store.getGlobalStorageTotals(),
    ]);

    if (uploadSlotsToday >= limits.maxUploadsPerDayWorkspace) {
      await evaluateQuotaThresholdAlert(store, {
        workspaceId,
        metricName: "file_upload_slots",
        label: "Daily File Upload Slots",
        used: uploadSlotsToday,
        limit: limits.maxUploadsPerDayWorkspace,
        resetsAt: day.resetsAtIso,
      });
      throw new RelayError(
        "QUOTA_EXCEEDED",
        `Workspace daily upload slot limit (${limits.maxUploadsPerDayWorkspace}/day) reached.`,
        429,
        true,
        day.retryAfterSec,
        day.resetsAtIso,
      );
    }

    if (counts.activeFiles + 1 > limits.maxActiveFilesPerWorkspace) {
      await evaluateQuotaThresholdAlert(store, {
        workspaceId,
        metricName: "active_files",
        label: "Active Files",
        used: counts.activeFiles,
        limit: limits.maxActiveFilesPerWorkspace,
      });
      throw new RelayError(
        "QUOTA_EXCEEDED",
        `Workspace active file count limit (${limits.maxActiveFilesPerWorkspace}) reached. Delete old files first.`,
        429,
      );
    }

    if (counts.activeStorageBytes + bytesDelta > limits.maxStorageBytes) {
      await evaluateQuotaThresholdAlert(store, {
        workspaceId,
        metricName: "storage_bytes",
        label: "File Storage",
        used: counts.activeStorageBytes,
        limit: limits.maxStorageBytes,
      });
      throw new RelayError(
        "QUOTA_EXCEEDED",
        `Workspace storage quota (${limits.maxStorageBytes} bytes) would be exceeded. Delete expired files or free space.`,
        429,
      );
    }

    const effectiveGlobalStorageCap = Math.min(
      globalMaxStorageBytesOverride ?? PLATFORM_HARD_STORAGE_CEILINGS.globalMaxStorageBytes,
      PLATFORM_HARD_STORAGE_CEILINGS.globalMaxStorageBytes,
    );
    if (globalTotals.activeBytes + bytesDelta > effectiveGlobalStorageCap) {
      await evaluateQuotaThresholdAlert(store, {
        workspaceId: null,
        metricName: "global_storage_bytes",
        label: "Global Platform Object Storage",
        used: globalTotals.activeBytes,
        limit: effectiveGlobalStorageCap,
      });
      throw new RelayError(
        "QUOTA_EXCEEDED",
        `Global platform storage safety ceiling (${effectiveGlobalStorageCap} bytes) reached to prevent billing overage.`,
        429,
      );
    }

    await Promise.all([
      store.incrementUsageMetrics(day.bucketKey, workspaceId, { file_upload_slots: 1 }, "measured"),
      evaluateQuotaThresholdAlert(store, {
        workspaceId,
        metricName: "storage_bytes",
        label: "File Storage",
        used: counts.activeStorageBytes + bytesDelta,
        limit: limits.maxStorageBytes,
      }),
      evaluateQuotaThresholdAlert(store, {
        workspaceId: null,
        metricName: "global_storage_bytes",
        label: "Global Platform Object Storage",
        used: globalTotals.activeBytes + bytesDelta,
        limit: effectiveGlobalStorageCap,
      }),
    ]);
  }
}

export async function getWorkspaceUsageSummary(
  store: RelayStore,
  workspaceId: string,
  limits: QuotaLimits = DEFAULT_BETA_QUOTAS,
  globalMaxStorageBytesOverride?: number,
): Promise<{
  observed_at: string;
  resets_at: string;
  items: Array<{
    metric: string;
    used: number | null;
    limit: number | null;
    percent: number | null;
    source: SignalSource;
    burn_rate_per_hour?: number | null;
    estimated_exhaustion_at?: string | null;
    forecast_source?: "estimated" | null;
  }>;
}> {
  const now = Date.now();
  const day = currentDayBucket(now);
  const month = currentMonthBucket(now);
  const dNow = new Date(now);
  const startOfUtcDay = Date.UTC(dNow.getUTCFullYear(), dNow.getUTCMonth(), dNow.getUTCDate(), 0, 0, 0);
  const elapsedHours = Math.max((now - startOfUtcDay) / 3_600_000, 1 / 60);
  const nextResetMs = new Date(day.resetsAtIso).getTime();

  const forecast = (used: number, limit: number) => {
    if (used <= 0 || limit <= 0) {
      return { burn_rate_per_hour: 0, estimated_exhaustion_at: null, forecast_source: null as "estimated" | null };
    }
    const ratePerHour = Math.round((used / elapsedHours) * 100) / 100;
    if (used >= limit) {
      return { burn_rate_per_hour: ratePerHour, estimated_exhaustion_at: new Date(now).toISOString(), forecast_source: "estimated" as const };
    }
    const msLeft = ((limit - used) / (used / elapsedHours)) * 3_600_000;
    const exhaustionMs = now + msLeft;
    return {
      burn_rate_per_hour: ratePerHour,
      estimated_exhaustion_at: exhaustionMs < nextResetMs ? new Date(exhaustionMs).toISOString() : null,
      forecast_source: "estimated" as const,
    };
  };

  const [counts, metrics, globalReqs, globalStorage, globalClassAOps, globalClassBOps] = await Promise.all([
    store.getWorkspaceResourceCounts(workspaceId),
    store.getUsageMetricsForBucket(day.bucketKey, workspaceId),
    store.getUsageMetric(day.bucketKey, "__global__", "api_requests"),
    store.getGlobalStorageTotals(),
    store.getUsageMetric(month.bucketKey, "__global__", "r2_class_a_ops"),
    store.getUsageMetric(month.bucketKey, "__global__", "r2_class_b_ops"),
  ]);

  const byName = new Map(metrics.map((m) => [m.metric_name, m.value]));
  const apiReqs = byName.get("api_requests") ?? 0;
  const messagesSent = byName.get("messages_sent") ?? 0;
  const tasksCreated = byName.get("tasks_created") ?? 0;
  const fileBytesXfer = byName.get("file_bytes_transferred") ?? 0;
  const fileUploadSlots = byName.get("file_upload_slots") ?? 0;
  const fileDownloads = byName.get("file_downloads") ?? 0;
  const effectiveGlobalStorageCap = Math.min(
    globalMaxStorageBytesOverride ?? PLATFORM_HARD_STORAGE_CEILINGS.globalMaxStorageBytes,
    PLATFORM_HARD_STORAGE_CEILINGS.globalMaxStorageBytes,
  );

  return {
    observed_at: new Date(now).toISOString(),
    resets_at: day.resetsAtIso,
    items: [
      {
        metric: "workspace_api_requests_daily",
        used: apiReqs,
        limit: limits.maxRequestsPerDayWorkspace,
        percent: Math.round((apiReqs / limits.maxRequestsPerDayWorkspace) * 100),
        source: "measured",
        ...forecast(apiReqs, limits.maxRequestsPerDayWorkspace),
      },
      {
        metric: "messages_daily",
        used: messagesSent,
        limit: limits.maxMessagesPerDay,
        percent: Math.round((messagesSent / limits.maxMessagesPerDay) * 100),
        source: "measured",
        ...forecast(messagesSent, limits.maxMessagesPerDay),
      },
      {
        metric: "tasks_daily",
        used: tasksCreated,
        limit: limits.maxTasksPerDay,
        percent: Math.round((tasksCreated / limits.maxTasksPerDay) * 100),
        source: "measured",
        ...forecast(tasksCreated, limits.maxTasksPerDay),
      },
      {
        metric: "open_tasks",
        used: counts.openTasks,
        limit: limits.maxOpenTasks,
        percent: Math.round((counts.openTasks / limits.maxOpenTasks) * 100),
        source: "measured",
      },
      {
        metric: "registered_agents",
        used: counts.agents,
        limit: limits.maxAgents,
        percent: Math.round((counts.agents / limits.maxAgents) * 100),
        source: "measured",
      },
      {
        metric: "active_sessions",
        used: counts.activeSessions,
        limit: limits.maxActiveSessions,
        percent: Math.round((counts.activeSessions / limits.maxActiveSessions) * 100),
        source: "measured",
      },
      {
        metric: "storage_bytes",
        used: counts.activeStorageBytes,
        limit: limits.maxStorageBytes,
        percent: Math.round((counts.activeStorageBytes / limits.maxStorageBytes) * 100),
        source: "measured",
      },
      {
        metric: "active_files",
        used: counts.activeFiles,
        limit: limits.maxActiveFilesPerWorkspace,
        percent: Math.round((counts.activeFiles / limits.maxActiveFilesPerWorkspace) * 100),
        source: "measured",
      },
      {
        metric: "file_uploads_daily",
        used: fileUploadSlots,
        limit: limits.maxUploadsPerDayWorkspace,
        percent: Math.round((fileUploadSlots / limits.maxUploadsPerDayWorkspace) * 100),
        source: "measured",
      },
      {
        metric: "file_downloads_daily",
        used: fileDownloads,
        limit: limits.maxDownloadsPerDayWorkspace,
        percent: Math.round((fileDownloads / limits.maxDownloadsPerDayWorkspace) * 100),
        source: "measured",
      },
      {
        metric: "file_bytes_transferred_daily",
        used: fileBytesXfer,
        limit: null,
        percent: null,
        source: "measured",
      },
      {
        metric: "platform_storage_bytes",
        used: globalStorage.activeBytes,
        limit: effectiveGlobalStorageCap,
        percent: Math.round((globalStorage.activeBytes / effectiveGlobalStorageCap) * 100),
        source: "measured",
      },
      {
        metric: "platform_r2_class_a_ops_monthly",
        used: globalClassAOps,
        limit: PLATFORM_HARD_STORAGE_CEILINGS.globalMonthlyClassAOpsCap,
        percent: Math.round((globalClassAOps / PLATFORM_HARD_STORAGE_CEILINGS.globalMonthlyClassAOpsCap) * 100),
        source: "measured",
      },
      {
        metric: "platform_r2_class_b_ops_monthly",
        used: globalClassBOps,
        limit: PLATFORM_HARD_STORAGE_CEILINGS.globalMonthlyClassBOpsCap,
        percent: Math.round((globalClassBOps / PLATFORM_HARD_STORAGE_CEILINGS.globalMonthlyClassBOpsCap) * 100),
        source: "measured",
      },
      {
        metric: "platform_worker_requests_daily",
        used: globalReqs,
        limit: limits.globalDailyRequestCap,
        percent: Math.round((globalReqs / limits.globalDailyRequestCap) * 100),
        source: "estimated",
      },
      {
        metric: "external_provider_quotas",
        used: null,
        limit: null,
        percent: null,
        source: "unavailable",
      },
    ],
  };
}
