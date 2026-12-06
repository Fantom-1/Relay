import { AgentAuthContext, FileRecord, RelayError } from "../domain/types";
import { generateId, generateOpaqueToken, signHmacToken, verifyHmacToken } from "../lib/crypto";
import type { BlobStore } from "../ports/blob";
import type { RelayStore } from "../ports/store";
import {
  checkWorkspaceDownloadBudget,
  currentDayBucket,
  currentMonthBucket,
  enforceAndTrackMutationQuota,
  enforceAndTrackStorageOps,
  getWorkspaceQuotaLimits,
  QuotaLimits,
} from "./quotas";

const DEFAULT_FILE_RETENTION_DAYS = 7;
const SIGNED_UPLOAD_TTL_MS = 5 * 60 * 1000; // 5 min
const SIGNED_DOWNLOAD_TTL_MS = 2 * 60 * 1000; // 2 min
const MAX_UPLOAD_ATTEMPTS_PER_SLOT = 3;

const BLOCKED_MIME_TYPES = new Set([
  "application/x-msdownload",
  "application/x-dosexec",
  "application/x-executable",
  "application/x-sh",
  "application/x-msi",
  "application/x-bat",
  "application/javascript",
  "text/javascript",
  "application/ecmascript",
  "text/html",
  "application/xhtml+xml",
  "image/svg+xml",
  "application/java-archive",
  "application/vnd.microsoft.portable-executable",
]);

const BLOCKED_FILE_EXTENSIONS = [
  ".exe",
  ".dll",
  ".bat",
  ".cmd",
  ".ps1",
  ".psm1",
  ".sh",
  ".bash",
  ".msi",
  ".scr",
  ".com",
  ".vbs",
  ".vbe",
  ".js",
  ".mjs",
  ".cjs",
  ".jar",
  ".html",
  ".htm",
  ".xhtml",
  ".svg",
  ".hta",
  ".lnk",
  ".pif",
  ".cpl",
  ".reg",
];

export type TransferTokenClaims = {
  purpose: "upload" | "download";
  file_id: string;
  workspace_id: string;
  r2_key: string;
  mime_type: string;
  max_bytes: number;
  expected_sha256: string | null;
  exp: number;
};

export async function getSigningSecret(store: RelayStore, configuredSecret?: string): Promise<string> {
  if (configuredSecret && configuredSecret.length >= 16) return configuredSecret;
  const existing = await store.getSystemState("hmac_signing_secret");
  if (existing) return existing;
  const generated = generateOpaqueToken("rly_sig");
  await store.setSystemState("hmac_signing_secret", generated);
  return generated;
}

export async function createFileUploadSession(
  store: RelayStore,
  auth: AgentAuthContext,
  input: {
    origin: string;
    signingSecret?: string;
    filename: string;
    mimeType: string;
    sizeBytes: number;
    sha256?: string;
    sessionId?: string;
    taskId?: string;
    retentionDays?: number;
    limits?: QuotaLimits;
    globalMaxStorageBytes?: number;
  },
): Promise<{ file: FileRecord; uploadUrl: string; expiresAt: number }> {
  const filename = input.filename.trim();
  const lowerFilename = filename.toLowerCase();
  const mimeType = input.mimeType.trim().toLowerCase().split(";")[0].trim();
  if (!filename || filename.includes("..") || filename.includes("/") || filename.includes("\\")) {
    throw new RelayError("VALIDATION_ERROR", "Invalid filename.", 400);
  }
  if (filename.endsWith(".") || BLOCKED_FILE_EXTENSIONS.some((ext) => lowerFilename.endsWith(ext))) {
    throw new RelayError("VALIDATION_ERROR", `File extension on '${filename}' is blocked for security.`, 400);
  }
  if (!mimeType || BLOCKED_MIME_TYPES.has(mimeType)) {
    throw new RelayError("VALIDATION_ERROR", `MIME type '${mimeType}' is not permitted.`, 400);
  }
  if (!Number.isInteger(input.sizeBytes) || input.sizeBytes <= 0) {
    throw new RelayError("VALIDATION_ERROR", "size_bytes must be a positive integer.", 400);
  }
  if (input.sha256 && !/^[0-9a-f]{64}$/i.test(input.sha256)) {
    throw new RelayError("VALIDATION_ERROR", "sha256 must be a 64-character hex SHA-256 digest.", 400);
  }

  if (input.sessionId) {
    const members = await store.getSessionMembers(auth.workspace_id, input.sessionId, false);
    if (!members.some((m) => m.agent_id === auth.agent_id)) {
      throw new RelayError("FORBIDDEN_SESSION", "Caller is not an active member of target session.", 403);
    }
  }

  if (input.taskId) {
    const task = await store.getTaskInWorkspace(auth.workspace_id, input.taskId);
    if (!task) throw new RelayError("NOT_FOUND", `Task '${input.taskId}' not found.`, 404);
    if (task.sender_agent_id !== auth.agent_id && task.recipient_agent_id !== auth.agent_id) {
      throw new RelayError("FORBIDDEN_SESSION", "Caller is not authorized on target task.", 403);
    }
  }

  const limits = input.limits ?? (await getWorkspaceQuotaLimits(store, auth.workspace_id));
  await enforceAndTrackMutationQuota(
    store,
    auth.workspace_id,
    "file_upload",
    input.sizeBytes,
    limits,
    input.globalMaxStorageBytes,
  );

  const fileId = generateId("file");
  const r2Key = `workspaces/${auth.workspace_id}/files/${fileId}/${filename}`;
  const retentionDays = Math.min(Math.max(input.retentionDays ?? DEFAULT_FILE_RETENTION_DAYS, 1), 30);
  const expiresAt = Date.now() + retentionDays * 24 * 60 * 60 * 1000;

  const file = await store.createFileRecord({
    fileId,
    workspaceId: auth.workspace_id,
    sessionId: input.sessionId ?? null,
    taskId: input.taskId ?? null,
    uploadedByAgentId: auth.agent_id,
    r2Key,
    filename,
    mimeType,
    sizeBytes: input.sizeBytes,
    expectedSha256: input.sha256?.toLowerCase() ?? null,
    expiresAt,
  });

  const secret = await getSigningSecret(store, input.signingSecret);
  const tokenExp = Date.now() + SIGNED_UPLOAD_TTL_MS;
  const token = await signHmacToken<TransferTokenClaims>(
    {
      purpose: "upload",
      file_id: file.file_id,
      workspace_id: auth.workspace_id,
      r2_key: r2Key,
      mime_type: mimeType,
      max_bytes: Math.min(input.sizeBytes, limits.maxFileSizeBytes),
      expected_sha256: file.expected_sha256,
      exp: tokenExp,
    },
    secret,
  );

  await store.recordAudit({
    workspaceId: auth.workspace_id,
    actorType: "agent",
    actorId: auth.agent_id,
    eventType: "file.upload_created",
    resourceType: "file",
    resourceId: file.file_id,
    outcome: "allow",
    metadata: { size_bytes: input.sizeBytes, mime_type: mimeType },
  });

  return {
    file,
    uploadUrl: `${input.origin}/api/v1/files/transfer/upload/${encodeURIComponent(token)}`,
    expiresAt: tokenExp,
  };
}

export async function handleSignedUpload(
  store: RelayStore,
  blobStore: BlobStore,
  input: { token: string; signingSecret?: string; body: ReadableStream<Uint8Array> | null; contentLength?: number },
): Promise<{ file_id: string; size: number; sha256: string | null }> {
  const secret = await getSigningSecret(store, input.signingSecret);
  const claims = await verifyHmacToken<TransferTokenClaims>(input.token, secret);
  if (!claims || claims.purpose !== "upload" || claims.exp < Date.now()) {
    throw new RelayError("UNAUTHORIZED", "Upload token is invalid or expired.", 401);
  }
  if (!input.body) {
    throw new RelayError("VALIDATION_ERROR", "Request body stream is required.", 400);
  }
  if (input.contentLength !== undefined && input.contentLength > claims.max_bytes) {
    throw new RelayError("VALIDATION_ERROR", `Content-Length exceeds max allowed ${claims.max_bytes} bytes.`, 413);
  }

  const file = await store.getFileInWorkspace(claims.workspace_id, claims.file_id);
  if (!file || (file.status !== "PENDING_UPLOAD" && file.status !== "FAILED")) {
    throw new RelayError("CONFLICT", "File is not awaiting upload.", 409);
  }
  if (file.put_completed === 1) {
    throw new RelayError("CONFLICT", "Upload URL has already been completed; allocate a new file slot.", 409);
  }

  const claim = await store.claimFileUploadAttempt(claims.workspace_id, file.file_id, MAX_UPLOAD_ATTEMPTS_PER_SLOT);
  if (!claim.allowed) {
    const latest = await store.getFileInWorkspace(claims.workspace_id, file.file_id);
    if (latest?.put_completed === 1) {
      throw new RelayError("CONFLICT", "Upload URL has already been completed; allocate a new file slot.", 409);
    }
    throw new RelayError(
      "RATE_LIMITED",
      `Maximum upload attempts (${MAX_UPLOAD_ATTEMPTS_PER_SLOT}) exceeded for this file slot.`,
      429,
    );
  }

  // Charge Class A op cap BEFORE hitting R2 object storage
  await enforceAndTrackStorageOps(store, "A", 1);

  try {
    const meta = await blobStore.putStream({
      key: claims.r2_key,
      stream: input.body,
      contentType: claims.mime_type,
      expectedSha256Hex: claims.expected_sha256 ?? undefined,
      maxBytes: claims.max_bytes,
      contentLength: input.contentLength,
    });
    await store.markFilePutCompleted(claims.workspace_id, file.file_id);
    return { file_id: file.file_id, size: meta.size, sha256: meta.sha256Hex };
  } catch (err) {
    await store.markFileStatus(claims.workspace_id, file.file_id, "FAILED");
    throw err;
  }
}

export async function completeFileUpload(
  store: RelayStore,
  blobStore: BlobStore,
  auth: AgentAuthContext,
  fileId: string,
): Promise<FileRecord> {
  const file = await store.getFileInWorkspace(auth.workspace_id, fileId);
  if (!file) throw new RelayError("NOT_FOUND", `File '${fileId}' not found in workspace.`, 404);
  if (file.uploaded_by_agent_id !== auth.agent_id) {
    throw new RelayError("FORBIDDEN_ROLE", "Only the uploading agent may complete this upload.", 403);
  }
  if (file.status === "READY") return file;
  if (file.status === "EXPIRED" || file.status === "DELETED") {
    throw new RelayError("CONFLICT", `File '${fileId}' is '${file.status}' and cannot be finalized.`, 409);
  }

  await enforceAndTrackStorageOps(store, "B", 1);
  const head = await blobStore.head(file.r2_key);
  if (!head) {
    throw new RelayError("VALIDATION_ERROR", "Uploaded object not found in object storage; upload bytes first.", 400);
  }
  if (head.size > file.size_bytes) {
    await blobStore.delete(file.r2_key);
    await store.markFileStatus(auth.workspace_id, fileId, "FAILED");
    throw new RelayError("VALIDATION_ERROR", "Uploaded object size exceeds declared limit.", 400);
  }
  const actualSha = head.sha256Hex ?? "";
  if (file.expected_sha256 && actualSha && actualSha !== file.expected_sha256) {
    await blobStore.delete(file.r2_key);
    await store.markFileStatus(auth.workspace_id, fileId, "FAILED");
    throw new RelayError("VALIDATION_ERROR", "Uploaded object SHA-256 mismatch.", 400);
  }

  const ready = await store.markFileReady({
    workspaceId: auth.workspace_id,
    fileId: file.file_id,
    actualSizeBytes: head.size,
    actualSha256: actualSha || file.expected_sha256 || "unverified",
  });

  const day = currentDayBucket();
  await store.incrementUsageMetrics(
    day.bucketKey,
    auth.workspace_id,
    { file_uploads: 1, file_bytes_transferred: head.size },
    "measured",
  );

  await store.recordAudit({
    workspaceId: auth.workspace_id,
    actorType: "agent",
    actorId: auth.agent_id,
    eventType: "file.upload_completed",
    resourceType: "file",
    resourceId: file.file_id,
    outcome: "allow",
    metadata: { size_bytes: head.size, sha256: ready.actual_sha256 },
  });

  return ready;
}

export async function authorizeFileRead(
  store: RelayStore,
  auth: AgentAuthContext,
  fileId: string,
): Promise<FileRecord> {
  const file = await store.getFileInWorkspace(auth.workspace_id, fileId);
  if (!file || file.status === "DELETED" || file.status === "EXPIRED") {
    await store.recordAudit({
      workspaceId: auth.workspace_id,
      actorType: "agent",
      actorId: auth.agent_id,
      eventType: "file.access_denied",
      resourceType: "file",
      resourceId: fileId,
      outcome: "deny",
    });
    throw new RelayError("NOT_FOUND", `File '${fileId}' not found or expired.`, 404);
  }

  if (file.expires_at < Date.now()) {
    await store.markFileStatus(auth.workspace_id, file.file_id, "EXPIRED");
    throw new RelayError("NOT_FOUND", "File has expired.", 404);
  }

  if (file.uploaded_by_agent_id !== auth.agent_id) {
    if (file.session_id) {
      const members = await store.getSessionMembers(auth.workspace_id, file.session_id, false);
      if (!members.some((m) => m.agent_id === auth.agent_id)) {
        await store.recordAudit({
          workspaceId: auth.workspace_id,
          actorType: "agent",
          actorId: auth.agent_id,
          eventType: "file.access_denied",
          resourceType: "file",
          resourceId: fileId,
          outcome: "deny",
        });
        throw new RelayError("FORBIDDEN_SESSION", "Agent is not authorized for this file's session.", 403);
      }
    } else if (file.task_id) {
      const task = await store.getTaskInWorkspace(auth.workspace_id, file.task_id);
      if (!task || (task.sender_agent_id !== auth.agent_id && task.recipient_agent_id !== auth.agent_id)) {
        throw new RelayError("FORBIDDEN_SESSION", "Agent is not authorized for this file's task.", 403);
      }
    }
  }

  return file;
}

export async function authorizeReadyFiles(
  store: RelayStore,
  auth: AgentAuthContext,
  fileIds?: string[],
): Promise<string[]> {
  if (!fileIds || fileIds.length === 0) return [];
  const uniqueIds = Array.from(new Set(fileIds));
  for (const fileId of uniqueIds) {
    const file = await authorizeFileRead(store, auth, fileId);
    if (file.status !== "READY") {
      throw new RelayError("CONFLICT", `Attached file '${fileId}' is '${file.status}', must be READY.`, 409);
    }
  }
  return uniqueIds;
}

export async function createFileDownloadSession(
  store: RelayStore,
  auth: AgentAuthContext,
  input: { origin: string; signingSecret?: string; fileId: string; limits?: QuotaLimits },
): Promise<{ file: FileRecord; downloadUrl: string; expiresAt: number }> {
  const file = await authorizeFileRead(store, auth, input.fileId);
  if (file.status !== "READY") {
    throw new RelayError("CONFLICT", `File '${file.file_id}' is '${file.status}', not READY for download.`, 409);
  }

  const limits = input.limits ?? (await getWorkspaceQuotaLimits(store, auth.workspace_id));
  await checkWorkspaceDownloadBudget(store, auth.workspace_id, limits);

  const secret = await getSigningSecret(store, input.signingSecret);
  const exp = Date.now() + SIGNED_DOWNLOAD_TTL_MS;
  const token = await signHmacToken<TransferTokenClaims>(
    {
      purpose: "download",
      file_id: file.file_id,
      workspace_id: auth.workspace_id,
      r2_key: file.r2_key,
      mime_type: file.mime_type,
      max_bytes: file.size_bytes,
      expected_sha256: file.actual_sha256,
      exp,
    },
    secret,
  );

  await store.recordAudit({
    workspaceId: auth.workspace_id,
    actorType: "agent",
    actorId: auth.agent_id,
    eventType: "file.download_issued",
    resourceType: "file",
    resourceId: file.file_id,
    outcome: "allow",
  });

  return {
    file,
    downloadUrl: `${input.origin}/api/v1/files/transfer/download/${encodeURIComponent(token)}`,
    expiresAt: exp,
  };
}

export async function handleSignedDownload(
  store: RelayStore,
  blobStore: BlobStore,
  input: { token: string; signingSecret?: string },
): Promise<{ body: ReadableStream<Uint8Array>; filename: string; mimeType: string; sizeBytes: number; sha256: string | null }> {
  const secret = await getSigningSecret(store, input.signingSecret);
  const claims = await verifyHmacToken<TransferTokenClaims>(input.token, secret);
  if (!claims || claims.purpose !== "download" || claims.exp < Date.now()) {
    throw new RelayError("UNAUTHORIZED", "Download token is invalid or expired.", 401);
  }

  const file = await store.getFileInWorkspace(claims.workspace_id, claims.file_id);
  if (!file || file.status !== "READY" || file.expires_at < Date.now()) {
    throw new RelayError("NOT_FOUND", "File is unavailable or expired.", 404);
  }

  const limits = await getWorkspaceQuotaLimits(store, claims.workspace_id);
  await checkWorkspaceDownloadBudget(store, claims.workspace_id, limits);
  await enforceAndTrackStorageOps(store, "B", 1);

  const obj = await blobStore.getStream(claims.r2_key);
  if (!obj) {
    throw new RelayError("NOT_FOUND", "Object missing from storage.", 404);
  }

  const day = currentDayBucket();
  await store.incrementUsageMetrics(
    day.bucketKey,
    claims.workspace_id,
    { file_downloads: 1, file_bytes_transferred: obj.meta.size },
    "measured",
  );

  return {
    body: obj.body,
    filename: file.filename,
    mimeType: file.mime_type,
    sizeBytes: obj.meta.size,
    sha256: file.actual_sha256,
  };
}

export async function deleteWorkspaceFile(
  store: RelayStore,
  blobStore: BlobStore,
  workspaceId: string,
  actorType: "user" | "agent",
  actorId: string,
  fileId: string,
): Promise<void> {
  const file = await store.getFileInWorkspace(workspaceId, fileId);
  if (!file || file.status === "DELETED") {
    throw new RelayError("NOT_FOUND", "File not found.", 404);
  }
  await blobStore.delete(file.r2_key);
  await store.markFileStatus(workspaceId, fileId, "DELETED");
  const month = currentMonthBucket();
  await store.incrementUsageMetrics(month.bucketKey, "__global__", { r2_class_a_ops: 1 }, "measured");
  await store.recordAudit({
    workspaceId,
    actorType,
    actorId,
    eventType: "file.deleted",
    resourceType: "file",
    resourceId: fileId,
    outcome: "allow",
  });
}
