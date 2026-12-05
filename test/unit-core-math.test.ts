import { describe, expect, it } from "vitest";
import { parseWorkspacePolicy } from "../src/core/governance";
import { DEFAULT_BETA_QUOTAS, parseQuotaProfile } from "../src/core/quotas";
import { computeRetryBackoffMs } from "../src/core/reliability";
import { canTransitionTask, isTerminalTaskState } from "../src/domain/task-machine";
import { signHmacToken, verifyHmacToken } from "../src/lib/crypto";

describe("Pure Unit Tests: State Machine, Backoff, Quotas, Policies & Crypto", () => {
  it("enforces strict 12-state task transition graph and terminal states", () => {
    expect(canTransitionTask("CREATED", "VALIDATED")).toBe(true);
    expect(canTransitionTask("VALIDATED", "QUEUED")).toBe(true);
    expect(canTransitionTask("QUEUED", "RUNNING")).toBe(false);
    expect(canTransitionTask("DELIVERED", "COMPLETED")).toBe(false);
    expect(canTransitionTask("ACKNOWLEDGED", "RUNNING")).toBe(true);
    expect(canTransitionTask("RUNNING", "UNKNOWN")).toBe(true);
    expect(canTransitionTask("UNKNOWN", "COMPLETED")).toBe(true);
    expect(canTransitionTask("UNKNOWN", "RUNNING")).toBe(false);

    expect(isTerminalTaskState("COMPLETED")).toBe(true);
    expect(isTerminalTaskState("FAILED")).toBe(true);
    expect(isTerminalTaskState("CANCELLED")).toBe(true);
    expect(isTerminalTaskState("UNKNOWN")).toBe(false);
  });

  it("computes bounded exponential retry backoff with +-20% jitter", () => {
    expect(computeRetryBackoffMs(1, 0)).toBe(24_000);
    expect(computeRetryBackoffMs(1, 0.5)).toBe(30_000);
    expect(computeRetryBackoffMs(1, 1)).toBe(36_000);
    expect(computeRetryBackoffMs(3, 0.5)).toBe(120_000);
    expect(computeRetryBackoffMs(10, 0.5)).toBe(480_000);
    expect(computeRetryBackoffMs(10, 1)).toBe(576_000);
  });

  it("parses quota profiles and governance policies with safe defaults", () => {
    expect(parseQuotaProfile("{invalid")).toEqual(DEFAULT_BETA_QUOTAS);
    expect(parseQuotaProfile(JSON.stringify({ maxMessagesPerDay: 42 })).maxMessagesPerDay).toBe(42);

    const defPol = parseWorkspacePolicy(undefined);
    expect(defPol.allowCloudExecution).toBe(false);
    expect(defPol.requireApprovalForCommands).toBe(false);
    expect(defPol.auditRetentionDays).toBe(90);
  });

  it("signs HMAC tokens and rejects tampered payloads", async () => {
    const token = await signHmacToken({ sub: "task_1", workspace_id: "ws_1" }, "super-secret-signing-key-123");
    const verified = await verifyHmacToken<{ sub: string; workspace_id: string }>(token, "super-secret-signing-key-123");
    expect(verified).toEqual({ sub: "task_1", workspace_id: "ws_1" });

    const [body, sig] = token.split(".");
    const tampered = `${body}x.${sig}`;
    expect(await verifyHmacToken(tampered, "super-secret-signing-key-123")).toBeNull();
    expect(await verifyHmacToken(token, "wrong-secret")).toBeNull();
  });
});
