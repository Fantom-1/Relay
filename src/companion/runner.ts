export type CompanionInboxItem = {
  delivery_id: string;
  session_id: string;
  message_id: string;
  sender_agent_id: string;
  kind: "message" | "command" | "system_notice";
  body: string;
  file_ids_json?: string;
  task_id: string | null;
  metadata_json: string;
  delivery_state: string;
};

export type CompanionTaskOutcome = {
  ok: boolean;
  result?: string;
  error?: string;
};

export type CompanionRunnerOptions = {
  mcpUrl: string;
  token: string;
  fetchImpl?: typeof fetch;
  heartbeatIntervalMs?: number;
  pollIntervalMs?: number;
  onTask?: (
    item: CompanionInboxItem,
    reportProgress: (note: string) => Promise<void>,
  ) => Promise<CompanionTaskOutcome>;
  onProbe?: (item: CompanionInboxItem) => Promise<string>;
  onMessage?: (item: CompanionInboxItem) => Promise<void>;
  onLog?: (level: "info" | "warn" | "error", msg: string, meta?: Record<string, unknown>) => void;
};

export class RelayMcpClient {
  private requestCounter = 0;
  private readonly fetchFn: typeof fetch;
  private readonly mcpUrl: string;
  private readonly token: string;

  constructor(
    mcpUrl: string,
    token: string,
    fetchImpl?: typeof fetch,
  ) {
    this.mcpUrl = mcpUrl;
    this.token = token;
    this.fetchFn = fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
  }

  async callTool<T = Record<string, unknown>>(name: string, args: Record<string, unknown> = {}): Promise<T> {
    this.requestCounter += 1;
    const res = await this.fetchFn(this.mcpUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${this.token}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: this.requestCounter,
        method: "tools/call",
        params: { name, arguments: args },
      }),
    });

    if (!res.ok) {
      const txt = await res.text().catch(() => "");
      throw new Error(`MCP HTTP ${res.status}: ${txt}`);
    }

    const payload = (await res.json()) as {
      error?: { message?: string };
      result?: { isError?: boolean; content?: Array<{ text?: string }> };
    };
    if (payload.error) {
      throw new Error(payload.error.message ?? "MCP protocol error");
    }
    const text = payload.result?.content?.[0]?.text ?? "{}";
    const parsed = JSON.parse(text) as T & { error?: { code?: string; message?: string; retry_after_sec?: number } };
    if (payload.result?.isError) {
      const errCode = parsed.error?.code ?? "MCP_TOOL_ERROR";
      const errMsg = parsed.error?.message ?? text;
      const err = new Error(`${errCode}: ${errMsg}`) as Error & { code?: string; retryAfterSec?: number };
      err.code = errCode;
      err.retryAfterSec = parsed.error?.retry_after_sec;
      throw err;
    }
    return parsed;
  }
}

/**
 * Local Companion Runtime (Post-Beta):
 * Maintains streaming heartbeats, pulls durable Relay inbox safely, acknowledges items,
 * executes local handlers only for confirmed non-terminal/non-UNKNOWN tasks, and posts progress/completion.
 */
export class RelayCompanionRunner {
  private readonly opts: CompanionRunnerOptions;
  private readonly client: RelayMcpClient;
  private readonly heartbeatIntervalMs: number;
  private readonly pollIntervalMs: number;
  private lastHeartbeatAt = 0;
  private running = false;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private readonly processedDeliveryIds = new Set<string>();

  constructor(opts: CompanionRunnerOptions) {
    this.opts = opts;
    this.client = new RelayMcpClient(opts.mcpUrl, opts.token, opts.fetchImpl);
    this.heartbeatIntervalMs = opts.heartbeatIntervalMs ?? 30_000;
    this.pollIntervalMs = opts.pollIntervalMs ?? 5_000;
  }

  private log(level: "info" | "warn" | "error", msg: string, meta?: Record<string, unknown>) {
    this.opts.onLog?.(level, msg, meta);
  }

  async sendHeartbeat(status: "AVAILABLE" | "BUSY" = "AVAILABLE"): Promise<void> {
    await this.client.callTool("report_heartbeat", { status });
    this.lastHeartbeatAt = Date.now();
  }

  async pollOnce(): Promise<{ processed: number }> {
    const now = Date.now();
    if (now - this.lastHeartbeatAt >= this.heartbeatIntervalMs) {
      await this.sendHeartbeat("AVAILABLE");
    }

    const inbox = await this.client.callTool<{ items: CompanionInboxItem[] }>("check_inbox", {
      limit: 10,
      include_unacknowledged: true,
    });

    let processed = 0;
    for (const item of inbox.items) {
      if (this.processedDeliveryIds.has(item.delivery_id)) continue;

      if (item.kind === "system_notice" && item.body.includes("STATUS PROBE")) {
        await this.client.callTool("acknowledge_message", { message_or_delivery_id: item.delivery_id });
        this.processedDeliveryIds.add(item.delivery_id);
        if (this.opts.onProbe) {
          const reply = await this.opts.onProbe(item);
          await this.client.callTool("send_message", {
            session_id: item.session_id,
            body: reply,
          });
        }
        processed += 1;
        continue;
      }

      if (item.task_id) {
        // Verify task state before executing so UNKNOWN/COMPLETED/CANCELLED tasks are never duplicated!
        const statusRes = await this.client.callTool<{ task: { state: string; cancel_requested: number } }>(
          "get_task_status",
          { task_id: item.task_id },
        );
        const st = statusRes.task.state;
        if (st !== "QUEUED" && st !== "DELIVERED" && st !== "ACKNOWLEDGED") {
          this.log("warn", "Skipping task not eligible for fresh companion execution", {
            task_id: item.task_id,
            state: st,
          });
          this.processedDeliveryIds.add(item.delivery_id);
          continue;
        }

        await this.client.callTool("acknowledge_message", { message_or_delivery_id: item.task_id });
        this.processedDeliveryIds.add(item.delivery_id);

        if (statusRes.task.cancel_requested) {
          await this.client.callTool("update_task_status", {
            task_id: item.task_id,
            state: "CANCELLED",
            note: "Confirmed cancellation requested prior to local execution",
          });
          processed += 1;
          continue;
        }

        await this.client.callTool("update_task_status", {
          task_id: item.task_id,
          state: "RUNNING",
          note: "Local companion started task execution",
        });
        await this.sendHeartbeat("BUSY");

        try {
          const reportProgress = async (note: string) => {
            await this.client.callTool("report_task_progress", { task_id: item.task_id!, note });
          };
          const outcome = this.opts.onTask
            ? await this.opts.onTask(item, reportProgress)
            : { ok: true, result: `Companion received instruction (${item.body.length} chars); no local executor configured.` };

          await this.client.callTool("update_task_status", {
            task_id: item.task_id,
            state: outcome.ok ? "COMPLETED" : "FAILED",
            result: outcome.ok ? (outcome.result ?? "Completed cleanly") : undefined,
            error: outcome.ok ? undefined : (outcome.error ?? "Companion task execution failed"),
          });
        } catch (err) {
          await this.client.callTool("update_task_status", {
            task_id: item.task_id,
            state: "FAILED",
            error: err instanceof Error ? err.message : String(err),
          });
        } finally {
          await this.sendHeartbeat("AVAILABLE").catch(() => {});
        }
        processed += 1;
        continue;
      }

      await this.client.callTool("acknowledge_message", { message_or_delivery_id: item.delivery_id });
      this.processedDeliveryIds.add(item.delivery_id);
      if (this.opts.onMessage) {
        await this.opts.onMessage(item);
      }
      processed += 1;
    }

    return { processed };
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    const tick = async () => {
      if (!this.running) return;
      let delayMs = this.pollIntervalMs;
      try {
        await this.pollOnce();
      } catch (err) {
        const retryAfter = (err as { retryAfterSec?: number }).retryAfterSec;
        delayMs = retryAfter ? retryAfter * 1000 : Math.min(this.pollIntervalMs * 2, 30_000);
        this.log("warn", "Companion poll error", {
          error: err instanceof Error ? err.message : String(err),
          retryMs: delayMs,
        });
      }
      if (this.running) {
        this.timer = setTimeout(tick, delayMs);
      }
    };
    void tick();
  }

  stop(): void {
    this.running = false;
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }
}
