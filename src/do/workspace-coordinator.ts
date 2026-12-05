import { DurableObject } from "cloudflare:workers";
import { D1RelayStore } from "../adapters/d1/store";
import type { RelayEnv } from "../env";

export type LiveWorkspaceEvent = {
  event_id: number;
  event_type: string;
  payload: unknown;
  created_at: number;
};

export class WorkspaceCoordinatorDO extends DurableObject<RelayEnv> {
  constructor(ctx: DurableObjectState, env: RelayEnv) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS meta (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS live_events (
          event_id INTEGER PRIMARY KEY AUTOINCREMENT,
          event_type TEXT NOT NULL,
          payload_json TEXT NOT NULL,
          created_at INTEGER NOT NULL
        );
      `);
    });
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const workspaceId = url.searchParams.get("workspace_id");
    if (workspaceId) {
      this.ctx.storage.sql.exec(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('workspace_id', ?)",
        workspaceId,
      );
    }

    if (request.headers.get("Upgrade")?.toLowerCase() === "websocket") {
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.ctx.acceptWebSocket(server);

      const sinceId = Number(url.searchParams.get("since_id") ?? "0");
      const missed = this.ctx.storage.sql
        .exec<{ event_id: number; event_type: string; payload_json: string; created_at: number }>(
          "SELECT * FROM live_events WHERE event_id > ? ORDER BY event_id ASC LIMIT 100",
          Number.isFinite(sinceId) ? sinceId : 0,
        )
        .toArray();

      for (const ev of missed) {
        server.send(
          JSON.stringify({
            event_id: ev.event_id,
            event_type: ev.event_type,
            payload: JSON.parse(ev.payload_json),
            created_at: ev.created_at,
          }),
        );
      }

      return new Response(null, { status: 101, webSocket: client });
    }

    return Response.json({ ok: true, workspace_id: workspaceId });
  }

  async webSocketMessage(_ws: WebSocket, _message: string | ArrayBuffer): Promise<void> {
    // Clients receive live server-pushed workspace deltas; ping/pong handled passively
  }

  async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    try {
      ws.close(code, reason);
    } catch {
      // Socket already closed
    }
  }

  async webSocketError(_ws: WebSocket, _error: unknown): Promise<void> {
    // Client WebSocket disconnect errors are non-fatal; UI falls back to polling
  }

  async publishEvent(workspaceId: string, eventType: string, payload: unknown, nextAlarmAt?: number): Promise<void> {
    const now = Date.now();
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO meta (key, value) VALUES ('workspace_id', ?)",
      workspaceId,
    );
    const inserted = this.ctx.storage.sql
      .exec<{ event_id: number }>(
        "INSERT INTO live_events (event_type, payload_json, created_at) VALUES (?, ?, ?) RETURNING event_id",
        eventType,
        JSON.stringify(payload),
        now,
      )
      .one();

    // Keep ring buffer bounded to latest 200 events
    this.ctx.storage.sql.exec(
      "DELETE FROM live_events WHERE event_id <= (SELECT MAX(event_id) - 200 FROM live_events)",
    );

    const frame = JSON.stringify({
      event_id: inserted.event_id,
      event_type: eventType,
      payload,
      created_at: now,
    });
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.send(frame);
      } catch {
        // Ignore closed socket; hibernation runtime cleans it up
      }
    }

    if (nextAlarmAt && nextAlarmAt > now) {
      const existingAlarm = await this.ctx.storage.getAlarm();
      if (existingAlarm === null || nextAlarmAt < existingAlarm) {
        await this.ctx.storage.setAlarm(nextAlarmAt);
      }
    }
  }

  async scheduleWatchdog(workspaceId: string, alarmAt: number): Promise<void> {
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO meta (key, value) VALUES ('workspace_id', ?)",
      workspaceId,
    );
    const now = Date.now();
    const target = Math.max(alarmAt, now + 50);
    const existing = await this.ctx.storage.getAlarm();
    if (existing === null || target < existing) {
      await this.ctx.storage.setAlarm(target);
    }
  }

  async getRecentEvents(sinceId = 0): Promise<LiveWorkspaceEvent[]> {
    return this.ctx.storage.sql
      .exec<{ event_id: number; event_type: string; payload_json: string; created_at: number }>(
        "SELECT * FROM live_events WHERE event_id > ? ORDER BY event_id ASC LIMIT 100",
        sinceId,
      )
      .toArray()
      .map((r) => ({
        event_id: r.event_id,
        event_type: r.event_type,
        payload: JSON.parse(r.payload_json),
        created_at: r.created_at,
      }));
  }

  async alarm(): Promise<void> {
    const metaRow = this.ctx.storage.sql
      .exec<{ value: string }>("SELECT value FROM meta WHERE key = 'workspace_id'")
      .toArray();
    const workspaceId = metaRow[0]?.value;
    if (!workspaceId) return;

    const store = new D1RelayStore(this.env.RELAY_DB);
    const result = await store.reconcileWorkspaceDeadlines(workspaceId);

    if (
      result.reexposedDeliveries > 0 ||
      result.deadLetteredDeliveries > 0 ||
      result.timedOutTasks > 0 ||
      result.unknownTasks > 0 ||
      result.expiredSessions > 0
    ) {
      await this.publishEvent(workspaceId, "workspace.reconciled", result);
    }

    if (result.nextAlarmAt !== null) {
      await this.ctx.storage.setAlarm(result.nextAlarmAt);
    }
  }
}
