import { signHmacToken } from "../../lib/crypto";
import type { CloudDispatchPayload, CloudExecutionAdapter } from "../../ports/cloud";

export class HttpCloudExecutionAdapter implements CloudExecutionAdapter {
  async dispatch(input: {
    endpointUrl: string;
    signingSecret: string;
    payload: CloudDispatchPayload;
  }): Promise<{ accepted: boolean; statusCode: number | null; error?: string }> {
    const signature = await signHmacToken(
      {
        task_id: input.payload.taskId,
        workspace_id: input.payload.workspaceId,
        exp: Date.now() + 5 * 60 * 1000,
      },
      input.signingSecret,
    );

    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), 5000);
    try {
      const res = await fetch(input.endpointUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Relay-Signature": signature,
        },
        body: JSON.stringify(input.payload),
        signal: ac.signal,
      });
      return {
        accepted: res.ok,
        statusCode: res.status,
        error: res.ok ? undefined : `Cloud adapter returned HTTP ${res.status}`,
      };
    } catch (err) {
      return {
        accepted: false,
        statusCode: null,
        error: err instanceof Error ? err.message : String(err),
      };
    } finally {
      clearTimeout(timer);
    }
  }
}
