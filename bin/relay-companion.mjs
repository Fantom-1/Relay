import { spawn } from "node:child_process";
import { RelayCompanionRunner } from "../src/companion/runner.ts";

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith("--")) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith("--")) {
        out[key] = next;
        i += 1;
      } else {
        out[key] = "true";
      }
    }
  }
  return out;
}

function runShellCommand(command, taskInstruction) {
  return new Promise((resolve) => {
    const child = spawn(command, {
      shell: true,
      env: { ...process.env, RELAY_TASK_INSTRUCTION: taskInstruction },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => {
      stdout += String(d);
    });
    child.stderr.on("data", (d) => {
      stderr += String(d);
    });
    child.on("close", (code) => {
      if (code === 0) {
        resolve({ ok: true, result: stdout.trim().slice(0, 16000) || "Command completed (exit 0)" });
      } else {
        resolve({ ok: false, error: (stderr || stdout || `Exited with status ${code}`).trim().slice(0, 3500) });
      }
    });
    child.on("error", (err) => {
      resolve({ ok: false, error: err.message });
    });
  });
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log("Usage: npm run companion -- --url https://<relay-host>/mcp --token <rly_tok_...> [--exec <cmd>]");
    process.exit(0);
  }
  const mcpUrl = args.url ?? process.env.RELAY_URL ?? "";
  const token = args.token ?? process.env.RELAY_TOKEN ?? "";
  const execCmd = args.exec ?? process.env.RELAY_COMPANION_EXEC ?? "";
  const pollMs = Number(args["poll-ms"] ?? "5000");
  const heartbeatMs = Number(args["heartbeat-ms"] ?? "30000");

  if (!mcpUrl || !token) {
    console.error("Usage: npm run companion -- --url https://<relay-host>/mcp --token <rly_tok_...> [--exec <cmd>]");
    process.exit(1);
  }

  const runner = new RelayCompanionRunner({
    mcpUrl,
    token,
    pollIntervalMs: pollMs,
    heartbeatIntervalMs: heartbeatMs,
    onTask: async (item, reportProgress) => {
      console.log(JSON.stringify({ event: "companion.task_started", task_id: item.task_id }));
      if (!execCmd) {
        return {
          ok: true,
          result: "Acknowledged by Relay Local Companion (dry-run mode; pass --exec \"<cmd>\" to run local commands).",
        };
      }
      await reportProgress(`Executing local companion command for task ${item.task_id}`);
      return runShellCommand(execCmd, item.body);
    },
    onProbe: async (item) => `Companion online and tracking session ${item.session_id} (last poll OK).`,
    onMessage: async (item) => {
      console.log(JSON.stringify({ event: "companion.message_acked", message_id: item.message_id, from: item.sender_agent_id }));
    },
    onLog: (level, msg, meta) => {
      console[level](JSON.stringify({ level, msg, ...(meta ?? {}) }));
    },
  });

  process.on("SIGINT", () => {
    runner.stop();
    process.exit(0);
  });
  process.on("SIGTERM", () => {
    runner.stop();
    process.exit(0);
  });

  console.log(JSON.stringify({ event: "companion.started", mcp_url: mcpUrl, poll_ms: pollMs, heartbeat_ms: heartbeatMs }));
  runner.start();
}

void main();
