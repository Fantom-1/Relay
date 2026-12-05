import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "relay-gateway",
    entrypoint: "./src/index.ts",
    compatibilityDate: "2026-12-05",
    compatibilityFlags: ["nodejs_compat"],
    observability: {
      enabled: true,
      logs: {
        enabled: true,
        headSamplingRate: 1,
      },
      traces: {
        enabled: true,
        headSamplingRate: 0.1,
      },
    },
    env: {
      RELAY_DB: bindings.d1({
        name: "relay-db",
      }),
      RELAY_ENVIRONMENT: bindings.text("beta"),
    },
  },
});
