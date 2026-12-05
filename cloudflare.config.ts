import { bindings, defineConfig, exports, triggers } from "cf/config";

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
    triggers: [triggers.scheduled({ schedule: "*/2 * * * *" })],
    exports: {
      WorkspaceCoordinatorDO: exports.durableObject({ storage: "sqlite" }),
    },
    env: {
      RELAY_DB: bindings.d1({
        name: "relay-db",
      }),
      RELAY_FILES: bindings.r2({
        name: "relay-files",
      }),
      RELAY_WORKSPACE_DO: bindings.durableObject({
        worker: "relay-gateway",
        exportName: "WorkspaceCoordinatorDO",
      }),
      RELAY_ENVIRONMENT: bindings.text("beta"),
    },
  },
});
