import { bindings, defineConfig, exports } from "cf/config";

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
    exports: {
      WorkspaceCoordinatorDO: exports.durableObject({ storage: "sqlite" }),
    },
    env: {
      RELAY_DB: bindings.d1({
        name: "relay-db",
      }),
      RELAY_WORKSPACE_DO: bindings.durableObject({
        worker: "relay-gateway",
        exportName: "WorkspaceCoordinatorDO",
      }),
      RELAY_ENVIRONMENT: bindings.text("beta"),
    },
  },
});
