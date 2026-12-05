import { bindings, defineConfig, exports } from "cf/config";

export default defineConfig({
  worker: {
    name: "relay-proof-s19",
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
      RelayProofDO: exports.durableObject({ storage: "sqlite" }),
    },
    env: {
      RELAY_PROOF_DO: bindings.durableObject({
        worker: "relay-proof-s19",
        exportName: "RelayProofDO",
      }),
      RELAY_ENVIRONMENT: bindings.text("proof"),
    },
  },
});
