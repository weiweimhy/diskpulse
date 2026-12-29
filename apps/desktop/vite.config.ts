import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, ".", "TAURI_");
  const host = env["TAURI_DEV_HOST"];

  return {
    plugins: [react()],
    clearScreen: false,
    server: {
      port: 1420,
      strictPort: true,
      host: host || false,
      hmr: host
        ? {
            protocol: "ws",
            host,
            port: 1421,
          }
        : undefined,
      watch: {
        ignored: ["**/src-tauri/**"],
      },
    },
    build: {
      target: ["es2022", "chrome105", "safari13"],
      sourcemap: false,
      rollupOptions: {
        output: {
          manualChunks(id) {
            if (id.includes("node_modules/react-dom") || id.includes("node_modules/react/")) {
              return "vendor-react";
            }
            if (id.includes("node_modules/lucide-react")) {
              return "vendor-lucide";
            }
            if (id.includes("node_modules/@tauri-apps")) {
              return "vendor-tauri";
            }
            if (
              id.includes("/src/pages/GovernancePage") ||
              id.includes("/src/components/NativeRelocationSubViews") ||
              id.includes("/src/components/WofLedgerTab")
            ) {
              return "chunk-governance";
            }
            if (
              id.includes("/src/pages/ExplorerPage") ||
              id.includes("/src/components/SoftwareUsageView") ||
              id.includes("/src/components/NestedTreeTable") ||
              id.includes("/src/components/DormantProjectsView") ||
              id.includes("/src/components/DuplicatesView")
            ) {
              return "chunk-explorer";
            }
            if (
              id.includes("/src/pages/SettingsPage") ||
              id.includes("/src/components/AutopilotSettingsSection") ||
              id.includes("/src/components/PlaybooksSettingsSection")
            ) {
              return "chunk-settings";
            }
            if (
              id.includes("/src/components/InspectorDrawer") ||
              id.includes("/src/components/ActionPlanExecutionPanel") ||
              id.includes("/src/components/V17PlanContextCards") ||
              id.includes("/src/components/V18PlanContextCards")
            ) {
              return "chunk-drawer";
            }
            return undefined;
          },
        },
      },
    },
  };
});
