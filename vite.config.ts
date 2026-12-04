// `defineConfig`/`configDefaults` from "vitest/config" (not "vite"): same
// identity-function `defineConfig` at runtime, but its .d.ts augments Vite's
// `UserConfig` with the `test` field so the block below type-checks.
import { configDefaults, defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import path from "node:path";

// https://vite.dev/config/
export default defineConfig(async () => ({
  plugins: [react(), tailwindcss()],

  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "./src"),
    },
  },

  // Keep the fixture URL stable for browser checks.
  server: {
    port: 1420,
    strictPort: true,
    watch: {
      ignored: ["**/src-tauri/**"],
    },
  },

  test: {
    // relay/ is a separate Cloudflare Workers sub-project: its own
    // vitest.config.ts (the @cloudflare/vitest-plugin pool), its own `npm
    // test`, and its own CI job (.github/workflows/relay.yml). Without this,
    // the root `vitest run` also picks up relay/test/*.test.ts and fails them
    // (they need that pool to resolve the `cloudflare:workers` module).
    exclude: [...configDefaults.exclude, "relay/**"],
  },
}));
