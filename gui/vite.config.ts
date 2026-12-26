import { defineConfig } from "vitest/config";

export default defineConfig({
  build: {
    outDir: "../src/deadduck/api/site",
    emptyOutDir: true,
    // Everything must be a file of its own, because the page's policy allows nothing inline.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    // The licences of what is built in go with it.
    license: { fileName: "licences.md" },
  },
  test: { include: ["tests/**/*.test.ts"] },
});
