import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { defineConfig } from "@playwright/test";

const port = 8799;
// Every start of the server gets an empty folder of its own.
const home = mkdtempSync(join(tmpdir(), "deadduck-gui-"));
const browser = process.env.DEADDUCK_TEST_BROWSER;

export default defineConfig({
  testDir: "e2e",
  workers: 1, // the tests share one server
  forbidOnly: true,
  reporter: "list",
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    ...(browser ? { launchOptions: { executablePath: browser } } : {}),
  },
  webServer: [
    {
      command: `uv run python -m tests.gui_server ${home}/one ${port}`,
      cwd: "..",
      url: `http://127.0.0.1:${port}/`,
    },
    {
      command: `uv run python -m tests.gui_server ${home}/team ${port + 1} team`,
      cwd: "..",
      url: `http://127.0.0.1:${port + 1}/`,
    },
  ],
});
