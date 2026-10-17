// Local UI walkthrough only. Chromium from the existing local cache (no download).
import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  timeout: 240000,
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  outputDir: process.env.E2E_OUTPUT || "test-results",
  use: {
    baseURL: "http://localhost:5173",
    headless: true,
    browserName: "chromium",
    viewport: { width: 1440, height: 900 },
    trace: "off",
    video: "off",
  },
});
