// UI walkthrough of the EXISTING, UNCHANGED React UI against the local Factory API
// (LOCAL_MOCK). Screenshots are written to the evidence directory. Synthetic data only.
import { expect, test } from "@playwright/test";

const email = process.env.E2E_EMAIL;
const password = process.env.E2E_PASSWORD;
const agentId = process.env.E2E_AGENT_ID;
const agentName = process.env.E2E_AGENT_NAME;
const shots = process.env.E2E_SCREENSHOTS;

async function shot(page, name) {
  await page.screenshot({ path: `${shots}/${name}.png`, fullPage: true });
}

test("existing UI against the Factory API", async ({ page }) => {
  const failures = [];
  page.on("response", (response) => {
    const url = response.url();
    if (url.includes("/api/v1/") && response.status() >= 500) {
      failures.push(`${response.status()} ${url}`);
    }
  });

  await test.step("login", async () => {
    await page.goto("/login");
    await page.locator('input[type="email"]').fill(email);
    await page.locator('input[type="password"]').fill(password);
    await page.locator('button[type="submit"]').click();
    await expect(page).not.toHaveURL(/\/login/);
    await shot(page, "01-dashboard");
  });

  await test.step("agents list shows the agent", async () => {
    await page.goto("/agents");
    await expect(page.getByText(agentName).first()).toBeVisible();
    await shot(page, "02-agents-list");
  });

  await test.step("agent detail renders the complete configuration", async () => {
    await page.goto(`/agents/${agentId}`);
    await expect(page.getByText(agentName).first()).toBeVisible();
    await shot(page, "03-agent-detail");
  });

  await test.step("playground answers through the runtime and Harness", async () => {
    await page.getByRole("button", { name: "Playground", exact: true }).click();
    const box = page.getByPlaceholder("Type a message…");
    await box.fill("What is the status of order 42?");
    await page.getByRole("button", { name: "Send" }).click();
    await expect(page.getByText(/mock answer/).first()).toBeVisible({ timeout: 60000 });
    await shot(page, "04-playground-answer");
  });

  await test.step("a HIGH-risk tool pauses for human review", async () => {
    const box = page.getByPlaceholder("Type a message…");
    await box.fill('#tool wire_transfer {"amount": 10}');
    await page.getByRole("button", { name: "Send" }).click();
    await expect(page.getByText(/Approval required/).first()).toBeVisible({ timeout: 60000 });
    await shot(page, "05-playground-paused");
  });

  await test.step("HITL review is listed and approved", async () => {
    await page.goto("/hitl-reviews");
    await expect(page.getByText(agentName).first()).toBeVisible();
    await shot(page, "06-hitl-pending");
    await page.getByRole("button", { name: "Approve", exact: true }).first().click();
    await expect(page.getByRole("button", { name: "Pending (0)" })).toBeVisible({ timeout: 60000 });
    await page.getByRole("button", { name: "Approved", exact: true }).click();
    const card = page.locator("div").filter({ hasText: agentName }).filter({ hasText: "approved" });
    await expect(card.first()).toBeVisible({ timeout: 60000 });
    await shot(page, "07-hitl-approved");
  });

  await test.step("edit bootstrap loads (connectors, KBs, policies, skills)", async () => {
    await page.goto(`/agents/${agentId}/edit`);
    await page.waitForTimeout(2000);
    await expect(page.getByText("Could not load this agent for editing")).toHaveCount(0);
    await shot(page, "08-edit-wizard");
  });

  expect(failures).toEqual([]);
});
