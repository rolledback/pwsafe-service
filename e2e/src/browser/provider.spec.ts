import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test, expect } from "./fixtures";

async function openMockProvider(page: import("@playwright/test").Page, appUrl: string) {
  await page.goto(appUrl);
  await page.getByText("Add Safes", { exact: true }).click();
  await page.getByText("Mock Provider", { exact: true }).click();
  await expect(page.getByRole("heading", { name: "Mock Provider" })).toBeVisible();
}

async function connectMockProvider(page: import("@playwright/test").Page, appUrl: string) {
  await openMockProvider(page, appUrl);
  await page.getByRole("button", { name: "Connect" }).click();
  await expect(page.getByText("Connected Account")).toBeVisible();
  await expect(page.getByText("Available Safes")).toBeVisible();
}

test.describe("Mock provider lifecycle", () => {
  test("connects and lists remote safes", async ({ page, appUrl }) => {
    await connectMockProvider(page, appUrl);

    await expect(page.getByText("simple.psafe3", { exact: true })).toBeVisible();
    await expect(page.getByText("three.psafe3", { exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Reauth" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Disconnect" })).toBeVisible();
  });

  test("selects and syncs a remote safe into the browse list", async ({ page, appUrl }) => {
    await connectMockProvider(page, appUrl);

    const simpleRow = page.getByText("simple.psafe3", { exact: true }).locator("../..");
    await simpleRow.locator(".toggle").click();
    await expect(page.getByRole("button", { name: "Syncing..." })).toBeVisible();
    await expect(page.getByRole("button", { name: "Sync" })).toBeEnabled();

    await page.getByRole("button", { name: "✕" }).click();
    await page.getByRole("button", { name: "✕" }).click();
    const syncedSafe = page.locator(".item-row").filter({ hasText: "simple.psafe3" }).filter({ hasText: "Mock Provider" });
    await expect(syncedSafe).toBeVisible();
  });

  test("disconnects and removes synced provider safes", async ({ page, appUrl }) => {
    await connectMockProvider(page, appUrl);

    const simpleRow = page.getByText("simple.psafe3", { exact: true }).locator("../..");
    await simpleRow.locator(".toggle").click();
    await expect(page.getByRole("button", { name: "Sync" })).toBeEnabled();

    await page.getByRole("button", { name: "Disconnect" }).click();
    await expect(page.getByRole("button", { name: "Connect" })).toBeVisible();

    await page.getByRole("button", { name: "✕" }).click();
    await page.getByRole("button", { name: "✕" }).click();
    await expect(page.getByText("Mock Provider", { exact: true })).not.toBeVisible();
  });

  test("recovers remote files from corrupt saved state and reports sync failure", async ({ page, appUrl, server }) => {
    await connectMockProvider(page, appUrl);
    const configDir = join(server.dataDir, "mock");
    await mkdir(configDir, { recursive: true });
    await writeFile(join(configDir, ".config.json"), "{invalid");

    await page.reload();
    await expect(page.getByText("simple.psafe3", { exact: true })).toBeVisible();

    await page.getByRole("button", { name: "Sync" }).click();
    await expect(page.getByText("Failed to sync files. Please try again.")).toBeVisible();
  });
});
