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
  await expect(page.locator(".account-card.connected")).toBeVisible();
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

  test.describe("Mock provider failures", () => {
    test.describe("status failure", () => {
      test.use({ serverOptions: { mockProvider: { statusError: true } } });

      test("shows a provider status error", async ({ page, appUrl }) => {
        await openMockProvider(page, appUrl);
        await expect(page.getByText("Failed to check provider connection status.")).toBeVisible();
      });
    });

    test.describe("authentication failure", () => {
      test.use({ serverOptions: { mockProvider: { authError: true } } });

      test("shows an authentication startup error", async ({ page, appUrl }) => {
        await openMockProvider(page, appUrl);
        await page.getByRole("button", { name: "Connect" }).click();
        await expect(page.getByText("Failed to start authentication. Please try again.")).toBeVisible();
      });
    });

    test.describe("disconnect failure", () => {
      test.use({ serverOptions: { mockProvider: { disconnectError: true } } });

      test("shows a disconnect error and remains connected", async ({ page, appUrl }) => {
        await connectMockProvider(page, appUrl);
        await page.getByRole("button", { name: "Disconnect" }).click();
        await expect(page.getByText("Failed to disconnect. Please try again.")).toBeVisible();
        await expect(page.getByText("Connected Account")).toBeVisible();
      });
    });

    test.describe("download failure", () => {
      test.use({ serverOptions: { mockProvider: { downloadError: true } } });

      test("shows a sync error when a selected file cannot be downloaded", async ({ page, appUrl }) => {
        await connectMockProvider(page, appUrl);
        const simpleRow = page.getByText("simple.psafe3", { exact: true }).locator("../..");
        await simpleRow.locator(".toggle").click();
        await expect(page.getByText("Failed to sync files. Please try again.")).toBeVisible();
      });
    });

    test.describe("account metadata", () => {
      test.use({
        serverOptions: {
          mockProvider: { accountName: "Mock User", accountEmail: "mock@example.com" },
        },
      });

      test("shows the connected account email", async ({ page, appUrl }) => {
        await connectMockProvider(page, appUrl);
        await expect(page.getByText("Mock User")).toBeVisible();
        await expect(page.getByText("mock@example.com")).toBeVisible();
      });
    });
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

  test("deselects the last safe without showing a sync failure", async ({ page, appUrl }) => {
    test.setTimeout(60_000);
    await connectMockProvider(page, appUrl);

    const toggle = page.getByText("simple.psafe3", { exact: true }).locator("../..").locator(".toggle");
    const selectedSync = page.waitForResponse(
      (response) => response.url().endsWith("/api/providers/mock/sync") && response.request().method() === "POST",
    );
    await toggle.click();
    expect((await selectedSync).ok()).toBe(true);
    await expect(page.getByRole("button", { name: "Sync", exact: true })).toBeEnabled();
    await expect(toggle).toHaveClass(/\bactive\b/);

    const emptySync = page.waitForResponse(
      (response) => response.url().endsWith("/api/providers/mock/sync") && response.request().method() === "POST",
    );
    await toggle.click();
    const response = await emptySync;
    expect(response.ok()).toBe(true);
    expect(await response.json()).toEqual({ results: [] });
    await expect(page.getByRole("button", { name: "Sync", exact: true })).toBeEnabled();
    await expect(toggle).not.toHaveClass(/\bactive\b/);
    await expect(page.locator(".error-banner")).not.toBeVisible();
    await expect(page).toHaveURL(/\/web\/add\/mock$/);

    await page.getByRole("button", { name: "✕" }).click();
    await page.getByRole("button", { name: "✕" }).click();
    await expect(page.locator(".item-row").filter({ hasText: "Mock Provider" })).toHaveCount(0);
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
