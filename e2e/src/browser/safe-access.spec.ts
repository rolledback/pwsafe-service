import { rm } from "node:fs/promises";
import { join } from "node:path";
import { test, expect } from "./fixtures";
import { openSafeUnlock, unlockSafe } from "./helpers";

test.describe("Safe access journeys", () => {
  test("keeps an incorrect password on the unlock page with an inline error", async ({ page, appUrl }) => {
    await openSafeUnlock(page, appUrl);
    await page.getByLabel("Master Password").fill("wrong-password");
    await page.getByRole("button", { name: "Unlock", exact: true }).click();

    await expect(page).toHaveURL(/\/web\/unlock\/[^/]+$/);
    await expect(page.getByText("Invalid password or corrupted file.")).toBeVisible();
    await expect(page.getByLabel("Master Password")).toHaveValue("wrong-password");
  });

  test("unlocks, browses, filters, and copies entry fields", async ({ page, appUrl }) => {
    await unlockSafe(page, appUrl);

    await expect(page.getByText("test", { exact: true })).toBeVisible();
    await page.getByText("test", { exact: true }).click();
    const entry = page.getByText("Test entry [test]", { exact: true });
    await expect(entry).toBeVisible();

    const row = entry.locator("..");
    await row.hover();
    await row.getByRole("button", { name: "Copy 👤" }).click();
    await expect(page.getByText("Copied username for Test entry")).toBeVisible();
    await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe("test");

    await row.hover();
    await row.getByRole("button", { name: "Copy 🔑" }).click();
    await expect(page.getByText("Copied password for Test entry")).toBeVisible();
    await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe("password");

    await page.getByText("Filter entries...", { exact: true }).click();
    await page.getByPlaceholder("Filter entries...").fill("Test entry");
    await expect(page.getByText("Test entry [test]", { exact: true })).toBeVisible();
    await page.getByPlaceholder("Filter entries...").fill("missing");
    await expect(page.getByText("No matching entries found")).toBeVisible();
  });

  test("renders root entries and repeated nested groups", async ({ page, appUrl }) => {
    await openSafeUnlock(page, appUrl, "structure.psafe3");
    await page.getByLabel("Master Password").fill("structure-password");
    await page.getByRole("button", { name: "Unlock", exact: true }).click();

    await expect(page.getByText("Root entry [root-user]", { exact: true })).toBeVisible();
    await page.getByText("Parent", { exact: true }).click();
    await page.getByText("Child", { exact: true }).click();
    await expect(page.getByText("Child one [child-one]", { exact: true })).toBeVisible();
    await expect(page.getByText("Child two [child-two]", { exact: true })).toBeVisible();
    await expect(page.getByText("Sibling", { exact: true })).toBeVisible();
  });

  test("returns direct safe views to unlock with a relock message", async ({ page, appUrl }) => {
    const unlockUrl = await openSafeUnlock(page, appUrl);
    await page.goto(unlockUrl.replace("/unlock/", "/safe/"));

    await expect(page).toHaveURL(/\/web\/unlock\/[^/]+$/);
    await expect(page.getByText("Safe locked; unlock again.")).toBeVisible();
  });

  test("shows a missing-safe error without navigating away", async ({ page, appUrl }) => {
    await page.goto(new URL("unlock/missing-safe", appUrl).toString());
    await page.getByLabel("Master Password").fill("password");
    await page.getByRole("button", { name: "Unlock", exact: true }).click();

    await expect(page).toHaveURL(/\/web\/unlock\/missing-safe$/);
    await expect(page.getByText("The requested safe does not exist.")).toBeVisible();
  });

  test("shows a missing-safe error when a listed file disappears before unlock", async ({ page, appUrl, server }) => {
    await openSafeUnlock(page, appUrl);
    await rm(join(server.dataDir, "static", "simple.psafe3"));
    await page.getByLabel("Master Password").fill("password");
    await page.getByRole("button", { name: "Unlock", exact: true }).click();

    await expect(page).toHaveURL(/\/web\/unlock\/[^/]+$/);
    await expect(page.getByText("The requested safe does not exist.")).toBeVisible();
  });

  test.describe("configured safe size limit", () => {
    test.use({ serverOptions: { maxSafeFileSize: 100 } });

    test("shows an inline error when a safe exceeds the configured maximum", async ({ page, appUrl }) => {
      await openSafeUnlock(page, appUrl);
      await page.getByLabel("Master Password").fill("password");
      await page.getByRole("button", { name: "Unlock", exact: true }).click();

      await expect(page).toHaveURL(/\/web\/unlock\/[^/]+$/);
      await expect(page.getByText("The safe exceeds the configured maximum file size.")).toBeVisible();
    });
  });
});
