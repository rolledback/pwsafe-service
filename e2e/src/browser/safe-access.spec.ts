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
});
