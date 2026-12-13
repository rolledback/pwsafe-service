import type { Page } from "@playwright/test";
import { expect } from "./fixtures";

export async function openSafeUnlock(page: Page, appUrl: string, safeName = "simple.psafe3") {
  await page.goto(appUrl);
  await expect(page.getByRole("heading", { name: "Select a Password Safe" })).toBeVisible();
  await page.getByText(safeName, { exact: true }).click();
  await expect(page).toHaveURL(/\/web\/unlock\/[^/]+$/);
  return page.url();
}

export async function unlockSafe(page: Page, appUrl: string, password = "password") {
  await openSafeUnlock(page, appUrl);
  await page.getByLabel("Master Password").fill(password);
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(page).toHaveURL(/\/web\/safe\/[^/]+$/);
}
