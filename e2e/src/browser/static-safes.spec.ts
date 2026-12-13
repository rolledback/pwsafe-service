import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { test, expect } from "./fixtures";

const SIMPLE_SAFE = resolve(import.meta.dirname, "../../../backend/testdata/simple.psafe3");
const UPLOAD_NAME = "browser-upload.psafe3";

async function uploadTestSafe(input: import("@playwright/test").Locator) {
  await input.setInputFiles({
    name: UPLOAD_NAME,
    mimeType: "application/octet-stream",
    buffer: await readFile(SIMPLE_SAFE),
  });
}

async function openUpload(page: import("@playwright/test").Page, appUrl: string) {
  await page.goto(appUrl);
  await page.getByText("Add Safes", { exact: true }).click();
  await page.getByText("Upload", { exact: true }).click();
  await expect(page.getByRole("heading", { name: "Upload" })).toBeVisible();
}

test.describe("Static safe management", () => {
  test("uploads a safe and exposes it from the browse page", async ({ page, appUrl }) => {
    await openUpload(page, appUrl);
    await uploadTestSafe(page.locator('input[type="file"]'));
    await expect(page.getByText(UPLOAD_NAME, { exact: true })).toBeVisible();

    await page.getByRole("button", { name: "✕" }).click();
    await page.getByRole("button", { name: "✕" }).click();
    await expect(page.getByText(UPLOAD_NAME, { exact: true })).toBeVisible();
  });

  test("confirms overwrites and keeps one uploaded row", async ({ page, appUrl }) => {
    await openUpload(page, appUrl);
    const input = page.locator('input[type="file"]');
    await uploadTestSafe(input);
    await expect(page.getByText(UPLOAD_NAME, { exact: true })).toBeVisible();

    page.once("dialog", (dialog) => dialog.accept());
    await uploadTestSafe(input);
    await expect(page.getByText(UPLOAD_NAME, { exact: true })).toHaveCount(1);
  });

  test("rejects invalid files and deletes uploaded safes after confirmation", async ({ page, appUrl }) => {
    await openUpload(page, appUrl);
    const input = page.locator('input[type="file"]');

    await input.setInputFiles({
      name: "not-a-safe.txt",
      mimeType: "text/plain",
      buffer: Buffer.from("invalid"),
    });
    await expect(page.getByText("Only .psafe3 files are allowed")).toBeVisible();

    await uploadTestSafe(input);
    const uploadedRow = page.locator(".file-row").filter({ hasText: UPLOAD_NAME });
    await expect(uploadedRow).toBeVisible();
    page.once("dialog", (dialog) => dialog.accept());
    await uploadedRow.getByRole("button", { name: "Delete" }).click();
    await expect(uploadedRow).not.toBeVisible();
  });
});
