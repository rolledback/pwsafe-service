import { chmod, readFile, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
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

  test("sanitizes path components from browser-provided filenames", async ({ page, appUrl }) => {
    await openUpload(page, appUrl);
    await page.locator('input[type="file"]').setInputFiles({
      name: "../../nested.psafe3",
      mimeType: "application/octet-stream",
      buffer: await readFile(SIMPLE_SAFE),
    });

    await expect(page.getByText("nested.psafe3", { exact: true })).toBeVisible();
    await expect(page.getByText("../../nested.psafe3", { exact: true })).not.toBeVisible();
  });

  test("shows an error when an uploaded safe disappears before deletion", async ({ page, appUrl, server }) => {
    await openUpload(page, appUrl);
    await uploadTestSafe(page.locator('input[type="file"]'));
    const uploadedRow = page.locator(".file-row").filter({ hasText: UPLOAD_NAME });
    await expect(uploadedRow).toBeVisible();

    await rm(join(server.dataDir, "static", UPLOAD_NAME));
    page.once("dialog", (dialog) => dialog.accept());
    await uploadedRow.getByRole("button", { name: "Delete" }).click();

    await expect(page.getByText("Invalid safe path")).toBeVisible();
  });

  test("shows an upload error when the static directory is not writable", async ({ page, appUrl, server }) => {
    test.skip(process.platform === "win32", "POSIX permissions required");
    await openUpload(page, appUrl);
    const staticDir = join(server.dataDir, "static");
    await chmod(staticDir, 0o500);
    try {
      await uploadTestSafe(page.locator('input[type="file"]'));
      await expect(page.getByText("Failed to save file")).toBeVisible();
    } finally {
      await chmod(staticDir, 0o700);
    }
  });
});
