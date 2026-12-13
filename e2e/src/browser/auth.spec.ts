import { test, expect } from "./fixtures";

test.describe("Authentication journeys", () => {
  test.describe("first-run setup", () => {
    test.use({ serverOptions: { skipAuthSetup: true } });

    test("can skip authentication and reach the safe list", async ({ page, appUrl }) => {
      await page.goto(appUrl);

      await expect(page.getByText("Welcome to pwsafe-service")).toBeVisible();
      await page.getByRole("button", { name: "Skip Authentication" }).click();

      await expect(page).toHaveURL(/\/web\/$/);
      await expect(page.getByRole("heading", { name: "Select a Password Safe" })).toBeVisible();
    });

    test("validates setup, creates a password, and logs in", async ({ page, appUrl }) => {
      await page.goto(appUrl);
      await page.getByRole("button", { name: "Set Up Password" }).click();

      await page.getByLabel("Password", { exact: true }).fill("testpass");
      await page.getByLabel("Confirm Password").fill("different");
      await page.getByRole("button", { name: "Set Password" }).click();
      await expect(page.getByText("Passwords do not match")).toBeVisible();

      await page.getByLabel("Confirm Password").fill("testpass");
      await page.getByRole("button", { name: "Set Password" }).click();
      await expect(page.locator(".safe-title")).toHaveText("Login");

      await page.getByLabel("Password").fill("wrong");
      await page.getByRole("button", { name: "Login" }).click();
      await expect(page.getByText("The supplied service password is invalid.")).toBeVisible();

      await page.getByLabel("Password").fill("testpass");
      await page.getByRole("button", { name: "Login" }).click();
      await expect(page.getByRole("heading", { name: "Select a Password Safe" })).toBeVisible();
    });
  });

  test.describe("configured authentication", () => {
    test.use({
      serverOptions: {
        authMode: "enabled",
        password: "testpass",
        sessionTimeout: "1s",
      },
    });

    test("redirects an expired session to login with context", async ({ page, appUrl, server }) => {
      await page.goto(appUrl);
      await page.getByLabel("Password").fill("testpass");
      await page.getByRole("button", { name: "Login" }).click();
      await expect(page.getByRole("heading", { name: "Select a Password Safe" })).toBeVisible();

      await expect
        .poll(async () => {
          const response = await page.request.get(`${server.baseUrl}/api/auth/status`);
          return ((await response.json()) as { authenticated: boolean }).authenticated;
        })
        .toBe(false);

      await page.getByText("Add Safes", { exact: true }).click();
      await expect(page).toHaveURL(/\/web\/login\?expired=true$/);
      await expect(page.getByText("Session expired. Please log in again.")).toBeVisible();
    });
  });

  test("unknown routes return to the safe list", async ({ page, appUrl }) => {
    await page.goto(new URL("does-not-exist", appUrl).toString());
    await expect(page).toHaveURL(/\/web\/?$/);
    await expect(page.getByRole("heading", { name: "Select a Password Safe" })).toBeVisible();
  });
});
