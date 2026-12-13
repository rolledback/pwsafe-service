import { chmod } from "node:fs/promises";
import { join } from "node:path";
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

    test.describe("setup persistence failure", () => {
      test.use({ serverOptions: { skipAuthSetup: true } });

      test("shows the settings write failure without leaving setup", async ({ page, appUrl, server }) => {
        test.skip(process.platform === "win32", "POSIX permissions required");
        await page.goto(appUrl);
        await page.getByRole("button", { name: "Set Up Password" }).click();
        await page.getByLabel("Password", { exact: true }).fill("testpass");
        await page.getByLabel("Confirm Password").fill("testpass");

        const settingsPath = join(server.configDir, "settings.json");
        await chmod(settingsPath, 0o400);
        try {
          await page.getByRole("button", { name: "Set Password" }).click();
          await expect(page.getByText(/failed to save settings/)).toBeVisible();
          await expect(page.getByText("Welcome to pwsafe-service")).toBeVisible();
        } finally {
          await chmod(settingsPath, 0o600);
        }
      });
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

    test.describe("invalid authentication settings", () => {
      test.use({
        serverOptions: {
          authMode: "enabled",
          password: "testpass",
          sessionTimeout: "invalid",
          bcryptCost: 2,
          maxSessions: -1,
          maxSessionLifetime: "invalid",
        },
      });

      test("falls back to usable defaults", async ({ page, appUrl }) => {
        await page.goto(appUrl);
        await page.getByLabel("Password").fill("testpass");
        await page.getByRole("button", { name: "Login" }).click();
        await expect(page.getByRole("heading", { name: "Select a Password Safe" })).toBeVisible();
      });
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

  test.describe("session policy", () => {
    test.use({
      serverOptions: {
        authMode: "enabled",
        password: "testpass",
        maxSessions: 2,
        trustedProxies: ["127.0.0.1"],
      },
    });

    test("evicts the oldest browser session when the cap is exceeded", async ({ browser, server }) => {
      const contexts = await Promise.all(
        ["10.0.0.1", "10.0.0.2", "10.0.0.3"].map((ip) => browser.newContext({ extraHTTPHeaders: { "X-Real-IP": ip } })),
      );

      try {
        const pages = await Promise.all(contexts.map((context) => context.newPage()));
        for (const page of pages) {
          await page.goto(`${server.baseUrl}/web/`);
          await page.getByLabel("Password").fill("testpass");
          await page.getByRole("button", { name: "Login" }).click();
          await expect(page.getByRole("heading", { name: "Select a Password Safe" })).toBeVisible();
        }

        await pages[0].getByText("Add Safes", { exact: true }).click();
        await expect(pages[0]).toHaveURL(/\/web\/login\?expired=true$/);
        await expect(pages[0].getByText("Session expired. Please log in again.")).toBeVisible();

        for (const page of pages.slice(1)) {
          await page.getByText("Add Safes", { exact: true }).click();
          await expect(page.getByRole("heading", { name: "Add Safes" })).toBeVisible();
        }
      } finally {
        await Promise.all(contexts.map((context) => context.close()));
      }
    });
  });

  test("unknown routes return to the safe list", async ({ page, appUrl }) => {
    await page.goto(new URL("does-not-exist", appUrl).toString());
    await expect(page).toHaveURL(/\/web\/?$/);
    await expect(page.getByRole("heading", { name: "Select a Password Safe" })).toBeVisible();
  });
});
