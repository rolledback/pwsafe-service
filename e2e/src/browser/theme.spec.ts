import { test, expect } from "./fixtures";

test.describe("Theme behavior", () => {
  test("uses light by default and persists a dark selection", async ({ page, appUrl }) => {
    await page.goto(appUrl);
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");

    await page.getByRole("button", { name: "Switch to dark theme" }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await expect.poll(() => page.evaluate(() => localStorage.getItem("pwsafe-theme"))).toBe("dark");

    await page.reload();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  });

  test.describe("configured dark default", () => {
    test.use({ serverOptions: { defaultTheme: "dark" } });

    test("uses the configured default and keeps footer artwork consistently sized", async ({ page, appUrl }) => {
      await page.goto(appUrl);

      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
      await expect(page.getByRole("button", { name: "Switch to light theme" })).toBeVisible();

      const sizes = await page.locator(".app-footer img, .theme-toggle svg").evaluateAll((elements) =>
        elements.map((element) => {
          const rect = element.getBoundingClientRect();
          return { width: rect.width, height: rect.height };
        }),
      );
      expect(sizes).not.toHaveLength(0);
      expect(sizes.every(({ width, height }) => width <= 24 && height <= 24)).toBe(true);
    });

    test("saved browser preference overrides the configured default", async ({ page, appUrl }) => {
      await page.addInitScript(() => localStorage.setItem("pwsafe-theme", "light"));
      await page.goto(appUrl);

      await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
      await expect(page.getByRole("button", { name: "Switch to dark theme" })).toBeVisible();
    });
  });
});
