import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ServerInstance } from "../../helpers/server";

describe("Theme default", () => {
  let server: ServerInstance;

  beforeAll(async () => {
    server = new ServerInstance({ defaultTheme: "dark" });
    await server.start();
  });

  afterAll(async () => {
    await server.stop();
  });

  it("injects the configured theme before the frontend loads", async () => {
    const response = await fetch(`${server.baseUrl}/web/`);
    const html = await response.text();

    expect(html).toContain('window.__PWSAFE_DEFAULT_THEME="dark"');
    expect(html).toContain("document.documentElement.dataset.theme=theme");
  });
});
