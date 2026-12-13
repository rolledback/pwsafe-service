import { chmod } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ApiClient } from "../../helpers/api-client";
import { expectProblem } from "../../helpers/problem";
import { ServerInstance } from "../../helpers/server";

describe.runIf(process.platform !== "win32")("Static provider filesystem failures", () => {
  let server: ServerInstance;
  let api: ApiClient;
  let staticDir: string;

  beforeAll(async () => {
    server = new ServerInstance({
      rateLimiter: { standard: { rate: 100, burst: 100 } },
    });
    await server.start();
    api = new ApiClient(server.baseUrl, server.csrfToken);
    staticDir = join(server.dataDir, "static");
  });

  afterAll(async () => {
    await chmod(staticDir, 0o700);
    await server.stop();
  });

  it("reports an upload error when the static directory is not writable", async () => {
    await chmod(staticDir, 0o500);
    try {
      const response = await api.uploadStaticSafe("unwritable.psafe3", Buffer.from("safe"));
      await expectProblem(response, {
        type: "about:blank",
        title: "Internal Server Error",
        status: 500,
        detail: "Failed to save file",
      });
    } finally {
      await chmod(staticDir, 0o700);
    }
  });

  it("reports a delete error when the static directory is not writable", async () => {
    const safe = (await api.listSafes()).find((item) => item.provider === "static")!;
    await chmod(staticDir, 0o500);
    try {
      const response = await api.deleteStaticSafe(safe.id);
      await expectProblem(response, {
        type: "about:blank",
        title: "Internal Server Error",
        status: 500,
        detail: "Failed to delete file",
      });
    } finally {
      await chmod(staticDir, 0o700);
    }
  });
});

describe.runIf(process.platform !== "win32")("Authentication setup filesystem failures", () => {
  it("rolls back password setup when settings cannot be saved", async () => {
    const server = new ServerInstance({
      skipAuthSetup: true,
      rateLimiter: { strict: { rate: 100, burst: 100 } },
    });
    await server.start();
    const api = new ApiClient(server.baseUrl, server.csrfToken);

    const settingsPath = join(server.configDir, "settings.json");
    await chmod(settingsPath, 0o400);
    try {
      const response = await api.raw("POST", "/api/auth/setup", {
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: "enabled", password: "testpass" }),
      });
      const body = await response.json();
      expect(response.status).toBe(400);
      expect(body.type).toBe("about:blank");
      expect(body.title).toBe("Bad Request");
      expect(body.detail).toContain("failed to save settings");
      expect(body.detail).toContain("permission denied");
    } finally {
      await chmod(settingsPath, 0o600);
      await server.stop();
    }
  });

  it("rejects password setup when the password hash cannot be written", async () => {
    const server = new ServerInstance({
      skipAuthSetup: true,
      rateLimiter: { strict: { rate: 100, burst: 100 } },
    });
    await server.start();
    const api = new ApiClient(server.baseUrl, server.csrfToken);

    await chmod(server.dataDir, 0o500);
    try {
      const response = await api.raw("POST", "/api/auth/setup", {
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: "enabled", password: "testpass" }),
      });
      const body = await response.json();
      expect(response.status).toBe(400);
      expect(body.type).toBe("about:blank");
      expect(body.title).toBe("Bad Request");
      expect(body.detail).toContain("failed to write password hash");
      expect(body.detail).toContain("permission denied");
    } finally {
      await chmod(server.dataDir, 0o700);
      await server.stop();
    }
  });
});
