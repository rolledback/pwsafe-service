import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { chmod, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ApiClient } from "../../helpers/api-client";
import { expectProblem } from "../../helpers/problem";
import { ServerInstance } from "../../helpers/server";

describe("Default settings startup", () => {
  for (const testCase of [
    { name: "missing settings file", settingsContent: null },
    { name: "empty settings file", settingsContent: "" },
  ] as const) {
    describe(testCase.name, () => {
      let server: ServerInstance;
      let api: ApiClient;

      beforeAll(async () => {
        server = new ServerInstance({
          settingsContent: testCase.settingsContent,
          skipAuthSetup: true,
        });

        describe("Unsupported authentication mode", () => {
          let server: ServerInstance;
          let api: ApiClient;

          beforeAll(async () => {
            server = new ServerInstance({
              settingsContent: JSON.stringify({ auth: { mode: "unsupported" } }),
              skipAuthSetup: true,
            });

            describe("Preconfigured enabled authentication", () => {
              let server: ServerInstance;

              beforeAll(async () => {
                server = new ServerInstance({
                  settingsContent: JSON.stringify({ auth: { mode: "enabled" } }),
                  skipAuthSetup: true,
                });
                await server.start();
              });

              afterAll(async () => {
                await server.stop();
              });

              it("logs the HTTPS warning at startup", () => {
                expect(server.getLogs()).toContain("ensure HTTPS is configured");
              });
            });
            await server.start();
            api = new ApiClient(server.baseUrl, server.csrfToken);
          });

          afterAll(async () => {
            await server.stop();
          });

          it("treats protected endpoints as unavailable", async () => {
            const response = await api.raw("GET", "/api/safes");
            expect(response.status).toBe(503);
          });
        });
        await server.start();
        api = new ApiClient(server.baseUrl, server.csrfToken);
      });

      afterAll(async () => {
        await server.stop();
      });

      it("starts with authentication unset", async () => {
        const status = await api.getAuthStatus();
        expect(status).toEqual({ mode: "unset", authenticated: false });
      });
    });
  }
});

describe("Invalid startup configuration", () => {
  it("fails for malformed settings JSON", async () => {
    const server = new ServerInstance({ settingsContent: "{invalid", skipAuthSetup: true });
    await server.startExpectFailure("Failed to load settings");
  });

  it("fails for an invalid sync interval", async () => {
    const server = new ServerInstance({ syncInterval: "invalid", skipAuthSetup: true });
    await server.startExpectFailure('Invalid syncInterval "invalid"');
  });

  it("fails when the frontend index is missing", async () => {
    const server = new ServerInstance({ omitStaticIndex: true, skipAuthSetup: true });
    await server.startExpectFailure("Failed to read index.html");
  });

  it("starts without providers that fail to initialize", async () => {
    const server = new ServerInstance({
      mockProvider: { factoryError: true },
      skipAuthSetup: true,
      authMode: "disabled",
    });
    await server.start();
    try {
      const api = new ApiClient(server.baseUrl, server.csrfToken);
      const response = await api.raw("GET", "/api/providers", {
        headers: { "X-PWSAFE-CSRF-Token": server.csrfToken },
      });
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ providers: [] });
    } finally {
      await server.stop();
    }
  });

  it("fails when required environment variables are missing", async () => {
    const server = new ServerInstance({ omitEnvironment: true, skipAuthSetup: true });
    await server.startExpectFailure("must be set");
  });
});

describe.runIf(process.platform !== "win32")("Static directory startup failure", () => {
  let server: ServerInstance;
  let api: ApiClient;

  beforeAll(async () => {
    server = new ServerInstance({ staticDirectoryCreationFailure: true });
    await server.start();
    api = new ApiClient(server.baseUrl, server.csrfToken);
  });

  describe("Mock provider startup failures", () => {
    it("skips the mock provider when testdata is missing", async () => {
      const workingDirectory = await mkdtemp(join(tmpdir(), "pwsafe-mock-cwd-"));
      const server = new ServerInstance({
        workingDirectory,
        skipAuthSetup: true,
        authMode: "disabled",
      });
      try {
        await server.start();
        const api = new ApiClient(server.baseUrl, server.csrfToken);
        expect(await api.listProviders()).toEqual({ providers: [] });
      } finally {
        await server.stop();
        await rm(workingDirectory, { recursive: true, force: true });
      }
    });

    it.runIf(process.platform !== "win32")("skips the mock provider when a fixture cannot be read", async () => {
      const workingDirectory = await mkdtemp(join(tmpdir(), "pwsafe-mock-cwd-"));
      const testdata = join(workingDirectory, "testdata");
      await mkdir(testdata);
      const fixture = join(testdata, "unreadable.psafe3");
      await writeFile(fixture, "safe");
      await chmod(fixture, 0o000);

      const server = new ServerInstance({
        workingDirectory,
        skipAuthSetup: true,
        authMode: "disabled",
      });
      try {
        await server.start();
        const api = new ApiClient(server.baseUrl, server.csrfToken);
        expect(await api.listProviders()).toEqual({ providers: [] });
      } finally {
        await chmod(fixture, 0o600);
        await server.stop();
        await rm(workingDirectory, { recursive: true, force: true });
      }
    });
  });

  afterAll(async () => {
    await server.stop();
  });

  it("keeps serving while static uploads report a write failure", async () => {
    expect(await api.listSafes()).toEqual([]);
    const response = await api.uploadStaticSafe("missing-dir.psafe3", Buffer.from("safe"));
    await expectProblem(response, {
      type: "about:blank",
      title: "Internal Server Error",
      status: 500,
      detail: "Failed to save file",
    });
  });
});
