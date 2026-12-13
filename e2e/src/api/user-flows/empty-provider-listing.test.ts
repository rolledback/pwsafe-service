import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ApiClient } from "../../helpers/api-client";
import { ServerInstance } from "../../helpers/server";

for (const mode of ["disabled", "enabled"] as const) {
  describe(`Empty provider listing (${mode})`, () => {
    let server: ServerInstance;
    let api: ApiClient;
    let workingDirectory: string;

    beforeAll(async () => {
      workingDirectory = await mkdtemp(join(tmpdir(), "pwsafe-empty-provider-"));
      await mkdir(join(workingDirectory, "testdata"));
      server = new ServerInstance({
        workingDirectory,
        authMode: mode,
        password: "testpass",
        rateLimiter: { standard: { rate: 100, burst: 100 } },
      });
      await server.start();
      api = new ApiClient(server.baseUrl, server.csrfToken);
      if (mode === "enabled") await api.login("testpass");
    });

    afterAll(async () => {
      await server?.stop();
      await rm(workingDirectory, { recursive: true, force: true });
    });

    it("returns an empty JSON array for a successful remote listing with no files", async () => {
      const { url } = await api.getProviderAuthUrl("mock");
      const callback = await api.raw("GET", url.replace(server.baseUrl, ""));
      expect(callback.status).toBe(302);

      const response = await api.raw("GET", "/api/providers/mock/files");
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")).toContain("application/json");
      expect(await response.json()).toEqual({ files: [] });
    });
  });
}
