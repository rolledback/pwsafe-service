import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { afterAll, beforeAll, describe, it } from "vitest";
import { ServerInstance } from "../../helpers/server";
import { waitFor } from "../../helpers/wait";

describe("Periodic sync error handling", () => {
  describe("status failure", () => {
    let server: ServerInstance;

    beforeAll(async () => {
      server = new ServerInstance({
        syncInterval: "100ms",
        mockProvider: { statusError: true },
      });
      await server.start();
    });

    afterAll(async () => {
      await server.stop();
    });

    it("logs and skips when provider status is unavailable", async () => {
      await waitFor(() => server.getLogs().includes("periodic sync skipped: failed to check connection status"), {
        timeout: 3_000,
        description: "periodic status failure log",
      });
    });
  });

  describe("reauthentication required", () => {
    let server: ServerInstance;

    beforeAll(async () => {
      server = new ServerInstance({
        syncInterval: "100ms",
        mockProvider: { connected: false, needsReauth: true },
      });
      await server.start();
    });

    afterAll(async () => {
      await server.stop();
    });

    it("logs and skips while reauthentication is required", async () => {
      await waitFor(() => server.getLogs().includes("periodic sync skipped: needs reauth"), {
        timeout: 3_000,
        description: "periodic reauthentication log",
      });
    });
  });

  describe("sync failure", () => {
    let server: ServerInstance;

    beforeAll(async () => {
      server = new ServerInstance({
        syncInterval: "500ms",
        mockProvider: { connected: true },
      });
      await server.start();
      const providerDir = join(server.dataDir, "mock");
      await mkdir(providerDir, { recursive: true });
      await writeFile(join(providerDir, ".config.json"), "{invalid");
    });

    afterAll(async () => {
      await server.stop();
    });

    it("logs periodic sync failures and keeps running", async () => {
      await waitFor(() => server.getLogs().includes("periodic sync failed"), {
        timeout: 3_000,
        description: "periodic sync failure log",
      });
    });
  });
});
