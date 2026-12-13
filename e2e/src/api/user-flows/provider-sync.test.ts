import { it, expect, describe } from "vitest";
import { describeDualMode } from "../../helpers/dual-mode";
import { waitFor } from "../../helpers/wait";

describeDualMode(
  "Provider sync behavior",
  {
    syncInterval: "3s",
    rateLimiter: { standard: { rate: 100, burst: 100 } },
  },
  (getApi, getServer) => {
    describe("sync", { timeout: 60_000 }, () => {
      it("connect mock provider", async () => {
        const api = getApi();
        const server = getServer();
        const { url } = await api.getProviderAuthUrl("mock");
        await api.raw("GET", url.replace(server.baseUrl, ""));
      });

      it("syncs selected files and they appear in safe list", async () => {
        const api = getApi();
        // Get available files from mock provider
        const { files } = await api.getProviderFiles("mock");
        expect(files.length).toBeGreaterThanOrEqual(2);

        // Select all files
        const selected = files.map((f) => ({ ...f, selected: true }));
        await api.saveProviderFiles("mock", selected);

        // Trigger manual sync
        const syncResult = await api.syncProvider("mock");
        expect(syncResult.results.length).toBeGreaterThan(0);
        for (const r of syncResult.results) {
          expect(r.success).toBe(true);
        }

        // Verify synced files appear in safe list
        const safes = await api.listSafes();
        const mockSafes = safes.filter((s) => s.provider === "mock");
        expect(mockSafes.length).toBe(files.length);
      });

      it("deselecting files and syncing removes them", async () => {
        const api = getApi();
        // Get current files
        const { files } = await api.getProviderFiles("mock");

        // Deselect all files
        const deselected = files.map((f) => ({ ...f, selected: false }));
        await api.saveProviderFiles("mock", deselected);

        // Sync to clean up
        await api.syncProvider("mock");

        // Verify mock files are gone from safe list
        const safes = await api.listSafes();
        const mockSafes = safes.filter((s) => s.provider === "mock");
        expect(mockSafes.length).toBe(0);
      });

      it("re-select and verify periodic sync picks up files automatically", async () => {
        const api = getApi();
        // Select files again
        const { files } = await api.getProviderFiles("mock");
        const selected = files.map((f) => ({ ...f, selected: true }));
        await api.saveProviderFiles("mock", selected);

        const mockSafes = await waitFor(
          async () => {
            const safes = await api.listSafes();
            const synced = safes.filter((safe) => safe.provider === "mock");
            return synced.length === files.length ? synced : undefined;
          },
          { timeout: 8_000, description: "periodic provider sync" },
        );
        expect(mockSafes.length).toBe(files.length);
      });

      it("syncs only selected files when mix of selected/unselected", async () => {
        const api = getApi();
        const { files } = await api.getProviderFiles("mock");
        expect(files.length).toBeGreaterThanOrEqual(2);

        // Select only the first file
        const mixed = files.map((f, i) => ({ ...f, selected: i === 0 }));
        await api.saveProviderFiles("mock", mixed);

        // Sync
        const syncResult = await api.syncProvider("mock");
        const successful = syncResult.results.filter((r) => r.success);
        expect(successful.length).toBe(1);

        // Verify only one mock safe in list
        const safes = await api.listSafes();
        const mockSafes = safes.filter((s) => s.provider === "mock");
        expect(mockSafes.length).toBe(1);
      });
    });
  },
);
