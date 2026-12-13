import { chmod, mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describeDualMode } from "../../helpers/dual-mode";

if (process.platform !== "win32") {
  describeDualMode(
    "Provider filesystem failures",
    { rateLimiter: { standard: { rate: 100, burst: 100 } } },
    (getApi, getServer) => {
      it("connects the mock provider", async () => {
        const { url } = await getApi().getProviderAuthUrl("mock");
        await getApi().raw("GET", url.replace(getServer().baseUrl, ""));
      });

      it("rejects selection updates when the provider directory is a file", async () => {
        const providerPath = join(getServer().dataDir, "mock");
        await writeFile(providerPath, "blocked");
        try {
          const response = await getApi().raw("PUT", "/api/providers/mock/files", {
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              files: [{ id: "simple.psafe3", name: "simple.psafe3", path: "/", selected: true }],
            }),
          });
          expect(response.status).toBe(400);
          const body = await response.json();
          expect(body.detail).toContain("not a directory");
        } finally {
          await rm(providerPath);
        }
      });

      it("reports temp-file creation failures", async () => {
        const { files } = await getApi().getProviderFiles("mock");
        await getApi().saveProviderFiles("mock", [{ ...files[0], selected: true }]);
        const providerDir = join(getServer().dataDir, "mock");

        await chmod(providerDir, 0o500);
        try {
          const { results } = await getApi().syncProvider("mock");
          expect(results[0].success).toBe(false);
          expect(results[0].error).toContain("failed to create temp file");
        } finally {
          await chmod(providerDir, 0o700);
        }
      });

      it("reports parent-directory creation failures", async () => {
        const { files } = await getApi().getProviderFiles("mock");
        await getApi().saveProviderFiles("mock", [{ ...files[0], path: "/new/deep", selected: true }]);
        const providerDir = join(getServer().dataDir, "mock");

        await chmod(providerDir, 0o500);
        try {
          const { results } = await getApi().syncProvider("mock");
          expect(results[0].success).toBe(false);
          expect(results[0].error).toContain("failed to create directory");
        } finally {
          await chmod(providerDir, 0o700);
        }
      });

      it("reports atomic rename failures", async () => {
        const { files } = await getApi().getProviderFiles("mock");
        const selected = { ...files[0], name: "blocked.psafe3", selected: true };
        await getApi().saveProviderFiles("mock", [selected]);
        await mkdir(join(getServer().dataDir, "mock", selected.name));

        const { results } = await getApi().syncProvider("mock");
        expect(results[0].success).toBe(false);
        expect(results[0].error).toContain("failed to finalize file");
      });

      it("leaves files in place when cleanup cannot remove them", async () => {
        const { files } = await getApi().getProviderFiles("mock");
        const selected = { ...files[0], selected: true };
        await getApi().saveProviderFiles("mock", [selected]);
        await getApi().syncProvider("mock");
        const localPath = join(getServer().dataDir, "mock", selected.name);
        expect((await readFile(localPath)).length).toBeGreaterThan(0);

        await getApi().saveProviderFiles("mock", [{ ...selected, selected: false }]);
        const providerDir = join(getServer().dataDir, "mock");
        await chmod(providerDir, 0o500);
        try {
          await getApi().syncProvider("mock");
          expect((await readFile(localPath)).length).toBeGreaterThan(0);
        } finally {
          await chmod(providerDir, 0o700);
        }
      });

      it("stops empty-directory cleanup at a non-empty parent", async () => {
        const { files } = await getApi().getProviderFiles("mock");
        const selected = { ...files[0], path: "/nested/deeper", selected: true };
        await getApi().saveProviderFiles("mock", [selected]);
        await getApi().syncProvider("mock");

        const nestedDir = join(getServer().dataDir, "mock", "nested");
        await writeFile(join(nestedDir, "keep.txt"), "keep");
        await getApi().saveProviderFiles("mock", [{ ...selected, selected: false }]);
        await getApi().syncProvider("mock");

        expect((await stat(nestedDir)).isDirectory()).toBe(true);
        expect(await readFile(join(nestedDir, "keep.txt"), "utf8")).toBe("keep");
      });

      it("falls back when the saved config cannot be read", async () => {
        const configPath = join(getServer().dataDir, "mock", ".config.json");
        await chmod(configPath, 0o000);
        try {
          const { files } = await getApi().getProviderFiles("mock");
          expect(files.length).toBeGreaterThan(0);
          expect(files.every((file) => !file.selected)).toBe(true);
        } finally {
          await chmod(configPath, 0o600);
        }
      });

      it("rejects selection updates when the saved config cannot be written", async () => {
        const { files } = await getApi().getProviderFiles("mock");
        const configPath = join(getServer().dataDir, "mock", ".config.json");
        await chmod(configPath, 0o400);
        try {
          const response = await getApi().raw("PUT", "/api/providers/mock/files", {
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ files: [{ ...files[0], selected: true }] }),
          });
          expect(response.status).toBe(400);
          const body = await response.json();
          expect(body.detail).toContain("permission denied");
        } finally {
          await chmod(configPath, 0o600);
        }
      });

      it("logs when a migrated provider ID cannot be persisted", async () => {
        const configPath = join(getServer().dataDir, "mock", ".config.json");
        await writeFile(
          configPath,
          JSON.stringify({
            files: [{ id: "old-id", name: "simple.psafe3", path: "/", selected: true }],
          }),
        );
        await chmod(configPath, 0o400);
        try {
          const { files } = await getApi().getProviderFiles("mock");
          expect(files.find((file) => file.name === "simple.psafe3")!.selected).toBe(true);
          expect(getServer().getLogs()).toContain("failed to persist migrated file id");
        } finally {
          await chmod(configPath, 0o600);
        }
      });
    },
  );
}
