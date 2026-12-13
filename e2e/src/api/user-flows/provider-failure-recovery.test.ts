import { mkdir, readFile, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describeDualMode } from "../../helpers/dual-mode";
import type { ApiClient } from "../../helpers/api-client";
import { expectProblem } from "../../helpers/problem";
import type { ServerInstance } from "../../helpers/server";

async function connectMock(api: ApiClient, server: ServerInstance) {
  const { url } = await api.getProviderAuthUrl("mock");
  await api.raw("GET", url.replace(server.baseUrl, ""));
}

const providerTestOptions = {
  rateLimiter: { standard: { rate: 100, burst: 100 } },
} as const;

describeDualMode("Disconnected provider behavior", providerTestOptions, (getApi) => {
  it("rejects sync before the provider is connected", async () => {
    const response = await getApi().raw("POST", "/api/providers/mock/sync");
    await expectProblem(response, {
      type: "about:blank",
      title: "Internal Server Error",
      status: 500,
      detail: "not authenticated",
    });
  });
});

describeDualMode("Corrupt provider configuration", providerTestOptions, (getApi, getServer) => {
  it("connects the mock provider", async () => {
    await connectMock(getApi(), getServer());
  });

  it("falls back to remote files when the saved config is corrupt", async () => {
    const configPath = join(getServer().dataDir, "mock", ".config.json");
    await mkdir(join(getServer().dataDir, "mock"), { recursive: true });
    await writeFile(configPath, "{invalid");

    const { files } = await getApi().getProviderFiles("mock");
    expect(files.length).toBeGreaterThan(0);
    expect(files.every((file) => !file.selected)).toBe(true);
  });

  it("reports a sync error when the saved config is corrupt", async () => {
    const response = await getApi().raw("POST", "/api/providers/mock/sync");
    expect(response.status).toBe(500);
    expect(response.headers.get("content-type")).toContain("application/problem+json");
    const body = await response.json();
    expect(body.type).toBe("about:blank");
    expect(body.title).toBe("Internal Server Error");
    expect(body.detail).toContain("failed to load config");
  });
});

describeDualMode("Missing selected provider files", providerTestOptions, (getApi, getServer) => {
  it("warns when a selected remote file disappears from the listing", async () => {
    const providerDir = join(getServer().dataDir, "mock");
    await mkdir(providerDir, { recursive: true });
    await writeFile(
      join(providerDir, ".config.json"),
      JSON.stringify({
        files: [{ id: "missing", name: "missing.psafe3", path: "/", selected: true }],
      }),
    );

    const { files } = await getApi().getProviderFiles("mock");
    expect(files.every((file) => file.id !== "missing")).toBe(true);
    expect(getServer().getLogs()).toContain('previously-selected file "missing.psafe3"');
  });
});

describeDualMode("Invalid saved provider paths", providerTestOptions, (getApi, getServer) => {
  it("reports invalid paths during sync without touching outside files", async () => {
    const { url } = await getApi().getProviderAuthUrl("mock");
    await getApi().raw("GET", url.replace(getServer().baseUrl, ""));

    const providerDir = join(getServer().dataDir, "mock");
    await mkdir(providerDir, { recursive: true });
    await writeFile(
      join(providerDir, ".config.json"),
      JSON.stringify({
        files: [{ id: "simple.psafe3", name: "simple.psafe3", path: "../../../../", selected: true }],
      }),
    );

    const { results } = await getApi().syncProvider("mock");
    expect(results).toEqual([
      {
        name: "simple.psafe3",
        success: false,
        error: "path traversal not allowed: ../../../../",
      },
    ]);
  });
});

describeDualMode("Provider sync failure results", providerTestOptions, (getApi, getServer) => {
  it("connects the mock provider", async () => {
    await connectMock(getApi(), getServer());
  });

  it("reports missing remote files as per-file failures", async () => {
    await getApi().saveProviderFiles("mock", [{ id: "missing", name: "missing.psafe3", path: "/", selected: true }]);

    const { results } = await getApi().syncProvider("mock");
    expect(results).toEqual([
      {
        name: "missing.psafe3",
        success: false,
        error: "download failed: file not found: missing",
      },
    ]);
  });

  it("skips files whose reported size exceeds the configured maximum", async () => {
    const response = await getApi().raw("PUT", "/api/providers/mock/files", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        files: [
          {
            id: "simple.psafe3",
            name: "simple.psafe3",
            path: "/",
            size: 20 * 1024 * 1024,
            selected: true,
          },
        ],
      }),
    });
    expect(response.status).toBe(200);

    const { results } = await getApi().syncProvider("mock");
    expect(results).toEqual([
      {
        name: "simple.psafe3",
        success: false,
        error: "file exceeds maximum size (10485760 bytes)",
      },
    ]);
  });

  it("removes nested files and empty directories after deselection", async () => {
    const selected = {
      id: "simple.psafe3",
      name: "simple.psafe3",
      path: "/nested/deeper",
      selected: true,
    };
    await getApi().saveProviderFiles("mock", [selected]);
    await getApi().syncProvider("mock");

    const nestedFile = join(getServer().dataDir, "mock", "nested", "deeper", "simple.psafe3");
    expect((await readFile(nestedFile)).length).toBeGreaterThan(0);

    await getApi().saveProviderFiles("mock", [{ ...selected, selected: false }]);
    await getApi().syncProvider("mock");

    await expect(stat(nestedFile)).rejects.toThrow();
    await expect(stat(join(getServer().dataDir, "mock", "nested"))).rejects.toThrow();
  });

  it("rejects deleting a provider-managed safe through the static endpoint", async () => {
    const selected = {
      id: "simple.psafe3",
      name: "simple.psafe3",
      path: "/",
      selected: true,
    };
    await getApi().saveProviderFiles("mock", [selected]);
    await getApi().syncProvider("mock");
    const safe = (await getApi().listSafes()).find((item) => item.provider === "mock")!;

    const response = await getApi().deleteStaticSafe(safe.id);
    await expectProblem(response, {
      type: "about:blank",
      title: "Bad Request",
      status: 400,
      detail: "Can only delete static safes",
    });
  });
});
