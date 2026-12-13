import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describeDualMode } from "../../helpers/dual-mode";
import { expectProblem } from "../../helpers/problem";

const providerOptions = {
  rateLimiter: { standard: { rate: 100, burst: 100 } },
} as const;

describeDualMode("Provider disconnect without local state", providerOptions, (getApi) => {
  it("disconnects cleanly before any provider files are saved", async () => {
    const result = await getApi().disconnectProvider("mock");
    expect(result.success).toBe(true);
  });
});

describeDualMode("Provider status failures", { ...providerOptions, mockProvider: { statusError: true } }, (getApi) => {
  it("returns an error when provider status is unavailable", async () => {
    const response = await getApi().raw("GET", "/api/providers/mock/status");
    await expectProblem(response, {
      type: "about:blank",
      title: "Internal Server Error",
      status: 500,
      detail: "Failed to get provider status",
    });
  });

  it("still lists remote files when only status lookup fails", async () => {
    const response = await getApi().raw("GET", "/api/providers/mock/files");
    expect(response.status).toBe(200);
    const body = await response.json();
    expect(body.files.length).toBeGreaterThan(0);
  });

  it("reports status lookup failures during sync", async () => {
    const response = await getApi().raw("POST", "/api/providers/mock/sync");
    expect(response.status).toBe(500);
    const body = await response.json();
    expect(body.detail).toContain("failed to check connection status");
    expect(body.detail).toContain("mock status failure");
  });
});

describeDualMode("Provider authentication failures", { ...providerOptions, mockProvider: { authError: true } }, (getApi) => {
  it("returns an error when an auth URL cannot be created", async () => {
    const response = await getApi().raw("GET", "/api/providers/mock/auth/url");
    await expectProblem(response, {
      type: "about:blank",
      title: "Internal Server Error",
      status: 500,
      detail: "Failed to get auth URL",
    });
  });

  it("redirects callback failures to a generic browser error", async () => {
    const response = await getApi().raw("GET", "/api/providers/mock/auth/callback?code=failed");
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe("/web/add/mock?error=auth_error");
  });
});

describeDualMode(
  "Provider disconnect failures",
  { ...providerOptions, mockProvider: { disconnectError: true } },
  (getApi, getServer) => {
    it("connects the mock provider", async () => {
      const { url } = await getApi().getProviderAuthUrl("mock");
      await getApi().raw("GET", url.replace(getServer().baseUrl, ""));
    });

    it("returns an error when disconnect fails", async () => {
      const response = await getApi().raw("POST", "/api/providers/mock/disconnect");
      await expectProblem(response, {
        type: "about:blank",
        title: "Internal Server Error",
        status: 500,
        detail: "Failed to disconnect provider",
      });
    });
  },
);

describeDualMode(
  "Provider account metadata",
  { ...providerOptions, mockProvider: { accountName: "Mock User", accountEmail: "mock@example.com" } },
  (getApi, getServer) => {
    it("connects and returns configured account metadata", async () => {
      const { url } = await getApi().getProviderAuthUrl("mock");
      const callback = await getApi().raw("GET", url.replace(getServer().baseUrl, ""));
      expect(callback.status).toBe(302);

      const status = await getApi().getProviderStatus("mock");
      expect(status.accountName).toBe("Mock User");
      expect(status.accountEmail).toBe("mock@example.com");

      const sync = await getApi().syncProvider("mock");
      expect(sync.results).toEqual([]);
    });
  },
);

describeDualMode(
  "Provider listing failures",
  { ...providerOptions, mockProvider: { listError: true } },
  (getApi, getServer) => {
    it("returns cached selections when remote listing fails", async () => {
      const providerDir = join(getServer().dataDir, "mock");
      await mkdir(providerDir, { recursive: true });
      await writeFile(
        join(providerDir, ".config.json"),
        JSON.stringify({
          files: [{ id: "cached", name: "cached.psafe3", path: "/", selected: true }],
        }),
      );

      const { files } = await getApi().getProviderFiles("mock");
      expect(files).toEqual([{ id: "cached", name: "cached.psafe3", path: "/", size: 0, selected: true }]);
    });
  },
);

describeDualMode("Provider stream failures", { ...providerOptions, mockProvider: { readError: true } }, (getApi, getServer) => {
  it("connects the mock provider", async () => {
    const { url } = await getApi().getProviderAuthUrl("mock");
    await getApi().raw("GET", url.replace(getServer().baseUrl, ""));
  });

  it("reports failures while reading downloaded content", async () => {
    const { files } = await getApi().getProviderFiles("mock");
    await getApi().saveProviderFiles("mock", [{ ...files[0], selected: true }]);

    const { results } = await getApi().syncProvider("mock");
    expect(results).toEqual([
      {
        name: files[0].name,
        success: false,
        error: "failed to write file: mock read failure",
      },
    ]);
  });
});

describeDualMode("Provider downloaded size enforcement", { ...providerOptions, maxSafeFileSize: 100 }, (getApi, getServer) => {
  it("connects the mock provider", async () => {
    const { url } = await getApi().getProviderAuthUrl("mock");
    await getApi().raw("GET", url.replace(getServer().baseUrl, ""));
  });

  it("rejects content larger than the limit when remote size metadata is absent", async () => {
    const { files } = await getApi().getProviderFiles("mock");
    const saveResponse = await getApi().raw("PUT", "/api/providers/mock/files", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ files: [{ ...files[0], size: 0, selected: true }] }),
    });
    expect(saveResponse.status).toBe(200);

    const { results } = await getApi().syncProvider("mock");
    expect(results).toEqual([
      {
        name: files[0].name,
        success: false,
        error: "downloaded file exceeds maximum size (100 bytes)",
      },
    ]);
  });
});

describeDualMode(
  "Provider download failures",
  { ...providerOptions, mockProvider: { downloadError: true } },
  (getApi, getServer) => {
    it("connects the mock provider", async () => {
      const { url } = await getApi().getProviderAuthUrl("mock");
      await getApi().raw("GET", url.replace(getServer().baseUrl, ""));
    });

    it("returns per-file failures when downloads fail", async () => {
      const { files } = await getApi().getProviderFiles("mock");
      await getApi().saveProviderFiles("mock", [{ ...files[0], selected: true }]);

      const { results } = await getApi().syncProvider("mock");
      expect(results).toEqual([
        {
          name: files[0].name,
          success: false,
          error: "download failed: mock download failure",
        },
      ]);
    });
  },
);
