import { it, expect, describe } from "vitest";
import { describeDualMode } from "../../helpers/dual-mode";
import { expectProblem } from "../../helpers/problem";

describeDualMode("Path Traversal Protection", {}, (getApi, getServer) => {
  it("PUT mock files with traversal path is rejected", async () => {
    const api = getApi();
    const resp = await api.raw("PUT", "/api/providers/mock/files", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        files: [
          {
            id: "simple.psafe3",
            name: "evil.txt",
            path: "../../../../",
            selected: true,
          },
        ],
      }),
    });
    await expectProblem(resp, {
      type: "about:blank",
      title: "Bad Request",
      status: 400,
      detail: "invalid file path: path traversal not allowed: ../../../../",
    });
  });

  it("PUT mock files with traversal path does not persist to config", async () => {
    const api = getApi();
    const server = getServer();
    // Connect the mock provider first
    const authUrlResp = await api.getProviderAuthUrl("mock");
    await api.raw("GET", new URL(authUrlResp.url).pathname + new URL(authUrlResp.url).search);

    // Attempt the bad PUT (should be rejected)
    await api.raw("PUT", "/api/providers/mock/files", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        files: [
          {
            id: "simple.psafe3",
            name: "evil.txt",
            path: "../../../../",
            selected: true,
          },
        ],
      }),
    });

    // Sync should have nothing to sync (bad files were never saved)
    const syncResp = await api.raw("POST", "/api/providers/mock/sync");
    const syncBody = await syncResp.json();
    const results = syncBody.results || [];
    const traversalResult = results.find((r: any) => r.name === "evil.txt");
    expect(traversalResult).toBeUndefined();
  }, 15000);

  it("DELETE with traversal-like ID returns 404 (ID-based, no path exposure)", async () => {
    const api = getApi();
    const resp = await api.raw("DELETE", "/api/providers/static/files/..%2F..%2Ftest");
    await expectProblem(resp, {
      type: "about:blank",
      title: "Not Found",
      status: 404,
      detail: "Safe not found",
    });
  });

  it("/web/ path traversal does not leak file contents", async () => {
    const api = getApi();
    const resp = await api.raw("GET", "/web/..%2F..%2Fbackend/go.mod", { csrfToken: null });
    const body = await resp.text();
    expect(body).not.toContain("module github.com");
  });

  it("/web/ nonexistent path serves SPA fallback", async () => {
    const api = getApi();
    const resp = await api.raw("GET", "/web/nonexistent-page", { csrfToken: null });
    expect(resp.status).toBe(200);
    const body = await resp.text();
    expect(body).toContain("</html>");
  });

  it("rejects malformed paths that begin with /web", async () => {
    const response = await getApi().raw("GET", "/web-invalid", { csrfToken: null });
    expect(response.status).toBe(404);
  });

  it("/web/ with Windows-reserved characters returns 400", async () => {
    const api = getApi();
    const resp = await api.raw("GET", "/web/%3Cscript%3E", { csrfToken: null });
    if (process.platform === "win32") {
      expect(resp.status).toBe(400);
    }
  });

  for (const encodedControl of ["%00", "%1F", "%7F"]) {
    it(`/web/ rejects control character ${encodedControl}`, async () => {
      const response = await getApi().raw("GET", `/web/${encodedControl}`, { csrfToken: null });
      expect(response.status).toBe(400);
    });
  }

  const traversalPatterns = ["..%2F", "..%252F"];

  for (const pattern of traversalPatterns) {
    it(`/web/ traversal pattern "${pattern}" does not leak files`, async () => {
      const api = getApi();
      const resp = await api.raw("GET", `/web/${pattern}${pattern}backend/go.mod`, { csrfToken: null });
      const body = await resp.text();
      expect(body).not.toContain("module github.com");
    });
  }
});
