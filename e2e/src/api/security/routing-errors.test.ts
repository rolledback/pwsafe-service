import { describe, expect, it } from "vitest";
import { describeDualMode } from "../../helpers/dual-mode";
import { expectProblem } from "../../helpers/problem";

describeDualMode(
  "API routing errors",
  {
    rateLimiter: {
      standard: { rate: 100, burst: 100 },
      strict: { rate: 100, burst: 100 },
    },
  },
  (getApi) => {
    const cases = [
      { method: "GET", path: "/api/providers/", status: 400, title: "Bad Request", detail: "Provider ID required" },
      { method: "GET", path: "/api/providers/missing/status", status: 404, title: "Not Found", detail: "Provider not found" },
      { method: "GET", path: "/api/providers/mock/missing", status: 404, title: "Not Found", detail: "Unknown action" },
      {
        method: "POST",
        path: "/api/providers/mock/status",
        status: 405,
        title: "Method Not Allowed",
        detail: "Method not allowed",
      },
      {
        method: "POST",
        path: "/api/providers/mock/auth/url",
        status: 405,
        title: "Method Not Allowed",
        detail: "Method not allowed",
      },
      {
        method: "GET",
        path: "/api/providers/mock/disconnect",
        status: 405,
        title: "Method Not Allowed",
        detail: "Method not allowed",
      },
      {
        method: "POST",
        path: "/api/providers/mock/files",
        status: 405,
        title: "Method Not Allowed",
        detail: "Method not allowed",
      },
      {
        method: "GET",
        path: "/api/providers/mock/sync",
        status: 405,
        title: "Method Not Allowed",
        detail: "Method not allowed",
      },
      { method: "GET", path: "/api/providers/static/missing", status: 404, title: "Not Found", detail: "Unknown action" },
      {
        method: "GET",
        path: "/api/providers/static/files",
        status: 405,
        title: "Method Not Allowed",
        detail: "Method not allowed",
      },
      {
        method: "POST",
        path: "/api/providers/static/files/id",
        status: 405,
        title: "Method Not Allowed",
        detail: "Method not allowed",
      },
      { method: "DELETE", path: "/api/providers/static/files", status: 400, title: "Bad Request", detail: "Filename required" },
    ];

    for (const testCase of cases) {
      it(`${testCase.method} ${testCase.path} returns ${testCase.status}`, async () => {
        const response = await getApi().raw(testCase.method, testCase.path);
        await expectProblem(response, {
          type: "about:blank",
          title: testCase.title,
          status: testCase.status,
          detail: testCase.detail,
        });
      });
    }

    it("rejects non-GET OAuth callbacks", async () => {
      const response = await getApi().raw("POST", "/api/providers/mock/auth/callback");
      await expectProblem(response, {
        type: "about:blank",
        title: "Method Not Allowed",
        status: 405,
        detail: "Method not allowed",
      });
    });

    it("returns 404 for unknown safe actions", async () => {
      const response = await getApi().raw("POST", "/api/safes/unknown/action", {
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      expect(response.status).toBe(404);
    });

    it("rejects malformed provider file selections", async () => {
      const response = await getApi().raw("PUT", "/api/providers/mock/files", {
        headers: { "Content-Type": "application/json" },
        body: "{invalid",
      });
      await expectProblem(response, {
        type: "about:blank",
        title: "Bad Request",
        status: 400,
        detail: "Invalid request body",
      });
    });

    it("redirects non-API paths into the web application", async () => {
      const response = await getApi().raw("GET", "/nested/page", { csrfToken: null });
      expect(response.status).toBe(301);
      expect(response.headers.get("location")).toBe("/web/nested/page");
    });
  },
);
