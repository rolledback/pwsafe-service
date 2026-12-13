import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { ServerInstance } from "../../helpers/server";
import { ApiClient } from "../../helpers/api-client";
import { expectProblem, problems } from "../../helpers/problem";
import { delay, waitFor } from "../../helpers/wait";

describe("Auth session expiry", { timeout: 30_000 }, () => {
  let server: ServerInstance;
  let api: ApiClient;

  beforeAll(async () => {
    server = new ServerInstance({
      authMode: "enabled",
      password: "testpass",
      sessionTimeout: "2s",
      rateLimiter: { strict: { rate: 100, burst: 100 } },
    });
    await server.start();
    api = new ApiClient(server.baseUrl, server.csrfToken);
  });

  afterAll(async () => {
    await server.stop();
  });

  it("after login, immediately access endpoint succeeds", async () => {
    await api.login("testpass");
    const resp = await api.raw("GET", "/api/safes");
    expect(resp.status).toBe(200);
    expect(resp.headers.get("set-cookie")).toContain("Max-Age=2");
  });

  it("after session timeout, access endpoint returns 401", async () => {
    await api.login("testpass");
    await waitFor(async () => !(await api.getAuthStatus()).authenticated, {
      timeout: 5_000,
      description: "session expiration",
    });
    const resp = await api.raw("GET", "/api/safes");
    expect(resp.headers.get("www-authenticate")).toBe('PWSafe realm="pwsafe-service"');
    await expectProblem(resp, problems.authenticationRequired);
  });

  it("activity extends session lifetime", async () => {
    await api.login("testpass");
    // Keep the session active beyond its inactivity timeout.
    for (let i = 0; i < 3; i++) {
      await delay(1000);
      const resp = await api.raw("GET", "/api/safes");
      expect(resp.status).toBe(200);
    }
    // Session should still be valid because activity extends it
    const resp = await api.raw("GET", "/api/safes");
    expect(resp.status).toBe(200);

    await waitFor(async () => !(await api.getAuthStatus()).authenticated, {
      timeout: 5_000,
      description: "session expiration after activity stops",
    });
    const expiredResp = await api.raw("GET", "/api/safes");
    expect(expiredResp.headers.get("www-authenticate")).toBe('PWSafe realm="pwsafe-service"');
    await expectProblem(expiredResp, problems.authenticationRequired);
  });

  it("auth status does not extend session lifetime", async () => {
    await api.login("testpass");

    const statusResp = await api.raw("GET", "/api/auth/status");
    expect(statusResp.status).toBe(200);
    const body = await statusResp.json();
    expect(body.authenticated).toBe(true);

    await waitFor(async () => !(await api.getAuthStatus()).authenticated, {
      timeout: 5_000,
      description: "session expiration while polling auth status",
    });
    const protectedResp = await api.raw("GET", "/api/safes");
    expect(protectedResp.headers.get("www-authenticate")).toBe('PWSafe realm="pwsafe-service"');
    await expectProblem(protectedResp, problems.authenticationRequired);
  });
});
