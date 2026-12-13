import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { ServerInstance } from "../../helpers/server";
import { ApiClient } from "../../helpers/api-client";
import { expectProblem, problems } from "../../helpers/problem";

describe("Auth login and logout", () => {
  let server: ServerInstance;
  let api: ApiClient;

  beforeAll(async () => {
    server = new ServerInstance({
      authMode: "enabled",
      password: "testpass",
      rateLimiter: { strict: { rate: 100, burst: 100 } },
    });
    await server.start();
    api = new ApiClient(server.baseUrl, server.csrfToken);
  });

  afterAll(async () => {
    await server.stop();
  });

  it("login with correct password succeeds", async () => {
    const resp = await api.raw("POST", "/api/auth/login", {
      body: JSON.stringify({ password: "testpass" }),
      headers: { "Content-Type": "application/json" },
    });
    expect(resp.status).toBe(200);
    const setCookie = resp.headers.get("set-cookie");
    expect(setCookie).toBeTruthy();
    expect(setCookie).toContain("pwsafe_session_id=");
  });

  it("login with wrong password fails", async () => {
    const resp = await api.raw("POST", "/api/auth/login", {
      body: JSON.stringify({ password: "wrongpass" }),
      headers: { "Content-Type": "application/json" },
    });
    expect(resp.headers.get("www-authenticate")).toBe('PWSafe realm="pwsafe-service"');
    await expectProblem(resp, problems.invalidCredentials);
  });

  it("after login, protected endpoints return 200", async () => {
    await api.login("testpass");
    const resp = await api.raw("GET", "/api/safes");
    expect(resp.status).toBe(200);
    const body = await resp.json();
    expect(Array.isArray(body)).toBe(true);
  });

  it("after logout, protected endpoints return 401", async () => {
    await api.logout();
    const resp = await api.raw("GET", "/api/safes");
    expect(resp.headers.get("www-authenticate")).toBe('PWSafe realm="pwsafe-service"');
    await expectProblem(resp, problems.authenticationRequired);
  });

  it("login again after logout works", async () => {
    await api.login("testpass");
    const resp = await api.raw("GET", "/api/safes");
    expect(resp.status).toBe(200);
    const body = await resp.json();
    expect(Array.isArray(body)).toBe(true);
  });

  it("auth status shows authenticated after login", async () => {
    await api.login("testpass");
    const resp = await api.raw("GET", "/api/auth/status");
    expect(resp.status).toBe(200);
    const body = await resp.json();
    expect(body.mode).toBe("enabled");
    expect(body.authenticated).toBe(true);
  });

  it("re-login invalidates prior session", async () => {
    await api.login("testpass");

    // Save current session cookie
    const firstSessionResp = await api.raw("GET", "/api/safes");
    expect(firstSessionResp.status).toBe(200);

    // Create a second client that will hold the first session's cookie
    const api2 = new ApiClient(server.baseUrl, server.csrfToken);
    (api2 as any).cookies["pwsafe_session_id"] = (api as any).cookies["pwsafe_session_id"];

    // Login again with the main client (invalidates old session from same IP)
    await api.login("testpass");

    // Old session (in api2) should now be invalid
    const resp = await api2.raw("GET", "/api/safes");
    expect(resp.headers.get("www-authenticate")).toBe('PWSafe realm="pwsafe-service"');
    await expectProblem(resp, problems.authenticationRequired);
  });

  it("logout without session cookie returns 401", async () => {
    // Create a fresh client with no cookies
    const freshApi = new ApiClient(server.baseUrl, server.csrfToken);
    const resp = await freshApi.raw("POST", "/api/auth/logout");
    expect(resp.headers.get("www-authenticate")).toBe('PWSafe realm="pwsafe-service"');
    await expectProblem(resp, problems.authenticationRequired);
  });

  it("malformed session cookie returns 401 not 500", async () => {
    // Create a client and manually set a garbage cookie
    const badApi = new ApiClient(server.baseUrl, server.csrfToken);
    (badApi as any).cookies["pwsafe_session_id"] = "not-valid-hex!!!garbage";
    const resp = await badApi.raw("GET", "/api/safes");
    expect(resp.headers.get("www-authenticate")).toBe('PWSafe realm="pwsafe-service"');
    await expectProblem(resp, problems.authenticationRequired);
  });

  it("non-hex session cookie returns 401 not 500", async () => {
    const badApi = new ApiClient(server.baseUrl, server.csrfToken);
    (badApi as any).cookies["pwsafe_session_id"] = "z".repeat(32);
    const response = await badApi.raw("GET", "/api/safes");
    await expectProblem(response, problems.authenticationRequired);
  });

  it("malformed cookie syntax returns 401 not 500", async () => {
    const freshApi = new ApiClient(server.baseUrl, server.csrfToken);
    const response = await freshApi.raw("GET", "/api/safes", {
      headers: { Cookie: "pwsafe_session_id=%zz" },
    });
    await expectProblem(response, problems.authenticationRequired);
  });

  it("oversized login body is rejected", async () => {
    const bigBody = JSON.stringify({ password: "x".repeat(2000) });
    const resp = await api.raw("POST", "/api/auth/login", {
      body: bigBody,
      headers: { "Content-Type": "application/json" },
    });
    await expectProblem(resp, {
      type: "about:blank",
      title: "Bad Request",
      status: 400,
      detail: "The request body must be valid JSON.",
    });
  });
});
