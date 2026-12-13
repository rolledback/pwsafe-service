import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ApiClient } from "../../helpers/api-client";
import { ServerInstance } from "../../helpers/server";

describe("Invalid authentication settings", () => {
  let server: ServerInstance;
  let api: ApiClient;

  beforeAll(async () => {
    server = new ServerInstance({
      authMode: "enabled",
      password: "testpass",
      sessionTimeout: "invalid",
      bcryptCost: 2,
      maxSessions: -1,
      maxSessionLifetime: "invalid",
      rateLimiter: { strict: { rate: 100, burst: 100 } },
    });
    await server.start();
    api = new ApiClient(server.baseUrl, server.csrfToken);
  });

  afterAll(async () => {
    await server.stop();
  });

  it("uses defaults and remains usable", async () => {
    const response = await api.raw("POST", "/api/auth/login", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "testpass" }),
    });
    expect(response.status).toBe(200);
    expect(response.headers.get("set-cookie")).toContain("Max-Age=600");
  });
});

describe("Below-minimum maximum session lifetime", () => {
  let server: ServerInstance;
  let api: ApiClient;

  beforeAll(async () => {
    server = new ServerInstance({
      authMode: "enabled",
      password: "testpass",
      sessionTimeout: "2m",
      maxSessionLifetime: "1s",
      rateLimiter: { strict: { rate: 100, burst: 100 } },
    });
    await server.start();
    api = new ApiClient(server.baseUrl, server.csrfToken);
  });

  afterAll(async () => {
    await server.stop();
  });

  it("ignores the invalid maximum and keeps the configured inactivity timeout", async () => {
    const response = await api.raw("POST", "/api/auth/login", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: "testpass" }),
    });
    expect(response.status).toBe(200);
    expect(response.headers.get("set-cookie")).toContain("Max-Age=120");
  });
});
