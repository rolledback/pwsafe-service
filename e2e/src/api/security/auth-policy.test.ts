import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ApiClient } from "../../helpers/api-client";
import { expectProblem, problems } from "../../helpers/problem";
import { ServerInstance } from "../../helpers/server";

function proxyHeaders(ip: string) {
  return { "X-Real-IP": ip };
}

describe("Authentication policy", () => {
  describe("session IP binding", () => {
    let server: ServerInstance;
    let api: ApiClient;

    beforeAll(async () => {
      server = new ServerInstance({
        authMode: "enabled",
        password: "testpass",
        trustedProxies: ["127.0.0.1"],
        rateLimiter: { strict: { rate: 100, burst: 100 } },
      });
      await server.start();
      api = new ApiClient(server.baseUrl, server.csrfToken);
      await api.login("testpass", proxyHeaders("10.0.0.1"));
    });

    afterAll(async () => {
      await server.stop();
    });

    it("rejects a session used from another client IP", async () => {
      const rejected = await api.raw("GET", "/api/safes", { headers: proxyHeaders("10.0.0.2") });
      await expectProblem(rejected, problems.authenticationRequired);

      const accepted = await api.raw("GET", "/api/safes", { headers: proxyHeaders("10.0.0.1") });
      expect(accepted.status).toBe(200);
    });
  });

  describe("maximum sessions", () => {
    let server: ServerInstance;
    let clients: ApiClient[];

    beforeAll(async () => {
      server = new ServerInstance({
        authMode: "enabled",
        password: "testpass",
        maxSessions: 2,
        trustedProxies: ["127.0.0.1"],
        rateLimiter: { strict: { rate: 100, burst: 100 } },
      });
      await server.start();
      clients = [
        new ApiClient(server.baseUrl, server.csrfToken),
        new ApiClient(server.baseUrl, server.csrfToken),
        new ApiClient(server.baseUrl, server.csrfToken),
      ];
      for (let i = 0; i < clients.length; i++) {
        await clients[i].login("testpass", proxyHeaders(`10.0.0.${i + 1}`));
      }
    });

    afterAll(async () => {
      await server.stop();
    });

    it("evicts the oldest session when the cap is exceeded", async () => {
      const oldest = await clients[0].raw("GET", "/api/safes", { headers: proxyHeaders("10.0.0.1") });
      await expectProblem(oldest, problems.authenticationRequired);

      for (let i = 1; i < clients.length; i++) {
        const response = await clients[i].raw("GET", "/api/safes", { headers: proxyHeaders(`10.0.0.${i + 1}`) });
        expect(response.status).toBe(200);
      }
    });
  });

  describe("session lifetime cap", () => {
    let server: ServerInstance;
    let api: ApiClient;

    beforeAll(async () => {
      server = new ServerInstance({
        authMode: "enabled",
        password: "testpass",
        sessionTimeout: "2m",
        maxSessionLifetime: "1m",
        rateLimiter: { strict: { rate: 100, burst: 100 } },
      });
      await server.start();
      api = new ApiClient(server.baseUrl, server.csrfToken);
    });

    afterAll(async () => {
      await server.stop();
    });

    it("caps the inactivity timeout at the maximum lifetime", async () => {
      const response = await api.raw("POST", "/api/auth/login", {
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: "testpass" }),
      });
      expect(response.status).toBe(200);
      expect(response.headers.get("set-cookie")).toContain("Max-Age=60");
    });
  });
});
