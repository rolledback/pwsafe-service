import { test as base, expect } from "@playwright/test";
import { ServerInstance, type ServerOptions } from "../helpers/server";

type BrowserFixtures = {
  server: ServerInstance;
  appUrl: string;
};

type BrowserOptions = {
  serverOptions: ServerOptions;
};

const defaultRateLimiter = {
  standard: { rate: 100, burst: 100 },
  strict: { rate: 100, burst: 100 },
  web: { rate: 100, burst: 100 },
};

export const test = base.extend<BrowserFixtures & BrowserOptions>({
  serverOptions: [{}, { option: true }],

  server: async ({ serverOptions }, use) => {
    const server = new ServerInstance({
      ...serverOptions,
      rateLimiter: {
        ...defaultRateLimiter,
        ...serverOptions.rateLimiter,
      },
    });
    await server.start();
    try {
      await use(server);
    } finally {
      await server.stop();
    }
  },

  appUrl: async ({ server }, use) => {
    await use(`${server.baseUrl}/web/`);
  },
});

export { expect };
