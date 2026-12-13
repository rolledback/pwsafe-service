import { describeDualMode } from "../../helpers/dual-mode";
import { expectProblem, problems } from "../../helpers/problem";
import type { SafeFile } from "../../../../frontend/src/api/client";

describeDualMode(
  "Safe operation boundaries",
  {
    maxSafeFileSize: 100,
    rateLimiter: { strict: { rate: 100, burst: 100 } },
  },
  (getApi) => {
    let simpleSafe: SafeFile;

    it("finds a safe larger than the configured maximum", async () => {
      const safes = await getApi().listSafes();
      simpleSafe = safes.find((safe) => safe.name === "simple.psafe3")!;
      expect(simpleSafe).toBeDefined();
    });

    it("rejects unlocking a safe larger than the configured maximum", async () => {
      const result = await getApi().unlockSafe(simpleSafe.id, "password");
      expect(result.status).toBe(413);
      expect(result.contentType).toContain("application/problem+json");
      expect(result.body).toEqual({
        type: problems.payloadTooLarge.type,
        title: "Safe file too large",
        status: 413,
        detail: "The safe exceeds the configured maximum file size.",
      });
    });

    it("rejects missing entry request fields", async () => {
      const response = await getApi().raw("POST", `/api/safes/${simpleSafe.id}/entry`, {
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      await expectProblem(response, {
        type: "about:blank",
        title: "Bad Request",
        status: 400,
        detail: "Password and entryUuid are required.",
      });
    });

    it("rejects malformed entry request JSON", async () => {
      const response = await getApi().raw("POST", `/api/safes/${simpleSafe.id}/entry`, {
        headers: { "Content-Type": "application/json" },
        body: "{invalid",
      });
      await expectProblem(response, {
        type: "about:blank",
        title: "Bad Request",
        status: 400,
        detail: "The request body must be valid JSON.",
      });
    });

    it("returns safe-not-found for entry requests against a missing safe", async () => {
      const response = await getApi().raw("POST", "/api/safes/missing/entry", {
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: "password", entryUuid: "missing" }),
      });
      await expectProblem(response, problems.safeNotFound);
    });
  },
);
