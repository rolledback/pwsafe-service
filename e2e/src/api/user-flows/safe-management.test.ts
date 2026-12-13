import { it, expect } from "vitest";
import { describeDualMode } from "../../helpers/dual-mode";
import { loadTestSafe } from "../../helpers/fixtures";
import { expectProblem } from "../../helpers/problem";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describeDualMode("Safe upload and delete management", {}, (getApi) => {
  const uploadName = "uploaded-test.psafe3";

  it("uploads a safe file and it appears in the safe list", async () => {
    const api = getApi();
    const content = await loadTestSafe("simple.psafe3");
    const resp = await api.uploadStaticSafe(uploadName, content);

    expect(resp.status).toBe(200);
    const body = await resp.json();
    expect(body.success).toBe(true);
    expect(body.name).toBe(uploadName);

    const safes = await api.listSafes();
    const names = safes.map((s) => s.name);
    expect(names).toContain(uploadName);
  });

  it("returns 409 when uploading a duplicate filename", async () => {
    const api = getApi();
    const content = await loadTestSafe("simple.psafe3");
    const resp = await api.uploadStaticSafe(uploadName, content);

    expect(resp.status).toBe(409);
    const body = await resp.json();
    expect(body.exists).toBe(true);
    expect(body.name).toBe(uploadName);
  });

  it("succeeds when uploading duplicate with overwrite=true", async () => {
    const api = getApi();
    const content = await loadTestSafe("simple.psafe3");
    const resp = await api.uploadStaticSafe(uploadName, content, true);

    expect(resp.status).toBe(200);
    const body = await resp.json();
    expect(body.success).toBe(true);
  });

  it("deletes the uploaded safe and it disappears from safe list", async () => {
    const api = getApi();
    // Allow general rate limiter to refill after previous requests
    await sleep(500);

    // Find the safe ID for the uploaded file
    const safes = await api.listSafes();
    const uploaded = safes.find((s) => s.name === uploadName);
    expect(uploaded).toBeDefined();

    const resp = await api.deleteStaticSafe(uploaded!.id);

    expect(resp.status).toBe(200);
    const body = await resp.json();
    expect(body.success).toBe(true);

    const safesAfter = await api.listSafes();
    const names = safesAfter.map((s) => s.name);
    expect(names).not.toContain(uploadName);
  });

  it("returns error when deleting a non-existent safe", async () => {
    const api = getApi();
    await sleep(500);
    const resp = await api.deleteStaticSafe("0000000000000000");

    await expectProblem(resp, {
      type: "about:blank",
      title: "Not Found",
      status: 404,
      detail: "Safe not found",
    });
  });
});
