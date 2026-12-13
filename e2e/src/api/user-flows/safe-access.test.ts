import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { it, expect } from "vitest";
import { describeDualMode } from "../../helpers/dual-mode";
import { expectProblem, expectProblemResult, problems } from "../../helpers/problem";
import type { SafeFile } from "../../../../frontend/src/api/client";

describeDualMode("Safe access user journey", { rateLimiter: { strict: { rate: 100, burst: 100 } } }, (getApi, getServer) => {
  let simpleSafe: SafeFile;
  let threeSafe: SafeFile;
  let structureSafe: SafeFile;
  let corruptSafe: SafeFile;

  it("find test safes", async () => {
    const api = getApi();
    await writeFile(join(getServer().dataDir, "static", "corrupt.psafe3"), "not a password safe");
    const safes = await api.listSafes();
    simpleSafe = safes.find((s) => s.name === "simple.psafe3")!;
    threeSafe = safes.find((s) => s.name === "three.psafe3")!;
    structureSafe = safes.find((s) => s.name === "structure.psafe3")!;
    corruptSafe = safes.find((s) => s.name === "corrupt.psafe3")!;
    expect(simpleSafe).toBeDefined();
    expect(threeSafe).toBeDefined();
    expect(structureSafe).toBeDefined();
    expect(corruptSafe).toBeDefined();
  });

  it("unlocks simple.psafe3 with correct password", async () => {
    const api = getApi();
    const { status, body } = await api.unlockSafe(simpleSafe.id, "password");

    expect(status).toBe(200);
    expect("groups" in body).toBe(true);
    expect("entries" in body).toBe(true);

    const structure = body as { groups: any[]; entries: any[] };
    expect(structure.groups.length).toBeGreaterThanOrEqual(1);

    const testGroup = structure.groups.find((g) => g.name === "test");
    expect(testGroup).toBeDefined();
    expect(testGroup.entries.length).toBe(1);
    expect(testGroup.entries[0].title).toBe("Test entry");
    expect(testGroup.entries[0].username).toBe("test");
    expect(testGroup.entries[0].uuid).toBe("c4dcfb52-b944-f141-af96-b746f184afe2");
  });

  it("unlocks three.psafe3 and verifies multi-group structure", async () => {
    const api = getApi();
    const { status, body } = await api.unlockSafe(threeSafe.id, "three3#;");

    expect(status).toBe(200);
    const structure = body as { groups: any[]; entries: any[] };
    expect(structure.groups.length).toBeGreaterThanOrEqual(3);

    const groupNames = structure.groups.map((g: any) => g.name);
    expect(groupNames).toContain("group1");
    expect(groupNames).toContain("group2");
    expect(groupNames).toContain("group 3");
  });

  it("unlocks root entries and nested repeated groups", async () => {
    const { status, body } = await getApi().unlockSafe(structureSafe.id, "structure-password");

    expect(status).toBe(200);
    const structure = body as { groups: any[]; entries: any[] };
    expect(structure.entries).toEqual([
      expect.objectContaining({
        title: "Root entry",
        username: "root-user",
      }),
    ]);

    const parent = structure.groups.find((group) => group.name === "Parent");
    expect(parent).toBeDefined();
    expect(parent.groups.map((group: any) => group.name).sort()).toEqual(["Child", "Sibling"]);
    const child = parent.groups.find((group: any) => group.name === "Child");
    expect(child.entries.map((entry: any) => entry.title).sort()).toEqual(["Child one", "Child two"]);
  });

  it("retrieves entry password for a known entry", async () => {
    const api = getApi();
    const entryUuid = "c4dcfb52-b944-f141-af96-b746f184afe2";

    const { status, body } = await api.getEntryPassword(simpleSafe.id, "password", entryUuid);

    expect(status).toBe(200);
    expect("password" in body).toBe(true);
    expect((body as { password: string }).password).toBe("password");
  });

  it("returns a safe-unlock problem for a wrong password", async () => {
    const api = getApi();
    const result = await api.unlockSafe(simpleSafe.id, "wrong-password");

    expectProblemResult(result, problems.safeUnlockFailed);
  });

  it("returns the same safe-unlock problem for a corrupt safe", async () => {
    const api = getApi();
    const result = await api.unlockSafe(corruptSafe.id, "password");

    expectProblemResult(result, problems.safeUnlockFailed);
  });

  it("returns a safe-unlock problem when retrieving an entry with a wrong password", async () => {
    const api = getApi();
    const result = await api.getEntryPassword(simpleSafe.id, "wrong-password", "c4dcfb52-b944-f141-af96-b746f184afe2");

    expectProblemResult(result, problems.safeUnlockFailed);
  });

  it("returns a safe-not-found problem for a non-existent safe ID", async () => {
    const api = getApi();
    const result = await api.unlockSafe("non-existent-safe-id", "password");

    expectProblemResult(result, problems.safeNotFound);
  });

  it("returns an entry-not-found problem for a wrong entry UUID", async () => {
    const api = getApi();
    const result = await api.getEntryPassword(simpleSafe.id, "password", "00000000-0000-0000-0000-000000000000");

    expectProblemResult(result, problems.entryNotFound);
  });

  it("returns Problem Details for missing unlock fields", async () => {
    const response = await getApi().raw("POST", `/api/safes/${simpleSafe.id}/unlock`, {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });

    await expectProblem(response, {
      type: "about:blank",
      title: "Bad Request",
      status: 400,
      detail: "Password is required.",
    });
  });

  it("returns Problem Details for malformed unlock JSON", async () => {
    const response = await getApi().raw("POST", `/api/safes/${simpleSafe.id}/unlock`, {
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
});
