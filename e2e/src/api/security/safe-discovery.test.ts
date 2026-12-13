import { copyFile, mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describeDualMode } from "../../helpers/dual-mode";

describeDualMode("Safe discovery rules", {}, (getApi, getServer) => {
  it("ignores hidden, nested static, and symlinked safes while scanning provider directories recursively", async () => {
    const dataDir = getServer().dataDir;
    const staticDir = join(dataDir, "static");
    const source = join(staticDir, "simple.psafe3");

    await writeFile(join(staticDir, ".hidden.psafe3"), "hidden");
    await mkdir(join(staticDir, "nested"), { recursive: true });
    await copyFile(source, join(staticDir, "nested", "nested.psafe3"));
    await symlink(source, join(staticDir, "linked.psafe3"));

    const manualDir = join(dataDir, "manual", "nested");
    await mkdir(manualDir, { recursive: true });
    await copyFile(source, join(manualDir, "visible.psafe3"));
    await writeFile(join(manualDir, ".hidden.psafe3"), "hidden");
    const hiddenDir = join(dataDir, "manual", ".hidden");
    await mkdir(hiddenDir);
    await copyFile(source, join(hiddenDir, "hidden-dir.psafe3"));

    const safes = await getApi().listSafes();
    const names = safes.map((safe) => safe.name);
    expect(names).not.toContain(".hidden.psafe3");
    expect(names).not.toContain("nested.psafe3");
    expect(names).not.toContain("linked.psafe3");
    expect(names).not.toContain("hidden-dir.psafe3");

    const manualSafe = safes.find((safe) => safe.name === "visible.psafe3");
    expect(manualSafe).toBeDefined();
    expect(manualSafe!.provider).toBe("manual");
    expect(manualSafe!.path).toContain("/data/manual/nested/visible.psafe3");
  });
});
