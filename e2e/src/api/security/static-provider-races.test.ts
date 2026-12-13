import { rm } from "node:fs/promises";
import { join } from "node:path";
import { describeDualMode } from "../../helpers/dual-mode";
import { expectProblem } from "../../helpers/problem";

describeDualMode("Static safe filesystem races", {}, (getApi, getServer) => {
  it("reports an invalid path when a listed safe disappears before deletion", async () => {
    const api = getApi();
    const safe = (await api.listSafes()).find((item) => item.provider === "static" && item.name === "simple.psafe3")!;
    await rm(join(getServer().dataDir, "static", "simple.psafe3"));

    const response = await api.deleteStaticSafe(safe.id);
    await expectProblem(response, {
      type: "about:blank",
      title: "Bad Request",
      status: 400,
      detail: "Invalid safe path",
    });
  });
});
