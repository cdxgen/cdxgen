import { assert, describe, it } from "poku";
import sinon from "sinon";

import { printToolOutput, wantsToolOutput } from "./toolOutput.js";
import { ui } from "./ui.js";

await describe("the output of a failed tool", async () => {
  await it("is wanted by a --fail-on-error run", () => {
    assert.strictEqual(wantsToolOutput({ failOnError: true }), true);
  });

  await it("is printed redacted, and empty chunks are left out", () => {
    const info = sinon.stub(ui.log, "info");
    try {
      printToolOutput(
        { failOnError: true },
        "fetching https://user:hunter2@example.com/repo failed",
        "",
        undefined,
      );
    } finally {
      info.restore();
    }
    sinon.assert.calledOnce(info);
    assert.ok(!info.firstCall.args[0].includes("hunter2"));
  });
});
