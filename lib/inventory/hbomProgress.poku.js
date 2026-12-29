import { assert, describe, it } from "poku";

import { onProgress } from "../core/progress.js";
import { followCollectors } from "./hbomProgress.js";

await describe("followCollectors()", async () => {
  await it("reports each answered command as a step of its area", () => {
    const details = [];
    let dismissed = 0;
    const controller = {
      interactive: true,
      format: "text",
      phase: () => ({
        detail: (text) => details.push(text),
        dismiss: () => {
          dismissed += 1;
        },
      }),
    };
    const events = [];
    const stop = onProgress((event) => events.push(event));
    let at = 0;
    const progress = followCollectors(controller, () => at);
    at = 1500;
    progress.trace.activities.push({ kind: "file-read", category: "platform" });
    progress.trace.activities.push({
      kind: "command",
      category: "storage",
      command: "/usr/sbin/diskutil",
      args: ["info", "SERIAL-123"],
      status: "failed",
    });
    progress.finish();
    stop();
    assert.strictEqual(progress.trace.activities.length, 2);
    assert.deepStrictEqual(
      events.map((event) => event.type),
      ["step.started", "step.finished"],
    );
    assert.strictEqual(events[1].outcome, "failed");
    assert.strictEqual(events[1].elapsedMs, 1500);
    assert.deepStrictEqual(details, ["1 command, last diskutil (storage)"]);
    assert.ok(!JSON.stringify([events, details]).includes("SERIAL"));
    assert.strictEqual(dismissed, 1);
  });
});
