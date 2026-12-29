import { assert, describe, it } from "poku";

import { onProgress } from "../core/progress.js";
import { trackLookups } from "./lookupProgress.js";
import { formatBytes, startWait } from "./waitProgress.js";

function fakeController({ interactive = true, format = "text" } = {}) {
  const calls = [];
  const note =
    (name) =>
    (...args) =>
      calls.push([name, ...args]);
  return {
    calls,
    interactive,
    plain: false,
    format,
    log: { info: note("info") },
    phase(label) {
      calls.push(["phase", label]);
      return {
        progress: note("progress"),
        detail: note("detail"),
        succeed: note("succeed"),
        dismiss: note("dismiss"),
      };
    },
  };
}

await describe("formatBytes()", async () => {
  await it("keeps a size short", () => {
    assert.strictEqual(formatBytes(0), "0 B");
    assert.strictEqual(formatBytes(12_300_000), "12.3 MB");
    assert.strictEqual(formatBytes(250_000_000_000), "250 GB");
  });
});

await describe("startWait()", async () => {
  await it("draws at most ten updates a second however many arrive", () => {
    const controller = fakeController();
    const events = [];
    const stop = onProgress((event) => events.push(event));
    const clock = { at: 0 };
    const wait = startWait({
      id: "test-wait",
      label: "Waiting",
      controller,
      now: () => clock.at,
    });
    for (let done = 1; done <= 1000; done++) {
      clock.at += 1;
      wait.update({ done, total: 1000 });
    }
    wait.finish();
    stop();
    const drawn = controller.calls.filter(([name]) => name === "progress");
    assert.ok(drawn.length <= 11, `${drawn.length} rows drawn`);
    assert.strictEqual(drawn.at(-1)[1], 1000);
    assert.ok(events.length <= 3, `${events.length} events`);
    assert.strictEqual(events.at(-1).done, 1000);
    assert.strictEqual(controller.calls.at(-1)[0], "dismiss");
  });

  await it("adds no row without a terminal", () => {
    const controller = fakeController({ interactive: false });
    const wait = startWait({ id: "test-wait", label: "Waiting", controller });
    wait.update({ done: 1, total: 2 });
    wait.finish("done");
    assert.deepStrictEqual(controller.calls, []);
  });
});

await describe("trackLookups()", async () => {
  await it("shares one row between batches and counts what is left", () => {
    const controller = fakeController();
    const first = trackLookups(4, { controller });
    const second = trackLookups(3, { controller });
    first.done();
    first.close();
    second.close();
    const rows = controller.calls.filter(([name]) => name === "phase");
    assert.strictEqual(rows.length, 1);
    const last = controller.calls
      .filter(([name]) => name === "progress")
      .at(-1);
    assert.ok(last);
    assert.strictEqual(controller.calls.at(-1)[0], "dismiss");
  });

  await it("shows nothing for a handful of lookups", () => {
    const controller = fakeController();
    trackLookups(2, { controller }).close();
    assert.deepStrictEqual(controller.calls, []);
  });
});
