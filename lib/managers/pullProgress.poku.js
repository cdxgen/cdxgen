import { assert, describe, it } from "poku";

import { createPullTally, showImagePull } from "./pullProgress.js";

const line = (entry) => `${JSON.stringify(entry)}\r\n`;

// The shape of a recorded `images/create` answer of a Docker daemon.
const STREAM = [
  { status: "Pulling from library/alpine", id: "3.20" },
  { status: "Pulling fs layer", progressDetail: {}, id: "aaa" },
  { status: "Already exists", progressDetail: {}, id: "bbb" },
  {
    status: "Downloading",
    progressDetail: { current: 1_000_000, total: 4_000_000 },
    id: "aaa",
  },
  { status: "Download complete", progressDetail: {}, id: "aaa" },
  {
    status: "Extracting",
    progressDetail: { current: 500, total: 4_000_000 },
    id: "aaa",
  },
  { status: "Pull complete", progressDetail: {}, id: "aaa" },
  { status: "Status: Downloaded newer image for alpine:3.20" },
]
  .map(line)
  .join("");

await describe("createPullTally()", async () => {
  await it("adds up the layers of a stream read in pieces", () => {
    const tally = createPullTally();
    for (let at = 0; at < STREAM.length; at += 7) {
      tally.push(Buffer.from(STREAM.slice(at, at + 7)));
    }
    assert.deepStrictEqual(tally.totals(), {
      received: 4_000_000,
      size: 4_000_000,
      layers: 2,
      unpacked: 2,
    });
  });

  await it("skips lines that are not progress", () => {
    const tally = createPullTally();
    tally.push('not json\n{"error":"denied"}\nnull\n');
    assert.strictEqual(tally.totals().layers, 0);
  });
});

await describe("showImagePull()", async () => {
  await it("shows bytes of the total and the layers unpacked", () => {
    const calls = [];
    const note =
      (name) =>
      (...args) =>
        calls.push([name, ...args]);
    const controller = {
      interactive: true,
      plain: false,
      format: "text",
      phase: () => ({
        progress: note("progress"),
        detail: note("detail"),
        succeed: note("succeed"),
        dismiss: note("dismiss"),
      }),
    };
    const pull = showImagePull("alpine:3.20", { controller });
    pull.push(STREAM);
    pull.finish();
    const progress = calls.find(([name]) => name === "progress");
    assert.match(progress[3], /^4\.0 MB of 4\.0 MB, /);
    assert.deepStrictEqual(
      calls.find(([name]) => name === "detail"),
      ["detail", "2 of 2 layers unpacked"],
    );
    assert.deepStrictEqual(calls.at(-1), ["succeed", "4.0 MB in 2 layers"]);
  });
});
