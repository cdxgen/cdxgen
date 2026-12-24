import { resolve } from "node:path";

import { assert, describe, it } from "poku";

import {
  applyCryptoReach,
  callFrame,
  frameFile,
  indexCallEdges,
  MAX_CALL_FRAMES,
  reachOfSites,
  walkCallGraph,
} from "./cryptoReach.js";

const edge = (sourceId, targetId, line = 1) => ({
  sourceId,
  targetId,
  position: { line },
});

const walkOf = (edges, entries = [], roots = []) =>
  walkCallGraph({
    edges: indexCallEdges(edges),
    entries: new Map(entries.map(([id, label]) => [id, new Set([label])])),
    roots,
  });

const ids = (path) => path?.map((item) => item.sourceId);

describe("walkCallGraph()", () => {
  it("takes the shortest path from any entry point and names every one that reaches", () => {
    const walk = walkOf(
      [edge("a", "b"), edge("b", "use"), edge("c", "use"), edge("d", "a")],
      [
        ["a", "GET /a"],
        ["c", "POST /c"],
        ["d", "GET /d"],
        ["e", "GET /e"],
      ],
    );
    assert.deepStrictEqual(ids(walk.pathTo("use")), ["c"]);
    assert.deepStrictEqual(walk.labelsAt("use"), [
      "GET /a",
      "GET /d",
      "POST /c",
    ]);
  });

  it("states a path of no calls for an entry point that is the use itself", () => {
    const walk = walkOf([], [["use", "GET /x"]]);
    assert.deepStrictEqual(walk.pathTo("use"), []);
    assert.deepStrictEqual(walk.labelsAt("use"), ["GET /x"]);
  });

  it("handles cycles, missing functions and unreached functions", () => {
    const walk = walkOf(
      [
        edge("main", "a"),
        edge("a", "b"),
        edge("b", "a"),
        edge("b", "use"),
        edge("use", "use"),
        edge("other", "lost"),
      ],
      [["a", "GET /a"]],
      ["main"],
    );
    assert.deepStrictEqual(ids(walk.pathTo("use")), ["a", "b"]);
    assert.deepStrictEqual(walk.labelsAt("b"), ["GET /a"]);
    assert.strictEqual(walk.pathTo("lost"), undefined);
    assert.strictEqual(walk.pathTo("absent"), undefined);
    assert.deepStrictEqual(walk.labelsAt("main"), []);
  });

  it("resolves equally short paths the same way in any edge order", () => {
    const edges = [
      edge("m", "z"),
      edge("m", "a"),
      edge("z", "u"),
      edge("a", "u"),
    ];
    for (const list of [edges, [...edges].reverse()]) {
      assert.deepStrictEqual(ids(walkOf(list, [], ["m"]).pathTo("u")), [
        "m",
        "a",
      ]);
    }
  });

  it("states no path longer than the frame limit", () => {
    const edges = [];
    for (let at = 0; at < 200; at++) {
      edges.push(edge(`f${at}`, `f${at + 1}`));
    }
    const walk = walkOf(edges, [["f0", "GET /"]]);
    assert.strictEqual(
      walk.pathTo(`f${MAX_CALL_FRAMES - 1}`).length,
      MAX_CALL_FRAMES - 1,
    );
    assert.strictEqual(walk.pathTo(`f${MAX_CALL_FRAMES}`), undefined);
    // Exposure is not limited by the length of a call stack.
    assert.deepStrictEqual(walk.labelsAt("f200"), ["GET /"]);
  });

  it("stays near linear for 100k calls, many entry points and many uses", () => {
    const edges = [];
    const size = 25000;
    for (let at = 0; at < size; at++) {
      for (const step of [1, 7, 61, 1009]) {
        edges.push(edge(`f${at}`, `f${(at + step) % size}`));
      }
    }
    const entries = [];
    for (let at = 0; at < 1000; at++) {
      entries.push([`f${at * 25}`, `GET /r${at}`]);
    }
    const started = Date.now();
    const walk = walkOf(edges, entries);
    const sites = Array.from({ length: 2000 }, (_, at) => ({
      functionId: `f${at * 12}`,
    }));
    const { exposedBy, path } = reachOfSites(walk, sites);
    assert.strictEqual(edges.length, 100000);
    assert.strictEqual(exposedBy.length, 1000);
    assert.deepStrictEqual(path, []);
    assert.ok(Date.now() - started < 15000, "the walk took too long");
  });
});

describe("applyCryptoReach()", () => {
  it("writes the stack once and merges what exposes the use", () => {
    const component = {};
    const frames = [callFrame({ function: "main", line: 3 })];
    applyCryptoReach(component, {
      tool: "x",
      frames,
      engine: "x-graph",
      exposedBy: ["GET /b"],
    });
    applyCryptoReach(component, {
      tool: "x",
      frames: [callFrame({ function: "other" })],
      engine: "x-other",
      exposedBy: ["GET /a", "GET /b"],
      protects: ["password"],
    });
    assert.deepStrictEqual(component.evidence.callstack.frames, [
      { module: "", function: "main", line: 3 },
    ]);
    assert.deepStrictEqual(component.properties, [
      { name: "cdx:x:crypto:callstackEngine", value: "x-graph" },
      { name: "cdx:x:crypto:callstackGranularity", value: "function" },
      { name: "cdx:crypto:exposedBy", value: "GET /a, GET /b" },
      { name: "cdx:crypto:protects", value: "password" },
    ]);
  });

  it("keeps no file outside the analyzed directory", () => {
    const base = resolve("project");
    assert.strictEqual(frameFile("src/a.rs", base), "src/a.rs");
    assert.strictEqual(
      frameFile(resolve(base, "src", "a.rs"), base),
      "src/a.rs",
    );
    assert.strictEqual(
      frameFile(resolve("elsewhere", "a.rs"), base),
      undefined,
    );
    assert.strictEqual(frameFile(resolve("elsewhere", "a.rs")), undefined);
  });
});
