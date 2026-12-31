import { constants } from "node:buffer";
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  truncateSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import {
  collectGolemEvidence,
  collectGolemServices,
  readGolemJsonFile,
} from "./golem.js";
import { mergeGolemReports } from "./golemModules.js";
import { GOLEM_REPORT_FIELDS, readLargeGolemReport } from "./golemReport.js";

const DATA = resolve("test/data");
const REPORT_FILES = readdirSync(DATA)
  .filter((name) => name.startsWith("golem-"))
  .flatMap((name) => {
    const nested = ["drift", "workspace"]
      .map((project) => join(DATA, name, project, "golem-output"))
      .filter((dir) => existsSync(dir));
    return [join(DATA, name), ...nested].flatMap((dir) =>
      readdirSync(dir)
        .filter((file) => file.endsWith(".json") && file !== "unreadable.json")
        .map((file) => join(dir, file)),
    );
  });
const NAME = 'näme \\ "quoted" 日本 \u{1f600}';
const MODULE = { path: "example.com/lib", version: "v1.0.0" };
const LIB = "pkg:golang/example.com/lib@v1.0.0";
const APP = "pkg:golang/example.com/app@v0.0.0";
const position = (line) => ({ filename: "/src/main.go", line, column: 2 });

/** A report with the entries the fixtures of real reports lack. */
function writtenReport() {
  return {
    tool: { name: "golem", version: "1" },
    options: { directory: "/src" },
    modules: [
      { path: "example.com/app", version: "v0.0.0", main: true, purl: APP },
      { ...MODULE, purl: LIB },
    ],
    rootModules: [{ path: "example.com/app", dir: "/src" }],
    files: [{ path: "/src/main.go", generatedBy: "stringer", imports: [] }],
    imports: [
      {
        path: "example.com/lib",
        module: { ...MODULE, purl: LIB, replace: { purl: LIB } },
        range: { start: position(3), end: position(3) },
        usageScope: "test",
        direct: true,
        aliasKind: "dot",
      },
    ],
    usages: [
      {
        id: "u1",
        kind: "call",
        symbolKind: "function",
        usageScope: "runtime",
        call: { name: NAME },
        module: { ...MODULE, replace: { path: "../lib", purl: LIB } },
        range: { start: position(4) },
        enclosing: { id: "example.com/app|main", kind: "function", name: NAME },
      },
    ],
    callGraph: {
      mode: "static",
      algorithm: "static",
      stats: { nodeCount: 2, edgeCount: 1 },
      roots: [{ id: "example.com/app.main" }],
      nodes: [
        {
          id: "example.com/app.main",
          label: "example.com/app.main",
          name: "main",
          kind: "function",
          packagePath: "example.com/app",
          module: { path: "example.com/app", main: true },
          position: position(4),
          signature: "func()",
        },
        {
          id: "example.com/lib.Do",
          label: "example.com/lib.Do",
          name: NAME,
          kind: "function",
          packagePath: "example.com/lib",
          purl: LIB,
          module: { ...MODULE, purl: LIB },
          position: position(9),
        },
      ],
      edges: [
        {
          id: "e1",
          sourceId: "example.com/app.main",
          targetId: "example.com/lib.Do",
          sourceName: "example.com/app.main",
          targetName: "example.com/lib.Do",
          sourcePurl: APP,
          sinkPurl: LIB,
          purls: [APP, LIB],
          callType: "static",
          static: true,
          position: position(4),
        },
      ],
    },
    dataFlow: {
      mode: "all",
      stats: { nodeCount: 2, edgeCount: 1, sliceCount: 1 },
      nodes: [
        {
          id: "n1",
          kind: "source",
          category: "env",
          symbol: "os.Getenv",
          function: "main",
          packagePath: "example.com/app",
          position: position(4),
        },
        {
          id: "n2",
          kind: "sink",
          category: "crypto",
          symbol: "example.com/lib.Do",
          function: NAME,
          packagePath: "example.com/lib",
          purl: LIB,
          module: { ...MODULE, purl: LIB, replace: { purl: LIB } },
          position: position(9),
        },
      ],
      edges: [{ id: "n1|n2", sourceId: "n1", targetId: "n2" }],
      slices: [
        {
          id: "s1",
          sourceId: "n1",
          sinkId: "n2",
          nodeIds: ["n1", "n2"],
          sourceCategory: "env",
          sinkCategory: "crypto",
          taintKinds: ["secret"],
          ruleId: "GO-1",
          purls: [LIB],
        },
      ],
    },
    services: [
      {
        id: "s",
        name: "s",
        kind: "server",
        endpoints: [{ path: "/users/{id}", method: "GET" }],
      },
    ],
  };
}

const reports = () => [
  ...REPORT_FILES.map((file) => JSON.parse(readFileSync(file, "utf-8"))).filter(
    (report) => report.tool,
  ),
  writtenReport(),
];

function componentsOf(report) {
  return (report.modules || [])
    .map((module) => module.replace?.purl || module.purl)
    .filter(Boolean)
    .map((purl) => ({ purl, "bom-ref": purl }));
}

const evidenceOf = (report, components) => ({
  evidence: collectGolemEvidence(report, components, { projectPurl: APP }),
  services: collectGolemServices(report),
});

/** Run the callback with a file that holds the given text. */
function withReportFile(text, callback) {
  const dir = mkdtempSync(join(tmpdir(), "golem-report-"));
  try {
    const file = join(dir, "report.json");
    writeFileSync(file, text);
    return callback(file);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const readInPieces = (report, options = {}) =>
  withReportFile(JSON.stringify(report), (file) =>
    readLargeGolemReport(file, {
      maxTextBytes: 0,
      batchBytes: 64,
      chunkBytes: 7,
      ...options,
    }),
  );

/**
 * A view of a report that notes the path of every member read from it, with
 * `[]` left out, and has nothing at the paths in `without`.
 */
function watched(value, path, seen, without) {
  if (value === null || typeof value !== "object") {
    return value;
  }
  return new Proxy(value, {
    get(target, name) {
      const member = Reflect.get(target, name);
      if (typeof name === "symbol" || typeof member === "function") {
        return member;
      }
      if (Array.isArray(target)) {
        return watched(member, path, seen, without);
      }
      const memberPath = path ? `${path}.${name}` : name;
      seen.add(memberPath);
      return without.has(memberPath)
        ? undefined
        : watched(member, memberPath, seen, without);
    },
  });
}

/**
 * The paths of all members the evidence of a report is made from. Without a
 * member the readers fall back to others, so each one found below a list or
 * section is taken away in turn, together with those it was found without.
 */
function fieldsRead(report, components) {
  const known = new Set();
  const explore = (without) => {
    const seen = new Set();
    evidenceOf(watched(report, "", seen, without), components);
    const found = [...seen].filter((path) => !known.has(path));
    for (const path of found) {
      known.add(path);
    }
    for (const path of found.filter((name) => name.includes("."))) {
      explore(new Set([...without, path]));
    }
  };
  explore(new Set());
  return known;
}

/** Whether a report read in pieces has the member at a path. */
function isKept(path) {
  let fields = GOLEM_REPORT_FIELDS;
  for (const name of path.split(".")) {
    if (fields === true) {
      return true;
    }
    if (!Object.hasOwn(fields, name)) {
      return false;
    }
    fields = fields[name];
  }
  return true;
}

function fieldPaths(fields, prefix = "") {
  return Object.entries(fields).flatMap(([name, value]) =>
    value === true ? [prefix + name] : fieldPaths(value, `${prefix}${name}.`),
  );
}

describe("the fields kept of a golem report read in pieces", () => {
  const read = new Set();
  for (const report of reports()) {
    for (const path of fieldsRead(report, componentsOf(report))) {
      read.add(path);
    }
  }

  it("are all the fields the evidence is made from", () => {
    assert.deepStrictEqual(
      [...read].filter((path) => !isKept(path)),
      [],
      "add these to GOLEM_REPORT_FIELDS in golemReport.js",
    );
  });

  it("are no more than that and the ids that tell merged entries apart", () => {
    const merged = new Set([
      "usages.id",
      "callGraph.edges.id",
      "dataFlow.edges.id",
      "dataFlow.summaries.id",
    ]);
    assert.deepStrictEqual(
      fieldPaths(GOLEM_REPORT_FIELDS).filter(
        (path) => path.includes(".") && !read.has(path) && !merged.has(path),
      ),
      [],
      "nothing reads these; remove them or extend the reports of this test",
    );
  });
});

describe("a golem report read in pieces", async () => {
  it("gives the same evidence as the whole report", () => {
    for (const report of reports()) {
      const components = componentsOf(report);
      const expected = evidenceOf(report, components);
      for (const sizes of [{}, { batchBytes: 1 }, { chunkBytes: 4096 }]) {
        assert.deepStrictEqual(
          evidenceOf(readInPieces(report, sizes), components),
          expected,
        );
      }
    }
  });

  it("gives the same evidence after a merge", () => {
    const [first, second] = [
      "drift/golem-output/root.json",
      "drift/golem-output/svc.json",
    ].map((file) => join(DATA, "golem-modules", file));
    const load = (file) => JSON.parse(readFileSync(file, "utf-8"));
    const merge = (one, other) =>
      mergeGolemReports(
        [
          { dir: "/p", report: one },
          { dir: "/p/svc", report: other },
        ],
        "/p",
      );
    const whole = merge(load(first), load(second));
    const components = componentsOf(whole);
    const expected = evidenceOf(whole, components);
    for (const pieces of [
      merge(readInPieces(load(first)), readInPieces(load(second))),
      merge(load(first), readInPieces(load(second))),
    ]) {
      assert.deepStrictEqual(evidenceOf(pieces, components), expected);
    }
  });

  it("is refused when it is cut or damaged", () => {
    const text = JSON.stringify(writtenReport());
    for (const damaged of [
      text.slice(0, text.length / 2),
      text.slice(0, -1),
      `${text}}`,
      text.replace('"edges":[{', '"edges":[{,'),
    ]) {
      withReportFile(damaged, (file) =>
        assert.throws(
          () =>
            readLargeGolemReport(file, {
              maxTextBytes: 0,
              batchBytes: 64,
              chunkBytes: 7,
            }),
          SyntaxError,
        ),
      );
    }
  });

  it("is undefined when a file above the string limit is damaged", () => {
    withReportFile(JSON.stringify(writtenReport()), (file) => {
      // The file is sparse, so it takes no space.
      truncateSync(file, constants.MAX_STRING_LENGTH + 1);
      assert.strictEqual(readGolemJsonFile(file), undefined);
    });
  });

  await it("is not read when the heap is too small for it", async () => {
    const asked = [];
    const { readLargeGolemReport: readWithSmallHeap } = await esmock(
      "./golemReport.js",
      {
        "../parsers/largeJson.js": {
          heapCanHold: (bytes) => {
            asked.push(bytes);
            return false;
          },
          readJsonFile: () => assert.fail("the report was read"),
        },
      },
    );
    withReportFile("{}", (file) => {
      assert.strictEqual(readWithSmallHeap(file), undefined);
      assert.ok(asked[0] >= statSync(file).size);
    });
  });
});
