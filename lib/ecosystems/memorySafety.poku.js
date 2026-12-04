import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, sep } from "node:path";

import { assert, describe, it } from "poku";

import {
  addMemorySafetyEvidence,
  buildMemorySafetySarif,
  distinctMemorySafetyFindings,
  isMemorySafetyFinding,
  memorySafetySarifLevel,
  memorySafetySarifRun,
  readMemorySafetyFindings,
  resolveMemorySafetySarifFile,
  writeMemorySafetySarif,
} from "./memorySafety.js";

// The canonical finding the shared contract pins (scripts/memsafe/ in
// cdxgen-plugins-bin) and the SARIF document for it. An analyzer's own SARIF
// output equals the golden modulo the driver identity, so cdxgen's combined
// document has to render this finding into exactly this run.
const GOLDEN_FINDING = {
  ruleId: "RUSI-MS-TRUST-001",
  cwe: 125,
  kind: "untrusted-trait-value-as-index",
  severity: "high",
  confidence: "medium",
  message:
    "find_byte sizes or indexes memory with the result of the untrusted method Borrow::borrow",
  file: "src/find.rs",
  line: 42,
  column: 9,
  function: "find_byte",
  flow: [
    {
      file: "src/find.rs",
      line: 41,
      column: 12,
      role: "untrusted-call",
      note: "Borrow::borrow",
    },
    {
      file: "src/find.rs",
      line: 42,
      column: 9,
      role: "index",
      note: "get_unchecked",
    },
  ],
  fingerprint: "476f38d3ab67ca38",
};

const GOLDEN_SARIF_RUN = {
  tool: {
    driver: {
      name: "rusi",
      informationUri: "https://github.com/cdxgen/cdxgen-plugins-bin",
      rules: [
        {
          id: "RUSI-MS-TRUST-001",
          name: "untrusted-trait-value-as-index",
          shortDescription: {
            text: "CWE-125 untrusted-trait-value-as-index",
          },
          helpUri: "https://cwe.mitre.org/data/definitions/125.html",
          defaultConfiguration: {
            level: "error",
          },
          properties: {
            tags: [
              "memory-safety",
              "CWE-125",
              "untrusted-trait-value-as-index",
            ],
            confidence: "medium",
          },
        },
      ],
    },
  },
  originalUriBaseIds: {
    "%SRCROOT%": {
      uri: "file:///project/",
    },
  },
  results: [
    {
      ruleId: "RUSI-MS-TRUST-001",
      ruleIndex: 0,
      level: "error",
      message: {
        text: "find_byte sizes or indexes memory with the result of the untrusted method Borrow::borrow",
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: "src/find.rs",
              uriBaseId: "%SRCROOT%",
            },
            region: {
              startLine: 42,
              startColumn: 9,
            },
          },
        },
      ],
      partialFingerprints: {
        "memorySafetyFinding/v1": "476f38d3ab67ca38",
      },
      codeFlows: [
        {
          threadFlows: [
            {
              locations: [
                {
                  location: {
                    physicalLocation: {
                      artifactLocation: {
                        uri: "src/find.rs",
                        uriBaseId: "%SRCROOT%",
                      },
                      region: {
                        startLine: 41,
                        startColumn: 12,
                      },
                    },
                    message: {
                      text: "untrusted-call: Borrow::borrow",
                    },
                  },
                },
                {
                  location: {
                    physicalLocation: {
                      artifactLocation: {
                        uri: "src/find.rs",
                        uriBaseId: "%SRCROOT%",
                      },
                      region: {
                        startLine: 42,
                        startColumn: 9,
                      },
                    },
                    message: {
                      text: "index: get_unchecked",
                    },
                  },
                },
              ],
            },
          ],
        },
      ],
    },
  ],
};

describe("memory-safety finding contract helpers", () => {
  it("renders the golden finding into the golden SARIF run", () => {
    assert.deepStrictEqual(
      memorySafetySarifRun("rusi", [GOLDEN_FINDING], "/project"),
      GOLDEN_SARIF_RUN,
    );
    // A Windows drive-letter root carries three slashes so the drive stays in
    // the path component rather than the URI authority slot.
    assert.strictEqual(
      memorySafetySarifRun("rusi", [GOLDEN_FINDING], "C:\\Users\\dev\\project")
        .originalUriBaseIds["%SRCROOT%"].uri,
      "file:///C:/Users/dev/project/",
    );
  });

  it("maps severities to the levels the contract defines", () => {
    assert.strictEqual(memorySafetySarifLevel("critical"), "error");
    assert.strictEqual(memorySafetySarifLevel("high"), "error");
    assert.strictEqual(memorySafetySarifLevel("medium"), "warning");
    assert.strictEqual(memorySafetySarifLevel("low"), "note");
  });

  it("reads the findings of each tool by its report section name", () => {
    const golemFinding = {
      ...GOLDEN_FINDING,
      ruleId: "GOLEM-MS-PTR-001",
      kind: "uintptr-roundtrip-through-memory",
    };
    assert.deepStrictEqual(
      readMemorySafetyFindings(
        { memory_safety_findings: [GOLDEN_FINDING] },
        "rusi",
      ),
      [GOLDEN_FINDING],
    );
    assert.deepStrictEqual(
      readMemorySafetyFindings(
        { memorySafetyFindings: [golemFinding] },
        "golem",
      ),
      [golemFinding],
    );
    assert.deepStrictEqual(readMemorySafetyFindings({}, "kosi"), []);
    assert.deepStrictEqual(readMemorySafetyFindings(undefined, "rusi"), []);
    // A finding of another tool's prefix, or of a value that is no finding,
    // stays out.
    assert.deepStrictEqual(
      readMemorySafetyFindings(
        { memory_safety_findings: [golemFinding, 42] },
        "rusi",
      ),
      [],
    );
  });

  it("accepts a finding with a purl and rejects one with a wrong-shaped purl", () => {
    assert.strictEqual(
      isMemorySafetyFinding(
        { ...GOLDEN_FINDING, purl: "pkg:cargo/x@1" },
        "rusi",
      ),
      true,
    );
    assert.strictEqual(
      isMemorySafetyFinding({ ...GOLDEN_FINDING, flow: "no" }, "rusi"),
      false,
    );
    assert.strictEqual(isMemorySafetyFinding("finding", "rusi"), false);
    assert.strictEqual(isMemorySafetyFinding(null, "kosi"), false);
  });

  it("deduplicates findings on the fingerprint and orders them stably", () => {
    const repeated = { ...GOLDEN_FINDING, message: "a different message" };
    const other = {
      ...GOLDEN_FINDING,
      ruleId: "RUSI-MS-SEND-001",
      fingerprint: "1b2da9c9de0e8955",
    };
    const distinct = distinctMemorySafetyFindings([
      GOLDEN_FINDING,
      repeated,
      other,
    ]);
    assert.strictEqual(distinct.length, 2);
    // Rule id order first: SEND sorts before TRUST.
    assert.strictEqual(distinct[0].ruleId, "RUSI-MS-SEND-001");
    assert.strictEqual(distinct[1].ruleId, "RUSI-MS-TRUST-001");
    // A finding that reached cdxgen twice renders once.
    assert.deepStrictEqual(
      buildMemorySafetySarif({ rusi: [GOLDEN_FINDING, repeated] }, {}),
      buildMemorySafetySarif({ rusi: [GOLDEN_FINDING] }, {}),
    );
  });

  it("builds one document with one run per tool that produced findings", () => {
    const golemFinding = {
      ...GOLDEN_FINDING,
      ruleId: "GOLEM-MS-PTR-001",
      kind: "uintptr-roundtrip-through-memory",
    };
    const document = buildMemorySafetySarif(
      { golem: [golemFinding], kosi: [] },
      { golem: "/go-root" },
    );
    assert.strictEqual(document.version, "2.1.0");
    assert.strictEqual(document.runs.length, 1);
    assert.strictEqual(document.runs[0].tool.driver.name, "golem");
    assert.strictEqual(
      document.runs[0].originalUriBaseIds["%SRCROOT%"].uri,
      "file:///go-root/",
    );
    assert.deepStrictEqual(buildMemorySafetySarif({}, {}).runs, []);
  });

  it("groups findings per component without message text", () => {
    const componentPropertiesMap = {};
    const purlLocationMap = {};
    const metadataProperties = [];
    addMemorySafetyEvidence(
      [GOLDEN_FINDING, { ...GOLDEN_FINDING, purl: "pkg:cargo/find-lib@1.0.0" }],
      "rusi",
      {
        resolvePurl: (purl) =>
          purl === "pkg:cargo/find-lib@1.0.0" ? purl : undefined,
        projectPurl: "pkg:cargo/app@0.1.0",
        componentPropertiesMap,
        purlLocationMap,
        metadataProperties,
      },
    );
    assert.strictEqual(
      componentPropertiesMap["pkg:cargo/find-lib@1.0.0"].length,
      4,
    );
    assert.strictEqual(componentPropertiesMap["pkg:cargo/app@0.1.0"].length, 4);
    // The message names a function and an API; none of it may reach a
    // property, a location, or a metadata entry.
    const allValues = [
      ...metadataProperties,
      ...Object.values(componentPropertiesMap).flat(),
      ...Object.values(purlLocationMap).flatMap((set) => [...set]),
    ]
      .map((entry) => JSON.stringify(entry))
      .join("\n");
    assert.ok(!allValues.includes("Borrow::borrow"));
    assert.ok(!allValues.includes("find_byte sizes"));
    assert.ok(!allValues.includes(GOLDEN_FINDING.fingerprint));
    assert.ok(purlLocationMap["pkg:cargo/app@0.1.0"].has("src/find.rs#41"));
    assert.ok(purlLocationMap["pkg:cargo/app@0.1.0"].has("src/find.rs#42"));
  });

  it("resolves the SARIF path and writes the document", () => {
    const sarifFile = join(
      mkdtempSync(join(tmpdir(), "cdxgen-memsafe-sarif-")),
      "memory-safety.sarif.json",
    );
    assert.strictEqual(
      resolveMemorySafetySarifFile(undefined, tmpdir()),
      undefined,
    );
    // The resolved path is absolute and names the file inside the working
    // directory, spelled with the platform's separators: on Windows the
    // resolution anchors a root-relative directory to the current drive.
    const resolved = resolveMemorySafetySarifFile(
      "out.sarif.json",
      "/tmp/project",
    );
    assert.strictEqual(isAbsolute(resolved), true);
    assert.ok(
      resolved.endsWith(`${sep}project${sep}out.sarif.json`),
      `${resolved} resolves out.sarif.json inside the working directory`,
    );
    assert.strictEqual(writeMemorySafetySarif(sarifFile, {}, {}), true);
    const document = JSON.parse(readFileSync(sarifFile, "utf-8"));
    assert.strictEqual(document.version, "2.1.0");
    assert.deepStrictEqual(document.runs, []);
    assert.strictEqual(writeMemorySafetySarif(undefined, {}, {}), false);
    assert.strictEqual(
      writeMemorySafetySarif(join("/nonexistent-dir", "x.sarif.json"), {}, {}),
      false,
    );
    rmSync(sarifFile, { force: true });
    assert.ok(!existsSync(sarifFile));
  });
});
