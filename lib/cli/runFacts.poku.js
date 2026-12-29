import { assert, describe, it } from "poku";

import {
  bomKind,
  buildRunFacts,
  createRunCollector,
  nextCommand,
} from "./runFacts.js";

const formats = new Set(["cyclonedx"]);
const asset = (assetType) => ({
  type: "cryptographic-asset",
  cryptoProperties: { assetType },
});

function facts(overrides = {}) {
  const collector = overrides.collector || createRunCollector();
  return buildRunFacts({
    command: "cdxgen",
    path: "app",
    options: {},
    bomJson: { components: [] },
    formats,
    collector,
    noteGroups: [],
    outputs: [],
    elapsedMs: 10,
    exitStatus: 0,
    ...overrides,
  });
}

const values = (result) =>
  Object.fromEntries(result.figures.map((f) => [f.label, f.value]));

await describe("bomKind()", async () => {
  await it("follows the request rather than the command name", () => {
    const kind = (command, options, extra = {}) =>
      bomKind({ command, options, formats, ...extra });
    assert.strictEqual(kind("cdxgen", { projectType: ["ai"] }), "ai");
    assert.strictEqual(kind("aibom", { projectType: ["ai"] }), "ai");
    assert.strictEqual(kind("cdxgen", { includeCrypto: true }), "cbom");
    assert.strictEqual(kind("cdxgen", { projectType: ["os"] }), "obom");
    assert.strictEqual(kind("saasbom", {}), "saas");
    assert.strictEqual(kind("cdxgen", { projectType: ["js"] }), "packages");
    assert.strictEqual(
      bomKind({
        command: "spdxgen",
        options: {},
        formats: new Set(["spdx"]),
      }),
      "spdx",
    );
  });
});

await describe("buildRunFacts()", async () => {
  await it("counts packages by purl type", () => {
    const result = facts({
      bomJson: {
        components: [
          { purl: "pkg:npm/a@1" },
          { purl: "pkg:npm/b@1" },
          { purl: "pkg:pypi/c@1" },
        ],
      },
    });
    assert.deepStrictEqual(values(result), { npm: 2, pypi: 1 });
    assert.strictEqual(result.outcome, "ok");
    assert.strictEqual(result.total, 3);
  });

  await it("counts cryptographic assets for a CBOM", () => {
    const result = facts({
      options: { includeCrypto: true, deep: true },
      bomJson: {
        components: [
          asset("algorithm"),
          asset("certificate"),
          asset("related-crypto-material"),
          { purl: "pkg:npm/a@1" },
        ],
      },
    });
    assert.deepStrictEqual(values(result), {
      algorithms: 1,
      certificates: 1,
      keys: 1,
    });
    assert.strictEqual(result.total, 3);
    assert.strictEqual(result.unit, "cryptographic assets");
  });

  await it("counts models and MCP servers for an AI BOM", () => {
    const result = facts({
      options: { projectType: ["ai"] },
      bomJson: {
        components: [{ type: "machine-learning-model" }],
        services: [{ group: "mcp", name: "s" }],
      },
    });
    assert.deepStrictEqual(values(result), { models: 1, "MCP servers": 1 });
  });

  await it("counts services, endpoints and data flows", () => {
    const result = facts({
      command: "saasbom",
      bomJson: {
        services: [{ endpoints: ["/a", "/b"], data: [{}] }],
      },
    });
    assert.deepStrictEqual(values(result), {
      services: 1,
      endpoints: 2,
      "data flows": 1,
    });
  });

  await it("says what was searched when nothing was found", () => {
    const collector = createRunCollector();
    collector.listen({
      type: "scan.planned",
      steps: [
        { id: "js", name: "JavaScript" },
        { id: "py", name: "Python" },
      ],
    });
    const result = facts({ collector });
    assert.strictEqual(result.outcome, "empty");
    assert.strictEqual(result.searched, "app for JavaScript, Python");
  });

  await it("is partial and names the failed build", () => {
    const collector = createRunCollector();
    collector.listen({
      type: "step.finished",
      id: "go",
      name: "Go",
      outcome: "failed",
      components: 2,
      reason: "go list failed",
    });
    const result = facts({
      collector,
      options: { installDeps: false },
      bomJson: { components: [{ purl: "pkg:golang/a@1" }] },
    });
    assert.strictEqual(result.outcome, "partial");
    assert.strictEqual(result.notes[0].message, "go list failed");
    assert.strictEqual(result.next, "cdxgen -t go --install-deps app");
  });

  await it("is failed when the run exits with another status", () => {
    const result = facts({ exitStatus: 3 });
    assert.strictEqual(result.outcome, "failed");
    assert.match(result.headline, /exit status 3/);
  });
});

await describe("nextCommand()", async () => {
  await it("offers the image that has the build tools", () => {
    const next = nextCommand({
      command: "cdxgen",
      path: ".",
      options: { installDeps: true },
      failedSteps: ["java"],
      bomFile: "/tmp/bom.json",
    });
    assert.match(next, /cdxgen-temurin-java21:v\d+ -t java/);
  });

  await it("validates the BOM otherwise, quoting an odd path", () => {
    const base = {
      command: "cdxgen",
      path: ".",
      options: {},
      failedSteps: [],
    };
    assert.strictEqual(
      nextCommand({ ...base, bomFile: "/a b/bom.json" }),
      "cdx-validate -i '/a b/bom.json'",
    );
    assert.strictEqual(nextCommand(base), undefined);
  });
});
