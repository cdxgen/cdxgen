import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";

import { assert, describe, it } from "poku";
import sinon from "sinon";

import { getLedgerEvents, resetLedgerEvents } from "../core/buildLedger.js";
import { resetRunState } from "../core/runState.js";
import { createBom } from "./index.js";

process.env.CDXGEN_INTROSPECT = "true";
process.env.FETCH_LICENSE = "false";

/**
 * Scan a project made of the given files.
 *
 * @param {string} projectType Project type to scan for
 * @param {Object<string, string>} files Text by relative path
 * @returns {Promise<{refs: string[], parent: Object|undefined, reported: string[], degraded: string[]}>}
 *   Component references, the parent component, and the names of the files the
 *   run reports as unparseable in its warnings and in its ledger
 */
async function scan(projectType, files) {
  resetRunState();
  resetLedgerEvents();
  const project = mkdtempSync(join(tmpdir(), "cdxgen-unparseable-"));
  const warnStub = sinon.stub(console, "warn");
  try {
    for (const [name, text] of Object.entries(files)) {
      const file = join(project, ...name.split("/"));
      mkdirSync(join(file, ".."), { recursive: true });
      writeFileSync(file, text);
    }
    const { bomJson } = await createBom(project, {
      projectType: [projectType],
      multiProject: true,
      installDeps: false,
    });
    return {
      refs: (bomJson?.components || []).map((component) => component.purl),
      parent: bomJson?.metadata?.component,
      reported: warnStub.args
        .map(([text]) =>
          /^WARNING: (.+) could not be read in full/.exec(String(text)),
        )
        .filter(Boolean)
        .map((match) => basename(match[1])),
      degraded: getLedgerEvents()
        .filter((event) => event.remediationId === "manifest.file-unparseable")
        .map((event) => basename(event.path)),
    };
  } finally {
    warnStub.restore();
    rmSync(project, { recursive: true, force: true });
  }
}

const conflict = (text) => `<<<<<<< HEAD\n${text}=======\n${text}>>>>>>> b\n`;
const cargoLock = (name) =>
  `version = 3\n\n[[package]]\nname = "${name}"\nversion = "1.0.0"\n`;
const sbtLock = (name) =>
  JSON.stringify({
    dependencies: [{ org: "g", name, version: "1.0.0", artifacts: [] }],
  });
const pom = (name) =>
  `<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>${name}</artifactId><version>1</version><dependencies><dependency><groupId>x</groupId><artifactId>dep-${name}</artifactId><version>1.0.0</version></dependency></dependencies></project>\n`;
const packagesConfig = (name) =>
  `<packages><package id="${name}" version="1.0.0"/></packages>\n`;

// Project type, name of the file, contents of a readable one, text of a broken
// one, and the package the readable one lists
const CASES = [
  [
    "rust",
    "Cargo.lock",
    cargoLock("good"),
    conflict(cargoLock("bad")),
    "pkg:cargo/good@1.0.0",
  ],
  [
    "cpp",
    "conan.lock",
    '{"version": "0.5", "requires": ["good/1.0"]}',
    conflict('{"version": "0.5", "requires": ["bad/1.0"]}\n'),
    "pkg:conan/good@1.0",
  ],
  [
    "scala",
    "build.sbt.lock",
    sbtLock("good"),
    conflict(`${sbtLock("bad")}\n`),
    "pkg:maven/g/good@1.0.0?type=jar",
    { "build.sbt": 'name := "x"\n' },
  ],
  [
    "java",
    "pom.xml",
    pom("good"),
    conflict(pom("bad")),
    "pkg:maven/x/dep-good@1.0.0?type=jar",
  ],
  [
    "dotnet",
    "packages.config",
    packagesConfig("Good"),
    conflict(packagesConfig("Bad")),
    "pkg:nuget/Good@1.0.0",
  ],
  [
    "clojure",
    "deps.edn",
    '{:deps {org.x/good {:mvn/version "1.0.0"}}}\n',
    '{:deps {org.x/bad {:mvn/version "1.0.0"}}\n',
    "pkg:clojars/org.x/good@1.0.0",
  ],
  [
    "clojure",
    "project.clj",
    '(defproject x "1.0" :dependencies [[org.x/good "1.0.0"]])\n',
    '(defproject x "1.0" :dependencies [[org.x/bad "1.0.0"]]\n',
    "pkg:clojars/org.x/good@1.0.0",
  ],
];

await describe("a scan goes on past a file that cannot be parsed", async () => {
  for (const [type, name, readable, broken, expected, extra] of CASES) {
    await it(`reports a broken ${name} and reads the others`, async () => {
      const files = {};
      for (const [directory, text] of [
        ["a-broken", broken],
        ["b-readable", readable],
      ]) {
        files[`${directory}/${name}`] = text;
        for (const [sibling, content] of Object.entries(extra || {})) {
          files[`${directory}/${sibling}`] = content;
        }
      }
      const { refs, reported, degraded } = await scan(type, files);
      assert.ok(refs.includes(expected), `${expected} in ${refs.join(", ")}`);
      assert.ok(!refs.some((ref) => /bad/i.test(ref)), refs.join(", "));
      assert.ok(reported.includes(name), `a warning names ${name}`);
      assert.deepStrictEqual(degraded, [name]);
    });
  }

  await it("reports a project file that has no project left to name", async () => {
    const { parent, reported } = await scan("zig", { "build.zig.zon": ".{" });
    assert.strictEqual(parent.type, "application");
    assert.ok(parent.name);
    assert.deepStrictEqual(reported, ["build.zig.zon"]);
  });
});

await describe("a file with entries of the wrong shape", async () => {
  for (const [type, name, text, expected, extra] of [
    [
      "dart",
      "pubspec.lock",
      'packages:\n  a:\n  good:\n    dependency: "direct main"\n    source: sdk\n    version: "1.0.0"\n',
      "pkg:pub/good@1.0.0",
    ],
    [
      "helm",
      "Chart.yaml",
      "apiVersion: v2\nname: x\nversion: 1.0.0\ndependencies:\n  -\n  - name: good\n    version: 1.0.0\n",
      "pkg:helm/good@1.0.0",
    ],
    [
      "cpp",
      "conan.lock",
      '{"graph_lock": {"nodes": {"0": null, "1": {"ref": "good/1.0"}}}}',
      "pkg:conan/good@1.0",
    ],
    [
      "cpp",
      "conan.lock",
      '{"requires": [null, "good/1.0"]}',
      "pkg:conan/good@1.0",
    ],
    [
      "scala",
      "build.sbt.lock",
      '{"dependencies": [null, {"org": "g", "name": "good", "version": "1.0.0", "artifacts": [null]}]}',
      "pkg:maven/g/good@1.0.0?type=jar",
      { "build.sbt": 'name := "x"\n' },
    ],
    [
      "dotnet",
      "packages.config",
      '<packages><package/><package id="Good" version="1.0.0"/></packages>',
      "pkg:nuget/Good@1.0.0",
    ],
    [
      "python",
      "uv.lock",
      'version = 1\n[[package]]\nversion = "1"\n[[package]]\nname = "good"\nversion = "1.0.0"\ndependencies = [5]\n',
      "pkg:pypi/good@1.0.0",
      { "pyproject.toml": '[project]\nname = "x"\nversion = "1"\n' },
    ],
  ]) {
    await it(`reads the rest of ${name} and reports it`, async () => {
      const { refs, degraded } = await scan(type, { [name]: text, ...extra });
      assert.ok(refs.includes(expected), `${expected} in ${refs.join(", ")}`);
      assert.deepStrictEqual(degraded, [name]);
    });
  }

  await it("reports a Podfile.lock that is cut short", async () => {
    const { degraded } = await scan("cocoa", {
      Podfile: "target 'x' do\nend\n",
      "Podfile.lock": "PODS:\n  - A (1.0)\n",
    });
    assert.deepStrictEqual(degraded, ["Podfile.lock"]);
  });

  await it("accepts files that list nothing", async () => {
    for (const [type, files] of [
      [
        "cocoa",
        {
          Podfile: "target 'x' do\nend\n",
          "Podfile.lock": "PODFILE CHECKSUM: aa\n\nCOCOAPODS: 1.16.2\n",
        },
      ],
      ["clojure", { "deps.edn": "{:deps nil}" }],
      ["python", { "pixi.lock": "", "pixi.toml": '[project]\nname = "x"\n' }],
    ]) {
      assert.deepStrictEqual((await scan(type, files)).degraded, []);
    }
  });

  await it("does not report a chart template", async () => {
    const { refs, degraded } = await scan("helm", {
      "Chart.yaml": "apiVersion: v2\nname: x\nversion: 1.0.0\n",
      "templates/a.yaml": "a: {{ .Values.a }}\n{{ end }}\n",
      "values.yaml": "dependencies:\n  redis:\n    version: 1\nentries: text\n",
    });
    assert.deepStrictEqual(refs, ["pkg:helm/x@1.0.0"]);
    assert.deepStrictEqual(degraded, []);
  });
});

await describe("a version written as a number", async () => {
  for (const [type, name, text, parent, component] of [
    [
      "dart",
      "pubspec.yaml",
      "name: x\nversion: 1\n",
      "pkg:pub/x@1",
      "pkg:pub/x@1",
    ],
    [
      "rust",
      "Cargo.toml",
      '[package]\nname = "x"\nversion = 1\n',
      "pkg:cargo/x@1",
    ],
    ["npm", "package.json", '{"name": "x", "version": 1}', "pkg:npm/x@1"],
    [
      "helm",
      "Chart.yaml",
      "apiVersion: v2\nname: x\nversion: 1\ndependencies:\n  - name: d\n    version: 2.5\n",
      undefined,
      "pkg:helm/d@2.5",
    ],
  ]) {
    await it(`becomes text for ${name}`, async () => {
      const bom = await scan(type, { [name]: text });
      if (parent) {
        assert.strictEqual(bom.parent.purl, parent);
        assert.strictEqual(typeof bom.parent.version, "string");
      }
      if (component) {
        assert.ok(bom.refs.includes(component), bom.refs.join(", "));
      }
    });
  }
});

await describe("lock file entries that stand for something else", async () => {
  await it("links a referenced project of packages.lock.json to the project itself", async () => {
    resetRunState();
    const project = mkdtempSync(join(tmpdir(), "cdxgen-nuget-project-"));
    try {
      cpSync(join("test", "data", "csharp-project-reference-lock"), project, {
        recursive: true,
      });
      const { bomJson } = await createBom(project, {
        projectType: ["csharp"],
        multiProject: true,
        installDeps: false,
      });
      const refs = bomJson.components.map((component) => component["bom-ref"]);
      assert.deepStrictEqual(refs, ["pkg:nuget/Newtonsoft.Json@13.0.3"]);
      const dependsOn = (ref) =>
        bomJson.dependencies.find((entry) => entry.ref === ref)?.dependsOn;
      assert.deepStrictEqual(dependsOn("pkg:nuget/App@1.0.0"), [
        "pkg:nuget/Lib@1.0.0",
      ]);
      assert.deepStrictEqual(dependsOn("pkg:nuget/Lib@1.0.0"), [
        "pkg:nuget/Newtonsoft.Json@13.0.3",
      ]);
      assert.strictEqual(dependsOn("pkg:nuget/lib"), undefined);
    } finally {
      rmSync(project, { recursive: true, force: true });
    }
  });
});
