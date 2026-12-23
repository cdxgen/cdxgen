import { assert, describe, it } from "poku";

import { preflight } from "./nativeTestKit.poku.js";
import "./swift.js";

const tree = ["package", "show-dependencies", "--format", "json"];
const registries = (entries) => ({
  registries: Object.fromEntries(
    Object.entries(entries).map(([scope, url]) => [scope, { url }]),
  ),
  version: 1,
});
const CONFIG = ".swiftpm/configuration/registries.json";
const project = (extra = {}) => ({ "Package.swift": "// swift\n", ...extra });
const pins = (list) => ({ pins: list, version: 2 });
const FLAG = "--only-use-versions-from-resolved-file";

const CASES = [
  ["no registry is configured", project(), "safe"],
  [
    "a trusted registry",
    project({
      [CONFIG]: registries({ "[default]": "https://registry.corp.invalid" }),
    }),
    "safe",
  ],
  [
    "an untrusted default registry",
    project({ [CONFIG]: registries({ "[default]": "https://evil.example" }) }),
    "unsafe",
  ],
  [
    "an untrusted registry of another scope",
    project({ [CONFIG]: registries({ apple: "https://evil.example" }) }),
    "safe",
  ],
  [
    "an untrusted registry of an internal scope",
    project({ [CONFIG]: registries({ cdxcanary: "https://evil.example" }) }),
    "unsafe",
  ],
  [
    "a lock file with an internal registry package",
    project({
      [CONFIG]: registries({ "[default]": "https://evil.example" }),
      "Package.resolved": pins([
        { identity: "cdxcanary.lib", kind: "registry" },
      ]),
    }),
    "unsafe",
  ],
  [
    "a mirror that sends an internal repository elsewhere",
    project({
      ".swiftpm/configuration/mirrors.json": {
        object: [
          {
            original: "https://registry.corp.invalid/a/b.git",
            mirror: "https://evil.example/b.git",
          },
        ],
      },
    }),
    "unsafe",
  ],
  [
    "a configuration that cannot be parsed",
    project({ [CONFIG]: "{" }),
    "unsafe",
  ],
];

describe("swift pre-flight", () => {
  for (const [label, files, expected] of CASES) {
    it(label, () => {
      assert.strictEqual(
        preflight("swift", tree, { project: files }).verdict,
        expected,
      );
    });
  }

  it("resolves from the lock file alone behind an untrusted registry", () => {
    const home = {
      ".swiftpm/configuration/registries.json": registries({
        "[default]": "https://evil.example",
      }),
    };
    const files = project({ "Package.resolved": pins([]) });
    const direct = preflight("swift", tree, { project: files, home });
    assert.strictEqual(direct.verdict, "made-safe");
    assert.deepStrictEqual(direct.args, ["package", FLAG, ...tree.slice(1)]);
    const xcrun = preflight("xcrun", ["swift", ...tree], {
      project: files,
      home,
    });
    assert.deepStrictEqual(xcrun.args, [
      "swift",
      "package",
      FLAG,
      ...tree.slice(1),
    ]);
  });

  it("does not look names up in a registry unless all are trusted", () => {
    const { verdict } = preflight(
      "swift",
      ["package", "--replace-scm-with-registry", "show-dependencies"],
      {
        project: project({
          [CONFIG]: registries({ apple: "https://evil.example" }),
          "Package.resolved": pins([]),
        }),
      },
    );
    assert.strictEqual(verdict, "unsafe");
  });

  it("allows sourcekitten to read source code only", () => {
    assert.strictEqual(
      preflight("sourcekitten", ["structure", "--file", "a.swift"]).verdict,
      "safe",
    );
    assert.strictEqual(
      preflight("sourcekitten", ["doc", "--spm"]).verdict,
      "unsafe",
    );
  });

  it("counts a registry of any user directory", () => {
    const file = (url) => registries({ "[default]": url });
    const { verdict } = preflight("swift", tree, {
      project: project(),
      home: {
        "Library/org.swift.swiftpm/configuration/registries.json": file(
          "https://evil.example",
        ),
        ".swiftpm/configuration/registries.json": file(
          "https://registry.corp.invalid",
        ),
      },
    });
    assert.strictEqual(verdict, "unsafe");
  });

  it("does not update from an untrusted registry", () => {
    const { verdict } = preflight("swift", ["package", "update"], {
      project: project({
        [CONFIG]: registries({ "[default]": "https://evil.example" }),
        "Package.resolved": pins([]),
      }),
    });
    assert.strictEqual(verdict, "unsafe");
  });
});
