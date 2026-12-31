import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import {
  manifestDepth,
  orderParentCandidates,
  parentHasManifest,
} from "./parentSelection.js";

function tree(files) {
  const root = mkdtempSync(join(tmpdir(), "parent-select-"));
  for (const f of files) {
    mkdirSync(join(root, f, ".."), { recursive: true });
    writeFileSync(join(root, f), "{}");
  }
  return root;
}

describe("manifestDepth()", () => {
  it("is 0 at the root, the shallowest depth below it, Infinity otherwise", () => {
    const root = tree([
      "CMakeLists.txt",
      "tools/ui/client/package.json",
      "dev_tools/pylibs/pyproject.toml",
      "src/app/App.csproj",
    ]);
    try {
      assert.strictEqual(manifestDepth(root, "generic"), 0);
      assert.strictEqual(manifestDepth(root, "npm"), 3);
      assert.strictEqual(manifestDepth(root, "pypi"), 2);
      assert.strictEqual(manifestDepth(root, "nuget"), 2);
      assert.strictEqual(
        manifestDepth(root, "cargo"),
        Number.POSITIVE_INFINITY,
      );
      assert.strictEqual(
        manifestDepth(root, "unknown"),
        Number.POSITIVE_INFINITY,
      );
      assert.strictEqual(
        manifestDepth(join(root, "missing"), "npm"),
        Number.POSITIVE_INFINITY,
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("orderParentCandidates()", () => {
  const npm = { name: "client", purl: "pkg:npm/client@1.0.0" };
  const py = { name: "tools", purl: "pkg:pypi/tools@latest" };
  const cmake = { name: "compiler", purl: "pkg:generic/compiler" };
  const maven = { name: "svc", purl: "pkg:maven/acme/svc@1.0" };

  it("puts the project whose manifest is at the root first", () => {
    const root = tree([
      "CMakeLists.txt",
      "tools/ui/client/package.json",
      "dev_tools/pylibs/pyproject.toml",
    ]);
    try {
      assert.deepStrictEqual(
        orderParentCandidates([npm, py, cmake], [root]).map((c) => c.name),
        ["compiler", "tools", "client"],
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("keeps the scan order for equally deep manifests and unknown ecosystems", () => {
    const root = tree(["package.json", "pom.xml"]);
    try {
      const unknown = { name: "x", purl: "pkg:oci/x@sha256:abc" };
      assert.deepStrictEqual(
        orderParentCandidates(
          [npm, maven, unknown, { name: "nopurl" }],
          [root],
        ).map((c) => c.name),
        ["client", "svc", "x", "nopurl"],
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("uses the shallowest depth across several scan roots", () => {
    const a = tree(["web/package.json"]);
    const b = tree(["pom.xml"]);
    try {
      assert.deepStrictEqual(
        orderParentCandidates([npm, maven], [a, b]).map((c) => c.name),
        ["svc", "client"],
      );
    } finally {
      rmSync(a, { recursive: true, force: true });
      rmSync(b, { recursive: true, force: true });
    }
  });
});

describe("parentHasManifest()", () => {
  const npmCandidate = { name: "client", purl: "pkg:npm/client@1.0.0" };
  const pyCandidate = { name: "emptydir", purl: "pkg:pypi/emptydir@latest" };

  it("accepts a candidate whose ecosystem keeps a manifest under the root", () => {
    const root = tree(["package.json", "lib/helper.py"]);
    try {
      assert.strictEqual(parentHasManifest(root, npmCandidate), true);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("does not count a manifest below the root", () => {
    const root = tree(["web/package.json"]);
    try {
      assert.strictEqual(parentHasManifest(root, npmCandidate), false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("does not let a stray docs requirements.txt make a python subject", () => {
    const root = tree(["package.json", "yarn.lock", "docs/requirements.txt"]);
    try {
      assert.strictEqual(parentHasManifest(root, pyCandidate), false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("does not let a stray tools Gemfile make a gem subject", () => {
    const root = tree(["package.json", "yarn.lock", "tools/Gemfile"]);
    try {
      assert.strictEqual(
        parentHasManifest(root, { name: "x", purl: "pkg:gem/x@latest" }),
        false,
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("does not make a subject of main.py beside docs/pyproject.toml", () => {
    const root = tree(["main.py", "docs/pyproject.toml"]);
    try {
      assert.strictEqual(parentHasManifest(root, pyCandidate), false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("rejects a candidate whose ecosystem has no manifest under the root", () => {
    const root = tree(["README.md"]);
    try {
      // The python builder answers with a project named after the directory
      // when it finds nothing; that candidate must not stand on its own.
      assert.strictEqual(parentHasManifest(root, pyCandidate), false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("rejects a candidate without a purl", () => {
    const root = tree([]);
    try {
      // The jar builder answers with a project named after the directory and
      // no purl; without a purl the candidate names no ecosystem to check.
      assert.strictEqual(parentHasManifest(root, { name: "emptydir" }), false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("candidates without a purl", () => {
  const root = join(tmpdir(), "parent-select-root");
  const project = (...path) => ({
    name: "service",
    properties: [{ name: "internal:SrcFile", value: join(...path) }],
  });

  it("are placed by the manifest they were read from", () => {
    const names = (first, second) =>
      orderParentCandidates([first, second], [root]).map((c) => c.properties);
    const top = project(root, "gleam.toml");
    const nested = project(root, "tools", "gen", "gleam.toml");
    assert.deepStrictEqual(names(nested, top), [
      top.properties,
      nested.properties,
    ]);
  });

  it("stand on their own only with a manifest in the root", () => {
    assert.ok(parentHasManifest(root, project(root, "gleam.toml")));
    for (const component of [
      project(root, "tools", "gleam.toml"),
      project(root, "..", "gleam.toml"),
      project(root, "..", "other", "gleam.toml"),
      { name: "service" },
      { name: "service", properties: [] },
    ]) {
      assert.strictEqual(parentHasManifest(root, component), false);
    }
  });
});
