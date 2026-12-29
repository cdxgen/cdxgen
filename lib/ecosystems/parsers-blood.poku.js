import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import {
  isBloodWorkspaceMember,
  parseBloodData,
  parseBloodLock,
  parseBloodPackage,
  resolveBloodProjects,
} from "./parsers-blood.js";

const FIXTURE = "./test/data/blood-smoke";
const COMMIT = "a".repeat(40);
const DIGEST = "b".repeat(64);

const prop = (component, name) =>
  component.properties.find((p) => p.name === `cdx:blood:${name}`)?.value;

// Write the files below a temporary directory and resolve what they hold.
function resolveFiles(files, rootOnly) {
  const root = mkdtempSync(join(tmpdir(), "blood-"));
  try {
    const paths = Object.keys(files).map((name) => join(root, name));
    for (const [name, content] of Object.entries(files)) {
      mkdirSync(dirname(join(root, name)), { recursive: true });
      writeFileSync(join(root, name), content);
    }
    return resolveBloodProjects(
      paths.filter((p) => p.endsWith("package.blood")),
      paths.filter((p) => p.endsWith("workspace.blood")),
      root,
      rootOnly,
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

describe("parseBloodData()", () => {
  it("reads strings, escapes, lists, variants and comments", () => {
    const { value, doc } = parseBloodData(
      '/// About it.\nThing { a: "x\\n\\u{41}$$b" // note\n b: [.Fs, Cap.Net,], c: true, d: 7\n e: r#"\\raw"q"# }',
    );
    assert.deepStrictEqual(doc, ["About it."]);
    assert.strictEqual(value.tag, "Thing");
    assert.strictEqual(value.fields.get("a"), "x\nA$b");
    assert.deepStrictEqual(
      value.fields.get("b").map((v) => v.tag),
      ["Fs", "Net"],
    );
    assert.strictEqual(value.fields.get("c"), true);
    assert.strictEqual(value.fields.get("d"), 7);
    assert.strictEqual(value.fields.get("e"), '\\raw"q');
  });

  it("removes the shared indentation of a block string", () => {
    const { value } = parseBloodData(
      'A { a: """\n    one\n      two\n    """ }',
    );
    assert.strictEqual(value.fields.get("a"), "one\n  two");
  });

  it("rejects text that is not data", () => {
    for (const text of [
      "",
      "Package {",
      'Package { name: "a" } extra',
      'Package { name: "a", name: "b" }',
      'Package { name: "$user" }',
      'Package { name: "$' + '{run()}" }',
      'Package { name: "open }',
      'Package { name "a" }',
      '"\\q"',
      "[".repeat(5000),
    ]) {
      assert.throws(() => parseBloodData(text), Error, text.slice(0, 40));
    }
  });
});

describe("parseBloodPackage()", () => {
  it("tells capabilities left out from an empty list", () => {
    assert.strictEqual(
      parseBloodPackage('Package { name: "a" }').caps,
      undefined,
    );
    assert.deepStrictEqual(
      parseBloodPackage('Package { name: "a" caps: [] }').caps,
      [],
    );
  });

  it("collects native code over every platform", () => {
    const { ffi } = parseBloodPackage(`Package { name: "a"
      ffi: .Some { value: Ffi {
        symbols: ["z_*", "a_open"]
        common: Link { c_sources: ["one.c"], c_flags: ["-DTOKEN=secret"] }
        linux: Link { libs: ["optional=dbus-1", "z"], c_sources: ["two.c"] }
        macos: Link { frameworks: ["Metal"], libs: ["z"] }
      } } }`);
    assert.deepStrictEqual(ffi, {
      symbols: ["a_open", "z_*"],
      libs: ["dbus-1", "z"],
      frameworks: ["Metal"],
      sourceCount: 2,
      flags: [
        {
          section: "common",
          compiler: ["-DTOKEN=[redacted]"],
          linker: [],
        },
      ],
    });
  });

  it("requires a valid package name", () => {
    assert.throws(() => parseBloodPackage('Package { name: "../x" }'));
    assert.throws(() => parseBloodPackage('Workspace { members: ["a"] }'));
  });
});

describe("native build flags", () => {
  const project = (common, linux = "") => ({
    "package.blood": `Package { name: "a" ffi: Ffi {
      common: Link { ${common} } linux: Link { ${linux} } } }`,
  });
  const flagsOf = ({ formulationList }) =>
    Object.fromEntries(
      formulationList[0].properties.map((p) => [p.name, p.value]),
    );

  it("lists them by platform, in the order written", () => {
    const resolved = resolveFiles(
      project(
        'c_flags: ["-std=c11", "-Wall", "-O2", "-Iinclude", "-DVERSION=12", "-DDEBUG"]',
        'ld_flags: ["-L/usr/local/lib", "-Wl,-rpath,/usr/local/lib", "-pthread"]',
      ),
    );
    assert.deepStrictEqual(flagsOf(resolved), {
      "internal:SrcFile": "package.blood",
      "cdx:build:tool": "blood",
      "cdx:blood:compilerFlags:common":
        "-std=c11 -Wall -O2 -Iinclude -DVERSION=12 -DDEBUG",
      "cdx:blood:linkerFlags:linux":
        "-L/usr/local/lib -Wl,-rpath,/usr/local/lib -pthread",
    });
    // They describe the build, so no component carries them.
    const { formulationList: _omitted, ...rest } = resolved;
    assert.ok(!JSON.stringify(rest).includes("Flags"));
  });

  it("keeps secrets and host paths out", () => {
    const resolved = resolveFiles(
      project(
        'c_flags: ["-DGREETING=hunter2", "-DAPI_KEY=1234", "-DDB_PASSWORD=5678", "-I/Users/me/include", "-I../../me", "@/home/me/args", "-g"]',
        'ld_flags: ["-L/home/me/lib", "-Wl,-rpath,/home/me/lib", "-Wl,--plugin,x.so"]',
      ),
    );
    const flags = flagsOf(resolved);
    assert.strictEqual(
      flags["cdx:blood:compilerFlags:common"],
      "-DGREETING=[redacted] -DAPI_KEY=[redacted] -DDB_PASSWORD=[redacted] -g",
    );
    assert.strictEqual(flags["cdx:blood:linkerFlags:linux"], undefined);
  });

  it("adds nothing for a package without flags", () => {
    assert.deepStrictEqual(
      resolveFiles(project('libs: ["z"]')).formulationList,
      [],
    );
  });
});

describe("parseBloodLock()", () => {
  it("ignores malformed commits and digests", () => {
    const [dep] = parseBloodLock(
      'Lock { deps: [LockedDep { name: "a" rev: "main" hash: "blake3:xyz" }] }',
    );
    assert.strictEqual(dep.commit, undefined);
    assert.strictEqual(dep.blake3, undefined);
    assert.deepStrictEqual(dep.caps, []);
  });
});

describe("isBloodWorkspaceMember()", () => {
  it("matches paths and wildcards", () => {
    assert.ok(isBloodWorkspaceMember(["./app"], "app"));
    assert.ok(isBloodWorkspaceMember(["pkg/*"], "pkg/a"));
    assert.ok(!isBloodWorkspaceMember(["pkg/*"], "pkg/a/b"));
    assert.ok(isBloodWorkspaceMember(["pkg/**"], "pkg/a/b"));
    assert.ok(isBloodWorkspaceMember(["**"], "a/b"));
    assert.ok(!isBloodWorkspaceMember(["**"], "a/.hidden"));
    assert.ok(!isBloodWorkspaceMember(["pkg/*"], "pkgs/a"));
  });
});

describe("resolveBloodProjects()", () => {
  const fixture = resolveBloodProjects(
    [`${FIXTURE}/app/package.blood`, `${FIXTURE}/shared/package.blood`],
    [`${FIXTURE}/workspace.blood`],
    FIXTURE,
  );
  const byName = new Map(fixture.pkgList.map((c) => [c.name, c]));
  const dependsOn = (component) =>
    fixture.dependencies.find((d) => d.ref === component["bom-ref"]).dependsOn;

  it("identifies locked packages by release, not by declared version", () => {
    const http = byName.get("http");
    assert.strictEqual(http.version, "0.0.26");
    assert.strictEqual(prop(http, "declaredVersion"), "0.1.0");
    assert.strictEqual(
      http["bom-ref"],
      `pkg:generic/http@0.0.26?vcs_url=git+https://github.com/anomalyco/blood@${prop(http, "commit")}#pkg/http`,
    );
    assert.strictEqual(http.hashes[0].alg, "BLAKE3");
    // tls has no tag of its own and shares the commit of http
    assert.strictEqual(prop(byName.get("tls"), "gitRef"), undefined);
    assert.strictEqual(byName.get("tls").version, "0.0.26");
  });

  it("records capabilities and who approved them", () => {
    assert.strictEqual(
      prop(byName.get("http"), "grantedCaps"),
      "Clock,Fs,Net,Process,Random,Scheduler",
    );
    assert.strictEqual(prop(byName.get("humanize"), "grantedCaps"), "none");
    assert.strictEqual(prop(byName.get("tls.io"), "grantedCaps"), "Fs,Net");
    assert.strictEqual(prop(byName.get("tls.io"), "grantVia"), "http>tls.io");
    const [app, shared] = fixture.parentComponent.components;
    assert.strictEqual(app.description, "Fixture program.");
    assert.strictEqual(prop(app, "entry"), "app.main");
    assert.strictEqual(prop(app, "testCaps"), "none");
    assert.strictEqual(prop(shared, "caps"), "undeclared");
    assert.strictEqual(prop(shared, "grantedCaps"), "none");
  });

  it("separates direct, transitive and test dependencies", () => {
    assert.strictEqual(prop(byName.get("http"), "dependency"), "direct");
    assert.strictEqual(prop(byName.get("tls"), "dependency"), "transitive");
    const verify = byName.get("verify");
    assert.strictEqual(prop(verify, "dependency"), "direct-test");
    assert.strictEqual(verify.scope, "optional");
    assert.ok(!byName.has("commented"));
  });

  it("builds a graph with every component in it", () => {
    const [app, shared] = fixture.parentComponent.components;
    assert.ok(dependsOn(app).includes(shared["bom-ref"]));
    assert.ok(dependsOn(app).includes(byName.get("http")["bom-ref"]));
    assert.ok(
      dependsOn(byName.get("http")).includes(byName.get("tls")["bom-ref"]),
    );
    const refs = new Set(
      [
        fixture.parentComponent,
        ...fixture.parentComponent.components,
        ...fixture.pkgList,
      ].map((c) => c["bom-ref"]),
    );
    assert.strictEqual(fixture.dependencies.length, refs.size);
    for (const { ref, dependsOn: targets } of fixture.dependencies) {
      assert.ok([ref, ...targets].every((r) => refs.has(r)));
    }
  });

  it("names the toolchain from the lock or from a pin", () => {
    const compiler = byName.get("blood");
    assert.strictEqual(compiler.version, "0.0.26");
    assert.strictEqual(prop(compiler, "toolchainSource"), "lockfile");
    const pinned = resolveFiles({
      "package.blood": 'Package { name: "a" toolchain: "0.0.25" }',
    });
    assert.strictEqual(pinned.pkgList[0].version, "0.0.25");
    assert.strictEqual(prop(pinned.pkgList[0], "toolchainSource"), "pinned");
  });

  it("falls back to the manifest without a lock", () => {
    const { pkgList, parentComponent } = resolveFiles({
      "package.blood": `Package { name: "a" version: "1.0.0" deps: [
        Dep { name: "csv", source: .Blood }
        Dep { name: "lib", source: .Git { url: "https://user:secret@example.com/o/lib.git", branch: "main" }, allow_ffi: true }
        Dep { name: "here", source: .Git { url: "file:///home/me/here" } }
      ] }`,
    });
    assert.strictEqual(parentComponent.purl, "pkg:generic/a@1.0.0");
    const [csv, lib, here] = pkgList;
    assert.strictEqual(csv.version, undefined);
    assert.ok(csv.evidence.identity.confidence < 1);
    assert.strictEqual(
      lib["bom-ref"],
      "pkg:generic/lib?vcs_url=git+https://example.com/o/lib@main",
    );
    assert.strictEqual(prop(lib, "allowFfi"), "true");
    assert.strictEqual(here.purl, "pkg:generic/here");
    assert.ok(!JSON.stringify(pkgList).includes("secret"));
    assert.ok(!JSON.stringify(here).includes("home/me"));
  });

  it("uses the commit as the version when no tag is known", () => {
    const { pkgList } = resolveFiles({
      "package.blood":
        'Package { name: "a" deps: [Dep { name: "x", source: .Git { url: "https://example.com/x", branch: "main" } }] }',
      "package.lock": `Lock { deps: [LockedDep { name: "x" url: "https://example.com/x" version: "0.1.0" ref: "refs/heads/main" commit: "${COMMIT}" hash: "blake3:${DIGEST}" }] }`,
    });
    assert.strictEqual(pkgList[0].version, COMMIT);
    assert.strictEqual(pkgList[0].hashes[0].content, DIGEST);
    assert.strictEqual(prop(pkgList[0], "gitRef"), "refs/heads/main");
  });

  it("keeps the other packages when one manifest cannot be read", () => {
    const { parentComponent } = resolveFiles({
      "workspace.blood": 'Workspace { members: ["*"] }',
      "good/package.blood": 'Package { name: "good" }',
      "bad/package.blood": "Package { name: ",
    });
    assert.deepStrictEqual(
      parentComponent.components.map((c) => c.name),
      ["good"],
    );
  });

  it("leaves nested projects out of a root-only scan", () => {
    const files = {
      "package.blood": 'Package { name: "a" }',
      "nested/package.blood": 'Package { name: "b" }',
    };
    assert.strictEqual(
      resolveFiles(files, true).parentComponent.components,
      undefined,
    );
    assert.strictEqual(
      resolveFiles(files).parentComponent.components[0].name,
      "b",
    );
    assert.deepStrictEqual(resolveFiles({}).parentComponent, {});
  });
});
