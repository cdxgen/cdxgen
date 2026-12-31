import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, describe, it } from "poku";

import { createGleamBom } from "../cli/nativeBom.js";
import { parseGleamProject } from "./parsers-gleam.js";

const COMMIT = "0123456789abcdef0123456789abcdef01234567";
const CHECKSUM =
  "04442C1CCACFAB10349D5CC4FCA0CE6BEF23234731499BE2E24FDDFD0F9DFAF3";

/**
 * Write files into a new directory, run a function on it and remove it.
 *
 * @param {Object} files Content of each file by its path, with forward slashes
 * @param {Function} fn Receives the directory
 * @returns {Promise<unknown>} What the function returns
 */
async function withFiles(files, fn) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-gleam-"));
  try {
    for (const [name, content] of Object.entries(files)) {
      const file = join(dir, ...name.split("/"));
      mkdirSync(join(file, ".."), { recursive: true });
      writeFileSync(file, content);
    }
    return await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const parse = (manifest, lock) =>
  withFiles(
    {
      "gleam.toml": manifest,
      ...(lock === undefined ? {} : { "manifest.toml": lock }),
    },
    (dir) =>
      parseGleamProject(
        join(dir, "gleam.toml"),
        lock === undefined ? undefined : join(dir, "manifest.toml"),
      ),
  );
const find = (pkgList, name) => pkgList.find((pkg) => pkg.name === name);
const prop = (pkg, name) =>
  pkg.properties.find((p) => p.name === `cdx:gleam:${name}`)?.value;
const optionalNames = (pkgList) =>
  pkgList
    .filter((pkg) => pkg.scope === "optional")
    .map((pkg) => pkg.name)
    .sort();

await describe("parseGleamProject with a lock file", async () => {
  const smoke = () =>
    parseGleamProject(
      "./test/data/gleam-smoke/gleam.toml",
      "./test/data/gleam-smoke/manifest.toml",
    );

  await it("reads the project", () => {
    const { parentComponent, pkgList, rootInputs } = smoke();
    assert.strictEqual(parentComponent.name, "gleam_smoke");
    assert.strictEqual(parentComponent.version, "1.2.0");
    assert.strictEqual(prop(parentComponent, "target"), "erlang");
    assert.strictEqual(parentComponent.licenses[0].license.id, "Apache-2.0");
    assert.strictEqual(pkgList.length, 14);
    assert.strictEqual(rootInputs.length, 9);
  });

  await it("scopes what only [dev_dependencies] needs as optional", () => {
    const { pkgList } = smoke();
    // gleam_json is a development dependency that the runtime package
    // beryl_protocol also requires.
    assert.deepEqual(optionalNames(pkgList), [
      "filepath",
      "gleeunit",
      "simplifile",
    ]);
    assert.strictEqual(prop(find(pkgList, "gleeunit"), "scope"), "development");
    assert.strictEqual(prop(find(pkgList, "gleam_json"), "scope"), undefined);
    assert.strictEqual(
      prop(find(pkgList, "gleam_json"), "dependency"),
      "direct",
    );
    assert.strictEqual(
      prop(find(pkgList, "filepath"), "dependency"),
      "transitive",
    );
  });

  await it("reads a Hex package with its checksum and build tools", () => {
    const { pkgList } = smoke();
    const cowboy = find(pkgList, "cowboy");
    assert.strictEqual(cowboy.purl, "pkg:hex/cowboy@2.23.0");
    assert.strictEqual(
      cowboy._integrity,
      "sha256-40b15386b441034566ff84ec98323a7d526ffdbe9ae7211931996773b6a1ce4d",
    );
    assert.strictEqual(prop(cowboy, "build_type"), "make,rebar3");
    assert.strictEqual(prop(cowboy, "source"), undefined);
  });

  await it("identifies a git checkout by its commit and repository", () => {
    const { pkgList } = smoke();
    const commit = "a2d45d7e4d6c47084fa5571461dc19e6a5ef95b2";
    const pkg = find(pkgList, "beryl_protocol");
    assert.strictEqual(pkg.version, commit);
    assert.strictEqual(
      pkg["bom-ref"],
      `pkg:hex/beryl_protocol@${commit}?vcs_url=git+https://github.com/tylerbutler/beryl@${commit}#packages/beryl_protocol`,
    );
    assert.deepEqual(pkg.externalReferences, [
      { type: "vcs", url: "https://github.com/tylerbutler/beryl" },
    ]);
    assert.strictEqual(prop(pkg, "source"), "git");
    assert.strictEqual(pkg._integrity, undefined);
  });

  await it("identifies a local package without claiming a Hex release", () => {
    const { pkgList } = smoke();
    const greeting = find(pkgList, "greeting");
    assert.strictEqual(greeting.purl, "pkg:generic/greeting@0.3.0");
    assert.strictEqual(prop(greeting, "source"), "local");
  });

  await it("links packages and leaves out requirements that are not locked", () => {
    const { pkgList, dependencies } = smoke();
    const dependsOn = (name) =>
      dependencies.find((d) => d.ref === find(pkgList, name)["bom-ref"])
        .dependsOn;
    assert.deepEqual(dependsOn("greeting"), [
      "pkg:hex/gleam_stdlib@1.3.2",
      "pkg:hex/jason@1.4.5",
    ]);
    // jason names decimal, an optional package the lock file does not have.
    assert.deepEqual(dependsOn("jason"), []);
  });

  await it("reads files of a release that wrote [dev-dependencies]", () => {
    const { pkgList, rootInputs } = parseGleamProject(
      "./test/data/gleam-legacy/gleam.toml",
      "./test/data/gleam-legacy/manifest.toml",
    );
    assert.strictEqual(pkgList.length, 4);
    assert.strictEqual(rootInputs.length, 4);
    assert.deepEqual(optionalNames(pkgList), ["gleeunit"]);
    assert.strictEqual(prop(find(pkgList, "certifi"), "build_type"), "rebar3");
  });

  await it("takes a package in both dependency tables as a runtime one", async () => {
    const { pkgList } = await parse(
      `name = "app"
[dependencies]
both = "~> 1.0"
[dev_dependencies]
both = "~> 1.0"
new_name = "~> 1.0"
[dev-dependencies]
old_name = "~> 1.0"
`,
    );
    assert.strictEqual(pkgList.length, 3);
    assert.deepEqual(optionalNames(pkgList), ["new_name", "old_name"]);
  });

  await it("adds requirements that an outdated lock file does not have", async () => {
    const { pkgList, rootInputs } = await parse(
      `name = "app"
[dependencies]
kept = "~> 1.0"
added = "~> 1.0"
helper = "~> 1.0"
`,
      `packages = [
  { name = "kept", version = "1.0.0", build_tools = ["gleam"], requirements = ["helper"], source = "hex", outer_checksum = "${CHECKSUM}" },
  { name = "helper", version = "1.1.0", build_tools = ["gleam"], requirements = [], source = "hex", outer_checksum = "${CHECKSUM}" },
  { name = "removed", version = "1.2.0", build_tools = ["gleam"], requirements = [], source = "hex", outer_checksum = "${CHECKSUM}" },
]
[requirements]
kept = { version = "~> 1.0" }
removed = { version = "~> 1.0" }
`,
    );
    assert.strictEqual(find(pkgList, "added").purl, "pkg:hex/added");
    assert.strictEqual(find(pkgList, "added").version, undefined);
    assert.strictEqual(prop(find(pkgList, "helper"), "dependency"), "direct");
    assert.strictEqual(find(pkgList, "removed").version, "1.2.0");
    assert.strictEqual(rootInputs.length, 4);
    assert.deepEqual(optionalNames(pkgList), []);
  });

  await it("ignores a checksum that is not a SHA-256", async () => {
    const lock = (checksum) =>
      `packages = [{ name = "a", version = "1.0.0", source = "hex", outer_checksum = ${checksum} }]`;
    for (const checksum of [
      `"${CHECKSUM.slice(1)}"`,
      `"${CHECKSUM}0"`,
      `"${CHECKSUM.slice(1)}G"`,
      `["${CHECKSUM}"]`,
      "12",
    ]) {
      const { pkgList } = await parse('name = "app"', lock(checksum));
      assert.strictEqual(pkgList[0]._integrity, undefined, checksum);
    }
  });

  await it("publishes neither credentials nor local paths", async () => {
    const git = (name, repo, extra = "") =>
      `{ name = "${name}", version = "1.0.0", source = "git", repo = "${repo}", commit = "${COMMIT}"${extra} }`;
    const { pkgList } = await parse(
      'name = "app"',
      `packages = [
  ${git("token", "https://user:s3cret@example.com/org/repo.git?token=s3cret")},
  ${git("ssh", "git@example.com:org/repo.git")},
  ${git("disk", "/home/s3cret/repo")},
  ${git("file", "file:///home/s3cret/repo")},
  ${git("escape", "https://example.com/org/repo", ', path = "../s3cret"')},
  ${git("absolute", "https://example.com/org/repo", ', path = "/s3cret"')},
  { name = "local", version = "1.0.0", source = "local", path = "/home/s3cret/local" },
]`,
    );
    assert.ok(!JSON.stringify(pkgList).includes("s3cret"));
    const url = `git+https://example.com/org/repo@${COMMIT}`;
    for (const name of ["token", "ssh", "escape", "absolute"]) {
      assert.strictEqual(
        find(pkgList, name)["bom-ref"],
        `pkg:hex/${name}@${COMMIT}?vcs_url=${url}`,
      );
    }
    // Without a repository to name, a hex purl would name the Hex package.
    for (const name of ["disk", "file"]) {
      assert.strictEqual(
        find(pkgList, name).purl,
        `pkg:generic/${name}@${COMMIT}`,
      );
      assert.strictEqual(prop(find(pkgList, name), "source"), "git");
    }
  });

  await it("reads what it can of malformed entries", async () => {
    const { pkgList, dependencies, rootInputs } = await parse(
      `name = "app"
licences = "MIT"
target = ["erlang"]
dependencies = ["a"]
`,
      `packages = [
  5,
  "text",
  { version = "1.0.0" },
  { name = "", version = "1.0.0" },
  { name = 7, version = "1.0.0" },
  { name = "no_version", requirements = "a" },
  { name = "odd_version", version = 1.0, build_tools = "gleam", requirements = [1, "constructor", "constructor"] },
  { name = "constructor", version = "1.0.0", build_tools = ["mix", 5], requirements = ["__proto__", "toString"] },
  { name = "__proto__", version = "2.0.0", requirements = [] },
  { name = "constructor", version = "9.9.9" },
  { name = "future", version = "1.0.0", source = "elsewhere" },
  { name = "no_commit", version = "1.0.0", source = "git", repo = "https://example.com/r", commit = "main" },
  { name = "nothing", source = "git", repo = 5, commit = ["${COMMIT}"], path = 5 },
]
[requirements]
constructor = "~> 1.0"
`,
    );
    assert.deepEqual(
      pkgList.map((pkg) => pkg["bom-ref"]),
      [
        "pkg:hex/no_version",
        "pkg:hex/odd_version",
        "pkg:hex/constructor@1.0.0",
        "pkg:hex/__proto__@2.0.0",
        "pkg:generic/future@1.0.0",
        "pkg:hex/no_commit?vcs_url=git+https://example.com/r",
        "pkg:generic/nothing",
      ],
    );
    assert.strictEqual(find(pkgList, "no_commit").version, undefined);
    assert.strictEqual(prop(find(pkgList, "constructor"), "build_type"), "mix");
    assert.deepEqual(rootInputs, ["pkg:hex/constructor@1.0.0"]);
    assert.deepEqual(dependencies[1].dependsOn, ["pkg:hex/constructor@1.0.0"]);
    assert.deepEqual(dependencies[2].dependsOn, ["pkg:hex/__proto__@2.0.0"]);
  });

  await it("falls back to the manifest when the lock file does not parse", async () => {
    const { pkgList } = await parse(
      'name = "app"\n[dependencies]\na = "~> 1.0"\n',
      "packages = [\n<<<<<<< HEAD\n",
    );
    assert.deepEqual(
      pkgList.map((pkg) => pkg.purl),
      ["pkg:hex/a"],
    );
  });
});

await describe("parseGleamProject without a lock file", async () => {
  await it("reports the declared requirements of both tables", async () => {
    const { pkgList, dependencies, rootInputs } = await parse(`name = "app"
[dependencies]
ranged = ">= 1.0.0 and < 2.0.0"
table = { version = "~> 2.0" }
branch = { git = "https://user:s3cret@example.com/org/branch.git", ref = "main" }
short = { git = "git@example.com:org/short.git", ref = "0123456", path = "packages/short" }
pinned = { git = "https://example.com/org/pinned", ref = "${COMMIT}" }
unpublishable = { git = "../s3cret", ref = "main" }
local = { path = "../s3cret/local" }
[dev_dependencies]
tests = "~> 1.0"
`);
    assert.deepEqual(
      Object.fromEntries(pkgList.map((pkg) => [pkg.name, pkg["bom-ref"]])),
      {
        ranged: "pkg:hex/ranged",
        table: "pkg:hex/table",
        branch: "pkg:hex/branch?vcs_url=git+https://example.com/org/branch",
        short:
          "pkg:hex/short?vcs_url=git+https://example.com/org/short#packages/short",
        pinned: `pkg:hex/pinned@${COMMIT}?vcs_url=git+https://example.com/org/pinned@${COMMIT}`,
        unpublishable: "pkg:generic/unpublishable",
        local: "pkg:generic/local",
        tests: "pkg:hex/tests",
      },
    );
    for (const pkg of pkgList) {
      assert.strictEqual(
        pkg.version,
        pkg.name === "pinned" ? COMMIT : undefined,
      );
      assert.strictEqual(prop(pkg, "dependency"), "direct");
    }
    assert.strictEqual(prop(find(pkgList, "branch"), "source"), "git");
    assert.strictEqual(prop(find(pkgList, "unpublishable"), "source"), "git");
    assert.strictEqual(prop(find(pkgList, "local"), "source"), "local");
    assert.deepEqual(optionalNames(pkgList), ["tests"]);
    assert.ok(!JSON.stringify(pkgList).includes("s3cret"));
    assert.strictEqual(rootInputs.length, 8);
    assert.deepEqual(dependencies, []);
  });

  await it("reads the short target names and no unknown ones", async () => {
    for (const [target, expected] of [
      ["js", "javascript"],
      ["erl", "erlang"],
      ["constructor", undefined],
    ]) {
      const { parentComponent } = await parse(
        `name = "app"\ntarget = "${target}"\n`,
      );
      assert.strictEqual(prop(parentComponent, "target"), expected);
    }
  });

  await it("returns nothing for a missing manifest", () => {
    const { pkgList, parentComponent } = parseGleamProject(
      "./test/data/missing-gleam.toml",
    );
    assert.deepEqual(pkgList, []);
    assert.deepEqual(parentComponent, {});
  });
});

await describe("createGleamBom with several projects", async () => {
  const hex = (name, version, requirements = "") =>
    `{ name = "${name}", version = "${version}", build_tools = ["gleam"], requirements = [${requirements}], source = "hex", outer_checksum = "${CHECKSUM}" }`;
  const local = (name, path, requirements = "") =>
    `{ name = "${name}", version = "0.1.0", build_tools = ["gleam"], requirements = [${requirements}], source = "local", path = "${path}" }`;
  const project = (name, dependencies) =>
    `name = "${name}"\nversion = "0.1.0"\n${dependencies}`;
  const scan = (files) =>
    withFiles(files, async (dir) => {
      const { bomJson } = await createGleamBom(dir, {
        multiProject: true,
        specVersion: 1.7,
        projectType: ["gleam"],
      });
      const refs = bomJson.dependencies.map((d) => d.ref);
      assert.strictEqual(new Set(refs).size, refs.length, "one entry per ref");
      const known = new Set([
        bomJson.metadata.component["bom-ref"],
        ...(bomJson.metadata.component.components || []).map(
          (c) => c["bom-ref"],
        ),
        ...bomJson.components.map((c) => c["bom-ref"]),
      ]);
      for (const { ref, dependsOn } of bomJson.dependencies) {
        for (const name of [ref, ...dependsOn]) {
          assert.ok(known.has(name), `${name} is a component`);
        }
      }
      return {
        root: bomJson.metadata.component,
        components: bomJson.components,
        dependsOn: (ref) =>
          bomJson.dependencies.find((d) => d.ref === ref)?.dependsOn,
      };
    });

  await it("keeps a shared package as one component", async () => {
    const shared = {
      "shared/gleam.toml": project(
        "shared",
        '[dependencies]\nstdlib = "~> 1.0"\ntools = "~> 1.0"\n[dev_dependencies]\ntests = "~> 1.0"\n',
      ),
      "shared/manifest.toml": `packages = [${hex("stdlib", "1.0.0")}, ${hex("tools", "1.0.0")}, ${hex("tests", "1.0.0")}]`,
    };
    const consumer = (name) => ({
      [`${name}/gleam.toml`]: project(
        name,
        '[dependencies]\nshared = { path = "../shared" }\n[dev_dependencies]\ntools = "~> 1.0"\nstdlib = "~> 1.0"\n',
      ),
      [`${name}/manifest.toml`]: `packages = [${hex("stdlib", "1.0.0")}, ${local("shared", "../shared", '"stdlib"')}, ${hex("tools", "1.0.0")}]`,
    });
    const { root, components, dependsOn } = await scan({
      ...shared,
      ...consumer("client"),
      ...consumer("server"),
      "client/build/packages/unpacked/gleam.toml": project(
        "unpacked",
        '[dependencies]\nunrelated = "~> 1.0"\n',
      ),
    });
    const names = [root.name, ...root.components.map((c) => c.name)];
    assert.deepEqual(names.sort(), ["client", "server"]);
    assert.deepEqual(components.map((c) => c["bom-ref"]).sort(), [
      "pkg:generic/shared@0.1.0",
      "pkg:hex/stdlib@1.0.0",
      "pkg:hex/tests@1.0.0",
      "pkg:hex/tools@1.0.0",
    ]);
    assert.deepEqual([...dependsOn("pkg:generic/shared@0.1.0")].sort(), [
      "pkg:hex/stdlib@1.0.0",
      "pkg:hex/tests@1.0.0",
      "pkg:hex/tools@1.0.0",
    ]);
    // The consumers need tools for development, and shared needs it at runtime.
    const tools = find(components, "tools");
    assert.strictEqual(tools.scope, "required");
    assert.strictEqual(prop(tools, "scope"), undefined);
    assert.strictEqual(find(components, "tests").scope, "optional");
    assert.deepEqual(tools.hashes, [
      { alg: "SHA-256", content: CHECKSUM.toLowerCase() },
    ]);
  });

  await it("keeps the project at the scan root as the subject", async () => {
    const { root, components, dependsOn } = await scan({
      "gleam.toml": project("library", '[dependencies]\nstdlib = "~> 1.0"\n'),
      "manifest.toml": `packages = [${hex("stdlib", "1.0.0")}]`,
      "examples/gleam.toml": project(
        "examples",
        '[dependencies]\nlibrary = { path = ".." }\n',
      ),
      "examples/manifest.toml": `packages = [${local("library", "..", '"stdlib"')}, ${hex("stdlib", "1.0.0")}]`,
    });
    assert.strictEqual(root.name, "library");
    assert.deepEqual(
      root.components.map((c) => c.name),
      ["examples"],
    );
    assert.deepEqual(
      components.map((c) => c["bom-ref"]),
      ["pkg:hex/stdlib@1.0.0"],
    );
    assert.deepEqual([...dependsOn(root["bom-ref"])].sort(), [
      "application:examples:0.1.0",
      "pkg:hex/stdlib@1.0.0",
    ]);
  });
});
