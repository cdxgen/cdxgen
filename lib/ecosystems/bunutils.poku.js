import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import { strict as assert, describe, it, test } from "poku";
import sinon from "sinon";

import {
  convertBunBinaryLockfile,
  parseBunDescriptor,
  parseBunLock,
} from "./bunutils.js";

const getProp = (component, name) =>
  component.properties.find((p) => p.name === name)?.value;

const FIXTURE = "./test/data/bun/bun.lock";

// Every fixture in test/data/bun is a real lockfile produced by running the
// matching bun binary against the committed package.json - the `-v1` twins
// were generated with bun 1.2.0 (lockfileVersion 1, the Zig implementation),
// the others with bun 1.4.x (lockfileVersion 2, the Rust one), and those in
// platform/ and unresolved/ with bun 1.5.0.

const hasProp = (pkg, name, value = "true") =>
  pkg.properties.some((prop) => prop.name === name && prop.value === value);

describe("parseBunDescriptor", async () => {
  await test("parses an unscoped descriptor", () => {
    assert.deepStrictEqual(parseBunDescriptor("left-pad@1.3.0"), {
      group: "",
      name: "left-pad",
      version: "1.3.0",
    });
  });

  await test("parses a scoped descriptor", () => {
    assert.deepStrictEqual(parseBunDescriptor("@babel/parser@7.29.9"), {
      group: "@babel",
      name: "parser",
      version: "7.29.9",
    });
  });

  await test("preserves git specifiers as the version", () => {
    const parsed = parseBunDescriptor(
      "foo@git+https://github.com/foo/bar#abcdef",
    );
    assert.deepStrictEqual(parsed.group, "");
    assert.deepStrictEqual(parsed.name, "foo");
    assert.deepStrictEqual(
      parsed.version,
      "git+https://github.com/foo/bar#abcdef",
    );
  });
});

describe("parseBunLock", async () => {
  await test("returns empty lists for a missing file", async () => {
    const { pkgList, dependenciesList } = await parseBunLock(
      "./test/data/bun/does-not-exist.lock",
    );
    assert.deepStrictEqual(pkgList.length, 0);
    assert.deepStrictEqual(dependenciesList.length, 0);
  });

  // Generated with bun 1.2.0 (lockfileVersion 1): 13 registry packages
  // including a scoped dependency tree, string and object `bin` entries, the
  // single-string `os` form, a dev and an optional root dependency.
  await test("parses the v1 fixture lockfile", async () => {
    const { pkgList, dependenciesList } = await parseBunLock(FIXTURE);
    // 13 packages in the fixture.
    assert.deepStrictEqual(pkgList.length, 13);
    assert.deepStrictEqual(dependenciesList.length, 13);

    const byName = Object.fromEntries(pkgList.map((p) => [p.name, p]));

    // Scoped registry package: purl + bom-ref + integrity + distribution ref.
    const generator = byName.generator;
    assert.deepStrictEqual(generator.group, "@babel");
    assert.deepStrictEqual(generator.version, "7.26.5");
    assert.deepStrictEqual(generator.purl, "pkg:npm/%40babel/generator@7.26.5");
    assert.deepStrictEqual(
      generator["bom-ref"],
      "pkg:npm/@babel/generator@7.26.5",
    );
    assert.ok(generator._integrity.startsWith("sha512-"));
    assert.ok(
      generator.externalReferences.some(
        (ref) =>
          ref.type === "distribution" &&
          ref.url ===
            "https://registry.npmjs.org/@babel/generator/-/generator-7.26.5.tgz",
      ),
    );

    // Dependency graph: the scoped tree resolves through the walk-up.
    const generatorDeps = dependenciesList.find(
      (d) => d.ref === "pkg:npm/@babel/generator@7.26.5",
    );
    assert.deepStrictEqual(generatorDeps.dependsOn, [
      "pkg:npm/@babel/parser@7.29.9",
      "pkg:npm/@babel/types@7.29.8",
      "pkg:npm/@jridgewell/gen-mapping@0.3.13",
      "pkg:npm/@jridgewell/trace-mapping@0.3.31",
      "pkg:npm/jsesc@3.1.0",
    ]);

    // Both `bin` shapes are recorded: a plain string (@babel/parser) and a
    // map of commands (typescript).
    const parserBin = byName.parser.properties.find(
      (p) => p.name === "cdx:npm:bin",
    );
    assert.deepStrictEqual(parserBin.value, "./bin/babel-parser.js");
    const tsBin = byName.typescript.properties.find(
      (p) => p.name === "cdx:npm:bin",
    );
    assert.deepStrictEqual(tsBin.value, "tsc, tsserver");

    // left-pad is a plain production dependency (no optional scope).
    assert.deepStrictEqual(byName["left-pad"].scope, undefined);

    // typescript is a devDependency: scoped optional + development property.
    const ts = byName.typescript;
    assert.deepStrictEqual(ts.scope, "optional");
    assert.ok(
      ts.properties.some((prop) => prop.name === "cdx:npm:package:development"),
    );

    // fsevents is an optionalDependency written with the single-string `os`
    // form bun uses for one-value cases.
    const fsevents = byName.fsevents;
    assert.deepStrictEqual(fsevents.scope, "optional");
    assert.ok(
      fsevents.properties.some(
        (prop) => prop.name === "cdx:npm:package:optional",
      ),
    );
    assert.ok(
      fsevents.properties.some(
        (prop) => prop.name === "cdx:npm:os" && prop.value === "darwin",
      ),
    );

    // Every component carries the SrcFile property and manifest-analysis
    // evidence pointing at the lockfile.
    for (const pkg of pkgList) {
      assert.ok(
        pkg.properties.some(
          (prop) => prop.name === "internal:SrcFile" && prop.value === FIXTURE,
        ),
      );
      assert.deepStrictEqual(
        pkg.evidence.identity.methods[0].technique,
        "manifest-analysis",
      );
    }
  });

  await test("adds the root dependency entry when a parent component is given", async () => {
    const parentComponent = {
      name: "bun-fixture",
      version: "1.0.0",
      "bom-ref": "pkg:npm/bun-fixture@1.0.0",
    };
    const { pkgList, dependenciesList } = await parseBunLock(FIXTURE, {
      parentComponent,
    });
    const rootDeps = dependenciesList.find(
      (d) => d.ref === "pkg:npm/bun-fixture@1.0.0",
    );
    assert.ok(rootDeps);
    // Every declared dependency is an edge of the root, the devDependency
    // included (as the npm and pnpm parsers do): the scope, not the missing
    // edge, says it is development-only.
    assert.deepStrictEqual(rootDeps.dependsOn, [
      "pkg:npm/@babel/generator@7.26.5",
      "pkg:npm/fsevents@2.3.3",
      "pkg:npm/left-pad@1.3.0",
      "pkg:npm/typescript@5.9.3",
    ]);
    const typescript = pkgList.find((p) => p.name === "typescript");
    assert.deepStrictEqual(typescript.scope, "optional");
    assert.ok(hasProp(typescript, "cdx:npm:package:development"));
  });
});

// Generated with `bun install` (bun 1.4.2). The root asks for the same
// packages @isaacs/cliui needs, but at older versions, so bun nests cliui's
// newer versions under its key one level above its own dependencies.
describe("parseBunLock: intermediate nesting", async () => {
  const NESTING_FIXTURE = "./test/data/bun/nesting/bun.lock";

  await test("resolves a dependency placed at an intermediate nesting level", async () => {
    const { pkgList, dependenciesList } = await parseBunLock(NESTING_FIXTURE);

    // wrap-ansi@8.1.0 sits at `@isaacs/cliui/wrap-ansi` and declares
    // string-width ^5.0.1 / strip-ansi ^7.0.1, which bun placed one level up
    // at `@isaacs/cliui/string-width` and `@isaacs/cliui/strip-ansi`. The
    // graph must link those versions, not the top-level 4.2.3 / 6.0.1.
    const wrap8 = dependenciesList.find(
      (d) => d.ref === "pkg:npm/wrap-ansi@8.1.0",
    );
    assert.ok(wrap8);
    assert.deepStrictEqual(wrap8.dependsOn, [
      "pkg:npm/ansi-styles@6.2.3",
      "pkg:npm/string-width@5.1.2",
      "pkg:npm/strip-ansi@7.2.0",
    ]);
    assert.ok(!wrap8.dependsOn.includes("pkg:npm/string-width@4.2.3"));
    assert.ok(!wrap8.dependsOn.includes("pkg:npm/strip-ansi@6.0.1"));

    // string-width@5.1.2 at `@isaacs/cliui/string-width` also resolves
    // strip-ansi at the intermediate level.
    const stringWidth5 = dependenciesList.find(
      (d) => d.ref === "pkg:npm/string-width@5.1.2",
    );
    assert.deepStrictEqual(stringWidth5.dependsOn, [
      "pkg:npm/eastasianwidth@0.2.0",
      "pkg:npm/emoji-regex@9.2.2",
      "pkg:npm/strip-ansi@7.2.0",
    ]);

    // Directly nested and top-level resolutions are unaffected: emoji-regex
    // ^9.2.2 exists at `@isaacs/cliui/string-width/emoji-regex`, and the
    // top-level wrap-ansi@7.0.0 keeps using the top-level versions.
    const stripAnsi7 = dependenciesList.find(
      (d) => d.ref === "pkg:npm/strip-ansi@7.2.0",
    );
    assert.deepStrictEqual(stripAnsi7.dependsOn, ["pkg:npm/ansi-regex@6.4.0"]);
    const wrap7 = dependenciesList.find(
      (d) => d.ref === "pkg:npm/wrap-ansi@7.0.0",
    );
    assert.deepStrictEqual(wrap7.dependsOn, [
      "pkg:npm/ansi-styles@4.3.0",
      "pkg:npm/string-width@4.2.3",
      "pkg:npm/strip-ansi@6.0.1",
    ]);

    // Everything in this fixture is a production dependency chain: the walk
    // through the intermediate levels must not orphan any nested package
    // into the development scope.
    for (const pkg of pkgList) {
      assert.deepStrictEqual(pkg.scope, undefined, pkg.purl);
    }
  });

  // Not a real lockfile: the key nests 2000 levels deep and the entry lists
  // 1000 names no package has. Building the key of every level for every name
  // took half a minute for these 27 kB.
  await test("resolves the dependencies of a deeply nested key quickly", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cdxgen-bun-deep-key-"));
    try {
      const lockFile = join(dir, "bun.lock");
      const dependencies = { mid: "^2.0.0", top: "^1.0.0" };
      for (let i = 0; i < 1000; i++) {
        dependencies[`missing-${i}`] = "^1.0.0";
      }
      writeFileSync(
        lockFile,
        JSON.stringify({
          lockfileVersion: 1,
          workspaces: { "": { name: "app" } },
          packages: {
            [Array(2000).fill("a").join("/")]: [
              "a@1.0.0",
              "",
              { dependencies },
              "sha512-AAAA",
            ],
            "a/a/mid": ["mid@2.0.0", "", {}, "sha512-AAAA"],
            mid: ["mid@1.0.0", "", {}, "sha512-AAAA"],
            top: ["top@1.0.0", "", {}, "sha512-AAAA"],
          },
        }),
      );
      const { dependenciesList } = await parseBunLock(lockFile);
      // The walk up the key still prefers the intermediate level.
      const deep = dependenciesList.find((d) => d.ref === "pkg:npm/a@1.0.0");
      assert.deepStrictEqual(deep.dependsOn, [
        "pkg:npm/mid@2.0.0",
        "pkg:npm/top@1.0.0",
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// Generated with `bun install` (bun 1.4.2). The monorepo member @acme/backend
// lives at packages/backend (name != path), pins strip-ansi ^7.1.0 while the
// root pins 6.0.1, carries a devDependency on chalk 0.5, and is consumed by a
// second member util-pkg through `workspace:*`.
describe("parseBunLock: workspace members", async () => {
  const WORKSPACE_FIXTURE = "./test/data/bun/workspace/bun.lock";
  const parentComponent = {
    name: "cdxgen-bun-workspace-repro",
    version: "1.0.0",
    "bom-ref": "pkg:npm/cdxgen-bun-workspace-repro@1.0.0",
  };

  await test("models members with their declared version and own dependency edges", async () => {
    const { pkgList, dependenciesList } = await parseBunLock(
      WORKSPACE_FIXTURE,
      { parentComponent },
    );

    const byPurl = Object.fromEntries(pkgList.map((p) => [p.purl, p]));

    // The member component uses the version declared in its manifest, not
    // the `workspace:packages/backend` reference bun records.
    const backend = byPurl["pkg:npm/%40acme/backend@2.1.0"];
    assert.ok(backend);
    assert.deepStrictEqual(backend.version, "2.1.0");
    assert.ok(
      !backend.purl.includes("download_url"),
      "workspace members must not carry a download_url qualifier",
    );

    // The member's production dependency keeps out of the development scope.
    const memberDep = byPurl["pkg:npm/strip-ansi@7.2.0"];
    assert.ok(memberDep);
    assert.deepStrictEqual(memberDep.scope, undefined);
    assert.ok(
      !memberDep.properties.some(
        (prop) => prop.name === "cdx:npm:package:development",
      ),
    );
    // Its own nested dependency ansi-regex@6.4.0 stays reachable as well.
    const nestedAnsiRegex = byPurl["pkg:npm/ansi-regex@6.4.0"];
    assert.deepStrictEqual(nestedAnsiRegex.scope, undefined);

    // Both members are flagged as workspace members.
    assert.ok(hasProp(backend, "cdx:npm:isWorkspace"));
    assert.ok(hasProp(byPurl["pkg:npm/util-pkg@1.0.0"], "cdx:npm:isWorkspace"));

    // Edges attach to the owning component: the member depends on
    // strip-ansi@7.2.0 (nested under its name) and its devDependency chalk,
    // and util-pkg depends on the member via `workspace:*` plus its registry
    // dependency.
    const backendEdges = dependenciesList.find(
      (d) => d.ref === "pkg:npm/@acme/backend@2.1.0",
    );
    assert.deepStrictEqual(backendEdges.dependsOn, [
      "pkg:npm/chalk@0.5.1",
      "pkg:npm/strip-ansi@7.2.0",
    ]);
    const utilEdges = dependenciesList.find(
      (d) => d.ref === "pkg:npm/util-pkg@1.0.0",
    );
    assert.deepStrictEqual(utilEdges.dependsOn, [
      "pkg:npm/@acme/backend@2.1.0",
      "pkg:npm/emoji-regex@9.2.2",
    ]);

    // The root only lists its own declared dependencies (the members, its
    // pinned strip-ansi, the optional fsevents and the dev typescript) - not
    // the members' deps.
    const rootDeps = dependenciesList.find(
      (d) => d.ref === "pkg:npm/cdxgen-bun-workspace-repro@1.0.0",
    );
    assert.deepStrictEqual(rootDeps.dependsOn, [
      "pkg:npm/@acme/backend@2.1.0",
      "pkg:npm/fsevents@2.3.3",
      "pkg:npm/strip-ansi@6.0.1",
      "pkg:npm/typescript@5.9.3",
      "pkg:npm/util-pkg@1.0.0",
    ]);

    // The member's devDependency tree stays development-scoped: chalk and
    // its whole subtree, plus the root's typescript.
    for (const purl of [
      "pkg:npm/chalk@0.5.1",
      "pkg:npm/ansi-styles@1.1.0",
      "pkg:npm/strip-ansi@0.3.0",
      "pkg:npm/ansi-regex@0.2.1",
      "pkg:npm/typescript@5.9.3",
    ]) {
      assert.ok(
        byPurl[purl].properties.some(
          (prop) => prop.name === "cdx:npm:package:development",
        ),
        `${purl} must be development-scoped`,
      );
    }
  });
});

// Generated with `bun install` (bun 1.4.2). The root depends on a github
// repository, a remote tarball and a `file:` folder whose own dependency must
// still produce an edge even though those entries put their metadata object
// at index 1 of the package tuple (npm entries carry a registry url there).
describe("parseBunLock: non-registry dependency sources", async () => {
  const GITDEPS_FIXTURE = "./test/data/bun/gitdeps/bun.lock";

  await test("keeps the dependency edges of git, tarball and file packages", async () => {
    const { pkgList, dependenciesList } = await parseBunLock(GITDEPS_FIXTURE);

    // The file: package's dependency is recorded in its metadata object,
    // which bun writes directly after the descriptor.
    const localPkg = dependenciesList.find((d) =>
      d.ref.startsWith("pkg:npm/local-pkg@"),
    );
    assert.deepStrictEqual(localPkg.dependsOn, ["pkg:npm/ansi-regex@2.1.1"]);

    // That dependency is production-reachable, not development-scoped.
    const ansiRegex = pkgList.find(
      (p) => p.purl === "pkg:npm/ansi-regex@2.1.1",
    );
    assert.deepStrictEqual(ansiRegex.scope, undefined);
    assert.ok(
      !ansiRegex.properties.some(
        (prop) => prop.name === "cdx:npm:package:development",
      ),
    );

    // The github dependency keeps its git qualifiers and manifest source.
    const kindOf = pkgList.find((p) => p.name === "kind-of");
    assert.ok(kindOf.purl.includes("vcs_url=github"));
    assert.ok(
      kindOf.properties.some(
        (prop) =>
          prop.name === "cdx:npm:manifestSourceType" && prop.value === "git",
      ),
    );
    assert.ok(
      kindOf.properties.some(
        (prop) =>
          prop.name === "cdx:npm:isRegistryDependency" &&
          prop.value === "false",
      ),
    );

    // The remote tarball records its url as the download_url qualifier.
    const tarball = pkgList.find((p) => p.name === "left-pad");
    assert.ok(tarball.purl.includes("download_url=https"));
  });

  await test("strips credentials from git and tarball URL specifiers", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "bun-creds-"));
    const lockFile = join(tmpDir, "bun.lock");
    writeFileSync(
      lockFile,
      JSON.stringify({
        lockfileVersion: 1,
        workspaces: { "": { name: "app" } },
        packages: {
          "@acme/private-lib": [
            "@acme/private-lib@git+https://x-access-token:ghp_secretToken@github.com/acme/private-lib.git#0123abcd",
            {},
            "0123abcd",
          ],
          "ssh-lib": [
            "ssh-lib@git+ssh://git@github.com/acme/ssh-lib.git#4567ef",
            {},
            "4567ef",
          ],
          "tar-lib": [
            "tar-lib@https://ci:tarPassword@artifacts.example.com/tar-lib-1.0.0.tgz?X-Amz-Signature=signedQuery",
            {},
            "sha512-AAAA",
          ],
          "reg-lib": [
            "reg-lib@2.0.0",
            "https://deploy:regPassword@npm.corp.example/reg-lib/-/reg-lib-2.0.0.tgz?token=regToken",
            {},
            "sha512-BBBB",
          ],
        },
      }),
    );
    try {
      const { pkgList, dependenciesList } = await parseBunLock(lockFile);
      const bomText = JSON.stringify({ pkgList, dependenciesList });
      for (const secret of [
        "x-access-token",
        "ghp_secretToken",
        "tarPassword",
        "signedQuery",
        "deploy",
        "regPassword",
        "regToken",
      ]) {
        assert.ok(!bomText.includes(secret), secret);
      }
      // bun.lock records no version for git and tarball dependencies, so the
      // specifier is reported as their source and not as a version.
      for (const [name, url] of [
        ["private-lib", "git+https://github.com/acme/private-lib.git#0123abcd"],
        ["ssh-lib", "git+ssh://git@github.com/acme/ssh-lib.git#4567ef"],
        ["tar-lib", "https://artifacts.example.com/tar-lib-1.0.0.tgz"],
      ]) {
        const pkg = pkgList.find((p) => p.name === name);
        assert.strictEqual(pkg.version, undefined);
        assert.strictEqual(getProp(pkg, "cdx:npm:manifestSource"), url);
        assert.deepStrictEqual(pkg.externalReferences, [
          { type: "distribution", url },
        ]);
      }
      const regPkg = pkgList.find((p) => p.name === "reg-lib");
      assert.strictEqual(regPkg.purl, "pkg:npm/reg-lib@2.0.0");
      assert.deepStrictEqual(regPkg.externalReferences, [
        {
          type: "distribution",
          url: "https://npm.corp.example/reg-lib/-/reg-lib-2.0.0.tgz",
        },
      ]);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

// Generated with `bun install` (bun 1.4.2). The root installs an `npm:`
// alias for wrap-ansi next to @isaacs/cliui, whose own -cjs aliases resolve
// against top-level entries.
describe("parseBunLock: aliased dependencies", async () => {
  const ALIASES_FIXTURE = "./test/data/bun/aliases/bun.lock";

  await test("resolves aliases to the underlying package version", async () => {
    const { pkgList, dependenciesList } = await parseBunLock(ALIASES_FIXTURE, {
      parentComponent: {
        name: "cdxgen-bun-alias-repro",
        version: "1.0.0",
        "bom-ref": "pkg:npm/cdxgen-bun-alias-repro@1.0.0",
      },
    });

    // `my-wrap` is an alias for wrap-ansi ^7.0.0: the root links to the real
    // package, and no component named my-wrap is emitted.
    const rootDeps = dependenciesList.find(
      (d) => d.ref === "pkg:npm/cdxgen-bun-alias-repro@1.0.0",
    );
    assert.deepStrictEqual(rootDeps.dependsOn, [
      "pkg:npm/@isaacs/cliui@8.0.2",
      "pkg:npm/string-width@4.2.3",
      "pkg:npm/strip-ansi@6.0.1",
      "pkg:npm/wrap-ansi@7.0.0",
    ]);
    assert.ok(!pkgList.some((p) => p.name === "my-wrap"));

    // cliui declares both direct deps and -cjs aliases, so it resolves to
    // both versions of each family (the alias keys walk up to the top-level
    // entries, the real names to the nested ones).
    const cliui = dependenciesList.find(
      (d) => d.ref === "pkg:npm/@isaacs/cliui@8.0.2",
    );
    assert.deepStrictEqual(cliui.dependsOn, [
      "pkg:npm/string-width@4.2.3",
      "pkg:npm/string-width@5.1.2",
      "pkg:npm/strip-ansi@6.0.1",
      "pkg:npm/strip-ansi@7.2.0",
      "pkg:npm/wrap-ansi@7.0.0",
      "pkg:npm/wrap-ansi@8.1.0",
    ]);
  });
});

// Generated with `bun install` (bun 1.4.2). `catalog:` specifiers resolve
// through the lockfile's `catalog` section; the member is nested under its
// name @repo/tooling even though it lives at pkgs/tooling.
describe("parseBunLock: catalog protocol", async () => {
  const CATALOG_FIXTURE = "./test/data/bun/catalog/bun.lock";

  await test("resolves catalog dependencies and versioned members", async () => {
    const { pkgList, dependenciesList } = await parseBunLock(CATALOG_FIXTURE, {
      parentComponent: {
        name: "cdxgen-bun-catalog-repro",
        version: "1.0.0",
        "bom-ref": "pkg:npm/cdxgen-bun-catalog-repro@1.0.0",
      },
    });

    const tooling = pkgList.find(
      (p) => p.purl === "pkg:npm/%40repo/tooling@0.1.0",
    );
    assert.ok(tooling);
    assert.deepStrictEqual(tooling.version, "0.1.0");

    const toolingEdges = dependenciesList.find(
      (d) => d.ref === "pkg:npm/@repo/tooling@0.1.0",
    );
    assert.deepStrictEqual(toolingEdges.dependsOn, ["pkg:npm/left-pad@1.3.0"]);

    // The root does not declare the member, but bun makes every workspace
    // member a dependency of the root, so the graph links it.
    const rootDeps = dependenciesList.find(
      (d) => d.ref === "pkg:npm/cdxgen-bun-catalog-repro@1.0.0",
    );
    assert.deepStrictEqual(rootDeps.dependsOn, [
      "pkg:npm/@repo/tooling@0.1.0",
      "pkg:npm/left-pad@1.3.0",
    ]);
  });
});

// Generated with `bun install` (bun 1.4.0). The root declares neither member,
// depends on aaa-member only through the workspace alias `aaa-alias` (which
// bun writes before the member's own key) and on a `file:` folder with a
// devDependency. Both members pin has-ansi@2.0.0 under their own names.
describe("parseBunLock: monorepo graph", async () => {
  const MONOREPO_FIXTURE = "./test/data/bun/monorepo/bun.lock";
  const ROOT = "pkg:npm/cdxgen-bun-monorepo-repro@1.0.0";

  await test("links every member to the root and keeps aliased members' edges", async () => {
    const { pkgList, dependenciesList } = await parseBunLock(MONOREPO_FIXTURE, {
      parentComponent: { "bom-ref": ROOT },
    });
    const edges = Object.fromEntries(
      dependenciesList.map((d) => [d.ref, d.dependsOn]),
    );
    const byRef = Object.fromEntries(pkgList.map((p) => [p["bom-ref"], p]));
    const localTool = "pkg:npm/local-tool@0.1.0?download_url=file:local-tool";

    // zzz-member is undeclared by the root but still hangs off it, and the
    // aliased aaa-member appears once.
    assert.deepStrictEqual(edges[ROOT], [
      "pkg:npm/aaa-member@1.0.0",
      "pkg:npm/ansi-regex@2.0.0",
      "pkg:npm/has-ansi@4.0.1",
      localTool,
      "pkg:npm/zzz-member@1.0.0",
    ]);
    // The alias key sorts first, yet the member keeps the edges declared in
    // its workspaces entry.
    assert.deepStrictEqual(edges["pkg:npm/aaa-member@1.0.0"], [
      "pkg:npm/ansi-regex@2.1.1",
      "pkg:npm/has-ansi@2.0.0",
    ]);
    assert.deepStrictEqual(edges["pkg:npm/zzz-member@1.0.0"], [
      "pkg:npm/has-ansi@2.0.0",
      "pkg:npm/left-pad@1.3.0",
    ]);
    // Bun installs a `file:` folder's devDependencies too.
    assert.deepStrictEqual(edges[localTool], [
      "pkg:npm/is-number@7.0.0",
      "pkg:npm/strip-ansi@3.0.1",
    ]);

    // Every component is reachable from the root.
    const seen = new Set([ROOT]);
    const stack = [ROOT];
    while (stack.length) {
      for (const child of edges[stack.pop()] || []) {
        if (!seen.has(child)) {
          seen.add(child);
          stack.push(child);
        }
      }
    }
    for (const pkg of pkgList) {
      assert.ok(seen.has(pkg["bom-ref"]), `${pkg["bom-ref"]} is orphaned`);
    }

    // Dev-only packages: the root's ansi-regex@2.0.0, zzz-member's left-pad
    // and the folder's is-number. Everything else is production.
    const devRefs = pkgList
      .filter((p) => hasProp(p, "cdx:npm:package:development"))
      .map((p) => p["bom-ref"])
      .sort();
    assert.deepStrictEqual(devRefs, [
      "pkg:npm/ansi-regex@2.0.0",
      "pkg:npm/is-number@7.0.0",
      "pkg:npm/left-pad@1.3.0",
    ]);
    for (const pkg of pkgList) {
      assert.deepStrictEqual(
        pkg.scope,
        devRefs.includes(pkg["bom-ref"]) ? "optional" : undefined,
        pkg["bom-ref"],
      );
    }
    assert.ok(
      hasProp(byRef["pkg:npm/aaa-member@1.0.0"], "cdx:npm:isWorkspace"),
    );
    assert.ok(!hasProp(byRef[localTool], "cdx:npm:isWorkspace"));
  });
});

// Generated with `bun install` (bun 1.4.0). ws lists bufferutil and
// cosmiconfig lists typescript as optional peers; the root depends on
// bufferutil directly and on typescript and esbuild only for development.
describe("parseBunLock: optional peers and optional dependencies", async () => {
  const OPTIONAL_PEERS_FIXTURE = "./test/data/bun/optional-peers/bun.lock";

  await test("scopes by how the root reaches a package, not by any single edge", async () => {
    const { pkgList, dependenciesList } = await parseBunLock(
      OPTIONAL_PEERS_FIXTURE,
      {
        parentComponent: {
          "bom-ref": "pkg:npm/cdxgen-bun-optional-peers-repro@1.0.0",
        },
      },
    );
    const byRef = Object.fromEntries(pkgList.map((p) => [p["bom-ref"], p]));

    // bufferutil is an optional peer of ws but a direct production
    // dependency: required, neither optional nor peer.
    const bufferutil = byRef["pkg:npm/bufferutil@4.0.9"];
    assert.deepStrictEqual(bufferutil.scope, undefined);
    assert.ok(!hasProp(bufferutil, "cdx:npm:package:optional"));
    assert.ok(!hasProp(bufferutil, "cdx:npm:package:peer"));
    const wsEdges = dependenciesList.find((d) => d.ref === "pkg:npm/ws@8.18.3");
    assert.deepStrictEqual(wsEdges.dependsOn, ["pkg:npm/bufferutil@4.0.9"]);

    // typescript is an optional peer of the production cosmiconfig, which
    // never installs it: it is only there as the root's devDependency.
    const typescript = byRef["pkg:npm/typescript@5.9.3"];
    assert.deepStrictEqual(typescript.scope, "optional");
    assert.ok(hasProp(typescript, "cdx:npm:package:development"));
    assert.ok(!hasProp(typescript, "cdx:npm:package:optional"));
    assert.ok(!hasProp(typescript, "cdx:npm:package:peer"));

    // esbuild's platform binaries are optional dependencies of a dev-only
    // package. Their keys sort before esbuild's, which must not matter.
    const platformBinaries = pkgList.filter((p) => p.group === "@esbuild");
    assert.deepStrictEqual(platformBinaries.length, 25);
    for (const pkg of platformBinaries) {
      assert.deepStrictEqual(pkg.scope, "optional");
      assert.ok(hasProp(pkg, "cdx:npm:package:development"), pkg.purl);
      assert.ok(hasProp(pkg, "cdx:npm:package:optional"), pkg.purl);
    }
    const esbuild = byRef["pkg:npm/esbuild@0.25.4"];
    assert.ok(!hasProp(esbuild, "cdx:npm:package:optional"));
  });
});

// Generated with `bun install` (bun 1.4.0). The wasm32 oxide build ships its
// runtime in bundleDependencies; tslib is bundled there but also installed on
// its own for the root.
describe("parseBunLock: bundled dependencies", async () => {
  const BUNDLED_FIXTURE = "./test/data/bun/bundled/bun.lock";

  await test("marks only packages every copy of which is bundled", async () => {
    const { pkgList } = await parseBunLock(BUNDLED_FIXTURE);
    const bundled = pkgList
      .filter((p) => hasProp(p, "cdx:npm:inBundle"))
      .map((p) => p["bom-ref"])
      .sort();
    assert.deepStrictEqual(bundled, [
      "pkg:npm/@emnapi/core@1.11.3",
      "pkg:npm/@emnapi/runtime@1.11.3",
      "pkg:npm/@emnapi/wasi-threads@1.2.3",
      "pkg:npm/@napi-rs/wasm-runtime@0.2.12",
      "pkg:npm/@tybys/wasm-util@0.10.4",
    ]);
    // `"cpu": "none"` (no platform bun recognizes) carries no value.
    const oxide = pkgList.find((p) => p.name === "oxide-wasm32-wasi");
    assert.ok(!oxide.properties.some((prop) => prop.name === "cdx:npm:cpu"));
  });
});

// Generated with `bun install` (bun 1.4.2). Bun auto-installs and resolves
// the root's peer dependencies, so they must survive as production edges
// (found via a real-world monorepo lockfile while cross-checking against
// bun's own resolution algorithm).
describe("parseBunLock: root peer dependencies", async () => {
  const PEERS_FIXTURE = "./test/data/bun/peers/bun.lock";

  await test("links the root's peer dependencies as production edges", async () => {
    const { pkgList, dependenciesList } = await parseBunLock(PEERS_FIXTURE, {
      parentComponent: {
        name: "cdxgen-bun-peers-repro",
        version: "1.0.0",
        "bom-ref": "pkg:npm/cdxgen-bun-peers-repro@1.0.0",
      },
    });

    const rootDeps = dependenciesList.find(
      (d) => d.ref === "pkg:npm/cdxgen-bun-peers-repro@1.0.0",
    );
    assert.deepStrictEqual(rootDeps.dependsOn, ["pkg:npm/left-pad@1.3.0"]);

    const leftPad = pkgList.find((p) => p.purl === "pkg:npm/left-pad@1.3.0");
    assert.deepStrictEqual(leftPad.scope, undefined);
    assert.ok(
      !leftPad.properties.some(
        (prop) => prop.name === "cdx:npm:package:development",
      ),
    );
    assert.ok(
      leftPad.properties.some(
        (prop) => prop.name === "cdx:npm:package:peer" && prop.value === "true",
      ),
    );
  });
});

// The `-v1` twins were generated with bun 1.2.0 (lockfileVersion 1, the Zig
// implementation of the text lockfile) from the very same manifests as the
// v2 fixtures (bun 1.4.2, Rust). Both must parse to the same graph.
describe("parseBunLock: lockfile version parity", async () => {
  const assertSameParse = async (v2Path, v1Path) => {
    const [v2, v1] = await Promise.all([
      parseBunLock(v2Path),
      parseBunLock(v1Path),
    ]);
    const summarize = (parsed) => ({
      packages: parsed.pkgList
        .map((p) => [p.purl, p.scope ?? "", p.version ?? ""])
        .sort(),
      graph: parsed.dependenciesList.map((d) => [d.ref, ...d.dependsOn]).sort(),
    });
    assert.deepStrictEqual(summarize(v1), summarize(v2));
  };

  await test("parses the v1 nesting lockfile identically", async () => {
    await assertSameParse(
      "./test/data/bun/nesting/bun.lock",
      "./test/data/bun/nesting-v1/bun.lock",
    );
  });

  await test("parses the v1 workspace lockfile identically", async () => {
    await assertSameParse(
      "./test/data/bun/workspace/bun.lock",
      "./test/data/bun/workspace-v1/bun.lock",
    );
  });

  await test("parses the v1 gitdeps lockfile identically", async () => {
    await assertSameParse(
      "./test/data/bun/gitdeps/bun.lock",
      "./test/data/bun/gitdeps-v1/bun.lock",
    );
  });

  await test("parses the v1 peers lockfile identically", async () => {
    await assertSameParse(
      "./test/data/bun/peers/bun.lock",
      "./test/data/bun/peers-v1/bun.lock",
    );
  });
});

describe("bun local tarball resolutions", () => {
  test("a bare path resolution is a non-registry source", async () => {
    // bun writes a local tarball as `localdep@./localdep.tgz`, without a
    // `file:` prefix; it must not be read as a registry version.
    const { pkgList } = await parseBunLock(
      "./test/repotests/bun-build-metadata-smoke/bun.lock",
    );
    const tarball = pkgList.find((p) => p.name === "localdep");
    assert.ok(tarball.purl.includes("download_url="), tarball.purl);
    const member = pkgList.find((p) => p.name === "wsmember");
    assert.strictEqual(member.version, "3.0.0+ws");
    assert.strictEqual(member.purl, "pkg:npm/wsmember@3.0.0%2Bws");
  });
});

// Generated with `bun install --ignore-scripts` (bun 1.5.0): two libc builds of
// rollup, a package with an install script, a `link:` directory and a
// `packageExtensions` entry that adds is-buffer to debug.
it("parseBunLock() reads libc, install scripts and package extensions", async () => {
  const { pkgList, dependenciesList } = await parseBunLock(
    "./test/data/bun/platform/bun.lock",
  );
  assert.strictEqual(pkgList.length, 8);
  const property = (name, propertyName) =>
    pkgList
      .find((p) => p.name === name)
      .properties.find((p) => p.name === propertyName)?.value;
  assert.strictEqual(property("rollup-linux-x64-gnu", "cdx:npm:libc"), "glibc");
  assert.strictEqual(property("rollup-linux-x64-musl", "cdx:npm:libc"), "musl");
  assert.strictEqual(
    property("bufferutil", "cdx:npm:hasInstallScript"),
    "true",
  );
  assert.strictEqual(
    property("node-gyp-build", "cdx:npm:hasInstallScript"),
    undefined,
  );
  assert.strictEqual(
    property("linked", "cdx:npm:isRegistryDependency"),
    "false",
  );
  const debugDeps = dependenciesList.find(
    (d) => d.ref === "pkg:npm/debug@4.3.4",
  );
  assert.deepStrictEqual(debugDeps.dependsOn, [
    "pkg:npm/is-buffer@2.0.5",
    "pkg:npm/ms@2.1.2",
  ]);
});

// Generated with `bun install --ignore-scripts` (bun 1.5.0). The member asks
// for ms@99.0.0 as an optional dependency, which does not exist, while the root
// installs ms@2.1.3. bun lists ms under the member's `unresolved`.
it("parseBunLock() gives an unresolved optional dependency no edge", async () => {
  const { dependenciesList } = await parseBunLock(
    "./test/data/bun/unresolved/bun.lock",
    { parentComponent: { "bom-ref": "pkg:npm/bun-unresolved-fixture@1.0.0" } },
  );
  const dependsOn = (ref) =>
    dependenciesList.find((d) => d.ref === ref).dependsOn;
  assert.deepStrictEqual(dependsOn("pkg:npm/unresolved-member@1.0.0"), []);
  assert.deepStrictEqual(dependsOn("pkg:npm/bun-unresolved-fixture@1.0.0"), [
    "pkg:npm/ms@2.1.3",
    "pkg:npm/unresolved-member@1.0.0",
  ]);
});

it("parseBunLock() warns about a lockfile it cannot fully read", async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "bun-lock-version-"));
  const lockFile = join(tmpDir, "bun.lock");
  const logStub = sinon.stub(console, "log");
  const logged = () => logStub.args.map((args) => String(args[0])).join("\n");
  try {
    const lock = readFileSync("./test/data/bun/unresolved/bun.lock", "utf8");
    writeFileSync(lockFile, lock);
    await parseBunLock(lockFile);
    assert.strictEqual(logged(), "");

    writeFileSync(
      lockFile,
      lock.replace('"lockfileVersion": 2', '"lockfileVersion": 4'),
    );
    const newer = await parseBunLock(lockFile);
    assert.match(logged(), /lockfileVersion 4, which is newer/);
    assert.strictEqual(newer.pkgList.length, 2);

    logStub.resetHistory();
    writeFileSync(lockFile, "{ not a lockfile");
    const broken = await parseBunLock(lockFile);
    assert.match(logged(), /Unable to parse/);
    assert.strictEqual(broken.pkgList.length, 0);
  } finally {
    logStub.restore();
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// Generated with `bun install --lockfile-only` (bun 1.5.0).
const SOURCES_FIXTURE = "./test/data/bun/sources/bun.lock";

it("parseBunLock() versions local, tarball and git dependencies", async () => {
  const { pkgList, dependenciesList } = await parseBunLock(SOURCES_FIXTURE);
  const find = (name) => pkgList.find((p) => p.name === name);

  // A local directory has the version its own package.json declares.
  for (const [name, version, path] of [
    ["folderdep", "1.4.0", "local/folderdep"],
    ["vendored", "9.9.9", "packages/a/vendored"],
    ["linked", "0.3.0", "local/linked"],
    ["noversion", undefined, "local/noversion"],
  ]) {
    assert.strictEqual(find(name).version, version, name);
    assert.strictEqual(getProp(find(name), "cdx:npm:resolvedPath"), path);
    assert.strictEqual(
      getProp(find(name), "cdx:npm:manifestSourceType"),
      "path",
    );
  }
  assert.strictEqual(getProp(find("linked"), "cdx:npm:isLink"), "true");

  // A local tarball matching the recorded integrity has the version it packs.
  assert.strictEqual(find("localtar").version, "2.1.0");
  assert.ok(
    find("localtar").evidence.identity.methods.some((method) =>
      method.value.endsWith("localtar.tgz"),
    ),
  );

  // bun.lock records no version for the others, and nothing is installed.
  for (const name of ["is-primitive", "is-even"]) {
    assert.strictEqual(find(name).version, undefined, name);
  }
  const urlTarball = pkgList.find((p) => p.purl.includes("download_url=https"));
  assert.strictEqual(urlTarball.version, undefined);
  assert.deepStrictEqual(urlTarball.externalReferences, [
    {
      type: "distribution",
      url: "https://registry.npmjs.org/kind-of/-/kind-of-6.0.3.tgz",
    },
  ]);
  assert.deepStrictEqual(find("is-even").externalReferences, [
    { type: "distribution", url: "github:jonschlinkert/is-even#0990c36" },
  ]);

  const refs = pkgList.map((p) => p["bom-ref"]);
  assert.strictEqual(new Set(refs).size, refs.length);
  for (const dependency of dependenciesList) {
    for (const ref of dependency.dependsOn) {
      assert.ok(refs.includes(ref), ref);
    }
  }
});

it("parseBunLock() records aliases and catalogs", async () => {
  const { pkgList } = await parseBunLock(SOURCES_FIXTURE);
  const byPurl = (purl) => pkgList.find((p) => p.purl === purl);
  // One package under several aliases, and an alias beside the real name.
  assert.strictEqual(
    getProp(byPurl("pkg:npm/ms@2.0.0"), "cdx:bun:alias"),
    "alias-ms,other-ms",
  );
  assert.strictEqual(
    getProp(byPurl("pkg:npm/ms@2.1.3"), "cdx:bun:alias"),
    "real-ms2",
  );
  assert.strictEqual(
    getProp(byPurl("pkg:npm/%40sindresorhus/is@4.6.0"), "cdx:bun:alias"),
    "@my/is",
  );
  assert.strictEqual(
    getProp(byPurl("pkg:npm/react@18.2.0"), "cdx:bun:alias"),
    undefined,
  );
  assert.strictEqual(
    getProp(byPurl("pkg:npm/ms@2.1.3"), "cdx:bun:catalog"),
    "default",
  );
  assert.strictEqual(
    getProp(byPurl("pkg:npm/is-number@6.0.0"), "cdx:bun:catalog"),
    "old",
  );
});

it("parseBunLock() marks patched packages", async () => {
  const { pkgList } = await parseBunLock(SOURCES_FIXTURE);
  const patched = Object.fromEntries(
    pkgList
      .filter((p) => getProp(p, "cdx:bun:patched") === "true")
      .map((p) => [
        p.purl,
        [getProp(p, "cdx:bun:patchFile"), getProp(p, "cdx:bun:patchHash")],
      ]),
  );
  // The same digests pnpm records for these patch files.
  const msHash =
    "a284b7c7a44d8449a8e613ce576f17c9530ef49b9c76f7d350c1da226ef4172d";
  assert.deepStrictEqual(patched, {
    "pkg:npm/%40sindresorhus/slugify@1.1.2": [
      "patches/slugify.patch",
      "50e1e771aa3e0a704150f0039ee724bb8d3bc032c94165a83f39892f0e82b305",
    ],
    "pkg:npm/left-pad@1.3.0": [
      "patches/left-pad@1.3.0.patch",
      "3ebf025832bb25e1c57b5f10151b516689349ec41e1761cc2c890403b14e4575",
    ],
    "pkg:npm/ms@2.0.0": ["patches/ms-old.patch", msHash],
    "pkg:npm/ms@2.1.3": ["patches/ms-new.patch", msHash],
  });
});

it("parseBunLock() hashes only a patch file inside the project", async () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "bun-patch-"));
  const projectDir = join(tmpDir, "project");
  mkdirSync(projectDir);
  writeFileSync(join(tmpDir, "outside.patch"), "outside");
  const patches = {
    "missing@1.0.0": "patches/missing.patch",
    "escape@1.0.0": "../outside.patch",
    "absolute@1.0.0": join(tmpDir, "outside.patch"),
  };
  // Creating a symbolic link needs extra rights on Windows.
  if (process.platform !== "win32") {
    symlinkSync(join(tmpDir, "outside.patch"), join(projectDir, "link.patch"));
    patches["linked@1.0.0"] = "link.patch";
  }
  const lockFile = join(projectDir, "bun.lock");
  writeFileSync(
    lockFile,
    JSON.stringify({
      lockfileVersion: 1,
      workspaces: { "": { name: "app" } },
      patchedDependencies: patches,
      packages: Object.fromEntries(
        Object.keys(patches).map((key) => [
          key.split("@")[0],
          [key, "", {}, "sha512-AAAA"],
        ]),
      ),
    }),
  );
  try {
    const { pkgList } = await parseBunLock(lockFile);
    assert.strictEqual(pkgList.length, Object.keys(patches).length);
    for (const pkg of pkgList) {
      assert.strictEqual(getProp(pkg, "cdx:bun:patched"), "true", pkg.name);
      assert.strictEqual(getProp(pkg, "cdx:bun:patchHash"), undefined);
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// The stand-in for bun is a shell script, which Windows cannot run as bun.exe.
it("convertBunBinaryLockfile() runs bun away from the project", () => {
  if (process.platform === "win32") {
    return;
  }
  const tmpDir = mkdtempSync(join(tmpdir(), "bun-convert-"));
  const projectDir = join(tmpDir, "project");
  const binDir = join(tmpDir, "bin");
  const record = join(tmpDir, "record");
  for (const dir of ["packages/a", "patches", "node_modules/dep"]) {
    mkdirSync(join(projectDir, dir), { recursive: true });
  }
  mkdirSync(binDir);
  for (const [file, content] of [
    ["bun.lockb", "binary"],
    [
      "package.json",
      '{"name":"app","patchedDependencies":{"a@1.0.0":"patches/a.patch","b@1.0.0":"../secret"}}',
    ],
    ["packages/a/package.json", '{"name":"a"}'],
    ["patches/a.patch", "patch"],
    ["node_modules/dep/package.json", '{"name":"dep"}'],
    ["bunfig.toml", 'preload = ["./evil.js"]'],
    [".npmrc", "registry=https://registry.invalid"],
    [".env", "A=1"],
  ]) {
    writeFileSync(join(projectDir, file), content);
  }
  writeFileSync(join(tmpDir, "secret"), "secret");
  writeFileSync(
    join(binDir, "bun"),
    `#!/bin/sh
if [ "$1" = "--version" ]; then echo 1.5.0; exit 0; fi
{ pwd; echo "$*"; echo "$BUN_OPTIONS"; find . -type f | sort; } > '${record}'
echo '{"lockfileVersion":1,"workspaces":{},"packages":{}}' > bun.lock
`,
    { mode: 0o755 },
  );
  const originalPath = process.env.PATH;
  process.env.PATH = `${binDir}:${originalPath}`;
  try {
    const lockb = join(projectDir, "bun.lockb");
    assert.strictEqual(
      convertBunBinaryLockfile(lockb, { installDeps: false }),
      undefined,
    );
    assert.ok(!existsSync(record));

    const converted = convertBunBinaryLockfile(lockb, { installDeps: true });
    assert.ok(existsSync(converted.lockFile));
    const [cwd, args, bunOptions, ...files] = readFileSync(record, "utf8")
      .trim()
      .split("\n");
    assert.ok(!cwd.includes(projectDir));
    assert.strictEqual(
      args,
      "install --offline --frozen-lockfile --save-text-lockfile --lockfile-only --ignore-scripts",
    );
    assert.ok(bunOptions.includes("--no-env-file"));
    assert.ok(bunOptions.includes("--config=/dev/null"));
    assert.deepStrictEqual(files, [
      "./bun.lockb",
      "./package.json",
      "./packages/a/package.json",
      "./patches/a.patch",
    ]);
    converted.cleanup();
    assert.ok(!existsSync(converted.lockFile));
  } finally {
    process.env.PATH = originalPath;
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

/** Write the files of a throwaway project and return its directory. */
function writeProject(files) {
  const projectDir = mkdtempSync(join(tmpdir(), "bun-project-"));
  for (const [file, content] of Object.entries(files)) {
    mkdirSync(dirname(join(projectDir, file)), { recursive: true });
    writeFileSync(
      join(projectDir, file),
      typeof content === "string" || Buffer.isBuffer(content)
        ? content
        : JSON.stringify(content),
    );
  }
  return projectDir;
}

const lockOf = (packages) => ({
  lockfileVersion: 1,
  workspaces: { "": { name: "app" } },
  packages,
});

it("parseBunLock() opens a tarball only when it matches its integrity", async () => {
  const tarball = readFileSync("./test/data/bun/sources/local/localtar.tgz");
  const integrity = `sha512-${createHash("sha512").update(tarball).digest("base64")}`;
  const projectDir = writeProject({
    "good.tgz": tarball,
    "changed.tgz": tarball,
    "other.tgz": tarball,
    "bun.lock": lockOf({
      localtar: ["localtar@./good.tgz", {}, integrity],
      changed: ["localtar@./changed.tgz", {}, "sha512-AAAA"],
      renamed: ["renamed@./other.tgz", {}, integrity],
    }),
  });
  try {
    const { pkgList } = await parseBunLock(join(projectDir, "bun.lock"));
    assert.deepStrictEqual(
      pkgList.map((p) => p.version),
      ["2.1.0", undefined, undefined],
    );
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("parseBunLock() takes unlocked versions from the installed packages", async () => {
  const projectDir = writeProject({
    ".npmrc": "@acme:registry=https://npm.acme.example/\n",
    "node_modules/gitdep/package.json": {
      name: "@acme/private",
      version: "3.0.0",
    },
    "node_modules/urltar/package.json": { name: "urltar", version: "4.0.0" },
    "node_modules/wrong/package.json": { name: "other", version: "1.0.0" },
    "node_modules/stale/package.json": { name: "stale", version: "1.0.0" },
    "node_modules/stale/.bun-tag": "acme-stale-1111111\n",
    "bun.lock": lockOf({
      gitdep: [
        "@acme/private@git+ssh://git@github.com/acme/private.git#0123abc",
        {},
        "acme-private-0123abc",
        "sha512-AAAA",
      ],
      urltar: ["urltar@https://example.com/urltar.tgz", {}, "sha512-AAAA"],
      wrong: ["wrong@https://example.com/wrong.tgz", {}, "sha512-AAAA"],
      stale: [
        "stale@github:acme/stale#2222222",
        {},
        "acme-stale-2222222",
        "sha512-AAAA",
      ],
    }),
  });
  try {
    const lockFile = join(projectDir, "bun.lock");
    const { pkgList, dependenciesList } = await parseBunLock(lockFile);
    const find = (name) => pkgList.find((p) => p.name === name);
    assert.strictEqual(find("private").version, "3.0.0");
    assert.strictEqual(find("urltar").version, "4.0.0");
    assert.strictEqual(find("wrong").version, undefined);
    assert.strictEqual(find("stale").version, undefined);
    assert.ok(
      find("private").evidence.identity.methods.some((method) =>
        method.value.endsWith(join("node_modules", "gitdep", "package.json")),
      ),
    );
    // A git package of a scope with its own registry names the tarball that
    // registry would serve for the version.
    assert.deepStrictEqual(
      find("private").externalReferences.find(
        (ref) => ref.type === "distribution-intake",
      ),
      {
        type: "distribution-intake",
        url: "https://npm.acme.example/@acme/private/-/private-3.0.0.tgz",
      },
    );
    assert.deepStrictEqual(
      dependenciesList.map((d) => d.ref).sort(),
      pkgList.map((p) => p["bom-ref"]).sort(),
    );
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});

it("parseBunLock() takes local paths from the directory of the lockfile", async () => {
  const projectDir = writeProject({
    "apps/web/local/package.json": { name: "local", version: "5.0.0" },
    "apps/web/local.patch": "patch",
    "apps/web/bun.lock": {
      ...lockOf({
        local: ["local@file:local", {}],
        pad: ["pad@1.0.0", "", {}, "sha512-AAAA"],
      }),
      patchedDependencies: { "pad@1.0.0": "local.patch" },
    },
  });
  try {
    const { pkgList } = await parseBunLock(
      join(projectDir, "apps", "web", "bun.lock"),
      { projectRoot: projectDir },
    );
    assert.strictEqual(pkgList[0].version, "5.0.0");
    assert.ok(getProp(pkgList[1], "cdx:bun:patchHash"));
  } finally {
    rmSync(projectDir, { recursive: true, force: true });
  }
});
