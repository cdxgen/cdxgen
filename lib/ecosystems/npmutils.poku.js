import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";

import { assert, describe, it } from "poku";

import {
  buildNpmGitDistributionIntakeRefs,
  buildNpmGitPurlQualifiers,
  buildNpmRegistryTarballUrl,
  buildPnpmGitPkgRefs,
  cleanNpmVersion,
  collectNpmManifestSources,
  findMatchingNpmWorkspace,
  hydrateNpmNodePackage,
  indexModuleNames,
  indexNpmWorkspacesByName,
  isNpmOptionalDependency,
  isPkgTypeOnlyImport,
  normalizeNpmRegistryUrl,
  normalizeNpmScopeGroup,
  reconcileNpmRuntimeCopies,
  resolveNpmLicense,
  resolveNpmRegistryUrlForGitPackage,
  setNpmCleanedVersionProperty,
} from "./npmutils.js";

describe("npmutils tests", () => {
  it("normalizeNpmRegistryUrl removes trailing slash from valid registry url", () => {
    assert.strictEqual(
      normalizeNpmRegistryUrl("https://registry.npmjs.org/"),
      "https://registry.npmjs.org",
    );
    assert.strictEqual(
      normalizeNpmRegistryUrl("https://registry.npmjs.org"),
      "https://registry.npmjs.org",
    );
    assert.strictEqual(
      normalizeNpmRegistryUrl("  https://registry.npmjs.org/  "),
      "https://registry.npmjs.org",
    );
    assert.strictEqual(
      // biome-ignore lint/suspicious/noTemplateCurlyInString: literal token pattern
      normalizeNpmRegistryUrl("https://registry.npmjs.org/${NPM_TOKEN}"),
      undefined,
    );
    assert.strictEqual(normalizeNpmRegistryUrl(""), undefined);
  });

  it("normalizeNpmScopeGroup strips @ from group name", () => {
    assert.strictEqual(normalizeNpmScopeGroup("@my-scope"), "my-scope");
    assert.strictEqual(normalizeNpmScopeGroup("my-scope"), "my-scope");
    assert.strictEqual(normalizeNpmScopeGroup(""), "");
    assert.strictEqual(normalizeNpmScopeGroup(null), "");
  });

  // Discussion 4070: usage evidence must not promote an optional dependency.
  it("isNpmOptionalDependency reads the optional property only", () => {
    assert.strictEqual(
      isNpmOptionalDependency({
        properties: [{ name: "cdx:npm:package:optional", value: "true" }],
      }),
      true,
    );
    assert.strictEqual(
      isNpmOptionalDependency({
        properties: [{ name: "cdx:npm:package:optional", value: "false" }],
      }),
      false,
    );
    assert.strictEqual(
      isNpmOptionalDependency({
        properties: [{ name: "cdx:npm:package:development", value: "true" }],
      }),
      false,
    );
    assert.strictEqual(isNpmOptionalDependency({}), false);
    assert.strictEqual(isNpmOptionalDependency(undefined), false);
  });

  it("resolveNpmRegistryUrlForGitPackage resolves registry urls", () => {
    const config = {
      registry: "https://default.registry.com/",
      "@my-scope:registry": "https://scoped.registry.com/",
    };
    assert.strictEqual(
      resolveNpmRegistryUrlForGitPackage("@my-scope", config),
      "https://scoped.registry.com",
    );
    assert.strictEqual(
      resolveNpmRegistryUrlForGitPackage("other-scope", config),
      "https://default.registry.com",
    );
    assert.strictEqual(
      resolveNpmRegistryUrlForGitPackage(null, config),
      "https://default.registry.com",
    );
  });

  it("buildNpmGitPurlQualifiers constructs correct purl qualifiers", () => {
    const config = {
      registry: "https://default.registry.com/",
      "@my-scope:registry": "https://scoped.registry.com/",
    };
    const qualifiers = buildNpmGitPurlQualifiers(
      "git+ssh://git@github.com/my-scope/my-project.git#commit-sha",
      "@my-scope",
      config,
    );
    assert.strictEqual(
      qualifiers.vcs_url,
      "git+ssh://git@github.com/my-scope/my-project.git#commit-sha",
    );
    assert.strictEqual(
      qualifiers.repository_url,
      "https://scoped.registry.com",
    );
  });

  it("buildNpmRegistryTarballUrl appends path segments correctly", () => {
    assert.strictEqual(
      buildNpmRegistryTarballUrl(
        "https://registry.npmjs.org",
        null,
        "asap",
        "2.0.5",
      ),
      "https://registry.npmjs.org/asap/-/asap-2.0.5.tgz",
    );
    assert.strictEqual(
      buildNpmRegistryTarballUrl(
        "https://registry.npmjs.org",
        "@group",
        "my_project",
        "1.0.6",
      ),
      "https://registry.npmjs.org/@group/my_project/-/my_project-1.0.6.tgz",
    );
  });

  it("buildNpmGitDistributionIntakeRefs builds distribution intake list", () => {
    const config = {
      "@my-scope:registry": "https://scoped.registry.com/",
    };
    const refs = buildNpmGitDistributionIntakeRefs(
      "@my-scope",
      "my-project",
      "1.0.6",
      config,
    );
    assert.strictEqual(refs.length, 1);
    assert.strictEqual(refs[0].type, "distribution-intake");
    assert.strictEqual(
      refs[0].url,
      "https://scoped.registry.com/@my-scope/my-project/-/my-project-1.0.6.tgz",
    );
  });
});

describe("cleanNpmVersion()", () => {
  it("drops semver build metadata as npm publish does", () => {
    assert.strictEqual(cleanNpmVersion("1.0.0+major"), "1.0.0");
    assert.strictEqual(cleanNpmVersion("1.0.0-rc.1+build.5"), "1.0.0-rc.1");
  });

  it("normalises the forms npm pkg fix rewrites before publishing", () => {
    assert.strictEqual(cleanNpmVersion("v1.2.3"), "1.2.3");
    assert.strictEqual(cleanNpmVersion("=1.2.3"), "1.2.3");
    assert.strictEqual(cleanNpmVersion(" 1.2.3 "), "1.2.3");
    // Loose-only forms are accepted by the `npm pkg fix` step and then
    // written in strict form.
    assert.strictEqual(cleanNpmVersion("1.2.3-beta.01"), "1.2.3-beta.1");
    assert.strictEqual(cleanNpmVersion("01.2.3"), "1.2.3");
  });

  it("keeps a version that is already clean", () => {
    assert.strictEqual(cleanNpmVersion("1.2.3"), "1.2.3");
    assert.strictEqual(cleanNpmVersion("1.2.3-alpha.1"), "1.2.3-alpha.1");
  });

  it("returns null for anything npm would reject as a version", () => {
    for (const version of [
      "1.2",
      "latest",
      "file:../local",
      "github:user/repo#abc",
      "",
      undefined,
      null,
    ]) {
      assert.strictEqual(cleanNpmVersion(version), null, String(version));
    }
  });
});

describe("setNpmCleanedVersionProperty()", () => {
  const cleanedValues = (component) =>
    (component.properties || [])
      .filter((p) => p.name === "cdx:npm:cleanedVersion")
      .map((p) => p.value);

  it("records the published form next to the recorded version", () => {
    const component = setNpmCleanedVersionProperty({
      name: "app",
      version: "1.0.0+build.5",
      purl: "pkg:npm/app@1.0.0%2Bbuild.5",
    });
    assert.deepStrictEqual(cleanedValues(component), ["1.0.0"]);
    // The recorded identity is left alone.
    assert.strictEqual(component.version, "1.0.0+build.5");
    assert.strictEqual(component.purl, "pkg:npm/app@1.0.0%2Bbuild.5");
  });

  it("leaves a clean or non-semver version without the property", () => {
    for (const version of ["1.0.0", "file:../local", undefined]) {
      const component = setNpmCleanedVersionProperty({
        name: "app",
        version,
        purl: "pkg:npm/app",
        properties: [{ name: "cdx:npm:isLink", value: "true" }],
      });
      assert.deepStrictEqual(cleanedValues(component), [], String(version));
      assert.strictEqual(component.properties.length, 1);
    }
  });

  it("only annotates npm components", () => {
    const component = setNpmCleanedVersionProperty({
      name: "wasi",
      version: "0.11.0+wasi-snapshot-preview1",
      purl: "pkg:cargo/wasi@0.11.0%2Bwasi-snapshot-preview1",
    });
    assert.strictEqual(component.properties, undefined);
    assert.strictEqual(setNpmCleanedVersionProperty(undefined), undefined);
  });

  it("replaces a stale value and never duplicates the property", () => {
    const component = {
      name: "app",
      version: "2.0.0+local",
      purl: "pkg:npm/app@2.0.0%2Blocal",
      properties: [
        { name: "cdx:npm:cleanedVersion", value: "1.0.0" },
        { name: "cdx:npm:cleanedVersion", value: "1.0.0" },
      ],
    };
    setNpmCleanedVersionProperty(component);
    setNpmCleanedVersionProperty(component);
    assert.deepStrictEqual(cleanedValues(component), ["2.0.0"]);
    component.version = "2.0.0";
    component.purl = "pkg:npm/app@2.0.0";
    setNpmCleanedVersionProperty(component);
    assert.deepStrictEqual(cleanedValues(component), []);
  });
});

describe("collectNpmManifestSources()", () => {
  it("ignores the workspace edges arborist synthesizes", () => {
    const sources = collectNpmManifestSources({
      edgesIn: [
        {
          type: "workspace",
          workspace: true,
          spec: "file:/home/user/project/packages/member",
        },
        { type: "prod", workspace: false, spec: "*" },
        { type: "prod", workspace: false, spec: "file:./localdep.tgz" },
      ],
    });
    assert.deepStrictEqual(sources, [
      { type: "path", value: "file:./localdep.tgz" },
    ]);
  });
  it("leaves credentials out of git and URL specs", () => {
    const sources = collectNpmManifestSources({
      edgesIn: [
        {
          type: "prod",
          spec: "git+https://ci-bot:Vb8nexusQz41mX@git.example.com/acme/a.git#v1.0.0",
        },
        {
          type: "prod",
          spec: "https://npm.example.com/b-1.0.0.tgz?token=Ht5portalLw93cN",
        },
      ],
    });
    assert.deepStrictEqual(sources, [
      { type: "git", value: "git+https://git.example.com/acme/a.git#v1.0.0" },
      { type: "url", value: "https://npm.example.com/b-1.0.0.tgz" },
    ]);
    assert.deepStrictEqual(
      buildNpmGitPurlQualifiers(
        "git+https://ci-bot:Vb8nexusQz41mX@git.example.com/acme/a.git#abc123",
        "@acme",
        { "@acme:registry": "https://deploy:Ht5portalLw93cN@npm.example.com/" },
      ),
      {
        vcs_url: "git+https://git.example.com/acme/a.git#abc123",
        repository_url: "https://npm.example.com",
      },
    );
  });

  it("bounds the length of a recorded source", () => {
    // An override gives its one spec to the edges of every package it matches
    const overrideSpec = `git+https://h.example/${"z".repeat(100000)}`;
    const gitSpec = "git+https://h.example/org/repo.git#v1.0.0";
    const sources = collectNpmManifestSources({
      edgesIn: [
        { type: "prod", spec: overrideSpec },
        { type: "prod", spec: `${overrideSpec}y` },
        { type: "prod", spec: gitSpec },
      ],
    });
    assert.deepStrictEqual(sources, [
      { type: "git", value: overrideSpec.slice(0, 2048) },
      { type: "git", value: gitSpec },
    ]);
  });
});

describe("findMatchingNpmWorkspace()", () => {
  it("matches the whole package name, whether the ref is escaped or decoded", () => {
    const workspaces = [
      "pkg:npm/wsmember@3.0.0%2Bws",
      "pkg:npm/%40acme/tools@0.9.0",
      "pkg:npm/ws@0.1.0",
    ];
    assert.strictEqual(
      findMatchingNpmWorkspace(workspaces, "ws"),
      "pkg:npm/ws@0.1.0",
    );
    assert.strictEqual(
      findMatchingNpmWorkspace(workspaces, "wsmember"),
      "pkg:npm/wsmember@3.0.0%2Bws",
    );
    assert.strictEqual(
      findMatchingNpmWorkspace(
        ["pkg:npm/@acme/tools@0.9.0+exp"],
        "@acme/tools",
      ),
      "pkg:npm/@acme/tools@0.9.0+exp",
    );
    assert.strictEqual(findMatchingNpmWorkspace(workspaces, "w"), undefined);
    assert.strictEqual(
      findMatchingNpmWorkspace(workspaces, "@acme/tool"),
      undefined,
    );
  });
});

describe("indexNpmWorkspacesByName()", () => {
  it("indexes the first member of each name, escaped or decoded", () => {
    const index = indexNpmWorkspacesByName([
      "pkg:npm/wsmember@3.0.0%2Bws",
      "pkg:npm/%40acme/tools@0.9.0",
      "pkg:npm/ws@0.1.0",
      "pkg:npm/ws@0.2.0",
      "pkg:pypi/ws@1.0.0",
      "not a purl",
    ]);
    assert.strictEqual(index.get("ws"), "pkg:npm/ws@0.1.0");
    assert.strictEqual(index.get("wsmember"), "pkg:npm/wsmember@3.0.0%2Bws");
    assert.strictEqual(index.get("@acme/tools"), "pkg:npm/%40acme/tools@0.9.0");
    assert.strictEqual(index.get("w"), undefined);
    assert.strictEqual(index.size, 3);
    assert.strictEqual(indexNpmWorkspacesByName(undefined).size, 0);
  });
});

describe("indexModuleNames()", () => {
  const allImports = {
    "lodash/fp": true,
    "lodash-es": true,
    "lodash.merge": true,
    lodash: true,
    lodash0: true,
    "@scope/lodash": true,
    "lodash/get": true,
  };
  const findModuleNames = indexModuleNames(allImports);

  it("lists a package and the modules below it in the order of the map", () => {
    assert.deepStrictEqual(findModuleNames("lodash/", "lodash"), [
      "lodash/fp",
      "lodash",
      "lodash/get",
    ]);
    assert.deepStrictEqual(findModuleNames("lodash-es/"), []);
    assert.deepStrictEqual(findModuleNames("zod/", "zod"), []);
    assert.deepStrictEqual(indexModuleNames({})("lodash/", "lodash"), []);
    assert.deepStrictEqual(indexModuleNames(undefined)("lodash"), []);
  });

  it("lists every key that starts with the prefix", () => {
    assert.deepStrictEqual(
      findModuleNames("lodash"),
      Object.keys(allImports).filter((name) => name !== "@scope/lodash"),
    );
    assert.deepStrictEqual(
      findModuleNames("lodash", "lodash"),
      findModuleNames("lodash"),
    );
    assert.deepStrictEqual(findModuleNames(""), Object.keys(allImports));
  });

  it("does not take inherited properties for keys", () => {
    assert.deepStrictEqual(findModuleNames("constructor/", "constructor"), []);
  });
});

describe("isPkgTypeOnlyImport()", () => {
  const typeOnly = new Set([{ isTypeOnly: true }]);
  const runtime = new Set([{ isTypeOnly: false }]);

  it("looks at the package and at the modules below it", () => {
    const allImports = {
      "is-odd": typeOnly,
      "is-odd-runtime": runtime,
      "is-even": typeOnly,
      "is-even/lib": runtime,
      "@scope/types/deep": typeOnly,
      "untyped-py-module": true,
    };
    assert.strictEqual(isPkgTypeOnlyImport(allImports, "", "is-odd"), true);
    assert.strictEqual(isPkgTypeOnlyImport(allImports, "", "is-even"), false);
    assert.strictEqual(isPkgTypeOnlyImport(allImports, "scope", "types"), true);
    assert.strictEqual(
      isPkgTypeOnlyImport(allImports, "@scope", "types"),
      true,
    );
    assert.strictEqual(isPkgTypeOnlyImport(allImports, "", "left-pad"), false);
    assert.strictEqual(
      isPkgTypeOnlyImport(allImports, "", "untyped-py-module"),
      false,
    );
    assert.strictEqual(isPkgTypeOnlyImport(undefined, "", "is-odd"), false);
    assert.strictEqual(
      isPkgTypeOnlyImport(
        allImports,
        "",
        "is-even",
        indexModuleNames(allImports),
      ),
      false,
    );
  });
});

describe("buildPnpmGitPkgRefs prototype safety", () => {
  it("ignores git lock entries named __proto__ and keeps unknown lookups undefined", () => {
    const packages = {
      "lodash@git+https://github.com/lodash/lodash.git#abc123": {
        resolution: {
          type: "git",
          repo: "https://github.com/lodash/lodash.git",
          commit: "abc123",
        },
        version: "4.17.21",
      },
      "__proto__@git+https://evil.example/backdoor.git#deadbeef": {
        resolution: {
          type: "git",
          repo: "https://evil.example/backdoor.git",
          commit: "deadbeef",
        },
        version: "66.6.0",
      },
    };
    const refs = buildPnpmGitPkgRefs(packages, {});
    assert.ok(refs["lodash@git+https://github.com/lodash/lodash.git#abc123"]);
    // biome-ignore lint/suspicious/noProto: asserting the crafted key stays unregistered
    assert.strictEqual(refs["__proto__"], undefined);
    // Unrelated package names must not inherit anything: the poisoned-lookup
    // hazard from a crafted lock file is gone.
    assert.strictEqual(refs["react"], undefined);
    assert.strictEqual(refs["some-unrelated-pkg"], undefined);
    assert.strictEqual(Object.getPrototypeOf(refs), null);
  });

  it("resolveNpmLicense returns modern license values untouched", () => {
    assert.strictEqual(resolveNpmLicense({ license: "MIT" }), "MIT");
    assert.deepStrictEqual(
      resolveNpmLicense({
        license: { type: "MIT", url: "https://example.com" },
      }),
      { type: "MIT", url: "https://example.com" },
    );
    // The modern field wins over the legacy one.
    assert.strictEqual(
      resolveNpmLicense({ license: "ISC", licenses: [{ type: "MIT" }] }),
      "ISC",
    );
    // An empty, blank or null license is no declaration at all and defers to
    // `licenses`.
    for (const license of ["", "  ", null]) {
      assert.strictEqual(resolveNpmLicense({ license }), undefined);
      assert.strictEqual(
        resolveNpmLicense({ license, licenses: ["MIT"] }),
        "MIT",
        JSON.stringify(license),
      );
    }
  });

  it("resolveNpmLicense resolves the legacy licenses array format", () => {
    // Issue 4466: fuzzy 0.1.3 still publishes `licenses` instead of `license`.
    // The real manifest is committed under test/data/package-json/legacy-licenses.
    assert.deepStrictEqual(
      resolveNpmLicense({
        licenses: [
          {
            type: "MIT",
            url: "https://github.com/mattyork/fuzzy/blob/master/LICENSE-MIT",
          },
        ],
      }),
      {
        type: "MIT",
        url: "https://github.com/mattyork/fuzzy/blob/master/LICENSE-MIT",
      },
    );
    // One entry is returned as it is, whether alone or in an array.
    assert.deepStrictEqual(resolveNpmLicense({ licenses: ["MIT"] }), "MIT");
    assert.deepStrictEqual(resolveNpmLicense({ licenses: "MIT" }), "MIT");
    assert.deepStrictEqual(resolveNpmLicense({ licenses: { type: "MIT" } }), {
      type: "MIT",
    });
    // npm documents several entries as a choice between them: the example in
    // its package.json docs is today's `(MIT OR Apache-2.0)`.
    assert.strictEqual(
      resolveNpmLicense({
        licenses: [
          {
            type: "MIT",
            url: "https://www.opensource.org/licenses/mit-license.php",
          },
          {
            type: "Apache-2.0",
            url: "https://opensource.org/licenses/apache2.0.php",
          },
        ],
      }),
      "MIT OR Apache-2.0",
    );
    assert.strictEqual(
      resolveNpmLicense({ licenses: ["MIT", { type: "BSD-2-Clause" }, "MIT"] }),
      "MIT OR BSD-2-Clause",
    );
    // Without SPDX identifiers there is no expression to write; the entries
    // stay a list of named licenses.
    assert.deepStrictEqual(
      resolveNpmLicense({ licenses: [{ type: "MIT" }, { type: "GPL" }] }),
      [{ type: "MIT" }, { type: "GPL" }],
    );
  });

  it("resolveNpmLicense ignores malformed legacy licenses data", () => {
    assert.strictEqual(
      resolveNpmLicense({ licenses: [{ url: "no-type" }, "", null, {}] }),
      undefined,
    );
    // The valid entries of a partly malformed array still count.
    assert.strictEqual(
      resolveNpmLicense({ licenses: [{ url: "no-type" }, "MIT"] }),
      "MIT",
    );
    assert.strictEqual(resolveNpmLicense({ licenses: [] }), undefined);
    assert.strictEqual(resolveNpmLicense({ licenses: 42 }), undefined);
    assert.strictEqual(
      resolveNpmLicense({ name: "no-license-field" }),
      undefined,
    );
    assert.strictEqual(resolveNpmLicense(undefined), undefined);
    assert.strictEqual(resolveNpmLicense("MIT"), undefined);
  });
});

describe("hydrateNpmNodePackage()", () => {
  it("reads no installed package.json that links out of the project", () => {
    const work = mkdtempSync(join(tmpdir(), "cdxgen-npm-hydrate-"));
    try {
      const root = join(work, "repo");
      mkdirSync(join(root, "node_modules", "inside"), { recursive: true });
      mkdirSync(join(work, "outside"));
      writeFileSync(
        join(work, "outside", "package.json"),
        JSON.stringify({ name: "linked", description: "outside text" }),
      );
      writeFileSync(
        join(root, "node_modules", "inside", "package.json"),
        JSON.stringify({ name: "inside", description: "inside text" }),
      );
      symlinkSync(
        join(work, "outside"),
        join(root, "node_modules", "linked"),
        process.platform === "win32" ? "junction" : "dir",
      );
      const nodeFor = (name) => ({
        path: join(root, "node_modules", name),
        root: { path: root },
        package: { name },
      });
      assert.strictEqual(
        hydrateNpmNodePackage(nodeFor("inside"), { deep: true }, root)
          .nodePackage.description,
        "inside text",
      );
      const linked = hydrateNpmNodePackage(nodeFor("linked"), { deep: true });
      assert.strictEqual(linked.nodePackage.description, undefined);
      assert.strictEqual(linked.diskPkg, undefined);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});

describe("reconcileNpmRuntimeCopies()", () => {
  const DEVELOPMENT = "cdx:npm:package:development";
  const OPTIONAL = "cdx:npm:package:optional";
  const PEER = "cdx:npm:package:peer";
  const copy = (scope, ...flags) => ({
    purl: "pkg:npm/ms@2.0.0",
    scope,
    properties: [
      { name: "internal:SrcFile", value: "package-lock.json" },
      ...flags.map((name) => ({ name, value: "true" })),
    ],
  });
  const dev = () => copy("optional", DEVELOPMENT);
  const flagsOf = (pkg) =>
    pkg.properties.map(({ name }) => name).filter((n) => n.startsWith("cdx:"));
  const reconciled = (...copies) => {
    reconcileNpmRuntimeCopies(copies);
    return copies.map((pkg) => [pkg.scope, flagsOf(pkg)]);
  };

  it("clears the development copy whether it comes first or last", () => {
    const runtime = [undefined, []];
    assert.deepStrictEqual(reconciled(dev(), copy()), [runtime, runtime]);
    assert.deepStrictEqual(reconciled(copy(), dev()), [runtime, runtime]);
  });

  it("clears every non-runtime copy of three", () => {
    const runtime = [undefined, []];
    assert.deepStrictEqual(
      reconciled(dev(), copy("optional", OPTIONAL), copy()),
      [runtime, runtime, runtime],
    );
  });

  it("gives the required scope of a runtime copy to the others", () => {
    assert.deepStrictEqual(reconciled(dev(), copy(), copy("required")), [
      ["required", []],
      [undefined, []],
      ["required", []],
    ]);
  });

  it("leaves copies alone when none is used at runtime", () => {
    assert.deepStrictEqual(reconciled(dev(), dev()), [
      ["optional", [DEVELOPMENT]],
      ["optional", [DEVELOPMENT]],
    ]);
    assert.deepStrictEqual(
      reconciled(dev(), copy("optional", OPTIONAL), copy("excluded")),
      [
        ["optional", [DEVELOPMENT]],
        ["optional", [OPTIONAL]],
        ["excluded", []],
      ],
    );
  });

  it("keeps the peer property only when every copy has it", () => {
    assert.deepStrictEqual(reconciled(copy(undefined, PEER), dev()), [
      [undefined, []],
      [undefined, []],
    ]);
    assert.deepStrictEqual(
      reconciled(copy(undefined, PEER), copy("optional", PEER, DEVELOPMENT)),
      [
        [undefined, [PEER]],
        [undefined, [PEER]],
      ],
    );
  });

  it("keeps the optional property when every copy has it", () => {
    // pnpm can mark a package optional and leave it without a scope.
    assert.deepStrictEqual(
      reconciled(copy(undefined, OPTIONAL), copy("optional", OPTIONAL)),
      [
        [undefined, [OPTIONAL]],
        [undefined, [OPTIONAL]],
      ],
    );
  });

  it("leaves a package with one copy, and other versions, alone", () => {
    const single = copy(undefined, OPTIONAL);
    const other = { ...dev(), purl: "pkg:npm/ms@2.1.3" };
    reconcileNpmRuntimeCopies([single, other]);
    assert.deepStrictEqual(flagsOf(single), [OPTIONAL]);
    assert.strictEqual(other.scope, "optional");
  });

  it("matches purls without regard to case and needs no properties", () => {
    const upper = { purl: "pkg:npm/JSONStream@1.3.5", scope: "optional" };
    const lower = { purl: "pkg:npm/jsonstream@1.3.5", scope: "required" };
    reconcileNpmRuntimeCopies([upper, lower, {}]);
    assert.strictEqual(upper.scope, "required");
    assert.ok(!("properties" in lower));
  });

  it("takes a missing scope for runtime use only on a lockfile component", () => {
    const from = (srcFile) => ({
      purl: "pkg:npm/ms@2.0.0",
      properties: [{ name: "internal:SrcFile", value: srcFile }],
    });
    for (const [srcFile, expected] of [
      ["/app/pnpm-lock.yaml", undefined],
      ["C:\\app\\yarn.lock", undefined],
      ["app.asar#/bun.lock", undefined],
      ["bun.lockb", undefined],
      ["/app/npm-shrinkwrap.json", undefined],
      ["/app/deno.lock", "optional"],
      ["/app/dist/ms.min.js", "optional"],
      ["/app/node_modules/ms/package.json", "optional"],
      ["/app/my-yarn.lock", "optional"],
    ]) {
      const pkg = dev();
      reconcileNpmRuntimeCopies([pkg, from(srcFile)]);
      assert.strictEqual(pkg.scope, expected, srcFile);
    }
    const resolvedByBun = from("/app/package.json");
    resolvedByBun.properties.push({
      name: "cdx:bun:resolvedAtScan",
      value: "true",
    });
    const pkg = dev();
    reconcileNpmRuntimeCopies([pkg, resolvedByBun]);
    assert.strictEqual(pkg.scope, undefined);
  });

  it("does not take an imported development package for a runtime one", () => {
    assert.deepStrictEqual(reconciled(copy("required", DEVELOPMENT), dev()), [
      ["required", [DEVELOPMENT]],
      ["optional", [DEVELOPMENT]],
    ]);
  });

  it("clears the excluded scope of a type-only import, and of nothing else", () => {
    const typeOnly = () => copy("excluded", "cdx:npm:package:type-only");
    assert.deepStrictEqual(reconciled(typeOnly(), copy()), [
      [undefined, []],
      [undefined, []],
    ]);
    assert.deepStrictEqual(reconciled(copy("excluded"), copy()), [
      ["excluded", []],
      [undefined, []],
    ]);
  });

  it("leaves other ecosystems alone", () => {
    const optional = { purl: "pkg:pypi/six@1.0.0", scope: "optional" };
    const required = { purl: "pkg:pypi/six@1.0.0", scope: "required" };
    reconcileNpmRuntimeCopies([optional, required]);
    assert.strictEqual(optional.scope, "optional");
  });

  it("does not change a property list that is shared", () => {
    const shared = dev().properties;
    const pkg = { purl: "pkg:npm/ms@2.0.0", properties: shared };
    reconcileNpmRuntimeCopies([pkg, copy()]);
    assert.strictEqual(shared.length, 2);
    assert.strictEqual(pkg.properties.length, 1);
  });
});
