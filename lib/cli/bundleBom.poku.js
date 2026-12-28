import { spawnSync } from "node:child_process";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { afterEach, assert, beforeEach, describe, it } from "poku";

import { postProcess } from "../stages/postgen/postgen.js";
import { validateBom } from "../validator/bomValidator.js";
import { createBom } from "./index.js";

const FIXTURES = fileURLToPath(
  new URL("../../test/fixtures/bundler/", import.meta.url),
);
const CDXGEN = fileURLToPath(new URL("../../bin/cdxgen.js", import.meta.url));
let dir;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "cdxgen-bundle-bom-"));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

/** The larger sample, with the metadata in the folder it is deployed from. */
function sample(manager, metadata) {
  cpSync(join(FIXTURES, manager, "source"), join(dir, "source"), {
    recursive: true,
  });
  cpSync(join(FIXTURES, manager, "deploy"), join(dir, "deploy"), {
    recursive: true,
  });
  cpSync(
    join(FIXTURES, manager, metadata),
    join(dir, "deploy", "bundle", "metadata.json"),
  );
}

async function scan(more = {}) {
  const options = {
    projectType: ["js"],
    featureFlags: ["bundler-metadata"],
    multiProject: true,
    installDeps: false,
    specVersion: 1.7,
    ...more,
  };
  const data = await createBom(dir, options);
  if (!data.bomJson) {
    return data;
  }
  return (await postProcess(data, options, dir)).bomJson;
}

async function assertNoBom() {
  const result = await scan();
  assert.ok(result.exportFailure);
  assert.strictEqual(result.bomJson, undefined);
}

const values = (properties, name) =>
  (properties || [])
    .filter((property) => property.name === name)
    .map((property) => property.value);

/** Each component as `ref scope roles`, and each edge as `from > to`. */
function summary(bom) {
  const short = (ref) => ref.replace("pkg:npm/", "");
  return {
    components: bom.components
      .map(
        (component) =>
          `${short(component["bom-ref"])} ${component.scope} ${values(component.properties, "cdx:bundler:role").join("+")}`,
      )
      .sort(),
    edges: bom.dependencies
      .flatMap((entry) =>
        (entry.dependsOn || []).map(
          (target) => `${short(entry.ref)} > ${short(target)}`,
        ),
      )
      .sort(),
  };
}

const SAMPLE = {
  components: [
    "@rich/lib@1.0.0 required bundled",
    "@sindresorhus/is@7.0.1 required bundled",
    "debug@4.3.7 required bundled",
    "fsevents@2.3.3 optional external",
    "is-buffer@2.0.5 excluded unreferenced",
    "is-even@1.0.0 required bundled",
    "is-number@6.0.0 required external",
    "is-odd@0.1.2 required bundled",
    "is-odd@2.0.0 required bundled",
    "is-odd@3.0.1 required bundled",
    "kind-of@6.0.3 required bundled",
    "left-pad@1.3.0 excluded unreferenced",
    "lodash-es@4.17.21 required bundled",
    "ms@2.1.3 required bundled",
    "once@1.4.0 excluded unreferenced",
    "p-limit@6.2.0 required bundled",
    "semver@7.6.3 required external",
    "wrappy@1.0.2 excluded unreferenced",
    "yocto-queue@1.2.1 required bundled",
  ],
  edges: [
    "@rich/lib@1.0.0 > kind-of@6.0.3",
    "debug@4.3.7 > ms@2.1.3",
    "is-even@1.0.0 > is-odd@0.1.2",
    "is-odd@0.1.2 > is-number@6.0.0",
    "is-odd@2.0.0 > is-number@6.0.0",
    "is-odd@3.0.1 > is-number@6.0.0",
    "once@1.4.0 > wrappy@1.0.2",
    "p-limit@6.2.0 > yocto-queue@1.2.1",
    ...[
      "@rich/lib@1.0.0",
      "@sindresorhus/is@7.0.1",
      "debug@4.3.7",
      "fsevents@2.3.3",
      "is-even@1.0.0",
      "is-odd@2.0.0",
      "is-odd@3.0.1",
      "lodash-es@4.17.21",
      "ms@2.1.3",
      "p-limit@6.2.0",
      "semver@7.6.3",
    ].map((target) => `rich@1.0.0 > ${target}`),
  ].sort(),
};

await describe("bundler metadata", async () => {
  await it("links a bundled package to its external dependency (issue 5239)", async () => {
    cpSync(join(FIXTURES, "issue-5239"), dir, { recursive: true });
    for (const specVersion of [1.6, 1.7]) {
      const bom = await scan({ specVersion });
      assert.deepStrictEqual(summary(bom), {
        components: [
          "is-number@6.0.0 required external",
          "is-odd@3.0.1 required bundled",
        ],
        edges: [
          "is-odd@3.0.1 > is-number@6.0.0",
          "source@1.0.0 > is-odd@3.0.1",
        ],
      });
      for (const component of bom.components) {
        assert.strictEqual(component.hashes[0].alg, "SHA-512");
        assert.ok(component.evidence.occurrences.length);
      }
      const { properties } = bom.metadata;
      assert.deepStrictEqual(values(properties, "cdx:bundler:sourceLockfile"), [
        "source/package-lock.json",
      ]);
      assert.deepStrictEqual(
        values(properties, "cdx:bundler:runtimeLockfile"),
        ["layer/package-lock.json"],
      );
      assert.deepStrictEqual(values(properties, "cdx:bundler:gap"), []);
      assert.strictEqual(bom.compositions, undefined);
      assert.ok(validateBom(bom));
    }
  });

  for (const manager of ["npm", "pnpm"]) {
    for (const metadata of [
      "webpack-production.json",
      "webpack-development.json",
      "rspack-production.json",
      "esbuild.json",
    ]) {
      await it(`gives the same result for ${manager} and ${metadata}`, async () => {
        sample(manager, metadata);
        const bom = await scan();
        assert.deepStrictEqual(summary(bom), SAMPLE);
        assert.deepStrictEqual(bom.compositions, [
          { aggregate: "incomplete", assemblies: ["pkg:npm/rich@1.0.0"] },
        ]);
        assert.ok(
          values(bom.metadata.properties, "cdx:bundler:unresolved").includes(
            "not-in-runtime-lock",
          ),
        );
        // What no bundle loads names the lockfile that installs it
        const unreferenced = bom.components.find(
          (component) => component.name === "left-pad",
        );
        assert.match(
          unreferenced.evidence.occurrences[0].location,
          /^deploy\/(package-lock\.json|pnpm-lock\.yaml)$/,
        );
        assert.ok(validateBom(bom));
      });
    }
  }

  await it("leaves out optional and excluded packages with --required-only", async () => {
    sample("npm", "webpack-production.json");
    const bom = await scan({ requiredOnly: true });
    assert.deepStrictEqual(
      summary(bom).components,
      SAMPLE.components.filter((line) => line.includes(" required ")),
    );
  });

  await it("calls no package excluded when modules are hidden", async () => {
    sample("npm", "webpack-hidden-modules.json");
    const bom = await scan();
    const { components } = summary(bom);
    assert.ok(components.includes("semver@7.6.3 optional unreferenced"));
    assert.ok(!components.some((line) => line.includes(" excluded ")));
    assert.deepStrictEqual(values(bom.metadata.properties, "cdx:bundler:gap"), [
      "hidden-modules:28",
    ]);
  });

  await it("lists only the loaded packages of a project without a deployment lockfile", async () => {
    cpSync(join(FIXTURES, "npm", "source"), dir, { recursive: true });
    mkdirSync(join(dir, "dist"));
    cpSync(join(FIXTURES, "npm", "esbuild.json"), join(dir, "dist", "m.json"));
    const { components } = summary(await scan());
    assert.ok(components.includes("semver@7.6.3 required external"));
    assert.ok(!components.some((line) => line.includes("date-fns")));
    assert.ok(!components.some((line) => line.includes("unreferenced")));
  });

  await it("finds the deployment lockfile from the output folder alone", async () => {
    sample("npm", "webpack-production.json");
    const metadata = join(dir, "deploy", "bundle", "metadata.json");
    const stats = JSON.parse(readFileSync(metadata, "utf8"));
    // No output file is named, and the metadata lies outside the folder
    stats.outputPath = "/build/deploy/bundle";
    for (const chunk of stats.chunks) {
      chunk.files = [];
    }
    rmSync(metadata);
    mkdirSync(join(dir, "reports"));
    writeFileSync(join(dir, "reports", "stats.json"), JSON.stringify(stats));
    const bom = await scan();
    assert.deepStrictEqual(
      values(bom.metadata.properties, "cdx:bundler:runtimeLockfile"),
      ["deploy/package-lock.json"],
    );
    assert.deepStrictEqual(summary(bom).components, SAMPLE.components);
  });

  await it("works with other project types and reads npm-shrinkwrap.json", async () => {
    cpSync(join(FIXTURES, "issue-5239"), dir, { recursive: true });
    renameSync(
      join(dir, "layer", "package-lock.json"),
      join(dir, "layer", "npm-shrinkwrap.json"),
    );
    writeFileSync(join(dir, "requirements.txt"), "six==1.16.0\n");
    const bom = await scan({ projectType: ["js", "python"] });
    const { components } = summary(bom);
    assert.ok(components.includes("is-odd@3.0.1 required bundled"));
    assert.ok(components.includes("is-number@6.0.0 required external"));
    assert.ok(components.some((line) => line.startsWith("pkg:pypi/six")));
    assert.deepStrictEqual(
      values(bom.metadata.properties, "cdx:bundler:runtimeLockfile"),
      ["layer/npm-shrinkwrap.json"],
    );
  });

  await it("scans as usual without metadata or without the flag", async () => {
    cpSync(join(FIXTURES, "issue-5239"), dir, { recursive: true });
    const unflagged = summary(await scan({ featureFlags: [] })).components;
    assert.ok(unflagged.some((line) => line.startsWith("yocto-queue@")));
    rmSync(join(dir, "layer", "stats.json"));
    assert.deepStrictEqual(summary(await scan()).components, unflagged);
  });

  await it("describes several projects, also when they have the same name and version", async () => {
    const root = dir;
    for (const manager of ["npm", "pnpm"]) {
      dir = join(root, manager);
      sample(manager, "esbuild.json");
    }
    dir = root;
    cpSync(join(FIXTURES, "issue-5239"), join(dir, "other"), {
      recursive: true,
    });
    const bom = await scan();
    assert.ok(validateBom(bom));
    const refs = bom.dependencies.map((entry) => entry.ref);
    assert.strictEqual(new Set(refs).size, refs.length);
    assert.strictEqual(bom.metadata.component.components.length, 2);
    assert.strictEqual(
      values(bom.metadata.properties, "cdx:bundler:sourceLockfile").length,
      3,
    );
  });

  await it("fails rather than give a BOM that does not match", async () => {
    cpSync(join(FIXTURES, "issue-5239"), dir, { recursive: true });
    const stats = join(dir, "layer", "stats.json");
    const content = JSON.parse(readFileSync(stats, "utf8"));
    writeFileSync(stats, JSON.stringify({ ...content, errorsCount: 1 }));
    await assertNoBom();
    writeFileSync(stats, JSON.stringify(content));
    rmSync(join(dir, "source", "package-lock.json"));
    await assertNoBom();
    rmSync(join(dir, "layer", "package-lock.json"));
    await assertNoBom();
  });

  await it("is a feature flag of the command, and gaps fail --fail-on-error", () => {
    sample("npm", "webpack-hidden-modules.json");
    const output = join(dir, "out", "bom.json");
    mkdirSync(dirname(output));
    const run = (...args) =>
      spawnSync(
        process.execPath,
        [
          CDXGEN,
          "-t",
          "js",
          "--no-install-deps",
          "--feature-flags=bundler-metadata",
          "-o",
          output,
          ...args,
          dir,
        ],
        { encoding: "utf8" },
      );
    const result = run();
    assert.strictEqual(result.status, 0, result.stderr);
    assert.strictEqual(run("--fail-on-error").status, 1);
  });
});
