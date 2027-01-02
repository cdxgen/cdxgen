import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { assert, describe, it } from "poku";

import {
  blintComponent,
  buildGoProgram,
  buildProgram,
  buildZip,
  readStandInProgram,
} from "../../test/helpers/bundledFixtures.js";
import {
  buildDepsJson,
  buildDotnetBundle,
} from "../../test/helpers/dotnetBundleFixture.js";
import { twoRustPrograms } from "../../test/helpers/rustFixtures.js";
import { ui } from "../core/ui.js";
import { inheritBundledScopes } from "../inventory/bundledComponents.js";
import { usageOccurrences } from "../inventory/evidenceUtils.js";
import {
  collectBundledComponents,
  coordinatesFromJarName,
  findBundledFiles,
} from "./npmBundled.js";

const roots = [];
process.on("exit", () => {
  for (const root of roots) {
    rmSync(root, { recursive: true, force: true });
  }
});

/** Write a tree of files. An object value stands for JSON. */
function project(files) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "cdxgen-bundled-")));
  roots.push(root);
  for (const [name, content] of Object.entries(files)) {
    const path = join(root, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      Buffer.isBuffer(content) || typeof content === "string"
        ? content
        : JSON.stringify(content),
    );
  }
  return root;
}

const npm = (name, version = "1.0.0", extra = {}) => ({
  type: "library",
  name,
  version,
  purl: `pkg:npm/${name}@${version}`,
  "bom-ref": `pkg:npm/${name}@${version}`,
  scope: "required",
  ...extra,
});
const manifest = (name, extra = {}) => ({ name, version: "1.0.0", ...extra });
const collect = (root, components, options = {}, projectDirs = [root]) =>
  collectBundledComponents(root, {
    projectDirs,
    components,
    readProgram: readStandInProgram,
    options,
  });
const purlsOf = ({ components }) =>
  components.map((component) => component.purl).sort();
const shippers = (component) =>
  component.properties
    .filter((property) => property.name === "cdx:npm:bundledIn")
    .map((property) => property.value);

await describe("collectBundledComponents()", async () => {
  await it("keeps two versions of a module apart and joins equal ones", async () => {
    const root = project({
      "node_modules/one/package.json": manifest("one"),
      "node_modules/one/bin/a": buildGoProgram("go1.25.11", "x.org/m@v1.0.0"),
      "node_modules/one/bin/b": buildGoProgram("go1.25.11", "x.org/m@v2.0.0"),
      "node_modules/two/package.json": manifest("two"),
      "node_modules/two/c.exe": buildGoProgram("go1.26.4", "x.org/m@v1.0.0"),
    });
    const result = await collect(root, [
      npm("one", "1.0.0", { scope: "optional" }),
      npm("two"),
    ]);
    assert.deepStrictEqual(purlsOf(result), [
      "pkg:golang/stdlib@1.25.11",
      "pkg:golang/stdlib@1.26.4",
      "pkg:golang/x.org/m@v1.0.0",
      "pkg:golang/x.org/m@v2.0.0",
    ]);
    const shared = result.components.find((c) => c.purl.endsWith("m@v1.0.0"));
    assert.deepStrictEqual(shippers(shared), [
      "pkg:npm/one@1.0.0",
      "pkg:npm/two@1.0.0",
    ]);
    assert.deepStrictEqual(shared.evidence.occurrences, [
      { location: "node_modules/one/bin/a" },
      { location: "node_modules/two/c.exe" },
    ]);
    assert.strictEqual(
      shared.evidence.identity[0].methods[0].technique,
      "binary-analysis",
    );
    // One of the packages is required, so the module is.
    assert.strictEqual(shared.scope, "required");
    assert.strictEqual(
      result.components.find((c) => c.purl.endsWith("m@v2.0.0")).scope,
      "optional",
    );
    assert.deepStrictEqual(
      result.dependencies.find((d) => d.ref === "pkg:npm/two@1.0.0").dependsOn,
      ["pkg:golang/stdlib@1.26.4", "pkg:golang/x.org/m@v1.0.0"],
    );
  });

  await it("keeps the edges between the crates of a Rust program", async () => {
    const root = project({
      "node_modules/one/package.json": manifest("one"),
      "node_modules/one/bin": buildGoProgram("go1.25.11", "x.org/m@v1.0.0"),
    });
    const { dependencies } = await collectBundledComponents(root, {
      projectDirs: [root],
      components: [npm("one")],
      readProgram: twoRustPrograms,
    });
    assert.deepStrictEqual(
      Object.fromEntries(
        dependencies.map(({ ref, dependsOn }) => [ref, dependsOn]),
      ),
      {
        "pkg:npm/one@1.0.0": [
          "library:fork:2.0.0",
          "pkg:cargo/gimli@0.32.3",
          "pkg:cargo/itoa@1.0.15",
          "pkg:cargo/memchr@2.7.6",
          "pkg:cargo/serde@1.0.228",
        ],
        "library:fork:2.0.0": ["pkg:cargo/memchr@2.7.6"],
        "pkg:cargo/gimli@0.32.3": [],
        "pkg:cargo/itoa@1.0.15": [],
        "pkg:cargo/memchr@2.7.6": [],
        "pkg:cargo/serde@1.0.228": [],
      },
    );
  });

  await it("marks a component the BOM already has instead of adding it", async () => {
    const root = project({
      "node_modules/one/package.json": manifest("one"),
      "node_modules/one/bin": buildGoProgram("go1.25.11", "x.org/m@v1.0.0"),
    });
    const existing = {
      name: "x.org/m",
      purl: "pkg:golang/x.org/m@v1.0.0",
      "bom-ref": "own-ref",
      properties: [{ name: "SrcFile", value: "go.mod" }],
    };
    const result = await collect(root, [npm("one"), existing]);
    assert.deepStrictEqual(purlsOf(result), ["pkg:golang/stdlib@1.25.11"]);
    assert.deepStrictEqual(shippers(existing), ["pkg:npm/one@1.0.0"]);
    assert.strictEqual(existing.properties[0].value, "go.mod");
    assert.ok(result.dependencies[0].dependsOn.includes("own-ref"));
  });

  await it("reports deps.json files and Java archives", async () => {
    const depsJson = (name) => ({
      runtimeTarget: { name: "t" },
      targets: { t: { [`${name}/1.0.0`]: { runtime: { "a.dll": {} } } } },
      libraries: {
        [`${name}/1.0.0`]: { type: "package" },
        "runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/10.0.2": {
          type: "runtimepack",
        },
      },
    });
    const pom = (artifact) =>
      `groupId=org.example\nartifactId=${artifact}\nversion=1.2.3\n`;
    const inner = buildZip({
      "META-INF/maven/org.example/inner/pom.properties": pom("inner"),
      "a.class": "x",
    });
    const root = project({
      "node_modules/one/package.json": manifest("one"),
      "node_modules/one/app.deps.json": depsJson("Loose"),
      "node_modules/one/lib/app-1.2.3.jar": buildZip({
        "META-INF/maven/org.example/app/pom.properties": pom("app"),
        "META-INF/maven/org.example/shaded/pom.properties": pom("shaded"),
        "BOOT-INF/lib/inner-1.2.3.jar": inner,
        "executable/launcher.jar": buildZip({
          "META-INF/maven/org.example/launcher/pom.properties": pom("launcher"),
        }),
        // Without a descriptor or a version, this name says nothing.
        "fixtures/sample.jar": buildZip({
          "META-INF/MANIFEST.MF": "Implementation-Version: 1.0\n",
          "a.class": "x",
        }),
      }),
      "node_modules/one/lib/org.msgpack.msgpack-core-0.9.10.jar": buildZip({
        "META-INF/MANIFEST.MF": "Implementation-Version: 0.9.10\n",
        "a.class": "x",
      }),
      "node_modules/one/lib/app-1.2.3-sources.jar": buildZip({
        "META-INF/maven/org.example/src/pom.properties": pom("src"),
      }),
      "node_modules/one/lib/broken.jar": "PK\u0005\u0006 not an archive",
    });
    const result = await collect(root, [npm("one")]);
    assert.deepStrictEqual(purlsOf(result), [
      "pkg:maven/org.example/app@1.2.3?type=jar",
      "pkg:maven/org.example/inner@1.2.3?type=jar",
      "pkg:maven/org.example/launcher@1.2.3?type=jar",
      "pkg:maven/org.example/shaded@1.2.3?type=jar",
      "pkg:maven/org.msgpack/msgpack-core@0.9.10?type=jar",
      "pkg:nuget/Loose@1.0.0",
      "pkg:nuget/Microsoft.NETCore.App.Runtime.linux-x64@10.0.2",
    ]);
    const shaded = result.components.find((c) => c.name === "shaded");
    assert.ok(
      shaded.properties.some(
        (p) => p.name === "cdx:maven:shadedInto" && p.value === "app-1.2.3.jar",
      ),
    );
  });

  await it("believes the programs of a package over its SBOM", async () => {
    const component = (type, name, version, extra = {}) => ({
      type: "library",
      name,
      version,
      purl: `pkg:${type}/${name}@${version}`,
      "bom-ref": `pkg:${type}/${name}@${version}`,
      ...extra,
    });
    const files = {
      "node_modules/one/package.json": manifest("one", {
        dependencies: { dep: "1" },
      }),
      "node_modules/one/sbom.cdx.json": {
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        components: [
          component("golang", "x.org/m", "v1.0.0", {
            licenses: [{ license: { id: "MIT", text: { content: "long" } } }],
          }),
          component("golang", "x.org/unused", "v9.0.0"),
          component("cargo", "serde", "1.0.200", {
            properties: [
              { name: "cdx:npm:bundledIn", value: "pkg:npm/forged@1.0.0" },
              { name: "internal:x", value: "y" },
            ],
            externalReferences: [
              { type: "website", url: "https://user:secret@example.com/x" },
            ],
          }),
          component("npm", "dep", "1.0.0"),
          component("npm", "other", "1.0.0"),
          { type: "file", name: "readme", version: "1" },
        ],
      },
      "node_modules/one/test/fixture.cdx.json": {
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        components: [component("cargo", "sample", "1.0.0")],
      },
    };
    const withoutProgram = await collect(project(files), [npm("one")]);
    assert.deepStrictEqual(purlsOf(withoutProgram), [
      "pkg:cargo/serde@1.0.200",
      "pkg:golang/x.org/m@v1.0.0",
      "pkg:golang/x.org/unused@v9.0.0",
    ]);
    const result = await collect(
      project({
        ...files,
        "node_modules/one/bin": buildGoProgram("go1.25.11", "x.org/m@v1.0.0"),
      }),
      [npm("one")],
    );
    assert.deepStrictEqual(purlsOf(result), [
      "pkg:cargo/serde@1.0.200",
      "pkg:golang/stdlib@1.25.11",
      "pkg:golang/x.org/m@v1.0.0",
    ]);
    const text = JSON.stringify(result);
    assert.ok(!text.includes("secret"));
    assert.ok(!text.includes("forged"));
    assert.ok(!text.includes("internal:"));
    const module = result.components.find((c) => c.name === "x.org/m");
    assert.deepStrictEqual(module.licenses, [{ license: { id: "MIT" } }]);
    assert.strictEqual(module.evidence.identity[0].confidence, 1);
    assert.strictEqual(module.evidence.occurrences.length, 2);
  });

  await it("reports nothing for packages the BOM leaves out", async () => {
    const root = project({
      "node_modules/one/package.json": manifest("one"),
      "node_modules/one/bin": buildGoProgram("go1.25.11"),
      "node_modules/one/node_modules/own/package.json": manifest("own"),
      "node_modules/one/node_modules/own/bin": buildGoProgram("go1.26.4"),
    });
    const nothing = await collect(root, [npm("elsewhere")]);
    assert.deepStrictEqual(nothing.components, []);
    assert.deepStrictEqual(nothing.dependencies, []);
    // A nested package that was installed there is not part of the outer one.
    assert.deepStrictEqual(purlsOf(await collect(root, [npm("one")])), [
      "pkg:golang/stdlib@1.25.11",
    ]);
    const declare = (fields) =>
      writeFileSync(
        join(root, "node_modules/one/package.json"),
        JSON.stringify(manifest("one", fields)),
      );
    for (const fields of [
      { bundledDependencies: [] },
      { bundledDependencies: ["other"] },
      { bundledDependencies: true },
      { bundledDependencies: "own" },
    ]) {
      declare(fields);
      assert.deepStrictEqual(purlsOf(await collect(root, [npm("one")])), [
        "pkg:golang/stdlib@1.25.11",
      ]);
    }
    declare({ bundleDependencies: true, dependencies: { own: "1" } });
    assert.strictEqual(
      (await collect(root, [npm("one")])).components.length,
      2,
    );
    declare({ bundledDependencies: ["own"] });
    const result = await collect(root, [npm("one")]);
    assert.deepStrictEqual(purlsOf(result), [
      "pkg:golang/stdlib@1.25.11",
      "pkg:golang/stdlib@1.26.4",
    ]);
    assert.deepStrictEqual(shippers(result.components[1]), [
      "pkg:npm/one@1.0.0",
    ]);
  });

  await it("honours the exclude option", async () => {
    const root = project({
      "node_modules/one/package.json": manifest("one"),
      "node_modules/one/bin/a": buildGoProgram("go1.25.11"),
      "node_modules/two/package.json": manifest("two"),
      "node_modules/two/bin/b": buildGoProgram("go1.26.4"),
    });
    assert.deepStrictEqual(
      purlsOf(
        await collect(root, [npm("one"), npm("two")], {
          exclude: ["**/two/**"],
        }),
      ),
      ["pkg:golang/stdlib@1.25.11"],
    );
  });

  await it("goes on after damaged files", async () => {
    const good = buildGoProgram("go1.25.11", "x.org/m@v1.0.0");
    const root = project({
      "node_modules/one/package.json": manifest("one"),
      "node_modules/one/a": good.subarray(0, 100),
      "node_modules/one/b.jar": good,
      "node_modules/one/c.cdx.json": "{",
      "node_modules/one/d.deps.json": "[1]",
      "node_modules/one/f": good,
    });
    assert.deepStrictEqual(purlsOf(await collect(root, [npm("one")])), [
      "pkg:golang/stdlib@1.25.11",
      "pkg:golang/x.org/m@v1.0.0",
    ]);
  });
});

await describe("collectBundledComponents() with single-file .NET programs", async () => {
  const bundle = (depsJson) =>
    buildDotnetBundle({
      format: "pe",
      files: { "App.dll": "MZ", "App.deps.json": depsJson },
    });
  const pack = "runtimepack.Microsoft.NETCore.App.Runtime.win-x64/8.0.27";
  const depsJson = buildDepsJson(
    { "Serilog/4.0.0": ["Serilog.dll"], [pack]: ["System.Runtime.dll"] },
    { [pack]: "runtimepack" },
  );
  const files = {
    "node_modules/one/package.json": manifest("one"),
    "node_modules/one/bin/tool.exe": bundle(depsJson),
  };
  // Without a reader for programs, as in a scan without `-t binary`
  const collectUnread = (root, extra = {}) =>
    collectBundledComponents(root, {
      projectDirs: [root],
      components: [npm("one")],
      ...extra,
    });

  await it("lists their packages without blint", async () => {
    const root = project(files);
    const result = await collectUnread(root);
    assert.deepStrictEqual(purlsOf(result), [
      "pkg:nuget/Microsoft.NETCore.App.Runtime.win-x64@8.0.27",
      "pkg:nuget/Serilog@4.0.0",
    ]);
    const serilog = result.components.find((c) => c.name === "Serilog");
    assert.deepStrictEqual(shippers(serilog), ["pkg:npm/one@1.0.0"]);
    assert.deepStrictEqual(serilog.evidence.occurrences, [
      { location: "node_modules/one/bin/tool.exe" },
    ]);
    const excluded = await collectUnread(root, {
      options: { exclude: ["**/bin/**"] },
    });
    assert.deepStrictEqual(excluded.components, []);
  });

  await it("counts what it reads and names what it cannot", async () => {
    const root = project({
      ...files,
      "node_modules/one/a.exe": bundle("{"),
    });
    const messages = [];
    const { debug } = ui.log;
    ui.log.debug = (message) => messages.push(message);
    try {
      await collectUnread(root);
    } finally {
      ui.log.debug = debug;
    }
    assert.deepStrictEqual(messages, [
      "The contents of node_modules/one/a.exe are not listed: deps.json is not valid JSON",
    ]);
    const { stoppedBy } = await collectUnread(root, { limits: { bytes: 100 } });
    assert.strictEqual(stoppedBy, "more than 100 bytes had to be read");
  });
});

await describe("collectBundledComponents() layouts", async () => {
  await it("reads the store of pnpm once, with links or without", async () => {
    const store = "node_modules/.pnpm/one@1.0.0/node_modules";
    const root = project({
      [`${store}/one/package.json`]: manifest("one"),
      [`${store}/one/bin`]: buildGoProgram("go1.25.11"),
      "node_modules/.pnpm/two@1.0.0/node_modules/@s/two/package.json":
        manifest("@s/two"),
      "node_modules/.pnpm/two@1.0.0/node_modules/@s/two/bin":
        buildGoProgram("go1.26.4"),
    });
    symlinkSync(
      join(root, store, "one"),
      join(root, "node_modules/one"),
      "junction",
    );
    const result = await collect(root, [
      npm("one"),
      npm("@s/two", "1.0.0", {
        purl: "pkg:npm/%40s/two@1.0.0",
        "bom-ref": "pkg:npm/@s/two@1.0.0",
      }),
    ]);
    assert.deepStrictEqual(
      result.components
        .flatMap((c) => c.evidence.occurrences.map((o) => o.location))
        .sort(),
      [
        "node_modules/.pnpm/one@1.0.0/node_modules/one/bin",
        "node_modules/.pnpm/two@1.0.0/node_modules/@s/two/bin",
      ],
    );
    assert.strictEqual(result.components.length, 2);
    assert.ok(
      result.components.some(
        (c) => shippers(c)[0] === "pkg:npm/%40s/two@1.0.0",
      ),
    );
  });

  await it("follows links to a virtual store with another name", async () => {
    const root = project({
      "store/one@1.0.0/node_modules/one/package.json": manifest("one"),
      "store/one@1.0.0/node_modules/one/bin": buildGoProgram("go1.25.11"),
      "node_modules/.modules.yaml": "x",
    });
    symlinkSync(
      join(root, "store/one@1.0.0/node_modules/one"),
      join(root, "node_modules/one"),
      "junction",
    );
    assert.deepStrictEqual(purlsOf(await collect(root, [npm("one")])), [
      "pkg:golang/stdlib@1.25.11",
    ]);
  });

  await it("reads the stores of Yarn", async () => {
    const root = project({
      "node_modules/.store/one-npm-1.0.0-abc/package/package.json":
        manifest("one"),
      "node_modules/.store/one-npm-1.0.0-abc/package/bin":
        buildGoProgram("go1.25.11"),
      ".yarn/unplugged/two-npm-1.0.0-abc/node_modules/two/package.json":
        manifest("two"),
      ".yarn/unplugged/two-npm-1.0.0-abc/node_modules/two/bin":
        buildGoProgram("go1.26.4"),
    });
    assert.deepStrictEqual(
      purlsOf(await collect(root, [npm("one"), npm("two")])),
      ["pkg:golang/stdlib@1.25.11", "pkg:golang/stdlib@1.26.4"],
    );
  });

  await it("follows no link out of the scanned directory", async () => {
    const outside = project({
      "node_modules/one/package.json": manifest("one"),
      "node_modules/one/bin": buildGoProgram("go1.25.11"),
    });
    const target = join(outside, "node_modules/one");
    const linked = project({ "node_modules/keep": "" });
    symlinkSync(target, join(linked, "node_modules/one"), "junction");
    assert.deepStrictEqual(findBundledFiles(linked, [linked]), []);
    assert.deepStrictEqual(purlsOf(await collect(linked, [npm("one")])), []);

    const whole = project({ keep: "" });
    symlinkSync(
      join(outside, "node_modules"),
      join(whole, "node_modules"),
      "junction",
    );
    assert.deepStrictEqual(findBundledFiles(whole, [whole]), []);
    assert.deepStrictEqual(purlsOf(await collect(whole, [npm("one")])), []);

    if (process.platform !== "win32") {
      const inner = project({
        "node_modules/one/package.json": manifest("one"),
      });
      symlinkSync(join(target, "bin"), join(inner, "node_modules/one/bin"));
      symlinkSync(inner, join(inner, "node_modules/one/loop"));
      assert.deepStrictEqual(purlsOf(await collect(inner, [npm("one")])), []);
    }
  });
});

await describe("collectBundledComponents() with hostile packages", async () => {
  const jarOf = (artifact) =>
    buildZip({
      "META-INF/maven/g/a/pom.properties": `groupId=org.example\nartifactId=${artifact}\nversion=1.0\n`,
      "a.class": "x",
    });

  await it("reads archives named like members of an object", async () => {
    const plain = buildZip({
      "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
      "a.class": "x",
    });
    // No group is known for any of them, and none may be read from a prototype.
    const names = ["__proto__", "constructor", "toString", "valueOf"];
    const root = project({
      "node_modules/one/package.json": manifest("one"),
      ...Object.fromEntries(
        names.map((name) => [`node_modules/one/${name}-1.0.jar`, plain]),
      ),
    });
    assert.deepStrictEqual(purlsOf(await collect(root, [npm("one")])), []);
  });

  await it("loses only what one file or one package breaks", async () => {
    const depsJson = {
      runtimeTarget: { name: "t" },
      targets: { t: { "A/1.0.0": { runtime: { "a.dll": {} } } } },
      // A number has no slash to split at, and null no type.
      libraries: { "A/1.0.0": { type: "package" }, "B/1": null },
    };
    const root = project({
      "node_modules/one/package.json": manifest("one"),
      "node_modules/one/a.deps.json": "null",
      "node_modules/one/b.deps.json": "{",
      "node_modules/one/c.deps.json": depsJson,
      "node_modules/two/package.json": manifest("two"),
      "node_modules/two/bin": buildGoProgram("go1.26.4"),
    });
    assert.deepStrictEqual(
      purlsOf(await collect(root, [npm("one"), npm("two")])),
      ["pkg:golang/stdlib@1.26.4", "pkg:nuget/A@1.0.0"],
    );
    // A failure outside the files, here in the exclude patterns, is one of the
    // package and does not reach the caller.
    const broken = Object.defineProperty(["x"], "0", {
      get() {
        throw new Error("broken");
      },
    });
    const { components } = await collect(root, [npm("one"), npm("two")], {
      exclude: broken,
    });
    assert.deepStrictEqual(components, []);
  });

  await it("names a file it could not read without its control characters", async () => {
    const root = project({ "node_modules/one/package.json": manifest("one") });
    const messages = [];
    const { debug } = ui.log;
    ui.log.debug = (message) => messages.push(message);
    try {
      // Windows allows no such file name, so there the parser error counts.
      const name =
        process.platform === "win32" ? "a" : "a\u001b[31m\u009b2J\nX";
      writeFileSync(
        join(root, `node_modules/one/${name}.deps.json`),
        "{\u001b",
      );
      await collect(root, [npm("one")]);
    } finally {
      ui.log.debug = debug;
    }
    assert.strictEqual(messages.length, 1);
    assert.match(messages[0], /node_modules\/one\/a.*\.deps\.json are not/);
    assert.doesNotMatch(messages[0], /\p{C}/u);
  });

  await it("reads a circle of links once and stays in the project", async () => {
    const root = project({
      "node_modules/one/package.json": manifest("one"),
      "node_modules/one/bin": buildGoProgram("go1.25.11"),
    });
    const outside = project({
      "node_modules/out/bin": buildGoProgram("go1.26.4"),
    });
    for (const store of [".pnpm", ".store", ".bun", ".deno"]) {
      for (let i = 0; i < 20; i++) {
        const dir = join(root, "node_modules", store, `l${i}`);
        mkdirSync(dir, { recursive: true });
        symlinkSync(
          join(root, "node_modules"),
          join(dir, "node_modules"),
          "junction",
        );
      }
      const dir = join(root, "node_modules", store, "out");
      mkdirSync(dir, { recursive: true });
      symlinkSync(
        join(outside, "node_modules"),
        join(dir, "node_modules"),
        "junction",
      );
      symlinkSync(
        join(outside, "node_modules/out"),
        join(dir, "package"),
        "junction",
      );
    }
    const unplugged = join(root, ".yarn/unplugged/out");
    mkdirSync(unplugged, { recursive: true });
    symlinkSync(
      join(outside, "node_modules"),
      join(unplugged, "node_modules"),
      "junction",
    );
    const budget = { left: 1000 };
    assert.deepStrictEqual(
      findBundledFiles(root, [root], budget).map(({ dir }) => dir),
      [join(root, "node_modules/one")],
    );
    // The project, its stores and their 84 directories.
    assert.ok(budget.left > 900);
  });

  await it("takes no package from above the scanned directory", async () => {
    const outer = project({
      "node_modules/app/packages/member/package.json": manifest("member"),
      "node_modules/app/node_modules/keep": "",
      "node_modules/next/package.json": manifest("next"),
      "node_modules/next/bin": buildGoProgram("go1.25.11"),
    });
    const root = join(outer, "node_modules/app");
    symlinkSync(
      join(root, "packages/member"),
      join(root, "node_modules/member"),
      "junction",
    );
    assert.deepStrictEqual(findBundledFiles(root, [root]), []);
  });

  await it("says when it stops at a bound", async () => {
    const root = project({
      "node_modules/one/package.json": manifest("one"),
      "node_modules/one/a/b/c/bin": buildGoProgram("go1.25.11"),
      "node_modules/two/package.json": manifest("two"),
      "node_modules/two/bin": buildGoProgram("go1.26.4"),
    });
    const components = [npm("one"), npm("two")];
    const collectWith = (limits) =>
      collectBundledComponents(root, {
        projectDirs: [root],
        components,
        readProgram: readStandInProgram,
        limits,
      });
    assert.strictEqual((await collectWith({})).stoppedBy, undefined);
    assert.match(
      (await collectWith({ directories: 3 })).stoppedBy,
      /more than 3 directories/,
    );
    assert.deepStrictEqual(
      findBundledFiles(root, [root], { left: 3 }).flatMap(({ files }) => files),
      [],
    );
    const stopped = await collectWith({ bytes: 100 });
    assert.match(stopped.stoppedBy, /more than 100 bytes/);
    assert.strictEqual(stopped.components.length, 1);
  });

  await it("charges what was unpacked and keeps a share per package", async () => {
    const good = jarOf("inner");
    const nested = (names, content) =>
      Object.fromEntries(
        names.map((name) => [`BOOT-INF/lib/${name}-1.0.jar`, content]),
      );
    const names = Array.from({ length: 20 }, (_, i) => `n${i}`);
    const root = project({
      "node_modules/one/package.json": manifest("one"),
      // Empty ones cost nothing, so the last one is still read.
      "node_modules/one/a.jar": buildZip({
        ...nested(names, ""),
        ...nested(["z"], jarOf("last")),
      }),
      "node_modules/one/b.jar": buildZip(
        nested(names, Buffer.alloc(good.length)),
      ),
      "node_modules/two/package.json": manifest("two"),
      "node_modules/two/good.jar": buildZip(nested(["inner"], good)),
    });
    const { components } = await collectBundledComponents(root, {
      projectDirs: [root],
      components: [npm("one"), npm("two")],
      // Less than the archives of the first package have together.
      limits: { nestedJarBytes: good.length * 12 },
    });
    assert.deepStrictEqual(purlsOf({ components }), [
      "pkg:maven/org.example/inner@1.0?type=jar",
      "pkg:maven/org.example/last@1.0?type=jar",
    ]);
  });
});

await describe("collectBundledComponents() details", async () => {
  const goDocument = (...purls) => ({
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    components: purls.map((purl) => blintComponent(purl)),
  });

  await it("keeps the document of a package with a program it cannot read", async () => {
    const files = {
      "node_modules/one/package.json": manifest("one"),
      "node_modules/one/a": buildGoProgram("go1.25.11", "x.org/m@v1.0.0"),
      "node_modules/one/sbom.cdx.json": goDocument(
        "pkg:golang/x.org/main@v3.0.0",
        "pkg:golang/x.org/M@v1.0.0",
        "pkg:golang/x.org/other@v1.0.0",
      ),
    };
    const loaded = blintComponent("pkg:file/libc.so.6@1");
    const known = [
      "pkg:golang/stdlib@1.25.11",
      "pkg:golang/x.org/m@v1.0.0",
      // blint does not tell the version of the main module.
      "pkg:golang/x.org/main@v3.0.0",
    ];
    // Either can be the Go program that has the other module.
    const packed = buildProgram([]);
    const packedForWindows = buildProgram([loaded], { binary_type: "PE" });
    const native = buildProgram([loaded]);
    for (const [program, more] of [
      [native, []],
      [packed, ["pkg:golang/x.org/other@v1.0.0"]],
      [packedForWindows, ["pkg:golang/x.org/other@v1.0.0"]],
      [packed.subarray(0, 8), ["pkg:golang/x.org/other@v1.0.0"]],
    ]) {
      const root = project({ ...files, "node_modules/one/b": program });
      assert.deepStrictEqual(purlsOf(await collect(root, [npm("one")])), [
        ...known,
        ...more,
      ]);
    }
  });

  await it("reads documents and archives without a reader for programs", async () => {
    const root = project({
      "node_modules/one/package.json": manifest("one"),
      "node_modules/one/a": buildGoProgram("go1.25.11", "x.org/m@v1.0.0"),
      "node_modules/one/sbom.cdx.json": goDocument("pkg:golang/x.org/n@v1.0.0"),
    });
    const result = await collectBundledComponents(root, {
      projectDirs: [root],
      components: [npm("one")],
    });
    assert.deepStrictEqual(purlsOf(result), ["pkg:golang/x.org/n@v1.0.0"]);
  });

  await it("hands over only files that start like a program", async () => {
    const root = project({
      "node_modules/one/package.json": manifest("one"),
      "node_modules/one/elf": buildProgram([]),
      "node_modules/one/macho": buildProgram([], { binary_type: "MachO" }),
      "node_modules/one/pe.dll": buildProgram([], { binary_type: "PE" }),
      "node_modules/one/fat": Buffer.from("cafebabe0000000200", "hex"),
      "node_modules/one/java": Buffer.from("cafebabe0000003400", "hex"),
      "node_modules/one/build/addon.o": buildProgram([]),
      "node_modules/one/elf.js": buildProgram([]),
      "node_modules/one/short": "MZ",
      "node_modules/one/text": "#!/bin/sh\n",
      "node_modules/unlisted/package.json": manifest("unlisted"),
      "node_modules/unlisted/elf": buildProgram([]),
    });
    const read = [];
    await collectBundledComponents(root, {
      projectDirs: [root],
      components: [npm("one")],
      readProgram: (file) => {
        read.push(file.slice(join(root, "node_modules/one").length + 1));
      },
    });
    assert.deepStrictEqual(read.sort(), ["elf", "fat", "macho", "pe.dll"]);
  });

  await it("tells a path with a comma from two paths", async () => {
    const root = project({
      "node_modules/one/package.json": manifest("one"),
      "node_modules/one/a,b/bin": buildGoProgram("go1.25.11"),
      "node_modules/one/c": buildGoProgram("go1.25.11"),
      "node_modules/one/d": buildGoProgram("go1.25.11"),
    });
    const [stdlib] = (await collect(root, [npm("one")])).components;
    assert.deepStrictEqual(
      stdlib.properties
        .filter(({ name }) => name.endsWith(":declaration"))
        .map(({ value }) => value),
      ["node_modules/one/c,node_modules/one/d", "node_modules/one/a,b/bin"],
    );
    assert.deepStrictEqual(usageOccurrences(stdlib), []);
  });
});

describe("coordinatesFromJarName()", () => {
  const coordinates = (name, manifestFields = {}) => {
    const found = coordinatesFromJarName(name, manifestFields);
    return found && `${found.group}:${found.name}:${found.version}`;
  };
  it("takes the group from the manifest where that states it", () => {
    assert.strictEqual(
      coordinates("com.google.guava.failureaccess-1.0.3.jar", {
        "Bundle-SymbolicName": "com.google.guava.failureaccess",
      }),
      "com.google.guava:failureaccess:1.0.3",
    );
    assert.strictEqual(
      coordinates("com.lihaoyi.geny_3-1.1.1.jar", {
        "Implementation-Vendor-Id": "com.lihaoyi",
      }),
      "com.lihaoyi:geny_3:1.1.1",
    );
    assert.strictEqual(
      coordinates("org.a.b.c-1.0.jar", { "Implementation-Vendor": "org.a" }),
      "org.a:b.c:1.0",
    );
  });
  it("does not guess a group from a plain artifact name", () => {
    assert.strictEqual(coordinates("guava-33.0.0.jar"), undefined);
    assert.strictEqual(coordinates("foo.bar-1.0.jar"), undefined);
    assert.strictEqual(coordinates("a.b.c.jar"), undefined);
  });
});

describe("inheritBundledScopes()", () => {
  it("makes a component required with the package that ships it", () => {
    const bundled = (purl) => ({
      purl: `pkg:golang/x.org/${purl}@v1.0.0`,
      scope: "optional",
      properties: [
        { name: "cdx:npm:bundledIn", value: `pkg:npm/${purl}@1.0.0` },
      ],
    });
    const components = [
      npm("a"),
      npm("b", "1.0.0", { scope: "optional" }),
      bundled("a"),
      bundled("b"),
    ];
    inheritBundledScopes(components);
    assert.deepStrictEqual(
      components.slice(2).map((component) => component.scope),
      ["required", "optional"],
    );
  });
});
