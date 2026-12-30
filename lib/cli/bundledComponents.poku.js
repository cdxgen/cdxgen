import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import {
  buildGoProgram,
  readStandInProgram,
} from "../../test/helpers/bundledFixtures.js";
import {
  applyEvidenceBasedFilter,
  postProcess,
} from "../stages/postgen/postgen.js";
import { validatePurls } from "../validator/bomValidator.js";

// The reader of programs as jsBom.js gets it. The tests change what it does.
let readProgram = readStandInProgram;
let unread = new Map();
const { createNodejsBom } = await esmock("./jsBom.js", {
  "../managers/binary.js": {
    createProgramReader: () => ({
      read: (file) => readProgram(file),
      unread,
    }),
  },
});

const root = mkdtempSync(join(tmpdir(), "cdxgen-bundled-cli-"));
process.on("exit", () => rmSync(root, { recursive: true, force: true }));

function writeProject(name, { installed }) {
  const dir = join(root, name);
  const write = (path, content) => {
    mkdirSync(join(dir, path, ".."), { recursive: true });
    writeFileSync(join(dir, path), content);
  };
  const packages = {
    tool: { version: "1.0.0", go: "go1.25.11" },
    "@s/extra": { version: "2.0.0", go: "go1.26.4", optional: true },
  };
  const manifest = {
    name: "app",
    version: "1.0.0",
    dependencies: { tool: "1.0.0" },
    optionalDependencies: { "@s/extra": "2.0.0" },
  };
  write("package.json", JSON.stringify(manifest));
  write(
    "package-lock.json",
    JSON.stringify({
      name: "app",
      version: "1.0.0",
      lockfileVersion: 3,
      packages: {
        "": manifest,
        ...Object.fromEntries(
          Object.entries(packages).map(([name, { version, optional }]) => [
            `node_modules/${name}`,
            { version, ...(optional ? { optional } : {}) },
          ]),
        ),
      },
    }),
  );
  if (installed) {
    for (const [name, { version, go }] of Object.entries(packages)) {
      write(
        `node_modules/${name}/package.json`,
        JSON.stringify({ name, version }),
      );
      write(
        `node_modules/${name}/bin/program`,
        buildGoProgram(go, "golang.org/x/crypto@v0.39.0"),
      );
    }
  }
  return dir;
}

async function scan(dir, options = {}) {
  const all = {
    projectType: ["js", "binary"],
    installDeps: false,
    multiProject: false,
    specVersion: 1.7,
    noBabel: true,
    bundledComponents: true,
    ...options,
  };
  const data = await postProcess(await createNodejsBom(dir, all), all, dir);
  return data.bomJson;
}

const refsOf = (bomJson) =>
  bomJson.components
    .map((component) => component["bom-ref"])
    .filter((ref) => ref.startsWith("pkg:golang/"))
    .sort();

await describe("createNodejsBom() with programs in the installed packages", async () => {
  const installed = writeProject("installed", { installed: true });

  await it("adds what they were built from", async () => {
    const bomJson = await scan(installed);
    assert.deepStrictEqual(refsOf(bomJson), [
      "pkg:golang/golang.org/x/crypto@v0.39.0",
      "pkg:golang/stdlib@1.25.11",
      "pkg:golang/stdlib@1.26.4",
    ]);
    const crypto = bomJson.components.find((c) => c.purl.includes("x/crypto"));
    assert.deepStrictEqual(
      crypto.properties
        .filter((p) => p.name === "cdx:npm:bundledIn")
        .map((p) => p.value),
      ["pkg:npm/%40s/extra@2.0.0", "pkg:npm/tool@1.0.0"],
    );
    assert.deepStrictEqual(
      crypto.evidence.occurrences.map((o) => o.location).sort(),
      ["node_modules/@s/extra/bin/program", "node_modules/tool/bin/program"],
    );
    assert.deepStrictEqual(
      bomJson.dependencies.find((d) => d.ref === "pkg:npm/tool@1.0.0")
        .dependsOn,
      ["pkg:golang/golang.org/x/crypto@v0.39.0", "pkg:golang/stdlib@1.25.11"],
    );
    assert.ok(validatePurls(bomJson));
  });

  await it("follows the npm packages when only required ones are wanted", async () => {
    const bomJson = await scan(installed, { requiredOnly: true });
    assert.deepStrictEqual(refsOf(bomJson), [
      "pkg:golang/golang.org/x/crypto@v0.39.0",
      "pkg:golang/stdlib@1.25.11",
    ]);
  });

  await it("keeps what a package carries once its use is known", async () => {
    const options = { requiredOnly: true, evidence: true };
    const bomJson = await scan(installed, options);
    const extra = bomJson.components.find((c) => c.name === "extra");
    extra.evidence = {
      ...extra.evidence,
      occurrences: [{ location: "index.js", line: 1 }],
    };
    assert.deepStrictEqual(refsOf(applyEvidenceBasedFilter(bomJson, options)), [
      "pkg:golang/golang.org/x/crypto@v0.39.0",
      "pkg:golang/stdlib@1.25.11",
      "pkg:golang/stdlib@1.26.4",
    ]);
    // The files that hold a component say nothing about its use.
    const unused = applyEvidenceBasedFilter(
      await scan(installed, options),
      options,
    );
    assert.deepStrictEqual(refsOf(unused), [
      "pkg:golang/golang.org/x/crypto@v0.39.0",
      "pkg:golang/stdlib@1.25.11",
    ]);
  });

  await it("runs in a deep scan that was asked for, or when switched on", async () => {
    for (const [isListed, options] of [
      [false, {}],
      [true, { deep: true }],
      [true, { deep: true, deepRequested: true }],
      // A profile, --evidence, cbom or saasbom switched deep mode on.
      [false, { deep: true, deepRequested: false }],
      [true, { bundledComponents: true }],
      [true, { deep: false, deepRequested: false, bundledComponents: true }],
      [false, { deep: true, deepRequested: true, bundledComponents: false }],
    ]) {
      const bomJson = await scan(installed, {
        bundledComponents: undefined,
        ...options,
      });
      assert.strictEqual(
        refsOf(bomJson).length,
        isListed ? 3 : 0,
        JSON.stringify(options),
      );
      assert.strictEqual(
        bomJson.components.some((c) =>
          c.properties?.some((p) => p.name === "cdx:npm:bundledIn"),
        ),
        isListed,
      );
    }
  });

  await it("reads programs only for the project type binary", async () => {
    let reads = 0;
    readProgram = (file) => {
      reads += 1;
      return readStandInProgram(file);
    };
    try {
      for (const [projectType, isRead] of [
        [["js"], false],
        [undefined, false],
        [["universal"], false],
        [["js", "binary"], true],
        [["blint", "js"], true],
      ]) {
        reads = 0;
        const bomJson = await scan(installed, {
          projectType,
          deep: true,
          deepRequested: true,
        });
        assert.strictEqual(reads, isRead ? 2 : 0, `${projectType}`);
        assert.strictEqual(refsOf(bomJson).length, isRead ? 3 : 0);
      }
    } finally {
      readProgram = readStandInProgram;
    }
  });

  await it("keeps the npm packages when the collection fails", async () => {
    const options = {
      projectType: ["js", "binary"],
      installDeps: false,
      multiProject: false,
      specVersion: 1.7,
      noBabel: true,
      bundledComponents: true,
    };
    let failures = 0;
    Object.defineProperty(options, "exclude", {
      get() {
        if (new Error().stack.includes("collectBundledComponents")) {
          failures += 1;
          throw new Error("broken");
        }
        return undefined;
      },
    });
    const { bomJson } = await createNodejsBom(installed, options);
    assert.strictEqual(failures, 1);
    assert.ok(bomJson.components.some((c) => c.name === "tool"));
    assert.deepStrictEqual(refsOf(bomJson), []);
  });

  await it("says once that programs were not read and goes on", async () => {
    const messages = [];
    const { warn } = console;
    console.warn = (...args) => messages.push(args.join(" "));
    try {
      readProgram = () => undefined;
      unread = new Map([
        ["blint failed", 2],
        ["blint took too long", 1],
      ]);
      const { bomJson } = await createNodejsBom(installed, {
        projectType: ["js", "binary"],
        installDeps: false,
        multiProject: false,
        specVersion: 1.7,
        noBabel: true,
        bundledComponents: true,
      });
      assert.ok(bomJson.components.some((c) => c.name === "tool"));
      assert.deepStrictEqual(refsOf(bomJson), []);
    } finally {
      console.warn = warn;
      readProgram = readStandInProgram;
      unread = new Map();
    }
    const said = messages.filter((message) => message.includes("not read"));
    assert.strictEqual(said.length, 1, messages.join("\n"));
    assert.match(said[0], /3 programs/);
    assert.match(said[0], /blint failed \(2\), blint took too long \(1\)/);
  });

  await it("adds nothing without node_modules", async () => {
    const dir = writeProject("lockfile-only", { installed: false });
    const bomJson = await scan(dir);
    assert.deepStrictEqual(refsOf(bomJson), []);
    const { components, dependencies } = await scan(dir, {
      bundledComponents: false,
    });
    assert.deepStrictEqual(bomJson.components, components);
    assert.deepStrictEqual(bomJson.dependencies, dependencies);
  });
});

await describe("postProcess() with a Go project beside the npm packages", async () => {
  const bundled = (name, purl, extra = {}) => ({
    type: "library",
    name,
    version: "1.25.3",
    purl,
    "bom-ref": purl,
    scope: "optional",
    properties: [
      { name: "cdx:npm:bundledIn", value: "pkg:npm/tool@1.0.0" },
      {
        name: "cdx:evidence:occurrences:declaration",
        value: "node_modules/tool/bin",
      },
    ],
    evidence: { occurrences: [{ location: "node_modules/tool/bin" }] },
    ...extra,
  });
  const processed = async (components, dependencies = [], options = {}) =>
    (
      await postProcess(
        {
          bomJson: {
            bomFormat: "CycloneDX",
            specVersion: "1.7",
            metadata: {},
            components,
            dependencies,
          },
        },
        { specVersion: 1.7, ...options },
        root,
      )
    ).bomJson;

  await it("lists the standard library once and keeps the edges", async () => {
    for (const requiredOnly of [false, true]) {
      const required = (ref) => ({
        type: "library",
        name: ref,
        version: "1.0.0",
        purl: ref,
        "bom-ref": ref,
        scope: "required",
      });
      const goApp = "pkg:golang/m.org/app@1.0.0";
      const tool = "pkg:npm/tool@1.0.0";
      const bomJson = await processed(
        [
          required(goApp),
          required(tool),
          {
            type: "library",
            name: "stdlib",
            version: "v1.25.3",
            "bom-ref": "pkg:golang/stdlib@v1.25.3",
          },
          {
            type: "library",
            name: "stdlib",
            version: "v1.24.0",
            "bom-ref": "pkg:golang/stdlib@v1.24.0",
          },
          bundled("stdlib", "pkg:golang/stdlib@1.25.3"),
        ],
        [
          { ref: goApp, dependsOn: ["pkg:golang/stdlib@v1.25.3"] },
          { ref: tool, dependsOn: ["pkg:golang/stdlib@1.25.3"] },
          { ref: "pkg:golang/stdlib@v1.25.3", dependsOn: [] },
          { ref: "pkg:golang/stdlib@1.25.3", dependsOn: [] },
        ],
        { requiredOnly },
      );
      assert.deepStrictEqual(
        refsOf(bomJson).filter((ref) => ref.includes("stdlib")),
        ["pkg:golang/stdlib@1.25.3", "pkg:golang/stdlib@v1.24.0"],
      );
      const merged = bomJson.components.find(
        (c) => c.name === "stdlib" && c.purl,
      );
      assert.strictEqual(merged.version, "1.25.3");
      assert.strictEqual(merged.scope, "required");
      const edges = Object.fromEntries(
        bomJson.dependencies.map(({ ref, dependsOn }) => [ref, dependsOn]),
      );
      assert.deepStrictEqual(edges[goApp], ["pkg:golang/stdlib@1.25.3"]);
      assert.deepStrictEqual(edges[tool], ["pkg:golang/stdlib@1.25.3"]);
      assert.strictEqual(edges["pkg:golang/stdlib@v1.25.3"], undefined);
    }
  });

  await it("names go.mod beside the program for a module of both", async () => {
    const used = {
      type: "library",
      name: "used",
      version: "1.0.0",
      purl: "pkg:npm/used@1.0.0",
      "bom-ref": "pkg:npm/used@1.0.0",
      evidence: { occurrences: [{ location: "index.js#1" }] },
    };
    const module = bundled("x.org/m", "pkg:golang/x.org/m@v1.0.0");
    module.properties.push({
      name: "internal:SrcFile",
      value: join(root, "go.mod"),
    });
    const bomJson = await processed([used, module]);
    const found = bomJson.components.find((c) => c.name === "x.org/m");
    assert.deepStrictEqual(
      found.evidence.occurrences.map(({ location }) => location).sort(),
      ["go.mod", "node_modules/tool/bin"],
    );
    assert.deepStrictEqual(
      found.properties
        .filter(({ name }) => name.endsWith(":declaration"))
        .map(({ value }) => value),
      ["node_modules/tool/bin,go.mod"],
    );
    // A use site of the module does not replace the file that holds it.
    const usedModule = bundled("x.org/m", "pkg:golang/x.org/m@v1.0.0");
    usedModule.evidence.occurrences.push({ location: "main.go", line: 3 });
    const again = await processed([used, usedModule]);
    assert.strictEqual(
      again.components.find((c) => c.name === "x.org/m").evidence.occurrences
        .length,
      2,
    );
  });
});
