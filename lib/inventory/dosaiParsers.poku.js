import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assert, it } from "poku";

import {
  addDosaiSetValue,
  buildDosaiPurlAliasMap,
  createDosaiEvidenceBudget,
  pickDosaiComponentByLocation,
  resolveDosaiComponentPurl,
} from "./dosaiParsers.js";

const srcPath = join(tmpdir(), "cdxgen-dosai-resolver");

function nugetComponent(name, version, projectDir) {
  return {
    name,
    version,
    purl: `pkg:nuget/${name}@${version}`,
    properties: [
      {
        name: "internal:SrcFile",
        value: join(srcPath, projectDir, "packages.lock.json"),
      },
    ],
  };
}

it("resolves a versionless dosai purl to the version of the nearest project", () => {
  const components = [
    nugetComponent("Moq", "4.18.4", "src/A"),
    nugetComponent("Moq", "4.20.69", "src/B"),
    // nested inside src/A: its files belong to it, not to src/A
    nugetComponent("Moq", "4.16.0", "src/A/Nested"),
    // two versions in one project: neither can be told from a location
    nugetComponent("Moq", "4.10.0", "src/C"),
    nugetComponent("Moq", "4.11.0", "src/C"),
  ];
  const aliasMap = buildDosaiPurlAliasMap(components, { srcPath });
  const resolveAt = (location) =>
    resolveDosaiComponentPurl("pkg:nuget/Moq", aliasMap, location);
  assert.strictEqual(resolveAt("src/A/Tests.cs#3"), "pkg:nuget/Moq@4.18.4");
  assert.strictEqual(resolveAt("src/B/x/y/Tests.cs"), "pkg:nuget/Moq@4.20.69");
  assert.strictEqual(
    resolveAt("src/A/Nested/Tests.cs#9"),
    "pkg:nuget/Moq@4.16.0",
  );
  assert.strictEqual(resolveAt("src/C/Tests.cs#1"), undefined);
  assert.strictEqual(resolveAt("Shared.cs#1"), undefined);
  // a sibling directory that only shares a prefix is not inside the project
  assert.strictEqual(resolveAt("src/AB/Tests.cs#1"), undefined);
  assert.strictEqual(resolveAt(undefined), undefined);
  // a version the BOM holds wins without a location, in any case
  assert.strictEqual(
    resolveDosaiComponentPurl("pkg:nuget/moq@4.20.69", aliasMap),
    "pkg:nuget/Moq@4.20.69",
  );
  assert.strictEqual(
    pickDosaiComponentByLocation(
      new Set(["pkg:nuget/Moq@4.18.4", "pkg:nuget/Moq@4.20.69"]),
      aliasMap,
      "src/B/Tests.cs#2",
    ),
    "pkg:nuget/Moq@4.20.69",
  );
});

it("resolves a versionless dosai purl without walking every version for every record", () => {
  // Many versions of one package, each restored by its own project, and many
  // records naming the package without a version
  const versions = 3000;
  const components = Array.from({ length: versions }, (_, i) =>
    nugetComponent("A", `1.0.${i}`, `p${i}`),
  );
  const aliasMap = buildDosaiPurlAliasMap(components, { srcPath });
  for (let i = 0; i < 30000; i++) {
    const project = i % versions;
    assert.strictEqual(
      resolveDosaiComponentPurl(
        "pkg:nuget/A",
        aliasMap,
        `p${project}/F.cs#${i}`,
      ),
      `pkg:nuget/A@1.0.${project}`,
    );
  }
});

it("keeps dosai evidence values within their length and the report's budget", () => {
  const map = {};
  addDosaiSetValue(map, "pkg:nuget/A@1.0.0", "a.cs#1");
  addDosaiSetValue(map, "pkg:nuget/A@1.0.0", "x".repeat(4097));
  assert.deepStrictEqual([...map["pkg:nuget/A@1.0.0"]], ["a.cs#1"]);
  // at least 4 Mi characters, or four times the report
  assert.strictEqual(createDosaiEvidenceBudget(0).remaining, 4 * 1024 * 1024);
  assert.strictEqual(
    createDosaiEvidenceBudget(10 * 1024 * 1024).remaining,
    40 * 1024 * 1024,
  );
  const budget = { remaining: 10, dropped: 0 };
  const budgeted = {};
  addDosaiSetValue(budgeted, "k1", "abcdef", budget);
  // a value already held costs nothing
  addDosaiSetValue(budgeted, "k1", "abcdef", budget);
  addDosaiSetValue(budgeted, "k2", "abcdef", budget);
  addDosaiSetValue(budgeted, "k2", "abcd", budget);
  assert.deepStrictEqual([...budgeted.k1], ["abcdef"]);
  assert.deepStrictEqual([...budgeted.k2], ["abcd"]);
  assert.strictEqual(budget.remaining, 0);
  assert.strictEqual(budget.dropped, 1);
});

// A solution of hand-written project files and restore output, in the shape
// issue cdxgen#5090 reports: Lib restores System.Text.Json, Cli prunes it,
// Worker restores it through its project reference, and Unbuilt was never
// built.
function buildPruneFixture() {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-dosai-prune-"));
  const srcFileOf = (project) =>
    join(root, project, "obj", "project.assets.json");
  const projectOf = (name) => {
    const dir = join(root, name);
    mkdirSync(join(dir, "obj"), { recursive: true });
    writeFileSync(
      join(dir, `${name}.csproj`),
      `<Project Sdk="Microsoft.NET.Sdk"></Project>`,
    );
    return dir;
  };
  const writeAssets = (name) => {
    writeFileSync(
      srcFileOf(name),
      JSON.stringify({
        project: {
          restore: { projectPath: join(root, name, `${name}.csproj`) },
        },
      }),
    );
  };
  const libDir = projectOf("Lib");
  writeFileSync(join(libDir, "Util.cs"), "class Util {}\n");
  writeAssets("Lib");
  const cliDir = projectOf("Cli");
  writeFileSync(join(cliDir, "Program.cs"), "Console.WriteLine();\n");
  writeAssets("Cli");
  const workerDir = projectOf("Worker");
  writeFileSync(join(workerDir, "Service.cs"), "class Service {}\n");
  writeAssets("Worker");
  const unbuiltDir = join(root, "Unbuilt");
  mkdirSync(unbuiltDir);
  writeFileSync(
    join(unbuiltDir, "Unbuilt.csproj"),
    `<Project Sdk="Microsoft.NET.Sdk"></Project>`,
  );
  writeFileSync(join(unbuiltDir, "Runner.cs"), "class Runner {}\n");
  return { root, srcFileOf };
}

it("does not credit a project that pruned the only candidate package", () => {
  const { root, srcFileOf } = buildPruneFixture();
  try {
    // Only Lib restores System.Text.Json 10.0.16, so it is the package's
    // only component.
    const stj = {
      name: "System.Text.Json",
      version: "10.0.16",
      purl: "pkg:nuget/System.Text.Json@10.0.16",
      properties: [{ name: "internal:SrcFile", value: srcFileOf("Lib") }],
    };
    const aliasMap = buildDosaiPurlAliasMap([stj], { srcPath: root });
    const resolveAt = (location) =>
      resolveDosaiComponentPurl(
        "pkg:nuget/System.Text.Json",
        aliasMap,
        location,
      );
    // The reported case: a record inside Cli, which pruned the package
    assert.strictEqual(resolveAt("Cli/Program.cs#2"), undefined);
    assert.strictEqual(resolveAt("Cli/Program.cs#4"), undefined);
    // The control: Lib's own sources keep their evidence
    assert.strictEqual(
      resolveAt("Lib/Util.cs#3"),
      "pkg:nuget/System.Text.Json@10.0.16",
    );
    // Without a location the single candidate still stands, and an unbuilt
    // project cannot prove anything
    assert.strictEqual(
      resolveDosaiComponentPurl("pkg:nuget/System.Text.Json", aliasMap),
      "pkg:nuget/System.Text.Json@10.0.16",
    );

    // Worker restores the package through its project reference, so the
    // component carries both projects' manifests after deduplication, and
    // Worker's records survive.
    const transitivelyRestored = {
      name: "System.Text.Json",
      version: "10.0.16",
      purl: "pkg:nuget/System.Text.Json@10.0.16",
      properties: [
        { name: "internal:SrcFile", value: srcFileOf("Lib") },
        { name: "internal:SrcFile", value: srcFileOf("Worker") },
      ],
    };
    const workerAliasMap = buildDosaiPurlAliasMap([transitivelyRestored], {
      srcPath: root,
    });
    assert.strictEqual(
      resolveDosaiComponentPurl(
        "pkg:nuget/System.Text.Json",
        workerAliasMap,
        "Worker/Service.cs#1",
      ),
      "pkg:nuget/System.Text.Json@10.0.16",
    );
    // Two components of one purl merge their manifests the same way
    const splitParts = [
      {
        name: "System.Text.Json",
        version: "10.0.16",
        purl: "pkg:nuget/System.Text.Json@10.0.16",
        properties: [{ name: "internal:SrcFile", value: srcFileOf("Lib") }],
      },
      {
        name: "System.Text.Json",
        version: "10.0.16",
        purl: "pkg:nuget/System.Text.Json@10.0.16",
        properties: [{ name: "internal:SrcFile", value: srcFileOf("Worker") }],
      },
    ];
    const mergedAliasMap = buildDosaiPurlAliasMap(splitParts, {
      srcPath: root,
    });
    assert.strictEqual(
      resolveDosaiComponentPurl(
        "pkg:nuget/System.Text.Json",
        mergedAliasMap,
        "Worker/Service.cs#1",
      ),
      "pkg:nuget/System.Text.Json@10.0.16",
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

it("knows the project of restore output that the build moved out of it", () => {
  const { root } = buildPruneFixture();
  try {
    const component = (project, version, id = "System.Text.Json") => {
      const dir = join(root, "_temp", "obj", project);
      mkdirSync(dir, { recursive: true });
      // Restored on another machine, so only the offset tells the project
      writeFileSync(
        join(dir, "project.assets.json"),
        JSON.stringify({
          project: {
            restore: {
              outputPath: `/w/_temp/obj/${project}/`,
              projectPath: `/w/${project}/${project}.csproj`,
            },
          },
        }),
      );
      return {
        name: id,
        version,
        purl: `pkg:nuget/${id}@${version}`,
        properties: [
          {
            name: "internal:SrcFile",
            value: join("_temp", "obj", project, "project.assets.json"),
          },
        ],
      };
    };
    for (const project of ["Lib", "Cli", "Worker"]) {
      rmSync(join(root, project, "obj"), { recursive: true });
    }
    const resolveAt = (components, location) =>
      resolveDosaiComponentPurl(
        "pkg:nuget/System.Text.Json",
        buildDosaiPurlAliasMap(components, { srcPath: root }),
        location,
      );
    const versions = [component("Lib", "10.0.16"), component("Cli", "9.0.0")];
    assert.strictEqual(
      resolveAt(versions, "Lib/Util.cs#3"),
      "pkg:nuget/System.Text.Json@10.0.16",
    );
    assert.strictEqual(
      resolveAt(versions, "Cli/Program.cs#2"),
      "pkg:nuget/System.Text.Json@9.0.0",
    );
    // Cli restored something else, so it pruned this package; what Worker
    // restored is not known
    const pruned = [
      component("Lib", "10.0.16"),
      component("Cli", "1.0.0", "Other"),
    ];
    assert.strictEqual(resolveAt(pruned, "Cli/Program.cs#2"), undefined);
    assert.strictEqual(
      resolveAt(pruned, "Worker/Service.cs#1"),
      "pkg:nuget/System.Text.Json@10.0.16",
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

it("applies the restore oracle to the DLL-name fallback and an unbuilt tree", () => {
  const { root, srcFileOf } = buildPruneFixture();
  try {
    const identityCore = {
      name: "Microsoft.Extensions.Identity.Core",
      version: "10.0.2",
      purl: "pkg:nuget/Microsoft.Extensions.Identity.Core@10.0.2",
      properties: [{ name: "internal:SrcFile", value: srcFileOf("Lib") }],
    };
    const aliasMap = buildDosaiPurlAliasMap([identityCore], { srcPath: root });
    // The DLL name is the same for every version of the package, and fills
    // in for a purl that names no component
    assert.strictEqual(
      pickDosaiComponentByLocation(
        new Set([identityCore.purl]),
        aliasMap,
        "Cli/Program.cs",
      ),
      undefined,
    );
    assert.strictEqual(
      pickDosaiComponentByLocation(
        new Set([identityCore.purl]),
        aliasMap,
        "Lib/Util.cs#7",
      ),
      identityCore.purl,
    );
    // The same package recorded in the unbuilt project keeps its evidence
    assert.strictEqual(
      pickDosaiComponentByLocation(
        new Set([identityCore.purl]),
        aliasMap,
        "Unbuilt/Runner.cs#2",
      ),
      identityCore.purl,
    );
    assert.strictEqual(
      resolveDosaiComponentPurl(
        identityCore.purl,
        aliasMap,
        "Unbuilt/Runner.cs#2",
      ),
      identityCore.purl,
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

it("checks the restore output after choosing among several versions", () => {
  const { root, srcFileOf } = buildPruneFixture();
  try {
    // Central package management lists 10.0.16 in a Directory.Packages.props
    // at the root, whose directory is an ancestor of every project, and
    // Worker restores 9.0.0. Cli restores neither.
    const propsFile = join(root, "Directory.Packages.props");
    writeFileSync(propsFile, "<Project></Project>\n");
    const aliasMap = buildDosaiPurlAliasMap(
      [
        {
          name: "System.Text.Json",
          version: "10.0.16",
          purl: "pkg:nuget/System.Text.Json@10.0.16",
          properties: [
            { name: "internal:SrcFile", value: propsFile },
            { name: "internal:SrcFile", value: srcFileOf("Lib") },
          ],
        },
        {
          name: "System.Text.Json",
          version: "9.0.0",
          purl: "pkg:nuget/System.Text.Json@9.0.0",
          properties: [
            { name: "internal:SrcFile", value: srcFileOf("Worker") },
          ],
        },
      ],
      { srcPath: root },
    );
    const resolveAt = (location) =>
      resolveDosaiComponentPurl(
        "pkg:nuget/System.Text.Json",
        aliasMap,
        location,
      );
    assert.strictEqual(resolveAt("Cli/Program.cs#2"), undefined);
    assert.strictEqual(
      resolveAt("Lib/Util.cs#1"),
      "pkg:nuget/System.Text.Json@10.0.16",
    );
    assert.strictEqual(
      resolveAt("Worker/Service.cs#1"),
      "pkg:nuget/System.Text.Json@9.0.0",
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

it("does not read the restore output of a project above the scanned directory", () => {
  const { root, srcFileOf } = buildPruneFixture();
  try {
    // A scan of Cli/src alone: Cli's project file and restore output sit
    // above the scanned directory, so they decide nothing.
    const srcDir = join(root, "Cli", "src");
    mkdirSync(srcDir);
    writeFileSync(join(srcDir, "Extra.cs"), "class Extra {}\n");
    const aliasMap = buildDosaiPurlAliasMap(
      [
        {
          name: "System.Text.Json",
          version: "10.0.16",
          purl: "pkg:nuget/System.Text.Json@10.0.16",
          properties: [{ name: "internal:SrcFile", value: srcFileOf("Lib") }],
        },
      ],
      { srcPath: srcDir },
    );
    assert.strictEqual(
      resolveDosaiComponentPurl(
        "pkg:nuget/System.Text.Json",
        aliasMap,
        "Extra.cs#1",
      ),
      "pkg:nuget/System.Text.Json@10.0.16",
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
