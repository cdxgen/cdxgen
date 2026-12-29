import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";

import esmock from "esmock";
import { assert, describe, it } from "poku";
import sinon from "sinon";

import { createCsharpBom } from "./managedBom.js";

// The tests stub console.warn and the spawn helpers, so they run one by one.

await describe("createCsharpBom() packages a project gets outside its own file", async () => {
  const writeTree = (root, files) => {
    for (const [name, content] of Object.entries(files)) {
      const file = join(root, ...name.split("/"));
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, content);
    }
  };
  const withTree = async (files, run) => {
    const root = mkdtempSync(join(tmpdir(), "cdxgen-dotnet-836-"));
    try {
      writeTree(root, files);
      await run(root);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  };
  const csproj = (body = "") =>
    `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>${body}</Project>`;
  const items = (body) => `<ItemGroup>${body}</ItemGroup>`;
  const props = (body) => `<Project>${body}</Project>`;
  const reference = (id, version) =>
    `<PackageReference Include="${id}"${version ? ` Version="${version}"` : ""} />`;
  // Restore output of one project with one package, written from `objDir`
  const assets = (projectFile, objDir, id, version = "1.0.0") =>
    JSON.stringify({
      version: 3,
      targets: {
        "net8.0": { [`${id}/${version}`]: { type: "package" } },
      },
      libraries: { [`${id}/${version}`]: { type: "package" } },
      projectFileDependencyGroups: { "net8.0": [`${id} >= ${version}`] },
      project: {
        version: "1.0.0",
        restore: {
          projectName: basename(projectFile, ".csproj"),
          projectPath: projectFile,
          outputPath: objDir,
        },
      },
    });
  const lock = (id, version = "1.0.0") =>
    JSON.stringify({
      version: 1,
      dependencies: {
        "net8.0": {
          [id]: { type: "Direct", resolved: version },
        },
      },
    });
  const scan = (dir, extra = {}, create = createCsharpBom) =>
    create(dir, {
      projectType: ["dotnet"],
      multiProject: false,
      installDeps: false,
      ...extra,
    });
  const packagesOf = (bomNSData) =>
    (bomNSData.bomJson.components || [])
      .filter(
        (c) => c.purl?.startsWith("pkg:nuget/") && c.type !== "application",
      )
      .map((c) => `${c.name}@${c.version || ""}`)
      .sort();

  await it("reads obj/project.assets.json without recursing, and only its own", async () => {
    await withTree(
      {
        "App/App.csproj": csproj(),
        "Other/Other.csproj": csproj(),
      },
      async (root) => {
        for (const [name, id] of [
          ["App", "Mine"],
          ["Other", "Theirs"],
        ]) {
          const obj = join(root, name, "obj");
          writeTree(obj, {
            "project.assets.json": assets(
              join(root, name, `${name}.csproj`),
              obj,
              id,
            ),
          });
        }
        assert.deepStrictEqual(packagesOf(await scan(join(root, "App"))), [
          "Mine@1.0.0",
        ]);
      },
    );
  });

  await it("reads the assets file of the artifacts layout without recursing", async () => {
    for (const [buildProps, artifactsDir] of [
      [
        "<PropertyGroup><UseArtifactsOutput>true</UseArtifactsOutput></PropertyGroup>",
        "artifacts",
      ],
      [
        "<PropertyGroup><useartifactsoutput>True</useartifactsoutput><ArtifactsPath>$(MSBuildThisFileDirectory)out</ArtifactsPath></PropertyGroup>",
        "out",
      ],
      [
        "<PropertyGroup><ArtifactsPath>$(MSBuildThisFileDirectory)alone</ArtifactsPath></PropertyGroup>",
        "alone",
      ],
    ]) {
      await withTree(
        {
          "Directory.Build.props": props(buildProps),
          "App/App.csproj": csproj(),
          "Tool/Tool.csproj": csproj(),
        },
        async (root) => {
          for (const [name, id] of [
            ["App", "Mine"],
            ["Tool", "Theirs"],
          ]) {
            const obj = join(root, artifactsDir, "obj", name);
            writeTree(obj, {
              "project.assets.json": assets(
                join(root, name, `${name}.csproj`),
                obj,
                id,
              ),
            });
          }
          assert.deepStrictEqual(packagesOf(await scan(join(root, "App"))), [
            "Mine@1.0.0",
          ]);
        },
      );
    }
  });

  await it("refuses an artifacts assets file that names another project", async () => {
    await withTree(
      {
        "Directory.Build.props": props(
          "<PropertyGroup><UseArtifactsOutput>true</UseArtifactsOutput></PropertyGroup>",
        ),
        "App/App.csproj": csproj(),
      },
      async (root) => {
        const obj = join(root, "artifacts", "obj", "App");
        writeTree(obj, {
          "project.assets.json": assets(
            join(root, "Elsewhere", "App.csproj"),
            obj,
            "Theirs",
          ),
        });
        assert.deepStrictEqual(packagesOf(await scan(join(root, "App"))), []);
      },
    );
  });

  await it("reads item metadata and version labels without regard to case", async () => {
    await withTree(
      {
        "App/App.csproj": csproj(
          `<PropertyGroup><LogVer>2.0.8</LogVer></PropertyGroup>${items(
            `<PackageReference Include="attr" version="1.1.0" /><PackageReference Include="child"><version>1.2.0</version></PackageReference><PackageReference Include="override" versionoverride="1.3.0" /><PackageReference Include="central" /><PackageReference Include="label" Version="$(logver)" />`,
          )}`,
        ),
        "Directory.Packages.props": props(
          items(
            `<PackageVersion Include="central" version="1.4.0" /><PackageVersion Include="override" Version="9.9.9" /><GlobalPackageReference Include="global"><version>1.5.0</version></GlobalPackageReference>`,
          ),
        ),
      },
      async (root) => {
        assert.deepStrictEqual(packagesOf(await scan(join(root, "App"))), [
          "attr@1.1.0",
          "central@1.4.0",
          "child@1.2.0",
          "global@1.5.0",
          "label@2.0.8",
          "override@1.3.0",
        ]);
      },
    );
  });

  await it("resolves version labels from props above the folder and the files they import", async () => {
    const nearBuild = (importElement) =>
      props(
        `${importElement}<PropertyGroup><NearVer>1.0.0</NearVer></PropertyGroup>`,
      );
    const files = (importBuild, importPackages) => ({
      "Directory.Build.props": props(
        "<PropertyGroup><FarVer>2.0.0</FarVer></PropertyGroup>",
      ),
      "Directory.Packages.props": props(
        items('<PackageVersion Include="far" Version="3.0.0" />'),
      ),
      "src/Directory.Build.props": nearBuild(importBuild),
      "src/Directory.Packages.props": props(
        `${importPackages}<PropertyGroup><CentralVer>4.0.0</CentralVer></PropertyGroup>${items(
          '<PackageVersion Include="central" Version="$(CentralVer)" /><PackageVersion Include="viaBuild" Version="$(NearVer)" />',
        )}`,
      ),
      "src/App/App.csproj": csproj(
        items(
          `${reference("near", "$(NearVer)")}${reference("farlabel", "$(FarVer)")}${reference("far")}${reference("central")}${reference("viaBuild")}`,
        ),
      ),
    });
    for (const [importBuild, importPackages] of [
      [
        `<Import Project="$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', '$(MSBuildThisFileDirectory)../'))" />`,
        `<Import Project="$([MSBuild]::GetDirectoryNameOfFileAbove($(MSBuildThisFileDirectory).., Directory.Packages.props))/Directory.Packages.props" />`,
      ],
      [
        '<Import Project="..\\Directory.Build.props" />',
        '<Import Project="$(MSBuildThisFileDirectory)../Directory.Packages.props" />',
      ],
    ]) {
      await withTree(files(importBuild, importPackages), async (root) => {
        assert.deepStrictEqual(
          packagesOf(await scan(join(root, "src", "App"))),
          [
            "central@4.0.0",
            "far@3.0.0",
            "farlabel@2.0.0",
            "near@1.0.0",
            "viaBuild@1.0.0",
          ],
        );
      });
    }
    // Nothing is imported, so the files further up do not apply
    await withTree(files("", ""), async (root) => {
      assert.deepStrictEqual(packagesOf(await scan(join(root, "src", "App"))), [
        "central@4.0.0",
        "far@",
        "farlabel@",
        "near@1.0.0",
        "viaBuild@1.0.0",
      ]);
    });
  });

  await it("applies Update items and reads the branches of Choose", async () => {
    await withTree(
      {
        "App/App.csproj": csproj(
          `${items(reference("updated"))}${items('<PackageReference Update="UPDATED" Version="2.0.0" />')}<Choose><When Condition="'$(A)'=='1'"><PropertyGroup><ChosenVer>3.0.0</ChosenVer></PropertyGroup>${items(reference("when", "$(ChosenVer)"))}</When><Otherwise>${items(`${reference("otherwise", "4.0.0")}<Reference Include="legacy"><HintPath>..\\packages\\legacy.5.0.0\\lib\\legacy.dll</HintPath></Reference>`)}</Otherwise></Choose>`,
        ),
      },
      async (root) => {
        assert.deepStrictEqual(packagesOf(await scan(join(root, "App"))), [
          "legacy@5.0.0",
          "otherwise@4.0.0",
          "updated@2.0.0",
          "when@3.0.0",
        ]);
      },
    );
  });

  await it("adds the packages props files give a project that has no restore output", async () => {
    const files = {
      "Directory.Build.props": props(
        `${items(
          `${reference("implied", "1.0.0")}${reference("named", "1.0.0")}<PackageReference Include="conditionalItem" Version="1.0.0" Condition="'$(IsTestProject)' == 'true'" />`,
        )}<ItemGroup Condition="'$(IsTestProject)' == 'true'">${reference("conditionalGroup", "1.0.0")}</ItemGroup><Choose><When Condition="'$(IsTestProject)' == 'true'">${items(reference("chosen", "1.0.0"))}</When></Choose>`,
      ),
      "Directory.Packages.props": props(
        items('<GlobalPackageReference Include="global" Version="1.0.0" />'),
      ),
      "App/App.csproj": csproj(items(reference("named", "2.0.0"))),
    };
    await withTree(files, async (root) => {
      const bomNSData = await scan(join(root, "App"));
      assert.deepStrictEqual(packagesOf(bomNSData), [
        "global@1.0.0",
        "implied@1.0.0",
        "named@2.0.0",
      ]);
      const app = bomNSData.bomJson.metadata.component["bom-ref"];
      assert.ok(
        bomNSData.bomJson.dependencies
          .find((d) => d.ref === app)
          .dependsOn.includes("pkg:nuget/implied@1.0.0"),
      );
    });
    // A lock file already lists exactly what the project gets
    await withTree(
      { ...files, "App/packages.lock.json": lock("locked") },
      async (root) => {
        assert.deepStrictEqual(packagesOf(await scan(join(root, "App"))), [
          "locked@1.0.0",
          "named@2.0.0",
        ]);
      },
    );
  });

  await it("reads the lock file and packages.config NuGet names after a project", async () => {
    const files = {
      "Shared/My App.csproj": csproj(),
      "Shared/Tool.csproj": csproj(),
      "Shared/packages.My_App.lock.json": lock("locked"),
      "Shared/packages.Tool.config":
        '<packages><package id="configured" version="2.0.0" /></packages>',
      "Shared/packages.Foo.config":
        '<packages><package id="unrelated" version="1.0.0" /></packages>',
      "Shared/packages.Foo.lock.json": lock("unrelatedLock"),
    };
    await withTree(files, async (root) => {
      for (const multiProject of [false, true]) {
        const bomNSData = await scan(
          multiProject ? root : join(root, "Shared"),
          { multiProject },
        );
        assert.deepStrictEqual(packagesOf(bomNSData), [
          "configured@2.0.0",
          "locked@1.0.0",
        ]);
        const dependsOn = (name) =>
          bomNSData.bomJson.dependencies.find((d) =>
            d.ref.startsWith(`pkg:nuget/${name}@`),
          )?.dependsOn;
        assert.deepStrictEqual(dependsOn("Tool"), [
          "pkg:nuget/configured@2.0.0",
        ]);
        assert.ok(
          JSON.stringify(bomNSData.bomJson.dependencies).includes(
            "pkg:nuget/locked@1.0.0",
          ),
        );
      }
    });
  });

  await it("carries on past restore files it cannot read", async () => {
    const warnStub = sinon.stub(console, "warn");
    try {
      for (const broken of ['{"version": 3, "targ', "", "[1]", "null"]) {
        for (const [files, expected] of [
          [{ "App/obj/project.assets.json": broken }, ["declared@1.0.0"]],
          [
            {
              "App/obj/project.assets.json": broken,
              "App/packages.lock.json": lock("locked"),
            },
            ["declared@1.0.0", "locked@1.0.0"],
          ],
          [{ "App/packages.lock.json": broken }, ["declared@1.0.0"]],
        ]) {
          warnStub.resetHistory();
          await withTree(
            {
              "App/App.csproj": csproj(items(reference("declared", "1.0.0"))),
              ...files,
            },
            async (root) => {
              assert.deepStrictEqual(
                packagesOf(await scan(join(root, "App"))),
                expected,
              );
              sinon.assert.calledWith(
                warnStub,
                sinon.match(/Unable to read .*(assets|lock)\.json/),
              );
            },
          );
        }
      }
    } finally {
      warnStub.restore();
    }
  });

  await it("records an unreadable restore file through deferFailOnError", async () => {
    const deferFailOnError = sinon.stub();
    const warnStub = sinon.stub(console, "warn");
    try {
      const { createCsharpBom: create } = await esmock("./managedBom.js", {
        "../core/deferredExit.js": { deferFailOnError },
      });
      await withTree(
        {
          "App/App.csproj": csproj(),
          "App/obj/project.assets.json": "{",
        },
        async (root) => {
          await scan(join(root, "App"), {}, create);
          sinon.assert.calledOnce(deferFailOnError);
          assert.strictEqual(
            deferFailOnError.firstCall.args[1].detail,
            "project.assets.json could not be read",
          );
        },
      );
    } finally {
      warnStub.restore();
    }
  });

  await it("accepts references that have no attributes", async () => {
    await withTree(
      {
        "App/App.csproj": csproj(
          items(
            `<PackageReference></PackageReference><Reference></Reference><PackageReference /><Reference><HintPath>a.dll</HintPath></Reference>${reference("declared", "1.0.0")}`,
          ),
        ),
      },
      async (root) => {
        assert.deepStrictEqual(packagesOf(await scan(join(root, "App"))), [
          "declared@1.0.0",
        ]);
      },
    );
  });

  await it("restores only the projects that nothing restored or locked", async () => {
    await withTree(
      {
        "All.sln": "",
        "Restored/Restored.csproj": csproj(),
        "Locked/Locked.csproj": csproj(),
        "Legacy/Legacy.csproj": csproj(),
        "Legacy/packages.config": "<packages />",
        "Paket/paket.lock": "",
        "Paket/App/Paketed.csproj": csproj(),
        "Locked/packages.lock.json": lock("locked"),
        "Missing/Missing.csproj": csproj(),
      },
      async (root) => {
        const obj = join(root, "Restored", "obj");
        writeTree(obj, {
          "project.assets.json": assets(
            join(root, "Restored", "Restored.csproj"),
            obj,
            "restored",
          ),
        });
        const restored = [];
        const safeSpawnSync = sinon.stub().callsFake((_cmd, args) => {
          if (args[0] !== "restore") {
            return { status: 1 };
          }
          const projectFile = args.at(-1);
          restored.push(projectFile);
          const outputDir = join(dirname(projectFile), "obj");
          writeTree(outputDir, {
            "project.assets.json": assets(projectFile, outputDir, "fresh"),
          });
          return { status: 0 };
        });
        const { createCsharpBom: create } = await esmock("./managedBom.js", {
          "../core/fs.js": { safeSpawnSync },
        });
        const bomNSData = await scan(
          root,
          { multiProject: true, installDeps: true },
          create,
        );
        assert.deepStrictEqual(
          restored.map((f) => basename(f)),
          ["Missing.csproj"],
        );
        assert.ok(packagesOf(bomNSData).includes("fresh@1.0.0"));
        // Without recursing, the restore output lands in obj/ and is read
        rmSync(join(root, "Missing", "obj"), { recursive: true, force: true });
        const single = await scan(
          join(root, "Missing"),
          { installDeps: true },
          create,
        );
        assert.deepStrictEqual(packagesOf(single), ["fresh@1.0.0"]);
      },
    );
  });
});
