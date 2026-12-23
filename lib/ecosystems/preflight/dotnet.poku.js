import process from "node:process";

import { assert, describe, it } from "poku";

import "./dotnet.js";
import { preflight } from "./nativeTestKit.poku.js";

const restore = ["restore", "--force", "--ignore-failed-sources", "app.csproj"];

const add = (key, url) => `<add key="${key}" value="${url}" />`;
const PUB = add("pub", "https://api.nuget.org/v3/index.json");
const CORP = add("corp", "https://registry.corp.invalid/v3/index.json");

const config = (sources, rest = "") =>
  `<?xml version="1.0"?><configuration><packageSources>${sources}</packageSources>${rest}</configuration>`;

const mapping = (entries) =>
  `<packageSourceMapping>${Object.entries(entries)
    .map(
      ([key, patterns]) =>
        `<packageSource key="${key}">${patterns.map((p) => `<package pattern="${p}" />`).join("")}</packageSource>`,
    )
    .join("")}</packageSourceMapping>`;

const BOTH = `<clear />${PUB}${CORP}`;
const ROUTED = mapping({ pub: ["*"], corp: ["Cdxcanary.*"] });
const app = "<Project />";

const CASES = [
  ["no configuration means nuget.org", {}, "unsafe"],
  [
    "a trusted source alone",
    { "nuget.config": config(`<clear />${CORP}`) },
    "safe",
  ],
  [
    "without clear, nuget.org stays",
    { "nuget.config": config(CORP) },
    "unsafe",
  ],
  ["two sources and no mapping", { "nuget.config": config(BOTH) }, "unsafe"],
  ["mapping routes the ids", { "nuget.config": config(BOTH, ROUTED) }, "safe"],
  [
    "a narrower public mapping wins for its ids",
    {
      "nuget.config": config(
        BOTH,
        mapping({ pub: ["*", "Cdxcanary.Public.*"], corp: ["Cdxcanary.*"] }),
      ),
    },
    "unsafe",
  ],
  [
    "an exact public mapping inside the prefix",
    {
      "nuget.config": config(
        BOTH,
        mapping({ pub: ["*", "Cdxcanary.Lib"], corp: ["Cdxcanary.*"] }),
      ),
    },
    "unsafe",
  ],
  [
    "only the catch-all maps the ids",
    { "nuget.config": config(BOTH, mapping({ pub: ["*"] })) },
    "unsafe",
  ],
  [
    "a disabled public source",
    {
      "nuget.config": config(
        BOTH,
        `<disabledPackageSources>${add("pub", "true")}</disabledPackageSources>`,
      ),
    },
    "safe",
  ],
  [
    "a nested file adds a public source",
    {
      "nuget.config": config(`<clear />${CORP}`),
      "src/app.csproj": app,
      "src/NuGet.config": config(PUB),
    },
    "unsafe",
    "src/app.csproj",
  ],
  [
    "a referenced project has its own sources",
    {
      "nuget.config": config(`<clear />${CORP}`),
      "app.csproj":
        '<Project><ItemGroup><ProjectReference Include="..\\project\\lib\\lib.csproj" /></ItemGroup></Project>',
      "lib/lib.csproj": app,
      "lib/nuget.config": config(PUB),
    },
    "unsafe",
  ],
  [
    "a project file that sets RestoreSources",
    {
      "nuget.config": config(`<clear />${CORP}`),
      "app.csproj":
        "<Project><PropertyGroup><RestoreSources>x</RestoreSources></PropertyGroup></Project>",
    },
    "unsafe",
  ],
  [
    "a configuration that cannot be parsed",
    { "nuget.config": "<configuration>" },
    "unsafe",
  ],
];

describe("dotnet pre-flight", () => {
  it("asks for a mapping as wide as the pattern", () => {
    // `cdxcanary` also covers ids that `Cdxcanary.*` does not.
    const { verdict } = preflight("dotnet", ["restore"], {
      project: { "nuget.config": config(BOTH, ROUTED) },
    });
    assert.strictEqual(verdict, "unsafe");
  });

  for (const [label, project, expected, target] of CASES) {
    it(label, () => {
      const { verdict } = preflight(
        "dotnet",
        ["restore", target ?? "app.csproj"],
        { patterns: "Cdxcanary.", project: { "app.csproj": app, ...project } },
      );
      assert.strictEqual(verdict, expected);
    });
  }

  it("drops --ignore-failed-sources", () => {
    const { verdict, args } = preflight("dotnet", restore, {
      project: {
        "app.csproj": app,
        "nuget.config": config(`<clear />${CORP}`),
      },
    });
    assert.strictEqual(verdict, "made-safe");
    assert.deepStrictEqual(args, ["restore", "--force", "app.csproj"]);
  });

  it("applies the user file under the project's", () => {
    const { verdict } = preflight("dotnet", ["restore"], {
      home: { ".nuget/NuGet/NuGet.Config": config(PUB) },
      project: { "nuget.config": config(CORP) },
    });
    assert.strictEqual(verdict, "unsafe");
  });

  it("checks sources given on the command line and in the environment", () => {
    const project = { "nuget.config": config(`<clear />${CORP}`) };
    const source = [
      "restore",
      "--source",
      "https://api.nuget.org/v3/index.json",
    ];
    assert.strictEqual(
      preflight("dotnet", source, { project }).verdict,
      "unsafe",
    );
    assert.strictEqual(
      preflight("dotnet", ["restore"], {
        project,
        env: { RestoreSources: "https://api.nuget.org/v3/index.json" },
      }).verdict,
      "unsafe",
    );
  });

  it("answers for msbuild and nuget restores", () => {
    const project = { "nuget.config": config(`<clear />${CORP}`) };
    for (const [command, args, expected] of [
      ["msbuild", ["-t:restore", "-p:RestorePackagesConfig=true"], "safe"],
      ["nuget", ["restore", "-NonInteractive"], "safe"],
      ["dotnet", ["msbuild", "--version"], "safe"],
      ["dotnet", ["tool", "install", "x"], "unsafe"],
    ]) {
      assert.strictEqual(
        preflight(command, args, { project }).verdict,
        expected,
      );
    }
  });

  it("reads the one user directory dotnet reads", () => {
    if (process.platform === "win32") {
      return;
    }
    const home = {
      ".nuget/NuGet/NuGet.Config": config(PUB),
      ".config/NuGet/NuGet.Config": config(`<clear />${CORP}`),
    };
    assert.strictEqual(
      preflight("dotnet", ["restore"], { home }).verdict,
      "unsafe",
    );
    // nuget.exe on Mono may read either.
    assert.strictEqual(
      preflight("nuget", ["restore"], { home }).verdict,
      "unsafe",
    );
  });

  it("counts the sources of NuGetDefaults.Config", () => {
    if (process.platform === "win32") {
      return;
    }
    const { verdict } = preflight("dotnet", ["restore"], {
      home: { ".local/share/NuGetDefaults.Config": config(PUB) },
      project: { "nuget.config": config(CORP) },
    });
    assert.strictEqual(verdict, "unsafe");
  });

  it("does not take -s of dotnet test for a source", () => {
    assert.strictEqual(
      preflight("dotnet", ["test", "-s", "ci.runsettings"], {
        project: { "nuget.config": config(PUB) },
      }).verdict,
      "unsafe",
    );
  });

  it("does not take the value of --packages for the project", () => {
    assert.strictEqual(
      preflight("dotnet", ["restore", "--packages", "."], {
        project: { "nuget.config": config(`<clear />${CORP}`) },
      }).verdict,
      "safe",
    );
  });

  it("reads nested configurations below a restored directory", () => {
    const project = {
      "nuget.config": config(`<clear />${CORP}`),
      "all.sln": 'Project("x") = "a", "src\\a\\a.csproj", "y"',
      "src/a/a.csproj": app,
      "src/nuget.config": config(PUB),
    };
    assert.strictEqual(
      preflight("dotnet", ["restore"], { project }).verdict,
      "unsafe",
    );
  });

  // MSBuild downloads an SDK named by version while it evaluates a project.
  it("holds an internal MSBuild SDK to the sources", () => {
    const evaluate = ["msbuild", "app.csproj", "-getProperty:TargetFramework"];
    const sdk = '<Project Sdk="Cdxcanary.Sdk/1.0.0" />';
    const versioned = {
      "app.csproj": '<Project Sdk="Cdxcanary.Sdk" />',
      "global.json": '{ // pinned\n "msbuild-sdks": { "Cdxcanary.Sdk": "1" } }',
    };
    for (const project of [{ "app.csproj": sdk }, versioned]) {
      for (const [sources, expected] of [
        [PUB, "unsafe"],
        [`<clear />${CORP}`, "safe"],
      ]) {
        assert.strictEqual(
          preflight("dotnet", evaluate, {
            patterns: "Cdxcanary.",
            project: { ...project, "nuget.config": config(sources) },
          }).verdict,
          expected,
        );
      }
    }
    assert.strictEqual(
      preflight("dotnet", evaluate, {
        patterns: "Cdxcanary.",
        project: { "app.csproj": '<Project Sdk="Microsoft.NET.Sdk" />' },
      }).verdict,
      "safe",
    );
  });
});
