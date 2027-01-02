import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";

import esmock from "esmock";
import { assert, it } from "poku";
import sinon from "sinon";

import { addEvidenceForDotnet } from "../inventory/evidenceUtils.js";
// Imported directly rather than through the deprecated ./utils.js barrel, which is
// kept only for backward compatibility and must not grow new exports.
import {
  agreedNugetVersions,
  compareNugetVersions,
  dotnetManifestProjectDir,
  dotnetRestoreAssetsFile,
  dotnetRestoreDir,
  dotnetRestoredProjectFile,
  evaluateDotnetProject,
  evaluateMsbuildCondition,
  getCentralPackageVersions,
  getImportedProps,
  getInheritedPackageReferences,
  indexPropsProperties,
  isReferencedDotnetPackageFile,
  lookupNugetVersion,
  nugetRangeAllows,
  outsideDotnetRestoreOutputs,
  parseDirectoryPackagesProps,
  projectPropertyCandidates,
  resolveInstalledNugetVersion,
} from "./parsers-dotnet.js";
import {
  getPropertyGroupTextNodes,
  parseCsPkgData,
  parseCsPkgLockData,
  parseCsProjAssetsData,
  parseCsProjData,
  parseNupkg,
  parseNuspecData,
  parsePaketLockData,
} from "./utils.js";

it("parse cs pkg data", () => {
  assert.deepStrictEqual(parseCsPkgData(null), []);
  const dep_list = parseCsPkgData(
    readFileSync("./test/data/packages.config", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 21);
  assert.deepStrictEqual(dep_list[0], {
    "bom-ref": "pkg:nuget/Antlr@3.5.0.2",
    group: "",
    name: "Antlr",
    version: "3.5.0.2",
    purl: "pkg:nuget/Antlr@3.5.0.2",
  });
});

it("parse cs pkg data 2", () => {
  assert.deepStrictEqual(parseCsPkgData(null), []);
  const dep_list = parseCsPkgData(
    readFileSync("./test/data/packages2.config", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(dep_list.length, 1);
  assert.deepStrictEqual(dep_list[0], {
    "bom-ref": "pkg:nuget/EntityFramework@6.2.0",
    group: "",
    name: "EntityFramework",
    version: "6.2.0",
    purl: "pkg:nuget/EntityFramework@6.2.0",
  });
});

it("parse cs pkg data with imprecise versions", () => {
  const pkgFile =
    "test/data/csharp-mixed-manifests/ImpreciseVersions/packages.config";
  const dep_list = parseCsPkgData(
    readFileSync(`./${pkgFile}`, { encoding: "utf-8" }),
    pkgFile,
  );
  assert.deepStrictEqual(dep_list.length, 10);
  const byName = {};
  for (const d of dep_list) {
    byName[d.name] = d;
  }
  // Exact version keeps the regular manifest confidence
  assert.deepStrictEqual(byName.Antlr.version, "3.5.0.2");
  assert.deepStrictEqual(byName.Antlr.purl, "pkg:nuget/Antlr@3.5.0.2");
  assert.deepStrictEqual(byName.Antlr.evidence.identity.confidence, 0.7);
  assert.deepStrictEqual(
    byName.Antlr.evidence.identity.methods[0].confidence,
    0.7,
  );
  // Prerelease versions are precise
  assert.deepStrictEqual(byName.Moq.version, "4.20.70-beta1");
  assert.deepStrictEqual(byName.Moq.purl, "pkg:nuget/Moq@4.20.70-beta1");
  assert.deepStrictEqual(byName.Moq.evidence.identity.confidence, 0.7);
  // A bracketed single version such as [4.4.1] pins an exact version in
  // NuGet - it is precise and must be normalized to the inner version
  assert.deepStrictEqual(byName["Castle.Core"].version, "4.4.1");
  assert.deepStrictEqual(
    byName["Castle.Core"].purl,
    "pkg:nuget/Castle.Core@4.4.1",
  );
  assert.deepStrictEqual(
    byName["Castle.Core"].evidence.identity.confidence,
    0.7,
  );
  // A NuGet range is a constraint, not an installed version. With nothing
  // pinning one, the constraint is kept as a property and the version field
  // stays empty so it cannot disagree with the versionless purl - #4359.
  assert.deepStrictEqual(byName.NUnit.version, undefined);
  assert.deepStrictEqual(byName.NUnit.purl, "pkg:nuget/NUnit");
  assert.deepStrictEqual(
    byName.NUnit.properties.find(
      (p) => p.name === "cdx:nuget:declared_version_range",
    ).value,
    "[3.13.3,4.0)",
  );
  assert.deepStrictEqual(byName.NUnit.evidence.identity.confidence, 0.5);
  assert.deepStrictEqual(
    byName.NUnit.evidence.identity.methods[0].confidence,
    0.5,
  );
  // Wildcards are treated the same way
  assert.deepStrictEqual(byName.log4net.version, undefined);
  assert.deepStrictEqual(
    byName.log4net.properties.find(
      (p) => p.name === "cdx:nuget:declared_version_range",
    ).value,
    "2.0.*",
  );
  assert.deepStrictEqual(byName.log4net.evidence.identity.confidence, 0.5);
  assert.deepStrictEqual(byName.jQuery.version, undefined);
  assert.deepStrictEqual(
    byName.jQuery.properties.find(
      (p) => p.name === "cdx:nuget:declared_version_range",
    ).value,
    "*",
  );
  assert.deepStrictEqual(byName.jQuery.evidence.identity.confidence, 0.5);
  // Unresolved templated versions must not appear in the purl,
  // whether fully or partially templated
  assert.deepStrictEqual(
    byName["Newtonsoft.Json"].purl,
    "pkg:nuget/Newtonsoft.Json",
  );
  assert.deepStrictEqual(byName["Newtonsoft.Json"].version, undefined);
  assert.deepStrictEqual(
    byName["Newtonsoft.Json"].evidence.identity.confidence,
    0.5,
  );
  assert.deepStrictEqual(byName.Serilog.purl, "pkg:nuget/Serilog");
  assert.deepStrictEqual(byName.Serilog.version, undefined);
  assert.deepStrictEqual(byName.Serilog.evidence.identity.confidence, 0.5);
  // Missing and empty versions must not produce a purl with @undefined
  assert.deepStrictEqual(byName.bootstrap.purl, "pkg:nuget/bootstrap");
  assert.deepStrictEqual(byName.bootstrap.version, undefined);
  assert.deepStrictEqual(byName.bootstrap.evidence.identity.confidence, 0.5);
  assert.deepStrictEqual(byName.WebGrease.purl, "pkg:nuget/WebGrease");
  assert.deepStrictEqual(byName.WebGrease.version, undefined);
  assert.deepStrictEqual(byName.WebGrease.evidence.identity.confidence, 0.5);
  // bom-ref must stay in sync with the purl, since trimComponents keys on it
  for (const d of dep_list) {
    assert.deepStrictEqual(d["bom-ref"], d.purl);
  }
});

it("parse cs pkg data backfills templated and missing versions", () => {
  const pkgFile =
    "test/data/csharp-mixed-manifests/ImpreciseVersions/packages.config";
  const dep_list = parseCsPkgData(
    readFileSync(`./${pkgFile}`, { encoding: "utf-8" }),
    pkgFile,
    {
      "Newtonsoft.Json": "13.0.3",
      Serilog: "2.10.0",
      bootstrap: "5.3.3",
      WebGrease: "1.6.0",
      Antlr: "9.9.9",
      NUnit: "3.14.0",
      "Castle.Core": "5.0.0",
    },
  );
  const byName = {};
  for (const d of dep_list) {
    byName[d.name] = d;
  }
  // Templated version resolved from more precise manifests, still lower confidence
  assert.deepStrictEqual(byName["Newtonsoft.Json"].version, "13.0.3");
  assert.deepStrictEqual(
    byName["Newtonsoft.Json"].purl,
    "pkg:nuget/Newtonsoft.Json@13.0.3",
  );
  assert.deepStrictEqual(
    byName["Newtonsoft.Json"]["bom-ref"],
    "pkg:nuget/Newtonsoft.Json@13.0.3",
  );
  assert.deepStrictEqual(
    byName["Newtonsoft.Json"].evidence.identity.confidence,
    0.5,
  );
  // Partially templated versions are backfilled the same way
  assert.deepStrictEqual(byName.Serilog.version, "2.10.0");
  assert.deepStrictEqual(byName.Serilog.purl, "pkg:nuget/Serilog@2.10.0");
  assert.deepStrictEqual(byName.Serilog.evidence.identity.confidence, 0.5);
  // Missing and empty versions resolved the same way
  assert.deepStrictEqual(byName.bootstrap.version, "5.3.3");
  assert.deepStrictEqual(byName.bootstrap.purl, "pkg:nuget/bootstrap@5.3.3");
  assert.deepStrictEqual(
    byName.bootstrap["bom-ref"],
    "pkg:nuget/bootstrap@5.3.3",
  );
  assert.deepStrictEqual(byName.bootstrap.evidence.identity.confidence, 0.5);
  assert.deepStrictEqual(byName.WebGrease.version, "1.6.0");
  assert.deepStrictEqual(byName.WebGrease.purl, "pkg:nuget/WebGrease@1.6.0");
  // Concrete versions are never overridden by the resolved map,
  // even when they disagree - both versions must be tracked
  assert.deepStrictEqual(byName.Antlr.version, "3.5.0.2");
  assert.deepStrictEqual(byName.Antlr.evidence.identity.confidence, 0.7);
  // Exact-pin ranges are concrete too
  assert.deepStrictEqual(byName["Castle.Core"].version, "4.4.1");
  // A range is a declared constraint, so the installed version resolved from a
  // more precise manifest wins and the constraint is kept as a property
  assert.deepStrictEqual(byName.NUnit.version, "3.14.0");
  assert.deepStrictEqual(byName.NUnit.purl, "pkg:nuget/NUnit@3.14.0");
  assert.deepStrictEqual(
    byName.NUnit.properties.find(
      (p) => p.name === "cdx:nuget:declared_version_range",
    ).value,
    "[3.13.3,4.0)",
  );
  assert.deepStrictEqual(byName.NUnit.evidence.identity.confidence, 0.5);
});

it("get property group text nodes", () => {
  console.log("getPropertyGroupTextNodes");
  assert.deepStrictEqual(getPropertyGroupTextNodes([null]), {});
  assert.deepStrictEqual(
    getPropertyGroupTextNodes(["./test/Directory.Build.props"]),
    {
      Test_MicrosoftAspNetCore_PackageVersion: ["4.8.0"],
      Test_AdaptiveCards_PackageVersion: ["1.0.3"],
    },
  );
});

it("parse cs proj", () => {
  assert.deepStrictEqual(parseCsProjData(null), []);
  let retMap = parseCsProjData(
    readFileSync("./test/sample.csproj", { encoding: "utf-8" }),
    "./test/sample.csproj",
    {},
    true,
    {
      Test_MicrosoftAspNetCore_PackageVersion: ["4.8.0"],
      Test_AdaptiveCards_PackageVersion: ["1.0.3"],
    },
  );
  // An SDK-style project that sets no version builds as 1.0.0, never "latest"
  assert.deepStrictEqual(
    retMap?.parentComponent["bom-ref"],
    "pkg:nuget/sample@1.0.0",
  );
  assert.deepStrictEqual(retMap.pkgList.length, 5);
  assert.deepStrictEqual(retMap.pkgList[0], {
    "bom-ref": "pkg:nuget/Microsoft.AspNetCore.Mvc.NewtonsoftJson@3.1.1",
    group: "",
    name: "Microsoft.AspNetCore.Mvc.NewtonsoftJson",
    version: "3.1.1",
    purl: "pkg:nuget/Microsoft.AspNetCore.Mvc.NewtonsoftJson@3.1.1",
    properties: [{ name: "internal:SrcFile", value: "./test/sample.csproj" }],
    evidence: {
      identity: {
        field: "purl",
        confidence: 0.7,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 0.7,
            value: "./test/sample.csproj",
          },
        ],
      },
    },
  });
  assert.deepStrictEqual(retMap.pkgList[1], {
    "bom-ref": "pkg:nuget/Microsoft.Bot.Builder.Dialogs@4.8.0",
    group: "",
    name: "Microsoft.Bot.Builder.Dialogs",
    version: "4.8.0",
    purl: "pkg:nuget/Microsoft.Bot.Builder.Dialogs@4.8.0",
    properties: [{ name: "internal:SrcFile", value: "./test/sample.csproj" }],
    evidence: {
      identity: {
        field: "purl",
        confidence: 0.7,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 0.7,
            value: "./test/sample.csproj",
          },
        ],
      },
    },
  });
  assert.deepStrictEqual(retMap.pkgList[2], {
    "bom-ref": "pkg:nuget/Microsoft.Bot.Builder.Integration.AspNet.Core@4.8.0",
    group: "",
    name: "Microsoft.Bot.Builder.Integration.AspNet.Core",
    version: "4.8.0",
    purl: "pkg:nuget/Microsoft.Bot.Builder.Integration.AspNet.Core@4.8.0",
    properties: [{ name: "internal:SrcFile", value: "./test/sample.csproj" }],
    evidence: {
      identity: {
        field: "purl",
        confidence: 0.7,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 0.7,
            value: "./test/sample.csproj",
          },
        ],
      },
    },
  });
  assert.deepStrictEqual(retMap.pkgList[4], {
    "bom-ref": "pkg:nuget/AdaptiveCards@1.0.3",
    group: "",
    name: "AdaptiveCards",
    version: "1.0.3",
    purl: "pkg:nuget/AdaptiveCards@1.0.3",
    properties: [{ name: "internal:SrcFile", value: "./test/sample.csproj" }],
    evidence: {
      identity: {
        field: "purl",
        confidence: 0.7,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 0.7,
            value: "./test/sample.csproj",
          },
        ],
      },
    },
  });
  assert.deepStrictEqual(retMap?.parentComponent.properties, [
    { name: "cdx:dotnet:target_framework", value: "netcoreapp3.1" },
  ]);
  retMap = parseCsProjData(
    readFileSync("./test/data/WindowsFormsApplication1.csproj", {
      encoding: "utf-8",
    }),
  );
  // The MSBuild OutputType is a property, not a purl qualifier: nuget does not
  // define `output_type`, so the old purl was invalid.
  assert.deepStrictEqual(retMap.parentComponent, {
    type: "application",
    properties: [
      { name: "cdx:dotnet:output_type", value: "WinExe" },
      {
        name: "cdx:dotnet:project_guid",
        value: "{3336A23A-6F2C-46D4-89FA-93C726CEB23D}",
      },
      {
        name: "internal:Namespaces",
        value: "WindowsFormsApplication1",
      },
      { name: "cdx:dotnet:target_framework", value: "v4.8" },
    ],
    name: "WindowsFormsApplication1",
    version: "8.0.30703",
    purl: "pkg:nuget/WindowsFormsApplication1@8.0.30703",
    "bom-ref": "pkg:nuget/WindowsFormsApplication1@8.0.30703",
  });
  assert.deepStrictEqual(retMap.pkgList.length, 53);
  assert.deepStrictEqual(retMap.pkgList[0], {
    group: "",
    name: "activeup.net.common",
    purl: "pkg:nuget/activeup.net.common",
    "bom-ref": "pkg:nuget/activeup.net.common",
    properties: [
      {
        name: "cdx:dotnet:hint_path",
        value: "..\\activeup.net.common.dll",
      },
      {
        name: "internal:PackageFiles",
        value: "activeup.net.common.dll",
      },
    ],
  });
  // A reference with only an inline assembly version (HtmlAgilityPack 1.4.6.0)
  // names no package release, so its purl stays versionless.
  assert.deepStrictEqual(
    retMap.pkgList
      .find((p) => p.name === "HtmlAgilityPack")
      .properties.find((p) => p.name === "cdx:dotnet:assembly_version").value,
    "1.4.6.0",
  );
  assert.deepStrictEqual(retMap.dependencies, [
    {
      dependsOn: [
        "pkg:nuget/BouncyCastle@1.7.0",
        "pkg:nuget/Bunifu_UI_v1.5.3",
        "pkg:nuget/Google.Apis.Auth@1.10.0",
        "pkg:nuget/Google.Apis.Calendar.v3",
        "pkg:nuget/Google.Apis.Core@1.10.0",
        "pkg:nuget/Google.Apis.Oauth2.v2",
        "pkg:nuget/Google.Apis.Sheets.v4@1.35.2.1356",
        "pkg:nuget/Google.Apis.Tasks.v1",
        "pkg:nuget/Google.Apis@1.10.0",
        "pkg:nuget/Google.GData.Apps",
        "pkg:nuget/Google.GData.Client",
        "pkg:nuget/Google.GData.Contacts",
        "pkg:nuget/Google.GData.Extensions",
        "pkg:nuget/Google.GData.Spreadsheets",
        "pkg:nuget/HtmlAgilityPack",
        "pkg:nuget/MailKit",
        "pkg:nuget/MaterialMessageBox@1.0.0.11",
        "pkg:nuget/Microsoft.Bcl.Async@1.0.168",
        "pkg:nuget/Microsoft.Bcl@1.1.10",
        "pkg:nuget/Microsoft.CSharp",
        "pkg:nuget/Microsoft.Net.Http@2.2.29",
        "pkg:nuget/Microsoft.VisualBasic",
        "pkg:nuget/MimeKit",
        "pkg:nuget/NUnit@3.10.1",
        "pkg:nuget/Newtonsoft.Json@7.0.1",
        "pkg:nuget/Proxy",
        "pkg:nuget/S22.Imap",
        "pkg:nuget/SKGL",
        "pkg:nuget/Selenium.WebDriver@3.13.1",
        "pkg:nuget/System",
        "pkg:nuget/System.Core",
        "pkg:nuget/System.Data",
        "pkg:nuget/System.Data.DataSetExtensions",
        "pkg:nuget/System.Deployment",
        "pkg:nuget/System.Drawing",
        "pkg:nuget/System.Management",
        "pkg:nuget/System.Net",
        "pkg:nuget/System.Windows.Forms",
        "pkg:nuget/System.Xml",
        "pkg:nuget/System.Xml.Linq",
        "pkg:nuget/Zlib.Portable.Signed@1.11.0",
        "pkg:nuget/activeup.net.common",
        "pkg:nuget/activeup.net.imap4",
        "pkg:nuget/log4net@2.0.3",
      ],
      ref: "pkg:nuget/WindowsFormsApplication1@8.0.30703",
    },
  ]);
  assert.deepStrictEqual(retMap?.parentComponent.properties, [
    { name: "cdx:dotnet:output_type", value: "WinExe" },
    {
      name: "cdx:dotnet:project_guid",
      value: "{3336A23A-6F2C-46D4-89FA-93C726CEB23D}",
    },
    {
      name: "internal:Namespaces",
      value: "WindowsFormsApplication1",
    },
    {
      name: "cdx:dotnet:target_framework",
      value: "v4.8",
    },
  ]);
  retMap = parseCsProjData(
    readFileSync("./test/data/Server.csproj", {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(retMap.parentComponent, {
    type: "library",
    properties: [
      {
        name: "cdx:dotnet:project_guid",
        value: "{6BA9F9E1-E43C-489D-A3B4-8916CA2D4C5F}",
      },
      { name: "internal:Namespaces", value: "OutputMgr.Server" },
      { name: "cdx:dotnet:target_framework", value: "v4.8" },
    ],
    name: "Server",
    version: "9.0.21022",
    purl: "pkg:nuget/Server@9.0.21022",
    "bom-ref": "pkg:nuget/Server@9.0.21022",
  });
  assert.deepStrictEqual(retMap.pkgList.length, 34);
  assert.deepStrictEqual(retMap?.parentComponent.properties, [
    {
      name: "cdx:dotnet:project_guid",
      value: "{6BA9F9E1-E43C-489D-A3B4-8916CA2D4C5F}",
    },
    {
      name: "internal:Namespaces",
      value: "OutputMgr.Server",
    },
    {
      name: "cdx:dotnet:target_framework",
      value: "v4.8",
    },
  ]);
  retMap = parseCsProjData(
    readFileSync("./test/data/Logging.csproj", {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(retMap?.parentComponent["bom-ref"], undefined);
  assert.deepStrictEqual(retMap?.parentComponent.properties, [
    { name: "internal:Namespaces", value: "Sample.OData" },
    { name: "cdx:dotnet:target_framework", value: "$(TargetFrameworks);" },
  ]);
});

it("parse Directory.Packages.props central versions", () => {
  const versions = parseDirectoryPackagesProps(
    "./test/data/csharp-mixed-manifests/CentralPackageManagement/Directory.Packages.props",
  );
  // Keys are lowercased because NuGet package ids are case-insensitive
  assert.deepStrictEqual(versions.wix, "3.14.1");
  assert.deepStrictEqual(versions["newtonsoft.json"], "13.0.3");
  // A later Update entry overrides the version an earlier Include declared
  assert.deepStrictEqual(versions.nunit, "4.0.1");
  // An explicit opt-out makes the PackageVersion entries inert
  assert.deepStrictEqual(
    parseDirectoryPackagesProps(
      "./test/data/csharp-mixed-manifests/CpmDisabled/Directory.Packages.props",
    ),
    {},
  );
  // A missing file must not throw
  assert.deepStrictEqual(
    parseDirectoryPackagesProps("./test/data/no-such-Directory.Packages.props"),
    {},
  );
});

it("find central package versions by walking up from a project file", () => {
  const projFile =
    "./test/data/csharp-mixed-manifests/CentralPackageManagement/src/App/App.csproj";
  // The props file is two directories above the project, and above the directory a
  // user would typically point cdxgen at
  const cache = {};
  const versions = getCentralPackageVersions(projFile, cache);
  assert.deepStrictEqual(versions.serilog, "3.1.1");
  // The cache is keyed by props file so sibling projects parse it once
  assert.deepStrictEqual(Object.keys(cache).length, 1);
  assert.deepStrictEqual(getCentralPackageVersions(projFile, cache), versions);
  assert.deepStrictEqual(Object.keys(cache).length, 1);
  // A sibling project under a directory already walked is answered from the
  // cache without a new entry. The project file itself is never read here.
  assert.strictEqual(
    getCentralPackageVersions(
      "./test/data/csharp-mixed-manifests/CentralPackageManagement/src/Other.csproj",
      cache,
    ),
    versions,
  );
  assert.deepStrictEqual(Object.keys(cache).length, 1);
  // A miss is remembered for the scan too, and does not hide a props file that
  // sits above a different project
  const missCache = {};
  assert.deepStrictEqual(
    getCentralPackageVersions("./test/data/Logging.csproj", missCache),
    {},
  );
  assert.deepStrictEqual(Object.keys(missCache).length, 0);
  assert.deepStrictEqual(
    getCentralPackageVersions(projFile, missCache).serilog,
    "3.1.1",
  );
  assert.deepStrictEqual(Object.keys(missCache).length, 1);
  // A project with no Directory.Packages.props anywhere above it resolves to nothing
  assert.deepStrictEqual(
    getCentralPackageVersions("./test/data/Logging.csproj"),
    {},
  );
  assert.deepStrictEqual(getCentralPackageVersions(undefined), {});
});

it("checks each directory for Directory.Packages.props once per scan", () => {
  // The projects of a scan share the walk: a directory a walk has passed
  // through is not checked again for the next project below it.
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-dotnet-cpm-walk-"));
  try {
    const deep = join(tempDir, "a", "b", "c");
    mkdirSync(deep, { recursive: true });
    const cache = {};
    assert.deepStrictEqual(
      getCentralPackageVersions(join(deep, "One.csproj"), cache),
      {},
    );
    writeFileSync(
      join(tempDir, "a", "Directory.Packages.props"),
      `<Project><PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup><ItemGroup><PackageVersion Include="Serilog" Version="3.1.1" /></ItemGroup></Project>`,
    );
    // Answered from the walk the first project made
    assert.deepStrictEqual(
      getCentralPackageVersions(join(deep, "Two.csproj"), cache),
      {},
    );
    // Another scan walks again and finds the file
    assert.strictEqual(
      getCentralPackageVersions(join(deep, "Two.csproj"), {}).serilog,
      "3.1.1",
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("central package versions above the scan root come only from allowed paths", () => {
  const cpmDir = resolve(
    "./test/data/csharp-mixed-manifests/CentralPackageManagement",
  );
  const scanRoot = join(cpmDir, "src", "App");
  const projFile = join(scanRoot, "App.csproj");
  const original = process.env.CDXGEN_SERVER_ALLOWED_PATHS;
  try {
    // The props file is above both the scanned directory and the allowed path
    process.env.CDXGEN_SERVER_ALLOWED_PATHS = join(cpmDir, "src");
    const cache = {};
    assert.deepStrictEqual(
      getCentralPackageVersions(projFile, cache, scanRoot),
      {},
    );
    assert.deepStrictEqual(cache, {});
    assert.deepStrictEqual(getCentralPackageVersions(projFile), {});
    // An allowed path that covers the props file keeps the walk going
    process.env.CDXGEN_SERVER_ALLOWED_PATHS = cpmDir;
    assert.deepStrictEqual(
      getCentralPackageVersions(projFile, {}, scanRoot).serilog,
      "3.1.1",
    );
    // The scanned tree is read even when no allowed path covers it, as with a
    // repository cloned to the temp directory
    process.env.CDXGEN_SERVER_ALLOWED_PATHS = join(tmpdir(), "cdxgen-allowed");
    assert.deepStrictEqual(
      getCentralPackageVersions(projFile, {}, cpmDir).serilog,
      "3.1.1",
    );
    assert.deepStrictEqual(
      getCentralPackageVersions(projFile, {}, scanRoot),
      {},
    );
  } finally {
    if (original === undefined) {
      delete process.env.CDXGEN_SERVER_ALLOWED_PATHS;
    } else {
      process.env.CDXGEN_SERVER_ALLOWED_PATHS = original;
    }
  }
});

it("parse cs proj resolves central package management versions", () => {
  const projFile =
    "./test/data/csharp-mixed-manifests/CentralPackageManagement/src/App/App.csproj";
  const retMap = parseCsProjData(
    readFileSync(projFile, { encoding: "utf-8" }),
    projFile,
    {},
    false,
    {},
    getCentralPackageVersions(projFile),
  );
  const byName = {};
  for (const p of retMap.pkgList) {
    byName[p.name] = p;
  }
  // A PackageReference with no Version attribute at all - the CPM case from #4303
  assert.deepStrictEqual(byName.WiX.version, "3.14.1");
  assert.deepStrictEqual(byName.WiX.purl, "pkg:nuget/WiX@3.14.1");
  assert.deepStrictEqual(byName.WiX["bom-ref"], "pkg:nuget/WiX@3.14.1");
  assert.deepStrictEqual(byName.Serilog.version, "3.1.1");
  // Lookup is case-insensitive against the central declaration
  assert.deepStrictEqual(byName["Newtonsoft.Json"].version, "13.0.3");
  // VersionOverride wins over the central version
  assert.deepStrictEqual(byName.Moq.version, "4.18.4");
  assert.deepStrictEqual(byName.NUnit.version, "4.0.1");
  // A package that is not declared centrally must still be tracked, and must not
  // get a purl containing @undefined
  assert.deepStrictEqual(byName["Unlisted.Package"].version, undefined);
  assert.deepStrictEqual(
    byName["Unlisted.Package"].purl,
    "pkg:nuget/Unlisted.Package",
  );
  assert.deepStrictEqual(
    byName["Unlisted.Package"]["bom-ref"],
    "pkg:nuget/Unlisted.Package",
  );
  // Versions already resolved from a precise manifest stay authoritative, since a
  // central declaration can be a floating range
  const withResolved = parseCsProjData(
    readFileSync(projFile, { encoding: "utf-8" }),
    projFile,
    { WiX: "3.11.2" },
    false,
    {},
    getCentralPackageVersions(projFile),
  );
  assert.deepStrictEqual(
    withResolved.pkgList.find((p) => p.name === "WiX").version,
    "3.11.2",
  );
});

it("parse cs proj assembly references state no version they cannot back up", () => {
  // #4359: a `<Reference>` names an assembly, so the project states no package
  // version. The component must not state one either - a version in the field
  // with none in the purl is one package described two ways, and a scanner range
  // matching on the versionless purl reports every advisory against the name.
  const projFile =
    "./test/data/csharp-mixed-manifests/AssemblyReferences/src/App/App.csproj";
  const retMap = parseCsProjData(
    readFileSync(projFile, { encoding: "utf-8" }),
    projFile,
    {},
    false,
    {},
    getCentralPackageVersions(projFile),
  );
  const byName = {};
  for (const p of retMap.pkgList) {
    byName[p.name] = p;
  }
  assert.deepStrictEqual(byName["Newtonsoft.Json"].version, undefined);
  assert.deepStrictEqual(
    byName["Newtonsoft.Json"].purl,
    "pkg:nuget/Newtonsoft.Json",
  );
  assert.deepStrictEqual(
    byName["Newtonsoft.Json"]["bom-ref"],
    "pkg:nuget/Newtonsoft.Json",
  );
  // A central pin applies to PackageReference, not to an assembly reference: the
  // assembly resolves from a lib folder or the GAC, and the project never says it
  // came from that package.
  assert.deepStrictEqual(
    byName["Newtonsoft.Json"].properties.find(
      (p) => p.name === "cdx:dotnet:target_framework",
    ),
    undefined,
  );
  // A framework assembly on net48 is serviced through the OS. The target
  // framework is recorded so the component stays explainable.
  assert.deepStrictEqual(byName["System.Net.Http"].version, undefined);
  assert.deepStrictEqual(
    byName["System.Net.Http"].purl,
    "pkg:nuget/System.Net.Http",
  );
  assert.deepStrictEqual(
    byName["System.Net.Http"].properties.find(
      (p) => p.name === "cdx:dotnet:target_framework",
    ).value,
    "net48",
  );
  // An inline assembly version is the assembly's, not the package's: log4net
  // 2.0.15.0 ships in more than one package release, and Newtonsoft.Json 13.0.3
  // ships assembly 13.0.0.0. It is kept as a property, out of the purl.
  assert.deepStrictEqual(byName.log4net.version, undefined);
  assert.deepStrictEqual(byName.log4net.purl, "pkg:nuget/log4net");
  assert.deepStrictEqual(
    byName.log4net.properties.find(
      (p) => p.name === "cdx:dotnet:assembly_version",
    ).value,
    "2.0.15.0",
  );
  // An unresolvable MSBuild property is kept as a declaration, not as a version
  assert.deepStrictEqual(byName["FSharp.Core"].version, undefined);
  assert.deepStrictEqual(byName["FSharp.Core"].purl, "pkg:nuget/FSharp.Core");
  assert.deepStrictEqual(
    byName["FSharp.Core"].properties.find(
      (p) => p.name === "cdx:nuget:declared_version_range",
    ).value,
    "$(TargetFSharpCoreVersion)",
  );
  // Every component agrees with itself
  for (const p of retMap.pkgList) {
    assert.deepStrictEqual(p["bom-ref"], p.purl);
    assert.deepStrictEqual(p.purl.endsWith("@undefined"), false);
    if (p.version) {
      assert.deepStrictEqual(p.purl, `pkg:nuget/${p.name}@${p.version}`);
    }
  }
  // The sibling project's PackageReference does resolve centrally, and a range
  // there is a constraint rather than an installed version
  const libFile =
    "./test/data/csharp-mixed-manifests/AssemblyReferences/src/Lib/Lib.csproj";
  const libMap = parseCsProjData(
    readFileSync(libFile, { encoding: "utf-8" }),
    libFile,
    {},
    false,
    {},
    getCentralPackageVersions(libFile),
  );
  const libByName = {};
  for (const p of libMap.pkgList) {
    libByName[p.name] = p;
  }
  assert.deepStrictEqual(libByName["Newtonsoft.Json"].version, "12.0.3");
  assert.deepStrictEqual(
    libByName["Newtonsoft.Json"].purl,
    "pkg:nuget/Newtonsoft.Json@12.0.3",
  );
  assert.deepStrictEqual(libByName.NUnit.version, undefined);
  assert.deepStrictEqual(libByName.NUnit.purl, "pkg:nuget/NUnit");
  assert.deepStrictEqual(
    libByName.NUnit.properties.find(
      (p) => p.name === "cdx:nuget:declared_version_range",
    ).value,
    "[3.13.3,4.0)",
  );
});

it("parse cs proj hint path", () => {
  const retMap = parseCsProjData(
    readFileSync("./test/data/issue-2156/demo.csproj", {
      encoding: "utf-8",
    }),
  );
  assert.deepStrictEqual(retMap.pkgList.length, 36);
  assert.deepStrictEqual(retMap.pkgList[0], {
    "bom-ref": "pkg:nuget/Auth0.AuthenticationApi@7.26.1",
    group: "",
    name: "Auth0.AuthenticationApi",
    properties: [
      {
        name: "cdx:dotnet:assembly_version",
        value: "7.26.1.0",
      },
      {
        name: "cdx:dotnet:hint_path",
        value:
          "..\\packages\\Auth0.AuthenticationApi.7.26.1\\lib\\net462\\Auth0.AuthenticationApi.dll",
      },
      {
        name: "internal:PackageFiles",
        value: "Auth0.AuthenticationApi.dll",
      },
    ],
    purl: "pkg:nuget/Auth0.AuthenticationApi@7.26.1",
    version: "7.26.1",
  });
});

it("parse a project.assets.json whose sections repeat one package many times", () => {
  // One package listed under many frameworks, and many declared dependencies
  // in one framework: every file of the package and every declared id must
  // still reach the result.
  const count = 5000;
  const assetsFile = "/src/App/obj/project.assets.json";
  const targets = {};
  for (let i = 0; i < count; i++) {
    targets[`net${i}.0`] = { "Pkg/1.0.0": { type: "package" } };
  }
  const files = Array.from({ length: count }, (_, i) => `lib/net8.0/A${i}.dll`);
  const manyTargets = parseCsProjAssetsData(
    JSON.stringify({
      version: 3,
      targets,
      libraries: { "Pkg/1.0.0": { type: "package", files } },
      project: { restore: { projectName: "App" } },
    }),
    assetsFile,
  );
  assert.strictEqual(manyTargets.pkgList.length, count + 1);
  const packageFiles = manyTargets.pkgList[count].properties.find(
    (property) => property.name === "internal:PackageFiles",
  ).value;
  assert.ok(packageFiles.startsWith("A0.dll, A1.dll, "));
  assert.ok(packageFiles.endsWith(`, A${count - 1}.dll`));
  const packages = {};
  for (let i = 0; i < count; i++) {
    packages[`P${i}/1.0.${i}`] = { type: "package" };
  }
  const manyDeclared = parseCsProjAssetsData(
    JSON.stringify({
      version: 3,
      targets: { "net8.0": packages },
      libraries: {},
      projectFileDependencyGroups: {
        "net8.0": Array.from({ length: count }, (_, i) => `p${i} >= 1.0.0`),
      },
      project: { restore: { projectName: "App" } },
    }),
    assetsFile,
  );
  const rootDeps = manyDeclared.dependenciesList[0].dependsOn;
  assert.strictEqual(rootDeps.length, count);
  // A declared id matches its installed package whatever its case.
  assert.ok(rootDeps.includes(`pkg:nuget/P${count - 1}@1.0.${count - 1}`));
});

it("does not give a reference a text too long to be a version", () => {
  // One resolved version or property value serves every reference that leaves
  // its own version open, and each of them builds a purl and a bom-ref from it
  const tooLong = "1".repeat(1025);
  const resolved = { a: tooLong, b: "1".repeat(1024) };
  const dep_list = parseCsPkgData(
    '<packages><package id="a"/><package id="b"/></packages>',
    "packages.config",
    resolved,
  );
  assert.deepStrictEqual(dep_list[0].version, undefined);
  assert.deepStrictEqual(dep_list[0].purl, "pkg:nuget/a");
  assert.deepStrictEqual(dep_list[0]["bom-ref"], "pkg:nuget/a");
  assert.deepStrictEqual(dep_list[1].version, resolved.b);
  assert.deepStrictEqual(dep_list[1].purl, `pkg:nuget/b@${resolved.b}`);
  const retMap = parseCsProjData(
    '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>' +
      '<PackageReference Include="a"/><PackageReference Include="b"/>' +
      '<PackageReference Include="c" Version="$(V)"/>' +
      "</ItemGroup></Project>",
    "sample.csproj",
    resolved,
    false,
    { V: [tooLong] },
  );
  assert.deepStrictEqual(
    retMap.pkgList.map((p) => p.purl),
    ["pkg:nuget/a", `pkg:nuget/b@${resolved.b}`, "pkg:nuget/c"],
  );
  assert.deepStrictEqual(retMap.pkgList[0].version, undefined);
  // Nor is the text kept on each reference as the range it declares
  for (const pkg of retMap.pkgList) {
    assert.deepStrictEqual(
      pkg.properties.find((p) => p.name === "cdx:nuget:declared_version_range"),
      undefined,
    );
  }
  assert.strictEqual(lookupNugetVersion(resolved, "a"), undefined);
});

it("keeps an overlong version out of lock, assets, paket and nuspec components", () => {
  const tooLong = "1".repeat(1025);
  const lock = parseCsPkgLockData(
    JSON.stringify({
      version: 1,
      dependencies: {
        "net8.0": {
          a: { type: "Direct", resolved: tooLong },
          b: { type: "Direct", resolved: "1.0.0", dependencies: { a: "1.0" } },
        },
      },
    }),
    "packages.lock.json",
  );
  assert.deepStrictEqual(
    lock.pkgList.map((p) => p.purl),
    ["pkg:nuget/a", "pkg:nuget/b@1.0.0"],
  );
  assert.deepStrictEqual(lock.dependenciesList[1].dependsOn, ["pkg:nuget/a"]);
  const assets = parseCsProjAssetsData(
    JSON.stringify({
      version: 3,
      targets: {
        "net8.0": {
          [`a/${tooLong}`]: { type: "package" },
          "b/1.0.0": { type: "package", dependencies: { a: "1.0" } },
        },
      },
      libraries: {},
      projectFileDependencyGroups: {},
    }),
    "project.assets.json",
  );
  assert.deepStrictEqual(
    assets.pkgList.map((p) => p.purl),
    ["pkg:nuget/a", "pkg:nuget/b@1.0.0"],
  );
  const paket = parsePaketLockData(
    `NUGET\n  remote: https://api.nuget.org/v3/index.json\n    a (1.${tooLong})\n    b (1.0.0)\n      a (>= 1.0)\n`,
    "paket.lock",
  );
  assert.deepStrictEqual(
    paket.pkgList.map((p) => p.purl),
    ["pkg:nuget/a", "pkg:nuget/b@1.0.0"],
  );
  // A nuspec can leave anything out, and names nothing without an id
  const bare = parseNuspecData(
    "a.nupkg",
    "<package><metadata><id>A</id><version>1.0.0</version></metadata></package>",
  ).pkgList[0];
  assert.deepStrictEqual(
    [bare.purl, bare.description],
    ["pkg:nuget/A@1.0.0", undefined],
  );
  for (const metadata of [
    "",
    "<metadata/>",
    "<metadata><id>A</id></metadata>",
  ]) {
    assert.deepStrictEqual(
      parseNuspecData("a.nupkg", `<package>${metadata}</package>`).pkgList,
      [],
    );
  }
  const nuspec = parseNuspecData(
    "long.nupkg",
    `<package><metadata><id>a</id><version>${tooLong}</version><description>d</description></metadata></package>`,
  );
  assert.deepStrictEqual(nuspec.pkgList[0].version, undefined);
  assert.deepStrictEqual(nuspec.pkgList[0].purl, "pkg:nuget/a");
});

it("logs a dropped overlong NuGet version once for each file", async () => {
  const tooLong = "1".repeat(1025);
  const messages = [];
  const { parseCsPkgLockData: parseLock } = await esmock(
    "./parsers-dotnet.js",
    {
      "../core/logger.js": {
        thoughtLog: (message) => messages.push(message),
      },
    },
  );
  const lockText = JSON.stringify({
    version: 1,
    dependencies: {
      "net8.0": {
        a: { type: "Direct", resolved: tooLong },
        b: { type: "Direct", resolved: tooLong },
        c: { type: "Direct", resolved: "1.0.0" },
      },
    },
  });
  parseLock(lockText, "first.packages.lock.json");
  parseLock(lockText, "first.packages.lock.json");
  const dropped = () => messages.filter((m) => m.includes("NuGet version"));
  assert.strictEqual(dropped().length, 1);
  assert.ok(dropped()[0].includes("first.packages.lock.json"));
  parseLock(lockText, "second.packages.lock.json");
  assert.strictEqual(dropped().length, 2);
});

it("keeps a long framework or group name out of the version lookups", () => {
  // The name is scanned text, so the lookups must not copy it per package
  const framework = "x".repeat(300000);
  const targets = {};
  for (let index = 0; index < 50; index++) {
    targets[`p${index}/1.0.${index}`] = {
      type: "package",
      dependencies: index ? { [`p${index - 1}`]: "1.0" } : undefined,
    };
  }
  const assets = parseCsProjAssetsData(
    JSON.stringify({
      version: 3,
      targets: { [framework]: targets },
      libraries: {},
      projectFileDependencyGroups: {},
    }),
    "project.assets.json",
  );
  assert.deepStrictEqual(assets.pkgList.length, 50);
  const edge = assets.dependenciesList.find((d) => d.ref.endsWith("p7@1.0.7"));
  assert.deepStrictEqual(edge.dependsOn, ["pkg:nuget/p6@1.0.6"]);
  const paket = parsePaketLockData(
    `GROUP ${framework}\nNUGET\n  remote: https://api.nuget.org/v3/index.json\n    a (1.0.0)\n    b (1.0.0)\n      a (>= 1.0)\n`,
    "paket.lock",
  );
  assert.deepStrictEqual(paket.dependenciesList[1].dependsOn, [
    "pkg:nuget/a@1.0.0",
  ]);
});

it("parse project.assets.json", () => {
  assert.deepStrictEqual(parseCsProjAssetsData(null), {
    dependenciesList: [],
    pkgList: [],
  });
  let dep_list = parseCsProjAssetsData(
    readFileSync("./test/data/project.assets.json", { encoding: "utf-8" }),
    "./test/data/project.assets.json",
  );
  assert.deepStrictEqual(dep_list["pkgList"].length, 302);
  assert.deepStrictEqual(dep_list["pkgList"][0], {
    "bom-ref": "pkg:nuget/Castle.Core.Tests@0.0.0",
    purl: "pkg:nuget/Castle.Core.Tests@0.0.0",
    group: "",
    name: "Castle.Core.Tests",
    type: "application",
    version: "0.0.0",
  });
  assert.deepStrictEqual(dep_list["dependenciesList"].length, 302);
  assert.deepStrictEqual(dep_list["dependenciesList"][0], {
    dependsOn: [
      "pkg:nuget/Castle.Core-NLog@0.0.0",
      "pkg:nuget/Castle.Core-Serilog@0.0.0",
      "pkg:nuget/Castle.Core-log4net@0.0.0",
      "pkg:nuget/Castle.Core@0.0.0",
      "pkg:nuget/Microsoft.NET.Test.Sdk@17.1.0",
      "pkg:nuget/Microsoft.NETCore.App@2.1.0",
      "pkg:nuget/Microsoft.NETFramework.ReferenceAssemblies@1.0.0",
      "pkg:nuget/NLog@4.5.0",
      "pkg:nuget/NUnit.Console@3.11.1",
      "pkg:nuget/NUnit3TestAdapter@3.16.1",
      "pkg:nuget/NUnitLite@3.13.3",
      "pkg:nuget/PublicApiGenerator@10.1.2",
      "pkg:nuget/Serilog.Sinks.TextWriter@2.0.0",
      "pkg:nuget/Serilog@2.0.0",
      "pkg:nuget/System.Net.NameResolution@4.3.0",
      "pkg:nuget/System.Net.Primitives@4.3.0",
      "pkg:nuget/System.Security.Permissions@4.7.0",
      "pkg:nuget/System.Security.Permissions@6.0.0",
      "pkg:nuget/log4net@2.0.13",
    ],
    ref: "pkg:nuget/Castle.Core.Tests@0.0.0",
  });
  dep_list = parseCsProjAssetsData(
    readFileSync("./test/data/project.assets1.json", { encoding: "utf-8" }),
    "./test/data/project.assets1.json",
  );
  assert.deepStrictEqual(dep_list["pkgList"].length, 43);
  assert.deepStrictEqual(dep_list["pkgList"][0], {
    "bom-ref": "pkg:nuget/Podcast.Server@1.0.0",
    purl: "pkg:nuget/Podcast.Server@1.0.0",
    group: "",
    name: "Podcast.Server",
    type: "application",
    version: "1.0.0",
  });
  /*
  const pkgList = addEvidenceForDotnet(
    dep_list.pkgList,
    "./test/data/dosai-methods.json"
  );
  assert.deepStrictEqual(pkgList.length, 43);
  */
});

it("parse packages.lock.json", () => {
  assert.deepStrictEqual(parseCsPkgLockData(null), {
    dependenciesList: [],
    pkgList: [],
    rootList: [],
  });
  let dep_list = parseCsPkgLockData(
    readFileSync("./test/data/packages.lock.json", { encoding: "utf-8" }),
    "./test/data/packages.lock.json",
  );
  assert.deepStrictEqual(dep_list["pkgList"].length, 14);
  assert.deepStrictEqual(dep_list["pkgList"][0], {
    group: "",
    name: "Antlr",
    version: "3.5.0.2",
    purl: "pkg:nuget/Antlr@3.5.0.2",
    "bom-ref": "pkg:nuget/Antlr@3.5.0.2",
    _integrity:
      "sha512-CSfrVuDVMx3OrQhT84zed+tOdM1clljyRLWWlQM22fJsmG836RVDGQlE6tzysXh8X8p9UjkHbLr6OqEIVhtdEA==",
    properties: [
      { name: "internal:SrcFile", value: "./test/data/packages.lock.json" },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/packages.lock.json",
          },
        ],
      },
    },
  });
  dep_list = parseCsPkgLockData(
    readFileSync("./test/data/packages2.lock.json", { encoding: "utf-8" }),
    "./test/data/packages2.lock.json",
  );
  assert.deepStrictEqual(dep_list["pkgList"].length, 34);
  assert.deepStrictEqual(dep_list["dependenciesList"].length, 34);
  assert.deepStrictEqual(dep_list["pkgList"][0], {
    group: "",
    name: "McMaster.Extensions.Hosting.CommandLine",
    version: "4.0.1",
    purl: "pkg:nuget/McMaster.Extensions.Hosting.CommandLine@4.0.1",
    "bom-ref": "pkg:nuget/McMaster.Extensions.Hosting.CommandLine@4.0.1",
    _integrity:
      "sha512-pZJF/zeXT3OC+3GUNO9ZicpCO9I7wYLmj0E2qPR8CRA6iUs0kGu6SCkmraB1sITx4elcVjMLiZDGMsBVMqaPhg==",
    properties: [
      { name: "internal:SrcFile", value: "./test/data/packages2.lock.json" },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/packages2.lock.json",
          },
        ],
      },
    },
  });
  assert.deepStrictEqual(dep_list["dependenciesList"][0], {
    ref: "pkg:nuget/McMaster.Extensions.Hosting.CommandLine@4.0.1",
    dependsOn: [
      "pkg:nuget/McMaster.Extensions.CommandLineUtils@4.0.1",
      "pkg:nuget/Microsoft.Extensions.Hosting.Abstractions@6.0.0",
      "pkg:nuget/Microsoft.Extensions.Logging.Abstractions@6.0.0",
    ],
  });
  dep_list = parseCsPkgLockData(
    readFileSync("./test/data/packages3.lock.json", { encoding: "utf-8" }),
    "./test/data/packages3.lock.json",
  );
  assert.deepStrictEqual(dep_list["pkgList"].length, 15);
  assert.deepStrictEqual(dep_list["pkgList"][1], {
    group: "",
    name: "FSharp.Core",
    version: "4.5.2",
    purl: "pkg:nuget/FSharp.Core@4.5.2",
    "bom-ref": "pkg:nuget/FSharp.Core@4.5.2",
    _integrity:
      "sha512-apbdQOjzsjQ637kTWQuW29jqwY18jsHMyNC5A+TPJZKFEIE2cIfQWf3V7+mXrxlbX69BueYkv293/g70wuXuRw==",
    properties: [
      { name: "internal:SrcFile", value: "./test/data/packages3.lock.json" },
    ],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/packages3.lock.json",
          },
        ],
      },
    },
  });
  assert.deepStrictEqual(dep_list["dependenciesList"].length, 15);
});

it("parse paket.lock", () => {
  assert.deepStrictEqual(parsePaketLockData(null), {
    pkgList: [],
    dependenciesList: [],
  });
  const dep_list = parsePaketLockData(
    readFileSync("./test/data/paket.lock", { encoding: "utf-8" }),
    "./test/data/paket.lock",
  );
  assert.deepStrictEqual(dep_list.pkgList.length, 13);
  assert.deepStrictEqual(dep_list.pkgList[0], {
    group: "",
    name: "0x53A.ReferenceAssemblies.Paket",
    version: "0.2",
    purl: "pkg:nuget/0x53A.ReferenceAssemblies.Paket@0.2",
    "bom-ref": "pkg:nuget/0x53A.ReferenceAssemblies.Paket@0.2",
    properties: [{ name: "internal:SrcFile", value: "./test/data/paket.lock" }],
    evidence: {
      identity: {
        field: "purl",
        confidence: 1,
        methods: [
          {
            technique: "manifest-analysis",
            confidence: 1,
            value: "./test/data/paket.lock",
          },
        ],
      },
    },
  });
  assert.deepStrictEqual(dep_list.dependenciesList.length, 13);
  assert.deepStrictEqual(dep_list.dependenciesList[2], {
    ref: "pkg:nuget/FSharp.Compiler.Service@17.0.1",
    dependsOn: [
      "pkg:nuget/System.Collections.Immutable@1.4",
      "pkg:nuget/System.Reflection.Metadata@1.5",
    ],
  });
});

it("parse .net cs proj", () => {
  assert.deepStrictEqual(parseCsProjData(null), []);
  const retMap = parseCsProjData(
    readFileSync("./test/data/sample-dotnet.csproj", { encoding: "utf-8" }),
  );
  assert.deepStrictEqual(retMap.parentComponent, {
    type: "library",
    properties: [
      { name: "internal:Namespaces", value: "Calculator" },
      { name: "cdx:dotnet:target_framework", value: "v4.6.2" },
    ],
    name: "Calculator",
    // A legacy project that states no version gets a versionless purl
    purl: "pkg:nuget/Calculator",
    "bom-ref": "pkg:nuget/Calculator",
  });
  assert.deepStrictEqual(retMap.pkgList.length, 19);
  assert.deepStrictEqual(retMap.pkgList[0], {
    "bom-ref": "pkg:nuget/Antlr@3.5.0.2",
    group: "",
    name: "Antlr",
    properties: [
      {
        name: "cdx:dotnet:assembly_name",
        value: "Antlr3.Runtime",
      },
      {
        name: "cdx:dotnet:assembly_version",
        value: "3.5.0.2",
      },
      {
        name: "cdx:dotnet:hint_path",
        value: "..\\packages\\Antlr.3.5.0.2\\lib\\Antlr3.Runtime.dll",
      },
      {
        name: "internal:PackageFiles",
        value: "Antlr3.Runtime.dll",
      },
    ],
    purl: "pkg:nuget/Antlr@3.5.0.2",
    version: "3.5.0.2",
  });
  for (const apkg of retMap.pkgList) {
    if (
      (apkg.name.startsWith("System.") ||
        apkg.name.startsWith("Mono.") ||
        apkg.name.startsWith("Microsoft.")) &&
      !apkg.version
    ) {
      assert.ok(apkg.properties.length >= 1);
      assert.deepStrictEqual(
        apkg.properties[0].name,
        "cdx:dotnet:target_framework",
      );
    }
  }
  assert.deepStrictEqual(retMap.dependencies, [
    {
      dependsOn: [
        "pkg:nuget/Antlr@3.5.0.2",
        "pkg:nuget/Microsoft.ApplicationInsights.Agent.Intercept@2.4.0",
        "pkg:nuget/Microsoft.ApplicationInsights.DependencyCollector@2.5.1",
        "pkg:nuget/Microsoft.ApplicationInsights.PerfCounterCollector@2.5.1",
        "pkg:nuget/Microsoft.ApplicationInsights.Web@2.5.1",
        "pkg:nuget/Microsoft.ApplicationInsights.WindowsServer.TelemetryChannel@2.5.1",
        "pkg:nuget/Microsoft.ApplicationInsights.WindowsServer@2.5.1",
        "pkg:nuget/Microsoft.ApplicationInsights@2.5.1",
        "pkg:nuget/Microsoft.AspNet.SessionState.SessionStateModule@1.1.0",
        "pkg:nuget/Microsoft.AspNet.TelemetryCorrelation@1.0.0",
        "pkg:nuget/Microsoft.CSharp",
        "pkg:nuget/Microsoft.CodeDom.Providers.DotNetCompilerPlatform@1.0.8",
        "pkg:nuget/Microsoft.Web.Infrastructure@1.0.0.0",
        "pkg:nuget/Microsoft.Web.RedisSessionStateProvider@4.0.1",
        "pkg:nuget/Microsoft.WindowsAzure.Diagnostics",
        "pkg:nuget/Newtonsoft.Json@11.0.1",
        "pkg:nuget/Pipelines.Sockets.Unofficial@1.0.7",
        "pkg:nuget/StackExchange.Redis@2.0.519",
        "pkg:nuget/WebGrease@1.6.0",
      ],
      ref: "pkg:nuget/Calculator",
    },
  ]);
});

it("parse nupkg file", async () => {
  let retMap = await parseNupkg(
    "./test/data/Microsoft.Web.Infrastructure.1.0.0.0.nupkg",
  );
  assert.deepStrictEqual(retMap.pkgList.length, 1);
  assert.deepStrictEqual(
    retMap.pkgList[0].name,
    "Microsoft.Web.Infrastructure",
  );
  assert.deepStrictEqual(retMap.dependenciesMap, {});
  retMap = parseNuspecData(
    "./test/data/Microsoft.Web.Infrastructure.1.0.0.0.nuspec",
    readFileSync(
      "./test/data/Microsoft.Web.Infrastructure.1.0.0.0.nuspec",
      "ascii",
    ),
  );
  assert.deepStrictEqual(retMap.pkgList.length, 1);
  assert.deepStrictEqual(
    retMap.pkgList[0].name,
    "Microsoft.Web.Infrastructure",
  );
  assert.deepStrictEqual(retMap.dependenciesMap, {});
  retMap = await parseNupkg("./test/data/jquery.3.6.0.nupkg");
  assert.deepStrictEqual(retMap.pkgList.length, 1);
  assert.deepStrictEqual(retMap.pkgList[0].name, "jQuery");
  assert.deepStrictEqual(retMap.dependenciesMap, {});
  retMap = parseNuspecData(
    "./test/data/xunit.nuspec",
    readFileSync("./test/data/xunit.nuspec", "utf-8"),
  );
  assert.deepStrictEqual(retMap.pkgList.length, 1);
  assert.deepStrictEqual(retMap.dependenciesMap, {
    "pkg:nuget/xunit@2.2.0": ["xunit.core", "xunit.assert"],
  });
  retMap = parseNuspecData(
    "./test/data/xunit.nuspec",
    readFileSync("./test/data/xunit.runner.utility.nuspec", "utf-8"),
  );
  assert.deepStrictEqual(retMap.pkgList.length, 8);
  assert.deepStrictEqual(retMap.pkgList[1].properties, [
    { name: "internal:SrcFile", value: "./test/data/xunit.nuspec" },
    { name: "cdx:dotnet:target_framework", value: ".NETFramework3.5" },
  ]);
  assert.deepStrictEqual(retMap.dependenciesMap, {
    "pkg:nuget/xunit.runner.utility@2.2.0": [
      "xunit.abstractions",
      "NETStandard.Library",
      "xunit.extensibility.core",
      "System.Reflection.TypeExtensions",
    ],
  });
});

it("parse cs proj reads the SDK-style version properties", () => {
  const csproj = (props) =>
    `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType></PropertyGroup><PropertyGroup>${props}</PropertyGroup><ItemGroup><PackageReference Include="Foo.Meta" Version="1.2.3" /></ItemGroup></Project>`;
  const rootOf = (props) =>
    parseCsProjData(csproj(props), "/src/app.csproj").parentComponent;
  // Version is read even when it follows the PropertyGroup holding OutputType.
  assert.deepStrictEqual(
    rootOf("<Version>1.0.0</Version>").purl,
    "pkg:nuget/app@1.0.0",
  );
  assert.deepStrictEqual(
    rootOf("<Version>1.0.0</Version><PackageVersion>1.1.0</PackageVersion>")
      .version,
    "1.1.0",
  );
  assert.deepStrictEqual(
    rootOf(
      "<VersionPrefix>2.0.0</VersionPrefix><VersionSuffix>beta.1</VersionSuffix>",
    ).version,
    "2.0.0-beta.1",
  );
  assert.deepStrictEqual(
    rootOf("<VersionPrefix>2.0.0</VersionPrefix>").version,
    "2.0.0",
  );
  // A version that depends on a build-time property is not guessed, neither as
  // "latest" nor as the 1.0.0 an unversioned project builds as.
  assert.deepStrictEqual(
    rootOf("<Version>$(BuildVersion)</Version>").purl,
    "pkg:nuget/app",
  );
  assert.deepStrictEqual(rootOf("").purl, "pkg:nuget/app@1.0.0");
  // NuGet accepts SemVer 2.0.0 build metadata: the purl escapes it, while the
  // bom-ref and the dependency ref keep the decoded form.
  const retMap = parseCsProjData(
    csproj("<Version>1.0.0+build.5</Version>"),
    "/src/app.csproj",
  );
  assert.deepStrictEqual(
    retMap.parentComponent.purl,
    "pkg:nuget/app@1.0.0%2Bbuild.5",
  );
  assert.deepStrictEqual(
    retMap.parentComponent["bom-ref"],
    "pkg:nuget/app@1.0.0+build.5",
  );
  assert.deepStrictEqual(retMap.dependencies, [
    {
      ref: "pkg:nuget/app@1.0.0+build.5",
      dependsOn: ["pkg:nuget/Foo.Meta@1.2.3"],
    },
  ]);
});

it("compares NuGet versions numerically, with a release after its prereleases", () => {
  assert.ok(compareNugetVersions("4.20.69", "4.18.4") > 0);
  // A lexical comparison would put 4.9 after 4.18
  assert.ok(compareNugetVersions("4.9.0", "4.18.0") < 0);
  // Missing parts read as zero, so 1.0 and 1.0.0.0 are one version
  assert.strictEqual(compareNugetVersions("1.0", "1.0.0.0"), 0);
  assert.ok(compareNugetVersions("2.0.0-beta.2", "2.0.0") < 0);
  assert.ok(compareNugetVersions("2.0.0-beta.10", "2.0.0-beta.2") > 0);
  assert.ok(compareNugetVersions("2.0.0-alpha", "2.0.0-Beta") < 0);
  // Two spellings of one number are one label, whichever side each is on
  assert.strictEqual(compareNugetVersions("2.0.0-rc.01", "2.0.0-rc.1"), 0);
  assert.strictEqual(compareNugetVersions("2.0.0-rc.1", "2.0.0-rc.01"), 0);
  assert.ok(compareNugetVersions("2.0.0-rc.01", "2.0.0-rc.2") < 0);
  // Build metadata does not order versions
  assert.strictEqual(compareNugetVersions("1.2.3+abc", "1.2.3+def"), 0);
});

it("reads only the leading part of an overlong NuGet version", () => {
  // A nuspec can state any text as a version, and it is compared once per
  // range that names the package
  const overlong = `1${".1".repeat(150000)}`;
  assert.strictEqual(compareNugetVersions(overlong, "1.1.1.1"), 0);
  assert.ok(compareNugetVersions(overlong, "1.1.1.2") < 0);
  assert.ok(nugetRangeAllows("[1.0,2.0)", overlong));
  const label = `1.0.0-${"a.".repeat(150000)}`;
  assert.strictEqual(compareNugetVersions(`${label}1`, `${label}2`), 0);
  assert.ok(compareNugetVersions(`${label}1`, "1.0.0") < 0);
});

it("checks a version against a NuGet range", () => {
  // A bare version is a minimum, not a pin
  assert.ok(nugetRangeAllows("4.17.6", "4.20.69"));
  assert.ok(!nugetRangeAllows("4.17.6", "4.16.0"));
  assert.ok(nugetRangeAllows("[1.0]", "1.0.0"));
  assert.ok(!nugetRangeAllows("[1.0]", "1.0.1"));
  assert.ok(nugetRangeAllows("[1.0,2.0)", "1.9.9"));
  assert.ok(!nugetRangeAllows("[1.0,2.0)", "2.0.0"));
  assert.ok(!nugetRangeAllows("(1.0,2.0]", "1.0.0"));
  assert.ok(nugetRangeAllows("(,2.0]", "2.0"));
  assert.ok(nugetRangeAllows("[6.0.0, )", "8.0.0"));
  assert.ok(nugetRangeAllows("", "1.0.0"));
});

it("resolves a nuspec dependency range to an installed version", () => {
  // NuGet picks the lowest applicable version
  assert.strictEqual(
    resolveInstalledNugetVersion("4.17.6", ["4.20.69", "4.18.4", "4.16.0"]),
    "4.18.4",
  );
  // A minimum nobody installed is not a version to point at; the only
  // installed version is, as binding redirects unify onto it.
  assert.strictEqual(
    resolveInstalledNugetVersion("13.0.1", ["12.0.3"]),
    "12.0.3",
  );
  // With two installed versions outside the range, nothing can be named
  assert.strictEqual(
    resolveInstalledNugetVersion("[2.0,3.0)", ["1.0.0", "3.1.0"]),
    undefined,
  );
  assert.strictEqual(resolveInstalledNugetVersion("1.0.0", []), undefined);
});

it("resolves every range against one list of installed versions alike", () => {
  const installed = [
    "3.0.0",
    "1.0.0-beta.2",
    "2.0.0-rc.1",
    "1.0",
    "2.5.0",
    "2.0.0",
    "1.0.0-beta.10",
    "1.0.0.0",
  ];
  // Each range reads the list for itself here; the resolver sorts it once
  const lowestAllowed = (range) =>
    installed
      .filter((version) => nugetRangeAllows(range, version))
      .sort(compareNugetVersions)[0];
  for (const range of [
    "",
    "0.1",
    "1.0.0-beta.3",
    "2.0.0",
    "9.0",
    "[1.0]",
    "[2.0.0-rc.1]",
    "[4.0]",
    "[]",
    "(1.0)",
    "[1.0,2.0)",
    "(1.0,2.0]",
    "(1.0.0-beta.2, 1.0)",
    "(2.0.0-rc.1,2.0.0)",
    "(2.5,3.0)",
    "(3.0,)",
    "(,1.0.0-beta.2]",
    "(,1.0.0-beta.2)",
    "[ , ]",
    "[2.0",
    "2.0]",
  ]) {
    assert.strictEqual(
      resolveInstalledNugetVersion(range, installed),
      lowestAllowed(range),
      range,
    );
  }
  // Of two spellings of one version, the one installed first is named
  assert.strictEqual(resolveInstalledNugetVersion("[1.0]", installed), "1.0");
  // A version installed after a lookup is found by the next one
  installed.push("0.9.0");
  assert.strictEqual(resolveInstalledNugetVersion("0.1", installed), "0.9.0");
});

it("looks package versions up case-insensitively", () => {
  assert.strictEqual(lookupNugetVersion({ moq: "4.20.69" }, "Moq"), "4.20.69");
  assert.strictEqual(lookupNugetVersion({ Moq: "4.20.69" }, "Moq"), "4.20.69");
  assert.strictEqual(lookupNugetVersion({}, "Moq"), undefined);
  assert.strictEqual(lookupNugetVersion(undefined, "Moq"), undefined);
});

it("keeps only the versions every manifest of a scan agrees on", () => {
  const agreed = agreedNugetVersions([
    { name: "Moq", version: "4.18.4" },
    { name: "moq", version: "4.20.69" },
    { name: "Serilog", version: "3.1.1" },
    { name: "Serilog", version: "3.1.1" },
    { name: "App", version: "1.0.0", type: "application" },
  ]);
  // Two projects restored two versions of Moq: picking one is a guess
  assert.deepStrictEqual(agreed, { serilog: "3.1.1" });
});

it("finds the project directory a .NET manifest belongs to", () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-dotnet-projdir-"));
  try {
    const projectDir = join(tempDir, "src", "Api");
    mkdirSync(projectDir, { recursive: true });
    assert.strictEqual(
      dotnetManifestProjectDir(join(projectDir, "obj", "project.assets.json")),
      projectDir,
    );
    assert.strictEqual(
      dotnetManifestProjectDir(join(projectDir, "packages.lock.json")),
      projectDir,
    );
    // An artifacts layout keeps restore output outside the project; the
    // project file restore recorded names the project.
    assert.strictEqual(
      dotnetManifestProjectDir(
        join(tempDir, "artifacts", "obj", "Api", "project.assets.json"),
        join(projectDir, "Api.csproj"),
      ),
      projectDir,
    );
    // Given the scanned directory, a recorded project inside it is used
    assert.strictEqual(
      dotnetManifestProjectDir(
        join(tempDir, "artifacts", "obj", "Api", "project.assets.json"),
        join(projectDir, "Api.csproj"),
        tempDir,
      ),
      projectDir,
    );
    // A recorded project outside the scanned directory is not even looked
    // up, so whether that path exists on this machine cannot show in the BOM
    mkdirSync(join(tempDir, "host"));
    assert.strictEqual(
      dotnetManifestProjectDir(
        join(projectDir, "obj", "project.assets.json"),
        join(tempDir, "host", "Api.csproj"),
        projectDir,
      ),
      projectDir,
    );
    assert.strictEqual(
      dotnetManifestProjectDir(
        join(projectDir, "obj", "project.assets.json"),
        join(tempDir, "missing", "Api.csproj"),
        projectDir,
      ),
      projectDir,
    );
    if (process.platform !== "win32") {
      // Nor is one reached through a symlink that leads out of the tree
      symlinkSync(join(tempDir, "host"), join(projectDir, "link"));
      assert.strictEqual(
        dotnetManifestProjectDir(
          join(projectDir, "obj", "project.assets.json"),
          join(projectDir, "link", "Api.csproj"),
          projectDir,
        ),
        projectDir,
      );
    }
    // A recorded project from another machine falls back to the location
    assert.strictEqual(
      dotnetManifestProjectDir(
        join(projectDir, "obj", "project.assets.json"),
        join(tempDir, "elsewhere", "missing", "Api.csproj"),
      ),
      projectDir,
    );
    // So does a path from another operating system, rather than resolving
    // against the working directory
    assert.strictEqual(
      dotnetManifestProjectDir(
        join(projectDir, "obj", "project.assets.json"),
        "D:\\agent\\_work\\1\\s\\Api\\Api.csproj",
      ),
      projectDir,
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("finds a restore output's project file from where the assets file sits (issue 4522)", () => {
  const scanDir = resolve("/scan");
  const assetsFile = join(scanDir, "src", "Api", "obj", "project.assets.json");
  const projectFile = join(scanDir, "src", "Api", "Api.csproj");
  // Restored on a Linux agent or a Windows agent: the recorded paths name
  // directories that do not exist here, but where the project file sits
  // relative to the output directory still holds
  assert.strictEqual(
    dotnetRestoredProjectFile(
      assetsFile,
      "/home/runner/work/shop/shop/src/Api/Api.csproj",
      "/home/runner/work/shop/shop/src/Api/obj/",
    ),
    projectFile,
  );
  assert.strictEqual(
    dotnetRestoredProjectFile(
      assetsFile,
      "D:\\a\\1\\s\\src\\Api\\Api.csproj",
      "D:\\a\\1\\s\\src\\Api\\obj\\",
    ),
    projectFile,
  );
  // Windows paths compare case-insensitively; the file keeps the spelling
  // restore recorded
  assert.strictEqual(
    dotnetRestoredProjectFile(
      assetsFile,
      "D:\\A\\1\\S\\src\\api\\api.csproj",
      "d:\\a\\1\\s\\SRC\\API\\obj\\",
    ),
    join(scanDir, "src", "Api", "api.csproj"),
  );
  // An artifacts layout keeps restore output outside the project
  const artifactsAssets = join(
    scanDir,
    "artifacts",
    "obj",
    "Api",
    "project.assets.json",
  );
  assert.strictEqual(
    dotnetRestoredProjectFile(
      artifactsAssets,
      "/app/src/Api/Api.csproj",
      "/app/artifacts/obj/Api/",
    ),
    projectFile,
  );
  assert.strictEqual(
    dotnetRestoredProjectFile(
      artifactsAssets,
      "C:\\build\\src\\Api\\Api.csproj",
      "C:\\build\\artifacts\\obj\\Api\\",
    ),
    projectFile,
  );
  // Restore output written beside the project file
  assert.strictEqual(
    dotnetRestoredProjectFile(
      join(scanDir, "src", "Api", "project.assets.json"),
      "/w/src/Api/Api.csproj",
      "/w/src/Api/",
    ),
    projectFile,
  );
  // Two project files share a directory: the recorded name picks one
  assert.strictEqual(
    dotnetRestoredProjectFile(
      assetsFile,
      "/w/src/Api/Api.Tests.csproj",
      "/w/src/Api/obj/",
    ),
    join(scanDir, "src", "Api", "Api.Tests.csproj"),
  );
  // Without a recorded output directory, an assets file in obj/ is taken to
  // be its project's
  assert.strictEqual(
    dotnetRestoredProjectFile(assetsFile, "/elsewhere/Api/Api.csproj"),
    projectFile,
  );
});

it("uses the recorded project file only when no offset leads to one", () => {
  const scanDir = resolve("/scan");
  const looseAssets = join(scanDir, "data", "project.assets.json");
  const posixProject = "/elsewhere/Api/Api.csproj";
  const windowsProject = "D:\\src\\Api\\Api.csproj";
  const onWindows = process.platform === "win32";
  // Neither in obj/ nor with an output directory
  assert.strictEqual(
    dotnetRestoredProjectFile(looseAssets, posixProject),
    resolve(posixProject),
  );
  // A path of another operating system names nothing here
  assert.strictEqual(
    dotnetRestoredProjectFile(looseAssets, windowsProject),
    onWindows ? resolve(windowsProject) : undefined,
  );
  // Restore wrote to another drive than the project's
  assert.strictEqual(
    dotnetRestoredProjectFile(
      join(scanDir, "obj", "project.assets.json"),
      windowsProject,
      "E:\\obj\\Api\\",
    ),
    onWindows ? resolve(windowsProject) : undefined,
  );
  // An offset ending at the output directory or one of its parents names no
  // file of the scan
  const assetsFile = join(scanDir, "src", "Api", "obj", "project.assets.json");
  for (const [projectPath, outputPath] of [
    ["/w/src/Api", "/w/src/Api/obj/"],
    ["/w/src/Api/obj/", "/w/src/Api/obj/"],
  ]) {
    const found = dotnetRestoredProjectFile(
      assetsFile,
      projectPath,
      outputPath,
    );
    assert.ok(!found?.startsWith(scanDir), found);
  }
  assert.strictEqual(
    dotnetRestoredProjectFile(looseAssets, undefined, "/w/obj/"),
    undefined,
  );
  assert.strictEqual(
    dotnetRestoredProjectFile(looseAssets, " ", "/w/obj/"),
    undefined,
  );
  assert.strictEqual(
    dotnetRestoredProjectFile(undefined, posixProject, "/w/obj/"),
    undefined,
  );
});

it("returns the identity and paths a restore output records (issue 4522)", () => {
  const assetsFile =
    "./test/data/csharp-restored-identity/WindowsAgent/src/Api/obj/project.assets.json";
  const { pkgList, projectPath, outputPath, projectIdentity } =
    parseCsProjAssetsData(readFileSync(assetsFile, "utf-8"), assetsFile);
  assert.strictEqual(projectPath, "D:\\a\\1\\s\\src\\Api\\Api.csproj");
  assert.strictEqual(outputPath, "D:\\a\\1\\s\\src\\Api\\obj\\");
  // The PackageId, not the project file's name, as the restore root has it
  assert.deepStrictEqual(projectIdentity, {
    name: "Contoso.Api",
    version: "1.0.0",
  });
  assert.strictEqual(pkgList[0]["bom-ref"], "pkg:nuget/Contoso.Api@1.0.0");
  // Restore output that names no project carries no identity
  const unnamed = parseCsProjAssetsData(
    JSON.stringify({ version: 3, targets: {}, libraries: {} }),
    "/src/Api/obj/project.assets.json",
  );
  assert.strictEqual(unnamed.projectIdentity, undefined);
  assert.strictEqual(unnamed.outputPath, undefined);
});

it("names a project the way its restore output does (issue 4522)", () => {
  const fixturesDir = "./test/data/csharp-restored-identity";
  const restoredAs = (csProjData, projFile, projectIdentity) =>
    parseCsProjData(
      csProjData,
      projFile,
      {},
      false,
      {},
      {},
      {},
      {},
      projectIdentity,
    );
  // Alone, the project file builds as 1.0.0; Directory.Build.props made it 3.1.0
  const utilFile = `${fixturesDir}/VersionFromProps/Lib.Util/Lib.Util.csproj`;
  const utilXml = readFileSync(utilFile, "utf-8");
  assert.strictEqual(
    parseCsProjData(utilXml, utilFile).parentComponent.purl,
    "pkg:nuget/Lib.Util@1.0.0",
  );
  const util = restoredAs(utilXml, utilFile, {
    name: "Lib.Util",
    version: "3.1.0",
  });
  assert.strictEqual(util.parentComponent.version, "3.1.0");
  assert.strictEqual(util.parentComponent.purl, "pkg:nuget/Lib.Util@3.1.0");
  assert.strictEqual(
    util.parentComponent["bom-ref"],
    "pkg:nuget/Lib.Util@3.1.0",
  );
  assert.strictEqual(util.dependencies[0].ref, "pkg:nuget/Lib.Util@3.1.0");
  // A PackageId names the package; the project's other details stay, and the
  // assembly it builds keeps its own name
  const apiFile = `${fixturesDir}/WindowsAgent/src/Api/Api.csproj`;
  const api = restoredAs(readFileSync(apiFile, "utf-8"), apiFile, {
    name: "Contoso.Api",
    version: "1.0.0",
  });
  assert.strictEqual(api.parentComponent.name, "Contoso.Api");
  assert.strictEqual(api.parentComponent.purl, "pkg:nuget/Contoso.Api@1.0.0");
  assert.ok(
    api.parentComponent.properties.some(
      (p) => p.name === "cdx:dotnet:target_framework" && p.value === "net10.0",
    ),
  );
  assert.deepStrictEqual(
    api.parentComponent.properties.filter(
      (p) => p.name === "cdx:dotnet:assembly_name",
    ),
    [{ name: "cdx:dotnet:assembly_name", value: "Contoso.Api.Core" }],
  );
  assert.deepStrictEqual(
    api.pkgList.map((p) => p.name),
    ["Newtonsoft.Json"],
  );
  // A version given to restore (-p:Version) wins over the one the file states
  const stated =
    '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><Version>2.0.0</Version></PropertyGroup></Project>';
  assert.strictEqual(
    restoredAs(stated, "/src/App/App.csproj", { name: "App", version: "2.0.1" })
      .parentComponent.purl,
    "pkg:nuget/App@2.0.1",
  );
  // A build-time version the file cannot resolve is what restore evaluated
  const buildNumber =
    '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><Version>$(BuildNumber)</Version></PropertyGroup></Project>';
  assert.strictEqual(
    parseCsProjData(buildNumber, "/src/App/App.csproj").parentComponent.purl,
    "pkg:nuget/App",
  );
  assert.strictEqual(
    restoredAs(buildNumber, "/src/App/App.csproj", {
      name: "App",
      version: "7.0.1",
    }).parentComponent.purl,
    "pkg:nuget/App@7.0.1",
  );
  // Restore output without a version: versionless, like the restore root
  const versionless = restoredAs(stated, "/src/App/App.csproj", {
    name: "App",
  }).parentComponent;
  assert.strictEqual(versionless.version, undefined);
  assert.strictEqual(versionless.purl, "pkg:nuget/App");
});

it("names a project by its package id and keeps a differing assembly name", () => {
  const project = (properties) =>
    `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework>${properties}</PropertyGroup></Project>`;
  const parentOf = (properties, projectIdentity) =>
    parseCsProjData(
      project(properties),
      "/src/App/App.csproj",
      {},
      false,
      {},
      {},
      {},
      {},
      projectIdentity,
    ).parentComponent;
  const assemblyNames = (parent) =>
    parent.properties
      .filter((p) => p.name === "cdx:dotnet:assembly_name")
      .map((p) => p.value);
  const both =
    "<AssemblyName>Contoso.Core</AssemblyName><PackageId>Contoso</PackageId>";
  // Without restore output, the PackageId the project file states
  const unrestored = parentOf(both);
  assert.strictEqual(unrestored.purl, "pkg:nuget/Contoso@1.0.0");
  assert.deepStrictEqual(assemblyNames(unrestored), ["Contoso.Core"]);
  // With it, the package id restore evaluated
  const restored = parentOf(both, { name: "Contoso", version: "2.0.0" });
  assert.strictEqual(restored.purl, "pkg:nuget/Contoso@2.0.0");
  assert.deepStrictEqual(assemblyNames(restored), ["Contoso.Core"]);
  // The package id defaults to the assembly name: nothing to keep apart
  const assemblyOnly = parentOf("<AssemblyName>Contoso.Core</AssemblyName>");
  assert.strictEqual(assemblyOnly.purl, "pkg:nuget/Contoso.Core@1.0.0");
  assert.deepStrictEqual(assemblyNames(assemblyOnly), []);
  assert.deepStrictEqual(
    assemblyNames(
      parentOf("<AssemblyName>Contoso.Core</AssemblyName>", {
        name: "Contoso.Core",
        version: "1.0.0",
      }),
    ),
    [],
  );
  // A property only a build can evaluate names nothing
  const templatedId = parentOf(
    "<AssemblyName>Contoso.Core</AssemblyName><PackageId>$(AssemblyName).Client</PackageId>",
  );
  assert.strictEqual(templatedId.purl, "pkg:nuget/Contoso.Core@1.0.0");
  assert.deepStrictEqual(assemblyNames(templatedId), []);
  const templatedAssembly = parentOf(
    "<AssemblyName>$(MSBuildProjectName).Core</AssemblyName><PackageId>Contoso</PackageId>",
  );
  assert.strictEqual(templatedAssembly.purl, "pkg:nuget/Contoso@1.0.0");
  assert.deepStrictEqual(assemblyNames(templatedAssembly), []);
});

it("takes a csproj's unstated version from its own restore before central or scan-wide versions", () => {
  const csproj = `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup>
    <PackageReference Include="Moq" />
    <PackageReference Include="Serilog" />
    <PackageReference Include="Polly" />
    <PackageReference Include="Dapper" />
  </ItemGroup></Project>`;
  const { pkgList } = parseCsProjData(
    csproj,
    "/src/Api/Api.csproj",
    // What this project restored, keyed as the restore manifests are
    { moq: "4.20.69" },
    false,
    {},
    // Central pins, keyed by lowercased id
    { moq: "4.18.4", serilog: "3.1.1" },
    // Versions every project of the scan agrees on
    { moq: "4.16.0", serilog: "2.0.0", polly: "8.4.0" },
  );
  const versionOf = (name) => pkgList.find((p) => p.name === name).version;
  // The project's own restore beats a central pin and the scan
  assert.strictEqual(versionOf("Moq"), "4.20.69");
  // A central pin beats the scan
  assert.strictEqual(versionOf("Serilog"), "3.1.1");
  // The scan-wide agreement fills in only when nothing closer states one
  assert.strictEqual(versionOf("Polly"), "8.4.0");
  // Nothing anywhere: no version rather than another project's
  assert.strictEqual(versionOf("Dapper"), undefined);
  assert.strictEqual(
    pkgList.find((p) => p.name === "Dapper").purl,
    "pkg:nuget/Dapper",
  );
});

it("reads $(Name) candidates without copying every property for each project", () => {
  // A scan may hold any number of props properties and any number of project
  // files, and each project reads only the few labels it uses.
  const treeWide = {};
  for (let i = 0; i < 40000; i++) {
    treeWide[`P${i}`] = [`${i}.0.0`];
  }
  const byDir = { [resolve("/src/p7")]: { P7: ["7.1.0"] } };
  const found = [];
  for (let i = 0; i < 400; i++) {
    const candidates = projectPropertyCandidates(`/src/p${i}/p${i}.csproj`, {
      byDir,
      treeWide,
    });
    found.push(candidates[`P${i}`]?.[0]);
  }
  assert.strictEqual(found[3], "3.0.0");
  // The nearest props file wins over the scan-wide value.
  assert.strictEqual(found[7], "7.1.0");
});

it("bounds the target frameworks copied onto each framework assembly reference", () => {
  // Every text run of a TargetFramework element and every PropertyGroup adds a
  // value, and each value is repeated on every versionless System.* reference.
  // A hostile project file therefore controls the product of the two.
  const values = Array.from({ length: 2000 }, (_, i) => `net${i}`);
  const groups = Array.from(
    { length: 50 },
    () =>
      "<PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>",
  ).join("");
  const references = Array.from(
    { length: 500 },
    (_, i) => `<Reference Include="System.a${i}" />`,
  ).join("");
  const csproj = `<Project><PropertyGroup><TargetFramework>${values.join("<!---->")}</TargetFramework></PropertyGroup>${groups}<ItemGroup>${references}</ItemGroup></Project>`;
  const { parentComponent, pkgList } = parseCsProjData(
    csproj,
    "/src/Api/Api.csproj",
  );
  const targetFrameworks = (component) =>
    component.properties
      .filter((p) => p.name === "cdx:dotnet:target_framework")
      .map((p) => p.value);
  // The parent records what the file states
  assert.strictEqual(targetFrameworks(parentComponent).length, 2050);
  // A reference carries a few distinct monikers, not the whole list
  assert.strictEqual(pkgList.length, 500);
  for (const pkg of pkgList) {
    assert.deepStrictEqual(targetFrameworks(pkg), values.slice(0, 8));
  }
  // A value longer than the room left is left off the references, and a
  // repeated one is copied once
  const { pkgList: longValue } = parseCsProjData(
    `<Project><PropertyGroup><TargetFramework>${"x".repeat(600)}</TargetFramework></PropertyGroup><PropertyGroup><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup><PropertyGroup Condition="'$(Os)' == 'x'"><TargetFrameworks>net8.0;net9.0</TargetFrameworks></PropertyGroup><ItemGroup><Reference Include="System.Net.Http" /></ItemGroup></Project>`,
    "/src/Api/Api.csproj",
  );
  assert.deepStrictEqual(targetFrameworks(longValue[0]), ["net8.0;net9.0"]);
});

it("resolves $(Name) version labels from the project and the props files that apply to it", () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-dotnet-props-"));
  try {
    const write = (relativePath, text) => {
      const file = join(tempDir, relativePath);
      mkdirSync(join(file, ".."), { recursive: true });
      writeFileSync(file, text);
      return file;
    };
    const props = (properties) =>
      `<Project><PropertyGroup>${properties}</PropertyGroup></Project>`;
    const propsFiles = [
      write(
        "Directory.Build.props",
        props(
          "<MoqVersion>4.16.0</MoqVersion><XunitVersion>2.4.2</XunitVersion>",
        ),
      ),
      write(
        "src/Directory.Build.props",
        props("<MoqVersion>4.20.69</MoqVersion>"),
      ),
      write(
        "tools/Directory.Build.props",
        props("<MoqVersion>4.18.4</MoqVersion>"),
      ),
      // Two unrelated subtrees define SerilogVersion differently
      write(
        "tools/a/Versions.props",
        props("<SerilogVersion>3.0.0</SerilogVersion>"),
      ),
      write(
        "tools/b/Versions.props",
        props("<SerilogVersion>3.1.1</SerilogVersion>"),
      ),
    ];
    const index = indexPropsProperties(propsFiles);
    const projFile = join(tempDir, "src", "Api", "Api.csproj");
    const candidates = projectPropertyCandidates(projFile, index);
    // The nearest directory that defines a property wins
    assert.deepStrictEqual(candidates.MoqVersion, ["4.20.69"]);
    assert.deepStrictEqual(candidates.XunitVersion, ["2.4.2"]);
    // Not defined above the project: the scan-wide values, here ambiguous
    assert.deepStrictEqual(candidates.SerilogVersion.sort(), [
      "3.0.0",
      "3.1.1",
    ]);
    assert.ok("MoqVersion" in candidates);
    // Defined nowhere: neither a value nor anything from Object.prototype
    assert.strictEqual(candidates.PollyVersion, undefined);
    assert.strictEqual(candidates.constructor, undefined);
    assert.ok(!("constructor" in candidates));
    const csproj = `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><PollyVersion>8.4.0</PollyVersion></PropertyGroup><ItemGroup>
      <PackageReference Include="Moq" Version="$(MoqVersion)" />
      <PackageReference Include="Serilog" Version="$(SerilogVersion)" />
      <PackageReference Include="Polly" Version="$(PollyVersion)" />
    </ItemGroup></Project>`;
    const { pkgList } = parseCsProjData(
      csproj,
      projFile,
      {},
      false,
      candidates,
    );
    const versionOf = (name) => pkgList.find((p) => p.name === name).version;
    assert.strictEqual(versionOf("Moq"), "4.20.69");
    // The project's own property
    assert.strictEqual(versionOf("Polly"), "8.4.0");
    // More than one candidate stays unresolved rather than guessed
    assert.strictEqual(versionOf("Serilog"), undefined);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("asks msbuild once per project, and only for the labels the props files leave open", async () => {
  const safeSpawnSync = sinon.stub().returns({
    status: 0,
    stdout: JSON.stringify({
      Properties: { SerilogVersion: "3.1.1", XunitVersion: "" },
    }),
  });
  const { parseCsProjData: parseWithMsbuild } = await esmock(
    "./parsers-dotnet.js",
    { "../core/fs.js": { safeSpawnSync } },
  );
  const csproj = `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><PollyVersion>8.4.0</PollyVersion></PropertyGroup><ItemGroup>
    <PackageReference Include="Moq" Version="$(MoqVersion)" />
    <PackageReference Include="Serilog" Version="$(SerilogVersion)" />
    <PackageReference Include="xunit" Version="$(XunitVersion)" />
    <PackageReference Include="Polly" Version="$(PollyVersion)" />
  </ItemGroup></Project>`;
  const { pkgList } = parseWithMsbuild(
    csproj,
    "/src/Api/Api.csproj",
    {},
    true,
    {
      MoqVersion: ["4.20.69"],
    },
  );
  sinon.assert.calledOnce(safeSpawnSync);
  // One argument per token: a single "msbuild --version" string is not a
  // command dotnet knows.
  assert.deepStrictEqual(safeSpawnSync.firstCall.args[1], [
    "msbuild",
    "/src/Api/Api.csproj",
    "-nologo",
    "-getProperty:SerilogVersion",
    "-getProperty:XunitVersion",
  ]);
  const versionOf = (name) => pkgList.find((p) => p.name === name).version;
  assert.strictEqual(versionOf("Moq"), "4.20.69");
  assert.strictEqual(versionOf("Serilog"), "3.1.1");
  // An empty evaluation is not a version
  assert.strictEqual(versionOf("xunit"), undefined);
  assert.strictEqual(versionOf("Polly"), "8.4.0");
});

await it("keeps the environment's credentials out of the versions msbuild evaluates", async () => {
  // MSBuild answers a property the project leaves unset from the environment
  // variable of that name, and the project chooses the names.
  const answers = {
    GITHUB_TOKEN: "ghp_0123456789abcdef",
    HOME: "/home/builder",
    SerilogVersion: "3.1.1",
    FloatingVersion: "2.0.*",
    RangeVersion: "[1.0, 2.0)",
    NotARange: "[1.0,2.0,3.0)",
  };
  const csproj = (names) =>
    `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>${names
      .map(
        (name) => `<PackageReference Include="${name}" Version="$(${name})" />`,
      )
      .join("")}</ItemGroup></Project>`;
  const previousToken = process.env.GITHUB_TOKEN;
  process.env.GITHUB_TOKEN = answers.GITHUB_TOKEN;
  try {
    for (const names of [["GITHUB_TOKEN"], Object.keys(answers)]) {
      const safeSpawnSync = sinon.stub().returns({
        status: 0,
        stdout:
          names.length === 1
            ? `${answers[names[0]]}\n`
            : JSON.stringify({ Properties: answers }),
      });
      const { parseCsProjData: parseWithMsbuild } = await esmock(
        "./parsers-dotnet.js",
        { "../core/fs.js": { safeSpawnSync } },
      );
      const { pkgList } = parseWithMsbuild(
        csproj(names),
        "/src/Api/Api.csproj",
        {},
        true,
      );
      sinon.assert.calledOnce(safeSpawnSync);
      // The evaluation keeps the build environment but not the credentials
      const { env } = safeSpawnSync.firstCall.args[2];
      assert.strictEqual(env.GITHUB_TOKEN, undefined);
      // Windows usually spells the variable Path, and the copy keeps that
      const pathName = Object.keys(env).find((n) => n.toUpperCase() === "PATH");
      assert.ok(pathName);
      assert.strictEqual(env[pathName], process.env[pathName]);
      // An answer that is not a version is not a version
      assert.ok(!JSON.stringify(pkgList).includes(answers.GITHUB_TOKEN));
      assert.ok(!JSON.stringify(pkgList).includes(answers.HOME));
      const pkg = (name) => pkgList.find((p) => p.name === name);
      assert.strictEqual(pkg("GITHUB_TOKEN").version, undefined);
      assert.strictEqual(pkg("GITHUB_TOKEN").purl, "pkg:nuget/GITHUB_TOKEN");
      if (names.length > 1) {
        assert.strictEqual(pkg("HOME").version, undefined);
        assert.strictEqual(pkg("NotARange").version, undefined);
        assert.strictEqual(pkg("SerilogVersion").version, "3.1.1");
        // Floating versions and ranges still reach the declared range
        for (const name of ["FloatingVersion", "RangeVersion"]) {
          assert.strictEqual(
            pkg(name).properties.find(
              (p) => p.name === "cdx:nuget:declared_version_range",
            ).value,
            answers[name],
          );
        }
      }
    }
  } finally {
    if (previousToken === undefined) {
      delete process.env.GITHUB_TOKEN;
    } else {
      process.env.GITHUB_TOKEN = previousToken;
    }
  }
});

it("points project.assets.json direct dependencies at the installed versions", () => {
  const assets = {
    version: 3,
    targets: {
      "net8.0": {
        "Moq/4.20.69": { type: "package" },
        "Microsoft.Extensions.Logging/8.0.0": { type: "package" },
        "xunit/2.9.0": { type: "package" },
      },
    },
    libraries: {},
    projectFileDependencyGroups: {
      "net8.0": [
        "Moq >= 4.17.6",
        "microsoft.extensions.logging >= 7.0.0-*",
        "xunit >= 2.4.0 < 3.0.0",
      ],
    },
    project: {
      version: "2.1.0",
      restore: {
        projectName: "Api",
        projectPath: "/src/Api/Api.csproj",
      },
    },
  };
  const { pkgList, dependenciesList, projectPath } = parseCsProjAssetsData(
    JSON.stringify(assets),
    "/src/Api/obj/project.assets.json",
  );
  assert.strictEqual(projectPath, "/src/Api/Api.csproj");
  assert.strictEqual(pkgList[0].purl, "pkg:nuget/Api@2.1.0");
  // The declared lower bounds (4.17.6, 7.0.0-*, 2.4.0) were never installed
  assert.deepStrictEqual(
    dependenciesList.find((d) => d.ref === "pkg:nuget/Api@2.1.0").dependsOn,
    [
      "pkg:nuget/Microsoft.Extensions.Logging@8.0.0",
      "pkg:nuget/Moq@4.20.69",
      "pkg:nuget/xunit@2.9.0",
    ],
  );
});

it("a long project.assets.json direct dependency without an operator is cheap (ReDoS regression)", () => {
  // A name with no operator after it must cost time linear in its length.
  const assets = {
    version: 3,
    targets: { "net8.0": { "Moq/4.20.69": { type: "package" } } },
    libraries: { "Moq/4.20.69": { type: "package" } },
    projectFileDependencyGroups: {
      "net8.0": ["a".repeat(300 * 1024), "Moq >= 4.17.6"],
    },
    project: { version: "2.1.0", restore: { projectName: "Api" } },
  };
  const { dependenciesList } = parseCsProjAssetsData(
    JSON.stringify(assets),
    "/src/Api/obj/project.assets.json",
  );
  assert.deepStrictEqual(
    dependenciesList.find((d) => d.ref === "pkg:nuget/Api@2.1.0").dependsOn,
    ["pkg:nuget/Moq@4.20.69"],
  );
});

it("resolves packages.lock.json dependencies case-insensitively and never to a declared range", () => {
  const lock = {
    version: 1,
    dependencies: {
      "net8.0": {
        Serilog: {
          type: "Direct",
          requested: "[3.1.1, )",
          resolved: "3.1.1",
          dependencies: {
            // The nuspec's spelling differs from the lock file's key
            "system.diagnostics.diagnosticsource": "7.0.2",
            // Not restored for this target
            "Missing.Package": "[6.0.0, )",
          },
        },
        "System.Diagnostics.DiagnosticSource": {
          type: "Transitive",
          resolved: "8.0.0",
        },
      },
      "net8.0/linux-x64": {
        Serilog: {
          type: "Direct",
          requested: "[3.1.1, )",
          resolved: "3.1.1",
          dependencies: { "Runtime.Only": "1.0.0" },
        },
      },
    },
  };
  // A runtime-specific section can name a package only in the framework's
  // other runtime section
  lock.dependencies["net8.0/win-x64"] = {
    "Runtime.Only": { type: "Transitive", resolved: "1.2.0" },
  };
  const { dependenciesList } = parseCsPkgLockData(
    JSON.stringify(lock),
    "/src/Api/packages.lock.json",
  );
  // One entry per target section; the BOM merges them
  const serilog = {
    dependsOn: dependenciesList
      .filter((d) => d.ref === "pkg:nuget/Serilog@3.1.1")
      .flatMap((d) => d.dependsOn),
  };
  assert.ok(
    serilog.dependsOn.includes(
      "pkg:nuget/System.Diagnostics.DiagnosticSource@8.0.0",
    ),
  );
  assert.ok(serilog.dependsOn.includes("pkg:nuget/Runtime.Only@1.2.0"));
  // Neither the requested minimum nor the declared range is a component
  for (const ref of serilog.dependsOn) {
    assert.ok(!ref.includes("7.0.2"), ref);
    assert.ok(!ref.toLowerCase().includes("missing.package"), ref);
  }
});

it("records each nuspec dependency's declared range for the installed packages to resolve", () => {
  const nuspec = `<?xml version="1.0"?><package><metadata>
    <id>Moq</id><version>4.20.69</version><description>d</description>
    <dependencies><group targetFramework="net6.0">
      <dependency id="Castle.Core" version="5.1.1" />
    </group></dependencies></metadata></package>`;
  const { dependencyRanges } = parseNuspecData("/pkgs/moq.nupkg", nuspec);
  assert.deepStrictEqual(dependencyRanges, {
    "pkg:nuget/Moq@4.20.69": { "Castle.Core": "5.1.1" },
  });
});

it("isReferencedDotnetPackageFile() keeps only lib, ref, and runtimes assemblies", () => {
  assert.strictEqual(isReferencedDotnetPackageFile("lib/net8.0/A.dll"), true);
  assert.strictEqual(isReferencedDotnetPackageFile("ref/net8.0/A.dll"), true);
  assert.strictEqual(
    isReferencedDotnetPackageFile("runtimes/linux-x64/native/liba.so"),
    true,
  );
  assert.strictEqual(isReferencedDotnetPackageFile("lib\\net45\\A.DLL"), true);
  assert.strictEqual(isReferencedDotnetPackageFile("tools/a.exe"), false);
  // A runtimes/ folder nested inside a build-time folder is still build-time
  assert.strictEqual(
    isReferencedDotnetPackageFile(
      "build/net8.0/runtimes/win/lib/net8.0/System.Security.Cryptography.Pkcs.dll",
    ),
    false,
  );
  assert.strictEqual(
    isReferencedDotnetPackageFile("analyzers/dotnet/cs/A.Analyzers.dll"),
    false,
  );
  assert.strictEqual(isReferencedDotnetPackageFile("lib/net8.0/A.xml"), false);
  assert.strictEqual(isReferencedDotnetPackageFile("A.dll"), false);
  assert.strictEqual(isReferencedDotnetPackageFile(undefined), false);
});

it("credits no package with framework calls into a DLL it only ships for its build (issue 4441)", () => {
  // coverlet.collector ships System.Formats.Asn1.dll for its own test-platform
  // collector under build/, and dosai names App's System.Formats.Asn1 calls
  // with the framework purl pkg:nuget/System.Runtime. The build-time DLL must
  // not be listed as a file of the package, or the DLL-name fallback credits
  // coverlet with them.
  const assets = {
    version: 3,
    targets: {
      "net8.0": {
        "coverlet.collector/10.0.1": { type: "package" },
        "Serilog/3.1.1": { type: "package" },
      },
    },
    libraries: {
      "coverlet.collector/10.0.1": {
        type: "package",
        files: [
          "build/net8.0/System.Formats.Asn1.dll",
          "build/net8.0/coverlet.collector.dll",
          "build/net8.0/runtimes/win/lib/net8.0/System.Security.Cryptography.Pkcs.dll",
          "coverlet.collector.nuspec",
        ],
      },
      "Serilog/3.1.1": {
        type: "package",
        files: [
          "lib/net8.0/Serilog.dll",
          "lib/net8.0/Serilog.xml",
          "analyzers/dotnet/cs/Serilog.Analyzers.dll",
        ],
      },
    },
  };
  const { pkgList } = parseCsProjAssetsData(
    JSON.stringify(assets),
    "/src/App/obj/project.assets.json",
  );
  const packageFilesOf = (name) =>
    pkgList
      .find((p) => p.name === name)
      .properties.find((p) => p.name === "internal:PackageFiles").value;
  assert.strictEqual(packageFilesOf("coverlet.collector"), "");
  assert.strictEqual(packageFilesOf("Serilog"), "Serilog.dll");
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-dotnet-buildfiles-"));
  const slicesFile = join(tempDir, "dosai.json");
  try {
    writeFileSync(
      slicesFile,
      JSON.stringify({
        MethodCalls: [
          {
            Purl: "pkg:nuget/System.Runtime",
            Module: "System.Formats.Asn1.dll",
            Path: "App/Program.cs",
            LineNumber: 3,
            ClassName: "AsnWriter",
            CalledMethod: "WriteInteger",
          },
          {
            Module: "Serilog.dll",
            Path: "App/Program.cs",
            LineNumber: 5,
            ClassName: "Log",
            CalledMethod: "Information",
          },
        ],
      }),
    );
    addEvidenceForDotnet(pkgList, slicesFile);
    const coverlet = pkgList.find((p) => p.name === "coverlet.collector");
    assert.strictEqual(coverlet.evidence?.occurrences, undefined);
    assert.notStrictEqual(coverlet.scope, "required");
    const serilog = pkgList.find((p) => p.name === "Serilog");
    assert.deepStrictEqual(
      serilog.evidence.occurrences.map((o) => o.line),
      [5],
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// unresolvedVersionLabels (issue #4527): with msbuild off, the `$(Label)`
// versions that no static source settles are listed so the scan can say what
// evaluating the project would have resolved.
// ---------------------------------------------------------------------------

const LABELLED_CSPROJ = `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><PollyVersion>8.4.0</PollyVersion></PropertyGroup><ItemGroup>
  <PackageReference Include="Polly" Version="$(PollyVersion)" />
  <PackageReference Include="Moq" Version="$(MoqVersion)" />
  <PackageReference Include="Serilog" Version="$(SerilogVersion)" />
  <PackageReference Include="xunit" Version="$(XunitVersion)" />
  <PackageReference Include="Overridden" VersionOverride="$(OverrideVersion)" />
  <PackageReference Include="Element"><Version>$(ElementVersion)</Version></PackageReference>
  <PackageReference Include="Plain" Version="1.0.0" />
</ItemGroup></Project>`;

const LABEL_CANDIDATES = {
  // One candidate settles the label
  MoqVersion: ["4.20.69"],
  // More than one does not
  SerilogVersion: ["3.0.0", "3.1.1"],
};

it("lists the $(Label) versions no static source settles when msbuild is off", () => {
  const retMap = parseCsProjData(
    LABELLED_CSPROJ,
    "/src/Api/Api.csproj",
    {},
    false,
    LABEL_CANDIDATES,
  );
  assert.deepStrictEqual(retMap.unresolvedVersionLabels, [
    "ElementVersion",
    "OverrideVersion",
    "SerilogVersion",
    "XunitVersion",
  ]);
  const versionOf = (name) =>
    retMap.pkgList.find((p) => p.name === name)?.version;
  assert.strictEqual(versionOf("Polly"), "8.4.0");
  assert.strictEqual(versionOf("Moq"), "4.20.69");
  assert.strictEqual(versionOf("Plain"), "1.0.0");
});

it("lists no unresolved labels when every label is settled statically", () => {
  const csproj = `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><PollyVersion>8.4.0</PollyVersion></PropertyGroup><ItemGroup>
    <PackageReference Include="Polly" Version="$(PollyVersion)" />
    <PackageReference Include="Moq" Version="$(MoqVersion)" />
    <PackageReference Include="Plain" Version="1.0.0" />
  </ItemGroup></Project>`;
  for (const msbuildInstalled of [false, true]) {
    // Nothing is left for msbuild, so it is never asked
    const retMap = parseCsProjData(
      csproj,
      "/src/Api/Api.csproj",
      {},
      msbuildInstalled,
      { MoqVersion: ["4.20.69"] },
    );
    assert.deepStrictEqual(
      retMap.unresolvedVersionLabels,
      [],
      `msbuildInstalled ${msbuildInstalled}`,
    );
  }
});

await it("lists no unresolved labels when msbuild is available to settle them", async () => {
  // msbuild is asked and answers nothing: the labels were still left to it
  const safeSpawnSync = sinon.stub().returns({ status: 1, stdout: "" });
  const { parseCsProjData: parseWithMsbuild } = await esmock(
    "./parsers-dotnet.js",
    { "../core/fs.js": { safeSpawnSync } },
  );
  const retMap = parseWithMsbuild(
    LABELLED_CSPROJ,
    "/src/Api/Api.csproj",
    {},
    true,
    LABEL_CANDIDATES,
  );
  sinon.assert.calledOnce(safeSpawnSync);
  assert.deepStrictEqual(safeSpawnSync.firstCall.args[1].slice(3), [
    "-getProperty:ElementVersion",
    "-getProperty:OverrideVersion",
    "-getProperty:SerilogVersion",
    "-getProperty:XunitVersion",
  ]);
  assert.deepStrictEqual(retMap.unresolvedVersionLabels, []);
});

it("indexes props elements named after Object.prototype members as ordinary properties", () => {
  const tempDir = mkdtempSync(join(tmpdir(), "cdxgen-props-proto-"));
  try {
    const propsFile = join(tempDir, "Directory.Build.props");
    writeFileSync(
      propsFile,
      "<Project><PropertyGroup><constructor>1.0.0</constructor><__proto__>2.0.0</__proto__><toString>3.0.0</toString></PropertyGroup><PropertyGroup><constructor>1.0.0</constructor></PropertyGroup></Project>",
    );
    const nodes = getPropertyGroupTextNodes([propsFile]);
    assert.deepStrictEqual(nodes.constructor, ["1.0.0"]);
    assert.deepStrictEqual(
      Object.getOwnPropertyDescriptor(nodes, "__proto__")?.value,
      ["2.0.0"],
    );
    assert.deepStrictEqual(nodes.toString, ["3.0.0"]);
    assert.strictEqual({}.constructor, Object);
    const index = indexPropsProperties([propsFile]);
    assert.deepStrictEqual(index.treeWide.constructor, ["1.0.0"]);
    const candidates = projectPropertyCandidates(
      join(tempDir, "App.csproj"),
      index,
    );
    assert.deepStrictEqual(candidates.toString, ["3.0.0"]);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("parseCsPkgLockData resolves dependencies case-insensitively without rescanning the targets", () => {
  const target = {};
  const count = 1000;
  for (let i = 0; i < count; i++) {
    const dependencies = {};
    if (i + 1 < count) {
      dependencies[`PKG${i + 1}`] = "[1.0.0, )";
    }
    target[`Pkg${i}`] = { type: "Transitive", resolved: "1.0.0", dependencies };
  }
  const runtimeTarget = {
    "Runtime.Only": { type: "Transitive", resolved: "2.0.0" },
  };
  target.Pkg0.dependencies["runtime.only"] = "[2.0.0, )";
  const lockData = JSON.stringify({
    version: 1,
    dependencies: { "net8.0": target, "net8.0/linux-x64": runtimeTarget },
  });
  // The lowercasing of package ids is counted. Searching every target for
  // each dependency lowercased every id once per dependency: about 1,000,000
  // calls here. parseCsPkgLockData() is synchronous, so no other test runs
  // while the prototype is wrapped.
  const toLowerCase = sinon.spy(String.prototype, "toLowerCase");
  let result;
  try {
    result = parseCsPkgLockData(lockData, "packages.lock.json");
  } finally {
    toLowerCase.restore();
  }
  assert.ok(
    toLowerCase.callCount < 10 * count,
    `${toLowerCase.callCount} toLowerCase calls`,
  );
  const { pkgList, dependenciesList } = result;
  assert.strictEqual(pkgList.length, count + 1);
  const first = dependenciesList.find((d) => d.ref === "pkg:nuget/Pkg0@1.0.0");
  assert.deepStrictEqual(first.dependsOn, [
    "pkg:nuget/Pkg1@1.0.0",
    "pkg:nuget/Runtime.Only@2.0.0",
  ]);
});

it("points assets dependency edges at the target's spelling of an id", () => {
  const { dependenciesList } = parseCsProjAssetsData(
    JSON.stringify({
      targets: {
        "net8.0": {
          "App.Core/1.0.0": { dependencies: { "newtonsoft.JSON": "13.0.0" } },
          "Newtonsoft.Json/13.0.3": {},
        },
      },
      libraries: {},
    }),
    "project.assets.json",
  );
  assert.deepStrictEqual(
    dependenciesList.find((d) => d.ref === "pkg:nuget/App.Core@1.0.0")
      .dependsOn,
    ["pkg:nuget/Newtonsoft.Json@13.0.3"],
  );
});

it("does not read props files above the scan that the allowed paths leave out", () => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-dotnet-allowed-"));
  const original = process.env.CDXGEN_SERVER_ALLOWED_PATHS;
  try {
    const scanDir = join(root, "App");
    mkdirSync(join(root, "artifacts", "obj", "App"), { recursive: true });
    mkdirSync(scanDir);
    writeFileSync(
      join(root, "Directory.Build.props"),
      '<Project><PropertyGroup><UseArtifactsOutput>true</UseArtifactsOutput></PropertyGroup><ItemGroup><PackageReference Include="implied" Version="1.0.0" /></ItemGroup></Project>',
    );
    writeFileSync(
      join(root, "artifacts", "obj", "App", "project.assets.json"),
      JSON.stringify({
        project: {
          restore: {
            outputPath: "/w/artifacts/obj/App/",
            projectPath: "/w/App/App.csproj",
          },
        },
      }),
    );
    const projFile = join(scanDir, "App.csproj");
    writeFileSync(projFile, '<Project Sdk="Microsoft.NET.Sdk" />');
    const read = () => [
      getImportedProps(projFile, "Directory.Build.props", {}, scanDir),
      getInheritedPackageReferences(projFile, {}, scanDir).length,
      dotnetRestoreAssetsFile(projFile, {}, scanDir),
    ];
    process.env.CDXGEN_SERVER_ALLOWED_PATHS = scanDir;
    assert.deepStrictEqual(read(), [undefined, 0, undefined]);
    process.env.CDXGEN_SERVER_ALLOWED_PATHS = root;
    const [props, implied, assetsFile] = read();
    assert.strictEqual(props.file, join(root, "Directory.Build.props"));
    assert.strictEqual(implied, 1);
    assert.strictEqual(
      assetsFile,
      join(root, "artifacts", "obj", "App", "project.assets.json"),
    );
  } finally {
    if (original === undefined) {
      delete process.env.CDXGEN_SERVER_ALLOWED_PATHS;
    } else {
      process.env.CDXGEN_SERVER_ALLOWED_PATHS = original;
    }
    rmSync(root, { recursive: true, force: true });
  }
});

it("leaves an assets file that links out of the directory it shares with the project", () => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-dotnet-artifacts-link-"));
  const outside = mkdtempSync(join(tmpdir(), "cdxgen-dotnet-outside-"));
  const warnStub = sinon.stub(console, "warn");
  try {
    writeFileSync(
      join(root, "Directory.Build.props"),
      "<Project><PropertyGroup><UseArtifactsOutput>true</UseArtifactsOutput></PropertyGroup></Project>",
    );
    mkdirSync(join(outside, "obj", "App"), { recursive: true });
    writeFileSync(
      join(outside, "obj", "App", "project.assets.json"),
      JSON.stringify({
        project: {
          restore: {
            outputPath: "/w/artifacts/obj/App/",
            projectPath: "/w/App/App.csproj",
          },
        },
      }),
    );
    const projFile = join(root, "App", "App.csproj");
    mkdirSync(dirname(projFile));
    writeFileSync(projFile, '<Project Sdk="Microsoft.NET.Sdk" />');
    // A junction needs no privilege on Windows
    symlinkSync(outside, join(root, "artifacts"), "junction");
    assert.strictEqual(
      dotnetRestoreDir(projFile, {}, root),
      join(root, "artifacts", "obj", "App"),
    );
    for (const scanDir of [root, dirname(projFile)]) {
      assert.strictEqual(
        dotnetRestoreAssetsFile(projFile, {}, scanDir),
        undefined,
      );
    }
  } finally {
    warnStub.restore();
    rmSync(root, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

it("leaves a version label with several candidates unresolved", () => {
  const { pkgList } = parseCsProjData(
    '<Project><Choose><When Condition="a"><PropertyGroup><V>1.0.0</V></PropertyGroup></When><Otherwise><PropertyGroup><v>2.0.0</v></PropertyGroup></Otherwise></Choose><ItemGroup><PackageReference Include="a" Version="$(V)" /><PackageReference Include="b" /><PackageReference Update="b" Version="1.0.0" /><PackageReference Update="b" Version="2.0.0" /></ItemGroup></Project>',
    "/src/App/App.csproj",
    {},
    false,
    { V: ["3.0.0"] },
  );
  assert.deepStrictEqual(
    pkgList.map((p) => [p.name, p.version]),
    [
      ["a", undefined],
      ["b", undefined],
    ],
  );
});

it("evaluates MSBuild conditions with three values", () => {
  const values = {
    set: "yes",
    version: "8.0.1",
    empty: "",
    quoted: "a b",
    Pipe: "Debug|AnyCPU",
  };
  const property = (name) =>
    Object.hasOwn(values, name) ? values[name] : null;
  const exists = (path) => (path === "here" ? true : null);
  const check = (expected, conditions) => {
    for (const condition of conditions) {
      assert.strictEqual(
        evaluateMsbuildCondition(condition, { property, exists }),
        expected,
        condition,
      );
    }
  };
  check(true, [
    undefined,
    "",
    "$(set)",
    "'$(set)' == 'YES'",
    "$(set) == true",
    "'$(set)' != ''",
    "'$(empty)' == ''",
    "!('$(set)' == 'no')",
    "!'off'",
    "!!true",
    "'on' == 'true'",
    "'1.0' == '1'",
    "0x10 == 16",
    "'$(version)' < '8.0.10'",
    "'$(version)' >= '8.0.1'",
    "'10.0' > '8.0'",
    "-1 < 1",
    "'$(Pipe)' == 'debug|anycpu'",
    "true or false and false",
    "  ABC=='abc' AnD 'x'!='y' ",
    "'$(unknown)' == 'x' or true",
    "true or '' < 1",
    "Exists('here')",
    "('a') == a",
  ]);
  check(false, [
    "(true or false) and false",
    "' a ' == 'a'",
    "'1.2.3' == '1.2.3.0'",
    "'$(unknown)' == 'x' and false",
    "false and '' < 1",
  ]);
  check(null, [
    "$(unknown)",
    "'$(unknown)' == ''",
    "$(empty)",
    "!'abc'",
    "'abc' and true",
    "'' < 1",
    "'1.0.0-rc' > 1",
    "'8.0' > '8.0.0'",
    "Exists('there')",
    "HasTrailingSlash('a')",
    "$(set.StartsWith('y'))",
    "$([MSBuild]::IsOSPlatform('windows'))",
    "'$([System.IO.Path]::Combine('a', 'b'))' == ''",
    "@(Compile) == ''",
    "'%(Identity)' == ''",
    "'%24' == ''",
    "'it''s' != ''",
    "'a' = 'a'",
    "true true",
    "'a' ==",
    "('a' == 'a'",
    "'$(set' == ''",
    "'open",
    "a.b == 'a.b'",
  ]);
});

it("bounds the size and nesting of a condition", () => {
  const property = () => "";
  const deep = (count) => `${"(".repeat(count)}true${")".repeat(count)}`;
  assert.strictEqual(evaluateMsbuildCondition(deep(8), { property }), true);
  for (const condition of [
    deep(100000),
    `${"!".repeat(100000)}true`,
    `${"true or ".repeat(100000)}true`,
    `'${"$(".repeat(100000)}'`,
    `${"Exists(".repeat(1000)}`,
  ]) {
    assert.strictEqual(evaluateMsbuildCondition(condition, { property }), null);
  }
});

const withProject = (files, run) => {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-dotnet-eval-"));
  try {
    for (const [name, content] of Object.entries(files)) {
      const file = join(root, ...name.split("/"));
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, content);
    }
    run(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
};
const include = (id, condition = "") =>
  `<PackageReference Include="${id}" Version="1.0.0"${condition ? ` Condition="${condition}"` : ""} />`;
const inheritedIds = (root, name = "App/App.csproj") =>
  evaluateDotnetProject(join(root, ...name.split("/")), {}, root)
    .inherited.map((r) => r.include)
    .sort();

it("leaves a property unknown when the SDK or an unread import may set it", () => {
  const conditions = `<ItemGroup>${include("unset", "'$(Custom)' == ''")}${include("sdk", "'$(Configuration)' == ''")}${include("underscore", "'$(_Custom)' == ''")}${include("proto", "'$(constructor)' == '' and '$(toString)' == ''")}</ItemGroup>`;
  for (const [attributes, body, expected] of [
    ['Sdk="Microsoft.NET.Sdk"', "", ["proto", "unset"]],
    ['Sdk="Microsoft.NET.Sdk.Web/8.0.0"', "", ["proto", "unset"]],
    ['Sdk="Vendor.Sdk"', "", []],
    ['Sdk="Microsoft.NET.Sdk"', '<Sdk Name="Vendor.Sdk" />', []],
    ['Sdk="Microsoft.NET.Sdk"', '<Import Project="eng/More.props" />', []],
    [
      'Sdk="Microsoft.NET.Sdk"',
      '<Import Project="eng/More.props" Condition="false" />',
      ["proto", "unset"],
    ],
  ]) {
    withProject(
      {
        "App/App.csproj": `<Project ${attributes}>${body}</Project>`,
        "Directory.Build.targets": `<Project>${conditions}</Project>`,
      },
      (root) => {
        assert.deepStrictEqual(
          inheritedIds(root),
          expected,
          `${attributes} ${body}`,
        );
      },
    );
  }
});

it("sets properties and reads Choose in the order MSBuild does", () => {
  withProject(
    {
      "Directory.Build.props": `<Project><PropertyGroup><A>1</A></PropertyGroup><Choose><When Condition="'$(Body)' == 'yes'"><ItemGroup>${include("chooseSeesBody")}</ItemGroup></When><Otherwise><ItemGroup>${include("chooseBeforeBody")}</ItemGroup></Otherwise></Choose><ItemGroup>${include("itemSeesBody", "'$(Body)' == 'yes'")}${include("itemSeesTargets", "'$(A)' == '3'")}${include("maybe", "'$(B)' == '1'")}${include("settled", "'$(C)' == '2'")}</ItemGroup></Project>`,
      "App/App.csproj": `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><Body>yes</Body><A>$(A)2</A><B Condition="'$(Configuration)' == 'x'">1</B><C Condition="'$(Configuration)' == 'x'">1</C></PropertyGroup></Project>`,
      "Directory.Build.targets": `<Project><PropertyGroup><A Condition="'$(A)' == '12'">3</A><C>2</C></PropertyGroup></Project>`,
    },
    (root) => {
      assert.deepStrictEqual(inheritedIds(root), [
        "chooseBeforeBody",
        "itemSeesBody",
        "itemSeesTargets",
        "settled",
      ]);
    },
  );
});

it("does not ask about paths outside the scan and the file that asks", () => {
  withProject(
    {
      "outside.txt": "",
      "scan/App/App.csproj": "<Project />",
      "scan/App/here.txt": "",
      "scan/Directory.Build.props": `<Project><ItemGroup>${include("here", "Exists('here.txt')")}${include("outside", "Exists('../../outside.txt')")}${include("absent", "!Exists('../../nothing.txt')")}</ItemGroup></Project>`,
    },
    (root) => {
      const scanDir = join(root, "scan");
      const { inherited } = evaluateDotnetProject(
        join(scanDir, "App", "App.csproj"),
        {},
        scanDir,
      );
      assert.deepStrictEqual(
        inherited.map((r) => r.include),
        ["here"],
      );
    },
  );
});

it("expands a property that doubles itself only so far", () => {
  const doubling = "<A>$(A)$(A)</A>".repeat(60);
  withProject(
    {
      "App/App.csproj": `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><A>x</A>${doubling}</PropertyGroup></Project>`,
      "Directory.Build.props": `<Project><ItemGroup>${include("long", "'$(A)' != ''")}${include("plain")}</ItemGroup></Project>`,
    },
    (root) => {
      assert.deepStrictEqual(inheritedIds(root), ["plain"]);
    },
  );
});

it("keeps a reference named like an Object.prototype member under its own name", () => {
  const { pkgList } = parseCsProjData(
    `<Project><ItemGroup>${include("constructor")}${include("__proto__")}</ItemGroup></Project>`,
    "/src/App/App.csproj",
  );
  assert.deepStrictEqual(
    pkgList.map((p) => p.name),
    ["constructor", "__proto__"],
  );
});

// Restore output that names its project, relative to where it is written
const restoreOutput = (outputPath, projectPath) =>
  JSON.stringify({ project: { restore: { outputPath, projectPath } } });
const group = (body, condition = "") =>
  `<PropertyGroup${condition ? ` Condition="${condition}"` : ""}>${body}</PropertyGroup>`;
const objPath = (value, condition = "") =>
  `<BaseIntermediateOutputPath${condition ? ` Condition="${condition}"` : ""}>${value}</BaseIntermediateOutputPath>`;
const sdkProject = (body = "") =>
  `<Project Sdk="Microsoft.NET.Sdk">${body}</Project>`;
const sdkImports = (before, after = "") =>
  `<Project>${before}<Import Project="Sdk.props" Sdk="Microsoft.NET.Sdk" />${after}<Import Project="Sdk.targets" Sdk="Microsoft.NET.Sdk" /></Project>`;
const HERE = "$(MSBuildThisFileDirectory)";
const NAME = "$(MSBuildProjectName)";

/**
 * Check the restore directories of small trees, each scanned from its project
 * folder. `expected` is relative to the tree, and undefined for an unknown one.
 */
const checkRestoreDirs = (cases) => {
  for (const [label, { project = "App/App.csproj", body, ...rest }] of cases) {
    const { expected, build, ...files } = rest;
    withProject(
      {
        [project]: body ?? sdkProject(),
        ...(build
          ? { "Directory.Build.props": `<Project>${build}</Project>` }
          : {}),
        ...files,
      },
      (root) => {
        const projFile = join(root, ...project.split("/"));
        for (const scanDir of [dirname(projFile), root]) {
          assert.strictEqual(
            dotnetRestoreDir(projFile, {}, scanDir),
            expected === undefined
              ? undefined
              : join(root, ...expected.split("/")),
            label,
          );
        }
      },
    );
  }
};

it("tells where restore writes as `dotnet restore` does", () => {
  // Every expected value was read off the .NET SDK 11.0.101
  checkRestoreDirs([
    ["default", { expected: "App/obj" }],
    [
      "moved",
      {
        build: group(objPath(`${HERE}_temp/obj/${NAME}/`)),
        expected: "_temp/obj/App",
      },
    ],
    [
      "backslashes",
      { build: group(objPath(`${HERE}o\\${NAME}\\`)), expected: "o/App" },
    ],
    [
      "relative to the project",
      { build: group(objPath(`obj\\${NAME}\\`)), expected: "App/obj/App" },
    ],
    ["no trailing slash", { build: group(objPath(`${HERE}q`)), expected: "q" }],
    [
      "other case",
      {
        build: group(
          "<baseintermediateoutputpath>$(msbuildthisfiledirectory)z/$(MSBUILDPROJECTNAME)</baseintermediateoutputpath>",
        ),
        expected: "z/App",
      },
    ],
    [
      "dot and space in the name",
      {
        project: "My Dir/My.App Tests.csproj",
        build: group(objPath(`${HERE}o/${NAME}/`)),
        expected: "o/My.App Tests",
      },
    ],
    [
      "Visual Basic",
      {
        project: "App/App.vbproj",
        build: group(objPath(`${HERE}o/${NAME}/`)),
        expected: "o/App",
      },
    ],
    [
      "F#",
      {
        project: "App/App.fsproj",
        build: group(objPath(`${HERE}o/${NAME}/`)),
        expected: "o/App",
      },
    ],
    [
      "condition on the name",
      {
        build: group(
          objPath(`${HERE}c/`, `'${NAME}' == 'App'`) +
            objPath(`${HERE}d/`, "'$(BaseIntermediateOutputPath)' == ''"),
        ),
        expected: "c",
      },
    ],
    [
      "condition without spaces",
      {
        build: group(objPath("a/", "'$(BaseIntermediateOutputPath)'==''")),
        expected: "App/a",
      },
    ],
    [
      "own earlier value",
      {
        build:
          group(objPath(`${HERE}one/`)) +
          group(objPath("$(BaseIntermediateOutputPath)two/")),
        expected: "one/two",
      },
    ],
    [
      "empty Configuration",
      { build: group(objPath(`${HERE}o/$(Configuration)/`)), expected: "o" },
    ],
    [
      "own Configuration",
      {
        build: group(
          `<Configuration Condition="'$(Configuration)'==''">Release</Configuration>${objPath(`${HERE}o/$(Configuration)/`)}`,
        ),
        expected: "o/Release",
      },
    ],
    [
      "import",
      {
        build: '<Import Project="build\\paths.props" />',
        "build/paths.props": `<Project>${group(objPath(`${HERE}../i/${NAME}/`))}</Project>`,
        expected: "i/App",
      },
    ],
    [
      "import guarded by Exists",
      {
        build:
          '<Import Project="build/a.props" Condition="Exists(\'build/a.props\')" /><Import Project="build/b.props" Condition="Exists(\'build/b.props\')" />',
        "build/a.props": `<Project>${group(objPath(`${HERE}../i/`))}</Project>`,
        expected: "i",
      },
    ],
    [
      "import by function",
      {
        build: `<Import Project="$([MSBuild]::GetPathOfFileAbove('common.props', '${HERE}'))" />`,
        "common.props": `<Project>${group(objPath(`${HERE}cm/`))}</Project>`,
        expected: "cm",
      },
    ],
    [
      "import of the file above",
      {
        project: "src/App/App.csproj",
        build: group(objPath(`${HERE}far/`)),
        "src/Directory.Build.props":
          "<Project><Import Project=\"$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', '$(MSBuildThisFileDirectory)../'))\" /></Project>",
        expected: "far",
      },
    ],
    [
      "file above not imported",
      {
        project: "src/App/App.csproj",
        build: group(objPath(`${HERE}far/`)),
        "src/Directory.Build.props": "<Project />",
        expected: "src/App/obj",
      },
    ],
    [
      "too late in the project",
      { body: sdkProject(group(objPath("../late/"))), expected: "App/obj" },
    ],
    [
      "before an explicit SDK import",
      { body: sdkImports(group(objPath("../early/"))), expected: "early" },
    ],
    [
      "after an explicit SDK import",
      { body: sdkImports("", group(objPath("../late/"))), expected: "App/obj" },
    ],
    [
      "props switched off",
      {
        build: group(objPath(`${HERE}s/`)),
        body: sdkImports(
          group("<ImportDirectoryBuildProps>false</ImportDirectoryBuildProps>"),
        ),
        expected: "App/obj",
      },
    ],
    [
      "MSBuildProjectExtensionsPath",
      {
        build: group(
          `${objPath(`${HERE}a/`)}<MSBuildProjectExtensionsPath>${HERE}b/${NAME}</MSBuildProjectExtensionsPath>`,
        ),
        expected: "b/App",
      },
    ],
    [
      "MSBuildProjectExtensionsPath in the project",
      {
        body: sdkProject(
          group(
            "<MSBuildProjectExtensionsPath>../late/</MSBuildProjectExtensionsPath>",
          ),
        ),
        expected: "late",
      },
    ],
    [
      "RestoreOutputPath",
      {
        build: group(
          `${objPath(`${HERE}a/`)}<RestoreOutputPath>${HERE}r/</RestoreOutputPath>`,
        ),
        expected: "r",
      },
    ],
    [
      "RestoreOutputPath in the project",
      {
        body: sdkProject(
          group(
            "<RestoreOutputPath>$(MSBuildProjectExtensionsPath)$(Configuration)/</RestoreOutputPath>",
          ),
        ),
        expected: "App/obj/Debug",
      },
    ],
    [
      "RestoreOutputPath in the targets",
      {
        "Directory.Build.targets": `<Project>${group(`<RestoreOutputPath>${HERE}t/</RestoreOutputPath>`)}</Project>`,
        expected: "t",
      },
    ],
    [
      "Directory.Packages.props is too late",
      {
        "Directory.Packages.props": `<Project>${group(objPath(`${HERE}pk/`))}</Project>`,
        expected: "App/obj",
      },
    ],
    [
      "ProjectAssetsFile",
      {
        build: group(
          `<ProjectAssetsFile>${HERE}p/project.assets.json</ProjectAssetsFile>`,
        ),
        expected: "App/obj",
      },
    ],
    [
      "no SDK",
      {
        build: group(objPath(`${HERE}lg/`)),
        body: `<Project>${group(objPath("mine/"))}<Import Project="$(MSBuildToolsPath)\\Microsoft.CSharp.targets" /></Project>`,
        expected: "lg",
      },
    ],
  ]);
});

it("evaluates the artifacts output layout with the other restore settings", () => {
  const artifacts = "<UseArtifactsOutput>true</UseArtifactsOutput>";
  checkRestoreDirs([
    ["on", { build: group(artifacts), expected: "artifacts/obj/App" }],
    [
      "condition is false",
      {
        build: group(
          `<UseArtifactsOutput Condition="'${NAME}' == 'Nope'">true</UseArtifactsOutput>`,
        ),
        expected: "App/obj",
      },
    ],
    [
      "false, then true",
      {
        build:
          group("<UseArtifactsOutput>false</UseArtifactsOutput>") +
          group(artifacts),
        expected: "artifacts/obj/App",
      },
    ],
    [
      "own obj wins",
      { build: group(artifacts + objPath(`${HERE}x/`)), expected: "x" },
    ],
    [
      "project name too late",
      {
        build: group(artifacts),
        body: sdkProject(
          group("<ArtifactsProjectName>Zed</ArtifactsProjectName>"),
        ),
        expected: "artifacts/obj/App",
      },
    ],
    [
      "project name",
      {
        build: group(
          `${artifacts}<ArtifactsProjectName>Q</ArtifactsProjectName>`,
        ),
        expected: "artifacts/obj/Q",
      },
    ],
    [
      "without the project name",
      {
        build: group(
          `${artifacts}<IncludeProjectNameInArtifactsPaths>false</IncludeProjectNameInArtifactsPaths>`,
        ),
        expected: "artifacts/obj",
      },
    ],
    [
      "not for obj",
      {
        build: group(
          `${artifacts}<UseArtifactsIntermediateOutput>false</UseArtifactsIntermediateOutput>`,
        ),
        expected: "App/obj",
      },
    ],
    [
      "path alone",
      {
        build: group(`<ArtifactsPath>${HERE}out</ArtifactsPath>`),
        expected: "out/obj/App",
      },
    ],
    [
      "path, switched off",
      {
        build: group(
          `<ArtifactsPath>${HERE}out</ArtifactsPath><UseArtifactsOutput>false</UseArtifactsOutput>`,
        ),
        expected: "App/obj",
      },
    ],
    [
      "no props file",
      { body: sdkImports(group(artifacts)), expected: "App/artifacts/obj" },
    ],
    // The SDK may be one that only builds on the .NET SDK
    [
      "other SDK",
      {
        build: group(artifacts),
        body: '<Project Sdk="Vendor.Sdk/1.0.0" />',
        expected: "artifacts/obj/App",
      },
    ],
  ]);
});

it("puts paths together with a few property functions and no others", () => {
  const relativeObj = `$([MSBuild]::MakeRelative('$(MSBuildProjectDirectory)', '$(BaseIntermediateOutputPath)'))`;
  const at = (value, expected) => [
    value,
    { build: group(objPath(value)), expected },
  ];
  checkRestoreDirs([
    [
      "MakeRelative as Radarr",
      {
        build: group(
          `<RootDir>${HERE}..\\</RootDir>${objPath(`$(RootDir)_temp\\obj\\${NAME}\\`)}${objPath(relativeObj)}`,
        ),
        "src/App/App.csproj": sdkProject(),
        "src/Directory.Build.props": `<Project>${group(`<RootDir>${HERE}..\\</RootDir>${objPath(`$(RootDir)_temp\\obj\\${NAME}\\`)}${objPath(relativeObj)}`)}</Project>`,
        project: "src/App/App.csproj",
        expected: "_temp/obj/App",
      },
    ],
    [
      "unquoted MakeRelative",
      {
        build: group(
          objPath(`${HERE}m\\`) + objPath(relativeObj.replaceAll("'", "")),
        ),
        expected: "m",
      },
    ],
    [
      "suffix from MakeRelative",
      {
        build: group(
          `<BaseArtifactsPath>$([System.IO.Path]::GetFullPath('${HERE}artifacts/'))</BaseArtifactsPath><BaseArtifactsPathSuffix>$([MSBuild]::MakeRelative(${HERE}, $(MSBuildProjectDirectory)))</BaseArtifactsPathSuffix>${objPath("$(BaseArtifactsPath)obj/$(BaseArtifactsPathSuffix)/")}`,
        ),
        expected: "artifacts/obj/App",
      },
    ],
    [
      "RepoRoot",
      {
        build: group(
          `<RepoRoot Condition="'$(RepoRoot)'==''">$([MSBuild]::NormalizeDirectory('${HERE}'))</RepoRoot>${objPath(`$(RepoRoot)obj\\${NAME}\\`)}`,
        ),
        expected: "obj/App",
      },
    ],
    [
      "RepoRoot from a marker",
      {
        build: group(
          `<RepoRoot>$([MSBuild]::GetDirectoryNameOfFileAbove($(MSBuildProjectDirectory), 'marker.txt'))</RepoRoot>${objPath("$(RepoRoot)\\ab\\")}`,
        ),
        "marker.txt": "",
        expected: "ab",
      },
    ],
    at(`$([System.IO.Path]::Combine('${HERE}', "c b", ${NAME}))`, "c b/App"),
    at(
      "$([MSBuild]::EnsureTrailingSlash($([System.IO.Path]::Combine($(MSBuildThisFileDirectory), `t`))))",
      "t",
    ),
    at(`$([msbuild]::normalizepath( '${HERE}' , 'x' , '..' , 'y' ))`, "y"),
    at(`$([System.IO.Path]::GetFullPath('../g', '${HERE}h/'))`, "g"),
    at(`$([System.IO.Path]::Combine('gone', '${HERE}k'))`, "k"),
    at("$([System.IO.Path]::GetTempPath())obj/"),
    at("$([System.IO.File]::ReadAllText('/etc/hostname'))/obj/"),
    at("$([System.Environment]::GetEnvironmentVariable('HOME'))/obj/"),
    at("$([System.IO.Path]::Combine('a', 'b').Replace('a', 'z'))"),
    at("$([MSBuild]::MakeRelative('', 'a'))"),
    at("$([MSBuild]::MakeRelative('a'))"),
    at("$([System.IO.Path]::GetFullPath(''))"),
    at("$([MSBuild]::NormalizePath('a'"),
    at("$([MSBuild]::NormalizePath('a)"),
    at("$([MSBuild]::NormalizePath(a(b)))"),
    at(`${"$([MSBuild]::NormalizePath(".repeat(400)}a${"))".repeat(400)}`),
  ]);
});

it("leaves the restore directory unknown when the files do not decide it", () => {
  const { build, ...moved } = { build: group(objPath(`${HERE}m/`)) };
  checkRestoreDirs([
    [
      "solution folder",
      { build: group(objPath(`$(SolutionDir)obj/${NAME}/`)) },
    ],
    ["home folder", { build: group(objPath("$(HOME)/obj/")) }],
    [
      "operating system",
      { build: group(objPath(`${HERE}w/`, "'$(OS)' == 'Windows_NT'")) },
    ],
    [
      "build server",
      {
        build: group(
          `<UseArtifactsOutput Condition="'$(CI)' == 'true'">true</UseArtifactsOutput>`,
        ),
      },
    ],
    [
      "unread import sets the root",
      {
        build: `<Import Project="$(Tools)/x.props" /><Import Project="gone.props" />${group(objPath("$(RepoRoot)/obj/"))}`,
      },
    ],
    [
      "undecided import",
      {
        build: `<Import Project="m.props" Condition="'$(CI)' == 'true'" />`,
        "m.props": `<Project>${build}</Project>`,
      },
    ],
    ["malformed project", { ...moved, body: "<Project" }],
    ["other project type", { project: "App/App.tsproj" }],
    // Nothing can be read, so the default is what is left
    [
      "malformed props",
      {
        "Directory.Build.props": "<Project><PropertyGroup>",
        expected: "App/obj",
      },
    ],
  ]);
  assert.strictEqual(dotnetRestoreDir(undefined), undefined);
  assert.strictEqual(dotnetRestoreDir("/nowhere/App.csproj"), undefined);
});

it("does not resolve a network share or another operating system's path", () => {
  const values = [
    "\\\\server\\share\\obj\\",
    "//server/share/obj/",
    "\\\\?\\C:\\obj\\",
    "$([MSBuild]::NormalizePath('\\\\server\\share', 'obj'))",
    "$([System.IO.Path]::Combine('a', '//server/share'))",
    "$([MSBuild]::MakeRelative('//server/share/a', '//server/share/obj'))",
  ];
  if (process.platform !== "win32") {
    values.push(
      "C:\\obj\\",
      "c:obj",
      "$([System.IO.Path]::Combine('a', 'D:\\obj'))",
    );
  }
  checkRestoreDirs(
    values.map((value) => [value, { build: group(objPath(value)) }]),
  );
});

it("bounds the values and imports a restore directory is made from", () => {
  const doubled = `<A>x</A>${"<A>$(A)$(A)</A>".repeat(60)}`;
  // Values that stay below the limit each, and are too much together
  const many = `<A>${"x".repeat(4000)}</A>${Array.from({ length: 3000 }, (_v, i) => `<P${i}>$(A)</P${i}>`).join("")}`;
  const chain = Object.fromEntries(
    Array.from({ length: 400 }, (_v, i) => [
      `p${i}.props`,
      i === 399
        ? `<Project>${group(objPath(`${HERE}end/`))}</Project>`
        : `<Project><Import Project="p${i + 1}.props" /></Project>`,
    ]),
  );
  checkRestoreDirs([
    ["doubled", { build: group(doubled + objPath("$(A)")) }],
    [
      "doubled by a function",
      {
        build: group(
          doubled.replaceAll(
            "$(A)$(A)",
            "$([System.IO.Path]::Combine('$(A)', '$(A)'))",
          ) + objPath("$(A)"),
        ),
      },
    ],
    ["many", { build: group(many + objPath("$(P2999)")) }],
    [
      "imports in a circle",
      {
        build: '<Import Project="a.props" />',
        "a.props": `<Project>${group(objPath(`${HERE}a/`))}<Import Project="Directory.Build.props" /><Import Project="a.props" /></Project>`,
        expected: "a",
      },
    ],
    [
      "long chain of imports",
      { ...chain, build: '<Import Project="p0.props" />', expected: "App/obj" },
    ],
  ]);
});

it("finds the restore output of a project and refuses another project's", () => {
  const build = `<Project>${group(objPath(`${HERE}shared/`))}</Project>`;
  withProject(
    {
      "Directory.Build.props": build,
      "App/App.csproj": sdkProject(),
      "Lib/Lib.csproj": sdkProject(),
      // Recorded on another machine
      "shared/project.assets.json": restoreOutput(
        "D:\\w\\shared\\",
        "D:\\w\\Lib\\Lib.csproj",
      ),
    },
    (root) => {
      const file = join(root, "shared", "project.assets.json");
      const lib = join(root, "Lib", "Lib.csproj");
      assert.strictEqual(
        dotnetRestoreAssetsFile(lib, {}, join(root, "Lib")),
        file,
      );
      assert.deepStrictEqual(outsideDotnetRestoreOutputs(join(root, "Lib")), [
        file,
      ]);
      assert.strictEqual(
        dotnetRestoreAssetsFile(join(root, "App", "App.csproj"), {}, root),
        undefined,
      );
      assert.deepStrictEqual(
        outsideDotnetRestoreOutputs(join(root, "App")),
        [],
      );
      // A recursive scan finds the file in its own tree
      assert.deepStrictEqual(outsideDotnetRestoreOutputs(root), []);
    },
  );
});

it("tells two projects of one folder apart", () => {
  withProject(
    {
      "Directory.Build.props": `<Project>${group(objPath(`${HERE}o/${NAME}/`, `'${NAME}' != 'A'`))}</Project>`,
      "App/A.csproj": sdkProject(),
      "App/B.Tests.csproj": sdkProject(),
      "App/obj/project.assets.json": restoreOutput(
        "/w/App/obj/",
        "/w/App/A.csproj",
      ),
      "o/B.Tests/project.assets.json": restoreOutput(
        "/w/o/B.Tests/",
        "/w/App/B.Tests.csproj",
      ),
    },
    (root) => {
      assert.deepStrictEqual(outsideDotnetRestoreOutputs(join(root, "App")), [
        join(root, "o", "B.Tests", "project.assets.json"),
      ]);
    },
  );
});

it("reads the two names macOS has for a directory as one", () => {
  withProject(
    {
      "App/App.csproj": sdkProject(
        group("<RestoreOutputPath>../late/</RestoreOutputPath>"),
      ),
      "late/project.assets.json": restoreOutput(
        "/private/tmp/x/late/",
        "/tmp/x/App/App.csproj",
      ),
    },
    (root) => {
      assert.deepStrictEqual(outsideDotnetRestoreOutputs(join(root, "App")), [
        join(root, "late", "project.assets.json"),
      ]);
    },
  );
});

it("does not search for files above the project outside the allowed paths", () => {
  const original = process.env.CDXGEN_SERVER_ALLOWED_PATHS;
  const above = (call) =>
    group(`<Found>${call}</Found>${objPath("f$(Found)/")}`);
  const files = {
    "marker.txt": "",
    "other/marker.txt": "",
    "repo/marker.txt": "",
    "repo/App/App.csproj": sdkProject(),
  };
  const dirFor = (call, allowed) => {
    let dir;
    withProject(
      {
        ...files,
        "repo/Directory.Build.props": `<Project>${above(call)}</Project>`,
      },
      (root) => {
        process.env.CDXGEN_SERVER_ALLOWED_PATHS = allowed
          ? join(root, allowed)
          : "";
        const projectDir = join(root, "repo", "App");
        dir = dotnetRestoreDir(join(projectDir, "App.csproj"), {}, projectDir);
      },
    );
    return dir;
  };
  const from = (start, name = "marker.txt") =>
    `$([MSBuild]::MakeRelative('$(MSBuildProjectDirectory)', $([MSBuild]::GetDirectoryNameOfFileAbove('${start}', '${name}'))))`;
  try {
    assert.ok(dirFor(from(HERE), "repo"));
    assert.ok(dirFor(from(`${HERE}../`)));
    assert.strictEqual(dirFor(from(`${HERE}../`), "repo"), undefined);
    // Not above the project, a path rather than a name, and a missing file
    assert.strictEqual(dirFor(from(`${HERE}../other/`)), undefined);
    assert.strictEqual(dirFor(from(HERE, "App/App.csproj")), undefined);
    assert.strictEqual(dirFor(from(HERE, "missing-2f1c.txt")), undefined);
  } finally {
    if (original === undefined) {
      delete process.env.CDXGEN_SERVER_ALLOWED_PATHS;
    } else {
      process.env.CDXGEN_SERVER_ALLOWED_PATHS = original;
    }
  }
});

it("follows imports only to files the scan may read", () => {
  const original = process.env.CDXGEN_SERVER_ALLOWED_PATHS;
  const warnStub = sinon.stub(console, "warn");
  try {
    withProject(
      {
        "paths.props": `<Project>${group(objPath(`${HERE}out/`))}</Project>`,
        "linked/paths.props": `<Project>${group(objPath(`${HERE}out/`))}</Project>`,
        "repo/App/App.csproj": sdkProject(),
        "repo/Directory.Build.props":
          '<Project><Import Project="../paths.props" /></Project>',
        "repo/Lib/Lib.csproj": sdkProject(),
        "repo/Lib/Directory.Build.props":
          '<Project><Import Project="link/paths.props" /></Project>',
      },
      (root) => {
        const repo = join(root, "repo");
        // A junction needs no privilege on Windows
        symlinkSync(
          join(root, "linked"),
          join(repo, "Lib", "link"),
          "junction",
        );
        const dirOf = (name) =>
          dotnetRestoreDir(join(repo, name, `${name}.csproj`), {}, repo);
        delete process.env.CDXGEN_SERVER_ALLOWED_PATHS;
        assert.strictEqual(dirOf("App"), join(root, "out"));
        assert.strictEqual(dirOf("Lib"), join(repo, "Lib", "obj"));
        process.env.CDXGEN_SERVER_ALLOWED_PATHS = repo;
        assert.strictEqual(dirOf("App"), join(repo, "App", "obj"));
      },
    );
  } finally {
    warnStub.restore();
    if (original === undefined) {
      delete process.env.CDXGEN_SERVER_ALLOWED_PATHS;
    } else {
      process.env.CDXGEN_SERVER_ALLOWED_PATHS = original;
    }
  }
});

// Central versions from imported files (issue 5319). Each expected version is
// what `dotnet restore` of .NET SDK 11.0.101 wrote to project.assets.json for the
// same files, and an empty list stands for a restore that found no version.
const CPM = group(
  "<ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>",
);
const itemGroup = (body, condition = "") =>
  `<ItemGroup${condition ? ` Condition="${condition}"` : ""}>${body}</ItemGroup>`;
const central = (version, action = "Include", id = "log4net") =>
  `<PackageVersion ${action}="${id}" Version="${version}" />`;
const importOf = (path, condition = "") =>
  `<Import Project="${path}"${condition ? ` Condition="${condition}"` : ""} />`;
const project = (...parts) => `<Project>${parts.join("")}</Project>`;
const versionsFile = (version) => project(CPM, itemGroup(central(version)));
const PACKAGES = "Directory.Packages.props";
const consumer = (body = "", framework = "") =>
  sdkProject(
    `${framework || group("<TargetFramework>net8.0</TargetFramework>")}${body}${itemGroup('<PackageReference Include="log4net" />')}`,
  );

// The packages of a project as `name@version`, read the way a scan does
const packagesOf = (root, name = "src/App/App.csproj", scanRoot = root) => {
  const projFile = join(root, ...name.split("/"));
  const data = readFileSync(projFile, "utf-8");
  const cache = {};
  const evaluation = evaluateDotnetProject(projFile, cache, scanRoot, data);
  const { pkgList } = parseCsProjData(
    data,
    projFile,
    {},
    false,
    {},
    getCentralPackageVersions(projFile, cache, scanRoot),
    {},
    {},
    undefined,
    evaluation,
  );
  return [
    ...new Set(pkgList.map((p) => `${p.name}@${p.version || ""}`)),
  ].sort();
};
const checkPackages = (cases) => {
  for (const [label, files, expected] of cases) {
    withProject({ "src/App/App.csproj": consumer(), ...files }, (root) => {
      const wanted = [expected].flat().map((version) => `log4net@${version}`);
      assert.deepStrictEqual(packagesOf(root), wanted, label);
    });
  }
};

it("reads central versions from the files Directory.Packages.props imports", () => {
  const above = (name, quote = "'") =>
    `$([MSBuild]::GetPathOfFileAbove(${quote}${name}${quote}, ${quote}${HERE}..${quote}))`;
  const fromSrc = (path) => ({
    "Shared.props": versionsFile("2.0.8"),
    [`src/${PACKAGES}`]: project(importOf(path)),
  });
  const fromRoot = (path, name = "eng/Versions.props", before = "") => ({
    [name]: versionsFile("2.0.8"),
    [PACKAGES]: project(before, importOf(path)),
  });
  checkPackages([
    ["other name", fromSrc(above("Shared.props", "")), "2.0.8"],
    ["quoted name", fromSrc(above("Shared.props")), "2.0.8"],
    [
      "one argument",
      fromSrc("$([MSBuild]::GetPathOfFileAbove('Shared.props'))"),
      "2.0.8",
    ],
    [
      "directory of a file above",
      fromSrc(
        `$([MSBuild]::GetDirectoryNameOfFileAbove(${HERE}.., Shared.props))\\Shared.props`,
      ),
      "2.0.8",
    ],
    ["relative", fromSrc("../Shared.props"), "2.0.8"],
    ["subfolder", fromRoot(`${HERE}eng/Versions.props`), "2.0.8"],
    [
      "backslashes",
      fromRoot("eng\\x\\Versions.props", "eng/x/Versions.props"),
      "2.0.8",
    ],
    ["other case", fromRoot("ENG/versions.props"), "2.0.8"],
    [
      "project directory",
      fromRoot("$(MSBuildProjectDirectory)/v.props", "src/App/v.props"),
      "2.0.8",
    ],
    [
      "own property",
      fromRoot(
        "$(RepoRoot)eng/Versions.props",
        "eng/Versions.props",
        group(`<RepoRoot>${HERE}</RepoRoot>`),
      ),
      "2.0.8",
    ],
    [
      "property of Directory.Build.props",
      {
        ...fromRoot("$(RepoRoot)eng/Versions.props"),
        "Directory.Build.props": project(group(`<RepoRoot>${HERE}</RepoRoot>`)),
      },
      "2.0.8",
    ],
    [
      "two hops as in DNN Platform",
      {
        [PACKAGES]: versionsFile("2.0.8"),
        "src/Tests.props": project(importOf(`../${PACKAGES}`)),
        [`src/${PACKAGES}`]: project(importOf("Tests.props")),
      },
      "2.0.8",
    ],
    [
      "sideways and down",
      {
        "eng/a.props": project(importOf("../build/b.props")),
        "build/b.props": project(importOf("deep/c.props")),
        "build/deep/c.props": versionsFile("2.0.8"),
        [PACKAGES]: project(importOf("eng/a.props")),
      },
      "2.0.8",
    ],
    [
      "imports in a circle",
      {
        "a.props": project(importOf("b.props"), CPM),
        "b.props": project(importOf("a.props"), itemGroup(central("2.0.8"))),
        [PACKAGES]: project(importOf("a.props"), importOf(PACKAGES)),
      },
      "2.0.8",
    ],
    [
      "wildcards, by path without regard to case",
      {
        "eng/b.props": project(group("<V>2.0.8</V>")),
        "eng/C.props": project(group("<V>2.0.15</V>")),
        "eng/a.props": project(group("<V>2.0.12</V>")),
        [PACKAGES]: project(
          CPM,
          importOf("eng/*.props"),
          itemGroup(central("$(V)")),
        ),
      },
      "2.0.15",
    ],
    [
      "wildcards in folders",
      {
        "eng/a/z.props": project(group("<V>2.0.8</V>")),
        "eng/a-b.props": project(group("<V>2.0.15</V>")),
        [PACKAGES]: project(
          CPM,
          importOf("eng/**/*.props"),
          itemGroup(central("$(V)")),
        ),
      },
      "2.0.8",
    ],
    [
      "wildcard without a match",
      {
        [PACKAGES]: project(
          importOf("eng/*.props"),
          CPM,
          itemGroup(central("2.0.8")),
        ),
      },
      "2.0.8",
    ],
    [
      "several files in one import",
      {
        "a.props": project(CPM),
        "b.props": project(itemGroup(central("2.0.8"))),
        [PACKAGES]: project(importOf("a.props;b.props")),
      },
      "2.0.8",
    ],
  ]);
});

it("reads central versions in document order, and the first of several", () => {
  const old = { "a.props": versionsFile("2.0.8") };
  const property = (version) => group(`<V>${version}</V>`);
  checkPackages([
    [
      "import first",
      {
        ...old,
        [PACKAGES]: project(importOf("a.props"), itemGroup(central("2.0.12"))),
      },
      "2.0.8",
    ],
    [
      "import last",
      {
        ...old,
        [PACKAGES]: project(itemGroup(central("2.0.12")), importOf("a.props")),
      },
      "2.0.12",
    ],
    [
      "two imports",
      {
        ...old,
        "b.props": versionsFile("2.0.12"),
        [PACKAGES]: project(importOf("a.props"), importOf("b.props")),
      },
      "2.0.8",
    ],
    [
      "Update after",
      {
        ...old,
        [PACKAGES]: project(
          importOf("a.props"),
          itemGroup(central("2.0.12", "Update")),
        ),
      },
      "2.0.12",
    ],
    [
      "Update before",
      {
        ...old,
        [PACKAGES]: project(
          itemGroup(central("2.0.12", "Update")),
          importOf("a.props"),
        ),
      },
      "2.0.8",
    ],
    [
      "Update with a wildcard",
      {
        ...old,
        [PACKAGES]: project(
          importOf("a.props"),
          itemGroup(central("2.0.12", "Update", "LOG4*")),
        ),
      },
      "2.0.12",
    ],
    [
      "Update of nothing",
      { [PACKAGES]: project(CPM, itemGroup(central("2.0.12", "Update"))) },
      "",
    ],
    [
      "Remove",
      {
        ...old,
        [PACKAGES]: project(
          importOf("a.props"),
          itemGroup('<PackageVersion Remove="log4net" />'),
        ),
      },
      "",
    ],
    [
      "Remove and Include",
      {
        ...old,
        [PACKAGES]: project(
          importOf("a.props"),
          itemGroup(`<PackageVersion Remove="log4net" />${central("2.0.12")}`),
        ),
      },
      "2.0.12",
    ],
    [
      "last value of a property",
      {
        "a.props": project(property("2.0.12")),
        [PACKAGES]: project(
          CPM,
          property("2.0.8"),
          itemGroup(central("$(V)")),
          importOf("a.props"),
          itemGroup(central("1.0.0", "Include", "Other")),
        ),
      },
      "2.0.12",
    ],
    [
      "property put together",
      {
        "a.props": project(group("<Major>2.0</Major>")),
        [PACKAGES]: project(
          CPM,
          importOf("a.props"),
          itemGroup(central("$(Major).8")),
        ),
      },
      "2.0.8",
    ],
    [
      "several ids and a version element",
      {
        "a.props": project(
          itemGroup(
            '<PackageVersion Include="Other;log4net"><Version>2.0.8</Version></PackageVersion>',
          ),
        ),
        [PACKAGES]: project(CPM, importOf("a.props")),
      },
      "2.0.8",
    ],
    [
      "bracketed version",
      {
        "a.props": versionsFile("[2.0.8]"),
        [PACKAGES]: project(importOf("a.props")),
      },
      "2.0.8",
    ],
  ]);
});

it("decides the conditions of imports and central versions", () => {
  const two = {
    "a.props": versionsFile("2.0.8"),
    "b.props": versionsFile("2.0.12"),
  };
  const perFramework = (first, second) =>
    project(
      CPM,
      itemGroup(central("2.0.12"), first),
      itemGroup(central("2.0.8"), second),
    );
  const compatible =
    "$([MSBuild]::IsTargetFrameworkCompatible('$(TargetFramework)', 'net9.0'))";
  checkPackages([
    [
      "Exists",
      {
        ...two,
        [PACKAGES]: project(
          importOf("own.props", "Exists('own.props')"),
          importOf("a.props", "!Exists('own.props')"),
          importOf("b.props", `Exists('${HERE}own.props')`),
        ),
      },
      "2.0.8",
    ],
    [
      "ImportGroup",
      {
        ...two,
        [PACKAGES]: project(
          group("<U>b</U>"),
          `<ImportGroup Condition="'$(U)' == 'a'">${importOf("a.props")}</ImportGroup>`,
          `<ImportGroup Condition="'$(U)' == 'b'">${importOf("b.props")}</ImportGroup>`,
        ),
      },
      "2.0.12",
    ],
    [
      "Choose",
      {
        "a.props": project(
          `<Choose><When Condition="'$(U)' == 'x'">${itemGroup(central("2.0.12"))}</When><Otherwise>${itemGroup(central("2.0.8"))}</Otherwise></Choose>`,
        ),
        [PACKAGES]: project(CPM, importOf("a.props")),
      },
      "2.0.8",
    ],
    [
      "no import in a Choose",
      {
        ...two,
        [PACKAGES]: project(
          `<Choose><When Condition="true">${importOf("a.props")}</When></Choose>`,
        ),
      },
      "",
    ],
    [
      "target framework",
      {
        "a.props": perFramework(
          "'$(TargetFramework)' == 'net9.0'",
          "'$(TargetFramework)' == 'net8.0'",
        ),
        [PACKAGES]: project(importOf("a.props")),
      },
      "2.0.8",
    ],
    [
      "framework family",
      {
        [PACKAGES]: perFramework(
          "'$(TargetFrameworkIdentifier)' == '.NETFramework'",
          "'$(TargetFrameworkIdentifier)' == '.NETCoreApp'",
        ),
      },
      "2.0.8",
    ],
    [
      "compatible framework",
      { [PACKAGES]: perFramework(compatible, `!${compatible}`) },
      "2.0.8",
    ],
    [
      "one version for each framework",
      {
        "src/App/App.csproj": consumer(
          "",
          group("<TargetFrameworks>net8.0;net9.0</TargetFrameworks>"),
        ),
        [PACKAGES]: perFramework(
          "'$(TargetFramework)' == 'net9.0'",
          "'$(TargetFramework)' == 'net8.0'",
        ),
      },
      ["2.0.12", "2.0.8"],
    ],
    [
      "a condition the scan cannot decide",
      {
        [PACKAGES]: perFramework(
          "'$(OS)' == 'Windows_NT'",
          "'$(OS)' != 'Windows_NT'",
        ),
      },
      "",
    ],
    [
      "the only version there is",
      {
        [PACKAGES]: project(
          CPM,
          itemGroup(central("2.0.8"), "'$(OS)' == 'Windows_NT'"),
        ),
      },
      "2.0.8",
    ],
  ]);
});

it("tells which .NET frameworks are compatible as MSBuild does", () => {
  for (const [target, candidate, expected] of [
    ["net8.0", "net8.0", "True"],
    ["net8.0", "net10.0", "False"],
    ["net10.0", "net9.0", "True"],
    ["net8.0-windows", "net8.0", "True"],
    ["net8.0", "net8.0-windows", "False"],
    ["netcoreapp3.1", "net5.0", "False"],
    ["net472", "net462", "True"],
    ["net48", "net472", "True"],
    ["net472", "net8.0", "False"],
    ["net8.0", "net472", "False"],
    ["net8.0", "netstandard2.1", "True"],
    ["net472", "netstandard2.0", "True"],
    ["net472", "netstandard2.1", "False"],
    ["netstandard2.0", "net8.0", "False"],
    // Left open: other rules or other kinds of frameworks
    ["net45", "netstandard1.1", undefined],
    ["uap10.0", "net8.0", undefined],
  ]) {
    withProject(
      {
        "App/App.csproj": sdkProject(
          group(
            `<Answer>$([MSBuild]::IsTargetFrameworkCompatible('${target}', '${candidate}'))</Answer>`,
          ),
        ),
      },
      (root) => {
        const { property } = evaluateDotnetProject(
          join(root, "App", "App.csproj"),
          {},
          root,
        );
        assert.strictEqual(
          property("Answer"),
          expected,
          `${target} ${candidate}`,
        );
      },
    );
  }
});

it("finds central management and its file where the project sets them", () => {
  const managed = (value) =>
    `<ManagePackageVersionsCentrally>${value}</ManagePackageVersionsCentrally>`;
  const pathSetting = (path) =>
    project(
      group(`<DirectoryPackagesPropsPath>${path}</DirectoryPackagesPropsPath>`),
    );
  checkPackages([
    [
      "on in the import",
      {
        "a.props": project(CPM),
        [PACKAGES]: project(importOf("a.props"), itemGroup(central("2.0.8"))),
      },
      "2.0.8",
    ],
    [
      "off in the import",
      {
        "a.props": project(group(managed(false))),
        [PACKAGES]: project(
          CPM,
          itemGroup(central("2.0.8")),
          importOf("a.props"),
        ),
      },
      "",
    ],
    [
      "off in the project",
      {
        [PACKAGES]: versionsFile("2.0.8"),
        "src/App/App.csproj": consumer(group(managed(false))),
      },
      "",
    ],
    [
      "on in the project",
      {
        [PACKAGES]: project(group(managed(false)), itemGroup(central("2.0.8"))),
        "src/App/App.csproj": consumer(group(managed(true))),
      },
      "2.0.8",
    ],
    [
      "off too late",
      {
        [PACKAGES]: versionsFile("2.0.8"),
        "Directory.Build.targets": project(group(managed(false))),
      },
      "2.0.8",
    ],
    [
      "another file",
      {
        [PACKAGES]: versionsFile("2.0.12"),
        "eng/Central.props": versionsFile("2.0.8"),
        "Directory.Build.props": pathSetting(`${HERE}eng/Central.props`),
      },
      "2.0.8",
    ],
    [
      "another file that is missing",
      {
        [PACKAGES]: versionsFile("2.0.12"),
        "Directory.Build.props": pathSetting(`${HERE}gone.props`),
      },
      "",
    ],
    [
      "not imported",
      {
        [PACKAGES]: versionsFile("2.0.8"),
        "Directory.Build.props": project(
          group(
            "<ImportDirectoryPackagesProps>false</ImportDirectoryPackagesProps>",
          ),
        ),
      },
      "",
    ],
    [
      "versions without the file",
      { "Directory.Build.props": versionsFile("2.0.8") },
      "",
    ],
    [
      "versions in Directory.Build.props",
      {
        [PACKAGES]: project(),
        "Directory.Build.props": versionsFile("2.0.8"),
      },
      "2.0.8",
    ],
    [
      "versions in the import of a targets file",
      {
        [PACKAGES]: project(CPM),
        "Directory.Build.targets": project(importOf("eng/v.targets")),
        "eng/v.targets": project(itemGroup(central("2.0.8"))),
      },
      "2.0.8",
    ],
    [
      "versions in a file the project imports",
      {
        [PACKAGES]: project(CPM),
        "v.props": project(itemGroup(central("2.0.8"))),
        "src/App/App.csproj": consumer(importOf("..\\..\\v.props")),
      },
      "2.0.8",
    ],
    [
      "property of the project",
      {
        "a.props": project(group("<V>2.0.12</V>")),
        [PACKAGES]: project(
          CPM,
          importOf("a.props"),
          itemGroup(central("$(V)")),
        ),
        "src/App/App.csproj": consumer(group("<V>2.0.8</V>")),
      },
      "2.0.8",
    ],
  ]);
  // One property with two values in the tree: the imported one counts
  withProject(
    {
      "eng/Versions.props": project(group("<V>2.0.8</V>")),
      "other/Versions.props": project(group("<V>2.0.12</V>")),
      "src/App/App.csproj": sdkProject(
        `${importOf("../../eng/Versions.props")}${itemGroup('<PackageReference Include="log4net" Version="$(V)" />')}`,
      ),
    },
    (root) => assert.deepStrictEqual(packagesOf(root), ["log4net@2.0.8"]),
  );
});

it("reads the package references of imported files", () => {
  const reference = (version, action = "Include") =>
    `<PackageReference ${action}="log4net" Version="${version}" />`;
  const importing = (path, body = "") =>
    sdkProject(
      `${group("<TargetFramework>net8.0</TargetFramework>")}${body}${importOf(path)}`,
    );
  for (const [label, files, expected] of [
    [
      "imported by the project",
      {
        "r.props": project(
          itemGroup(reference("2.0.8"), "'$(TargetFramework)' == 'net8.0'"),
          itemGroup(
            include("NotThisFramework"),
            "'$(TargetFramework)' == 'net9.0'",
          ),
        ),
        "src/App/App.csproj": importing("../../r.props"),
      },
      ["log4net@2.0.8"],
    ],
    [
      "imported by Directory.Build.props",
      {
        "eng/r.props": project(itemGroup(reference("2.0.8"))),
        "Directory.Build.props": project(importOf("eng/r.props")),
        "src/App/App.csproj": sdkProject(),
      },
      ["log4net@2.0.8"],
    ],
    [
      "an Update",
      {
        "r.props": project(itemGroup(reference("2.0.8", "Update"))),
        "src/App/App.csproj": importing(
          "../../r.props",
          itemGroup(reference("2.0.12")),
        ),
      },
      ["log4net@2.0.8"],
    ],
    [
      "a Remove",
      {
        "r.props": project(
          itemGroup(`<PackageReference Remove="log4net" />${include("Other")}`),
        ),
        "src/App/App.csproj": importing(
          "../../r.props",
          itemGroup(reference("2.0.12")),
        ),
      },
      ["Other@1.0.0"],
    ],
    [
      "a global one",
      {
        "a.props": project(
          CPM,
          itemGroup(
            '<GlobalPackageReference Include="log4net" Version="2.0.8" />',
          ),
        ),
        [PACKAGES]: project(importOf("a.props")),
        "src/App/App.csproj": sdkProject(),
      },
      ["log4net@2.0.8"],
    ],
    [
      "with a central version",
      {
        [PACKAGES]: versionsFile("2.0.8"),
        "r.props": project(itemGroup('<PackageReference Include="log4net" />')),
        "src/App/App.csproj": importing("../../r.props"),
      },
      ["log4net@2.0.8"],
    ],
  ]) {
    withProject(files, (root) =>
      assert.deepStrictEqual(packagesOf(root), expected, label),
    );
  }
});

it("reads the version files of the Arcade and CentralPackageVersions SDKs", () => {
  const packages = project(
    itemGroup(
      '<PackageReference Update="log4net" Version="2.0.8" /><GlobalPackageReference Include="Everywhere" Version="1.0.0" />',
    ),
  );
  const sdk = "Microsoft.Build.CentralPackageVersions";
  for (const files of [
    {
      "Packages.props": packages,
      "Directory.Build.targets": project(`<Sdk Name="${sdk}" />`),
    },
    {
      "Packages.props": project(importOf("eng/more.props")),
      "eng/more.props": packages,
      "Directory.Build.targets": project(
        `<Import Project="Sdk.props" Sdk="${sdk}" /><Import Project="Sdk.targets" Sdk="${sdk}" />`,
      ),
    },
    {
      "eng/P.props": packages,
      "Directory.Build.props": project(
        group(`<CentralPackagesFile>${HERE}eng/P.props</CentralPackagesFile>`),
      ),
      "Directory.Build.targets": project(`<Sdk Name="${sdk}" />`),
    },
    {
      "Packages.props": packages,
      "src/App/App.csproj": consumer().replace(
        "Microsoft.NET.Sdk",
        `Microsoft.NET.Sdk;${sdk}/2.1.3`,
      ),
    },
  ]) {
    withProject({ "src/App/App.csproj": consumer(), ...files }, (root) =>
      assert.deepStrictEqual(packagesOf(root), [
        "Everywhere@1.0.0",
        "log4net@2.0.8",
      ]),
    );
  }
  // Arcade reads eng/Versions.props itself, here with the frameworks as well
  withProject(
    {
      "global.json": "{}",
      "eng/Versions.props": project(
        group("<Frameworks>net8.0;net9.0</Frameworks><V>2.0.8</V>"),
      ),
      "Directory.Build.props": project(
        '<Import Project="Sdk.props" Sdk="Microsoft.DotNet.Arcade.Sdk" />',
        importOf("$(RepositoryEngineeringDir)More.props"),
      ),
      "eng/More.props": project(group("<W>2.0.12</W>")),
      [PACKAGES]: project(
        CPM,
        itemGroup(central("$(V)")),
        itemGroup(
          central("$(W)", "Update"),
          "'$(TargetFramework)' == 'net9.0'",
        ),
      ),
      "src/App/App.csproj": consumer(
        "",
        group("<TargetFrameworks>$(Frameworks)</TargetFrameworks>"),
      ),
    },
    (root) =>
      assert.deepStrictEqual(packagesOf(root), [
        "log4net@2.0.12",
        "log4net@2.0.8",
      ]),
  );
});

it("imports versions only from files the scan may read", () => {
  const original = process.env.CDXGEN_SERVER_ALLOWED_PATHS;
  const importing = (path) => project(importOf(path));
  try {
    delete process.env.CDXGEN_SERVER_ALLOWED_PATHS;
    withProject(
      {
        "elsewhere/v.props": versionsFile("6.6.6"),
        "v.props": versionsFile("6.6.6"),
        "repo/eng/v.props": versionsFile("2.0.8"),
        [`repo/${PACKAGES}`]: importing("eng/v.props"),
        "repo/src/App/App.csproj": consumer(),
        "repo/escape/App.csproj": consumer(),
        [`repo/escape/${PACKAGES}`]: importing("../../elsewhere/v.props"),
        "repo/above/App.csproj": consumer(),
        [`repo/above/${PACKAGES}`]: importing("../../v.props"),
        "repo/pattern/App.csproj": consumer(),
        [`repo/pattern/${PACKAGES}`]: importing("../../elsewhere/*.props"),
        "repo/setting/App.csproj": consumer(),
        "repo/setting/Directory.Build.props": project(
          group(
            `<DirectoryPackagesPropsPath>${HERE}../../elsewhere/v.props</DirectoryPackagesPropsPath>`,
          ),
        ),
        "repo/linked/App.csproj": consumer(),
        [`repo/linked/${PACKAGES}`]: importing("link/v.props"),
        "repo/linkedPattern/App.csproj": consumer(),
        [`repo/linkedPattern/${PACKAGES}`]: importing("**/v.props"),
        "repo/sideways/src/App.csproj": consumer(),
        [`repo/sideways/src/${PACKAGES}`]: importing("../../eng/v.props"),
      },
      (root) => {
        const repo = join(root, "repo");
        for (const name of ["linked", "linkedPattern"]) {
          // A junction needs no privilege on Windows
          symlinkSync(
            join(root, "elsewhere"),
            join(repo, name, "link"),
            "junction",
          );
        }
        for (const name of [
          "escape",
          "above",
          "pattern",
          "setting",
          "linked",
          "linkedPattern",
        ]) {
          assert.deepStrictEqual(
            packagesOf(root, `repo/${name}/App.csproj`, repo),
            ["log4net@"],
            name,
          );
        }
        // A scan of one project reads what the props file above it imports
        const app = "repo/src/App/App.csproj";
        const appDir = join(repo, "src", "App");
        assert.deepStrictEqual(packagesOf(root, app, appDir), [
          "log4net@2.0.8",
        ]);
        process.env.CDXGEN_SERVER_ALLOWED_PATHS = join(repo, "src");
        assert.deepStrictEqual(packagesOf(root, app, appDir), ["log4net@"]);
        delete process.env.CDXGEN_SERVER_ALLOWED_PATHS;
        // A file beside the scanned directory is read within one repository
        const sideways = "repo/sideways/src/App.csproj";
        const sidewaysDir = join(repo, "sideways", "src");
        assert.deepStrictEqual(packagesOf(root, sideways, sidewaysDir), [
          "log4net@",
        ]);
        mkdirSync(join(repo, ".git"));
        assert.deepStrictEqual(packagesOf(root, sideways, sidewaysDir), [
          "log4net@2.0.8",
        ]);
        assert.deepStrictEqual(
          packagesOf(root, "repo/escape/App.csproj", join(repo, "escape")),
          ["log4net@"],
        );
        process.env.CDXGEN_SERVER_ALLOWED_PATHS = sidewaysDir;
        assert.deepStrictEqual(packagesOf(root, sideways, sidewaysDir), [
          "log4net@",
        ]);
      },
    );
  } finally {
    if (original === undefined) {
      delete process.env.CDXGEN_SERVER_ALLOWED_PATHS;
    } else {
      process.env.CDXGEN_SERVER_ALLOWED_PATHS = original;
    }
  }
});

it("names the imports it could not follow and bounds the ones it does", () => {
  const folders = Object.fromEntries(
    Array.from({ length: 1100 }, (_v, i) => [`many/d${i}/x.txt`, ""]),
  );
  withProject(
    {
      ...folders,
      "many/a.props": versionsFile("2.0.8"),
      "wide/App.csproj": consumer(),
      [`wide/${PACKAGES}`]: project(importOf("../many/**/*.props")),
      "App/App.csproj": consumer(
        importOf("$(VSToolsPath)\\Web.targets") +
          importOf("gone.props", "Exists('gone.props')"),
      ),
      [`App/${PACKAGES}`]: project(
        importOf("gone.props"),
        importOf("$(Unknown)/x.props"),
        importOf("gone.props", "'$(CI)' == 'true'"),
      ),
    },
    (root) => {
      const missed = (name) =>
        evaluateDotnetProject(
          join(root, name, "App.csproj"),
          {},
          root,
        ).unfollowedImports.map(({ file, imported }) => {
          assert.strictEqual(file, join(root, name, PACKAGES));
          return imported;
        });
      assert.deepStrictEqual(missed("App"), [
        "gone.props",
        "$(Unknown)/x.props",
      ]);
      assert.deepStrictEqual(missed("wide"), ["../many/**/*.props"]);
      assert.deepStrictEqual(packagesOf(root, "wide/App.csproj"), ["log4net@"]);
    },
  );
});

it("reads each wildcard import once per scan, and none that matches too many files", () => {
  const wildcard = project(importOf("../eng/*.props"));
  const many = Object.fromEntries(
    Array.from({ length: 300 }, (_v, i) => [`many/${i}.props`, project()]),
  );
  withProject(
    {
      ...many,
      "many/z.props": versionsFile("2.0.8"),
      "eng/v.props": versionsFile("2.0.8"),
      "A/App.csproj": consumer(),
      [`A/${PACKAGES}`]: wildcard,
      "B/App.csproj": consumer(),
      [`B/${PACKAGES}`]: wildcard,
      "C/App.csproj": consumer(),
      [`C/${PACKAGES}`]: project(importOf("../many/*.props")),
    },
    (root) => {
      const cache = {};
      const versionIn = (name, scanCache = cache) =>
        getCentralPackageVersions(
          join(root, name, "App.csproj"),
          scanCache,
          root,
        ).log4net;
      assert.strictEqual(versionIn("A"), "2.0.8");
      // A file added during the scan is not looked for again
      writeFileSync(join(root, "eng", "a.props"), versionsFile("2.0.12"));
      assert.strictEqual(versionIn("B"), "2.0.8");
      assert.strictEqual(versionIn("B", {}), "2.0.12");
      // A part of the files could give a wrong version, so none is taken
      assert.strictEqual(versionIn("C"), undefined);
      assert.deepStrictEqual(
        evaluateDotnetProject(
          join(root, "C", "App.csproj"),
          {},
          root,
        ).unfollowedImports.map(({ imported }) => imported),
        ["../many/*.props"],
      );
    },
  );
});

it("does not take a home directory for the repository of a project", () => {
  const names = ["HOME", "USERPROFILE", "CDXGEN_SERVER_ALLOWED_PATHS"];
  const original = names.map((name) => process.env[name]);
  try {
    delete process.env.CDXGEN_SERVER_ALLOWED_PATHS;
    withProject(
      {
        "me/.git/HEAD": "",
        "me/private/v.props": versionsFile("6.6.6"),
        "me/work/App.csproj": consumer(),
        [`me/work/${PACKAGES}`]: project(importOf("../private/v.props")),
      },
      (root) => {
        const scan = () =>
          packagesOf(root, "me/work/App.csproj", join(root, "me", "work"));
        for (const [home, expected] of [
          [join(root, "other"), "log4net@6.6.6"],
          [join(root, "me"), "log4net@"],
          // A repository around the home directory
          [join(root, "me", "deeper"), "log4net@"],
        ]) {
          process.env.HOME = home;
          process.env.USERPROFILE = home;
          assert.deepStrictEqual(scan(), [expected], home);
        }
      },
    );
  } finally {
    names.forEach((name, index) => {
      if (original[index] === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = original[index];
      }
    });
  }
});
