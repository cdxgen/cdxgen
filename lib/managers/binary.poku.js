import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import {
  chmodSync,
  cpSync,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Purl } from "@cdxgen/cdx-purl";
import esmock from "esmock";
import { assert, it } from "poku";
import sinon from "sinon";

import {
  buildDepsJson,
  buildDotnetBundle,
} from "../../test/helpers/dotnetBundleFixture.js";
import { getNotes } from "../core/notes.js";
import {
  collectExecutables,
  collectSharedLibs,
} from "../inventory/osPackageResolver.js";
import { createMergedUsrAlias } from "./binary.js";

function testDataPath(name) {
  return path.join(
    path.dirname(fileURLToPath(import.meta.url)),
    "..",
    "..",
    "test",
    "data",
    name,
  );
}

function createStubbedPluginRuntime() {
  let platform = process.platform;
  let extn = "";
  if (platform === "win32") {
    platform = "windows";
    extn = ".exe";
  }

  let arch = process.arch;
  if (arch === "x64") {
    arch = "amd64";
  } else if (arch === "ppc64") {
    arch = "ppc64le";
  } else if (arch === "x32") {
    arch = "386";
  }

  const pluginsDir = process.env.CDXGEN_PLUGINS_DIR || "";
  const pluginManifestFile =
    pluginsDir && existsSync(path.join(pluginsDir, "plugins-manifest.json"))
      ? path.join(pluginsDir, "plugins-manifest.json")
      : undefined;

  return {
    arch,
    extn,
    extraNMBinPath: undefined,
    platform,
    pluginManifestFile,
    pluginVersion: "1.0.0",
    pluginsBinSuffix: "",
    pluginsDir,
  };
}

function resolveStubbedPluginBinary(toolName, pluginRuntime) {
  const envCommandNames = {
    "cargo-auditable": "CARGO_AUDITABLE_CMD",
    dosai: "DOSAI_CMD",
    osquery: "OSQUERY_CMD",
    sourcekitten: "SOURCEKITTEN_CMD",
    trivy: "TRIVY_CMD",
    trustinspector: "TRUSTINSPECTOR_CMD",
  };
  const envCommandName = envCommandNames[toolName];
  if (envCommandName && process.env[envCommandName]) {
    return process.env[envCommandName];
  }
  if (!pluginRuntime?.pluginsDir) {
    return undefined;
  }
  if (!existsSync(path.join(pluginRuntime.pluginsDir, toolName))) {
    return undefined;
  }
  switch (toolName) {
    case "trivy":
      return path.join(
        pluginRuntime.pluginsDir,
        "trivy",
        `trivy-cdxgen-${pluginRuntime.platform}-${pluginRuntime.arch}${pluginRuntime.extn}`,
      );
    case "osquery": {
      const expectedPath = path.join(
        pluginRuntime.pluginsDir,
        "osquery",
        `osqueryi-${pluginRuntime.platform}-${pluginRuntime.arch}${pluginRuntime.extn}`,
      );
      return pluginRuntime.platform === "darwin"
        ? `${expectedPath}.app/Contents/MacOS/osqueryd`
        : expectedPath;
    }
    case "trustinspector":
      return path.join(
        pluginRuntime.pluginsDir,
        "trustinspector",
        `trustinspector-cdxgen-${pluginRuntime.platform}-${pluginRuntime.arch}${pluginRuntime.extn}`,
      );
    default:
      return undefined;
  }
}

async function loadBinaryModule({
  pluginsOverrides,
  utilsOverrides,
  moduleOverrides,
} = {}) {
  const shared = { ...utilsOverrides };
  return esmock("./binary.js", {
    ...moduleOverrides,
    "../inventory/plugins.js": {
      resolveCdxgenPlugins: sinon
        .stub()
        .callsFake(() => createStubbedPluginRuntime()),
      resolvePluginBinary: sinon
        .stub()
        .callsFake((toolName, pluginRuntime = createStubbedPluginRuntime()) =>
          resolveStubbedPluginBinary(toolName, pluginRuntime),
        ),
      setPluginsPathEnv: sinon
        .stub()
        .callsFake((pluginRuntime) => pluginRuntime),
      ...pluginsOverrides,
    },
    "../inventory/spdx.js": {
      adjustLicenseInformation: sinon.stub(),
      findLicenseId: sinon.stub(),
      isSpdxLicenseExpression: sinon.stub().returns(false),
      ...shared,
    },
    "../inventory/evidenceUtils.js": {
      attachIdentityTools: sinon.stub(),
      extractToolRefs: sinon.stub().returns([]),
      ...shared,
    },
    "../inventory/osPackageResolver.js": {
      collectExecutables: sinon.stub().returns([]),
      collectSharedLibs: sinon.stub().returns([]),
      ...shared,
    },
    "../core/env.js": {
      extractPathEnv: sinon.stub().returns([]),
      ...shared,
    },
    "../core/paths.js": {
      isValidDriveRoot: sinon
        .stub()
        .callsFake((root) => /^[A-Za-z]:\\$/.test(root)),
      ...shared,
    },
    "../core/activity.js": {
      DEBUG_MODE: false,
      hasDangerousUnicode: sinon.stub().returns(false),
      isDryRun: false,
      recordActivity: sinon.stub(),
      recordSymlinkResolution: sinon.stub(),
      ...shared,
    },
    "../core/fs.js": {
      getTmpDir: sinon.stub().returns("/tmp"),
      multiChecksumFile: sinon.stub(),
      safeExistsSync: sinon.stub().returns(false),
      safeMkdirSync: sinon.stub(),
      safeMkdtempSync: sinon.stub().returns("/tmp/trivy-cdxgen-test"),
      safeRmSync: sinon.stub(),
      safeSpawnSync: sinon
        .stub()
        .returns({ status: 1, stdout: "", stderr: "" }),
      ...shared,
    },
    "./containerutils.js": {
      getDirs: sinon.stub().returns([]),
    },
  });
}

function loadPluginToolsInSubprocess(
  pluginsDir,
  toolNames = ["trustinspector"],
  extraEnv = {},
) {
  const binaryModuleUrl = new URL("./binary.js", import.meta.url);
  // Sibling tests set *_CMD overrides process-wide; the manifest reads
  // must start from a clean override environment (review L4 race).
  const env = { ...process.env, CDXGEN_PLUGINS_DIR: pluginsDir, ...extraEnv };
  for (const overrideName of [
    "TRUSTINSPECTOR_CMD",
    "TRIVY_CMD",
    "OSQUERY_CMD",
    "DOSAI_CMD",
    "GOLEM_CMD",
  ]) {
    if (!(overrideName in extraEnv)) {
      delete env[overrideName];
    }
  }
  const result = spawnSync(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      `import { getPluginToolComponents } from ${JSON.stringify(binaryModuleUrl.href)}; console.log(JSON.stringify(getPluginToolComponents(${JSON.stringify(toolNames)})));`,
    ],
    {
      cwd: path.dirname(fileURLToPath(binaryModuleUrl)),
      encoding: "utf-8",
      env,
    },
  );
  assert.strictEqual(result.status, 0, result.stderr || result.stdout);
  return JSON.parse(result.stdout.trim() || "[]");
}

it("executeOsQuery() reports a blocked dry-run activity", async () => {
  const recordActivity = sinon.stub();
  const { executeOsQuery } = await loadBinaryModule({
    utilsOverrides: {
      isDryRun: true,
      recordActivity,
    },
  });
  const result = executeOsQuery("select * from processes");
  assert.strictEqual(result, undefined);
  sinon.assert.calledWithMatch(recordActivity, {
    kind: "osquery",
    status: "blocked",
    target: "select * from processes",
  });
});

it("executeOsQuery() uses osquery shell mode with the persistent database disabled", async () => {
  const safeSpawnSync = sinon
    .stub()
    .returns({ status: 0, stdout: '[{"ok":"1"}]', stderr: "" });
  const previousOsqueryCmd = process.env.OSQUERY_CMD;
  process.env.OSQUERY_CMD = "/tmp/osqueryd";
  try {
    const { executeOsQuery } = await loadBinaryModule({
      utilsOverrides: {
        safeSpawnSync,
      },
    });
    const result = executeOsQuery("select 1 as ok");
    assert.deepStrictEqual(result, [{ ok: "1" }]);
    assert.ok(safeSpawnSync.callCount >= 1);
    assert.strictEqual(safeSpawnSync.lastCall.args[0], "/tmp/osqueryd");
    const args = safeSpawnSync.lastCall.args[1];
    assert.ok(args.includes("--S"));
    assert.ok(args.includes("--disable_database"));
    assert.ok(args.includes("--json"));
    assert.ok(args.includes("select 1 as ok;"));
    assert.strictEqual(safeSpawnSync.lastCall.args[2]?.killSignal, "SIGKILL");
    if (process.platform === "darwin") {
      assert.ok(args.includes("--allow_unsafe"));
      assert.ok(args.includes("--disable_logging"));
      assert.ok(args.includes("--disable_events"));
    }
  } finally {
    if (previousOsqueryCmd === undefined) {
      delete process.env.OSQUERY_CMD;
    } else {
      process.env.OSQUERY_CMD = previousOsqueryCmd;
    }
  }
});

it("getOSPackages() skips directory entries whose names contain a backslash", async () => {
  if (process.platform === "win32") {
    return;
  }
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-bslash-"));
  const rootfs = path.join(tempDir, "rootfs");
  try {
    const listDir = path.join(rootfs, "etc", "apt", "sources.list.d");
    mkdirSync(path.join(listDir, "..\\sources.list.d"), { recursive: true });
    writeFileSync(
      path.join(listDir, "..\\sources.list.d", "own.list"),
      "deb https://backslash.example.test/debian stable main\n",
    );
    mkdirSync(path.join(tempDir, "host"), { recursive: true });
    writeFileSync(
      path.join(tempDir, "host", "host.list"),
      "deb https://host.example.test/debian stable main\n",
    );
    writeFileSync(
      path.join(listDir, "..\\..\\..\\host\\host.list"),
      "deb https://named.example.test/debian stable main\n",
    );
    writeFileSync(
      path.join(listDir, "ok.list"),
      "deb https://ok.example.test/debian stable main\n",
    );
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables: sinon.stub().returns([]),
        collectSharedLibs: sinon.stub().returns([]),
        extractPathEnv: sinon.stub().returns([]),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const result = await getOSPackages(rootfs, { Env: [] });
    const urls = result.osPackages
      .flatMap((component) => component.properties || [])
      .filter((property) => property.name === "cdx:os:repo:url")
      .map((property) => property.value);
    assert.deepStrictEqual(urls, ["https://ok.example.test/debian"]);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

it("getOSPackages() lists the NuGet packages of a published .NET application", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-dotnet-"));
  try {
    mkdirSync(path.join(rootfs, "app"), { recursive: true });
    writeFileSync(
      path.join(rootfs, "app", "App.deps.json"),
      JSON.stringify({
        runtimeTarget: { name: "net8.0" },
        targets: {
          "net8.0": {
            "Newtonsoft.Json/12.0.1": {
              runtime: { "lib/netstandard2.0/Newtonsoft.Json.dll": {} },
            },
            "Serilog/4.0.0": {
              dependencies: { "Newtonsoft.Json": "12.0.1", Gone: "1.0.0" },
              runtime: { "lib/net8.0/Serilog.dll": {} },
            },
          },
        },
        libraries: {
          "Newtonsoft.Json/12.0.1": { type: "package" },
          "Serilog/4.0.0": { type: "package" },
        },
      }),
    );
    for (const name of ["Newtonsoft.Json.dll", "Serilog.dll"]) {
      writeFileSync(path.join(rootfs, "app", name), "MZ");
    }
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables: sinon.stub().returns([]),
        collectSharedLibs: sinon.stub().returns([]),
        extractPathEnv: sinon.stub().returns([]),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const result = await getOSPackages(rootfs, { Env: [] });
    const ref = "pkg:nuget/Newtonsoft.Json@12.0.1";
    assert.ok(result.osPackages.some((component) => component.purl === ref));
    assert.deepStrictEqual(
      result.dependenciesList.filter((entry) =>
        entry.ref.startsWith("pkg:nuget/"),
      ),
      [
        { ref, dependsOn: [] },
        { ref: "pkg:nuget/Serilog@4.0.0", dependsOn: [ref] },
      ],
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
  }
});

it("getOSPackages() names a self-hosted .NET application with the version dosai reads", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-dotnet-app-"));
  try {
    for (const [name, file] of [
      ["jellyfin", "jellyfin"],
      ["sonarr", "Sonarr"],
    ]) {
      mkdirSync(path.join(rootfs, name), { recursive: true });
      writeFileSync(path.join(rootfs, name, `${file}.dll`), "");
      writeFileSync(
        path.join(rootfs, name, `${file}.runtimeconfig.json`),
        "{}",
      );
    }
    // The same as a single file, with the assembly compressed inside it
    writeFileSync(
      path.join(rootfs, "sonarr", "emby"),
      buildDotnetBundle({
        app: "EmbyServer",
        files: {
          "EmbyServer.dll": "MZ 4.10.3.0",
          "EmbyServer.runtimeconfig.json": "{}",
          "EmbyServer.deps.json": buildDepsJson({
            "Serilog/4.0.0": ["Serilog.dll"],
          }),
        },
        compressed: ["EmbyServer.dll"],
      }),
    );
    const versions = { "jellyfin.dll": () => "10.11.6.0" };
    versions["EmbyServer.dll"] = (file) =>
      readFileSync(file, "utf8").replace("MZ ", "");
    const safeSpawnSync = sinon.stub().callsFake((_command, args) => {
      if (args?.[0] === "methods") {
        const assemblyPath = args[args.indexOf("--path") + 1];
        const assembly = path.basename(assemblyPath);
        writeFileSync(
          args[args.indexOf("--o") + 1],
          JSON.stringify({
            AssemblyInformation: [
              {
                Name: assembly.replace(/\.dll$/, ""),
                Version: versions[assembly]?.(assemblyPath) ?? "0.0.0.0",
              },
            ],
          }),
        );
      }
      return { status: 0, stdout: "", stderr: "" };
    });
    const { getOSPackages } = await loadBinaryModule({
      pluginsOverrides: {
        resolvePluginBinary: sinon
          .stub()
          .callsFake((toolName) =>
            toolName === "dosai" ? "dosai" : undefined,
          ),
      },
      utilsOverrides: {
        getTmpDir: sinon.stub().returns(tmpdir()),
        safeMkdtempSync: sinon
          .stub()
          .callsFake((prefix) => mkdtempSync(prefix)),
        safeRmSync: sinon.stub().callsFake(rmSync),
        collectExecutables: sinon.stub().returns([]),
        collectSharedLibs: sinon.stub().returns([]),
        extractPathEnv: sinon.stub().returns([]),
        safeSpawnSync,
      },
    });
    const result = await getOSPackages(rootfs, { Env: [] });
    assert.deepStrictEqual(
      result.osPackages
        .map((component) => component.purl)
        .filter((purl) => purl?.startsWith("pkg:github/")),
      [
        "pkg:github/jellyfin/jellyfin@10.11.6",
        "pkg:github/mediabrowser/emby@4.10.3.0",
      ],
    );
    assert.deepStrictEqual(
      result.dependenciesList.find(({ ref }) =>
        ref.startsWith("pkg:github/mediabrowser/"),
      )?.dependsOn,
      ["pkg:nuget/Serilog@4.0.0"],
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
  }
});

it("getOSPackages() does not misclassify non-launchpad URLs as PPAs", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-ppa-check-"));
  try {
    mkdirSync(path.join(rootfs, "etc", "apt", "sources.list.d"), {
      recursive: true,
    });
    writeFileSync(
      path.join(rootfs, "etc", "apt", "sources.list.d", "example.list"),
      [
        "deb https://example.com/redirect/ppa.launchpad.net/ondrej/php ubuntu main",
      ].join("\n"),
    );
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables: sinon.stub().returns([]),
        collectSharedLibs: sinon.stub().returns([]),
        extractPathEnv: sinon.stub().returns([]),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const result = await getOSPackages(rootfs, { Env: [] });
    const repoComponent = result.osPackages.find((component) =>
      component.properties?.some(
        (property) => property.name === "cdx:os:repo:url",
      ),
    );
    assert.ok(repoComponent);
    assert.ok(
      repoComponent.properties?.some(
        (property) =>
          property.name === "cdx:os:repo:type" &&
          property.value === "apt-source",
      ),
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
  }
});

it("getOSPackages() reads a linked etc inside the rootfs and never on the host", async () => {
  if (process.platform === "win32") {
    // Creating symbolic links needs a privilege on Windows runners.
    return;
  }
  const workDir = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-etc-link-"));
  try {
    const hostEtc = path.join(workDir, "host", "etc");
    mkdirSync(path.join(hostEtc, "apt"), { recursive: true });
    writeFileSync(
      path.join(hostEtc, "apt", "sources.list"),
      "deb https://host-only.example.test/debian stable main\n",
    );
    const escaping = path.join(workDir, "escaping");
    mkdirSync(escaping, { recursive: true });
    symlinkSync(hostEtc, path.join(escaping, "etc"));
    // The target is read from the root of the image, which has no such path.
    const inside = path.join(workDir, "inside");
    mkdirSync(path.join(inside, "srv", "apt"), { recursive: true });
    mkdirSync(path.join(inside, "etc", "apt"), { recursive: true });
    writeFileSync(
      path.join(inside, "srv", "apt", "sources.list"),
      "deb https://image-only.example.test/debian stable main\n",
    );
    symlinkSync(
      "/srv/apt/sources.list",
      path.join(inside, "etc", "apt", "sources.list"),
    );
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables: sinon.stub().returns([]),
        collectSharedLibs: sinon.stub().returns([]),
        extractPathEnv: sinon.stub().returns([]),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const escapedResult = await getOSPackages(escaping, { Env: [] });
    assert.ok(
      !escapedResult.osPackages.some((component) =>
        component.name.includes("host-only.example.test"),
      ),
    );
    const insideResult = await getOSPackages(inside, { Env: [] });
    assert.ok(
      insideResult.osPackages.some(
        (component) => component.name === "image-only.example.test/debian",
      ),
    );
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

it("getOSPackages() does not repeat a deb822 stanza for each of its URIs", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-deb822-"));
  try {
    mkdirSync(path.join(rootfs, "etc", "apt", "sources.list.d"), {
      recursive: true,
    });
    writeFileSync(
      path.join(rootfs, "etc", "apt", "sources.list.d", "debian.sources"),
      [
        "Types: deb",
        "URIs: https://deb.debian.org/debian",
        " https://mirror.example.com/debian",
        "Suites:",
        " bookworm",
        " bookworm-updates",
        "Components: main contrib",
        "",
        "Types: deb",
        `URIs: ${Array.from({ length: 2000 }, (_, i) => `https://m${i}.example.com/many`).join(" ")}`,
        "Suites: stable",
      ].join("\n"),
    );
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables: sinon.stub().returns([]),
        collectSharedLibs: sinon.stub().returns([]),
        extractPathEnv: sinon.stub().returns([]),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const result = await getOSPackages(rootfs, { Env: [] });
    const repoComponents = result.osPackages.filter((component) =>
      component.properties?.some(
        (property) => property.name === "cdx:os:repo:url",
      ),
    );
    assert.deepStrictEqual(
      repoComponents
        .filter((component) => component.name.endsWith("/debian"))
        .map((component) => [component.version, component.description]),
      [
        [
          "bookworm,bookworm-updates",
          "deb https://deb.debian.org/debian bookworm bookworm-updates main contrib",
        ],
        [
          "bookworm,bookworm-updates",
          "deb https://mirror.example.com/debian bookworm bookworm-updates main contrib",
        ],
      ],
    );
    const manyComponents = repoComponents.filter((component) =>
      component.name.endsWith("/many"),
    );
    assert.strictEqual(manyComponents.length, 32);
    assert.strictEqual(
      manyComponents[0].description,
      "deb https://m0.example.com/many stable",
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
  }
});

it("getOSPackages() joins folded deb822 fields in linear time", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-deb822-"));
  try {
    mkdirSync(path.join(rootfs, "etc", "apt", "sources.list.d"), {
      recursive: true,
    });
    writeFileSync(
      path.join(rootfs, "etc", "apt", "sources.list.d", "example.sources"),
      [
        "Types: deb",
        "URIs:",
        " https://example.com/debian",
        "Suites: stable",
        "\tstable-updates",
        "Components: main",
        ...Array(200000).fill("  a  "),
      ].join("\n"),
    );
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables: sinon.stub().returns([]),
        collectSharedLibs: sinon.stub().returns([]),
        extractPathEnv: sinon.stub().returns([]),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const result = await getOSPackages(rootfs, { Env: [] });
    const repoComponent = result.osPackages.find((component) =>
      component.properties?.some(
        (property) => property.name === "cdx:os:repo:url",
      ),
    );
    assert.ok(repoComponent);
    const getProperty = (name) =>
      repoComponent.properties.find((property) => property.name === name)
        ?.value;
    assert.strictEqual(
      getProperty("cdx:os:repo:url"),
      "https://example.com/debian",
    );
    assert.strictEqual(
      getProperty("cdx:os:repo:release"),
      "stable,stable-updates",
    );
    assert.strictEqual(
      getProperty("cdx:os:repo:components"),
      `main${" a".repeat(200000)}`,
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
  }
});

it("getOSPackages() skips trustinspector rootfs execution for dangerous paths", async () => {
  const pluginsDir = mkdtempSync(path.join(tmpdir(), "cdxgen-plugins-trust-"));
  const previousPluginsDir = process.env.CDXGEN_PLUGINS_DIR;
  const previousTrustInspectorCmd = process.env.TRUSTINSPECTOR_CMD;
  const safeSpawnSync = sinon.stub().callsFake((command) => {
    if (command === "ldd") {
      return { status: 1, stdout: "", stderr: "" };
    }
    return { status: 0, stdout: "", stderr: "" };
  });
  try {
    writeFileSync(
      path.join(pluginsDir, "plugins-manifest.json"),
      JSON.stringify({
        plugins: [
          {
            name: "trustinspector",
            component: {
              type: "application",
              name: "trustinspector",
              version: "2.1.0",
            },
          },
        ],
      }),
    );
    process.env.CDXGEN_PLUGINS_DIR = pluginsDir;
    process.env.TRUSTINSPECTOR_CMD = "/tmp/trustinspector";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables: sinon.stub().returns([]),
        collectSharedLibs: sinon.stub().returns([]),
        extractPathEnv: sinon.stub().returns([]),
        hasDangerousUnicode: sinon
          .stub()
          .callsFake((value) => `${value || ""}`.includes("\u202e")),
        safeExistsSync: sinon.stub().returns(false),
        safeSpawnSync,
      },
    });
    await getOSPackages("/tmp/rootfs\u202e", { Env: [] });
    assert.ok(
      safeSpawnSync
        .getCalls()
        .every(
          (call) =>
            call.args[0] !== "/tmp/trustinspector" ||
            call.args[1]?.[0] !== "rootfs",
        ),
    );
  } finally {
    if (previousPluginsDir === undefined) {
      delete process.env.CDXGEN_PLUGINS_DIR;
    } else {
      process.env.CDXGEN_PLUGINS_DIR = previousPluginsDir;
    }
    if (previousTrustInspectorCmd === undefined) {
      delete process.env.TRUSTINSPECTOR_CMD;
    } else {
      process.env.TRUSTINSPECTOR_CMD = previousTrustInspectorCmd;
    }
    rmSync(pluginsDir, { recursive: true, force: true });
  }
});

it("getOSPackages() runs trivy only as a rootfs scan of an existing path", async () => {
  const trivyCmd = path.join(tmpdir(), "trivy-cdxgen-test");
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-"));
  const missingRootfs = path.join(rootfs, "missing");
  const warn = sinon.stub(console, "warn");
  const trivyCalls = (safeSpawnSync) =>
    safeSpawnSync.getCalls().filter((call) => call.args[0] === trivyCmd);
  // Resolve trivy through a stub rather than TRIVY_CMD: tests in this file
  // run concurrently and others set and restore that variable.
  const loadWithStubs = (safeSpawnSync) =>
    loadBinaryModule({
      pluginsOverrides: {
        resolvePluginBinary: sinon
          .stub()
          .callsFake((toolName) =>
            toolName === "trivy" ? trivyCmd : undefined,
          ),
      },
      utilsOverrides: {
        collectExecutables: sinon.stub().returns([]),
        collectSharedLibs: sinon.stub().returns([]),
        extractPathEnv: sinon.stub().returns([]),
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync,
      },
    });
  const spawnStub = () =>
    sinon.stub().callsFake((command) => {
      if (command === "ldd") {
        return { status: 1, stdout: "", stderr: "" };
      }
      return { status: 0, stdout: "", stderr: "" };
    });
  try {
    // A missing root filesystem used to fall through to `trivy image`, which
    // trivy-cdxgen does not provide. It must skip trivy and say why.
    const missingSpawn = spawnStub();
    const missing = await loadWithStubs(missingSpawn);
    await missing.getOSPackages(missingRootfs, { Env: [] });
    assert.strictEqual(trivyCalls(missingSpawn).length, 0);
    assert.ok(
      getNotes().some(
        (note) =>
          note.code === "CDX1731" && note.message.includes(missingRootfs),
      ),
    );

    const presentSpawn = spawnStub();
    const present = await loadWithStubs(presentSpawn);
    await present.getOSPackages(rootfs, { Env: [] });
    const calls = trivyCalls(presentSpawn);
    assert.strictEqual(calls.length, 1);
    assert.strictEqual(calls[0].args[1][0], "rootfs");
    assert.strictEqual(calls[0].args[1].at(-1), rootfs);
    assert.ok(!calls[0].args[1].includes("image"));
  } finally {
    warn.restore();
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
  }
});

it("getOSPackages() skips trustinspector rootfs execution for non-directory targets", async () => {
  const pluginsDir = mkdtempSync(path.join(tmpdir(), "cdxgen-plugins-trust-"));
  const rootfsFile = path.join(pluginsDir, "not-a-rootfs.txt");
  const previousPluginsDir = process.env.CDXGEN_PLUGINS_DIR;
  const previousTrustInspectorCmd = process.env.TRUSTINSPECTOR_CMD;
  const safeSpawnSync = sinon.stub().callsFake((command) => {
    if (command === "ldd") {
      return { status: 1, stdout: "", stderr: "" };
    }
    return { status: 0, stdout: "", stderr: "" };
  });
  try {
    writeFileSync(rootfsFile, "not a directory\n");
    writeFileSync(
      path.join(pluginsDir, "plugins-manifest.json"),
      JSON.stringify({
        plugins: [
          {
            name: "trustinspector",
            component: {
              type: "application",
              name: "trustinspector",
              version: "2.1.0",
            },
          },
        ],
      }),
    );
    process.env.CDXGEN_PLUGINS_DIR = pluginsDir;
    process.env.TRUSTINSPECTOR_CMD = "/tmp/trustinspector";
    const safeExistsSync = sinon
      .stub()
      .callsFake((targetPath) => targetPath === rootfsFile);
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables: sinon.stub().returns([]),
        collectSharedLibs: sinon.stub().returns([]),
        extractPathEnv: sinon.stub().returns([]),
        safeExistsSync,
        safeSpawnSync,
      },
    });
    await getOSPackages(rootfsFile, { Env: [] });
    assert.ok(
      safeSpawnSync
        .getCalls()
        .every(
          (call) =>
            call.args[0] !== "/tmp/trustinspector" ||
            call.args[1]?.[0] !== "rootfs",
        ),
    );
  } finally {
    if (previousPluginsDir === undefined) {
      delete process.env.CDXGEN_PLUGINS_DIR;
    } else {
      process.env.CDXGEN_PLUGINS_DIR = previousPluginsDir;
    }
    if (previousTrustInspectorCmd === undefined) {
      delete process.env.TRUSTINSPECTOR_CMD;
    } else {
      process.env.TRUSTINSPECTOR_CMD = previousTrustInspectorCmd;
    }
    rmSync(pluginsDir, { recursive: true, force: true });
  }
});

it("getOSPackages() preserves a valid symlinked rootfs path for trustinspector", async () => {
  if (process.platform === "win32") {
    return;
  }
  const pluginsDir = mkdtempSync(path.join(tmpdir(), "cdxgen-plugins-trust-"));
  const realRootfsDir = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-real-"));
  const rootfsLink = path.join(pluginsDir, "rootfs-link");
  const previousPluginsDir = process.env.CDXGEN_PLUGINS_DIR;
  const previousTrustInspectorCmd = process.env.TRUSTINSPECTOR_CMD;
  const safeSpawnSync = sinon.stub().callsFake((command, args) => {
    if (command === "ldd") {
      return { status: 1, stdout: "", stderr: "" };
    }
    if (command === "/tmp/trustinspector" && args?.[0] === "rootfs") {
      return {
        status: 0,
        stdout: JSON.stringify({ materials: [] }),
        stderr: "",
      };
    }
    return { status: 0, stdout: "", stderr: "" };
  });
  try {
    mkdirSync(path.join(realRootfsDir, "etc"), { recursive: true });
    writeFileSync(
      path.join(realRootfsDir, "etc", "os-release"),
      'ID="debian"\nVERSION_ID="12"\n',
    );
    symlinkSync(realRootfsDir, rootfsLink);
    writeFileSync(
      path.join(pluginsDir, "plugins-manifest.json"),
      JSON.stringify({
        plugins: [
          {
            name: "trustinspector",
            component: {
              type: "application",
              name: "trustinspector",
              version: "2.1.0",
            },
          },
        ],
      }),
    );
    process.env.CDXGEN_PLUGINS_DIR = pluginsDir;
    process.env.TRUSTINSPECTOR_CMD = "/tmp/trustinspector";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables: sinon.stub().returns([]),
        collectSharedLibs: sinon.stub().returns([]),
        extractPathEnv: sinon.stub().returns([]),
        safeExistsSync: sinon
          .stub()
          .callsFake((targetPath) => existsSync(targetPath)),
        safeSpawnSync,
      },
    });
    await getOSPackages(rootfsLink, { Env: [] });
    assert.ok(
      safeSpawnSync.calledWith(
        "/tmp/trustinspector",
        sinon.match(
          (args) => args?.[0] === "rootfs" && args?.[1] === rootfsLink,
        ),
      ),
    );
  } finally {
    if (previousPluginsDir === undefined) {
      delete process.env.CDXGEN_PLUGINS_DIR;
    } else {
      process.env.CDXGEN_PLUGINS_DIR = previousPluginsDir;
    }
    if (previousTrustInspectorCmd === undefined) {
      delete process.env.TRUSTINSPECTOR_CMD;
    } else {
      process.env.TRUSTINSPECTOR_CMD = previousTrustInspectorCmd;
    }
    rmSync(pluginsDir, { recursive: true, force: true });
    rmSync(realRootfsDir, { recursive: true, force: true });
  }
});

it("getPluginToolComponents() reads precise tool metadata from the plugins manifest", async () => {
  const pluginsDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-plugins-manifest-"),
  );
  const previousPluginsDir = process.env.CDXGEN_PLUGINS_DIR;
  try {
    writeFileSync(
      path.join(pluginsDir, "plugins-manifest.json"),
      JSON.stringify({
        plugins: [
          {
            name: "trustinspector",
            component: {
              type: "application",
              name: "trustinspector",
              version: "2.1.0",
              purl: "pkg:generic/github.com/cdxgen/cdxgen-plugins-bin/trustinspector-cdxgen@2.1.0",
              "bom-ref":
                "pkg:generic/github.com/cdxgen/cdxgen-plugins-bin/trustinspector-cdxgen@2.1.0",
              hashes: [{ alg: "SHA-256", content: "a".repeat(64) }],
            },
          },
        ],
      }),
    );
    const tools = loadPluginToolsInSubprocess(pluginsDir);
    assert.strictEqual(tools.length, 1);
    assert.strictEqual(tools[0].name, "trustinspector");
    assert.strictEqual(tools[0].version, "2.1.0");
    assert.match(tools[0].purl, /trustinspector-cdxgen/);
  } finally {
    if (previousPluginsDir === undefined) {
      delete process.env.CDXGEN_PLUGINS_DIR;
    } else {
      process.env.CDXGEN_PLUGINS_DIR = previousPluginsDir;
    }
    rmSync(pluginsDir, { recursive: true, force: true });
  }
});

it("getPluginToolComponents() names the executed binary, not the bundled one, on an override (#5041)", async () => {
  const { createHash } = await import("node:crypto");
  const rootDir = mkdtempSync(path.join(tmpdir(), "cdxgen-plugins-override-"));
  const pluginsDir = path.join(rootDir, "plugins");
  mkdirSync(pluginsDir, { recursive: true });
  const previousPluginsDir = process.env.CDXGEN_PLUGINS_DIR;
  const manifest = {
    plugins: [
      {
        name: "trustinspector",
        version: "4.5.0",
        binaryPath: "plugins/trustinspector/trustinspector-cdxgen-test",
        sha256: "b".repeat(64),
        component: {
          type: "application",
          name: "trustinspector",
          version: "4.5.0",
          purl: "pkg:generic/github.com/cdxgen/cdxgen-plugins-bin/trustinspector-cdxgen@4.5.0",
          "bom-ref":
            "pkg:generic/github.com/cdxgen/cdxgen-plugins-bin/trustinspector-cdxgen@4.5.0",
          hashes: [{ alg: "SHA-256", content: "b".repeat(64) }],
          evidence: { identity: [{ field: "purl", confidence: 1 }] },
          properties: [
            {
              name: "internal:binary_path",
              value: "plugins/trustinspector/trustinspector-cdxgen-test",
            },
          ],
        },
      },
      {
        name: "osquery",
        version: "5.24.1",
        binaryPath: "plugins/osquery/osqueryi-test.app",
        component: {
          type: "application",
          name: "osquery",
          version: "5.24.1",
          purl: "pkg:github/osquery/osquery@5.24.1",
          "bom-ref": "pkg:github/osquery/osquery@5.24.1",
        },
      },
    ],
  };
  const writeManifest = () =>
    writeFileSync(
      path.join(pluginsDir, "plugins-manifest.json"),
      JSON.stringify(manifest),
    );
  const writeExecutable = (file, bytes) => {
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, bytes);
    chmodSync(file, 0o755);
  };
  writeManifest();
  const binaryModuleUrl = new URL("./binary.js", import.meta.url);
  const registryModuleUrl = new URL("../core/toolRegistry.js", import.meta.url);
  const runInSubprocess = (
    executedFile,
    extraEnv = {},
    toolNames = ["trustinspector"],
  ) => {
    const env = { ...process.env, CDXGEN_PLUGINS_DIR: pluginsDir, ...extraEnv };
    if (!("TRUSTINSPECTOR_CMD" in extraEnv)) {
      delete env.TRUSTINSPECTOR_CMD;
    }
    const result = spawnSync(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        `const { getPluginToolComponents } = await import(${JSON.stringify(binaryModuleUrl.href)});
         const { recordExecutedTool } = await import(${JSON.stringify(registryModuleUrl.href)});
         ${executedFile ? `recordExecutedTool(${JSON.stringify(executedFile)});` : ""}
         console.log(JSON.stringify(getPluginToolComponents(${JSON.stringify(toolNames)})));`,
      ],
      {
        cwd: path.dirname(fileURLToPath(binaryModuleUrl)),
        encoding: "utf-8",
        env,
      },
    );
    assert.strictEqual(result.status, 0, result.stderr || result.stdout);
    return JSON.parse(result.stdout.trim() || "[]");
  };
  try {
    // An override binary under the bundled name: version, hashes, purl and
    // attestation of the bundled binary must not be claimed for it.
    const fakeBytes = Buffer.from("not the bundled trustinspector\n");
    const fakeBin = path.join(rootDir, "override-bin", "trustinspector");
    writeExecutable(fakeBin, fakeBytes);
    const [overridden] = runInSubprocess(fakeBin);
    assert.strictEqual(overridden.name, "trustinspector");
    assert.strictEqual(overridden.version, undefined);
    assert.strictEqual(overridden.purl, undefined);
    assert.strictEqual(overridden.evidence, undefined);
    assert.strictEqual(overridden["bom-ref"], "tool:trustinspector");
    assert.deepStrictEqual(overridden.hashes, [
      {
        alg: "SHA-256",
        content: createHash("sha256").update(fakeBytes).digest("hex"),
      },
    ]);
    // The bundled binary itself keeps the manifest identity.
    const bundledBin = path.join(
      rootDir,
      "plugins",
      "trustinspector",
      "trustinspector-cdxgen-test",
    );
    writeExecutable(bundledBin, "bundled bytes\n");
    const [bundled] = runInSubprocess(bundledBin);
    assert.strictEqual(bundled.version, "4.5.0");
    assert.strictEqual(bundled.hashes[0].content, "b".repeat(64));
    // A renamed override (registered under its own basename, so the
    // logical-name registry lookup misses it) is still corrected through
    // the environment override the spawn used (review L4).
    const renamedBin = path.join(rootDir, "override-bin", "renamed-helper");
    writeExecutable(renamedBin, fakeBytes);
    const [renamed] = runInSubprocess(undefined, {
      TRUSTINSPECTOR_CMD: renamedBin,
    });
    assert.strictEqual(renamed.name, "renamed-helper");
    assert.strictEqual(renamed.version, undefined);
    assert.strictEqual(renamed["bom-ref"], "tool:renamed-helper");
    assert.deepStrictEqual(renamed.hashes, [
      {
        alg: "SHA-256",
        content: createHash("sha256").update(fakeBytes).digest("hex"),
      },
    ]);
    // A bare name is resolved as the shell resolves it: on POSIX a file
    // without the execute bit earlier on PATH is skipped, so the hash is of
    // the file that actually runs.
    if (process.platform !== "win32") {
      const shadowDir = path.join(rootDir, "path-a");
      mkdirSync(shadowDir, { recursive: true });
      writeFileSync(path.join(shadowDir, "trustinspector"), "not runnable\n");
      const [onPath] = runInSubprocess("trustinspector", {
        PATH: `${shadowDir}${path.delimiter}${path.dirname(fakeBin)}${path.delimiter}${process.env.PATH}`,
      });
      assert.deepStrictEqual(onPath.hashes, [
        {
          alg: "SHA-256",
          content: createHash("sha256").update(fakeBytes).digest("hex"),
        },
      ]);
    }
    // The hash of one file is computed once per process: a second component
    // for the same unchanged file (same size and modification time) reuses
    // it, which the rewrite below with the old timestamp makes visible.
    const memoBin = path.join(rootDir, "memo-bin", "trustinspector");
    writeExecutable(memoBin, "first bytes\n");
    const memo = spawnSync(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        `import { utimesSync, writeFileSync } from "node:fs";
         const { getPluginToolComponents } = await import(${JSON.stringify(binaryModuleUrl.href)});
         const { recordExecutedTool } = await import(${JSON.stringify(registryModuleUrl.href)});
         const file = ${JSON.stringify(memoBin)};
         utimesSync(file, 1000000000, 1000000000);
         recordExecutedTool(file);
         const first = getPluginToolComponents(["trustinspector"])[0].hashes[0].content;
         writeFileSync(file, "other bytes\\n");
         utimesSync(file, 1000000000, 1000000000);
         const second = getPluginToolComponents(["trustinspector"])[0].hashes[0].content;
         console.log(JSON.stringify([first, second]));`,
      ],
      {
        cwd: path.dirname(fileURLToPath(binaryModuleUrl)),
        encoding: "utf-8",
        env: { ...process.env, CDXGEN_PLUGINS_DIR: pluginsDir },
      },
    );
    assert.strictEqual(memo.status, 0, memo.stderr || memo.stdout);
    const [firstHash, secondHash] = JSON.parse(memo.stdout.trim());
    assert.strictEqual(
      firstHash,
      createHash("sha256").update("first bytes\n").digest("hex"),
    );
    assert.strictEqual(secondHash, firstHash);
    // A copy of the bundled release elsewhere hashes to the manifest's
    // SHA-256, so it keeps the manifest identity.
    const copyBytes = Buffer.from("released trustinspector\n");
    manifest.plugins[0].sha256 = createHash("sha256")
      .update(copyBytes)
      .digest("hex");
    writeManifest();
    const copiedBin = path.join(rootDir, "copy-bin", "trustinspector");
    writeExecutable(copiedBin, copyBytes);
    const [copied] = runInSubprocess(copiedBin);
    assert.strictEqual(copied.version, "4.5.0");
    assert.strictEqual(copied.purl, manifest.plugins[0].component.purl);
    // On macOS the bundled osquery is an .app bundle and the executed file
    // sits inside it: that is the bundled binary.
    const osqueryd = path.join(
      pluginsDir,
      "osquery",
      "osqueryi-test.app",
      "Contents",
      "MacOS",
      "osqueryd",
    );
    writeExecutable(osqueryd, "osqueryd bytes\n");
    const [osquery] = runInSubprocess(undefined, { OSQUERY_CMD: osqueryd }, [
      "osquery",
    ]);
    assert.strictEqual(osquery.name, "osquery");
    assert.strictEqual(osquery.version, "5.24.1");
    assert.strictEqual(osquery.purl, "pkg:github/osquery/osquery@5.24.1");
  } finally {
    if (previousPluginsDir === undefined) {
      delete process.env.CDXGEN_PLUGINS_DIR;
    } else {
      process.env.CDXGEN_PLUGINS_DIR = previousPluginsDir;
    }
    rmSync(rootDir, { recursive: true, force: true });
  }
});

it("getPluginToolComponents() sanitizes manifest tool metadata before use", async () => {
  const pluginsDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-plugins-manifest-sanitize-"),
  );
  const previousPluginsDir = process.env.CDXGEN_PLUGINS_DIR;
  try {
    writeFileSync(
      path.join(pluginsDir, "plugins-manifest.json"),
      JSON.stringify({
        plugins: [
          {
            name: "trustinspector",
            component: {
              name: "trustinspector",
              version: "2.1.0",
              purl: "pkg:generic/github.com/cdxgen/cdxgen-plugins-bin/trustinspector-cdxgen@2.1.0",
              "bom-ref":
                "pkg:generic/github.com/cdxgen/cdxgen-plugins-bin/trustinspector-cdxgen@2.1.0",
              properties: [
                { name: "cdx:tool:origin", value: "plugins-manifest" },
                { name: "", value: "ignored" },
                { name: 1, value: "ignored" },
              ],
              externalReferences: [
                { type: "vcs", url: "https://example.com/trustinspector" },
                { type: "distribution", url: "" },
              ],
              hashes: [
                { alg: "SHA-256", content: "a".repeat(64) },
                { alg: "", content: "ignored" },
              ],
              nested: { should: "not-survive" },
            },
          },
        ],
      }),
    );
    const tools = loadPluginToolsInSubprocess(pluginsDir);
    assert.strictEqual(tools.length, 1);
    assert.strictEqual(tools[0].name, "trustinspector");
    assert.strictEqual(tools[0].nested, undefined);
    assert.strictEqual({}.polluted, undefined);
    assert.deepStrictEqual(tools[0].properties, [
      { name: "cdx:tool:origin", value: "plugins-manifest" },
    ]);
    assert.deepStrictEqual(tools[0].externalReferences, [
      { type: "vcs", url: "https://example.com/trustinspector" },
    ]);
    assert.deepStrictEqual(tools[0].hashes, [
      { alg: "SHA-256", content: "a".repeat(64) },
    ]);
  } finally {
    if (previousPluginsDir === undefined) {
      delete process.env.CDXGEN_PLUGINS_DIR;
    } else {
      process.env.CDXGEN_PLUGINS_DIR = previousPluginsDir;
    }
    rmSync(pluginsDir, { recursive: true, force: true });
  }
});

it("getPluginToolComponents() ignores oversized plugins manifests", async () => {
  const pluginsDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-plugins-manifest-large-"),
  );
  const previousPluginsDir = process.env.CDXGEN_PLUGINS_DIR;
  try {
    writeFileSync(
      path.join(pluginsDir, "plugins-manifest.json"),
      `${JSON.stringify({
        plugins: [
          {
            name: "trustinspector",
            component: {
              name: "trustinspector",
              "bom-ref": "pkg:generic/trustinspector@2.1.0",
            },
          },
        ],
      })}${" ".repeat(1024 * 1024)}`,
    );
    assert.deepStrictEqual(loadPluginToolsInSubprocess(pluginsDir), []);
  } finally {
    if (previousPluginsDir === undefined) {
      delete process.env.CDXGEN_PLUGINS_DIR;
    } else {
      process.env.CDXGEN_PLUGINS_DIR = previousPluginsDir;
    }
    rmSync(pluginsDir, { recursive: true, force: true });
  }
});

it("getOSPackages() returns empty collections and reports a blocked dry-run activity", async () => {
  const recordActivity = sinon.stub();
  const { getOSPackages } = await loadBinaryModule({
    utilsOverrides: {
      isDryRun: true,
      recordActivity,
    },
  });
  const result = await getOSPackages("/tmp/rootfs", {});
  assert.deepStrictEqual(result.osPackages, []);
  assert.deepStrictEqual(result.dependenciesList, []);
  assert.deepStrictEqual(result.binPaths, []);
  assert.deepStrictEqual(Array.from(result.allTypes), []);
  assert.deepStrictEqual(result.tools, []);
  sinon.assert.calledWithMatch(recordActivity, {
    kind: "container",
    status: "blocked",
    target: "/tmp/rootfs",
  });
});

it("getOSPackages() records the rpm type and distro for rewritten bottlerocket purls", async () => {
  // The bottlerocket rewrite used to hand back a non-empty group, which
  // skipped getOSPackages' os-release block: allTypes (the
  // oci:image:componentTypes property) came out as ["bottlerocket"], or
  // empty when no package carried an epoch, instead of the rpm type and the
  // distro every other rpm distro reports.
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-"));
  const bomJsonFile = path.join(trivyTempDir, "trivy-bom.json");
  const purl =
    "pkg:bottlerocket/glibc@2.40-1.1749612015.1e5b9b3a.br1?arch=x86_64&distro=bottlerocket-1.34.0";
  try {
    mkdirSync(path.join(rootfs, "etc"), { recursive: true });
    writeFileSync(
      path.join(rootfs, "etc", "os-release"),
      "ID=bottlerocket\nVERSION_ID=1.34.0\n",
    );
    writeFileSync(
      bomJsonFile,
      JSON.stringify({
        metadata: { tools: [] },
        components: [
          { "bom-ref": decodeURIComponent(purl), name: "glibc", purl },
        ],
        dependencies: [],
      }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const result = await getOSPackages(rootfs, { Env: [] });
    assert.strictEqual(result.osPackages.length, 1);
    const pkg = result.osPackages[0];
    assert.ok(pkg.purl.startsWith("pkg:rpm/bottlerocket/glibc@"), pkg.purl);
    assert.strictEqual(pkg.group, "bottlerocket");
    const types = Array.from(result.allTypes);
    assert.ok(types.includes("rpm"), types.join(","));
    assert.ok(types.includes("bottlerocket-1.34.0"), types.join(","));
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
});

it("getOSPackages() identifies an installed Go toolchain from its GOROOT", async () => {
  // The cdxgen image ships /usr/local/go, which used to appear only as a go
  // executable built with some Go version, never as a toolchain a scanner
  // could match against the Go advisories (issue #4849).
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-"));
  const bomJsonFile = path.join(trivyTempDir, "trivy-bom.json");
  try {
    const goRoot = path.join(rootfs, "usr", "local", "go");
    mkdirSync(path.join(goRoot, "bin"), { recursive: true });
    writeFileSync(path.join(goRoot, "VERSION"), "go1.27.1\n");
    writeFileSync(path.join(goRoot, "bin", "go"), "#!/bin/sh\n", {
      mode: 0o755,
    });
    writeFileSync(
      bomJsonFile,
      JSON.stringify({
        metadata: { tools: [] },
        components: [],
        dependencies: [],
      }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const result = await getOSPackages(rootfs, {
      Env: ["PATH=/usr/local/sbin:/usr/local/bin"],
    });
    const toolchains = result.osPackages.filter(
      (component) => component.name === "go" && component.type === "platform",
    );
    assert.strictEqual(toolchains.length, 1);
    assert.strictEqual(toolchains[0].version, "1.27.1");
    assert.strictEqual(toolchains[0].purl, "pkg:generic/go@1.27.1");
    assert.strictEqual(
      toolchains[0].cpe,
      "cpe:2.3:a:golang:go:1.27.1:*:*:*:*:*:*:*",
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
});

it("getOSPackages() links the bin/go launcher to its toolchain and honours GOROOT from the image ENV", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-"));
  const bomJsonFile = path.join(trivyTempDir, "trivy-bom.json");
  try {
    const goRoot = path.join(rootfs, "opt", "go");
    mkdirSync(path.join(goRoot, "bin"), { recursive: true });
    writeFileSync(path.join(goRoot, "VERSION"), "go1.26.10\n");
    writeFileSync(path.join(goRoot, "bin", "go"), "#!/bin/sh\n", {
      mode: 0o755,
    });
    // A GOROOT outside the rootfs, which an image config can only name
    // through "..", is never read
    const outsideRoot = path.join(trivyTempDir, "outside-go");
    mkdirSync(path.join(outsideRoot, "bin"), { recursive: true });
    writeFileSync(path.join(outsideRoot, "VERSION"), "go1.20.1\n");
    writeFileSync(path.join(outsideRoot, "bin", "go"), "#!/bin/sh\n", {
      mode: 0o755,
    });
    const escapingGoRoot = path
      .relative(rootfs, outsideRoot)
      .split(path.sep)
      .join("/");
    // A GOROOT without a launcher is not a toolchain
    mkdirSync(path.join(rootfs, "usr", "lib", "go-1.24"), { recursive: true });
    writeFileSync(
      path.join(rootfs, "usr", "lib", "go-1.24", "VERSION"),
      "go1.24.0\n",
    );
    writeFileSync(
      bomJsonFile,
      JSON.stringify({
        metadata: { tools: [] },
        components: [],
        dependencies: [],
      }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
        extractPathEnv: sinon.stub().returns(["/opt/go/bin"]),
        multiChecksumFile: sinon.stub().resolves({ md5: "md5", sha1: "sha1" }),
        collectExecutables: sinon
          .stub()
          .returns(["/opt/go/bin/go", "/usr/local/bin/app"]),
      },
    });
    const result = await getOSPackages(rootfs, {
      Env: [
        "GOROOT=/opt/go",
        `GOROOT=/${escapingGoRoot}`,
        `GOROOT=${escapingGoRoot}`,
        "PATH=/usr/bin",
      ],
    });
    assert.ok(
      !result.osPackages.some((component) => component.version === "1.20.1"),
      "a GOROOT that leaves the rootfs is ignored",
    );
    const toolchains = result.osPackages.filter(
      (component) => component.name === "go" && component.type === "platform",
    );
    assert.strictEqual(toolchains.length, 1);
    assert.strictEqual(toolchains[0].version, "1.26.10");
    // The bin/go component the executable pass produced carries the
    // toolchain facts and is linked to the toolchain of its GOROOT
    const launchers = result.executables.filter(
      (component) => component.name === "go",
    );
    assert.strictEqual(launchers.length, 1);
    assert.ok(
      launchers[0].properties.some(
        (property) =>
          property.name === "cdx:go:toolchainVersion" &&
          property.value === "1.26.10",
      ),
    );
    const launcherEdges = result.dependenciesList.filter(
      (dependency) =>
        dependency.ref === launchers[0]["bom-ref"] &&
        dependency.dependsOn?.includes("pkg:generic/go@1.26.10"),
    );
    assert.strictEqual(launcherEdges.length, 1);
    // The launcher-less GOROOT beside usr/lib named no toolchain
    assert.ok(
      !result.osPackages.some((component) => component.version === "1.24.0"),
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
});

it("getOSPackages() reports no toolchain for a development-build GOROOT", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-"));
  const bomJsonFile = path.join(trivyTempDir, "trivy-bom.json");
  try {
    const goRoot = path.join(rootfs, "usr", "local", "go");
    mkdirSync(path.join(goRoot, "bin"), { recursive: true });
    writeFileSync(path.join(goRoot, "VERSION"), "go1.28-9d1f2f0\n");
    writeFileSync(path.join(goRoot, "bin", "go"), "#!/bin/sh\n", {
      mode: 0o755,
    });
    writeFileSync(
      bomJsonFile,
      JSON.stringify({
        metadata: { tools: [] },
        components: [],
        dependencies: [],
      }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const result = await getOSPackages(rootfs, { Env: [] });
    assert.strictEqual(
      result.osPackages.filter(
        (component) => component.name === "go" && component.type === "platform",
      ).length,
      0,
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
});

it("getOSPackages() identifies unpackaged JDKs by their release file and leaves package-owned ones alone", async () => {
  // eclipse-temurin images and cdxgen's own sdkman JDKs carry no package
  // record, so only the release file next to bin/java names them (issue #4862).
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-"));
  const bomJsonFile = path.join(trivyTempDir, "trivy-bom.json");
  try {
    const makeJdk = (relativeHome, release) => {
      const home = path.join(rootfs, ...relativeHome.split("/"));
      mkdirSync(path.join(home, "bin"), { recursive: true });
      writeFileSync(path.join(home, "release"), release);
      writeFileSync(path.join(home, "bin", "java"), "#!/bin/sh\n", {
        mode: 0o755,
      });
      return home;
    };
    makeJdk(
      "opt/java/openjdk",
      'IMPLEMENTOR="Eclipse Adoptium"\nJAVA_RUNTIME_VERSION="21.0.5+11-LTS"\nJAVA_VERSION="21.0.5"\nOS_ARCH="aarch64"\n',
    );
    makeJdk(
      "opt/.sdkman/candidates/java/8.0.504-tem",
      'JAVA_VERSION="1.8.0_504"\nOS_ARCH="x86_64"\nIMPLEMENTOR="Eclipse Adoptium"\nIMPLEMENTOR_VERSION="Temurin-8u504-b09"\n',
    );
    makeJdk(
      "usr/lib/jvm/java-17-openjdk-amd64",
      'JAVA_VERSION="17.0.14"\nIMPLEMENTOR="Debian"\n',
    );
    // sdkman's `current` names a home found under its real name
    symlinkSync(
      "8.0.504-tem",
      path.join(rootfs, "opt", ".sdkman", "candidates", "java", "current"),
    );
    writeFileSync(
      bomJsonFile,
      JSON.stringify({
        metadata: { tools: [] },
        components: [
          {
            "bom-ref": "pkg:deb/debian/openjdk-17-jre@17.0.14",
            name: "openjdk-17-jre",
            purl: "pkg:deb/debian/openjdk-17-jre@17.0.14",
            properties: [
              { name: "aquasecurity:trivy:PkgType", value: "debian" },
              {
                name: "aquasecurity:trivy:InstalledFile",
                value: "/usr/lib/jvm/java-17-openjdk-amd64/bin/java",
              },
              {
                name: "aquasecurity:trivy:InstalledFile",
                value: "/usr/lib/jvm/java-17-openjdk-amd64/release",
              },
            ],
          },
        ],
        dependencies: [],
      }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const result = await getOSPackages(rootfs, {
      Env: ["JAVA_HOME=/opt/java/openjdk"],
    });
    const jdks = result.osPackages.filter(
      (component) => component.name === "java" && component.type === "platform",
    );
    assert.deepStrictEqual(jdks.map((jdk) => jdk.purl).sort(), [
      "pkg:generic/temurin-jdk@1.8.0_504%2Bb09",
      "pkg:generic/temurin-jdk@21.0.5%2B11",
    ]);
    const temurin21 = jdks.find((jdk) => jdk.version === "21.0.5");
    assert.strictEqual(temurin21.cpe, undefined);
    assert.ok(
      temurin21.properties.some(
        (property) =>
          property.name === "cdx:java:home" &&
          property.value === "/opt/java/openjdk",
      ),
    );
    // The package-owned Debian JDK is left to its package
    assert.ok(!jdks.some((jdk) => jdk.version === "17.0.14"));
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
});

it("getOSPackages() leaves an oversized os-release distro out of every package purl", async () => {
  // The distro and distro_name qualifiers come from the scanned image's own
  // os-release and are stamped on every package, so a long VERSION_ID would
  // be multiplied by the package count. A value isCleanDistroQualifier()
  // rejects must leave trivy's own qualifier in place, from which the
  // distro_name of every package comes.
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-"));
  const bomJsonFile = path.join(trivyTempDir, "trivy-bom.json");
  const versionId = `3.${"1".repeat(4000)}`;
  const names = ["p0000", "p0001"];
  const purlOf = (name) => `pkg:apk/alpine/${name}@1?distro=3.20.0`;
  try {
    mkdirSync(path.join(rootfs, "etc"), { recursive: true });
    writeFileSync(
      path.join(rootfs, "etc", "os-release"),
      `ID=alpine\nVERSION_ID=${versionId}\nPRETTY_NAME="Alpine Linux"\n`,
    );
    writeFileSync(
      bomJsonFile,
      JSON.stringify({
        metadata: { tools: [] },
        components: names.map((name) => ({
          "bom-ref": purlOf(name),
          name,
          purl: purlOf(name),
        })),
        dependencies: [],
      }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const result = await getOSPackages(rootfs, { Env: [] });
    const expected = names.map((name) => `${purlOf(name)}&distro_name=3.20`);
    assert.deepStrictEqual(
      result.osPackages.map((pkg) => pkg.purl),
      expected,
    );
    assert.deepStrictEqual(
      result.osPackages.map((pkg) => pkg["bom-ref"]),
      expected,
    );
    const types = Array.from(result.allTypes);
    assert.ok(types.includes("apk"), types.join(","));
    assert.ok(!types.some((t) => t.includes(versionId)), types.join(","));
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
});

it("getOSPackages() creates package-owned file components and services from Trivy properties", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-"));
  const bomJsonFile = path.join(trivyTempDir, "trivy-bom.json");
  const packagePurl = "pkg:apk/alpine/demo@1.0-r0?distro=alpine-3.20";
  const packageRef = decodeURIComponent(packagePurl);
  const collectExecutables = sinon.stub().returns([]);
  const collectSharedLibs = sinon.stub().returns([]);
  try {
    mkdirSync(path.join(rootfs, "usr", "bin"), { recursive: true });
    mkdirSync(path.join(rootfs, "usr", "lib"), { recursive: true });
    mkdirSync(path.join(rootfs, "etc", "init.d"), { recursive: true });
    mkdirSync(path.join(rootfs, "etc"), { recursive: true });
    writeFileSync(path.join(rootfs, "usr", "bin", "demo"), "#!/bin/sh\n", {
      mode: 0o644,
    });
    writeFileSync(path.join(rootfs, "usr", "lib", "libdemo.so.1"), "binary", {
      mode: 0o644,
    });
    writeFileSync(
      path.join(rootfs, "etc", "init.d", "demosvc"),
      [
        "#!/bin/sh",
        "### BEGIN INIT INFO",
        "# Provides: demosvc",
        "# Short-Description: Demo service",
        "### END INIT INFO",
        "/usr/bin/demo start",
        "",
      ].join("\n"),
      { mode: 0o755 },
    );
    writeFileSync(
      path.join(rootfs, "etc", "os-release"),
      "ID=alpine\nVERSION_ID=3.20.0\n",
    );
    writeFileSync(
      bomJsonFile,
      JSON.stringify({
        metadata: { tools: [] },
        components: [
          {
            "bom-ref": packageRef,
            name: "demo",
            purl: packagePurl,
            properties: [
              { name: "aquasecurity:trivy:PkgID", value: "demo@1.0-r0" },
              { name: "aquasecurity:trivy:PkgType", value: "apk" },
              { name: "aquasecurity:trivy:Capability", value: "cmd:demo" },
              {
                name: "aquasecurity:trivy:CapabilityCount",
                value: "1",
              },
              {
                name: "aquasecurity:trivy:InstalledCommand",
                value: "demo",
              },
              {
                name: "aquasecurity:trivy:InstalledCommandCount",
                value: "1",
              },
              {
                name: "aquasecurity:trivy:InstalledCommandPath",
                value: "/usr/bin/demo",
              },
              {
                name: "aquasecurity:trivy:InstalledFileCount",
                value: "3",
              },
              {
                name: "aquasecurity:trivy:InstalledFile",
                value: "/usr/bin/demo",
              },
              {
                name: "aquasecurity:trivy:InstalledFile",
                value: "/usr/lib/libdemo.so.1",
              },
              {
                name: "aquasecurity:trivy:InstalledFile",
                value: "/etc/init.d/demosvc",
              },
              {
                name: "aquasecurity:trivy:PackageVendor",
                value: "Demo Vendor",
              },
            ],
            supplier: { name: "Demo Maintainers <demo@example.test>" },
          },
        ],
        dependencies: [],
      }),
    );
    const originalTrivyCmd = process.env.TRIVY_CMD;
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables,
        collectSharedLibs,
        extractPathEnv: sinon.stub().returns(["/usr/bin"]),
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        multiChecksumFile: sinon.stub().resolves({
          md5: "a".repeat(32),
          sha1: "b".repeat(40),
          sha256: "c".repeat(64),
        }),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon.stub().callsFake((command) => {
          if (command === "ldd") {
            return { status: 1, stdout: "", stderr: "" };
          }
          return { status: 0, stdout: "", stderr: "" };
        }),
      },
    });
    const result = await getOSPackages(rootfs, { Env: ["PATH=/usr/bin"] });
    process.env.TRIVY_CMD = originalTrivyCmd;

    assert.strictEqual(result.osPackages.length, 1);
    assert.strictEqual(result.osPackageFiles.length, 3);
    assert.strictEqual(result.services.length, 1);
    assert.strictEqual(result.services[0].name, "demosvc");
    assert.ok(
      result.osPackages[0].properties.some(
        (prop) => prop.name.endsWith("Capability") && prop.value === "cmd:demo",
      ),
    );
    assert.deepStrictEqual(result.osPackages[0].supplier, {
      name: "Demo Maintainers <demo@example.test>",
    });
    assert.deepStrictEqual(result.osPackages[0].manufacturer, {
      name: "Demo Vendor",
    });
    assert.deepStrictEqual(result.osPackages[0].authors, [
      { name: "Demo Maintainers", email: "demo@example.test" },
    ]);
    assert.ok(
      !(result.osPackages[0].properties || []).some((prop) =>
        prop.name.endsWith("PackageVendor"),
      ),
    );
    assert.ok(
      result.osPackageFiles.some(
        (component) =>
          component.properties.some(
            (prop) =>
              prop.name === "internal:SrcFile" &&
              prop.value === "/usr/bin/demo",
          ) &&
          component.properties.some(
            (prop) =>
              prop.name === "internal:is_executable" && prop.value === "true",
          ),
      ),
    );
    assert.ok(
      result.dependenciesList.some(
        (dependency) =>
          Array.isArray(dependency.provides) && dependency.provides.length >= 3,
      ),
    );
    assert.ok(
      result.dependenciesList.some(
        (dependency) =>
          dependency.ref === result.services[0]["bom-ref"] &&
          Array.isArray(dependency.dependsOn) &&
          dependency.dependsOn.length > 0,
      ),
    );
    sinon.assert.calledWithMatch(
      collectExecutables,
      rootfs,
      ["/usr/bin"],
      ["/etc/init.d/demosvc", "/usr/bin/demo", "/usr/lib/libdemo.so.1"],
    );
    sinon.assert.calledWithMatch(
      collectSharedLibs,
      rootfs,
      sinon.match.array,
      "/etc/ld.so.conf",
      "/etc/ld.so.conf.d/*.conf",
      ["/etc/init.d/demosvc", "/usr/bin/demo", "/usr/lib/libdemo.so.1"],
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
});

it("getOSPackages() emits one service for an init script listed by many packages", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-"));
  const bomJsonFile = path.join(trivyTempDir, "trivy-bom.json");
  const initScript = path.join(rootfs, "etc", "init.d", "demosvc");
  const trackedReadFileSync = sinon.spy(readFileSync);
  try {
    mkdirSync(path.dirname(initScript), { recursive: true });
    writeFileSync(
      initScript,
      `#!/bin/sh\n# Provides: demosvc\n# Short-Description: Demo\n# Required-Start: ${"x".repeat(5000)}\n`,
    );
    const oversizedUnit = path.join(
      rootfs,
      "etc",
      "systemd",
      "system",
      "big.service",
    );
    mkdirSync(path.dirname(oversizedUnit), { recursive: true });
    writeFileSync(
      oversizedUnit,
      `[Unit]\nDescription=Big\n# ${"y".repeat(1024 * 1024)}\n`,
    );
    writeFileSync(
      path.join(rootfs, "etc", "os-release"),
      "ID=alpine\nVERSION_ID=3.20.0\n",
    );
    const components = [];
    for (let i = 0; i < 5; i++) {
      const purl = `pkg:apk/alpine/demo${i}@1.0-r0?distro=alpine-3.20`;
      components.push({
        "bom-ref": decodeURIComponent(purl),
        name: `demo${i}`,
        purl,
        properties: [
          { name: "aquasecurity:trivy:PkgID", value: `demo${i}@1.0-r0` },
          { name: "aquasecurity:trivy:PkgType", value: "apk" },
          {
            name: "aquasecurity:trivy:InstalledFile",
            value: i % 2 ? "etc/init.d/demosvc" : "/etc/init.d/demosvc",
          },
          {
            name: "aquasecurity:trivy:InstalledFile",
            value: "/etc/systemd/system/big.service",
          },
        ],
      });
    }
    writeFileSync(
      bomJsonFile,
      JSON.stringify({ metadata: { tools: [] }, components, dependencies: [] }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      moduleOverrides: {
        "node:fs": { readFileSync: trackedReadFileSync },
      },
      utilsOverrides: {
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        multiChecksumFile: sinon.stub().resolves({
          md5: "a".repeat(32),
          sha1: "b".repeat(40),
          sha256: "c".repeat(64),
        }),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const result = await getOSPackages(rootfs, { Env: [] });
    assert.strictEqual(result.services.length, 1);
    const [service] = result.services;
    assert.strictEqual(service.description, "Demo");
    const ownerRefs = service.properties
      .filter((p) => p.name === "cdx:service:packageRef")
      .map((p) => p.value);
    assert.strictEqual(ownerRefs.length, 5);
    const requiredStart = service.properties.find(
      (p) => p.name === "cdx:service:RequiredStart",
    );
    assert.strictEqual(requiredStart.value.length, 1024);
    const serviceDeps = result.dependenciesList.find(
      (d) => d.ref === service["bom-ref"],
    );
    for (const ownerRef of ownerRefs) {
      assert.ok(serviceDeps.dependsOn.includes(ownerRef));
      assert.ok(
        result.dependenciesList.some(
          (d) => d.ref === ownerRef && d.provides?.includes(service["bom-ref"]),
        ),
      );
    }
    assert.strictEqual(
      trackedReadFileSync
        .getCalls()
        .filter((call) => String(call.args[0]) === initScript).length,
      0,
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
});

it("getOSPackages() labels the Go module hashes that trivy read from an h1 checksum", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-gosum-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-gosum-"));
  const originalTrivyCmd = process.env.TRIVY_CMD;
  const h1 = "5b9aae657fc6fdcb23527b88f1251896c1ecf4cdfc142ef39cbd2520ef83bcc8";
  const component = (purl, alg, content, source) => ({
    "bom-ref": purl,
    type: "library",
    name: purl.slice(purl.indexOf("/") + 1, purl.indexOf("@")),
    version: purl.slice(purl.indexOf("@") + 1),
    ...(content ? { hashes: [{ alg, content }] } : {}),
    purl,
    properties: [
      { name: "aquasecurity:trivy:PkgType", value: "gobinary" },
      ...(source
        ? [{ name: "aquasecurity:trivy:SourcedDigest", value: source }]
        : []),
    ],
  });
  const sha1 = "b".repeat(40);
  const file = "c".repeat(64);
  try {
    mkdirSync(path.join(rootfs, "etc"), { recursive: true });
    writeFileSync(
      path.join(rootfs, "etc", "os-release"),
      "ID=alpine\nVERSION_ID=3.22.3\n",
    );
    writeFileSync(
      path.join(trivyTempDir, "trivy-bom.json"),
      JSON.stringify({
        metadata: { tools: [] },
        components: [
          component(
            "pkg:golang/github.com/burntsushi/toml@v1.5.0",
            "SHA-256",
            h1,
            `go-module-h1:sha256:${h1}`,
          ),
          component("pkg:golang/example.com/nohash@v1.0.0"),
          component("pkg:golang/example.com/nosource@v1.0.0", "SHA-256", file),
          component(
            "pkg:golang/example.com/file@v1.0.0",
            "SHA-256",
            file,
            `file-content:sha256:${file}`,
          ),
          component(
            "pkg:apk/alpine/musl@1.2.5-r10",
            "SHA-1",
            sha1,
            `apk-installed-db:sha1:${sha1}`,
          ),
        ],
        dependencies: [],
      }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const { osPackages } = await getOSPackages(rootfs, { Env: [] });
    assert.strictEqual(osPackages.length, 5);
    const labelled = osPackages.filter((pkg) =>
      pkg.properties.some((prop) => prop.name === "cdx:go:hashSource"),
    );
    assert.deepStrictEqual(
      labelled.map((pkg) => pkg.purl),
      ["pkg:golang/github.com/burntsushi/toml@v1.5.0"],
    );
    assert.deepStrictEqual(labelled[0].hashes, [
      { alg: "SHA-256", content: h1 },
    ]);
    assert.deepStrictEqual(
      labelled[0].properties.filter(
        (prop) => prop.name === "cdx:go:hashSource",
      ),
      [{ name: "cdx:go:hashSource", value: "go-module-h1" }],
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    if (originalTrivyCmd === undefined) {
      delete process.env.TRIVY_CMD;
    } else {
      process.env.TRIVY_CMD = originalTrivyCmd;
    }
  }
});

it("getOSPackages() reports setuid metadata on package-owned file components", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-setuid-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-setuid-"));
  const bomJsonFile = path.join(trivyTempDir, "trivy-bom.json");
  const packagePurl = "pkg:apk/alpine/demo@1.0-r0?distro=alpine-3.20";
  const packageRef = decodeURIComponent(packagePurl);
  const originalTrivyCmd = process.env.TRIVY_CMD;
  try {
    mkdirSync(path.join(rootfs, "usr", "bin"), { recursive: true });
    mkdirSync(path.join(rootfs, "etc"), { recursive: true });
    writeFileSync(path.join(rootfs, "usr", "bin", "demo"), "#!/bin/sh\n", {
      mode: 0o4755,
    });
    if (process.platform !== "win32") {
      chmodSync(path.join(rootfs, "usr", "bin", "demo"), 0o4755);
    }
    writeFileSync(
      path.join(rootfs, "etc", "os-release"),
      "ID=alpine\nVERSION_ID=3.20.0\n",
    );
    writeFileSync(
      bomJsonFile,
      JSON.stringify({
        metadata: { tools: [] },
        components: [
          {
            "bom-ref": packageRef,
            name: "demo",
            purl: packagePurl,
            properties: [
              { name: "aquasecurity:trivy:PkgID", value: "demo@1.0-r0" },
              { name: "aquasecurity:trivy:PkgType", value: "apk" },
              {
                name: "aquasecurity:trivy:InstalledFile",
                value: "/usr/bin/demo",
              },
              {
                name: "aquasecurity:trivy:InstalledCommandPath",
                value: "/usr/bin/demo",
              },
            ],
          },
        ],
        dependencies: [],
      }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables: sinon.stub().returns([]),
        collectSharedLibs: sinon.stub().returns([]),
        extractPathEnv: sinon.stub().returns(["/usr/bin"]),
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        multiChecksumFile: sinon.stub().resolves({
          md5: "a".repeat(32),
          sha1: "b".repeat(40),
          sha256: "c".repeat(64),
        }),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon.stub().callsFake((command) => {
          if (command === "ldd") {
            return { status: 1, stdout: "", stderr: "" };
          }
          return { status: 0, stdout: "", stderr: "" };
        }),
      },
    });
    const result = await getOSPackages(rootfs, { Env: ["PATH=/usr/bin"] });
    process.env.TRIVY_CMD = originalTrivyCmd;

    const fileComponent = result.osPackageFiles.find((component) =>
      component.properties.some(
        (prop) =>
          prop.name === "internal:SrcFile" && prop.value === "/usr/bin/demo",
      ),
    );
    assert.ok(fileComponent);
    if (process.platform === "win32") {
      // POSIX mode facts are not emitted for a Windows host extraction.
      assert.ok(
        !fileComponent.properties.some(
          (prop) => prop.name === "internal:has_setuid",
        ),
      );
    } else {
      assert.ok(
        fileComponent.properties.some(
          (prop) =>
            prop.name === "internal:has_setuid" && prop.value === "true",
        ),
      );
      assert.ok(
        !fileComponent.properties.some(
          (prop) => prop.name === "internal:has_setgid",
        ),
      );
      assert.ok(
        !fileComponent.properties.some(
          (prop) => prop.name === "internal:has_sticky",
        ),
      );
    }
  } finally {
    if (originalTrivyCmd === undefined) {
      delete process.env.TRIVY_CMD;
    } else {
      process.env.TRIVY_CMD = originalTrivyCmd;
    }
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
  }
});

it("getOSPackages() attaches layer capabilities and mode facts to owned and unpackaged files", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-caps-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-caps-"));
  const bomJsonFile = path.join(trivyTempDir, "trivy-bom.json");
  const packagePurl = "pkg:apk/alpine/busybox@1.36.1-r0?distro=alpine-3.20";
  const packageRef = decodeURIComponent(packagePurl);
  const originalTrivyCmd = process.env.TRIVY_CMD;
  const fileCapabilities = new Map([
    [
      "/usr/bin/passwd",
      {
        permitted: ["SYS_ADMIN", "NET_RAW"],
        inheritable: ["NET_RAW"],
        effective: ["SYS_ADMIN", "NET_RAW"],
      },
    ],
    [
      "/usr/bin/loose",
      {
        permitted: ["NET_BIND_SERVICE"],
        inheritable: [],
        effective: ["NET_BIND_SERVICE"],
      },
    ],
  ]);
  try {
    mkdirSync(path.join(rootfs, "usr", "bin"), { recursive: true });
    mkdirSync(path.join(rootfs, "etc"), { recursive: true });
    writeFileSync(path.join(rootfs, "usr", "bin", "passwd"), "#!/bin/sh\n", {
      mode: 0o644,
    });
    writeFileSync(path.join(rootfs, "usr", "bin", "loose"), "#!/bin/sh\n", {
      mode: 0o644,
    });
    if (process.platform !== "win32") {
      chmodSync(path.join(rootfs, "usr", "bin", "passwd"), 0o6755);
      chmodSync(path.join(rootfs, "usr", "bin", "loose"), 0o755);
      symlinkSync("loose", path.join(rootfs, "usr", "bin", "capped-link"));
    } else {
      writeFileSync(path.join(rootfs, "usr", "bin", "capped-link"), "x");
    }
    writeFileSync(
      path.join(rootfs, "etc", "os-release"),
      "ID=alpine\nVERSION_ID=3.20.0\n",
    );
    writeFileSync(
      bomJsonFile,
      JSON.stringify({
        metadata: { tools: [] },
        components: [
          {
            "bom-ref": packageRef,
            name: "busybox",
            purl: packagePurl,
            properties: [
              { name: "aquasecurity:trivy:PkgID", value: "busybox@1.36.1-r0" },
              { name: "aquasecurity:trivy:PkgType", value: "apk" },
              {
                name: "aquasecurity:trivy:InstalledFile",
                value: "/usr/bin/passwd",
              },
              {
                name: "aquasecurity:trivy:InstalledCommandPath",
                value: "/usr/bin/passwd",
              },
            ],
          },
        ],
        dependencies: [],
      }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables: sinon.stub().returns(["/usr/bin/capped-link"]),
        collectSharedLibs: sinon.stub().returns([]),
        extractPathEnv: sinon.stub().returns(["/usr/bin"]),
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        multiChecksumFile: sinon.stub().resolves({
          md5: "a".repeat(32),
          sha1: "b".repeat(40),
          sha256: "c".repeat(64),
        }),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon.stub().callsFake((command) => {
          if (command === "ldd") {
            return { status: 1, stdout: "", stderr: "" };
          }
          return { status: 0, stdout: "", stderr: "" };
        }),
      },
    });
    const propValue = (component, name) =>
      component?.properties?.find((prop) => prop.name === name)?.value;
    const fileModes = new Map([
      ["/usr/bin/passwd", 0o1000],
      ["/usr/bin/loose", 0o4000],
    ]);
    const result = await getOSPackages(
      rootfs,
      { Env: ["PATH=/usr/bin"] },
      { exportData: { fileCapabilities, fileModes } },
    );
    const owned = result.osPackageFiles.find((component) =>
      component.properties.some(
        (prop) =>
          prop.name === "internal:SrcFile" && prop.value === "/usr/bin/passwd",
      ),
    );
    assert.ok(owned);
    assert.strictEqual(
      propValue(owned, "cdx:file:capabilitiesPermitted"),
      "NET_RAW,SYS_ADMIN",
    );
    assert.strictEqual(
      propValue(owned, "cdx:file:capabilitiesInheritable"),
      "NET_RAW",
    );
    assert.strictEqual(
      propValue(owned, "cdx:file:capabilitiesEffective"),
      "NET_RAW,SYS_ADMIN",
    );
    const unpackaged = result.executables.find((component) =>
      component.properties.some(
        (prop) =>
          prop.name === "internal:SrcFile" &&
          prop.value === "/usr/bin/capped-link",
      ),
    );
    assert.ok(unpackaged);
    if (process.platform !== "win32") {
      // The unpackaged entry is a symlink to /usr/bin/loose, so it carries
      // the target file capabilities.
      assert.strictEqual(
        propValue(unpackaged, "cdx:file:capabilitiesPermitted"),
        "NET_BIND_SERVICE",
      );
      assert.strictEqual(
        propValue(unpackaged, "cdx:file:capabilitiesInheritable"),
        undefined,
      );
      assert.strictEqual(
        propValue(unpackaged, "cdx:file:capabilitiesEffective"),
        "NET_BIND_SERVICE",
      );
    } else {
      // On Windows the fixture writes capped-link as a regular file (see
      // above), so there is no link target to resolve capabilities from.
      assert.strictEqual(
        propValue(unpackaged, "cdx:file:capabilitiesPermitted"),
        undefined,
      );
    }
    if (process.platform !== "win32") {
      assert.strictEqual(propValue(owned, "internal:has_setuid"), "true");
      assert.strictEqual(propValue(owned, "internal:has_setgid"), "true");
      // The sticky bit comes only from the scanned layer modes, and the
      // unpackaged link target carries no setuid bit in its file mode.
      assert.strictEqual(propValue(owned, "internal:has_sticky"), "true");
      assert.strictEqual(propValue(unpackaged, "internal:has_setuid"), "true");
    }
    const windowsResult = await getOSPackages(
      rootfs,
      { Env: ["PATH=/usr/bin"] },
      {
        exportData: {
          fileCapabilities,
          fileModes,
          inspectData: { Os: "windows" },
        },
      },
    );
    for (const component of [
      ...windowsResult.osPackageFiles,
      ...windowsResult.executables,
    ]) {
      assert.ok(
        !component.properties.some((prop) =>
          [
            "cdx:file:capabilitiesPermitted",
            "cdx:file:capabilitiesInheritable",
            "cdx:file:capabilitiesEffective",
            "internal:has_setuid",
            "internal:has_setgid",
            "internal:has_sticky",
          ].includes(prop.name),
        ),
      );
    }
    // Empty maps are what an image with an unreadable layer exports, and
    // they attach no capability properties.
    const suppressedResult = await getOSPackages(
      rootfs,
      { Env: ["PATH=/usr/bin"] },
      { exportData: { fileCapabilities: new Map(), fileModes: new Map() } },
    );
    for (const component of [
      ...suppressedResult.osPackageFiles,
      ...suppressedResult.executables,
    ]) {
      assert.ok(
        !component.properties.some((prop) =>
          [
            "cdx:file:capabilitiesPermitted",
            "cdx:file:capabilitiesInheritable",
            "cdx:file:capabilitiesEffective",
          ].includes(prop.name),
        ),
      );
    }
  } finally {
    if (originalTrivyCmd === undefined) {
      delete process.env.TRIVY_CMD;
    } else {
      process.env.TRIVY_CMD = originalTrivyCmd;
    }
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
  }
});

it("getOSPackages() classifies package-owned files in time linear in the path length", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-longpath-"));
  const trivyTempDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-trivy-longpath-"),
  );
  const bomJsonFile = path.join(trivyTempDir, "trivy-bom.json");
  const packagePurl = "pkg:apk/alpine/demo@1.0-r0?distro=alpine-3.20";
  const packageRef = decodeURIComponent(packagePurl);
  const originalTrivyCmd = process.env.TRIVY_CMD;
  const shortPaths = [
    "/usr/lib/libdemo.so.1",
    "/usr/lib/libdemo.a",
    "/usr/lib/demo.so.d/notes",
    "/etc/systemd/system/demo.service",
    "/etc/systemd/system/demo.service.d/override.conf",
  ];
  // A package database names its files freely. The long directory names below
  // are cancelled by the ".." that follows them before the file is opened, so
  // both paths resolve to the existing opt/blob.
  const longPaths = [
    `opt/${".so".repeat(100000)}0\\..\\blob`,
    `opt/${"lib\\systemd\\system\\..\\..\\..\\".repeat(25000)}blob`,
  ];
  const installedFiles = [...shortPaths, ...longPaths];
  try {
    for (const filePath of [...shortPaths, "/opt/blob"]) {
      mkdirSync(path.join(rootfs, path.dirname(filePath)), { recursive: true });
      writeFileSync(path.join(rootfs, filePath), "[Unit]\n", { mode: 0o644 });
    }
    writeFileSync(
      path.join(rootfs, "etc", "os-release"),
      "ID=alpine\nVERSION_ID=3.20.0\n",
    );
    writeFileSync(
      bomJsonFile,
      JSON.stringify({
        metadata: { tools: [] },
        components: [
          {
            "bom-ref": packageRef,
            name: "demo",
            purl: packagePurl,
            properties: [
              { name: "aquasecurity:trivy:PkgID", value: "demo@1.0-r0" },
              { name: "aquasecurity:trivy:PkgType", value: "apk" },
              ...installedFiles.map((value) => ({
                name: "aquasecurity:trivy:InstalledFile",
                value,
              })),
            ],
          },
        ],
        dependencies: [],
      }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables: sinon.stub().returns([]),
        collectSharedLibs: sinon.stub().returns([]),
        extractPathEnv: sinon.stub().returns(["/usr/bin"]),
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        multiChecksumFile: sinon.stub().resolves({
          md5: "a".repeat(32),
          sha1: "b".repeat(40),
          sha256: "c".repeat(64),
        }),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon.stub().callsFake((command) => {
          if (command === "ldd") {
            return { status: 1, stdout: "", stderr: "" };
          }
          return { status: 0, stdout: "", stderr: "" };
        }),
      },
    });
    const result = await getOSPackages(rootfs, { Env: ["PATH=/usr/bin"] });

    const srcFilesWith = (propertyName) =>
      result.osPackageFiles
        .filter((component) =>
          component.properties.some((prop) => prop.name === propertyName),
        )
        .map(
          (component) =>
            component.properties.find(
              (prop) => prop.name === "internal:SrcFile",
            )?.value,
        )
        .sort();
    assert.strictEqual(result.osPackageFiles.length, installedFiles.length);
    assert.deepStrictEqual(srcFilesWith("internal:is_shared_library"), [
      "/usr/lib/libdemo.a",
      "/usr/lib/libdemo.so.1",
    ]);
    assert.deepStrictEqual(
      result.services.map((service) => service.name),
      ["demo"],
    );
  } finally {
    if (originalTrivyCmd === undefined) {
      delete process.env.TRIVY_CMD;
    } else {
      process.env.TRIVY_CMD = originalTrivyCmd;
    }
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
  }
});

it("getOSPackages() preserves conflicting native origin fields and retains fallback trust properties", async () => {
  const rootfs = mkdtempSync(
    path.join(tmpdir(), "cdxgen-rootfs-native-conflict-"),
  );
  const trivyTempDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-trivy-native-conflict-"),
  );
  const bomJsonFile = path.join(trivyTempDir, "trivy-bom.json");
  const packagePurl = "pkg:apk/alpine/demo@1.0-r0?distro=alpine-3.20";
  const packageRef = decodeURIComponent(packagePurl);
  try {
    mkdirSync(path.join(rootfs, "etc"), { recursive: true });
    writeFileSync(
      path.join(rootfs, "etc", "os-release"),
      "ID=alpine\nVERSION_ID=3.20.0\n",
      { encoding: "utf-8" },
    );
    writeFileSync(
      bomJsonFile,
      JSON.stringify({
        metadata: { tools: [] },
        components: [
          {
            "bom-ref": packageRef,
            name: "demo",
            purl: packagePurl,
            supplier: { name: "Existing Supplier" },
            manufacturer: { name: "Existing Manufacturer" },
            authors: [
              { name: "Existing Author", email: "author@example.test" },
            ],
            properties: [
              { name: "aquasecurity:trivy:PkgID", value: "demo@1.0-r0" },
              { name: "aquasecurity:trivy:PkgType", value: "apk" },
              {
                name: "aquasecurity:trivy:PackageMaintainer",
                value: "Demo Maintainers <demo@example.test>",
              },
              {
                name: "aquasecurity:trivy:PackageVendor",
                value: "Demo Vendor",
              },
            ],
          },
        ],
        dependencies: [],
      }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        extractPathEnv: sinon.stub().returns([]),
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon.stub().callsFake((command) => {
          if (command === "ldd") {
            return { status: 1, stdout: "", stderr: "" };
          }
          return { status: 0, stdout: "", stderr: "" };
        }),
      },
    });

    const result = await getOSPackages(rootfs, {});
    assert.strictEqual(result.osPackages.length, 1);
    assert.deepStrictEqual(result.osPackages[0].supplier, {
      name: "Existing Supplier",
    });
    assert.deepStrictEqual(result.osPackages[0].manufacturer, {
      name: "Existing Manufacturer",
    });
    assert.deepStrictEqual(result.osPackages[0].authors, [
      { name: "Existing Author", email: "author@example.test" },
    ]);
    assert.ok(
      (result.osPackages[0].properties || []).some(
        (prop) =>
          prop.name.endsWith("PackageMaintainer") &&
          prop.value === "Demo Maintainers <demo@example.test>",
      ),
    );
    assert.ok(
      (result.osPackages[0].properties || []).some(
        (prop) =>
          prop.name.endsWith("PackageVendor") && prop.value === "Demo Vendor",
      ),
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
});

it("getOSPackages() keeps the vendor and release channel of apk-tools 3.x packages", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-alpaquita-"));
  const trivyTempDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-trivy-alpaquita-"),
  );
  const bomJsonFile = path.join(trivyTempDir, "trivy-bom.json");
  // Recorded trivy-cdxgen output for an Alpaquita Linux rootfs, whose apk-tools
  // 3.x database lives at var/lib/apk/db/installed.
  const trivyBom = JSON.parse(
    readFileSync(testDataPath("bom-alpaquita-trivy.json"), "utf-8"),
  );
  const packagePurl =
    "pkg:apk/alpaquita/apk-tools@3.0.7-r1?arch=aarch64&distro=alpaquita-stream";
  try {
    mkdirSync(path.join(rootfs, "etc"), { recursive: true });
    mkdirSync(path.join(rootfs, "var", "lib", "apk", "db"), {
      recursive: true,
    });
    writeFileSync(
      path.join(rootfs, "etc", "os-release"),
      "ID=alpaquita\nID_LIKE=alpine\nVERSION_ID=stream\n",
      { encoding: "utf-8" },
    );
    writeFileSync(path.join(rootfs, "etc", "alpaquita-release"), "stream\n");
    writeFileSync(
      path.join(rootfs, "var", "lib", "apk", "db", "installed"),
      readFileSync(testDataPath("alpaquita-installed"), "utf-8"),
    );
    writeFileSync(bomJsonFile, JSON.stringify(trivyBom));
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        extractPathEnv: sinon.stub().returns([]),
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });

    const result = await getOSPackages(rootfs, {});
    const apkTools = result.osPackages.find((pkg) => pkg.name === "apk-tools");
    assert.strictEqual(apkTools.purl, packagePurl);
    assert.strictEqual(apkTools.group, "alpaquita");
    assert.ok(Array.from(result.allTypes).includes("apk"));
    // Every apk-tools 3.x package keeps the alpaquita vendor and the release
    // channel it was installed from — stream is rolling while 23 and 25 are
    // LTS, each with its own apk repository and package versions. Alpaquita has
    // no VERSION_CODENAME, so no distro_name is stamped, and the musl/glibc
    // variant travels as a property rather than in the channel qualifier.
    for (const pkg of result.osPackages.filter((pkg) =>
      pkg.purl?.startsWith("pkg:apk/"),
    )) {
      assert.ok(pkg.purl.startsWith("pkg:apk/alpaquita/"));
      assert.ok(pkg.purl.includes("distro=alpaquita-stream"));
      assert.ok(!pkg.purl.includes("distro_name"));
      const qualifiers = Purl.parse(pkg.purl).qualifiers || {};
      assert.strictEqual(qualifiers.distro, "alpaquita-stream");
      assert.deepStrictEqual(Object.keys(qualifiers).sort(), [
        "arch",
        "distro",
      ]);
    }
    assert.ok(
      apkTools.properties.some(
        (prop) => prop.name.endsWith("PackageLibc") && prop.value === "musl",
      ),
    );
    // The dependency edges trivy derived from the apk provides graph survive.
    const apkToolsDeps = result.dependenciesList.find(
      (dep) => dep.ref === packagePurl,
    );
    assert.deepStrictEqual(apkToolsDeps.dependsOn, [
      "pkg:apk/alpaquita/libapk@3.0.7-r1?arch=aarch64&distro=alpaquita-stream",
      "pkg:apk/alpaquita/musl-perf@1.2.6-r2?arch=aarch64&distro=alpaquita-stream",
    ]);
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
});

it("getOSPackages() inventories rootfs repository sources and trusted keys without Trivy package data", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-repos-"));
  const pluginsDir = mkdtempSync(path.join(tmpdir(), "cdxgen-plugins-rootfs-"));
  const previousPluginsDir = process.env.CDXGEN_PLUGINS_DIR;
  const previousTrustInspectorCmd = process.env.TRUSTINSPECTOR_CMD;
  try {
    mkdirSync(path.join(rootfs, "etc", "apt", "sources.list.d"), {
      recursive: true,
    });
    mkdirSync(path.join(rootfs, "usr", "share", "keyrings"), {
      recursive: true,
    });
    mkdirSync(path.join(rootfs, "etc", "yum.repos.d"), { recursive: true });
    mkdirSync(path.join(rootfs, "etc", "pki", "rpm-gpg"), {
      recursive: true,
    });
    writeFileSync(
      path.join(rootfs, "etc", "apt", "sources.list.d", "ondrej-php.list"),
      "deb [signed-by=/usr/share/keyrings/ondrej-php.gpg] https://ppa.launchpadcontent.net/ondrej/php/ubuntu noble main\n",
    );
    writeFileSync(
      path.join(rootfs, "usr", "share", "keyrings", "ondrej-php.gpg"),
      "fake-apt-key",
    );
    writeFileSync(
      path.join(rootfs, "etc", "yum.repos.d", "custom.repo"),
      [
        "[custom]",
        "name=Custom Repo",
        "baseurl=https://packages.example.test/rpm/$basearch",
        "enabled=1",
        "gpgcheck=1",
        "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-test",
        "",
      ].join("\n"),
    );
    writeFileSync(
      path.join(rootfs, "etc", "pki", "rpm-gpg", "RPM-GPG-KEY-test"),
      "fake-rpm-key",
    );
    writeFileSync(
      path.join(pluginsDir, "plugins-manifest.json"),
      JSON.stringify({
        plugins: [
          {
            name: "trustinspector",
            component: {
              type: "application",
              name: "trustinspector",
              version: "2.1.0",
              purl: "pkg:generic/github.com/cdxgen/cdxgen-plugins-bin/trustinspector-cdxgen@2.1.0",
              "bom-ref":
                "pkg:generic/github.com/cdxgen/cdxgen-plugins-bin/trustinspector-cdxgen@2.1.0",
            },
          },
        ],
      }),
    );
    process.env.CDXGEN_PLUGINS_DIR = pluginsDir;
    process.env.TRUSTINSPECTOR_CMD = "/tmp/trustinspector";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables: sinon.stub().returns([]),
        collectSharedLibs: sinon.stub().returns([]),
        extractPathEnv: sinon.stub().returns([]),
        multiChecksumFile: sinon
          .stub()
          .callsFake(async (_algorithms, filePath) => ({
            sha1: filePath.includes("ondrej") ? "1".repeat(40) : "2".repeat(40),
            sha256: filePath.includes("ondrej")
              ? "a".repeat(64)
              : "b".repeat(64),
          })),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeSpawnSync: sinon.stub().callsFake((command, args) => {
          if (command === "ldd") {
            return { status: 1, stdout: "", stderr: "" };
          }
          if (command === "/tmp/trustinspector" && args[0] === "rootfs") {
            return {
              status: 0,
              stdout: JSON.stringify({
                materials: [
                  {
                    kind: "public-key",
                    path: "/usr/share/keyrings/ondrej-php.gpg",
                    name: "ondrej-php.gpg",
                    trustDomain: "apt",
                    sourceType: "repository-keyring",
                    fileExtension: "gpg",
                    sha1: "1".repeat(40),
                    sha256: "a".repeat(64),
                    keyId: "ABCDEF1234567890",
                    algorithm: "RSA",
                    keyStrength: 4096,
                    fingerprint: "F".repeat(40),
                    userIds: ["Ondrej Surý <ondrej@example.test>"],
                    properties: [
                      {
                        name: "cdx:crypto:sourceType",
                        value: "repository-keyring",
                      },
                    ],
                  },
                  {
                    kind: "certificate",
                    path: "/etc/ssl/certs/demo-root.crt",
                    name: "demo-root",
                    trustDomain: "ca-store",
                    sourceType: "ca-store",
                    fileExtension: "crt",
                    sha1: "3".repeat(40),
                    sha256: "c".repeat(64),
                    algorithm: "RSA",
                    keyStrength: 2048,
                    createdAt: "2024-01-01T00:00:00Z",
                    expiresAt: "2034-01-01T00:00:00Z",
                    fingerprint: "D".repeat(64),
                    subject: "CN=demo-root,O=Example Org",
                    issuer: "CN=demo-root,O=Example Org",
                    serial: "42",
                    format: "X.509",
                    properties: [{ name: "cdx:crypto:isCA", value: "true" }],
                  },
                ],
              }),
              stderr: "",
            };
          }
          return { status: 0, stdout: "", stderr: "" };
        }),
      },
    });
    const result = await getOSPackages(rootfs, { Env: [] });

    const cryptoComponents = result.osPackages.filter(
      (component) => component.type === "cryptographic-asset",
    );
    const ppaComponent = result.osPackages.find(
      (component) =>
        component.type === "data" &&
        component.properties?.some(
          (property) =>
            property.name === "cdx:os:repo:type" &&
            property.value === "ppa-source",
        ),
    );
    const yumComponent = result.osPackages.find(
      (component) =>
        component.type === "data" &&
        component.properties?.some(
          (property) =>
            property.name === "cdx:os:repo:type" &&
            property.value === "yum-source",
        ),
    );
    const ppaKeyRef = cryptoComponents.find((component) =>
      component.properties?.some(
        (property) =>
          property.name === "internal:SrcFile" &&
          property.value === "/usr/share/keyrings/ondrej-php.gpg",
      ),
    )?.["bom-ref"];
    const yumKeyRef = cryptoComponents.find((component) =>
      component.properties?.some(
        (property) =>
          property.name === "internal:SrcFile" &&
          property.value === "/etc/pki/rpm-gpg/RPM-GPG-KEY-test",
      ),
    )?.["bom-ref"];

    assert.strictEqual(cryptoComponents.length, 3);
    // A keyring nothing can parse still says where it was found.
    assert.deepStrictEqual(
      cryptoComponents.find((component) => component["bom-ref"] === ppaKeyRef)
        ?.evidence?.occurrences,
      [{ location: "/usr/share/keyrings/ondrej-php.gpg" }],
    );
    assert.ok(
      cryptoComponents.some(
        (component) =>
          component.cryptoProperties?.assetType === "related-crypto-material" &&
          component.cryptoProperties?.relatedCryptoMaterialProperties?.type ===
            "public-key",
      ),
    );
    assert.ok(
      cryptoComponents.some(
        (component) =>
          component.cryptoProperties?.assetType === "certificate" &&
          component.properties?.some(
            (property) =>
              property.name === "cdx:crypto:trustDomain" &&
              property.value === "ca-store",
          ),
      ),
    );
    assert.ok(
      cryptoComponents.some((component) =>
        component.properties?.some(
          (property) =>
            property.name === "cdx:crypto:keyId" &&
            property.value === "ABCDEF1234567890",
        ),
      ),
    );
    assert.ok(ppaComponent);
    assert.ok(yumComponent);
    assert.ok(ppaKeyRef);
    assert.ok(yumKeyRef);
    assert.ok(
      result.dependenciesList.some(
        (dependency) =>
          dependency.ref === ppaComponent["bom-ref"] &&
          Array.isArray(dependency.dependsOn) &&
          dependency.dependsOn.includes(ppaKeyRef),
      ),
    );
    assert.ok(
      result.dependenciesList.some(
        (dependency) =>
          dependency.ref === yumComponent["bom-ref"] &&
          Array.isArray(dependency.dependsOn) &&
          dependency.dependsOn.includes(yumKeyRef),
      ),
    );
  } finally {
    if (previousPluginsDir === undefined) {
      delete process.env.CDXGEN_PLUGINS_DIR;
    } else {
      process.env.CDXGEN_PLUGINS_DIR = previousPluginsDir;
    }
    if (previousTrustInspectorCmd === undefined) {
      delete process.env.TRUSTINSPECTOR_CMD;
    } else {
      process.env.TRUSTINSPECTOR_CMD = previousTrustInspectorCmd;
    }
    rmSync(pluginsDir, { recursive: true, force: true });
    rmSync(rootfs, { recursive: true, force: true });
  }
});

it("getOSPackages() merges the keys of one large keyring", async () => {
  // trustinspector reports one material per key of a keyring file, and every
  // key adds its own properties to the keyring's component.
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-keyring-"));
  const pluginsDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-plugins-keyring-"),
  );
  const previousPluginsDir = process.env.CDXGEN_PLUGINS_DIR;
  const previousTrustInspectorCmd = process.env.TRUSTINSPECTOR_CMD;
  const keyCount = 8000;
  try {
    mkdirSync(path.join(rootfs, "etc", "apt", "sources.list.d"), {
      recursive: true,
    });
    mkdirSync(path.join(rootfs, "usr", "share", "keyrings"), {
      recursive: true,
    });
    writeFileSync(
      path.join(rootfs, "etc", "apt", "sources.list.d", "big.list"),
      "deb [signed-by=/usr/share/keyrings/big.gpg] https://deb.example.test/ stable main\n",
    );
    writeFileSync(
      path.join(rootfs, "usr", "share", "keyrings", "big.gpg"),
      "fake-apt-keyring",
    );
    process.env.CDXGEN_PLUGINS_DIR = pluginsDir;
    process.env.TRUSTINSPECTOR_CMD = "/tmp/trustinspector";
    const materials = [];
    for (let i = 0; i < keyCount; i++) {
      const id = i.toString(16).toUpperCase().padStart(16, "0");
      materials.push({
        kind: "public-key",
        path: "/usr/share/keyrings/big.gpg",
        name: "big.gpg",
        trustDomain: "apt",
        sourceType: "repository-keyring",
        keyId: id,
        algorithm: "EdDSA",
        fingerprint: id.padStart(40, "F"),
        userIds: [`key ${i}`],
      });
    }
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables: sinon.stub().returns([]),
        collectSharedLibs: sinon.stub().returns([]),
        extractPathEnv: sinon.stub().returns([]),
        multiChecksumFile: sinon.stub().resolves({
          sha1: "1".repeat(40),
          sha256: "a".repeat(64),
        }),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeSpawnSync: sinon.stub().callsFake((command, args) => {
          if (command === "/tmp/trustinspector" && args[0] === "rootfs") {
            return {
              status: 0,
              stdout: JSON.stringify({ materials }),
              stderr: "",
            };
          }
          return { status: 1, stdout: "", stderr: "" };
        }),
      },
    });
    const result = await getOSPackages(rootfs, { Env: [] });
    const keyring = result.osPackages.find((component) =>
      component.properties?.some(
        (property) =>
          property.name === "internal:SrcFile" &&
          property.value === "/usr/share/keyrings/big.gpg",
      ),
    );
    assert.ok(keyring, "the keyring has a component");
    const keyIds = keyring.properties.filter(
      (property) => property.name === "cdx:crypto:keyId",
    );
    assert.strictEqual(keyIds.length, keyCount);
    const keys = keyring.properties.map((p) => `${p.name}=${p.value}`);
    assert.strictEqual(new Set(keys).size, keys.length, "no duplicates");
  } finally {
    if (previousPluginsDir === undefined) {
      delete process.env.CDXGEN_PLUGINS_DIR;
    } else {
      process.env.CDXGEN_PLUGINS_DIR = previousPluginsDir;
    }
    if (previousTrustInspectorCmd === undefined) {
      delete process.env.TRUSTINSPECTOR_CMD;
    } else {
      process.env.TRUSTINSPECTOR_CMD = previousTrustInspectorCmd;
    }
    rmSync(pluginsDir, { recursive: true, force: true });
    rmSync(rootfs, { recursive: true, force: true });
  }
});

it("dedupeServices() merges services that share a bom-ref", async () => {
  const { dedupeServices } = await loadBinaryModule();
  const service = (i) => ({
    "bom-ref": "urn:service:sysvinit:pkg:apk-alpine-a-b-1:svc",
    name: "svc",
    properties: [
      { name: "internal:SrcFile", value: "/etc/init.d/svc" },
      { name: "cdx:service:packageRef", value: `pkg:apk/alpine/a${i}b@1` },
      { name: "cdx:service:packageName", value: `a${i}b` },
    ],
  });
  const merged = dedupeServices([service(0), service(1), service(0)]);
  assert.strictEqual(merged.length, 1);
  assert.deepStrictEqual(merged[0].properties, [
    { name: "internal:SrcFile", value: "/etc/init.d/svc" },
    { name: "cdx:service:packageRef", value: "pkg:apk/alpine/a0b@1" },
    { name: "cdx:service:packageName", value: "a0b" },
    { name: "cdx:service:packageRef", value: "pkg:apk/alpine/a1b@1" },
    { name: "cdx:service:packageName", value: "a1b" },
  ]);
  // Package names that sanitize to one token give every service one bom-ref,
  // so the number of duplicates is up to the scanned image.
  const many = [];
  for (let i = 0; i < 20000; i++) {
    many.push(service(i));
  }
  const [one] = dedupeServices(many);
  assert.strictEqual(one.properties.length, 1 + 2 * 20000);
});

it("enrichOSComponentsWithTrustData() merges path inspections and host findings", async () => {
  if (!["darwin", "win32"].includes(process.platform)) {
    return;
  }
  const pluginsDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-plugins-hosttrust-"),
  );
  const previousPluginsDir = process.env.CDXGEN_PLUGINS_DIR;
  const previousTrustInspectorCmd = process.env.TRUSTINSPECTOR_CMD;
  const inspectedPath =
    process.platform === "win32"
      ? "C:\\Demo\\demo.exe"
      : "/Applications/Demo.app";
  const expectedProperty =
    process.platform === "win32"
      ? { name: "cdx:windows:authenticode:status", value: "Valid" }
      : { name: "cdx:darwin:codesign:teamIdentifier", value: "ABCDE12345" };
  const hostFinding =
    process.platform === "win32"
      ? {
          kind: "windows-wdac-status",
          name: "wdac-active-policies",
          version: "1",
          description: "active policies",
          properties: [
            {
              name: "cdx:windows:wdac:activePolicyCount",
              value: "1",
            },
          ],
        }
      : {
          kind: "darwin-gatekeeper-status",
          name: "gatekeeper-system-policy",
          version: "enabled",
          description: "assessments enabled",
          properties: [
            {
              name: "cdx:darwin:gatekeeper:status",
              value: "enabled",
            },
          ],
        };
  try {
    writeFileSync(
      path.join(pluginsDir, "plugins-manifest.json"),
      JSON.stringify({
        plugins: [
          {
            name: "trustinspector",
            component: {
              type: "application",
              name: "trustinspector",
              version: "2.1.0",
              purl: "pkg:generic/github.com/cdxgen/cdxgen-plugins-bin/trustinspector-cdxgen@2.1.0",
              "bom-ref":
                "pkg:generic/github.com/cdxgen/cdxgen-plugins-bin/trustinspector-cdxgen@2.1.0",
            },
          },
        ],
      }),
    );
    process.env.CDXGEN_PLUGINS_DIR = pluginsDir;
    process.env.TRUSTINSPECTOR_CMD = "/tmp/trustinspector";
    const { enrichOSComponentsWithTrustData } = await loadBinaryModule({
      utilsOverrides: {
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeSpawnSync: sinon.stub().callsFake((command, args) => {
          if (command === "ldd") {
            return { status: 1, stdout: "", stderr: "" };
          }
          if (command === "/tmp/trustinspector" && args[0] === "paths") {
            return {
              status: 0,
              stdout: JSON.stringify({
                inspections: [
                  {
                    path: inspectedPath,
                    properties: [expectedProperty],
                  },
                ],
              }),
              stderr: "",
            };
          }
          if (command === "/tmp/trustinspector" && args[0] === "host") {
            return {
              status: 0,
              stdout: JSON.stringify({ hostFindings: [hostFinding] }),
              stderr: "",
            };
          }
          return { status: 0, stdout: "", stderr: "" };
        }),
      },
    });
    const result = enrichOSComponentsWithTrustData([
      {
        type: "application",
        name: "Demo",
        "bom-ref": "app-demo",
        properties: [{ name: "path", value: inspectedPath }],
      },
    ]);
    assert.ok(
      result.components[0].properties.some(
        (property) =>
          property.name === expectedProperty.name &&
          property.value === expectedProperty.value,
      ),
    );
    assert.ok(
      result.components.some(
        (component) =>
          component.type === "data" && component.name === hostFinding.name,
      ),
    );
    assert.strictEqual(result.tools.length, 1);
    assert.strictEqual(result.tools[0].name, "trustinspector");
  } finally {
    if (previousPluginsDir === undefined) {
      delete process.env.CDXGEN_PLUGINS_DIR;
    } else {
      process.env.CDXGEN_PLUGINS_DIR = previousPluginsDir;
    }
    if (previousTrustInspectorCmd === undefined) {
      delete process.env.TRUSTINSPECTOR_CMD;
    } else {
      process.env.TRUSTINSPECTOR_CMD = previousTrustInspectorCmd;
    }
    rmSync(pluginsDir, { recursive: true, force: true });
  }
});

it("enrichOSComponentsWithTrustData() skips macOS plist paths for notarization checks", async () => {
  if (process.platform !== "darwin") {
    return;
  }
  const pluginsDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-plugins-hosttrust-plist-"),
  );
  const previousPluginsDir = process.env.CDXGEN_PLUGINS_DIR;
  const previousTrustInspectorCmd = process.env.TRUSTINSPECTOR_CMD;
  const safeSpawnSync = sinon.stub().callsFake((command, args) => {
    if (command === "ldd") {
      return { status: 1, stdout: "", stderr: "" };
    }
    if (command === "/tmp/trustinspector" && args[0] === "paths") {
      assert.deepStrictEqual(args, [
        "paths",
        "/Library/PrivilegedHelperTools/demo-helper",
      ]);
      return {
        status: 0,
        stdout: JSON.stringify({
          inspections: [
            {
              path: "/Library/PrivilegedHelperTools/demo-helper",
              properties: [
                {
                  name: "cdx:darwin:notarization:assessment",
                  value: "accepted",
                },
              ],
            },
          ],
        }),
        stderr: "",
      };
    }
    if (command === "/tmp/trustinspector" && args[0] === "host") {
      return {
        status: 0,
        stdout: JSON.stringify({ hostFindings: [] }),
        stderr: "",
      };
    }
    return { status: 0, stdout: "", stderr: "" };
  });
  try {
    writeFileSync(
      path.join(pluginsDir, "plugins-manifest.json"),
      JSON.stringify({
        plugins: [
          {
            name: "trustinspector",
            component: {
              type: "application",
              name: "trustinspector",
              version: "2.1.1",
              purl: "pkg:generic/github.com/cdxgen/cdxgen-plugins-bin/trustinspector-cdxgen@2.1.1",
              "bom-ref":
                "pkg:generic/github.com/cdxgen/cdxgen-plugins-bin/trustinspector-cdxgen@2.1.1",
            },
          },
        ],
      }),
    );
    process.env.CDXGEN_PLUGINS_DIR = pluginsDir;
    process.env.TRUSTINSPECTOR_CMD = "/tmp/trustinspector";
    const { enrichOSComponentsWithTrustData } = await loadBinaryModule({
      utilsOverrides: {
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeSpawnSync,
      },
    });
    const result = enrichOSComponentsWithTrustData([
      {
        type: "application",
        name: "demo-helper",
        "bom-ref":
          "pkg:swid/demo-helper#/Library/LaunchDaemons/org.nixos.nix-daemon.plist",
        properties: [
          {
            name: "path",
            value: "/Library/LaunchDaemons/org.nixos.nix-daemon.plist",
          },
          {
            name: "program",
            value: "/Library/PrivilegedHelperTools/demo-helper",
          },
        ],
      },
    ]);
    assert.ok(
      result.components[0].properties.some(
        (property) =>
          property.name === "cdx:darwin:notarization:assessment" &&
          property.value === "accepted",
      ),
    );
    const trustInspectorPathCalls = safeSpawnSync
      .getCalls()
      .filter(
        (call) =>
          call.args[0] === "/tmp/trustinspector" &&
          call.args[1]?.[0] === "paths",
      );
    assert.strictEqual(trustInspectorPathCalls.length, 1);
  } finally {
    if (previousPluginsDir === undefined) {
      delete process.env.CDXGEN_PLUGINS_DIR;
    } else {
      process.env.CDXGEN_PLUGINS_DIR = previousPluginsDir;
    }
    if (previousTrustInspectorCmd === undefined) {
      delete process.env.TRUSTINSPECTOR_CMD;
    } else {
      process.env.TRUSTINSPECTOR_CMD = previousTrustInspectorCmd;
    }
    rmSync(pluginsDir, { recursive: true, force: true });
  }
});

it("enrichOSComponentsWithTrustData() skips generic macOS app inventory paths", async () => {
  if (process.platform !== "darwin") {
    return;
  }
  const pluginsDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-plugins-hosttrust-apps-"),
  );
  const previousPluginsDir = process.env.CDXGEN_PLUGINS_DIR;
  const previousTrustInspectorCmd = process.env.TRUSTINSPECTOR_CMD;
  const safeSpawnSync = sinon.stub().callsFake((command, args) => {
    if (command === "ldd") {
      return { status: 1, stdout: "", stderr: "" };
    }
    if (command === "/tmp/trustinspector" && args[0] === "paths") {
      assert.deepStrictEqual(args, ["paths", "/Applications/Live.app"]);
      return {
        status: 0,
        stdout: JSON.stringify({
          inspections: [
            {
              path: "/Applications/Live.app",
              properties: [
                {
                  name: "cdx:darwin:notarization:assessment",
                  value: "accepted",
                },
              ],
            },
          ],
        }),
        stderr: "",
      };
    }
    if (command === "/tmp/trustinspector" && args[0] === "host") {
      return {
        status: 0,
        stdout: JSON.stringify({ hostFindings: [] }),
        stderr: "",
      };
    }
    return { status: 0, stdout: "", stderr: "" };
  });
  try {
    writeFileSync(
      path.join(pluginsDir, "plugins-manifest.json"),
      JSON.stringify({
        plugins: [
          {
            name: "trustinspector",
            component: {
              type: "application",
              name: "trustinspector",
              version: "2.1.1",
              purl: "pkg:generic/github.com/cdxgen/cdxgen-plugins-bin/trustinspector-cdxgen@2.1.1",
              "bom-ref":
                "pkg:generic/github.com/cdxgen/cdxgen-plugins-bin/trustinspector-cdxgen@2.1.1",
            },
          },
        ],
      }),
    );
    process.env.CDXGEN_PLUGINS_DIR = pluginsDir;
    process.env.TRUSTINSPECTOR_CMD = "/tmp/trustinspector";
    const { enrichOSComponentsWithTrustData } = await loadBinaryModule({
      utilsOverrides: {
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeSpawnSync,
      },
    });
    const result = enrichOSComponentsWithTrustData([
      {
        type: "application",
        name: "Installed",
        "bom-ref": "app-installed",
        properties: [
          { name: "cdx:osquery:category", value: "apps" },
          { name: "bundle_path", value: "/Applications/Installed.app" },
        ],
      },
      {
        type: "application",
        name: "Live",
        "bom-ref": "app-live",
        properties: [
          { name: "cdx:osquery:category", value: "running_apps" },
          { name: "bundle_path", value: "/Applications/Live.app" },
        ],
      },
      {
        type: "application",
        name: "Finder",
        "bom-ref": "app-finder",
        properties: [
          { name: "cdx:osquery:category", value: "running_apps" },
          { name: "bundle_path", value: "/System/Applications/Finder.app" },
        ],
      },
    ]);
    assert.ok(
      !result.components[0].properties.some(
        (property) => property.name === "cdx:darwin:notarization:assessment",
      ),
    );
    assert.ok(
      result.components[1].properties.some(
        (property) =>
          property.name === "cdx:darwin:notarization:assessment" &&
          property.value === "accepted",
      ),
    );
    assert.ok(
      !result.components[2].properties.some(
        (property) => property.name === "cdx:darwin:notarization:assessment",
      ),
    );
  } finally {
    if (previousPluginsDir === undefined) {
      delete process.env.CDXGEN_PLUGINS_DIR;
    } else {
      process.env.CDXGEN_PLUGINS_DIR = previousPluginsDir;
    }
    if (previousTrustInspectorCmd === undefined) {
      delete process.env.TRUSTINSPECTOR_CMD;
    } else {
      process.env.TRUSTINSPECTOR_CMD = previousTrustInspectorCmd;
    }
    rmSync(pluginsDir, { recursive: true, force: true });
  }
});

it("enrichOSComponentsWithTrustData() batches trustinspector path requests", async () => {
  if (!["darwin", "win32"].includes(process.platform)) {
    return;
  }
  const pluginsDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-plugins-hosttrust-batch-"),
  );
  const previousPluginsDir = process.env.CDXGEN_PLUGINS_DIR;
  const previousTrustInspectorCmd = process.env.TRUSTINSPECTOR_CMD;
  const pathPrefix =
    process.platform === "win32" ? "C:\\Demo\\app" : "/Applications/App";
  const safeSpawnSync = sinon.stub().callsFake((command, args) => {
    if (command === "ldd") {
      return { status: 1, stdout: "", stderr: "" };
    }
    if (command === "/tmp/trustinspector" && args[0] === "paths") {
      return {
        status: 0,
        stdout: JSON.stringify({
          inspections: args.slice(1).map((inspectedPath) => ({
            path: inspectedPath,
            properties: [
              {
                name:
                  process.platform === "win32"
                    ? "cdx:windows:authenticode:status"
                    : "cdx:darwin:notarization:assessment",
                value: process.platform === "win32" ? "Valid" : "accepted",
              },
            ],
          })),
        }),
        stderr: "",
      };
    }
    if (command === "/tmp/trustinspector" && args[0] === "host") {
      return {
        status: 0,
        stdout: JSON.stringify({ hostFindings: [] }),
        stderr: "",
      };
    }
    return { status: 0, stdout: "", stderr: "" };
  });
  try {
    writeFileSync(
      path.join(pluginsDir, "plugins-manifest.json"),
      JSON.stringify({
        plugins: [
          {
            name: "trustinspector",
            component: {
              type: "application",
              name: "trustinspector",
              version: "2.1.1",
              purl: "pkg:generic/github.com/cdxgen/cdxgen-plugins-bin/trustinspector-cdxgen@2.1.1",
              "bom-ref":
                "pkg:generic/github.com/cdxgen/cdxgen-plugins-bin/trustinspector-cdxgen@2.1.1",
            },
          },
        ],
      }),
    );
    process.env.CDXGEN_PLUGINS_DIR = pluginsDir;
    process.env.TRUSTINSPECTOR_CMD = "/tmp/trustinspector";
    const { enrichOSComponentsWithTrustData } = await loadBinaryModule({
      utilsOverrides: {
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeSpawnSync,
      },
    });
    const components = Array.from({ length: 205 }, (_, index) => ({
      type: "application",
      name: `App ${index}`,
      "bom-ref": `app-${index}`,
      properties: [
        {
          name: "path",
          value:
            process.platform === "win32"
              ? `${pathPrefix}${index}.exe`
              : `${pathPrefix}${index}.app`,
        },
      ],
    }));
    const result = enrichOSComponentsWithTrustData(components);
    const pathInvocations = safeSpawnSync
      .getCalls()
      .filter(
        (call) =>
          call.args[0] === "/tmp/trustinspector" &&
          call.args[1]?.[0] === "paths",
      );
    assert.strictEqual(pathInvocations.length, 2);
    assert.strictEqual(pathInvocations[0].args[1].length, 201);
    assert.strictEqual(pathInvocations[1].args[1].length, 6);
    assert.ok(
      result.components.every((component) =>
        component.properties.some(
          (property) =>
            property.name ===
            (process.platform === "win32"
              ? "cdx:windows:authenticode:status"
              : "cdx:darwin:notarization:assessment"),
        ),
      ),
    );
  } finally {
    if (previousPluginsDir === undefined) {
      delete process.env.CDXGEN_PLUGINS_DIR;
    } else {
      process.env.CDXGEN_PLUGINS_DIR = previousPluginsDir;
    }
    if (previousTrustInspectorCmd === undefined) {
      delete process.env.TRUSTINSPECTOR_CMD;
    } else {
      process.env.TRUSTINSPECTOR_CMD = previousTrustInspectorCmd;
    }
    rmSync(pluginsDir, { recursive: true, force: true });
  }
});

it("canonicaliseOsPackageNamespace() canonicalises azure linux spellings emitted by trivy", async () => {
  const { canonicaliseOsPackageNamespace } = await loadBinaryModule();
  const cases = [
    {
      title: "azurelinux namespace and qualifier (azure linux 3.0)",
      input:
        "pkg:rpm/azurelinux/openssl@1.10.0-1.azl3?arch=aarch64&distro=azurelinux-3.0",
      expected:
        "pkg:rpm/azure-linux/openssl@1.10.0-1.azl3?arch=aarch64&distro=azure-linux-3.0",
    },
    {
      title: "cbl-mariner namespace and qualifier (mariner 2.0)",
      input:
        "pkg:rpm/cbl-mariner/bash@5.1.8-4.cm2?arch=aarch64&distro=cbl-mariner-2.0",
      expected:
        "pkg:rpm/azure-linux/bash@5.1.8-4.cm2?arch=aarch64&distro=azure-linux-2.0",
    },
    {
      title: "mariner namespace and qualifier",
      input: "pkg:rpm/mariner/bash@5.1.8-4.cm2?arch=aarch64&distro=mariner-2.0",
      expected:
        "pkg:rpm/azure-linux/bash@5.1.8-4.cm2?arch=aarch64&distro=azure-linux-2.0",
    },
    {
      title: "qualifier spelling disagreeing with the namespace",
      input:
        "pkg:rpm/cbl-mariner/bash@5.1.8-4.cm2?arch=aarch64&distro=mariner-2.0",
      expected:
        "pkg:rpm/azure-linux/bash@5.1.8-4.cm2?arch=aarch64&distro=azure-linux-2.0",
    },
    {
      title: "already canonical namespace with a stale qualifier spelling",
      input:
        "pkg:rpm/azure-linux/bash@5.1.8-4.cm2?arch=aarch64&distro=mariner-2.0",
      expected:
        "pkg:rpm/azure-linux/bash@5.1.8-4.cm2?arch=aarch64&distro=azure-linux-2.0",
    },
    {
      title: "alma alias keeps working",
      input: "pkg:rpm/alma/bash@1.0-1.el9?distro=alma-9.8",
      expected: "pkg:rpm/almalinux/bash@1.0-1.el9?distro=almalinux-9.8",
    },
  ];
  for (const testCase of cases) {
    const comp = {
      "bom-ref": decodeURIComponent(testCase.input),
      group: "",
      name: testCase.input.split("/").pop().split("@")[0].split("?")[0],
      purl: testCase.input,
    };
    const purlObj = Purl.parse(comp.purl);
    purlObj.qualifiers = purlObj.qualifiers || {};
    const group = canonicaliseOsPackageNamespace(comp, purlObj, comp.name, "");
    assert.strictEqual(comp.purl, testCase.expected, testCase.title);
    assert.strictEqual(comp["bom-ref"], decodeURIComponent(testCase.expected));
    assert.ok(comp.group.length > 0, testCase.title);
    assert.strictEqual(group, comp.group, testCase.title);
  }
});

it("canonicaliseOsPackageNamespace() aligns the distro qualifier with the namespace vendor", async () => {
  const { canonicaliseOsPackageNamespace } = await loadBinaryModule();
  // One release, one qualifier: trivy stamps oracle-9.8/redhat-9.8 while
  // os-release stamps ol-9.8/rhel-9.8, and an image came out carrying both.
  const aligned = [
    [
      "pkg:rpm/oracle/glibc@2.34-60.0.0.el9?arch=aarch64&distro=ol-9.8",
      "pkg:rpm/oracle/glibc@2.34-60.0.0.el9?arch=aarch64&distro=oracle-9.8",
    ],
    [
      "pkg:rpm/redhat/bash@5.1.8-9.el9?arch=x86_64&distro=rhel-9.8",
      "pkg:rpm/redhat/bash@5.1.8-9.el9?arch=x86_64&distro=redhat-9.8",
    ],
    [
      "pkg:rpm/amazon/setup@2.13.7-3.amzn2023?arch=noarch&distro=amzn-2023",
      "pkg:rpm/amazon/setup@2.13.7-3.amzn2023?arch=noarch&distro=amazon-2023",
    ],
  ];
  for (const [input, expected] of aligned) {
    const comp = {
      "bom-ref": decodeURIComponent(input),
      group: "",
      name: input.split("/").pop().split("@")[0].split("?")[0],
      purl: input,
    };
    const purlObj = Purl.parse(input);
    purlObj.qualifiers = purlObj.qualifiers || {};
    canonicaliseOsPackageNamespace(comp, purlObj, comp.name, "");
    assert.strictEqual(comp.purl, expected);
    assert.strictEqual(comp["bom-ref"], decodeURIComponent(expected));
  }
});

it("canonicaliseOsPackageNamespace() rewrites trivy's non-spec bottlerocket purl type", async () => {
  const { canonicaliseOsPackageNamespace } = await loadBinaryModule();
  // trivy's own purl test (pkg/purl/purl_test.go, "bottlerocket package")
  // emits this exact shape for a Bottlerocket host: an invented
  // `bottlerocket` purl type with arch/epoch/distro qualifiers. The purl
  // spec has no such type, so the rewrite produces the form cdxgen's
  // os-release path already uses for Bottlerocket hosts — type rpm,
  // namespace bottlerocket — keeping every qualifier (the distro value is
  // trivy's bottlerocket-<VERSION_ID>).
  const input =
    "pkg:bottlerocket/glibc@2.40?arch=x86_64&epoch=1&distro=bottlerocket-1.34.0";
  const expected =
    "pkg:rpm/bottlerocket/glibc@2.40?arch=x86_64&distro=bottlerocket-1.34.0&epoch=1";
  const comp = {
    "bom-ref": decodeURIComponent(input),
    group: "",
    name: "glibc",
    purl: input,
  };
  const purlObj = Purl.parse(input);
  purlObj.qualifiers = purlObj.qualifiers || {};
  const group = canonicaliseOsPackageNamespace(comp, purlObj, comp.name, "");
  assert.strictEqual(comp.purl, expected);
  assert.strictEqual(comp["bom-ref"], decodeURIComponent(expected));
  // The caller's group comes back unchanged, as for any rpm distro without
  // an alias, so getOSPackages runs its os-release block (allTypes).
  assert.strictEqual(group, "");
  assert.strictEqual(comp.group, "bottlerocket");
  const reparsed = Purl.parse(comp.purl);
  assert.strictEqual(reparsed.type, "rpm");
  assert.strictEqual(reparsed.namespace, "bottlerocket");
  assert.strictEqual(reparsed.name, "glibc");
  // A version-release bound from a real advisory survives the rewrite too
  // (BRSA-01e8lgtafne6: kernel-6.12 6.12.46-1.1759181406.38bb0b03.br1).
  const realInput =
    "pkg:bottlerocket/kernel-6.12@6.12.46-1.1759181406.38bb0b03.br1?arch=x86_64&distro=bottlerocket-1.34.0";
  const realComp = {
    "bom-ref": decodeURIComponent(realInput),
    group: "",
    name: "kernel-6.12",
    purl: realInput,
  };
  const realPurlObj = Purl.parse(realInput);
  realPurlObj.qualifiers = realPurlObj.qualifiers || {};
  canonicaliseOsPackageNamespace(realComp, realPurlObj, realComp.name, "");
  assert.strictEqual(
    realComp.purl,
    "pkg:rpm/bottlerocket/kernel-6.12@6.12.46-1.1759181406.38bb0b03.br1?arch=x86_64&distro=bottlerocket-1.34.0",
  );
  // npm-style packages and unknown types stay untouched.
  const npm = "pkg:npm/lodash@4.17.21";
  const npmComp = { "bom-ref": npm, group: "", name: "lodash", purl: npm };
  const npmPurlObj = Purl.parse(npm);
  canonicaliseOsPackageNamespace(npmComp, npmPurlObj, npmComp.name, "");
  assert.strictEqual(npmComp.purl, npm);
});

it("canonicaliseOsPackageNamespace() leaves SUSE and deb spellings untouched", async () => {
  const { canonicaliseOsPackageNamespace } = await loadBinaryModule();
  // SUSE qualifiers carry the release channel consumers match on, so they are
  // deliberately outside the qualifier alias map.
  const untouched = [
    "pkg:rpm/suse/bash@4.4-150400.27.6.1?arch=aarch64&distro=sles-15.6",
    "pkg:rpm/opensuse/bash@4.4-23.1?arch=x86_64&distro=opensuse-leap-15.6",
    "pkg:rpm/opensuse/bash@5.3-1?arch=x86_64&distro=opensuse-tumbleweed-20260806",
    "pkg:deb/ubuntu/demo@1.0?distro=jammy-22.04",
  ];
  for (const purl of untouched) {
    const comp = {
      "bom-ref": decodeURIComponent(purl),
      group: "",
      name: purl.split("/").pop().split("@")[0].split("?")[0],
      purl,
    };
    const purlObj = Purl.parse(purl);
    purlObj.qualifiers = purlObj.qualifiers || {};
    const group = canonicaliseOsPackageNamespace(comp, purlObj, comp.name, "");
    assert.strictEqual(comp.purl, purl);
    assert.strictEqual(comp["bom-ref"], decodeURIComponent(purl));
    assert.strictEqual(group, "");
  }
});

it("dropRedundantSourceComponents() keeps the installed package, not its shadow", async () => {
  const { dropRedundantSourceComponents } = await loadBinaryModule();
  const installedPurl =
    "pkg:rpm/azure-linux/expat@2.6.4-4.cm2?arch=aarch64&distro=azure-linux-2.0";
  const shadowFirst = {
    "bom-ref": decodeURIComponent(installedPurl),
    name: "expat",
    version: "2.6.4-4.cm2",
    purl: installedPurl,
    tags: ["source"],
    evidence: { identity: [{ field: "purl", confidence: 0 }] },
  };
  const installed = {
    "bom-ref": decodeURIComponent(installedPurl),
    name: "expat",
    version: "2.6.4-4.cm2",
    purl: installedPurl,
    tags: ["xml"],
    properties: [{ name: "aquasecurity:trivy:InstalledCommand", value: "x" }],
  };
  // A shadow for a source package that is NOT installed must survive.
  const survivingShadow = {
    "bom-ref": "pkg:rpm/azure-linux/nghttp2@1.46.0-2.cm2?arch=aarch64",
    name: "nghttp2",
    version: "1.46.0-2.cm2",
    purl: "pkg:rpm/azure-linux/nghttp2@1.46.0-2.cm2?arch=aarch64",
    tags: ["source"],
  };
  // Shadow listed BEFORE the installed component: trimComponents() would keep
  // the shadow and report an installed package with confidence 0.
  const pkgList = [shadowFirst, installed, survivingShadow];
  dropRedundantSourceComponents(pkgList);
  assert.strictEqual(pkgList.length, 2);
  assert.deepStrictEqual(pkgList[0].tags, ["xml"]);
  assert.ok(pkgList[0].properties?.length);
  assert.strictEqual(pkgList[1].name, "nghttp2");
  // Order-independent: same outcome when the shadow is listed after.
  const reordered = [installed, shadowFirst, survivingShadow];
  dropRedundantSourceComponents(reordered);
  assert.strictEqual(reordered.length, 2);
  assert.deepStrictEqual(reordered[0].tags, ["xml"]);
  // No list, empty list and shadow-only lists are left alone.
  assert.strictEqual(dropRedundantSourceComponents(undefined), undefined);
  const shadowsOnly = [shadowFirst];
  dropRedundantSourceComponents(shadowsOnly);
  assert.strictEqual(shadowsOnly.length, 1);
});

it("repairOsComponentPurl() replaces a distro qualifier that breaks purl parsing", async () => {
  const { repairOsComponentPurl } = await loadBinaryModule();
  // trivy's Amazon Linux qualifier: spaces and parens that Purl.parse rejects,
  // which today discards the entire SBOM at schema validation.
  const broken =
    "pkg:rpm/amazon/setup@2.13.7-3.amzn2023.0.2?arch=noarch&distro=amazon-2023.12.20260727+%28Amazon+Linux%29";
  const comp = { "bom-ref": broken, name: "setup", purl: broken };
  repairOsComponentPurl(comp, "amazon-2023");
  assert.strictEqual(
    comp.purl,
    "pkg:rpm/amazon/setup@2.13.7-3.amzn2023.0.2?arch=noarch&distro=amazon-2023",
  );
  assert.strictEqual(comp["bom-ref"], decodeURIComponent(comp.purl));
  assert.doesNotThrow(() => Purl.parse(comp.purl));

  // With no usable replacement the qualifier is dropped rather than left
  // invalid — one lost hint beats one lost document.
  const orphan = { "bom-ref": broken, name: "setup", purl: broken };
  repairOsComponentPurl(orphan, undefined);
  assert.strictEqual(
    orphan.purl,
    "pkg:rpm/amazon/setup@2.13.7-3.amzn2023.0.2?arch=noarch",
  );
  assert.doesNotThrow(() => Purl.parse(orphan.purl));

  // Clean qualifiers, encoded-but-clean values and purls without one are
  // left exactly as they are.
  for (const purl of [
    "pkg:rpm/oracle/glibc@2.34?arch=aarch64&distro=oracle-9.8",
    "pkg:rpm/suse/bash@4.4?distro=sles-15.6",
    "pkg:npm/lodash@4.17.21",
  ]) {
    const untouched = { "bom-ref": purl, name: "x", purl };
    repairOsComponentPurl(untouched, "amazon-2023");
    assert.strictEqual(untouched.purl, purl);
  }
});

it("retrieveDependencies names a ref without a component in the debug output", async () => {
  const debug = sinon.stub();
  const { retrieveDependencies } = await loadBinaryModule({
    moduleOverrides: { "../core/ui.js": { ui: { log: { debug } } } },
  });
  assert.deepStrictEqual(
    retrieveDependencies(
      { ref: ["left-out"] },
      "ref",
      { "bom-ref": "pkg:golang/example.com/app@v1" },
      new Map(),
    ).dependsOn,
    [],
  );
  sinon.assert.calledOnce(debug);
  assert.match(debug.firstCall.args[0], /lists left-out/);
});

it("retrieveDependencies names the components that Trivy's refs became", async () => {
  const { retrieveDependencies } = await loadBinaryModule();
  const edges = (dependsOn, kept) =>
    retrieveDependencies(
      { ref: dependsOn },
      "ref",
      { "bom-ref": "pkg:golang/example.com/app@v1" },
      new Map(kept),
    );
  // A ref can leave the `+` of a version unescaped, have no qualifiers, be a
  // random UUID, or name a package that has no valid purl.
  assert.deepStrictEqual(
    edges(
      [
        "pkg:rpm/sles/libstdc%2B%2B6@14.2.0+git1?arch=x86_64",
        "pkg:golang/golang.org/x/text@v0.45.0",
        "1581dac4-4308-45c3-b09d-1226e46f5ace",
        "pkg:golang/stdlib@v1.26.12",
      ],
      [
        [
          "pkg:rpm/sles/libstdc%2B%2B6@14.2.0+git1?arch=x86_64",
          "pkg:rpm/sles/libstdc++6@14.2.0+git1?arch=x86_64&distro=sles-15.5",
        ],
        [
          "pkg:golang/golang.org/x/text@v0.45.0",
          "pkg:golang/golang.org/x/text@v0.45.0",
        ],
        [
          "1581dac4-4308-45c3-b09d-1226e46f5ace",
          "pkg:golang/golang.org/x/net@v0.47.0",
        ],
        ["pkg:golang/stdlib@v1.26.12", "pkg:golang/stdlib@v1.26.12"],
      ],
    ),
    {
      ref: "pkg:golang/example.com/app@v1",
      dependsOn: [
        "pkg:golang/golang.org/x/net@v0.47.0",
        "pkg:golang/golang.org/x/text@v0.45.0",
        "pkg:golang/stdlib@v1.26.12",
        "pkg:rpm/sles/libstdc++6@14.2.0+git1?arch=x86_64&distro=sles-15.5",
      ],
    },
  );
  // Neither a component that was left out nor the component itself is listed.
  assert.deepStrictEqual(
    edges(["left-out", "copy"], [["copy", "pkg:golang/example.com/app@v1"]])
      .dependsOn,
    [],
  );
});

it("getOSPackages() links the Go modules of a program to its file", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-"));
  const trivy = (name, value) => ({
    name: `aquasecurity:trivy:${name}`,
    value,
  });
  const program = (ref, name) => ({
    "bom-ref": ref,
    type: "application",
    name,
    properties: [trivy("Class", "lang-pkgs"), trivy("Type", "gobinary")],
  });
  const goModule = (ref, name, version, file) => ({
    "bom-ref": ref,
    type: "library",
    name,
    version,
    ...(version ? { purl: `pkg:golang/${name}@${version}` } : {}),
    properties: [
      trivy("PkgID", `${name}@${version}`),
      // Only newer versions of the wrapper name the file here.
      ...(file ? [trivy("FilePath", file)] : []),
      trivy("PkgType", "gobinary"),
    ],
  });
  const distro = "arch=amd64&distro=debian-12";
  const toolPurl = `pkg:deb/debian/tool@1?${distro}`;
  const libcPurl = `pkg:deb/debian/libc6@2?${distro}`;
  const app = "pkg:golang/example.com/app@v1.0.0";
  const text = "pkg:golang/golang.org/x/text@v0.45.0";
  const net = "pkg:golang/golang.org/x/net@v0.47.0";
  const stdlib = "pkg:golang/stdlib@v1.26.12";
  try {
    for (const dir of ["etc", "usr/bin", "opt"]) {
      mkdirSync(path.join(rootfs, dir), { recursive: true });
    }
    // The package names its files below /bin, a link to the real directory.
    symlinkSync("usr/bin", path.join(rootfs, "bin"), "dir");
    writeFileSync(
      path.join(rootfs, "etc", "os-release"),
      "ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n",
    );
    for (const file of ["usr/bin/one", "usr/bin/two", "opt/three"]) {
      writeFileSync(path.join(rootfs, file), file, { mode: 0o755 });
    }
    writeFileSync(
      path.join(trivyTempDir, "trivy-bom.json"),
      JSON.stringify({
        metadata: { tools: [] },
        components: [
          { "bom-ref": "os", type: "operating-system", name: "debian" },
          {
            "bom-ref": toolPurl,
            type: "library",
            name: "tool",
            version: "1",
            purl: toolPurl,
            hashes: [{ alg: "MD5", content: "a".repeat(32) }],
            properties: [
              trivy("SrcName", "tool-src"),
              trivy("SrcVersion", "1"),
              trivy("InstalledFile", "/bin/one"),
              trivy("InstalledFile", "/usr/bin/two"),
            ],
          },
          {
            "bom-ref": libcPurl,
            type: "library",
            name: "libc6",
            version: "2",
            purl: libcPurl,
          },
          program("program-2", "usr/bin/two"),
          program("program-1", "usr/bin/one"),
          program("program-3", "opt/three"),
          // A linker flag can give the version without the `v`.
          goModule("app-1", "example.com/app", "1.0.0", "usr/bin/one"),
          goModule("text-1", "golang.org/x/text", "v0.45.0", "usr/bin/one"),
          goModule("std-1", "stdlib", "v1.26.12", "usr/bin/one"),
          // The main module of a local build has no version, and no purl.
          goModule("local-2", "example.com/local", ""),
          goModule("text-2", "golang.org/x/text", "v0.45.0", "usr/bin/two"),
          goModule("std-2", "stdlib", "v1.26.12", "usr/bin/two"),
          goModule(net, "golang.org/x/net", "v0.47.0", "opt/three"),
        ],
        dependencies: [
          { ref: "os", dependsOn: [toolPurl] },
          { ref: toolPurl, dependsOn: [libcPurl] },
          { ref: "program-1", dependsOn: ["app-1"] },
          { ref: "app-1", dependsOn: ["text-1", "std-1"] },
          { ref: "program-2", dependsOn: ["local-2"] },
          { ref: "local-2", dependsOn: ["text-2", "std-2"] },
          { ref: "program-3", dependsOn: [net] },
        ],
      }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const result = await getOSPackages(rootfs, { Env: ["PATH=/usr/bin"] });
    const modules = result.osPackages.filter((component) =>
      component["bom-ref"].startsWith("pkg:golang/"),
    );
    const locations = {};
    for (const component of modules) {
      const ref = component["bom-ref"];
      locations[ref] = (locations[ref] || []).concat(
        component.evidence.occurrences.map(({ location }) => location),
      );
      assert.ok(
        !component.properties.some(({ name }) => name.endsWith(":FilePath")),
      );
    }
    assert.deepStrictEqual(locations, {
      [app]: ["/usr/bin/one"],
      [net]: ["/opt/three"],
      [stdlib]: ["/usr/bin/one", "/usr/bin/two"],
      [text]: ["/usr/bin/one", "/usr/bin/two"],
    });
    const edges = {};
    const provides = {};
    for (const entry of result.dependenciesList) {
      edges[entry.ref] = [
        ...new Set([...(edges[entry.ref] || []), ...(entry.dependsOn || [])]),
      ];
      provides[entry.ref] = entry.provides || provides[entry.ref];
    }
    const fileRef = (name) =>
      result.osPackageFiles.find((component) => component.name === name)[
        "bom-ref"
      ];
    const tool = result.osPackages.find(({ name }) => name === "tool");
    const source = result.osPackages.find(({ name }) => name === "tool-src");
    assert.strictEqual(tool.hashes.length, 1);
    assert.strictEqual(source.hashes, undefined);
    const main = modules.find((component) => component["bom-ref"] === app);
    assert.strictEqual(main.version, "v1.0.0");
    assert.strictEqual(main.purl, app);
    assert.strictEqual(
      modules.find(({ name }) => name === "stdlib").cpe,
      "cpe:2.3:a:golang:go:1.26.12:*:*:*:*:*:*:*",
    );
    const libc = result.osPackages.find(({ name }) => name === "libc6");
    assert.deepStrictEqual(edges[tool["bom-ref"]], [libc["bom-ref"]]);
    assert.deepStrictEqual(
      provides[tool["bom-ref"]],
      [fileRef("one"), fileRef("two")].sort(),
    );
    assert.deepStrictEqual(edges[fileRef("one")], [app]);
    assert.deepStrictEqual(edges[app], [text, stdlib]);
    assert.deepStrictEqual(edges[fileRef("two")], [text, stdlib]);
    const known = new Set(
      [
        ...result.osPackages,
        ...result.osPackageFiles,
        ...result.executables,
        ...result.sharedLibs,
      ].map((component) => component["bom-ref"]),
    );
    for (const ref of [...Object.keys(edges), ...Object.values(edges).flat()]) {
      assert.ok(known.has(ref), ref);
    }
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
});

it("getOSPackages() lists the sources, the .NET runtime and the Erlang applications of apk packages", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-"));
  const write = (file, content) => {
    mkdirSync(path.dirname(path.join(rootfs, file)), { recursive: true });
    writeFileSync(path.join(rootfs, file), content);
  };
  // As plugins 4.8.0 write it: the source has the version of the package.
  const component = (name, version, source, files = []) => {
    const purl = `pkg:apk/alpine/${name}@${version}?arch=x86_64&distro=3.24.0`;
    return {
      "bom-ref": purl,
      type: "library",
      name,
      version,
      purl,
      properties: [
        ["SrcName", source],
        ["SrcVersion", version],
        ...files.map((file) => ["InstalledFile", `/${file}`]),
      ].map(([key, value]) => ({ name: `aquasecurity:trivy:${key}`, value })),
    };
  };
  const depsFile =
    "usr/share/dotnet/shared/Microsoft.NETCore.App/10.0.16/Microsoft.NETCore.App.deps.json";
  const appFile = "usr/lib/erlang/lib/kernel-10.2/ebin/kernel.app";
  const packages = [
    ["ruby-4.0", "4.0.10-r5", "ruby-4.0"],
    ["ruby4.0-irb", "1.16.0-r5", "ruby-4.0"],
    ["libcurl", "8.23.0-r1", "curl"],
    ["python3-pip", "25.0-r1", "python3"],
    ["python3-tk", "3.14.0-r1", "python3"],
    ["dotnet10-runtime", "10.0.16-r0", "dotnet10", [depsFile]],
    ["erlang27", "27.3-r0", "erlang27", [appFile]],
  ];
  const pack = "Microsoft.NETCore.App.Runtime.alpine.3.24-x64";
  try {
    write("etc/os-release", "ID=alpine\nVERSION_ID=3.24.0\n");
    write(
      "lib/apk/db/installed",
      packages
        .map(
          ([name, version, source]) =>
            `P:${name}\nV:${version}\no:${source}\nc:${source}\n`,
        )
        .join("\n"),
    );
    write(
      depsFile,
      JSON.stringify({
        runtimeTarget: { name: "net10.0/alpine.3.24-x64" },
        targets: { "net10.0/alpine.3.24-x64": { [`${pack}/10.0.16`]: {} } },
      }),
    );
    write(appFile, '{application,kernel,[{vsn,"10.2"}]}.');
    writeFileSync(
      path.join(trivyTempDir, "trivy-bom.json"),
      JSON.stringify({
        metadata: { tools: [] },
        components: packages.map((entry) => component(...entry)),
      }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const { osPackages } = await getOSPackages(rootfs, {
      Env: ["PATH=/usr/bin"],
    });
    // The packages of python3 disagree, so nothing tells its version.
    assert.deepStrictEqual(
      osPackages
        .filter(({ tags }) => tags?.includes("source"))
        .map(({ name, version }) => `${name}@${version}`)
        .sort(),
      ["curl@8.23.0-r1", "dotnet10@10.0.16-r0"],
    );
    const installedBy = (purl) =>
      osPackages
        .find((found) => found.purl === purl)
        .properties.filter(({ name }) => name === "cdx:os:installedBy")
        .map(({ value }) => value.split("@")[0]);
    assert.deepStrictEqual(
      osPackages
        .filter(({ purl }) => purl && !purl.startsWith("pkg:apk/"))
        .map(({ purl, cpe }) => [purl, cpe]),
      [
        ["pkg:generic/ruby@4.0.10", undefined],
        [`pkg:nuget/${pack}@10.0.16`, undefined],
        ["pkg:otp/kernel@10.2", undefined],
      ],
    );
    assert.deepStrictEqual(installedBy(`pkg:nuget/${pack}@10.0.16`), [
      "pkg:apk/alpine/dotnet10-runtime",
    ]);
    assert.deepStrictEqual(installedBy("pkg:otp/kernel@10.2"), [
      "pkg:apk/alpine/erlang27",
    ]);
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
});

it("parseOrganizationalContact keeps only addresses the schema accepts", async () => {
  const { parseOrganizationalContact } = await loadBinaryModule();
  assert.deepStrictEqual(
    parseOrganizationalContact("Demo Maintainers <demo@example.test>"),
    { name: "Demo Maintainers", email: "demo@example.test" },
  );
  // organizationalContact.email is an idn-email; `a@b@c` and a trailing dot
  // would fail BOM validation, so only the name survives.
  assert.deepStrictEqual(parseOrganizationalContact("Ops <ops@team@example>"), {
    name: "Ops",
  });
  assert.deepStrictEqual(parseOrganizationalContact("Ops <ops@example.com.>"), {
    name: "Ops",
  });
  assert.deepStrictEqual(parseOrganizationalContact("Debian QA Group"), {
    name: "Debian QA Group",
  });
  assert.strictEqual(parseOrganizationalContact("  "), undefined);
  // Malformed brackets keep the whole value as the name.
  assert.deepStrictEqual(parseOrganizationalContact("<ops@example.com>"), {
    name: "<ops@example.com>",
  });
  assert.deepStrictEqual(
    parseOrganizationalContact("Ops <ops@example.com> x"),
    {
      name: "Ops <ops@example.com> x",
    },
  );
  assert.deepStrictEqual(parseOrganizationalContact("Ops <ops @example.com>"), {
    name: "Ops <ops @example.com>",
  });
  // Hostile maintainer lines from an image's package database: an unclosed
  // `<` before a long run of `@`, and a long run of blanks before the `<`,
  // must be handled without quadratic backtracking.
  const atRun = `a <${"@".repeat(1_000_000)}`;
  assert.deepStrictEqual(parseOrganizationalContact(atRun), { name: atRun });
  const blankRun = `a${" ".repeat(1_000_000)}b`;
  assert.deepStrictEqual(parseOrganizationalContact(blankRun), {
    name: blankRun,
  });
  assert.deepStrictEqual(
    parseOrganizationalContact(`a${" ".repeat(1_000_000)}<a@example.com>`),
    { name: "a", email: "a@example.com" },
  );
});

it("getOSPackages() records unpackaged PHP runtimes and skips package-owned files", async () => {
  // Synthetic rootfs and trivy BOM generated here: every file below is built
  // by this test, and the markers stand in for a source-built PHP install.
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-php-rootfs-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-php-trivy-"));
  const bomJsonFile = path.join(trivyTempDir, "trivy-bom.json");
  const packagePurl =
    "pkg:deb/debian/php8.2-cli@8.2.29-1?arch=amd64&distro=debian-12";
  const packageRef = decodeURIComponent(packagePurl);
  const marker = (version) => `X-Powered-By: PHP/${version}\0`;
  // A Windows host names rootfs files with its own separator: /usr\local\bin.
  const sourceOf = (component) =>
    component.properties
      ?.find((prop) => prop.name === "internal:SrcFile")
      ?.value?.replaceAll("\\", "/");
  const phpProps = (component) =>
    Object.fromEntries(
      (component.properties || [])
        .filter((prop) => prop.name.startsWith("cdx:php:"))
        .map((prop) => [prop.name, prop.value]),
    );

  try {
    for (const dir of [
      "usr/local/bin",
      "usr/local/sbin",
      "usr/lib/apache2/modules",
      "usr/bin",
      "etc",
    ]) {
      mkdirSync(path.join(rootfs, dir), { recursive: true });
    }
    writeFileSync(
      path.join(rootfs, "usr/local/bin/php"),
      Buffer.from(marker("8.4.26")),
    );
    writeFileSync(
      path.join(rootfs, "usr/local/sbin/php-fpm"),
      Buffer.from(marker("8.4.26")),
    );
    writeFileSync(
      path.join(rootfs, "usr/lib/apache2/modules/libphp.so"),
      Buffer.from(marker("8.4.26")),
    );
    // A pre-release: its CPE puts the suffix in the update field.
    writeFileSync(
      path.join(rootfs, "usr/local/bin/php8.6"),
      Buffer.from(marker("8.6.0RC3")),
    );
    // A non-PHP executable and a package-owned PHP that must not be probed.
    writeFileSync(path.join(rootfs, "usr/local/bin/tool"), "#!/bin/sh\n", {
      mode: 0o755,
    });
    writeFileSync(
      path.join(rootfs, "usr/bin/php8.2"),
      Buffer.from(marker("8.2.29")),
      { mode: 0o755 },
    );
    writeFileSync(
      path.join(rootfs, "etc/os-release"),
      "ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n",
    );
    writeFileSync(
      bomJsonFile,
      JSON.stringify({
        metadata: { tools: [] },
        components: [
          {
            "bom-ref": packageRef,
            name: "php8.2-cli",
            purl: packagePurl,
            properties: [
              {
                name: "aquasecurity:trivy:PkgID",
                value: "php8.2-cli@8.2.29-1",
              },
              { name: "aquasecurity:trivy:PkgType", value: "deb" },
              {
                name: "aquasecurity:trivy:InstalledFile",
                value: "/usr/bin/php8.2",
              },
              { name: "aquasecurity:trivy:InstalledFileCount", value: "1" },
            ],
          },
        ],
        dependencies: [],
      }),
    );
    const originalTrivyCmd = process.env.TRIVY_CMD;
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables,
        collectSharedLibs,
        extractPathEnv: sinon
          .stub()
          .returns(["/usr/local/bin", "/usr/local/sbin", "/usr/bin"]),
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        multiChecksumFile: sinon.stub().resolves({
          md5: "a".repeat(32),
          sha1: "b".repeat(40),
          sha256: "c".repeat(64),
        }),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon.stub().callsFake((command) => {
          if (command === "ldd") {
            return { status: 1, stdout: "", stderr: "" };
          }
          return { status: 0, stdout: "", stderr: "" };
        }),
      },
    });
    const result = await getOSPackages(rootfs, {
      Env: ["PATH=/usr/local/bin:/usr/local/sbin:/usr/bin"],
    });
    process.env.TRIVY_CMD = originalTrivyCmd;

    const cli = result.executables.find(
      (component) => sourceOf(component) === "/usr/local/bin/php",
    );
    const fpm = result.executables.find(
      (component) => sourceOf(component) === "/usr/local/sbin/php-fpm",
    );
    const libphp = result.sharedLibs.find(
      (component) =>
        sourceOf(component) === "/usr/lib/apache2/modules/libphp.so",
    );
    const php86 = result.executables.find(
      (component) => sourceOf(component) === "/usr/local/bin/php8.6",
    );
    assert.deepStrictEqual(phpProps(cli), {
      "cdx:php:buildVersion": "8.4.26",
      "cdx:php:buildVersionSource": "binary",
      "cdx:php:sapi": "cli",
    });
    assert.deepStrictEqual(phpProps(php86), {
      "cdx:php:buildVersion": "8.6.0RC3",
      "cdx:php:buildVersionSource": "binary",
      "cdx:php:sapi": "cli",
    });
    assert.deepStrictEqual(phpProps(fpm), {
      "cdx:php:buildVersion": "8.4.26",
      "cdx:php:buildVersionSource": "binary",
      "cdx:php:sapi": "fpm",
    });
    assert.deepStrictEqual(phpProps(libphp), {
      "cdx:php:buildVersion": "8.4.26",
      "cdx:php:buildVersionSource": "binary",
      "cdx:php:sapi": "libphp",
    });
    assert.ok(
      libphp.properties.some(
        (prop) =>
          prop.name === "internal:is_shared_library" && prop.value === "true",
      ),
    );

    // The package-owned executable is excluded from the probe.
    const ownedPhp = result.osPackageFiles.find(
      (component) => sourceOf(component) === "/usr/bin/php8.2",
    );
    assert.deepStrictEqual(phpProps(ownedPhp), {});
    assert.ok(
      !result.osPackages.some((component) => component.version === "8.2.29"),
      "the package-owned 8.2.29 build must not become a PHP runtime",
    );

    // A non-PHP executable is untouched.
    const tool = result.executables.find(
      (component) => sourceOf(component) === "/usr/local/bin/tool",
    );
    assert.deepStrictEqual(phpProps(tool), {});

    // One platform component per distinct version, with a matchable CPE.
    const runtimes = result.osPackages.filter(
      (component) => component.type === "platform",
    );
    assert.strictEqual(runtimes.length, 2);
    assert.deepStrictEqual(
      runtimes.find((component) => component.version === "8.4.26"),
      {
        "bom-ref": "pkg:generic/php@8.4.26",
        type: "platform",
        name: "php",
        version: "8.4.26",
        purl: "pkg:generic/php@8.4.26",
        cpe: "cpe:2.3:a:php:php:8.4.26:*:*:*:*:*:*:*",
      },
    );
    // NVD puts a pre-release suffix in the CPE update field.
    assert.deepStrictEqual(
      runtimes.find((component) => component.version === "8.6.0RC3"),
      {
        "bom-ref": "pkg:generic/php@8.6.0RC3",
        type: "platform",
        name: "php",
        version: "8.6.0RC3",
        purl: "pkg:generic/php@8.6.0RC3",
        cpe: "cpe:2.3:a:php:php:8.6.0:rc3:*:*:*:*:*:*",
      },
    );
    for (const component of [cli, fpm, libphp]) {
      assert.ok(
        result.dependenciesList.some(
          (dependency) =>
            dependency.ref === component["bom-ref"] &&
            dependency.dependsOn.includes("pkg:generic/php@8.4.26"),
        ),
        `${component["bom-ref"]} links to the PHP runtime`,
      );
    }
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
});

it("getOSPackages() records unpackaged Node.js and .NET runtimes and the Brotli decoders compiled into native files", async () => {
  // Synthetic rootfs and trivy BOM built here. The decoder strings are the
  // error-name layouts of real builds: upstream C 1.1+ (`_ERROR_FORMAT_*`),
  // Debian's 1.0.9 and .NET's bare names, and the fix's BLOCK_SWITCH name.
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-brotli-rootfs-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-brotli-trivy-"));
  const bomJsonFile = path.join(trivyTempDir, "trivy-bom.json");
  const packagePurl =
    "pkg:deb/debian/libbrotli1@1.0.9-2%2Bb6?arch=amd64&distro=debian-12";
  const packageRef = decodeURIComponent(packagePurl);
  const unpatched =
    "\0_ERROR_FORMAT_EXUBERANT_NIBBLE\0_ERROR_FORMAT_RESERVED\0";
  const patched = `${unpatched}_ERROR_FORMAT_BLOCK_SWITCH\0`;
  const nodeBinary = (version, decoder) =>
    Buffer.from(
      `https://nodejs.org/download/release/v${version}/node-v${version}-headers.tar.gz\0node.js/v${version}\0${decoder}`,
      "latin1",
    );
  const sourceOf = (component) =>
    component.properties
      ?.find((prop) => prop.name === "internal:SrcFile")
      ?.value?.replaceAll("\\", "/");
  const props = (component, prefix) =>
    Object.fromEntries(
      (component?.properties || [])
        .filter((prop) => prop.name.startsWith(prefix))
        .map((prop) => [prop.name, prop.value]),
    );
  const put = (relativePath, content) => {
    mkdirSync(path.join(rootfs, path.dirname(relativePath)), {
      recursive: true,
    });
    writeFileSync(path.join(rootfs, relativePath), content, { mode: 0o755 });
  };
  try {
    put("usr/local/bin/node", nodeBinary("24.22.0", unpatched));
    put("opt/node22/bin/node", nodeBinary("22.23.4", patched));
    put("usr/local/bin/tool", "#!/bin/sh\n");
    // An unpackaged brotli command: its file component is pkg:generic/brotli,
    // which the shared decoder component must not collide with.
    put("usr/local/bin/brotli", unpatched);
    put(
      "usr/local/lib/python3.12/site-packages/_brotli.cpython-312-x86_64-linux-gnu.so",
      unpatched,
    );
    put(
      "usr/local/lib/python3.12/site-packages/numpy/_core.cpython-312-x86_64-linux-gnu.so",
      "no decoder here",
    );
    put(
      "usr/local/lib/php/extensions/no-debug-non-zts-20230831/brotli.so",
      unpatched,
    );
    put("usr/local/bundle/gems/brotli-0.8.0/lib/brotli/brotli.so", unpatched);
    put(
      "usr/share/dotnet/shared/Microsoft.NETCore.App/8.0.32/libSystem.IO.Compression.Native.so",
      "\0EXUBERANT_NIBBLE\0RESERVED\0",
    );
    put(
      "usr/share/dotnet/shared/Microsoft.NETCore.App/8.0.32/Microsoft.NETCore.App.deps.json",
      readFileSync(
        testDataPath("brotli-exposure/dotnet/Microsoft.NETCore.App.deps.json"),
      ),
    );
    // Owned by libbrotli1: identified by its package, never probed.
    put("usr/lib/x86_64-linux-gnu/libbrotlidec.so.1.0.9", unpatched);
    put(
      "etc/os-release",
      "ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n",
    );
    writeFileSync(
      bomJsonFile,
      JSON.stringify({
        metadata: { tools: [] },
        components: [
          {
            "bom-ref": packageRef,
            name: "libbrotli1",
            purl: packagePurl,
            properties: [
              {
                name: "aquasecurity:trivy:PkgID",
                value: "libbrotli1@1.0.9-2+b6",
              },
              { name: "aquasecurity:trivy:PkgType", value: "deb" },
              {
                name: "aquasecurity:trivy:InstalledFile",
                value: "/usr/lib/x86_64-linux-gnu/libbrotlidec.so.1.0.9",
              },
              { name: "aquasecurity:trivy:InstalledFileCount", value: "1" },
            ],
          },
        ],
        dependencies: [],
      }),
    );
    const originalTrivyCmd = process.env.TRIVY_CMD;
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables,
        collectSharedLibs,
        extractPathEnv: sinon
          .stub()
          .returns(["/usr/local/bin", "/opt/node22/bin"]),
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        multiChecksumFile: sinon.stub().resolves({
          md5: "a".repeat(32),
          sha1: "b".repeat(40),
          sha256: "c".repeat(64),
        }),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon.stub().callsFake((command) => {
          if (command === "ldd") {
            return { status: 1, stdout: "", stderr: "" };
          }
          return { status: 0, stdout: "", stderr: "" };
        }),
      },
    });
    const result = await getOSPackages(rootfs, {
      Env: ["PATH=/usr/local/bin:/opt/node22/bin"],
    });
    process.env.TRIVY_CMD = originalTrivyCmd;

    const allFiles = [
      ...result.executables,
      ...result.sharedLibs,
      ...result.nativeExtensionFiles,
      ...result.osPackageFiles,
    ];
    const fileAt = (source) =>
      allFiles.find((component) => sourceOf(component) === source);

    // One platform component per Node.js version, with its CPE.
    const nodeRuntimes = result.osPackages.filter((component) =>
      component.purl?.startsWith("pkg:generic/node@"),
    );
    assert.deepStrictEqual(
      nodeRuntimes.map((component) => [component.purl, component.cpe]).sort(),
      [
        [
          "pkg:generic/node@22.23.4",
          "cpe:2.3:a:nodejs:node.js:22.23.4:*:*:*:*:*:*:*",
        ],
        [
          "pkg:generic/node@24.22.0",
          "cpe:2.3:a:nodejs:node.js:24.22.0:*:*:*:*:*:*:*",
        ],
      ],
    );
    const node24 = fileAt("/usr/local/bin/node");
    assert.deepStrictEqual(props(node24, "cdx:node:"), {
      "cdx:node:buildVersion": "24.22.0",
      "cdx:node:buildVersionSource": "release-url",
      "cdx:node:releaseChannel": "release",
    });
    assert.deepStrictEqual(props(node24, "cdx:brotli:"), {
      "cdx:brotli:c:blockSwitchFix": "false",
      "cdx:brotli:c:evidence": "error-names",
    });
    assert.strictEqual(
      props(fileAt("/opt/node22/bin/node"), "cdx:brotli:")[
        "cdx:brotli:c:blockSwitchFix"
      ],
      "true",
    );
    assert.ok(
      result.dependenciesList.some(
        (dependency) =>
          dependency.ref === node24["bom-ref"] &&
          dependency.dependsOn.includes("pkg:generic/node@24.22.0"),
      ),
      "the node binary links to its runtime",
    );

    // The .NET runtime, named by its runtime pack.
    const dotnet = result.osPackages.find((component) =>
      component.purl?.startsWith("pkg:nuget/Microsoft.NETCore.App.Runtime."),
    );
    assert.strictEqual(
      dotnet?.purl,
      "pkg:nuget/Microsoft.NETCore.App.Runtime.linux-arm64@8.0.32",
    );

    // Extension modules become file components only when they hold a
    // decoder, each with its path so two brotli.so files stay apart.
    const php = fileAt(
      "/usr/local/lib/php/extensions/no-debug-non-zts-20230831/brotli.so",
    );
    const ruby = fileAt(
      "/usr/local/bundle/gems/brotli-0.8.0/lib/brotli/brotli.so",
    );
    assert.strictEqual(
      php?.purl,
      "pkg:generic/brotli.so#usr/local/lib/php/extensions/no-debug-non-zts-20230831/brotli.so",
    );
    assert.strictEqual(
      ruby?.purl,
      "pkg:generic/brotli.so#usr/local/bundle/gems/brotli-0.8.0/lib/brotli/brotli.so",
    );
    for (const component of [
      php,
      ruby,
      fileAt(
        "/usr/local/lib/python3.12/site-packages/_brotli.cpython-312-x86_64-linux-gnu.so",
      ),
      fileAt(
        "/usr/share/dotnet/shared/Microsoft.NETCore.App/8.0.32/libSystem.IO.Compression.Native.so",
      ),
    ]) {
      assert.deepStrictEqual(props(component, "cdx:brotli:"), {
        "cdx:brotli:c:blockSwitchFix": "false",
        "cdx:brotli:c:evidence": "error-names",
      });
    }
    assert.strictEqual(
      fileAt(
        "/usr/local/lib/python3.12/site-packages/numpy/_core.cpython-312-x86_64-linux-gnu.so",
      ),
      undefined,
      "an extension without a decoder does not grow the BOM",
    );
    // Extension modules are reported apart from sharedLibs, so the
    // unpackaged-library count is what the loader's directories hold.
    assert.ok(
      !result.sharedLibs.some((component) =>
        sourceOf(component)?.includes("site-packages"),
      ),
    );
    const brotliCli = fileAt("/usr/local/bin/brotli");
    assert.strictEqual(brotliCli?.purl, "pkg:generic/brotli");
    assert.strictEqual(
      props(brotliCli, "cdx:brotli:")["cdx:brotli:c:blockSwitchFix"],
      "false",
    );
    assert.deepStrictEqual(
      props(fileAt("/usr/local/bin/tool"), "cdx:brotli:"),
      {},
    );
    assert.deepStrictEqual(
      props(
        fileAt("/usr/lib/x86_64-linux-gnu/libbrotlidec.so.1.0.9"),
        "cdx:brotli:",
      ),
      {},
      "a package-owned library is left to its package",
    );

    // One brotli component that every embedding file depends on.
    const brotli = result.osPackages.find(
      (component) =>
        component["bom-ref"] ===
        "pkg:generic/brotli?vcs_url=git+https://github.com/google/brotli",
    );
    assert.deepStrictEqual(props(brotli, "cdx:brotli:"), {
      "cdx:brotli:embeddedCopies": "7",
      "cdx:brotli:unknownCopies": "0",
      "cdx:brotli:unpatchedCopies": "6",
    });
    assert.strictEqual(
      result.dependenciesList.filter((dependency) =>
        dependency.dependsOn?.includes(
          "pkg:generic/brotli?vcs_url=git+https://github.com/google/brotli",
        ),
      ).length,
      7,
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
});

it("getOSPackages() records a degradation when the Brotli probe reaches its cap", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-brotli-cap-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-brotli-cap-t-"));
  const unpatched = "\0_ERROR_FORMAT_EXUBERANT_NIBBLE\0";
  const put = (relativePath, content) => {
    mkdirSync(path.join(rootfs, path.dirname(relativePath)), {
      recursive: true,
    });
    writeFileSync(path.join(rootfs, relativePath), content, { mode: 0o755 });
  };
  const brotliDecoder = await import("../inventory/brotliDecoder.js");
  const recordDegradation = sinon.stub();
  try {
    put("usr/local/bin/one", unpatched);
    put("usr/local/bin/two", unpatched);
    put(
      "usr/local/lib/python3.12/site-packages/_brotli.cpython-312-x86_64-linux-gnu.so",
      unpatched,
    );
    put(
      "usr/local/lib/python3.12/site-packages/_cffi.cpython-312-x86_64-linux-gnu.so",
      unpatched,
    );
    writeFileSync(
      path.join(trivyTempDir, "trivy-bom.json"),
      JSON.stringify({ metadata: { tools: [] }, components: [] }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      moduleOverrides: {
        "../inventory/brotliDecoder.js": {
          ...brotliDecoder,
          MAX_BROTLI_PROBES: 1,
        },
        "../core/buildLedger.js": { recordDegradation },
      },
      utilsOverrides: {
        collectExecutables,
        collectSharedLibs,
        extractPathEnv: sinon.stub().returns(["/usr/local/bin"]),
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        multiChecksumFile: sinon.stub().resolves({
          md5: "a".repeat(32),
          sha1: "b".repeat(40),
          sha256: "c".repeat(64),
        }),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 1, stdout: "", stderr: "" }),
      },
    });
    const result = await getOSPackages(rootfs, {
      Env: ["PATH=/usr/local/bin"],
    });
    const capped = recordDegradation
      .getCalls()
      .filter((call) => call.args[0] === "binary.brotli-probe.capped");
    assert.strictEqual(capped.length, 1);
    assert.match(
      capped[0].args[1].detail,
      /left 1 executable\(s\) or librar\(ies\) and 1 extension module\(s\) unread/,
    );
    // What was read is still reported.
    assert.strictEqual(
      [...result.executables, ...result.nativeExtensionFiles].filter(
        (component) =>
          component.properties?.some(
            (prop) => prop.name === "cdx:brotli:c:blockSwitchFix",
          ),
      ).length,
      2,
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
});

it("getOSPackages() charges the Brotli probe's byte cap for files without a decoder", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-brotli-bytes-"));
  const trivyTempDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-brotli-bytes-t-"),
  );
  // No marker of any decoder: the probe reads the file to its end.
  const plain = "x".repeat(64);
  const put = (relativePath) => {
    mkdirSync(path.join(rootfs, path.dirname(relativePath)), {
      recursive: true,
    });
    writeFileSync(path.join(rootfs, relativePath), plain, { mode: 0o755 });
  };
  const brotliDecoder = await import("../inventory/brotliDecoder.js");
  const recordDegradation = sinon.stub();
  try {
    put("usr/local/bin/one");
    put("usr/local/bin/two");
    put(
      "usr/local/lib/python3.12/site-packages/_brotli.cpython-312-x86_64-linux-gnu.so",
    );
    put(
      "usr/local/lib/python3.12/site-packages/_cffi.cpython-312-x86_64-linux-gnu.so",
    );
    writeFileSync(
      path.join(trivyTempDir, "trivy-bom.json"),
      JSON.stringify({ metadata: { tools: [] }, components: [] }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      moduleOverrides: {
        "../inventory/brotliDecoder.js": {
          ...brotliDecoder,
          // One file uses the whole budget.
          MAX_BROTLI_PROBE_BYTES: plain.length,
        },
        "../core/buildLedger.js": { recordDegradation },
      },
      utilsOverrides: {
        collectExecutables,
        collectSharedLibs,
        extractPathEnv: sinon.stub().returns(["/usr/local/bin"]),
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        multiChecksumFile: sinon.stub().resolves({
          md5: "a".repeat(32),
          sha1: "b".repeat(40),
          sha256: "c".repeat(64),
        }),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 1, stdout: "", stderr: "" }),
      },
    });
    await getOSPackages(rootfs, { Env: ["PATH=/usr/local/bin"] });
    const capped = recordDegradation
      .getCalls()
      .filter((call) => call.args[0] === "binary.brotli-probe.capped");
    assert.strictEqual(capped.length, 1);
    assert.match(
      capped[0].args[1].detail,
      /left 1 executable\(s\) or librar\(ies\) and 2 extension module\(s\) unread/,
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
});

it("getOSPackages() probes at most 64 PHP-named files per scan", async () => {
  // Synthetic rootfs built here: 65 PHP-named files with the same marker.
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-php-cap-"));
  const trivyTempDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-php-cap-trivy-"),
  );
  const marker = (version) => `X-Powered-By: PHP/${version}\0`;
  try {
    mkdirSync(path.join(rootfs, "usr/local/bin"), { recursive: true });
    mkdirSync(path.join(rootfs, "etc"), { recursive: true });
    for (let i = 0; i <= 64; i++) {
      writeFileSync(
        path.join(rootfs, `usr/local/bin/php${i}`),
        Buffer.from(marker("8.4.26")),
      );
    }
    writeFileSync(
      path.join(rootfs, "etc/os-release"),
      "ID=alpine\nVERSION_ID=3.24.0\n",
    );
    const originalTrivyCmd = process.env.TRIVY_CMD;
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables,
        collectSharedLibs,
        extractPathEnv: sinon.stub().returns(["/usr/local/bin"]),
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        multiChecksumFile: sinon.stub().resolves({
          md5: "a".repeat(32),
          sha1: "b".repeat(40),
          sha256: "c".repeat(64),
        }),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const result = await getOSPackages(rootfs, {
      Env: ["PATH=/usr/local/bin"],
    });
    process.env.TRIVY_CMD = originalTrivyCmd;

    const probed = result.executables.filter((component) =>
      (component.properties || []).some(
        (prop) => prop.name === "cdx:php:buildVersion",
      ),
    );
    assert.strictEqual(probed.length, 64);
    assert.strictEqual(
      result.osPackages.filter((component) => component.type === "platform")
        .length,
      1,
      "one runtime for the single version",
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
});

it("getOSPackages() keeps package-owned file paths inside the root filesystem", async () => {
  const tempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-"));
  const rootfs = path.join(tempDir, "rootfs");
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-"));
  const packagePurl = "pkg:apk/alpine/demo@1.0-r0?distro=alpine-3.20";
  const unitDir = path.join("etc", "systemd", "system");
  try {
    mkdirSync(path.join(rootfs, "usr", "bin"), { recursive: true });
    mkdirSync(path.join(rootfs, "etc"), { recursive: true });
    writeFileSync(path.join(rootfs, "usr", "bin", "demo"), "#!/bin/sh\n");
    writeFileSync(
      path.join(rootfs, "etc", "os-release"),
      "ID=alpine\nVERSION_ID=3.20.0\n",
    );
    // Files of the host, next to the root filesystem and not inside it.
    mkdirSync(path.join(tempDir, unitDir), { recursive: true });
    writeFileSync(path.join(tempDir, "host-secret"), "secret");
    writeFileSync(
      path.join(tempDir, unitDir, "host.service"),
      "[Service]\nExecStart=/usr/bin/host --token secret\n",
    );
    writeFileSync(
      path.join(trivyTempDir, "trivy-bom.json"),
      JSON.stringify({
        metadata: { tools: [] },
        components: [
          {
            "bom-ref": decodeURIComponent(packagePurl),
            name: "demo",
            purl: packagePurl,
            properties: [
              { name: "aquasecurity:trivy:PkgType", value: "apk" },
              ...[
                "usr/bin/demo",
                "../host-secret",
                "/../host-secret",
                "usr/bin/../../../host-secret",
                "..\\host-secret",
                "../etc/systemd/system/host.service",
              ].map((value) => ({
                name: "aquasecurity:trivy:InstalledFile",
                value,
              })),
              { name: "aquasecurity:trivy:InstalledFileCount", value: "6" },
            ],
          },
        ],
        dependencies: [],
      }),
    );
    const multiChecksumFile = sinon.stub().resolves({
      md5: "a".repeat(32),
      sha1: "b".repeat(40),
      sha256: "c".repeat(64),
    });
    const { getOSPackages } = await loadBinaryModule({
      pluginsOverrides: {
        resolvePluginBinary: sinon
          .stub()
          .callsFake((tool) =>
            tool === "trivy" ? "/usr/bin/true" : undefined,
          ),
      },
      utilsOverrides: {
        extractPathEnv: sinon.stub().returns(["/usr/bin"]),
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        multiChecksumFile,
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon.stub().callsFake((command) => ({
          status: command === "ldd" ? 1 : 0,
          stdout: "",
          stderr: "",
        })),
      },
    });
    const result = await getOSPackages(rootfs, { Env: ["PATH=/usr/bin"] });

    assert.deepStrictEqual(
      result.osPackageFiles.map(
        (component) =>
          component.properties.find((prop) => prop.name === "internal:SrcFile")
            ?.value,
      ),
      ["/usr/bin/demo"],
    );
    assert.deepStrictEqual(result.services, []);
    // Nothing but the files of the root filesystem is opened.
    assert.deepStrictEqual(
      multiChecksumFile.args.map((args) => args[1]),
      [
        path.join(rootfs, "usr", "bin", "demo"),
        path.join(rootfs, "etc", "os-release"),
      ],
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
  }
});

// A synthetic rootfs, and the trivy BOM that says which package owns which of
// its files. Every file is built here: the markers stand in for the
// X-Powered-By string a compiled PHP carries. Tests of one file run
// concurrently, so trivy is named through the plugin stub and not through
// TRIVY_CMD, which every test of the process would share.
async function scanPhpRootfs({
  files,
  links = {},
  packages = [],
  components = [],
  osRelease,
  binPaths = ["/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/usr/sbin"],
}) {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-php-owned-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-php-owned-t-"));
  try {
    for (const [file, version] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(rootfs, file)), { recursive: true });
      writeFileSync(
        path.join(rootfs, file),
        Buffer.from(`X-Powered-By: PHP/${version}\0`),
      );
    }
    for (const [link, target] of Object.entries(links)) {
      mkdirSync(path.dirname(path.join(rootfs, link)), { recursive: true });
      symlinkSync(target, path.join(rootfs, link));
    }
    mkdirSync(path.join(rootfs, "etc"), { recursive: true });
    writeFileSync(path.join(rootfs, "etc/os-release"), osRelease);
    writeFileSync(
      path.join(trivyTempDir, "trivy-bom.json"),
      JSON.stringify({
        metadata: { tools: [] },
        components: components.concat(
          packages.map(
            ({ purl, name, pkgType, installedFiles, ghostFiles = [] }) => ({
              "bom-ref": decodeURIComponent(purl),
              name,
              purl,
              properties: [
                { name: "aquasecurity:trivy:PkgType", value: pkgType },
                ...installedFiles.map((value) => ({
                  name: "aquasecurity:trivy:InstalledFile",
                  value,
                })),
                ...ghostFiles.map((value) => ({
                  name: "aquasecurity:trivy:GhostInstalledFile",
                  value,
                })),
                {
                  name: "aquasecurity:trivy:InstalledFileCount",
                  value: `${installedFiles.length}`,
                },
              ],
            }),
          ),
        ),
        dependencies: [],
      }),
    );
    const { getOSPackages } = await loadBinaryModule({
      pluginsOverrides: {
        resolvePluginBinary: sinon
          .stub()
          .callsFake((tool) =>
            tool === "trivy" ? "/usr/bin/true" : undefined,
          ),
      },
      utilsOverrides: {
        collectExecutables,
        collectSharedLibs,
        extractPathEnv: sinon.stub().returns(binPaths),
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        multiChecksumFile: sinon.stub().resolves({
          md5: "a".repeat(32),
          sha1: "b".repeat(40),
          sha256: "c".repeat(64),
        }),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon.stub().callsFake((command) => ({
          status: command === "ldd" ? 1 : 0,
          stdout: "",
          stderr: "",
        })),
      },
    });
    return await getOSPackages(rootfs, {
      Env: [`PATH=${binPaths.join(":")}`],
    });
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
  }
}

// A Windows host names rootfs files with its own separator: /usr\local\bin.
const phpSourceOf = (component) =>
  component.properties
    ?.find((prop) => prop.name === "internal:SrcFile")
    ?.value?.replaceAll("\\", "/");
const allPhpComponents = (result) => [
  ...result.osPackages,
  ...result.osPackageFiles,
  ...result.executables,
  ...result.sharedLibs,
];

it("getOSPackages() leaves PHP that a package owns to its package, whichever manager owns it", async () => {
  const cases = [
    {
      manager: "dpkg",
      osRelease: "ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n",
      version: "8.2.35",
      pkgType: "debian",
      purl: "pkg:deb/debian/php8.2-cli@8.2.35-1~deb12u1?arch=amd64&distro=debian-12",
      name: "php8.2-cli",
      files: [
        "/usr/bin/php8.2",
        "/usr/sbin/php-fpm8.2",
        "/usr/lib/apache2/modules/libphp8.2.so",
      ],
    },
    {
      manager: "apk",
      osRelease: "ID=alpine\nVERSION_ID=3.23.7\n",
      version: "8.4.27",
      pkgType: "alpine",
      purl: "pkg:apk/alpine/php84@8.4.27-r0?arch=x86_64&distro=alpine-3.23.7",
      name: "php84",
      files: ["/usr/bin/php84", "/usr/sbin/php-fpm84"],
    },
    {
      manager: "rpm",
      osRelease: 'ID="almalinux"\nVERSION_ID="9.8"\n',
      version: "8.0.30",
      pkgType: "alma",
      purl: "pkg:rpm/almalinux/php-cli@8.0.30-8.el9?arch=x86_64&distro=almalinux-9.8",
      name: "php-cli",
      files: [
        "/usr/bin/php",
        "/usr/bin/phpdbg",
        "/usr/sbin/php-fpm",
        "/usr/lib64/httpd/modules/libphp.so",
      ],
    },
  ];
  for (const testCase of cases) {
    const result = await scanPhpRootfs({
      osRelease: testCase.osRelease,
      files: Object.fromEntries(
        testCase.files.map((file) => [file.slice(1), testCase.version]),
      ),
      packages: [
        {
          purl: testCase.purl,
          name: testCase.name,
          pkgType: testCase.pkgType,
          installedFiles: testCase.files,
        },
      ],
    });
    const label = testCase.manager;
    // The package is PHP's identity, as the OS inventory already emits it.
    assert.ok(
      result.osPackages.some(
        (component) =>
          component.name === testCase.name &&
          component.purl.startsWith(testCase.purl.split("?")[0]),
      ),
      `${label}: the package component is kept`,
    );
    assert.deepStrictEqual(
      result.osPackages.filter(
        (component) =>
          component.type === "platform" ||
          component.purl?.startsWith("pkg:generic/php@"),
      ),
      [],
      `${label}: no generic PHP runtime for package-owned PHP`,
    );
    assert.deepStrictEqual(
      allPhpComponents(result).flatMap((component) =>
        (component.properties || []).filter((prop) =>
          prop.name.startsWith("cdx:php:"),
        ),
      ),
      [],
      `${label}: no cdx:php properties on package-owned PHP`,
    );
    assert.ok(
      result.dependenciesList.every(
        (dependency) =>
          !dependency.ref.startsWith("pkg:generic/php@") &&
          !(dependency.dependsOn || []).some((ref) =>
            ref.startsWith("pkg:generic/php@"),
          ),
      ),
      `${label}: no edge to a generic PHP runtime`,
    );
    // Owned files are the package's, not unpackaged executables or libraries.
    assert.deepStrictEqual(
      [...result.executables, ...result.sharedLibs].map(phpSourceOf),
      [],
      `${label}: nothing is left unpackaged`,
    );
    assert.deepStrictEqual(
      result.osPackageFiles.map(phpSourceOf).sort(),
      [...testCase.files].sort(),
      `${label}: the owned files are listed as the package's`,
    );
  }
});

it("getOSPackages() leaves a PHP in a Nix store to Nix, though Trivy lists no Nix package", async () => {
  // Nix-built images put store directories on the PATH, so the store binary is
  // an executable the scan finds directly.
  const result = await scanPhpRootfs({
    osRelease: "ID=debian\nVERSION_ID=12\n",
    files: {
      "nix/store/0abc-php-8.4.27/bin/php": "8.4.27",
      "usr/local/sbin/php-fpm": "8.3.30",
    },
    binPaths: ["/nix/store/0abc-php-8.4.27/bin", "/usr/local/sbin"],
    packages: [],
  });
  // Only the source build in /usr/local/sbin is nobody's.
  assert.deepStrictEqual(
    result.osPackages
      .filter((component) => component.type === "platform")
      .map((component) => component.purl),
    ["pkg:generic/php@8.3.30"],
  );
  assert.deepStrictEqual(
    allPhpComponents(result)
      .filter((component) =>
        (component.properties || []).some(
          (prop) => prop.name === "cdx:php:buildVersion",
        ),
      )
      .map(phpSourceOf),
    ["/usr/local/sbin/php-fpm"],
  );
});

it("getOSPackages() keeps a source-built PHP next to a package-owned one apart", async () => {
  const result = await scanPhpRootfs({
    osRelease: "ID=debian\nVERSION_ID=12\n",
    files: {
      "usr/bin/php8.2": "8.2.35",
      "usr/local/bin/php": "8.4.27",
      "usr/local/sbin/php-fpm": "8.4.27",
    },
    packages: [
      {
        purl: "pkg:deb/debian/php8.2-cli@8.2.35-1~deb12u1?arch=amd64&distro=debian-12",
        name: "php8.2-cli",
        pkgType: "debian",
        installedFiles: ["/usr/bin/php8.2"],
      },
    ],
  });
  // Only the files no package owns are read and identified.
  assert.deepStrictEqual(
    result.osPackages
      .filter((component) => component.type === "platform")
      .map((component) => [component.purl, component.version]),
    [["pkg:generic/php@8.4.27", "8.4.27"]],
  );
  assert.deepStrictEqual(
    result.executables
      .filter((component) =>
        component.properties.some((prop) => prop.name === "cdx:php:sapi"),
      )
      .map(phpSourceOf)
      .sort(),
    ["/usr/local/bin/php", "/usr/local/sbin/php-fpm"],
  );
  const owned = result.osPackageFiles.find(
    (component) => phpSourceOf(component) === "/usr/bin/php8.2",
  );
  assert.ok(owned);
  assert.deepStrictEqual(
    (owned.properties || []).filter((prop) => prop.name.startsWith("cdx:php:")),
    [],
  );
});

// ---------------------------------------------------------------------------
// OBOM and container scan agree on the purl of a package.
//
// `cdxgen -t docker <image>` and `obom` run inside that image must name a
// package the same way. Each case below gives the container scan the trivy
// output recorded from a real image (the fixtures in test/data), and gives the
// OBOM builder the rows osquery, or the apk reader, returned for the same
// image, against the os-release of that image.
// ---------------------------------------------------------------------------
const PARITY_CASES = [
  {
    title: "Ubuntu 24.04 (deb)",
    osRelease: readFileSync(testDataPath("os-release-ubuntu"), "utf-8"),
    trivyBom: "bom-ubuntu-trivy.json",
    category: "deb_packages",
    queryObj: { purlType: "deb", query: "select * from deb_packages;" },
    rows: "osquery-deb-ubuntu.json",
    purlPrefix: "pkg:deb/",
    expected: {
      bsdutils:
        "pkg:deb/ubuntu/bsdutils@1:2.39.3-9ubuntu6.6?arch=amd64&distro=ubuntu-24.04&distro_name=noble&epoch=1",
      "php-common":
        "pkg:deb/ubuntu/php-common@2:93ubuntu2?arch=all&distro=ubuntu-24.04&distro_name=noble&epoch=2",
      libc6:
        "pkg:deb/ubuntu/libc6@2.39-0ubuntu8.9?arch=amd64&distro=ubuntu-24.04&distro_name=noble",
      "libstdc++6":
        "pkg:deb/ubuntu/libstdc%2B%2B6@14.2.0-4ubuntu2~24.04.1?arch=amd64&distro=ubuntu-24.04&distro_name=noble",
    },
  },
  {
    title: "AlmaLinux 9.8 (rpm)",
    osRelease: readFileSync(testDataPath("os-release-almalinux"), "utf-8"),
    trivyBom: "bom-almalinux-trivy.json",
    category: "rpm_packages",
    queryObj: { purlType: "rpm", query: "select * from rpm_packages;" },
    rows: "osquery-rpm-almalinux.json",
    purlPrefix: "pkg:rpm/",
    expected: {
      "openssl-libs":
        "pkg:rpm/almalinux/openssl-libs@1:3.5.8-1.el9_8?arch=x86_64&distro=almalinux-9.8&epoch=1",
      tar: "pkg:rpm/almalinux/tar@2:1.34-13.el9_8?arch=x86_64&distro=almalinux-9.8&epoch=2",
      acl: "pkg:rpm/almalinux/acl@2.4.0-1.el9_8?arch=x86_64&distro=almalinux-9.8",
    },
  },
  {
    // Trivy does not recognise Mageia and writes its packages without a purl.
    // The rows hold what `rpm -qa` prints in the same image.
    title: "Mageia 9 (rpm, unknown to trivy)",
    osRelease: readFileSync(testDataPath("os-release-mageia"), "utf-8"),
    trivyBom: "bom-mageia-trivy.json",
    category: "rpm_packages",
    queryObj: { purlType: "rpm", query: "select * from rpm_packages;" },
    rows: "osquery-rpm-mageia.json",
    purlPrefix: "pkg:rpm/",
    expected: {
      bash: "pkg:rpm/mageia/bash@5.2.15-2.mga9?arch=x86_64&distro=mageia-9",
      glibc:
        "pkg:rpm/mageia/glibc@6:2.36-59.mga9?arch=x86_64&distro=mageia-9&epoch=6",
      "gpg-pubkey":
        "pkg:rpm/mageia/gpg-pubkey@80420f66-4d4fe123?distro=mageia-9",
    },
  },
  {
    title: "Alpine 3.24 (apk)",
    osRelease: readFileSync(testDataPath("os-release-alpine"), "utf-8"),
    trivyBom: "bom-alpine-trivy.json",
    category: "apk_packages",
    apkDatabase: "apk-installed-alpine",
    apkLocation: path.join("lib", "apk", "db", "installed"),
    purlPrefix: "pkg:apk/",
    expected: {
      php84:
        "pkg:apk/alpine/php84@8.4.27-r0?arch=x86_64&distro=alpine-3.24.3&distro_name=alpine-3.24",
    },
  },
  {
    title: "Wolfi (apk, apk-tools 2)",
    osRelease: readFileSync(testDataPath("os-release-wolfi"), "utf-8"),
    trivyBom: "bom-wolfi-trivy.json",
    category: "apk_packages",
    apkDatabase: "apk-installed-wolfi",
    apkLocation: path.join("lib", "apk", "db", "installed"),
    purlPrefix: "pkg:apk/",
    expected: {
      "wolfi-baselayout":
        "pkg:apk/wolfi/wolfi-baselayout@20230201-r30?arch=x86_64&distro=wolfi-20230201",
    },
  },
  {
    title: "Alpaquita (apk, apk-tools 3, database under /var/lib)",
    osRelease: "ID=alpaquita\nID_LIKE=alpine\nVERSION_ID=stream\n",
    trivyBom: "bom-alpaquita-trivy.json",
    category: "apk_packages",
    apkDatabase: "alpaquita-installed",
    apkLocation: path.join("var", "lib", "apk", "db", "installed"),
    purlPrefix: "pkg:apk/",
    expected: {
      "apk-tools":
        "pkg:apk/alpaquita/apk-tools@3.0.7-r1?arch=aarch64&distro=alpaquita-stream",
    },
  },
];

// The packages `getOSPackages` makes of a trivy rootfs scan, as it makes them
// for a container image: binary packages only, the source packages it adds
// for vulnerability matching left out.
async function containerScanPackages(rootfs, trivyBomName, purlPrefix) {
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-parity-"));
  try {
    writeFileSync(
      path.join(trivyTempDir, "trivy-bom.json"),
      readFileSync(testDataPath(trivyBomName)),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        extractPathEnv: sinon.stub().returns([]),
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const result = await getOSPackages(rootfs, {});
    return new Map(
      result.osPackages
        .filter(
          (pkg) =>
            pkg.purl?.startsWith(purlPrefix) && !pkg.tags?.includes("source"),
        )
        .map((pkg) => [pkg.name, pkg]),
    );
  } finally {
    rmSync(trivyTempDir, { recursive: true, force: true });
    delete process.env.TRIVY_CMD;
  }
}

// The components the OBOM builds on a host whose os-release is the rootfs's.
async function obomPackages(rootfs, testCase) {
  const { getDistroInfo } = await import("../inventory/osinfo.js");
  const evidenceUtils = await esmock(
    "../inventory/evidenceUtils.js",
    {},
    {
      "../inventory/osinfo.js": { getDistroInfo: () => getDistroInfo(rootfs) },
    },
  );
  let components;
  if (testCase.apkDatabase) {
    const { readApkInstalledDb } = await import(
      "../inventory/apkInstalledDb.js"
    );
    const { state, packages } = readApkInstalledDb({
      rootPath: rootfs,
      platform: "linux",
    });
    assert.strictEqual(state, "ok", `${testCase.title}: the apk database`);
    components = evidenceUtils.convertApkPackages(packages);
  } else {
    components = evidenceUtils.convertOSQueryResults(
      testCase.category,
      testCase.queryObj,
      JSON.parse(readFileSync(testDataPath(testCase.rows), "utf-8")),
    );
  }
  return new Map(components.map((component) => [component.name, component]));
}

function buildParityRootfs(testCase) {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-parity-"));
  mkdirSync(path.join(rootfs, "etc"), { recursive: true });
  writeFileSync(path.join(rootfs, "etc", "os-release"), testCase.osRelease);
  if (testCase.apkDatabase) {
    const location = path.join(rootfs, testCase.apkLocation);
    mkdirSync(path.dirname(location), { recursive: true });
    writeFileSync(
      location,
      readFileSync(testDataPath(testCase.apkDatabase), "utf-8"),
    );
  }
  return rootfs;
}

it("getOSPackages() leaves the architecture out of the purl of a package that has none", async () => {
  // trivy writes arch=None for an rpm key record such as gpg-pubkey.
  const almalinux = PARITY_CASES.find((c) => c.title.startsWith("AlmaLinux"));
  const rawTrivy = JSON.parse(
    readFileSync(testDataPath(almalinux.trivyBom), "utf-8"),
  ).components.find((c) => c.name === "gpg-pubkey");
  assert.ok(rawTrivy.purl.includes("arch=None"), rawTrivy.purl);
  const rootfs = buildParityRootfs(almalinux);
  try {
    const container = await containerScanPackages(
      rootfs,
      almalinux.trivyBom,
      almalinux.purlPrefix,
    );
    const key = container.get("gpg-pubkey");
    assert.strictEqual(
      key.purl,
      "pkg:rpm/almalinux/gpg-pubkey@b86b3716-61e69f29?distro=almalinux-9.8",
    );
    assert.strictEqual(key["bom-ref"], decodeURIComponent(key.purl));
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
  }
});

it("getOSPackages() links the packages of a distro that trivy does not recognise", async () => {
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-"));
  const rootfs = buildParityRootfs(
    PARITY_CASES.find((c) => c.title.startsWith("Mageia")),
  );
  try {
    const trivyBom = JSON.parse(
      readFileSync(testDataPath("bom-mageia-trivy.json"), "utf-8"),
    );
    // A Go module from a local path has no purl, in any distro.
    trivyBom.components.push({
      "bom-ref": "local-module",
      type: "library",
      name: "./local",
      version: "v1.0.0",
      properties: [
        { name: "aquasecurity:trivy:PkgID", value: "./local@v1.0.0" },
        { name: "aquasecurity:trivy:PkgType", value: "gomod" },
      ],
    });
    writeFileSync(
      path.join(trivyTempDir, "trivy-bom.json"),
      JSON.stringify(trivyBom),
    );
    const { getOSPackages } = await loadBinaryModule({
      pluginsOverrides: {
        resolvePluginBinary: sinon
          .stub()
          .callsFake((name) => (name === "trivy" ? "trivy-test" : undefined)),
      },
      utilsOverrides: {
        extractPathEnv: sinon.stub().returns([]),
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const { osPackages, dependenciesList, allTypes } = await getOSPackages(
      rootfs,
      {},
    );
    assert.deepStrictEqual(allTypes, ["mageia", "mageia-9", "rpm"]);
    assert.ok(
      osPackages.every((pkg) => pkg.purl.startsWith("pkg:rpm/mageia/")),
    );
    const refs = new Set(osPackages.map((pkg) => pkg["bom-ref"]));
    for (const { ref, dependsOn } of dependenciesList) {
      assert.ok(refs.has(ref), ref);
      for (const dependency of dependsOn) {
        assert.ok(refs.has(dependency), dependency);
      }
    }
    assert.deepStrictEqual(
      dependenciesList.find(({ ref }) => ref.includes("/bash@")).dependsOn,
      [
        "pkg:rpm/mageia/glibc@6:2.36-59.mga9?arch=x86_64&distro=mageia-9&epoch=6",
      ],
    );
    const source = osPackages.find((pkg) => pkg.name === "openssl");
    assert.deepStrictEqual(source.tags, ["source"]);
    assert.strictEqual(
      source.purl,
      "pkg:rpm/mageia/openssl@3.0.22-1.mga9?arch=src&distro=mageia-9",
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
  }
});

for (const testCase of PARITY_CASES) {
  it(`names every package of ${testCase.title} the same in an OBOM and a container scan`, async () => {
    const rootfs = buildParityRootfs(testCase);
    try {
      const container = await containerScanPackages(
        rootfs,
        testCase.trivyBom,
        testCase.purlPrefix,
      );
      const obom = await obomPackages(rootfs, testCase);
      assert.ok(container.size > 0, "the container scan found packages");
      // The OBOM sees every package the recorded container scan saw.
      for (const [name, containerPackage] of container) {
        const obomPackage = obom.get(name);
        assert.ok(obomPackage, `${name} is in the OBOM`);
        assert.strictEqual(obomPackage.purl, containerPackage.purl, name);
        assert.strictEqual(
          obomPackage["bom-ref"],
          containerPackage["bom-ref"],
          name,
        );
        assert.strictEqual(obomPackage.version, containerPackage.version, name);
      }
      if (!testCase.apkDatabase) {
        // The rows were picked as the same packages as the trivy fixture.
        assert.strictEqual(obom.size, container.size);
      }
    } finally {
      rmSync(rootfs, { recursive: true, force: true });
    }
  });

  it(`keeps the container scan's purls of ${testCase.title} as they are`, async () => {
    const rootfs = buildParityRootfs(testCase);
    try {
      const container = await containerScanPackages(
        rootfs,
        testCase.trivyBom,
        testCase.purlPrefix,
      );
      for (const [name, purl] of Object.entries(testCase.expected)) {
        assert.strictEqual(container.get(name)?.purl, purl, name);
      }
    } finally {
      rmSync(rootfs, { recursive: true, force: true });
    }
  });
}

it("dropRedundantSourceComponents() matches a source shadow whatever arch it names", async () => {
  const { dropRedundantSourceComponents } = await loadBinaryModule();
  const installed = {
    name: "ruby3.2",
    version: "3.2.3-1ubuntu0.24.04.8",
    purl: "pkg:deb/ubuntu/ruby3.2@3.2.3-1ubuntu0.24.04.8?arch=arm64&distro=ubuntu-24.04",
  };
  // The shadow made from ruby3.2-doc, whose source package is ruby3.2
  const shadow = {
    name: "ruby3.2",
    version: "3.2.3-1ubuntu0.24.04.8",
    purl: "pkg:deb/ubuntu/ruby3.2@3.2.3-1ubuntu0.24.04.8?arch=source&distro=ubuntu-24.04",
    tags: ["source"],
  };
  const otherSource = {
    name: "ruby-defaults",
    version: "1:3.2~ubuntu1",
    purl: "pkg:deb/ubuntu/ruby-defaults@1:3.2~ubuntu1?arch=source&distro=ubuntu-24.04&epoch=1",
    tags: ["source"],
  };
  const pkgList = [shadow, installed, otherSource];
  dropRedundantSourceComponents(pkgList);
  assert.deepStrictEqual(
    pkgList.map((comp) => comp.purl),
    [installed.purl, otherSource.purl],
  );
});

it("getOSPackages() reads a file once however many links name it", async () => {
  if (process.platform === "win32") {
    return;
  }
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-links-"));
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-links-"));
  const packagePurl = "pkg:apk/alpine/demo@1.0-r0?distro=alpine-3.20";
  const originalTrivyCmd = process.env.TRIVY_CMD;
  const multiChecksumFile = sinon.stub().resolves({
    md5: "a".repeat(32),
    sha1: "b".repeat(40),
    sha256: "c".repeat(64),
  });
  try {
    mkdirSync(path.join(rootfs, "usr", "lib"), { recursive: true });
    mkdirSync(path.join(rootfs, "opt", "demo"), { recursive: true });
    mkdirSync(path.join(rootfs, "etc"), { recursive: true });
    writeFileSync(
      path.join(rootfs, "etc", "os-release"),
      "ID=alpine\nVERSION_ID=3.20.0\n",
    );
    // One library under three names, and a second library.
    writeFileSync(path.join(rootfs, "usr", "lib", "libdemo.so.1"), "demo");
    symlinkSync("libdemo.so.1", path.join(rootfs, "usr", "lib", "libdemo.so"));
    linkSync(
      path.join(rootfs, "usr", "lib", "libdemo.so.1"),
      path.join(rootfs, "usr", "lib", "libdemo-hard.so"),
    );
    writeFileSync(path.join(rootfs, "usr", "lib", "libother.so"), "other");
    // One package-owned file under three names.
    writeFileSync(path.join(rootfs, "opt", "demo", "data"), "data");
    symlinkSync("data", path.join(rootfs, "opt", "demo", "data-link"));
    linkSync(
      path.join(rootfs, "opt", "demo", "data"),
      path.join(rootfs, "opt", "demo", "data-hard"),
    );
    writeFileSync(
      path.join(trivyTempDir, "trivy-bom.json"),
      JSON.stringify({
        metadata: { tools: [] },
        components: [
          {
            "bom-ref": decodeURIComponent(packagePurl),
            name: "demo",
            purl: packagePurl,
            properties: [
              { name: "aquasecurity:trivy:PkgID", value: "demo@1.0-r0" },
              { name: "aquasecurity:trivy:PkgType", value: "apk" },
              ...["data", "data-link", "data-hard"].map((name) => ({
                name: "aquasecurity:trivy:InstalledFile",
                value: `/opt/demo/${name}`,
              })),
            ],
          },
        ],
        dependencies: [],
      }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables: sinon.stub().returns([]),
        collectSharedLibs,
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        multiChecksumFile,
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon.stub().callsFake((command) => {
          if (command === "ldd") {
            return { status: 1, stdout: "", stderr: "" };
          }
          return { status: 0, stdout: "", stderr: "" };
        }),
      },
    });
    const result = await getOSPackages(rootfs, {});
    const hashedPaths = multiChecksumFile
      .getCalls()
      .map((call) => path.relative(rootfs, call.args[1]).replaceAll("\\", "/"));
    assert.strictEqual(
      hashedPaths.filter((hashedPath) => hashedPath.startsWith("opt/demo/"))
        .length,
      1,
    );
    assert.strictEqual(
      hashedPaths.filter((hashedPath) => hashedPath.startsWith("usr/lib/"))
        .length,
      2,
    );
    // Every name is still a component with the digests of its file.
    assert.strictEqual(result.osPackageFiles.length, 3);
    assert.strictEqual(result.sharedLibs.length, 4);
    for (const component of [...result.osPackageFiles, ...result.sharedLibs]) {
      assert.deepStrictEqual(component.hashes, [
        { alg: "MD5", content: "a".repeat(32) },
        { alg: "SHA-1", content: "b".repeat(40) },
        { alg: "SHA-256", content: "c".repeat(64) },
      ]);
    }
    assert.notStrictEqual(
      result.sharedLibs[0].hashes,
      result.sharedLibs[1].hashes,
    );
  } finally {
    if (originalTrivyCmd === undefined) {
      delete process.env.TRIVY_CMD;
    } else {
      process.env.TRIVY_CMD = originalTrivyCmd;
    }
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
  }
});

it("getOSPackages() keeps credentials of unit files and repository files out of the inventory", async () => {
  if (process.platform === "win32") {
    return;
  }
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-secrets-"));
  const trivyTempDir = mkdtempSync(
    path.join(tmpdir(), "cdxgen-trivy-secrets-"),
  );
  const packagePurl = "pkg:apk/alpine/demo@1.0-r0?distro=alpine-3.20";
  const originalTrivyCmd = process.env.TRIVY_CMD;
  const unitFile = "/etc/systemd/system/demo.service";
  try {
    mkdirSync(path.join(rootfs, "etc", "systemd", "system"), {
      recursive: true,
    });
    mkdirSync(path.join(rootfs, "etc", "apt", "sources.list.d"), {
      recursive: true,
    });
    writeFileSync(
      path.join(rootfs, "etc", "os-release"),
      "ID=alpine\nVERSION_ID=3.20.0\n",
    );
    writeFileSync(
      path.join(rootfs, unitFile),
      [
        "[Unit]",
        "Description=Demo https://svc:unit-desc-secret@api.example.test/v1",
        "[Service]",
        "ExecStart=/usr/bin/demo --db-password=unit-arg-secret --upstream https://svc:unit-url-secret@api.example.test/v1?token=unit-query-secret",
        "ExecStartPre=/usr/bin/curl -H 'Authorization: Bearer unit-bearer-secret' https://api.example.test/ready",
      ].join("\n"),
    );
    writeFileSync(
      path.join(rootfs, "etc", "apt", "sources.list"),
      "deb https://repouser:repo-pass-secret@apt.example.test/debian stable main\n",
    );
    writeFileSync(
      path.join(trivyTempDir, "trivy-bom.json"),
      JSON.stringify({
        metadata: { tools: [] },
        components: [
          {
            "bom-ref": decodeURIComponent(packagePurl),
            name: "demo",
            purl: packagePurl,
            properties: [
              { name: "aquasecurity:trivy:PkgID", value: "demo@1.0-r0" },
              { name: "aquasecurity:trivy:PkgType", value: "apk" },
              { name: "aquasecurity:trivy:InstalledFile", value: unitFile },
            ],
          },
        ],
        dependencies: [],
      }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables: sinon.stub().returns([]),
        collectSharedLibs: sinon.stub().returns([]),
        extractPathEnv: sinon.stub().returns([]),
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        multiChecksumFile: sinon.stub().resolves({
          md5: "a".repeat(32),
          sha1: "b".repeat(40),
          sha256: "c".repeat(64),
        }),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon.stub().callsFake((command) => ({
          status: command === "ldd" ? 1 : 0,
          stdout: "",
          stderr: "",
        })),
      },
    });
    const result = await getOSPackages(rootfs, { Env: [] });
    assert.strictEqual(result.services.length, 1);
    const serialized = JSON.stringify([result.services, result.osPackages]);
    for (const secret of [
      "unit-desc-secret",
      "unit-arg-secret",
      "unit-url-secret",
      "unit-query-secret",
      "unit-bearer-secret",
      "repo-pass-secret",
    ]) {
      assert.ok(!serialized.includes(secret), `${secret} must not be emitted`);
    }
    const execStart = result.services[0].properties.find(
      (property) => property.name === "cdx:service:ExecStart",
    )?.value;
    assert.ok(execStart.startsWith("/usr/bin/demo --db-password"), execStart);
    const repoUrl = result.osPackages
      .flatMap((component) => component.properties || [])
      .find((property) => property.name === "cdx:os:repo:url")?.value;
    assert.strictEqual(repoUrl, "https://apt.example.test/debian");
  } finally {
    if (originalTrivyCmd === undefined) {
      delete process.env.TRIVY_CMD;
    } else {
      process.env.TRIVY_CMD = originalTrivyCmd;
    }
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
  }
});

it("createMergedUsrAlias() knows both names of a file only where /usr is merged", () => {
  if (process.platform === "win32") {
    return;
  }
  const root = mkdtempSync(path.join(tmpdir(), "cdxgen-usr-"));
  try {
    mkdirSync(path.join(root, "usr", "lib"), { recursive: true });
    mkdirSync(path.join(root, "usr", "bin"));
    mkdirSync(path.join(root, "bin"));
    symlinkSync("usr/lib", path.join(root, "lib"));
    // Arch Linux has no usr/sbin of its own.
    symlinkSync("usr/bin", path.join(root, "sbin"));
    symlinkSync("/opt/lib64", path.join(root, "lib64"));
    const alias = createMergedUsrAlias(root);
    assert.strictEqual(
      alias("lib/firmware/regulatory.db.p7s"),
      "usr/lib/firmware/regulatory.db.p7s",
    );
    assert.strictEqual(alias("usr/lib/ssl/a.pem"), "lib/ssl/a.pem");
    for (const other of [
      "bin/a",
      "usr/bin/a",
      "sbin/a",
      "usr/sbin/a",
      "lib64/a",
      "etc/lib/a",
    ]) {
      assert.strictEqual(alias(other), undefined, other);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

it("getOSPackages() names the packages of Red Hat Hardened Images as Red Hat does", async () => {
  // A dotted VERSION_ID is what a release of Enterprise Linux has.
  for (const version of ["20251124", "1.2"]) {
    const result = await scanPhpRootfs({
      osRelease: `ID="hummingbird"\nID_LIKE="fedora rhel"\nVERSION_ID="${version}"\n`,
      files: {},
      components: [
        {
          "bom-ref": "uuid-os",
          type: "operating-system",
          name: "none",
          properties: [
            { name: "aquasecurity:trivy:Class", value: "os-pkgs" },
            { name: "aquasecurity:trivy:Type", value: "none" },
          ],
        },
        ...["curl", "nodejs"].map((name) => ({
          "bom-ref": `uuid-${name}`,
          type: "library",
          name,
          version: "8.20.0-0.1.hum1",
          properties: [
            { name: "aquasecurity:trivy:PkgType", value: "none" },
            {
              name: "aquasecurity:trivy:PkgID",
              value: `${name}@8.20.0-0.1.hum1.x86_64`,
            },
            ...(name === "nodejs"
              ? [
                  {
                    name: "aquasecurity:trivy:Modularitylabel",
                    value: "nodejs:20:81000:489197e6",
                  },
                ]
              : []),
          ],
        })),
      ],
    });
    assert.deepStrictEqual(
      result.osPackages.map(({ purl }) => purl).sort(),
      ["curl", "nodejs"].map(
        (name) =>
          `pkg:rpm/redhat/${name}@8.20.0-0.1.hum1?arch=x86_64&distro=hummingbird-${version}`,
      ),
    );
    for (const component of result.osPackages) {
      assert.strictEqual(component.group, "redhat");
      assert.strictEqual(
        component.properties.find(
          ({ name }) => name === "cdx:os:modularityLabel",
        )?.value,
        component.name === "nodejs" ? "nodejs:20:81000:489197e6" : undefined,
      );
    }
    assert.deepStrictEqual(
      [...result.allTypes].filter((type) =>
        /rhel|enterprise|bird-1$/.test(type),
      ),
      [],
    );
  }
});

// Scan a root with one package that lists `installedFiles`, and return the
// paths by what the scan says of them.
async function scanOwnedPaths({ files, links, installedFiles }) {
  const result = await scanPhpRootfs({
    osRelease: "ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n",
    binPaths: ["/usr/bin", "/usr/sbin", "/bin", "/sbin"],
    files: Object.fromEntries(files.map((file) => [file, "8.4.1"])),
    links,
    packages: [
      {
        name: "base",
        purl: "pkg:deb/debian/base@1.0?arch=arm64&distro=debian-12",
        pkgType: "debian",
        installedFiles,
      },
    ],
  });
  const paths = (components) =>
    components
      .map((component) => phpSourceOf(component).replace(/^\/+/, ""))
      .sort();
  return {
    unpackaged: paths([...result.executables, ...result.sharedLibs]),
    packaged: paths(result.osPackageFiles),
    owners: [...result.ownerByPath.keys()].sort(),
  };
}

it("getOSPackages() finds the package of a file through the links to its directory", async () => {
  if (process.platform === "win32") {
    return;
  }
  const found = await scanOwnedPaths({
    files: [
      "usr/bin/cat",
      "usr/bin/ldconfig",
      "usr/lib/libdemo.so.1",
      "opt/v2/bin/app",
      "bin2/reverse",
      "usr/bin/planted",
      "usr/lib/libplanted.so.1",
      "usr/bin/target",
    ],
    links: {
      bin: "usr/bin",
      sbin: "usr/sbin",
      lib: "usr/lib",
      "usr/sbin": "bin",
      "usr/bin/alias": "target",
      "opt/current": "/opt/v2",
      "usr/libexec/tools": "../../bin2",
    },
    installedFiles: [
      "/bin/cat",
      "/usr/sbin/ldconfig",
      "/lib/libdemo.so.1",
      "/opt/current/bin/app",
      "/usr/libexec/tools/reverse",
      "/bin/alias",
    ],
  });
  assert.deepStrictEqual(
    found.unpackaged,
    // A package owns the link `alias`, and not the file that it leads to.
    ["usr/bin/planted", "usr/bin/target", "usr/lib/libplanted.so.1"],
  );
  for (const owner of [
    "bin/cat",
    "usr/bin/cat",
    "usr/bin/ldconfig",
    "usr/lib/libdemo.so.1",
    "opt/v2/bin/app",
    "bin2/reverse",
  ]) {
    assert.ok(found.owners.includes(owner), owner);
  }
  assert.ok(!found.owners.some((owner) => owner.includes("planted")));
});

it("getOSPackages() finds packaged files in an image extracted without its links", async () => {
  const found = await scanOwnedPaths({
    files: [
      "usr/bin/cat",
      "usr/bin/ldconfig",
      "usr/lib/libdemo.so.1",
      "usr/bin/planted",
    ],
    installedFiles: [
      "/bin/cat",
      "/sbin/ldconfig",
      "/lib/libdemo.so.1",
      "/bin/not-there",
      `/bin/${"x".repeat(5000)}`,
      `/bin/${"y".repeat(5000)}/z`,
      "/bin/nul\0name",
    ],
  });
  assert.deepStrictEqual(found.unpackaged, ["usr/bin/planted"]);
  assert.deepStrictEqual(found.packaged, [
    "usr/bin/cat",
    "usr/bin/ldconfig",
    "usr/lib/libdemo.so.1",
  ]);
  assert.ok(found.owners.includes("bin/cat"));
  assert.ok(found.owners.includes("usr/bin/cat"));
});

it("getOSPackages() keeps /bin and /usr/bin apart where they are two directories", async () => {
  const found = await scanOwnedPaths({
    files: ["bin/cat", "usr/bin/cat", "usr/bin/gone"],
    installedFiles: ["/bin/cat", "/bin/gone"],
  });
  assert.deepStrictEqual(found.unpackaged, ["usr/bin/cat", "usr/bin/gone"]);
  assert.deepStrictEqual(found.packaged, ["bin/cat"]);
});

it("getOSPackages() names no installing package for an rpm ghost file", async () => {
  const scan = (ghostFiles) =>
    scanPhpRootfs({
      osRelease: "ID=fedora\nVERSION_ID=43\n",
      files: {
        "usr/bin/shipped": "8.4.1",
        "usr/bin/generated": "8.4.1",
        "etc/shared.conf": "8.4.1",
      },
      packages: [
        {
          name: "reserving",
          purl: "pkg:rpm/fedora/reserving@1.0-1.fc43?arch=x86_64&distro=fedora-43",
          pkgType: "fedora",
          installedFiles: [
            "/usr/bin/shipped",
            "/usr/bin/generated",
            "/etc/shared.conf",
          ],
          ghostFiles,
        },
        {
          name: "shipping",
          purl: "pkg:rpm/fedora/shipping@1.0-1.fc43?arch=x86_64&distro=fedora-43",
          pkgType: "fedora",
          installedFiles: ["/etc/shared.conf"],
        },
      ],
    });
  const marked = await scan(["/usr/bin/generated", "/etc/shared.conf"]);
  const refOf = (result, name) =>
    result.osPackages.find((component) => component.name === name)["bom-ref"];
  assert.deepStrictEqual(
    [...marked.ownerByPath].sort(),
    [
      ["etc/shared.conf", refOf(marked, "shipping")],
      ["usr/bin/shipped", refOf(marked, "reserving")],
    ],
    "the package that ships a file owns it, whichever reserves the path",
  );
  // A plugin that does not mark ghost files leaves the owners as listed.
  const unmarked = await scan([]);
  assert.deepStrictEqual(
    [...unmarked.ownerByPath].sort(),
    ["etc/shared.conf", "usr/bin/generated", "usr/bin/shipped"].map((file) => [
      file,
      refOf(unmarked, "reserving"),
    ]),
  );
  // The path stays packaged, and the mark is not copied to the package.
  for (const result of [marked, unmarked]) {
    assert.strictEqual(result.osPackageFiles.length, 3);
    assert.deepStrictEqual(result.executables, []);
    assert.ok(!JSON.stringify(result.osPackages).includes("GhostInstalled"));
  }
});

function copyFirmwareFixture(name) {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-"));
  cpSync(path.join("test", "data", "firmware", "linux", name), rootfs, {
    recursive: true,
  });
  return rootfs;
}

it("getOSPackages() reads an opkg database, its files and its firmware", async () => {
  const rootfs = copyFirmwareFixture("openwrt");
  const collectExecutables = sinon.stub().returns([]);
  try {
    const blob = path.join("lib", "firmware", "board.bin");
    mkdirSync(path.join(rootfs, "lib", "firmware"), { recursive: true });
    mkdirSync(path.join(rootfs, "usr", "bin"), { recursive: true });
    writeFileSync(path.join(rootfs, blob), "blob");
    writeFileSync(path.join(rootfs, "usr", "bin", "tcpdump"), "elf");
    writeFileSync(
      path.join(rootfs, "usr", "lib", "opkg", "info", "tcpdump.list"),
      "/usr/bin/tcpdump\n/lib/firmware/board.bin\n",
    );
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        collectExecutables,
        extractPathEnv: sinon.stub().returns(["/usr/bin"]),
        multiChecksumFile: sinon.stub().resolves({
          md5: "a".repeat(32),
          sha1: "b".repeat(40),
          sha256: "c".repeat(64),
        }),
      },
      pluginsOverrides: { resolvePluginBinary: sinon.stub().returns(null) },
    });
    const result = await getOSPackages(rootfs, { Env: [] });
    const packages = result.osPackages.filter((component) =>
      component.purl?.startsWith("pkg:generic/openwrt/"),
    );
    assert.strictEqual(packages.length, 9);
    const busybox = packages.find(({ name }) => name === "busybox");
    assert.deepStrictEqual(busybox.authors, [
      { name: "Felix Fietkau", email: "nbd@nbd.name" },
    ]);
    const tcpdump = packages.find(({ name }) => name === "tcpdump");
    assert.ok(
      tcpdump.properties.some(
        ({ name, value }) =>
          name === "cdx:firmware:diagnostic" &&
          value.startsWith("whence-missing: 1 firmware file is"),
      ),
    );
    assert.ok(result.allTypes.includes("opkg"));
    assert.ok(result.allTypes.includes("openwrt"));
    assert.ok(
      result.osPackageFiles.some(({ name }) => name === "tcpdump"),
      "a file of a package is a file component",
    );
    assert.strictEqual(
      result.ownerByPath.get("usr/bin/tcpdump"),
      tcpdump["bom-ref"],
    );
    // The files of the packages are not searched for unpackaged programs.
    assert.ok(
      collectExecutables.firstCall.args[2].includes("/usr/bin/tcpdump"),
    );
    assert.ok(
      result.dependenciesList.some(
        ({ ref, dependsOn }) =>
          ref === tcpdump["bom-ref"] && dependsOn?.length === 3,
      ),
    );
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
  }
});

// The rows that osquery 5.24.0 returns for two packages of archlinux:latest,
// and the entries of the pacman database they were read from.
const PACMAN_ROWS = [
  {
    arch: "x86_64",
    licenses: "GPL-2.0-or-later,LGPL-2.1-or-later",
    name: "glibc",
    source: "glibc",
    version: "2.44+r50+g1848099f063e-1",
  },
  {
    arch: "x86_64",
    licenses: "Zlib",
    name: "zlib",
    source: "zlib",
    version: "1:1.3.2-4",
  },
].map((row) => ({
  ...row,
  build_time: "1791808009",
  dbpath: "/var/lib/pacman",
  groups: "",
  install_reason: "dependency",
  install_time: "1792281600",
  size: "232676",
  url: "https://www.zlib.net/",
  validation: "pgp",
}));

function putPacmanRows(rootfs, rows) {
  for (const row of rows) {
    // A colon cannot be part of a file name on Windows.
    const entry = path.join(
      rootfs,
      "var/lib/pacman/local",
      `${row.name}-${row.version.replace(":", "_")}`,
    );
    mkdirSync(entry, { recursive: true });
    writeFileSync(
      path.join(entry, "desc"),
      `%NAME%\n${row.name}\n\n%VERSION%\n${row.version}\n\n%BASE%\n${row.source}\n\n%URL%\n${row.url}\n\n%ARCH%\n${row.arch}\n\n%BUILDDATE%\n${row.build_time}\n\n%INSTALLDATE%\n${row.install_time}\n\n%PACKAGER%\nDavid Runge <dvzrv@archlinux.org>\n\n%SIZE%\n${row.size}\n\n%REASON%\n1\n\n%LICENSE%\n${row.licenses.replaceAll(",", "\n")}\n\n%VALIDATION%\npgp\n\n%DEPENDS%\n${row.name === "zlib" ? "glibc" : "tzdata"}\n\n`,
    );
    writeFileSync(
      path.join(entry, "files"),
      `%FILES%\nusr/\nusr/lib/\nusr/lib/lib${row.name}.so\n\n`,
    );
  }
}

async function scanWithoutTrivy(rootfs, collectExecutables) {
  const { getOSPackages } = await loadBinaryModule({
    utilsOverrides: {
      collectExecutables,
      extractPathEnv: sinon.stub().returns(["/usr/bin"]),
      multiChecksumFile: sinon.stub().resolves({
        md5: "a".repeat(32),
        sha1: "b".repeat(40),
        sha256: "c".repeat(64),
      }),
    },
    pluginsOverrides: { resolvePluginBinary: sinon.stub().returns(null) },
  });
  return getOSPackages(rootfs, { Env: [] });
}

for (const vendor of ["arch", "manjaro"]) {
  it(`getOSPackages() names the pacman packages of ${vendor} as an OBOM does`, async () => {
    const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-"));
    const collectExecutables = sinon.stub().returns([]);
    try {
      mkdirSync(path.join(rootfs, "etc"), { recursive: true });
      mkdirSync(path.join(rootfs, "usr", "lib"), { recursive: true });
      writeFileSync(
        path.join(rootfs, "etc", "os-release"),
        `ID=${vendor}\nVERSION_ID=20261227.0.654923\n`,
      );
      writeFileSync(path.join(rootfs, "usr", "lib", "libzlib.so"), "elf");
      putPacmanRows(rootfs, PACMAN_ROWS);
      const result = await scanWithoutTrivy(rootfs, collectExecutables);
      const packages = result.osPackages.filter((component) =>
        component.purl?.startsWith("pkg:alpm/"),
      );
      const { getDistroInfo } = await import("../inventory/osinfo.js");
      const { convertOSQueryResults } = await esmock(
        "../inventory/evidenceUtils.js",
        {},
        {
          "../inventory/osinfo.js": {
            getDistroInfo: () => getDistroInfo(rootfs),
          },
        },
      );
      const rows = convertOSQueryResults(
        "pacman_packages",
        { purlType: "alpm" },
        PACMAN_ROWS,
      );
      const facts = (component) => ({
        purl: component.purl,
        ref: component["bom-ref"],
        version: component.version,
        licenses: component.licenses,
        externalReferences: component.externalReferences,
        properties: component.properties
          .filter(
            ({ name }) =>
              name !== "install_time" &&
              name !== "arch" &&
              !/^cdx:(?:osquery|gtfobins):/.test(name),
          )
          .map(({ name, value }) => `${name}=${value}`)
          .sort(),
      });
      assert.strictEqual(packages.length, 2);
      assert.deepStrictEqual(packages.map(facts), rows.map(facts));
      const zlib = packages.find(({ name }) => name === "zlib");
      assert.strictEqual(
        zlib.purl,
        `pkg:alpm/${vendor}/zlib@1:1.3.2-4?arch=x86_64`,
      );
      assert.deepStrictEqual(zlib.authors, [
        { name: "David Runge", email: "dvzrv@archlinux.org" },
      ]);
      assert.deepStrictEqual(result.allTypes, ["alpm", vendor].sort());
      assert.strictEqual(
        result.ownerByPath.get("usr/lib/libzlib.so"),
        zlib["bom-ref"],
      );
      assert.ok(
        result.osPackageFiles.some(({ name }) => name === "libzlib.so"),
      );
      assert.deepStrictEqual(result.sharedLibs, []);
      assert.ok(
        collectExecutables.firstCall.args[2].includes("/usr/lib/libzlib.so"),
      );
      assert.ok(
        result.dependenciesList.some(
          ({ ref, dependsOn }) =>
            ref === zlib["bom-ref"] && dependsOn?.[0].includes("/glibc@"),
        ),
      );
    } finally {
      rmSync(rootfs, { recursive: true, force: true });
    }
  });
}

it("getOSPackages() reads an xbps database and its files", async () => {
  const rootfs = mkdtempSync(path.join(tmpdir(), "cdxgen-rootfs-"));
  const database = path.join(rootfs, "var", "db", "xbps");
  const collectExecutables = sinon.stub().returns([]);
  try {
    mkdirSync(database, { recursive: true });
    mkdirSync(path.join(rootfs, "etc"), { recursive: true });
    mkdirSync(path.join(rootfs, "usr", "bin"), { recursive: true });
    writeFileSync(path.join(rootfs, "etc", "os-release"), 'ID="void"\n');
    writeFileSync(path.join(rootfs, "usr", "bin", "dash"), "elf");
    writeFileSync(
      path.join(database, "pkgdb-0.38.plist"),
      '<plist version="1.0"><dict><key>dash</key><dict><key>pkgver</key><string>dash-0.5.12_3</string><key>state</key><string>installed</string><key>maintainer</key><string>Enno Boland &lt;gottox@voidlinux.org&gt;</string></dict></dict></plist>',
    );
    writeFileSync(
      path.join(database, ".dash-files.plist"),
      '<plist version="1.0"><dict><key>files</key><array><dict><key>file</key><string>/usr/bin/dash</string></dict></array></dict></plist>',
    );
    const result = await scanWithoutTrivy(rootfs, collectExecutables);
    const dash = result.osPackages.find(({ name }) => name === "dash");
    assert.strictEqual(dash.purl, "pkg:generic/void/dash@0.5.12_3");
    assert.deepStrictEqual(dash.supplier, {
      name: "Enno Boland <gottox@voidlinux.org>",
    });
    assert.deepStrictEqual(result.allTypes, ["void", "xbps"]);
    assert.strictEqual(result.ownerByPath.get("usr/bin/dash"), dash["bom-ref"]);
    assert.ok(collectExecutables.firstCall.args[2].includes("/usr/bin/dash"));
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
  }
});

it("getOSPackages() does not repeat a package that trivy reported", async () => {
  const rootfs = copyFirmwareFixture("openwrt");
  const trivyTempDir = mkdtempSync(path.join(tmpdir(), "cdxgen-trivy-"));
  const purl = "pkg:deb/debian/libc@1.2.5-r4?arch=amd64&distro=debian-12";
  const originalTrivyCmd = process.env.TRIVY_CMD;
  try {
    writeFileSync(
      path.join(trivyTempDir, "trivy-bom.json"),
      JSON.stringify({
        metadata: { tools: [] },
        components: [
          {
            "bom-ref": decodeURIComponent(purl),
            name: "libc",
            version: "1.2.5-r4",
            purl,
          },
        ],
        dependencies: [],
      }),
    );
    process.env.TRIVY_CMD = "/usr/bin/true";
    const { getOSPackages } = await loadBinaryModule({
      utilsOverrides: {
        getTmpDir: sinon.stub().returns(path.dirname(trivyTempDir)),
        safeExistsSync: sinon
          .stub()
          .callsFake((filePath) => existsSync(filePath)),
        safeMkdtempSync: sinon.stub().returns(trivyTempDir),
        safeSpawnSync: sinon
          .stub()
          .returns({ status: 0, stdout: "", stderr: "" }),
      },
    });
    const result = await getOSPackages(rootfs, { Env: [] });
    const libc = result.osPackages.filter(({ name }) => name === "libc");
    assert.strictEqual(libc.length, 1);
    assert.match(libc[0].purl, /^pkg:deb\//);
    const busybox = result.dependenciesList.find(({ ref }) =>
      ref.startsWith("pkg:generic/openwrt/busybox@"),
    );
    assert.deepStrictEqual(busybox.dependsOn, [libc[0]["bom-ref"]]);
  } finally {
    if (originalTrivyCmd === undefined) {
      delete process.env.TRIVY_CMD;
    } else {
      process.env.TRIVY_CMD = originalTrivyCmd;
    }
    rmSync(rootfs, { recursive: true, force: true });
    rmSync(trivyTempDir, { recursive: true, force: true });
  }
});

it("getOSPackages() names the packages of an OpenWrt apk release and resolves its key", async () => {
  const rootfs = copyFirmwareFixture("openwrt-apk");
  try {
    const { publicKey } = generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
    });
    mkdirSync(path.join(rootfs, "etc", "apk", "keys"), { recursive: true });
    writeFileSync(
      path.join(rootfs, "etc", "apk", "keys", "openwrt.pem"),
      publicKey.export({ type: "spki", format: "pem" }),
    );
    const { getOSPackages } = await loadBinaryModule();
    const result = await getOSPackages(rootfs, { Env: [] });
    assert.strictEqual(
      result.osPackages.filter(({ purl }) =>
        purl?.startsWith("pkg:apk/openwrt/"),
      ).length,
      4,
    );
    const refs = new Set(result.osPackages.map((c) => c["bom-ref"]));
    const algorithmRefs = result.osPackages
      .map(
        ({ cryptoProperties }) =>
          cryptoProperties?.relatedCryptoMaterialProperties?.algorithmRef,
      )
      .filter(Boolean);
    assert.ok(algorithmRefs.length);
    assert.ok(algorithmRefs.every((ref) => refs.has(ref)));
  } finally {
    rmSync(rootfs, { recursive: true, force: true });
  }
});
