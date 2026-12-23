import { Buffer } from "node:buffer";
import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";

import { assert, it } from "poku";

import { createPackagePolicy } from "../core/packagePolicy.js";
import {
  classifyRegistry,
  detectInternalRoutes,
  goEnvFilePath,
  isAcceptableRoutePattern,
  readBunfigRoutes,
  readCargoLockRoutes,
  readComposerRoutes,
  readGemfileLockRoutes,
  readGemfileRoutes,
  readGoEnvFile,
  readGradleRoutes,
  readMavenGroupFilter,
  readNpmEnvRoutes,
  readNpmrcRoutes,
  readNugetRoutes,
  readPipConfig,
  readPipfileRoutes,
  readPnpmWorkspaceRoutes,
  readPodfileRoutes,
  readPyprojectRoutes,
  readSwiftRegistries,
  readYarnrcRoutes,
  readYarnrcYmlRoutes,
  registriesFor,
} from "./internalRoutes.js";

const HOST = "pkgs.corp.invalid";
const URL_ = `https://${HOST}/repo/`;

/** A project and a home directory, filled from `{ path: content }`. */
function fixture({ project = {}, home = {} } = {}) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-routes-"));
  const write = (base, files) => {
    mkdirSync(base, { recursive: true });
    for (const [name, content] of Object.entries(files)) {
      const file = join(base, ...name.split("/"));
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, content);
    }
  };
  write(join(root, "project"), project);
  write(join(root, "home"), home);
  return {
    project: join(root, "project"),
    home: join(root, "home"),
    done: () => rmSync(root, { recursive: true, force: true }),
  };
}

function detect(files, { env = {}, policyOptions = {}, roots } = {}) {
  const dirs = fixture(files);
  const policy = createPackagePolicy({ options: policyOptions, env: {} });
  try {
    const result = detectInternalRoutes({
      projectPath: roots ? roots(dirs) : dirs.project,
      policy,
      env,
      homeDir: dirs.home,
      nodePrefix: join(dirs.home, "node"),
      platform: "linux",
    });
    return { policy, result };
  } finally {
    dirs.done();
  }
}

const is = (policy, type, fullName) => {
  const slash = fullName.lastIndexOf("/");
  return policy.isInternal({
    type,
    namespace: slash < 0 ? "" : fullName.slice(0, slash),
    name: fullName.slice(slash + 1),
  });
};

function assertInternal(policy, type, internal, open) {
  for (const name of internal) {
    assert.ok(is(policy, type, name), `${type} ${name} should be internal`);
  }
  for (const name of open) {
    assert.strictEqual(
      is(policy, type, name),
      undefined,
      `${type} ${name} should not be internal`,
    );
  }
}

it("adds npm scopes of .npmrc, yarn, bun and pnpm, and no mirror", () => {
  const { policy, result } = detect({
    project: {
      ".npmrc": [
        "\uFEFFregistry=https://mirror.corp.invalid/",
        `@cdxcanary-npm:registry=${URL_}`,
        "@cdxcanary-public:registry=https://registry.npmjs.org/",
        "",
      ].join("\r\n"),
      "a/.yarnrc.yml": `npmScopes:\n  cdxcanary-berry:\n    npmRegistryServer: "${URL_}"\n  cdxcanary-token:\n    npmAuthToken: x\n`,
      "b/.yarnrc": `"@cdxcanary-classic:registry" "${URL_}"\nregistry "${URL_}"\n`,
      "c/bunfig.toml": `[install]\nregistry = "${URL_}"\n[install.scopes]\ncdxcanary-bun = { url = "${URL_}", token = "$TOKEN" }\n"@cdxcanary-bun2" = "${URL_}"\n`,
      "d/pnpm-workspace.yaml": `registries:\n  default: ${URL_}\n  "@cdxcanary-pnpm": ${URL_}\n`,
    },
  });
  assertInternal(
    policy,
    "npm",
    [
      "@cdxcanary-npm/a",
      "@cdxcanary-berry/a",
      "@cdxcanary-classic/a",
      "@cdxcanary-bun/a",
      "@cdxcanary-bun2/a",
      "@cdxcanary-pnpm/a",
    ],
    ["@cdxcanary-public/a", "@cdxcanary-token/a", "lodash", "@babel/core"],
  );
  assert.strictEqual(is(policy, "npm", "@cdxcanary-npm/a"), "npmrc-scope");
  assert.strictEqual(is(policy, "npm", "@cdxcanary-berry/a"), "yarnrc-scope");
  assert.strictEqual(is(policy, "npm", "@cdxcanary-bun/a"), "bunfig-scope");
  assert.strictEqual(policy.isTrustedHost(URL_), true);
  assert.strictEqual(policy.isTrustedHost("mirror.corp.invalid"), false);
  assert.strictEqual(result.rejected, 0);
});

it("reads the operator's configuration, and trusts its mirrors only there", () => {
  const { policy } = detect(
    {
      home: {
        ".npmrc":
          // biome-ignore lint/suspicious/noTemplateCurlyInString: the reference is the input
          "registry=https://mirror.corp.invalid/\n@cdxcanary-user:registry=${CDXCANARY_REGISTRY}\n@cdxcanary-off:registry=https://registry.npmjs.org/\n",
        "node/etc/npmrc": `@cdxcanary-global:registry=${URL_}\n`,
        ".config/pip/pip.conf":
          "[global]\nindex-url = https://pip.corp.invalid/simple\nextra-index-url =\n  https://pypi.org/simple\n",
        ".m2/settings.xml":
          "<settings><mirrors><mirror><id>all</id><mirrorOf>*</mirrorOf><url>https://maven.corp.invalid/m2</url></mirror></mirrors></settings>",
      },
    },
    {
      env: {
        CDXCANARY_REGISTRY: "https://env.corp.invalid/",
        "npm_config_@cdxcanary-env:registry": URL_,
      },
    },
  );
  assertInternal(
    policy,
    "npm",
    ["@cdxcanary-user/a", "@cdxcanary-global/a", "@cdxcanary-env/a"],
    ["@cdxcanary-off/a", "lodash"],
  );
  for (const host of ["mirror", "env", "pip", "maven"]) {
    assert.strictEqual(
      policy.isTrustedHost(`${host}.corp.invalid`),
      true,
      host,
    );
  }
  assert.strictEqual(policy.isTrustedHost("pypi.org"), false);
  assert.strictEqual(is(policy, "maven", "org.example/a"), undefined);
});

it("does not trust hosts of the project in secure or server mode", () => {
  const files = {
    project: { ".npmrc": `@cdxcanary:registry=${URL_}\n` },
    home: { ".npmrc": "@cdxcanary-user:registry=https://u.corp.invalid/\n" },
  };
  for (const policyOptions of [{ secureMode: true }, { serverMode: true }]) {
    const { policy } = detect(files, { policyOptions });
    assert.ok(is(policy, "npm", "@cdxcanary/a"));
    assert.strictEqual(policy.isTrustedHost(HOST), false);
    assert.strictEqual(policy.isTrustedHost("u.corp.invalid"), true);
  }
});

it("passes the origin of each route to the policy", () => {
  const dirs = fixture({
    project: { ".npmrc": `@cdxcanary:registry=${URL_}\n` },
    home: { ".npmrc": `@cdxcanary-user:registry=${URL_}\n` },
  });
  const calls = [];
  detectInternalRoutes({
    projectPath: dirs.project,
    policy: {
      detect: true,
      addDetected: (patterns, kind, details) =>
        calls.push([patterns, kind, details.fromProject]),
    },
    env: {},
    homeDir: dirs.home,
    nodePrefix: dirs.home,
    platform: "linux",
  });
  dirs.done();
  assert.deepStrictEqual(calls, [
    [["pkg:npm/@cdxcanary-user/"], "npmrc-scope", false],
    [["pkg:npm/@cdxcanary/"], "npmrc-scope", true],
  ]);
});

it("does nothing when detection is off", () => {
  const { policy, result } = detect(
    { project: { ".npmrc": `@cdxcanary:registry=${URL_}\n` } },
    { policyOptions: { internalPackageDetect: false } },
  );
  assert.strictEqual(result, undefined);
  assert.strictEqual(policy.active, false);
  assert.strictEqual(policy.isTrustedHost(HOST), false);
});

const nugetConfig = (sources, mapping) =>
  `<?xml version="1.0"?>\r\n<configuration>\r\n<packageSources>${sources}</packageSources>\r\n<packageSourceMapping>${mapping}</packageSourceMapping>\r\n</configuration>\r\n`;
const nugetSource = (key, url) => `<add key="${key}" value="${url}" />`;
const nugetMap = (key, ...patterns) =>
  `<packageSource key="${key}">${patterns.map((p) => `<package pattern="${p}" />`).join("")}</packageSource>`;

it("reads NuGet package source mapping", () => {
  const { policy } = detect({
    project: {
      "NuGet.Config": nugetConfig(
        nugetSource("nuget.org", "https://api.nuget.org/v3/index.json") +
          nugetSource("corp", `${URL_}index.json`) +
          nugetSource("folder", "..\\local-feed"),
        nugetMap("nuget.org", "*", "Cdxcanary.Shared") +
          nugetMap(
            "corp",
            "Cdxcanary.Lib.*",
            "Cdxcanary.Exact",
            "Cdxcanary.Shared",
          ) +
          nugetMap("folder", "Cdxcanary.Local.*") +
          nugetMap("missing", "Cdxcanary.Unknown.*"),
      ),
    },
  });
  assertInternal(
    policy,
    "nuget",
    [
      "Cdxcanary.Lib.Core",
      "Cdxcanary.Exact",
      "Cdxcanary.Local.A",
      "Cdxcanary.Unknown.A",
    ],
    ["Cdxcanary.Shared", "Newtonsoft.Json"],
  );
  assert.strictEqual(policy.isTrustedHost(HOST), true);
});

it("merges NuGet sources of the operator, and ignores a private catch-all", () => {
  const { policy, result } = detect({
    home: {
      ".nuget/NuGet/NuGet.Config": nugetConfig(
        nugetSource("corp", `${URL_}index.json`),
        "",
      ),
    },
    project: {
      "src/nuget.config": nugetConfig("", nugetMap("corp", "*", "Cdxcanary.*")),
    },
  });
  assertInternal(policy, "nuget", ["Cdxcanary.A"], ["Serilog", "Dapper"]);
  assert.strictEqual(result.rejected, 1);
  const { routes } = readNugetRoutes(
    nugetConfig(nugetSource("corp", URL_), nugetMap("corp", "*")),
  );
  assert.deepStrictEqual(routes[0].registries, [URL_]);
});

it("reads Cargo registries of dependencies and of the lock", () => {
  const { policy } = detect({
    project: {
      ".cargo/config.toml": `[registries.acme]\nindex = "sparse+${URL_}"\n[source.crates-io]\nreplace-with = "mirror"\n[source.mirror]\nregistry = "https://mirror.corp.invalid/"\n`,
      "Cargo.toml": `[dependencies]\ncdxcanary-direct = { version = "1", registry = "acme" }\nalias = { package = "cdxcanary-renamed", registry = "acme", version = "1" }\nserde_json = "1"\ncdxcanary-crates = { version = "1", registry = "crates-io" }\n[target.'cfg(unix)'.dev-dependencies]\ncdxcanary-target = { version = "1", registry = "unconfigured" }\n`,
      "Cargo.lock": `[[package]]\nname = "cdxcanary-locked"\nversion = "1.0.0"\nsource = "registry+${URL_}index"\n[[package]]\nname = "regex"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n`,
    },
  });
  assertInternal(
    policy,
    "cargo",
    [
      "cdxcanary-direct",
      "cdxcanary-renamed",
      "cdxcanary-target",
      "cdxcanary-locked",
    ],
    ["serde_json", "regex", "cdxcanary-crates", "alias"],
  );
  assert.strictEqual(policy.isTrustedHost(HOST), true);
  assert.strictEqual(policy.isTrustedHost("mirror.corp.invalid"), false);
  assert.strictEqual(readCargoLockRoutes("not toml [").routes.length, 0);
});

it("reads uv, Poetry, pdm and Pipfile indexes", () => {
  const { policy } = detect({
    project: {
      "pyproject.toml": `
[tool.uv.sources]
cdxcanary-uv = { index = "corp" }
cdxcanary-open = { index = "extra" }
cdxcanary-marked = { index = "corp", marker = "sys_platform == 'linux'" }
cdxcanary-mixed = [{ index = "corp" }, { index = "public" }]
torch = { index = "torch" }
[[tool.uv.index]]
name = "corp"
url = "${URL_}simple"
explicit = true
[[tool.uv.index]]
name = "extra"
url = "${URL_}extra"
[[tool.uv.index]]
name = "public"
url = "https://pypi.org/simple"
explicit = true
[[tool.uv.index]]
name = "torch"
url = "https://download.pytorch.org/whl/cpu"
explicit = true
`,
      "packages/poetry/pyproject.toml": `
[tool.poetry.dependencies]
cdxcanary-poetry = { version = "1", source = "corp" }
cdxcanary-primary = { version = "1", source = "main" }
[tool.poetry.group.dev.dependencies]
cdxcanary-group = { version = "1", source = "corp" }
[[tool.poetry.source]]
name = "corp"
url = "${URL_}simple"
priority = "explicit"
[[tool.poetry.source]]
name = "main"
url = "${URL_}main"
priority = "primary"
`,
      "packages/pdm/pyproject.toml": `
[[tool.pdm.source]]
name = "corp"
url = "${URL_}simple"
include_packages = ["cdxcanary-pdm", "cdxcanary-glob-*", "*"]
[[tool.pdm.source]]
name = "mirror"
url = "${URL_}mirror"
`,
      "packages/pipenv/Pipfile": `
[[source]]
name = "pypi"
url = "https://pypi.org/simple"
[[source]]
name = "corp"
url = "${URL_}simple"
[packages]
cdxcanary-pipenv = { version = "*", index = "corp" }
requests = { version = "*", index = "pypi" }
`,
    },
  });
  assertInternal(
    policy,
    "pypi",
    [
      "cdxcanary_uv",
      "cdxcanary-poetry",
      "cdxcanary-group",
      "cdxcanary-pdm",
      "cdxcanary-glob-a",
      "cdxcanary-pipenv",
    ],
    [
      "cdxcanary-open",
      "cdxcanary-marked",
      "cdxcanary-mixed",
      "cdxcanary-primary",
      "torch",
      "requests",
    ],
  );
  assert.strictEqual(is(policy, "pypi", "cdxcanary-uv"), "uv-index");
  assert.strictEqual(is(policy, "pypi", "cdxcanary-poetry"), "poetry-source");
  assert.strictEqual(is(policy, "pypi", "cdxcanary-pdm"), "pdm-source");
  assert.strictEqual(is(policy, "pypi", "cdxcanary-pipenv"), "pipfile-index");
});

it("does not count a Pipfile index that is the default source", () => {
  const { routes } = readPipfileRoutes(
    `[[source]]\nname = "mirror"\nurl = "${URL_}"\n[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\n[packages]\nrequests = { index = "mirror" }\n`,
  );
  assert.strictEqual(routes.length, 0);
});

it("reads Composer, Bundler, CocoaPods and SwiftPM routes", () => {
  const { policy } = detect({
    project: {
      "composer.json": JSON.stringify({
        repositories: [
          { type: "composer", url: URL_, only: ["cdxcanary/*"] },
          {
            type: "composer",
            url: URL_,
            only: ["cdxcanary-open/*"],
            canonical: false,
          },
          { type: "composer", url: URL_ },
          {
            type: "composer",
            url: "https://wpackagist.org",
            only: ["wpackagist-plugin/*"],
          },
        ],
      }),
      Gemfile: [
        'source "https://rubygems.org"',
        `source "${URL_}" do`,
        "  group :test do",
        '    gem "cdxcanary-block"',
        "  end",
        "end",
        `gem 'cdxcanary-inline', source: '${URL_}'`,
        'gem "rack"',
      ].join("\r\n"),
      "Gemfile.lock": `GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.0.0)\n\nGEM\n  remote: ${URL_}\n  specs:\n    cdxcanary-locked (1.0.0)\n      rake\n`,
      Podfile: `source 'https://cdn.cocoapods.org/'\nsource '${URL_}'\npod 'CdxcanaryPod', :source => '${URL_}'\npod 'Alamofire'\n`,
      ".swiftpm/configuration/registries.json": JSON.stringify({
        registries: {
          "[default]": { url: URL_ },
          cdxcanary: { url: URL_ },
        },
        version: 1,
      }),
    },
  });
  assertInternal(
    policy,
    "composer",
    ["cdxcanary/a"],
    ["cdxcanary-open/a", "wpackagist-plugin/akismet", "monolog/monolog"],
  );
  assertInternal(
    policy,
    "gem",
    ["cdxcanary-block", "cdxcanary-inline", "cdxcanary-locked"],
    ["rack", "rake"],
  );
  assertInternal(policy, "cocoapods", ["CdxcanaryPod"], ["Alamofire"]);
  assertInternal(policy, "swift", ["cdxcanary.LinkedList"], ["apple.nio"]);
});

it("treats a Gemfile.lock with one private source as a mirror", () => {
  const lock = `GEM\n  remote: ${URL_}\n  specs:\n    rack (3.0.0)\n`;
  assert.strictEqual(readGemfileLockRoutes(lock).routes.length, 0);
  const two = `GEM\n  remote: https://rubygems.org/\n  specs:\n\n${lock}`;
  assert.strictEqual(readGemfileLockRoutes(two).routes.length, 1);
  assert.strictEqual(
    readGemfileLockRoutes(two, { defaults: [URL_] }).routes.length,
    0,
  );
  const gemfile = `source "${URL_}"\nsource "${URL_}" do\n  gem "rack"\nend\n`;
  assert.strictEqual(readGemfileRoutes(gemfile).routes.length, 0);
});

it("reads Gradle exclusive content and Maven repository filters", () => {
  const { policy } = detect({
    project: {
      "settings.gradle.kts": `
dependencyResolutionManagement {
  repositories {
    // exclusiveContent { forRepository { mavenCentral() } filter { includeGroup("com.commented") } }
    exclusiveContent {
      forRepository {
        maven { url = uri("${URL_}maven") }
      }
      filter {
        includeGroup("com.cdxcanary")
        includeGroupAndSubgroups("com.cdxcanary.sub")
        includeGroupByRegex("com\\\\.cdxcanary\\\\.regex.*")
        includeModule("com.cdxcanary.mod", "one")
      }
    }
    exclusiveContent {
      forRepository { google() }
      filter { includeGroupByRegex("androidx.*") }
    }
    maven {
      url = uri("${URL_}other")
      content { includeGroup("com.cdxcanary.narrowed") }
    }
    mavenCentral()
  }
}
`,
      "pom.xml": `<project><repositories><repository><id>corp</id><url>${URL_}m2</url></repository></repositories></project>`,
      ".mvn/rrf/groupId-corp.txt":
        "# corp\r\ncom.cdxcanary.maven\r\norg.shared\r\n",
      ".mvn/rrf/groupId-central.txt": "org.shared\r\n",
    },
  });
  assertInternal(
    policy,
    "maven",
    [
      "com.cdxcanary/a",
      "com.cdxcanary.sub.deep/a",
      "com.cdxcanary.regex/a",
      "com.cdxcanary.mod/one",
      "com.cdxcanary.maven/a",
    ],
    [
      "com.commented/a",
      "com.cdxcanary.narrowed/a",
      "com.cdxcanary.mod/two",
      "org.shared/a",
      "androidx.core/core",
      "org.apache.commons/commons-lang3",
    ],
  );
  assert.strictEqual(
    is(policy, "maven", "com.cdxcanary.maven/a"),
    "maven-repository-filter",
  );
  assert.deepStrictEqual(readMavenGroupFilter("a.b\n!c\n#d\n"), ["a.b"]);
});

it("ignores a Maven group filter when Central has none", () => {
  const { policy } = detect({
    project: {
      "pom.xml": `<project><repositories><repository><id>corp</id><url>${URL_}</url></repository></repositories></project>`,
      ".mvn/rrf/groupId-corp.txt": "com.cdxcanary\n",
    },
  });
  assert.strictEqual(policy.active, false);
});

it("reads GOPRIVATE of the go env file, unless the environment sets it", () => {
  const home = {
    ".config/go/env":
      "GOPRIVATE=git.corp.invalid/*,*.cdxcanary.invalid,*,github.com\r\nGONOSUMDB=sum.corp.invalid\r\nGOPROXY=https://goproxy.corp.invalid,direct\r\n",
  };
  const { policy, result } = detect({ home });
  assertInternal(
    policy,
    "golang",
    [
      "git.corp.invalid/team/mod",
      "a.cdxcanary.invalid/mod",
      "sum.corp.invalid/mod",
    ],
    ["github.com/spf13/cobra", "golang.org/x/net"],
  );
  assert.strictEqual(result.rejected, 2);
  assert.strictEqual(policy.isTrustedHost("goproxy.corp.invalid"), true);
  const set = detect({ home }, { env: { GOPRIVATE: "x.invalid" } });
  assert.strictEqual(
    is(set.policy, "golang", "git.corp.invalid/team/mod"),
    undefined,
  );
  assert.strictEqual(goEnvFilePath({ GOENV: "off" }, "/h", "linux"), undefined);
  assert.strictEqual(
    goEnvFilePath({ APPDATA: "A" }, "/h", "win32"),
    join("A", "go", "env"),
  );
});

it("rejects broad patterns and public namespaces", () => {
  for (const pattern of [
    "pkg:npm/@types/",
    "pkg:npm/@babel/",
    "pkg:nuget/*",
    "pkg:nuget/Microsoft.",
    "pkg:nuget/Micro",
    "pkg:maven/com",
    "pkg:maven/com.",
    "pkg:maven/org.apache.commons/",
    "pkg:golang/github.com/",
    "pkg:golang/*",
    "pkg:golang/*.com*",
    "pkg:pypi/aw",
    "pkg:pypi/django",
    "pkg:pypi/google_",
    "pkg:composer/symfony/",
    "*",
  ]) {
    assert.strictEqual(isAcceptableRoutePattern(pattern), false, pattern);
  }
  for (const pattern of [
    "pkg:npm/@hp/",
    "pkg:npm/@acme/",
    "pkg:nuget/Acme.",
    "pkg:maven/com.acme/",
    "pkg:maven/io.github.acme/",
    "pkg:golang/github.com/acme/",
    "pkg:golang/*.corp.invalid*",
    "pkg:pypi/django-acme-auth",
  ]) {
    assert.strictEqual(isAcceptableRoutePattern(pattern), true, pattern);
  }
});

it("classifies registries without resolving references", () => {
  assert.strictEqual(
    classifyRegistry("https://registry.npmjs.org/").kind,
    "public",
  );
  assert.strictEqual(
    classifyRegistry("sparse+https://index.crates.io/").kind,
    "public",
  );
  assert.strictEqual(
    classifyRegistry("https://gitlab.com/api/v4/projects/1/packages/npm/").kind,
    "private",
  );
  assert.strictEqual(classifyRegistry("C:\\feeds\\local").kind, "local");
  // biome-ignore lint/suspicious/noTemplateCurlyInString: the reference is the input
  assert.strictEqual(classifyRegistry("https://${HOST}/").kind, "unknown");
  assert.strictEqual(classifyRegistry("%FEED%").kind, "unknown");
  assert.deepStrictEqual(
    classifyRegistry("https://u:p@a.corp.invalid:8443/x"),
    {
      kind: "private",
      host: "a.corp.invalid:8443",
    },
  );
});

it("answers which registry a name goes to", () => {
  const npm = readNpmrcRoutes(
    `registry=https://mirror.corp.invalid/\n@cdxcanary:registry=${URL_}\n`,
  );
  assert.deepStrictEqual(
    registriesFor(npm, { type: "npm", namespace: "@cdxcanary", name: "a" }),
    { registries: [URL_], exclusive: true },
  );
  assert.deepStrictEqual(registriesFor(npm, { type: "npm", name: "lodash" }), {
    registries: ["https://mirror.corp.invalid/"],
    exclusive: false,
  });
  const gems = readGemfileRoutes(`gem "rack", source: "${URL_}"\n`);
  assert.strictEqual(
    registriesFor(gems, { type: "gem", name: "rack-test" }).exclusive,
    false,
  );
});

it("tolerates malformed and empty input in every reader", () => {
  const readers = [
    readBunfigRoutes,
    readCargoLockRoutes,
    readComposerRoutes,
    readGemfileLockRoutes,
    readGemfileRoutes,
    readGoEnvFile,
    readGradleRoutes,
    readNpmrcRoutes,
    readNugetRoutes,
    readPipConfig,
    readPipfileRoutes,
    readPnpmWorkspaceRoutes,
    readPodfileRoutes,
    readPyprojectRoutes,
    readSwiftRegistries,
    readYarnrcRoutes,
    readYarnrcYmlRoutes,
  ];
  const inputs = [
    undefined,
    "",
    "null",
    "[",
    "<a><b>",
    "{{{{",
    "\0\uFFFD",
    "exclusiveContent {".repeat(2000),
    `a: &a [${"*a,".repeat(50)}]`,
    "[".repeat(100000),
  ];
  for (const reader of readers) {
    for (const input of inputs) {
      assert.ok(Array.isArray(reader(input).routes), reader.name);
    }
  }
  assert.strictEqual(readNpmEnvRoutes(undefined).routes.length, 0);
});

it("skips huge files, deep trees, dependency folders and links", () => {
  const dirs = fixture({
    project: {
      ".npmrc": `@cdxcanary-huge:registry=${URL_}\n${"#".repeat(1100000)}`,
      "node_modules/x/.npmrc": `@cdxcanary-vendored:registry=${URL_}\n`,
      "a/b/c/d/e/f/g/h/i/j/.npmrc": `@cdxcanary-deep:registry=${URL_}\n`,
      "Cargo.toml": Buffer.from([0xff, 0xfe, 0x00, 0x01]),
      "ok/.npmrc": `@cdxcanary-ok:registry=${URL_}\n`,
    },
    home: { "outside/.npmrc": `@cdxcanary-linked:registry=${URL_}\n` },
  });
  if (process.platform !== "win32") {
    symlinkSync(join(dirs.home, "outside"), join(dirs.project, "linkdir"));
    symlinkSync(
      join(dirs.home, "outside", ".npmrc"),
      join(dirs.project, ".yarnrc"),
    );
  }
  const policy = createPackagePolicy({ env: {} });
  const result = detectInternalRoutes({
    projectPath: [dirs.project, join(dirs.project, "missing")],
    policy,
    env: {},
    homeDir: dirs.home,
    nodePrefix: dirs.home,
    platform: "linux",
  });
  dirs.done();
  assertInternal(
    policy,
    "npm",
    ["@cdxcanary-ok/a"],
    [
      "@cdxcanary-huge/a",
      "@cdxcanary-vendored/a",
      "@cdxcanary-deep/a",
      "@cdxcanary-linked/a",
    ],
  );
  assert.strictEqual(result.truncated, true);
});

it("bounds the number of patterns", () => {
  const { policy, result } = detect({
    project: {
      ".npmrc": Array.from(
        { length: 2000 },
        (_, i) => `@cdxcanary-${i}:registry=${URL_}`,
      ).join("\n"),
    },
  });
  assert.strictEqual(result.truncated, true);
  assert.strictEqual(policy.summary().patternCounts["npmrc-scope"], 500);
});
