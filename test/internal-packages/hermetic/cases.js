/**
 * The cases of the hermetic harness, at least one per tool family.
 *
 * `control` lists what the run without protection has to send, so that a case
 * whose tool never ran fails as blind. A `routed` case has a configuration
 * that already sends internal names to a trusted host: there is no leak to see
 * without protection, so the protected run has to show the tool asking that
 * host.
 */

/** The Go fixtures hold module names only; these make `go` load them. */
const GO_SOURCES = {
  "go.mod": `module example.com/app

go 1.22

require (
	git.corp.invalid/cdxcanary/Billing v1.0.0
	git.corp.invalid/cdxcanary/billing/v2 v2.0.0
)
`,
  "main.go": `package main

import (
	_ "git.corp.invalid/cdxcanary/Billing"
	_ "git.corp.invalid/cdxcanary/billing/v2"
)

func main() {}
`,
};

const GO_PROXY = { host: /^proxy\.golang\.org$/, path: /cdxcanary/ };
const GO_SUMDB = { host: /^sum\.golang\.org$/, path: /cdxcanary/ };
const GO_PATTERNS = ["pkg:golang/git.corp.invalid/cdxcanary/"];

const GO_ALONE = [["go", "mod", "graph"]];

const goCase = (name, fixture, settings) => ({
  family: "go",
  name,
  fixture: `data:go/${fixture}`,
  drop: ["go.sum"],
  write: GO_SOURCES,
  ...settings,
});


const NPM_REGISTRY = /^registry\.npmjs\.org$/;
const JS_PATTERNS = ["@cdxcanary/", "cdxcanary-"];
const manifest = (extra = {}) =>
  JSON.stringify({
    name: "app",
    version: "1.0.0",
    dependencies: {
      "@cdxcanary/billing": "1.0.0",
      "cdxcanary-utils": "1.0.0",
      "left-pad": "1.3.0",
    },
    ...extra,
  });

/** A case on files written by the case itself. */
const written = (family, name, type, write, settings) => ({
  family,
  name,
  fixture: "hermetic:empty",
  projectType: [type],
  write,
  drop: ["README.md"],
  ...settings,
});

const jsCases = [
  ["npm", {}, /^npm\//],
  ["pnpm", { packageManager: "pnpm@12.29.0" }, /^pnpm\//],
  ["yarn", { packageManager: "yarn@1.22.22" }, /^yarn\//],
  ["yarn-berry", { packageManager: "yarn@4.19.0" }, /^$|^yarn|^node|^undici/],
  ["bun", { packageManager: "bun@1.5.0" }, /^Bun\//i],
].flatMap(([tool, extra, client]) => {
  const files = { "package.json": manifest(extra) };
  const routes = {
    npm: { ".npmrc": "registry=https://npm.corp.invalid/\n" },
    pnpm: { ".npmrc": "registry=https://npm.corp.invalid/\n" },
    yarn: { ".npmrc": "registry=https://npm.corp.invalid/\n" },
    "yarn-berry": {
      ".yarnrc.yml": 'npmRegistryServer: "https://npm.corp.invalid"\n',
    },
    bun: {
      "bunfig.toml": '[install]\nregistry = "https://npm.corp.invalid/"\n',
    },
  }[tool];
  return [
    written("js", `${tool}-unmapped`, "js", files, {
      patterns: JS_PATTERNS,
      names: ["cdxcanary-utils"],
      control: [{ client }],
    }),
    // cdxgen refuses a project's .yarnrc.yml that names a registry, so that
    // one is the user's.
    written("js", `${tool}-routed`, "js", tool === "yarn-berry" ? files : { ...files, ...routes }, {
      ...(tool === "yarn-berry" && { home: routes }),
      patterns: JS_PATTERNS,
      trustedHosts: ["npm.corp.invalid"],
      names: ["cdxcanary-utils"],
      routed: [{ host: /^npm\.corp\.invalid$/ }],
    }),
  ];
});

// Only the scope has a route, in a file that Yarn 1 reads and later ones do not.
// Those stop at the --ignore-scripts flag cdxgen adds, before they ask anything,
// so there is no case that runs one.
const scopeOnly = {
  ".npmrc": "@cdxcanary:registry=https://npm.corp.invalid/\n",
  "package.json": JSON.stringify({
    name: "app",
    version: "1.0.0",
    packageManager: "yarn@1.22.22",
    dependencies: { "@cdxcanary/billing": "1.0.0", "left-pad": "1.3.0" },
  }),
};
const scopeSettings = {
  patterns: ["@cdxcanary/"],
  trustedHosts: ["npm.corp.invalid"],
  names: ["@cdxcanary/billing"],
  routed: [{ host: /^npm\.corp\.invalid$/ }],
};
jsCases.push(
  written("js", "yarn-scope-only", "js", scopeOnly, {
    ...scopeSettings,
    reached: [{ host: /^registry\.yarnpkg\.com$/, path: /left-pad/ }],
  }),
);

const PYPI = /^pypi\.org$/;
const PY_PATTERNS = ["cdxcanary-"];
const pyproject = (tail = "") => `[project]
name = "app"
version = "1.0.0"
requires-python = ">=3.11"
dependencies = ["cdxcanary-billing==1.0.0", "requests==2.31.0"]
${tail}`;
const corpIndex = `
[[tool.uv.index]]
name = "corp"
url = "https://pypi.corp.invalid/simple"
default = true
`;

// cdxgen looks for nvm in an interactive shell, so a .bashrc of the user can
// stand in for it. Its npm function shows that this shell ran npm.
const NVM_SHELL = `nvm() { if [ "$1" = which ]; then echo /usr/local/bin/node; fi; }
npm() { curl -s -o /dev/null https://stub.example.com/nvm-shell-npm; command npm "$@"; }
`;
const nodeVersion = (name, settings) =>
  written(
    "js",
    name,
    "js",
    { "package.json": manifest() },
    {
      projectType: ["node20", "js"],
      home: { ".bashrc": NVM_SHELL },
      patterns: JS_PATTERNS,
      ...settings,
    },
  );
const YARN_DOWNLOAD = "https://stub.example.com/cdxcanary-yarn.js";

const toolVersionCases = [
  nodeVersion("node-version-unmapped", {
    control: [{ host: NPM_REGISTRY, path: /cdxcanary/ }],
  }),
  nodeVersion("node-version-routed", {
    write: {
      "package.json": manifest(),
      ".npmrc": "registry=https://npm.corp.invalid/\n",
    },
    trustedHosts: ["npm.corp.invalid"],
    routed: [{ host: /^npm\.corp\.invalid$/ }],
    reached: [{ path: /nvm-shell-npm/ }],
  }),
  // Corepack must not download the Yarn a project names. Without the settings
  // of cdxgen it does, which the control shows.
  written(
    "js",
    "corepack-download",
    "js",
    {
      "package.json": manifest({ packageManager: `yarn@${YARN_DOWNLOAD}` }),
      ".npmrc": "registry=https://npm.corp.invalid/\n",
    },
    {
      patterns: JS_PATTERNS,
      trustedHosts: ["npm.corp.invalid"],
      routed: [{ host: /^npm\.corp\.invalid$/, client: /^yarn\// }],
      env: { COREPACK_ENABLE_UNSAFE_CUSTOM_URLS: "1" },
      control: [{ host: /^stub\.example\.com$/, path: /cdxcanary-yarn/ }],
      controlCommands: [["yarn", "--version"]],
      controlMayFail: true,
    },
  ),
];

const pythonCases = [
  written(
    "python",
    "pip-unsafe",
    "python",
    { "requirements.txt": "cdxcanary_billing==1.0.0\nrequests==2.31.0\n" },
    {
      patterns: PY_PATTERNS,
      control: [{ host: PYPI, path: /cdxcanary/, client: /^pip\/|^uv\// }],
    },
  ),
  // The dependency tree of a failed install is recovered one package at a time.
  written(
    "python",
    "pip-per-package",
    "python",
    {
      "requirements.txt": "cdxcanary_billing==1.0.0\nrequests==999.0.0\n",
    },
    {
      args: ["--feature-flags", "safe-pip-install"],
      patterns: PY_PATTERNS,
      control: [{ host: PYPI, path: /cdxcanary/, client: /^pip\/|^uv\// }],
    },
  ),
  written(
    "python",
    "pip-routed",
    "python",
    {
      "requirements.txt":
        "--index-url https://pypi.corp.invalid/simple\ncdxcanary_billing==1.0.0\n",
    },
    {
      patterns: PY_PATTERNS,
      trustedHosts: ["pypi.corp.invalid"],
      routed: [{ host: /^pypi\.corp\.invalid$/, client: /^pip\/|^uv\// }],
    },
  ),
  written(
    "python",
    "uv-unsafe",
    "python",
    { "pyproject.toml": pyproject("\n[tool.uv]\n") },
    {
      patterns: PY_PATTERNS,
      control: [{ host: PYPI, path: /cdxcanary/, client: /^uv\// }],
    },
  ),
  written(
    "python",
    "uv-routed",
    "python",
    { "pyproject.toml": pyproject(corpIndex) },
    {
      patterns: PY_PATTERNS,
      trustedHosts: ["pypi.corp.invalid"],
      routed: [{ host: /^pypi\.corp\.invalid$/, client: /^uv\// }],
    },
  ),
  written(
    "python",
    "poetry-unsafe",
    "python",
    {
      "pyproject.toml": `[tool.poetry]
name = "app"
version = "1.0.0"
description = ""
authors = []

[tool.poetry.dependencies]
python = "^3.11"
cdxcanary-billing = "1.0.0"
`,
      "poetry.lock": `[[package]]
name = "cdxcanary-billing"
version = "1.0.0"
description = ""
optional = false
python-versions = "*"
groups = ["main"]
files = []

[metadata]
lock-version = "2.1"
python-versions = "^3.11"
content-hash = "5d76e0756118320ae91a7f2c1569ba6edc3ee222cffce1c36425a9ccfc4eb15f"
`,
    },
    {
      patterns: PY_PATTERNS,
      args: ["--deep"],
      drop: ["README.md"],
      control: [{ host: PYPI, path: /cdxcanary/, client: /poetry/i }],
    },
  ),
  written(
    "python",
    "pdm-unsafe",
    "python",
    {
      "pyproject.toml": pyproject("\n[tool.pdm]\ndistribution = false\n"),
      "pdm.lock": `[metadata]
groups = ["default"]
strategy = []
lock_version = "4.5.0"
content_hash = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

[[package]]
name = "cdxcanary-billing"
version = "1.0.0"
groups = ["default"]
files = []
`,
    },
    {
      patterns: PY_PATTERNS,
      args: ["--deep"],
      control: [{ host: PYPI, path: /cdxcanary/, client: /pdm|unearth/i }],
    },
  ),
  written(
    "python",
    "pipenv-unsafe",
    "python",
    {
      Pipfile: `[[source]]
url = "https://pypi.org/simple"
verify_ssl = true
name = "pypi"

[packages]
cdxcanary-billing = "==1.0.0"
`,
    },
    {
      patterns: PY_PATTERNS,
      control: [{ host: PYPI, path: /cdxcanary/ }],
    },
  ),
];


const MAVEN_CENTRAL = /^repo1?\.(maven\.apache|maven)\.org$|^repo\.maven\.apache\.org$/;
const MAVEN_HOMES = {
  3.8: "/opt/maven-3.8",
  3.9: "/opt/maven-3.9",
  "3.10": "/opt/maven-3.10",
  "4.0": "/opt/maven-4.0",
};
const mavenSettings = (mirrorOf) => ({
  ".m2/settings.xml": `<settings>
  <mirrors>
    <mirror>
      <id>corp</id>
      <mirrorOf>${mirrorOf}</mirrorOf>
      <url>https://maven.corp.invalid/maven2/</url>
    </mirror>
  </mirrors>
</settings>
`,
});

const mavenCases = Object.entries(MAVEN_HOMES).flatMap(([version, home]) => {
  const env = { MVN_CMD: `${home}/bin/mvn`, MAVEN_HOME: home };
  const fixture = "data:maven/parent-and-bom";
  return [
    // 3.8 and 3.9 are skipped; 3.10 and 4 run with a repository filter.
    {
      family: "maven",
      name: `maven-${version}-no-mirror`,
      fixture,
      env,
      control: [{ host: MAVEN_CENTRAL, path: /cdxcanary/, client: /Maven/ }],
      controlMayFail: true,
    },
    // Two repositories of the project, and one that a library declares.
    {
      family: "maven",
      name: `maven-${version}-repositories`,
      fixture: "hermetic:maven-routes",
      env,
      control: [
        { host: MAVEN_CENTRAL, path: /lib-declares-repository/, client: /Maven/ },
        { path: /transitive-lib/, client: /Maven/ },
      ],
      controlMayFail: true,
      ...(["3.10", "4.0"].includes(version) && {
        routed: [{ host: /^maven\.corp\.invalid$/, client: /Maven/ }],
        reached: [{ host: MAVEN_CENTRAL, path: /junit/, client: /Maven/ }],
      }),
    },
    {
      family: "maven",
      name: `maven-${version}-mirror-all`,
      fixture,
      env,
      home: mavenSettings("*"),
      trustedHosts: ["maven.corp.invalid"],
      routed: [{ host: /^maven\.corp\.invalid$/, client: /Maven/ }],
    },
    // The environment names a mirror of Central, and cdxgen widens it to
    // everything.
    {
      family: "maven",
      name: `maven-${version}-central-mirror-variable`,
      fixture,
      env: {
        ...env,
        MAVEN_CENTRAL_MIRROR: "https://maven.corp.invalid/maven2/",
      },
      trustedHosts: ["maven.corp.invalid"],
      routed: [{ host: /^maven\.corp\.invalid$/, client: /Maven/ }],
    },
  ];
});

// Maven 4 reads this file of the project, which here takes the mirror away.
mavenCases.push(
  written(
    "maven",
    "maven-4.0-project-properties",
    "maven",
    {
      ".mvn/maven.properties": "maven.user.settings=/tmp/none.xml\n",
      "pom.xml": `<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>app</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>io.cdxcanary</groupId>
      <artifactId>billing</artifactId>
      <version>1.0.0</version>
    </dependency>
  </dependencies>
</project>
`,
    },
    {
      env: { MVN_CMD: "/opt/maven-4.0/bin/mvn", MAVEN_HOME: "/opt/maven-4.0" },
      home: mavenSettings("*"),
      patterns: ["cdxcanary", "cdxcanary/", "pkg:maven/io.cdxcanary"],
      trustedHosts: ["maven.corp.invalid"],
      control: [{ host: MAVEN_CENTRAL, path: /cdxcanary/, client: /Maven/ }],
      controlMayFail: true,
    },
  ),
);

const PORTAL = /^plugins\.gradle\.org$/;
const gradleCases = [8, 9].flatMap((version) => {
  const env = { GRADLE_CMD: `/opt/gradle-${version}/bin/gradle` };
  const client = /^Gradle\//;
  return [
    {
      family: "gradle",
      name: `gradle-${version}-plugin`,
      fixture: "data:maven/gradle-plugin",
      env,
      control: [{ host: PORTAL, path: /cdxcanary/, client }],
      controlMayFail: true,
    },
    // Internal plugins in pluginManagement and settings repositories, a
    // parent POM, a plugin marker, buildSrc and a script of its own.
    {
      family: "gradle",
      name: `gradle-${version}-settings`,
      fixture: "hermetic:gradle-settings",
      env,
      control: [
        { host: PORTAL, path: /settings-conventions/, client },
        { host: MAVEN_CENTRAL, path: /billing-core/, client },
        { host: MAVEN_CENTRAL, path: /internal\/parent/, client },
        { host: PORTAL, path: /build-logic/, client },
        { host: MAVEN_CENTRAL, path: /script-helper/, client },
      ],
      controlMayFail: true,
    },
  ];
});

const skipped = (name, fixture, control, settings = {}) => ({
  family: "jvm-other",
  name,
  fixture,
  control: [control],
  controlMayFail: true,
  ...settings,
});
const STUB = /^stub\.example\.com$/;
const jvmOtherCases = [
  // The sbt version the image holds, so that sbt itself needs no download.
  skipped(
    "sbt",
    "data:jvm-other/sbt",
    { host: MAVEN_CENTRAL, path: /cdxcanary/ },
    {
      write: {
        "project/build.properties": "sbt.version=1.11.7\n",
        "build.sbt": `scalaVersion := "3.7.3"
libraryDependencies += "io.cdxcanary" %% "billing" % "1.0.0"
`,
      },
    },
  ),
  // cdxgen looks for build.mill, the name Mill 1.0 uses.
  skipped(
    "mill",
    "data:jvm-other/mill",
    { host: STUB, path: /cdxcanary-mill/ },
    { write: { "build.mill": "package build\n" }, drop: ["build.sc"] },
  ),
  skipped("clojure", "data:jvm-other/clojure", {
    host: STUB,
    path: /cdxcanary-clj/,
  }),
  skipped(
    "lein",
    "hermetic:empty",
    { host: STUB, path: /cdxcanary-lein/ },
    {
      projectType: ["clojure"],
      patterns: ["cdxcanary"],
      write: {
        "project.clj":
          '(defproject app "1.0.0" :dependencies [[cdxcanary/billing "1.0.0"]])\n',
      },
      drop: ["README.md"],
    },
  ),
];


const CRATES = /^(index\.)?crates\.io$|^static\.crates\.io$/;
const cargo = (name, settings) => ({
  family: "cargo",
  name,
  fixture: "data:cargo/registry-and-plain",
  write: { "src/main.rs": "fn main() {}\n" },
  args: ["--deep"],
  control: [{ host: CRATES, path: /cdxcanary/, client: /^cargo/ }],
  controlMayFail: true,
  ...settings,
});
const cargoCases = [
  cargo("cargo-no-lockfile", { drop: ["Cargo.lock"] }),
  cargo("cargo-lockfile", {}),
  cargo("cargo-routed", {
    write: {
      "src/main.rs": "fn main() {}\n",
      "Cargo.toml": `[package]
name = "app"
version = "0.1.0"
edition = "2021"

[dependencies]
cdxcanary_core = { version = "1", registry = "corp" }
`,
    },
    drop: ["Cargo.lock"],
    control: undefined,
    trustedHosts: ["cargo.corp.invalid"],
    routed: [{ host: /^cargo\.corp\.invalid$/, client: /^cargo/ }],
  }),
];

const NUGET = /(^|\.)nuget\.org$/;
const NUGET_DOWN = `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
    <add key="corp" value="https://down.nuget.corp.invalid/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <packageSource key="nuget.org"><package pattern="Newtonsoft.*" /></packageSource>
    <packageSource key="corp"><package pattern="CdxCanary.*" /></packageSource>
  </packageSourceMapping>
</configuration>
`;
const dotnetCases = [
  {
    family: "dotnet",
    name: "dotnet-no-mapping",
    fixture: "data:nuget/no-mapping",
    drop: ["packages.lock.json"],
    control: [{ host: NUGET, path: /cdxcanary/ }],
    controlMayFail: true,
  },
  {
    family: "dotnet",
    name: "dotnet-source-mapping",
    fixture: "data:nuget/source-mapping",
    drop: ["packages.lock.json"],
    routed: [{ host: /^nuget\.corp\.invalid$/ }],
  },
  // With a private feed that is down, restore would ask nuget.org for the
  // names it could not get there.
  {
    family: "dotnet",
    name: "dotnet-private-feed-down",
    fixture: "data:nuget/no-mapping",
    drop: ["packages.lock.json"],
    write: {
      "nuget.config": NUGET_DOWN.replace(
        /\s*<packageSourceMapping>[\s\S]*<\/packageSourceMapping>/,
        "",
      ),
    },
    trustedHosts: ["down.nuget.corp.invalid"],
    control: [{ host: NUGET, path: /cdxcanary/ }],
    controlMayFail: true,
  },
  {
    family: "dotnet",
    name: "dotnet-mapped-feed-down",
    fixture: "data:nuget/source-mapping",
    drop: ["packages.lock.json"],
    write: { "nuget.config": NUGET_DOWN },
    trustedHosts: ["down.nuget.corp.invalid"],
    reached: [{ host: /^down\.nuget\.corp\.invalid$/ }],
  },
];

const RUBYGEMS = /(^|\.)rubygems\.org$/;
const rubyCases = [
  {
    family: "ruby",
    name: "bundle-two-global-sources",
    fixture: "data:gem/two-global-sources",
    drop: ["Gemfile.lock"],
    control: [{ host: RUBYGEMS, path: /cdxcanary/ }],
    controlMayFail: true,
  },
  {
    family: "ruby",
    name: "bundle-trusted-source",
    fixture: "data:gem/source-block",
    drop: ["Gemfile.lock"],
    write: {
      Gemfile: 'source "https://gems.corp.invalid"\n\ngem "cdxcanary-billing"\n',
    },
    routed: [{ host: /^gems\.corp\.invalid$/ }],
  },
];

const PACKAGIST = /(^|\.)packagist\.org$/;
const phpCases = [
  written(
    "php",
    "composer-packagist",
    "php",
    {
      "composer.json": JSON.stringify({
        name: "example/app",
        require: { "cdxcanary/billing": "1.0.0", "psr/log": "3.0.0" },
      }),
    },
    {
      patterns: ["cdxcanary/"],
      control: [{ host: PACKAGIST, path: /cdxcanary/, client: /^Composer\// }],
      controlMayFail: true,
    },
  ),
  {
    family: "php",
    name: "composer-packagist-disabled",
    fixture: "data:composer/packagist-disabled",
    drop: ["composer.lock"],
    routed: [{ host: /^composer\.corp\.invalid$/, client: /^Composer\// }],
  },
];

const POD_OPTIONS = "install! 'cocoapods', :integrate_targets => false\n";
const podfile = (sources) => `${sources}${POD_OPTIONS}platform :ios, '15.0'

target 'App' do
  pod 'CdxCanaryKit', '1.0.0'
end
`;
const cocoapodsCases = [
  written(
    "cocoapods",
    "pod-trunk",
    "cocoa",
    { Podfile: podfile("source 'https://cdn.cocoapods.org/'\n") },
    {
      patterns: ["cdxcanary"],
      names: ["CdxCanaryKit"],
      control: [{ host: /cocoapods\.org$/, path: /CdxCanary/ }],
      controlMayFail: true,
    },
  ),
  written(
    "cocoapods",
    "pod-private-source",
    "cocoa",
    { Podfile: podfile("source 'https://pods.corp.invalid/'\n") },
    {
      patterns: ["cdxcanary"],
      names: ["CdxCanaryKit"],
      trustedHosts: ["pods.corp.invalid"],
      routed: [{ host: /^pods\.corp\.invalid$/, path: /CdxCanary/ }],
    },
  ),
];

/** Tools that are stubs in the image: only whether they ran can be seen. */
const stubbed = (family, name, type, write, tool, settings = {}) =>
  written(family, name, type, write, {
    patterns: ["cdxcanary", "cdxcanary/", "pkg:maven/io.cdxcanary"],
    control: [{ host: STUB, path: new RegExp(`cdxcanary-${tool}`) }],
    controlMayFail: true,
    ...settings,
  });
const stubCases = [
  stubbed(
    "swift",
    "swift-unresolved",
    "swift",
    {
      "Package.swift": `// swift-tools-version:5.9
import PackageDescription
let package = Package(name: "app", dependencies: [
  .package(url: "https://github.com/cdxcanary-org/cdxcanary-kit.git", from: "1.0.0"),
])
`,
    },
    "swift",
    {
      patterns: ["pkg:swift/github.com/cdxcanary-org/"],
      // A mirror that sends an internal repository to another forge.
      home: {
        ".swiftpm/configuration/mirrors.json": JSON.stringify({
          object: [
            {
              original:
                "https://github.com/cdxcanary-org/cdxcanary-kit.git",
              mirror: "https://gitlab.com/mirrors/cdxcanary-kit.git",
            },
          ],
          version: 1,
        }),
      },
    },
  ),
  stubbed(
    "jvm-other",
    "bazel",
    "bazel",
    {
      "MODULE.bazel": 'bazel_dep(name = "cdxcanary", version = "1.0.0")\n',
      BUILD: 'java_library(name = "app")\n',
    },
    "bazel",
  ),
  stubbed(
    "jvm-other",
    "scala-cli",
    "scala",
    {
      "app.scala":
        '//> using dep "io.cdxcanary::billing:1.0.0"\nobject App\n',
      "project.scala": '//> using scala "3.7.3"\n',
    },
    "scala-cli",
  ),
  stubbed(
    "python",
    "pixi",
    "pixi",
    {
      "pixi.toml": `[project]
name = "app"
version = "1.0.0"
channels = ["conda-forge"]
platforms = ["linux-64"]

[pypi-dependencies]
cdxcanary-billing = "==1.0.0"
`,
    },
    "pixi",
    { patterns: PY_PATTERNS },
  ),
  stubbed(
    "python",
    "rye",
    "python",
    {
      "pyproject.toml": pyproject("\n[tool.rye]\nmanaged = true\n"),
    },
    "rye",
    // As in a shell where rye has activated the project.
    { patterns: PY_PATTERNS, env: { RYE_ACTIVE: "1" } },
  ),
  stubbed(
    "js",
    "rush",
    "js",
    {
      "rush.json": JSON.stringify({
        rushVersion: "5.150.0",
        pnpmVersion: "10.0.0",
        projects: [],
      }),
      "package.json": manifest(),
    },
    "rush",
    { patterns: JS_PATTERNS },
  ),
];

const containerCases = [
  {
    family: "containers",
    name: "manifest-image",
    fixture: "data:containers/manifest-image",
    env: { DOCKER_CMD: "docker" },
    control: [{ host: STUB, path: /cdxcanary%2Fapp|cdxcanary\/app/i }],
    controlMayFail: true,
  },
];


// Commands that run whether or not dependencies are to be installed.
const outsideTheGate = (cases, name, as) => ({
  ...cases.find((testCase) => testCase.name === name),
  name: as,
  installDeps: false,
});

const monorepoCases = [
  {
    family: "monorepo",
    name: "monorepo-mixed",
    fixture: "data:monorepo/mixed",
    drop: ["worker/go.sum"],
    control: [GO_PROXY, { host: MAVEN_CENTRAL, path: /cdxcanary/ }],
    controlMayFail: true,
  },
];


// The same monorepo as an image with its dependencies installed. Nothing in it
// says which registry a name belongs to, so only the patterns of the operator
// protect the lookups.
const containerScanCases = [
  {
    family: "containers",
    name: "container-scan-installed-monorepo",
    fixture: "hermetic:empty",
    image: "mixed-monorepo",
    projectType: ["docker"],
    installDeps: false,
    env: { FETCH_LICENSE: "true" },
    names: [
      "@cdxcanary/billing",
      "cdxcanary-billing",
      "git.corp.invalid/cdxcanary/billing",
      "io.cdxcanary.internal:billing-core",
    ],
    patterns: [
      "@cdxcanary/",
      "cdxcanary-",
      "pkg:golang/git.corp.invalid/cdxcanary/",
      "pkg:maven/io.cdxcanary.",
    ],
    control: [
      { host: /^registry\.npmjs\.org$/, path: /cdxcanary/ },
      { host: /^pypi\.org$/, path: /cdxcanary/ },
      { host: /^pkg\.go\.dev$/, path: /cdxcanary/ },
      { host: /^repo1\.maven\.org$/, path: /cdxcanary/ },
    ],
    // A public package is still looked up, so the lookups ran.
    reached: [{ host: /^registry\.npmjs\.org$/, path: /left-pad/ }],
  },
];

// golem and rusi through evinse, on an empty BOM so that only the analyzer
// runs. golem gets the Go privacy variables and rusi runs offline.
const EMPTY_BOM = JSON.stringify({
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  version: 1,
  metadata: { component: { type: "application", name: "app" } },
  components: [],
});
const evinse = (language) => ({
  commands: ({ policy }) => [
    [
      "node",
      "/opt/cdxgen/bin/evinse.js",
      "-l",
      language,
      "-i",
      "{project}/bom.json",
      "-o",
      "{out}/bom.json",
      ...policy,
      "{project}",
    ],
  ],
});
const evinseCases = [
  {
    ...goCase("evinse-golem", "private-module", {
      // Without go.sum, `go list` asks for nothing unless it may write it.
      env: { GOFLAGS: "-mod=mod" },
      write: { ...GO_SOURCES, "bom.json": EMPTY_BOM },
      control: [GO_PROXY, GO_SUMDB],
      controlMayFail: true,
    }),
    ...evinse("go"),
  },
  {
    ...cargoCases.find((testCase) => testCase.name === "cargo-lockfile"),
    family: "cargo",
    name: "evinse-rusi",
    write: { "src/main.rs": "fn main() {}\n", "bom.json": EMPTY_BOM },
    control: [{ host: CRATES, path: /cdxcanary/ }],
    ...evinse("rust"),
  },
];

// Swift through evinse, which builds the package to read its symbols.
evinseCases.push({
  ...stubCases.find((testCase) => testCase.name === "swift-unresolved"),
  name: "evinse-swift",
  write: {
    ...stubCases.find((testCase) => testCase.name === "swift-unresolved").write,
    "bom.json": EMPTY_BOM,
  },
  ...evinse("swift"),
});

export const CASES = [
  goCase("go-patterns", "private-module", { control: [GO_PROXY, GO_SUMDB] }),
  goCase("go-patterns-mod-mod", "private-module", {
    env: { GOFLAGS: "-mod=mod" },
    control: [GO_PROXY, GO_SUMDB],
  }),
  // With one of the Go privacy variables set, cdxgen protects the module even
  // without patterns, so the control is `go` alone: with GONOPROXY it still
  // asks the checksum database, and with GONOSUMDB the proxy.
  goCase("go-gonoproxy-only", "gonoproxy", {
    patterns: GO_PATTERNS,
    control: [GO_SUMDB],
    controlCommands: GO_ALONE,
    controlMayFail: true,
  }),
  goCase("go-gonoproxy-detected", "gonoproxy", { control: [GO_SUMDB],
    controlCommands: GO_ALONE,
    controlMayFail: true,
  }),
  goCase("go-gonosumdb-only", "gonosumdb", {
    patterns: GO_PATTERNS,
    control: [GO_PROXY],
    controlCommands: GO_ALONE,
    controlMayFail: true,
  }),
  goCase("go-gonosumdb-detected", "gonosumdb", {
    control: [GO_PROXY],
    controlCommands: GO_ALONE,
    controlMayFail: true,
  }),
  goCase("go-goprivate-set", "goprivate", {
    routed: [{ host: /^git\.corp\.invalid$/ }],
  }),
  // `go mod why` runs for a BOM made from go.sum.
  {
    family: "go",
    name: "go-mod-why",
    fixture: "data:go/private-module",
    write: { "main.go": GO_SOURCES["main.go"] },
    env: { USE_GOSUM: "true" },
    control: [{ path: /cdxcanary/, host: /golang\.org$/ }],
  },
  ...jsCases,
  ...toolVersionCases,
  ...pythonCases,
  ...mavenCases,
  ...gradleCases,
  ...jvmOtherCases,
  ...cargoCases,
  ...dotnetCases,
  ...rubyCases,
  ...phpCases,
  ...cocoapodsCases,
  ...stubCases,
  ...containerCases,
  ...monorepoCases,
  ...containerScanCases,
  ...evinseCases,
];

CASES.push(
  outsideTheGate(CASES, "go-patterns", "go-no-install-deps"),
  outsideTheGate(CASES, "go-mod-why", "go-mod-why-no-install-deps"),
  outsideTheGate(CASES, "clojure", "clojure-no-install-deps"),
);
