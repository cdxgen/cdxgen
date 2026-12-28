/**
 * A sweep for tools that start in a scanned project while installs are off.
 *
 * Each table entry is a minimal project of one ecosystem, in a directory of its
 * own so that one ecosystem cannot hide another. cdxgen scans each one through
 * bin/cdxgen.js with `--no-install-deps`, from inside the directory. Stand-ins
 * for the build tools and package managers come first on PATH and record their
 * name, working directory and arguments. The directory also holds wrappers
 * such as mvnw and gradlew that record in the same way.
 *
 * A run that starts inside the scanned tree, and any run of a wrapper, must be
 * on ALLOWED_RUNS. To cover another ecosystem, add an entry to PROJECTS.
 */
import { spawn } from "node:child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, sep } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { assert, it } from "poku";

const isWin = process.platform === "win32";
const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const cdxgenBin = join(repoRoot, "bin", "cdxgen.js");

// How many scans run at once, and how long each one may take. A scan takes a
// few seconds; the limit is there to end one that waits for the network.
const CONCURRENCY = 4;
const SCAN_TIMEOUT_MS = 3 * 60 * 1000;

const STAND_INS = [
  "bazel",
  "bazelisk",
  "bun",
  "bundle",
  "bundler",
  "cargo",
  "clj",
  "clojure",
  "composer",
  "conda",
  "corepack",
  "dotnet",
  "gem",
  "go",
  "gradle",
  "hatch",
  "helm",
  "java",
  "javac",
  "lein",
  "mill",
  "msbuild",
  "mvn",
  "mvnd",
  "npm",
  "nuget",
  "pdm",
  "php",
  "pip",
  "pip3",
  "pipenv",
  "pixi",
  "pnpm",
  "pod",
  "poetry",
  "python",
  "python3",
  "ruby",
  "rush",
  "rustc",
  "rustup",
  "rye",
  "sbt",
  "scala-cli",
  "swift",
  "uv",
  "yarn",
];

// Planted in every project directory.
const WRAPPERS = ["mvnw", "gradlew", "mill", "millw"];

// The only runs that may start in the scanned tree with installs off.
// docs/THREAT_MODEL.md names these as tools that still run: they read the
// module without running its code, and they have to run inside it.
const ALLOWED_RUNS = [
  { tool: "go", args: /^list( |$)/, reason: "reads the module's packages" },
  { tool: "go", args: /^mod graph( |$)/, reason: "reads the module graph" },
  {
    tool: "go",
    args: /^mod why( |$)/,
    reason: "explains why a module is used",
  },
  { tool: "go", args: /^env( |$)/, reason: "reads the Go settings" },
];

const csproj = `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <JsonVersion>13.0.3</JsonVersion>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="$(JsonVersion)" />
  </ItemGroup>
</Project>
`;

const pyproject = (tool, extra = "") => `[project]
name = "demo"
version = "1.0.0"
dependencies = ["requests==2.32.0"]

[tool.${tool}]
${extra}
`;

// `tool` is what the scan starts in the project with `--install-deps`, which
// shows that the project reaches a stand-in at all. `flags` are further options
// for both scans.
const PROJECTS = [
  {
    name: "clojure-cli",
    type: "clojure",
    tool: "clj",
    files: {
      "deps.edn": '{:deps {org.clojure/clojure {:mvn/version "1.11.1"}}}',
    },
  },
  {
    name: "leiningen",
    type: "clojure",
    tool: "lein",
    files: {
      "project.clj":
        '(defproject demo "1.0.0" :dependencies [[org.clojure/clojure "1.11.1"]])',
    },
  },
  {
    name: "maven",
    type: "java",
    // cdxgen picks the project's mvnw over the mvn on PATH.
    tool: "./mvnw",
    files: {
      "pom.xml":
        "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId><artifactId>demo</artifactId><version>1.0.0</version><dependencies><dependency><groupId>com.example</groupId><artifactId>demo-lib</artifactId><version>1.0.0</version></dependency></dependencies></project>",
    },
  },
  {
    name: "gradle",
    type: "gradle",
    tool: "./gradlew",
    files: {
      "build.gradle":
        "plugins { id 'java' }\ndependencies { implementation 'com.example:demo-lib:1.0.0' }\n",
    },
  },
  {
    name: "sbt",
    type: "sbt",
    tool: "sbt",
    files: {
      "build.sbt":
        'libraryDependencies += "com.example" % "demo-lib" % "1.0.0"\n',
      "project/build.properties": "sbt.version=1.10.0\n",
    },
  },
  {
    name: "mill",
    type: "mill",
    tool: "./mill",
    files: {
      "build.mill":
        'import mill._, scalalib._\nobject demo extends ScalaModule { def scalaVersion = "3.3.1" }\n',
    },
  },
  {
    name: "bazel",
    type: "bazel",
    tool: "bazel",
    files: {
      "MODULE.bazel":
        'module(name = "demo", version = "1.0.0")\nbazel_dep(name = "rules_java", version = "7.0.0")\n',
      BUILD: "",
    },
  },
  {
    name: "npm",
    type: "js",
    tool: "npm",
    files: {
      "package.json":
        '{"name":"demo","version":"1.0.0","dependencies":{"lodash":"4.17.21"}}',
    },
  },
  {
    name: "rush",
    type: "rush",
    tool: "rush",
    files: {
      "rush.json":
        '{"rushVersion":"5.100.0","pnpmVersion":"8.15.0","projects":[]}',
      "package.json": '{"name":"demo","version":"1.0.0"}',
    },
  },
  {
    name: "pipenv",
    type: "python",
    tool: "pipenv",
    files: {
      Pipfile: '[packages]\nrequests = "==2.32.0"\n',
    },
  },
  {
    name: "poetry",
    type: "python",
    tool: "python",
    // The lock file is exported or installed from only with --deep.
    flags: ["--deep"],
    files: {
      "pyproject.toml": pyproject("poetry"),
      "poetry.lock":
        '[[package]]\nname = "requests"\nversion = "2.32.0"\noptional = false\npython-versions = ">=3.8"\n\n[metadata]\nlock-version = "2.0"\npython-versions = ">=3.8"\ncontent-hash = "0"\n',
    },
  },
  {
    name: "pdm",
    type: "python",
    tool: "python",
    // The lock file is exported or installed from only with --deep.
    flags: ["--deep"],
    files: {
      "pyproject.toml": pyproject("pdm"),
      "pdm.lock":
        '[metadata]\nlock_version = "4.5.0"\ncontent_hash = "sha256:0"\n\n[[package]]\nname = "requests"\nversion = "2.32.0"\n',
    },
  },
  {
    name: "uv",
    type: "python",
    tool: "python",
    files: { "pyproject.toml": pyproject("uv") },
  },
  {
    name: "pixi",
    type: "python",
    tool: "pixi",
    files: {
      "pixi.toml":
        '[project]\nname = "demo"\nchannels = ["conda-forge"]\nplatforms = ["linux-64"]\n\n[dependencies]\npython = "3.12.*"\n',
    },
  },
  {
    name: "setuppy",
    type: "python",
    tool: "python",
    files: {
      "requirements.txt": "requests==2.32.0\n",
      "setup.py":
        'from setuptools import setup\nsetup(name="demo", version="1.0.0", install_requires=["requests"])\n',
    },
  },
  {
    name: "ruby",
    type: "ruby",
    tool: "bundle",
    files: {
      Gemfile: 'source "https://rubygems.org"\ngem "rake", "13.2.1"\n',
    },
  },
  {
    name: "php",
    type: "php",
    tool: "composer",
    files: {
      "composer.json": '{"name":"acme/demo","require":{"psr/log":"3.0.0"}}',
    },
  },
  {
    name: "dotnet",
    type: "dotnet",
    tool: "dotnet",
    files: { "demo.csproj": csproj },
  },
  {
    name: "cargo",
    type: "rust",
    tool: "cargo",
    flags: ["--deep"],
    files: {
      "Cargo.toml":
        '[package]\nname = "demo"\nversion = "1.0.0"\nedition = "2021"\n\n[dependencies]\nserde = "1.0.0"\n',
      "src/lib.rs": "",
    },
  },
  {
    name: "swiftpm",
    type: "swift",
    tool: "swift",
    files: {
      "Package.swift":
        '// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: "demo")\n',
    },
  },
  {
    name: "cocoapods",
    type: "cocoa",
    tool: "pod",
    files: {
      Podfile: "target 'Demo' do\n  pod 'Alamofire', '~> 5.6'\nend\n",
      "Podfile.lock":
        "PODS:\n  - Alamofire (5.6.0)\n\nDEPENDENCIES:\n  - Alamofire (~> 5.6)\n\nSPEC REPOS:\n  trunk:\n    - Alamofire\n\nCOCOAPODS: 1.15.2\n",
    },
  },
  {
    name: "helm",
    type: "helm",
    tool: "helm",
    // helm renders a copy of the chart from the temporary directory.
    outsideProject: true,
    files: {
      "Chart.yaml": "apiVersion: v2\nname: demo\nversion: 1.0.0\n",
      "values.yaml": "image: nginx:1.27\n",
      "templates/pod.yaml":
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\nspec:\n  containers:\n    - name: web\n      image: {{ .Values.image }}\n",
    },
  },
  {
    name: "gomod",
    type: "go",
    tool: "go",
    files: {
      "go.mod":
        "module example.com/demo\n\ngo 1.22\n\nrequire github.com/google/uuid v1.6.0\n",
      "main.go": "package main\n\nfunc main() {}\n",
    },
  },
];

/**
 * Write an executable that appends `<name>\t<cwd>\t<args>` to `marker` and
 * exits 0.
 *
 * @param {string} file Path of the script
 * @param {string} name Name to record
 * @param {string} marker File each run appends to
 */
function writeRecorder(file, name, marker) {
  writeFileSync(
    file,
    `#!/bin/sh\nprintf '%s\\t%s\\t%s\\n' ${JSON.stringify(name)} "$(pwd -P)" "$(printf '%s' "$*" | tr '\\n\\t' '  ')" >> ${JSON.stringify(marker)}\nexit 0\n`,
  );
  chmodSync(file, 0o755);
}

/**
 * The runs recorded in `marker`.
 *
 * @param {string} marker Marker file of a scan
 * @returns {{tool: string, cwd: string, args: string}[]}
 */
function recordedRuns(marker) {
  let text;
  try {
    text = readFileSync(marker, "utf-8");
  } catch (_err) {
    return [];
  }
  return text
    .split("\n")
    .filter(Boolean)
    .map((line) => {
      const [tool, cwd, args] = line.split("\t");
      return { tool, cwd, args };
    });
}

/**
 * Lay out one scan: its project, stand-ins, home and temp directory.
 *
 * @param {string} root Scratch directory of the sweep
 * @param {string} id Name of the scan's directory
 * @param {Object} project Entry of PROJECTS
 * @returns {Object} Paths of the scan
 */
function setupScan(root, id, project) {
  const base = join(root, id);
  const scan = {
    projectDir: join(base, "project"),
    binDir: join(base, "bin"),
    home: join(base, "home"),
    tmp: join(base, "tmp"),
    marker: join(base, "runs.txt"),
    bom: join(base, "bom.json"),
  };
  for (const dir of [scan.projectDir, scan.binDir, scan.home, scan.tmp]) {
    mkdirSync(dir, { recursive: true });
  }
  for (const [file, content] of Object.entries(project.files)) {
    mkdirSync(dirname(join(scan.projectDir, file)), { recursive: true });
    writeFileSync(join(scan.projectDir, file), content);
  }
  for (const name of STAND_INS) {
    writeRecorder(join(scan.binDir, name), name, scan.marker);
  }
  for (const name of WRAPPERS) {
    writeRecorder(join(scan.projectDir, name), `./${name}`, scan.marker);
  }
  return scan;
}

/**
 * Scan one project from inside its directory.
 *
 * @param {Object} scan Result of setupScan
 * @param {Object} project Entry of PROJECTS
 * @param {string} installFlag `--install-deps` or `--no-install-deps`
 * @param {string} nodeDir Directory holding a `node` symlink
 * @returns {Promise<{status: number|string, output: string, runs: Object[]}>}
 */
function runScan(scan, project, installFlag, nodeDir) {
  // Built from nothing, so no *_CMD, CDXGEN_* or tool setting of this machine
  // reaches the scan.
  const env = {
    PATH: [scan.binDir, nodeDir, "/usr/bin", "/bin"].join(delimiter),
    HOME: scan.home,
    TMPDIR: scan.tmp,
    CDXGEN_TEMP_DIR: scan.tmp,
    CDXGEN_NO_CACHE: "true",
    FETCH_LICENSE: "false",
    // cdxgen's own requests are refused, so the scans stay off the network.
    CDXGEN_ALLOWED_HOSTS: "cdxgen-tooling-gate.invalid",
  };
  return new Promise((resolvePromise) => {
    const child = spawn(
      process.execPath,
      [
        cdxgenBin,
        "-t",
        project.type,
        installFlag,
        ...(project.flags || []),
        "--no-banner",
        "--no-validate",
        "-o",
        scan.bom,
        ".",
      ],
      { cwd: scan.projectDir, env, stdio: ["ignore", "pipe", "pipe"] },
    );
    let output = "";
    child.stdout.on("data", (chunk) => {
      output += chunk;
    });
    child.stderr.on("data", (chunk) => {
      output += chunk;
    });
    const timer = setTimeout(() => child.kill("SIGKILL"), SCAN_TIMEOUT_MS);
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      resolvePromise({
        status: signal || code,
        output,
        runs: recordedRuns(scan.marker),
      });
    });
  });
}

/**
 * Map `items` through `fn`, with at most CONCURRENCY calls in flight.
 *
 * @param {Array} items Inputs
 * @param {function(*): Promise<*>} fn Mapping
 * @returns {Promise<Array>} Results in the order of the inputs
 */
async function mapConcurrently(items, fn) {
  const results = new Array(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: CONCURRENCY }, async () => {
      while (next < items.length) {
        const index = next++;
        results[index] = await fn(items[index]);
      }
    }),
  );
  return results;
}

/**
 * The runs that started the project's wrappers, or started in the scanned
 * project.
 *
 * @param {Object[]} runs Recorded runs
 * @param {string} projectDir Scanned directory
 * @returns {Object[]}
 */
function projectRuns(runs, projectDir) {
  const root = realpathSync(projectDir);
  return runs.filter(
    (run) =>
      run.tool.startsWith("./") ||
      run.cwd === root ||
      run.cwd.startsWith(`${root}${sep}`),
  );
}

const isAllowed = (run) =>
  ALLOWED_RUNS.some(
    (allowed) => allowed.tool === run.tool && allowed.args.test(run.args),
  );

/**
 * Scan every project once, at most CONCURRENCY at a time, and judge each scan
 * while its directory still exists. All failures are reported together, after
 * every scan has ended.
 *
 * @param {string} installFlag `--install-deps` or `--no-install-deps`
 * @param {function(Object, Object, Object): string[]} judge Takes the project,
 *   its scan and the result, and returns what is wrong with them
 * @returns {Promise<string[]>} Failures of all projects
 */
async function sweep(installFlag, judge) {
  const root = mkdtempSync(join(tmpdir(), "cdxgen-gate-sweep-"));
  try {
    const nodeDir = join(root, "node");
    mkdirSync(nodeDir);
    symlinkSync(process.execPath, join(nodeDir, "node"));
    const failures = await mapConcurrently(PROJECTS, async (project) => {
      const scan = setupScan(root, project.name, project);
      const result = await runScan(scan, project, installFlag, nodeDir);
      return judge(project, scan, result).map(
        (failure) => `${project.name}: ${failure}`,
      );
    });
    return failures.flat();
  } finally {
    rmSync(root, { force: true, recursive: true, maxRetries: 3 });
  }
}

if (isWin) {
  it.skip("tooling gate sweep [skipped on Windows: the stand-ins are POSIX shell scripts]", () => {
    // Nothing to run.
  });
} else {
  await it("no ecosystem starts a tool in the scanned project with installs off", async () => {
    const failures = await sweep(
      "--no-install-deps",
      (_project, scan, result) => {
        const found = projectRuns(result.runs, scan.projectDir)
          .filter((run) => !isAllowed(run))
          .map((run) => `started ${run.tool} ${run.args} in ${run.cwd}`);
        if (result.status !== 0) {
          found.push(`the scan ended with ${result.status}\n${result.output}`);
        }
        return found;
      },
    );
    assert.deepStrictEqual(failures, []);
  });

  await it("the same projects start their tools with --install-deps (positive control)", async () => {
    const failures = await sweep("--install-deps", (project, scan, result) => {
      const runs = project.outsideProject
        ? result.runs
        : projectRuns(result.runs, scan.projectDir);
      return runs.some((run) => run.tool === project.tool)
        ? []
        : [
            `${project.tool} did not run: ${JSON.stringify(result.runs)}\n${result.output}`,
          ];
    });
    assert.deepStrictEqual(failures, []);
  });
}
