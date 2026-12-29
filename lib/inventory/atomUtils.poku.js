import {
  existsSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir, totalmem } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

import esmock from "esmock";
import { assert, describe, it } from "poku";

import { isSecureMode } from "../core/activity.js";
import { PROJECT_TYPE_ALIASES } from "../core/env.js";
import { getNotes } from "../core/notes.js";
import { dirNameStr } from "../core/paths.js";
import { resetRunState } from "../core/runState.js";
import {
  ATOM_JS_LANGUAGES,
  ATOM_NATIVE_PACKAGES,
  atomBomFileArgs,
  atomBuildToolArgs,
  atomCommandKind,
  atomCompileCommandsArgs,
  atomConfigArgs,
  atomLanguageForProjectType,
  atomMaxHeapBytes,
  atomProviderKind,
  atomRunTimedOut,
  atomTimeouts,
  buildAtomCommandEnv,
  createGlobExcludeMatcher,
  executeAtom,
  filterAtomSlicesByExcludePatterns,
  findAppModules,
  findCompileCommands,
  getAtomCommand,
  globPatternsToAtomIgnoreRegex,
  isAtomShellSafe,
  isPathExcludedByGlobPatterns,
  reachablesChunkFiles,
  readReachablesSlices,
  removeReachablesChunkFiles,
  resolveAtomProvider,
  resolvePhpAstgenBin,
  resolvePhpParseBin,
  splitAtomCommand,
  withHeapCeiling,
} from "./atomUtils.js";

it("converts cdxgen exclude globs to Scala-compatible regex", () => {
  const atomRegex = globPatternsToAtomIgnoreRegex([
    "**/*.spec.js",
    "src/**/fixtures/*.{js,ts}",
    "test/[!a-c]?.jsx",
    "packages/@(api|web)/**/*.test.ts",
  ]);
  const regex = new RegExp(atomRegex);
  assert.ok(regex.test("example.spec.js"));
  assert.ok(regex.test("src/example.spec.js"));
  assert.ok(regex.test("src\\example.spec.js"));
  assert.ok(regex.test("src/app/fixtures/demo.ts"));
  assert.ok(regex.test("test/z1.jsx"));
  assert.ok(regex.test("packages/api/src/foo.test.ts"));
  assert.ok(regex.test("packages/web/foo.test.ts"));
  assert.ok(!regex.test("src/app/fixtures/demo.py"));
  assert.ok(!regex.test("test/a1.jsx"));
  assert.ok(!regex.test("packages/mobile/foo.test.ts"));
  assert.ok(!regex.test("src/example.spec.jsx"));
});

it("treats escaped glob wildcards as literal characters", () => {
  const atomRegex = globPatternsToAtomIgnoreRegex(["src/escaped/\\*.js"]);
  const regex = new RegExp(atomRegex);
  assert.ok(regex.test("src/escaped/*.js"));
  assert.ok(!regex.test("src/escaped/index.js"));
});

it("matches paths against cdxgen exclude globs", () => {
  const patterns = ["**/*.spec.js", "src/generated/**"];
  assert.ok(isPathExcludedByGlobPatterns("src/foo.spec.js", patterns));
  assert.ok(isPathExcludedByGlobPatterns("src/generated/client.js", patterns));
  assert.ok(isPathExcludedByGlobPatterns("src\\foo.spec.js", patterns));
  assert.ok(!isPathExcludedByGlobPatterns("src/foo.test.js", patterns));
  assert.ok(!isPathExcludedByGlobPatterns("src/manual/client.js", patterns));
  // Relative patterns apply at any depth; absolute ones only from the root.
  assert.ok(
    isPathExcludedByGlobPatterns("/work/app/src/generated/client.js", patterns),
  );
  assert.ok(isPathExcludedByGlobPatterns("lib/vendor", ["vendor"]));
  assert.ok(
    isPathExcludedByGlobPatterns("/abs/legacy/x.js", ["/abs/legacy/**"]),
  );
  assert.ok(
    !isPathExcludedByGlobPatterns("abs/legacy/x.js", ["/abs/legacy/**"]),
  );
  assert.ok(!isPathExcludedByGlobPatterns("src/foo.js", []));
});

it("createGlobExcludeMatcher reads the patterns once for every path it tests", () => {
  let reads = 0;
  const countedPattern = {
    toString() {
      reads++;
      return "**/*.spec.js";
    },
  };
  const isExcluded = createGlobExcludeMatcher([countedPattern]);
  const readsAfterBuild = reads;
  assert.ok(isExcluded("src/foo.spec.js"));
  assert.ok(isExcluded("src\\foo.spec.js"));
  for (let i = 0; i < 500; i++) {
    assert.ok(!isExcluded(`src/file${i}.js`));
  }
  assert.strictEqual(reads, readsAfterBuild);
  assert.ok(!createGlobExcludeMatcher([])("src/foo.js"));
  assert.ok(!createGlobExcludeMatcher(undefined)("src/foo.js"));
  // the filter builds the test once, whatever the number of entries
  reads = 0;
  const slice = {
    objectSlices: Array.from({ length: 500 }, (_, i) => ({
      fileName: `src/file${i}.spec.js`,
    })),
  };
  assert.strictEqual(
    filterAtomSlicesByExcludePatterns(slice, [countedPattern]).objectSlices
      .length,
    0,
  );
  assert.ok(reads <= 4, `${reads} reads`);
});

it("matches extglob and repeated-wildcard excludes without backtracking", () => {
  // A backtracking regular expression does not finish these two patterns in
  // any useful time, so the test would hang rather than fail.
  const longName = `src/${"a".repeat(64)}.js`;
  assert.ok(!isPathExcludedByGlobPatterns(longName, ["+(a|aa)+(a|aa)b"]));
  assert.ok(!isPathExcludedByGlobPatterns(longName, [`${"*?".repeat(16)}b`]));
  assert.ok(isPathExcludedByGlobPatterns(longName, ["+(a|aa).js"]));
});

it("builds global Atom and JavaScript astgen exclude environment", () => {
  const originalAstgenIgnoreDirs = process.env.ASTGEN_IGNORE_DIRS;
  const originalAstgenIgnoreFilePattern =
    process.env.ASTGEN_IGNORE_FILE_PATTERN;
  const originalChenIgnoreDirs = process.env.CHEN_IGNORE_DIRS;
  try {
    delete process.env.ASTGEN_IGNORE_DIRS;
    delete process.env.ASTGEN_IGNORE_FILE_PATTERN;
    process.env.CHEN_IGNORE_DIRS = "vendor";
    const options = {
      exclude: [
        "**/ignored/**",
        "src/generated/**",
        "**/*.spec.js",
        "noxfile.py",
      ],
    };
    const env = buildAtomCommandEnv(options, "javascript");
    const chenIgnoreDirs = env.CHEN_IGNORE_DIRS.split(",");
    const astgenIgnoreDirs = env.ASTGEN_IGNORE_DIRS.split(",");
    assert.deepStrictEqual(Object.keys(env).sort(), [
      "ASTGEN_IGNORE_DIRS",
      "ASTGEN_IGNORE_FILE_PATTERN",
      "CHEN_IGNORE_DIRS",
    ]);
    assert.ok(chenIgnoreDirs.includes("vendor"));
    assert.ok(chenIgnoreDirs.includes("ignored"));
    assert.ok(chenIgnoreDirs.includes("generated"));
    assert.ok(chenIgnoreDirs.includes("noxfile.py"));
    assert.ok(!chenIgnoreDirs.includes("src"));
    assert.ok(astgenIgnoreDirs.includes("node_modules"));
    assert.ok(astgenIgnoreDirs.includes("ignored"));
    assert.ok(astgenIgnoreDirs.includes("generated"));
    assert.ok(!astgenIgnoreDirs.includes("noxfile.py"));
    assert.ok(!astgenIgnoreDirs.includes("src"));
    assert.ok(
      new RegExp(env.ASTGEN_IGNORE_FILE_PATTERN).test("src/foo.spec.js"),
    );

    const pythonEnv = buildAtomCommandEnv(options, "python");
    assert.deepStrictEqual(Object.keys(pythonEnv).sort(), ["CHEN_IGNORE_DIRS"]);
  } finally {
    if (originalAstgenIgnoreDirs === undefined) {
      delete process.env.ASTGEN_IGNORE_DIRS;
    } else {
      process.env.ASTGEN_IGNORE_DIRS = originalAstgenIgnoreDirs;
    }
    if (originalAstgenIgnoreFilePattern === undefined) {
      delete process.env.ASTGEN_IGNORE_FILE_PATTERN;
    } else {
      process.env.ASTGEN_IGNORE_FILE_PATTERN = originalAstgenIgnoreFilePattern;
    }
    if (originalChenIgnoreDirs === undefined) {
      delete process.env.CHEN_IGNORE_DIRS;
    } else {
      process.env.CHEN_IGNORE_DIRS = originalChenIgnoreDirs;
    }
  }
});

it("accepts only values no shell would interpret into atom's shell command lines", () => {
  for (const value of [
    join(tmpdir(), "project", "js-usages.slices.json"),
    "js-openapi.json",
    "openapi3.1.0",
    "javascript",
    "c++",
    "/home/jos\u00e9/caf\u0065\u0301/bom@2+x=y,z:1-2.json",
  ]) {
    assert.ok(isAtomShellSafe(value), value);
  }
  for (const value of [
    "usages$(printenv NPM_TOKEN>stolen).json",
    "o`id`.json",
    "a;b",
    "a&b",
    "a|b",
    "a b",
    "a'b",
    'a"b',
    "a(b)",
    "a*b",
    "a#b",
    "a\nb",
    "",
    undefined,
  ]) {
    assert.ok(!isAtomShellSafe(value), value);
  }
  // `~` is part of Windows short path names and means nothing to cmd, but a
  // POSIX shell expands it at the start of a word
  assert.strictEqual(isAtomShellSafe("~a"), process.platform === "win32");
});

it("leaves an excluded directory name a shell would interpret out of CHEN_IGNORE_DIRS", () => {
  const originalChenIgnoreDirs = process.env.CHEN_IGNORE_DIRS;
  const originalWarn = console.warn;
  const warnings = [];
  console.warn = (msg) => warnings.push(`${msg}`);
  try {
    delete process.env.CHEN_IGNORE_DIRS;
    const env = buildAtomCommandEnv(
      { exclude: ["x';sh payload.sh;'", "**/vendor/**", "docs$(id)/**"] },
      "ruby",
    );
    assert.deepStrictEqual(env.CHEN_IGNORE_DIRS.split(","), ["vendor"]);
    assert.strictEqual(warnings.length, 2);
  } finally {
    console.warn = originalWarn;
    if (originalChenIgnoreDirs === undefined) {
      delete process.env.CHEN_IGNORE_DIRS;
    } else {
      process.env.CHEN_IGNORE_DIRS = originalChenIgnoreDirs;
    }
  }
});

it("forwards the php batch generator alongside the per-file parser", () => {
  // The env vars are only meaningful with atom-parsetools installed; the
  // resolved locations must live inside that package when found.
  const astgen = withEnv("PHP_ASTGEN_BIN", undefined, resolvePhpAstgenBin);
  const parser = withEnv("PHP_PARSER_BIN", undefined, resolvePhpParseBin);
  if (astgen !== undefined) {
    assert.ok(
      astgen.includes(join("atom-parsetools", "phpastgen.js")),
      `phpastgen resolves inside the parsetools package: ${astgen}`,
    );
  }
  if (parser !== undefined) {
    assert.ok(
      parser.includes(join("atom-parsetools", "plugins", "bin", "php-parse")),
      `php-parse resolves inside the parsetools package: ${parser}`,
    );
  }
  // Explicit operator overrides win, independently of each other.
  assert.strictEqual(
    withEnv("PHP_ASTGEN_BIN", "/opt/phpastgen.js", () =>
      withEnv("PHP_PARSER_BIN", undefined, resolvePhpAstgenBin),
    ),
    "/opt/phpastgen.js",
  );
  assert.strictEqual(
    withEnv("PHP_PARSER_BIN", "/opt/php-parse", resolvePhpParseBin),
    "/opt/php-parse",
  );
  // The php env names both generators; other languages name neither.
  const originalAstgen = process.env.PHP_ASTGEN_BIN;
  const originalParser = process.env.PHP_PARSER_BIN;
  try {
    delete process.env.PHP_ASTGEN_BIN;
    delete process.env.PHP_PARSER_BIN;
    const phpEnv = buildAtomCommandEnv({}, "php");
    assert.strictEqual(phpEnv.PHP_PARSER_BIN, parser);
    assert.strictEqual(phpEnv.PHP_ASTGEN_BIN, astgen);
    const otherEnv = buildAtomCommandEnv({}, "java");
    assert.ok(!("PHP_PARSER_BIN" in otherEnv));
    assert.ok(!("PHP_ASTGEN_BIN" in otherEnv));
    // Excludes keep the php generators and add the ignore settings.
    const excludedEnv = buildAtomCommandEnv(
      { exclude: ["**/vendor/**"] },
      "php",
    );
    assert.strictEqual(excludedEnv.PHP_PARSER_BIN, parser);
    assert.strictEqual(excludedEnv.PHP_ASTGEN_BIN, astgen);
    assert.ok(excludedEnv.CHEN_IGNORE_DIRS.includes("vendor"));
  } finally {
    if (originalAstgen === undefined) {
      delete process.env.PHP_ASTGEN_BIN;
    } else {
      process.env.PHP_ASTGEN_BIN = originalAstgen;
    }
    if (originalParser === undefined) {
      delete process.env.PHP_PARSER_BIN;
    } else {
      process.env.PHP_PARSER_BIN = originalParser;
    }
  }
});

it("filters Atom slices using exclude globs", () => {
  const sliceData = {
    objectSlices: [
      { fileName: "src/index.js", fullName: "src/index.js::program" },
      { fileName: "src/index.spec.js", fullName: "src/index.spec.js::program" },
    ],
    userDefinedTypes: [
      { fileName: "src/generated/client.js", name: "GeneratedClient" },
      { fileName: "src/model.js", name: "Model" },
    ],
    reachables: [
      { flows: [{ parentFileName: "src/index.js" }] },
      { flows: [{ parentFileName: "src/index.spec.js" }] },
    ],
  };
  const filtered = filterAtomSlicesByExcludePatterns(sliceData, [
    "**/*.spec.js",
    "src/generated/**",
  ]);
  assert.deepStrictEqual(
    filtered.objectSlices.map((slice) => slice.fileName),
    ["src/index.js"],
  );
  assert.deepStrictEqual(
    filtered.userDefinedTypes.map((slice) => slice.fileName),
    ["src/model.js"],
  );
  assert.strictEqual(filtered.reachables.length, 1);
});

it("resolves the atom provider kind for all eight published platform triples", () => {
  // Every (os, arch, libc) triple atom publishes a sub-package for, with the
  // kind atom assigns it. This is the parity surface against atom's own
  // NATIVE_PACKAGES set in @appthreat/atom/resolve.js.
  const cases = [
    {
      platform: "win32",
      arch: "x64",
      expectedPkg: "@appthreat/atom-windows-amd64",
      expectedKind: "native",
    },
    {
      platform: "win32",
      arch: "arm64",
      expectedPkg: "@appthreat/atom-windows-arm64",
      expectedKind: "jar",
    },
    {
      platform: "darwin",
      arch: "arm64",
      expectedPkg: "@appthreat/atom-darwin-arm64",
      expectedKind: "native",
    },
    {
      platform: "darwin",
      arch: "x64",
      expectedPkg: "@appthreat/atom-darwin-amd64",
      expectedKind: "jar",
    },
    {
      platform: "linux",
      arch: "x64",
      libc: "glibc",
      expectedPkg: "@appthreat/atom-linux-amd64",
      expectedKind: "native",
    },
    {
      platform: "linux",
      arch: "x64",
      libc: "musl",
      expectedPkg: "@appthreat/atom-linux-amd64-musl",
      expectedKind: "native",
    },
    {
      platform: "linux",
      arch: "arm64",
      libc: "glibc",
      expectedPkg: "@appthreat/atom-linux-arm64",
      expectedKind: "native",
    },
    {
      platform: "linux",
      arch: "arm64",
      libc: "musl",
      expectedPkg: "@appthreat/atom-linux-arm64-musl",
      expectedKind: "jar",
    },
  ];
  for (const c of cases) {
    const resolved = resolveAtomProvider(c);
    assert.strictEqual(
      resolved.preferredPkg,
      c.expectedPkg,
      `pkg for ${c.platform}/${c.arch}/${c.libc || ""}`,
    );
    assert.strictEqual(
      resolved.kind,
      c.expectedKind,
      `kind for ${c.platform}/${c.arch}/${c.libc || ""}`,
    );
    assert.strictEqual(
      ATOM_NATIVE_PACKAGES.has(resolved.preferredPkg),
      resolved.kind === "native",
      `NATIVE_PACKAGES membership mismatch for ${resolved.preferredPkg}`,
    );
  }
});

it("agrees with atom's own resolver for every platform triple", async () => {
  // The drift guard. The assertions above only compare cdxgen's table against
  // itself; this one compares it against @appthreat/atom's resolve.js, which is
  // the thing that actually decides which payload is loaded at runtime. atom is
  // an optional dependency, so skip rather than fail when it is absent.
  // atom's package.json declares `"exports": "./index.js"` (a bare string), so
  // the `@appthreat/atom/resolve.js` subpath is not importable by specifier.
  // Load it by path instead.
  const resolveJs = join(
    dirNameStr,
    "node_modules",
    "@appthreat",
    "atom",
    "resolve.js",
  );
  if (!existsSync(resolveJs)) {
    console.log(
      "@appthreat/atom not installed; skipping resolver parity test.",
    );
    return;
  }
  const atomResolve = await import(pathToFileURL(resolveJs).href);
  const triples = [
    { platform: "win32", arch: "x64" },
    { platform: "win32", arch: "arm64" },
    { platform: "darwin", arch: "arm64" },
    { platform: "darwin", arch: "x64" },
    { platform: "linux", arch: "x64", libc: "glibc" },
    { platform: "linux", arch: "x64", libc: "musl" },
    { platform: "linux", arch: "arm64", libc: "glibc" },
    { platform: "linux", arch: "arm64", libc: "musl" },
    { platform: "freebsd", arch: "x64" },
  ];
  for (const triple of triples) {
    const ours = resolveAtomProvider(triple);
    const theirs = atomResolve.resolveAtomProvider(triple);
    const label = `${triple.platform}/${triple.arch}/${triple.libc || ""}`;
    assert.strictEqual(
      ours.preferredPkg,
      theirs.preferredPkg,
      `package disagrees with atom for ${label}`,
    );
    assert.strictEqual(
      ours.kind,
      theirs.kind,
      `kind disagrees with atom for ${label}`,
    );
  }
});

it("falls back to the jar package for an unmapped triple", () => {
  const resolved = resolveAtomProvider({
    platform: "freebsd",
    arch: "x64",
  });
  assert.strictEqual(resolved.preferredPkg, "@appthreat/atom-jar");
  assert.strictEqual(resolved.kind, "jar");
});

it("reports a non-zero atom exit as failure (stub atom exits 1 with no output)", () => {
  const originalAtomCmd = process.env.ATOM_CMD;
  const stubPath = join(tmpdir(), `atom-stub-exit1-${process.pid}.js`);
  writeFileSync(stubPath, "process.exit(1);\n");
  try {
    process.env.ATOM_CMD = `${process.execPath} ${stubPath}`;
    const ok = executeAtom(process.cwd(), ["--help"], {});
    assert.strictEqual(
      ok,
      false,
      "a stub atom exiting 1 must be reported as failure",
    );
    assert.strictEqual(getAtomCommand().includes(stubPath), true);
  } finally {
    if (originalAtomCmd === undefined) {
      delete process.env.ATOM_CMD;
    } else {
      process.env.ATOM_CMD = originalAtomCmd;
    }
    try {
      unlinkSync(stubPath);
    } catch {
      // ignore
    }
  }
});

it("names the minimum atom version when atom rejects an option", () => {
  const originalAtomCmd = process.env.ATOM_CMD;
  const originalWarn = console.warn;
  const stubPath = join(tmpdir(), `atom-stub-unknown-option-${process.pid}.js`);
  // scopt's message for an option an older atom does not have
  writeFileSync(
    stubPath,
    'process.stderr.write("Error: Unknown option --bom-file\\n"); process.exit(1);\n',
  );
  try {
    process.env.ATOM_CMD = `${process.execPath} ${stubPath}`;
    console.warn = () => undefined;
    resetRunState();
    const ok = executeAtom(
      process.cwd(),
      ["reachables", "-l", "js", "--bom-file", "bom.json"],
      {},
    );
    assert.strictEqual(ok, false);
    const warnings = getNotes().map((note) => note.subject || "");
    assert.ok(
      warnings.some((w) => w.includes("cdxgen requires atom 4.0.0 or later")),
      `expected the minimum-version hint, got: ${warnings.join(" | ")}`,
    );
  } finally {
    console.warn = originalWarn;
    if (originalAtomCmd === undefined) {
      delete process.env.ATOM_CMD;
    } else {
      process.env.ATOM_CMD = originalAtomCmd;
    }
    rmSync(stubPath, { force: true });
  }
});

it("removes a symbolic link at the atom and slices paths before atom writes them", () => {
  const originalAtomCmd = process.env.ATOM_CMD;
  const rootDir = mkdtempSync(join(tmpdir(), "atom-output-link-"));
  const projectDir = join(rootDir, "project");
  const victim = join(rootDir, "victim.txt");
  const atomFile = join(projectDir, "js-app.atom");
  const slicesFile = join(projectDir, "js-usages.slices.json");
  const stubPath = join(rootDir, "atom-stub.js");
  mkdirSync(projectDir);
  writeFileSync(victim, "SENTINEL\n");
  // Like atom, the stub opens both paths as given and follows a link there.
  writeFileSync(
    stubPath,
    'const { writeFileSync } = require("node:fs");\nconst args = process.argv;\nwriteFileSync(args[args.indexOf("-o") + 1], "atom");\nwriteFileSync(args[args.indexOf("--slice-outfile") + 1], "{}");\n',
  );
  const originalWarn = console.warn;
  const warnings = [];
  try {
    try {
      symlinkSync(join(rootDir, "created-by-link.atom"), atomFile);
      symlinkSync(victim, slicesFile);
    } catch (err) {
      console.log(`Skipping a symbolic link check: ${err.code}`);
      return;
    }
    process.env.ATOM_CMD = `${process.execPath} ${stubPath}`;
    console.warn = (message) => warnings.push(message);
    executeAtom(
      projectDir,
      ["usages", "-l", "js", "-o", atomFile, "--slice-outfile", slicesFile],
      {},
    );
    assert.strictEqual(readFileSync(victim, "utf-8"), "SENTINEL\n");
    assert.strictEqual(
      existsSync(join(rootDir, "created-by-link.atom")),
      false,
    );
    assert.strictEqual(lstatSync(atomFile).isSymbolicLink(), false);
    assert.strictEqual(lstatSync(slicesFile).isSymbolicLink(), false);
    assert.strictEqual(readFileSync(slicesFile, "utf-8"), "{}");
    assert.strictEqual(
      warnings.filter((w) => `${w}`.includes("was a symbolic link")).length,
      2,
    );
  } finally {
    console.warn = originalWarn;
    if (originalAtomCmd === undefined) {
      delete process.env.ATOM_CMD;
    } else {
      process.env.ATOM_CMD = originalAtomCmd;
    }
    rmSync(rootDir, { recursive: true, force: true });
  }
});

it("reports an unsupported language as failure (stub atom prints the unsupported banner)", () => {
  const originalAtomCmd = process.env.ATOM_CMD;
  const stubPath = join(tmpdir(), `atom-stub-unsupported-${process.pid}.js`);
  writeFileSync(
    stubPath,
    'console.log("No language frontend supported for language: foo");\n',
  );
  try {
    process.env.ATOM_CMD = `${process.execPath} ${stubPath}`;
    const ok = executeAtom(process.cwd(), ["usages", "-l", "foo"], {});
    assert.strictEqual(
      ok,
      false,
      "a stub atom printing the unsupported banner must be reported as failure",
    );
  } finally {
    if (originalAtomCmd === undefined) {
      delete process.env.ATOM_CMD;
    } else {
      process.env.ATOM_CMD = originalAtomCmd;
    }
    try {
      unlinkSync(stubPath);
    } catch {
      // ignore
    }
  }
});

function withEnv(name, value, body) {
  const original = process.env[name];
  if (value === undefined) {
    delete process.env[name];
  } else {
    process.env[name] = value;
  }
  try {
    return body();
  } finally {
    if (original === undefined) {
      delete process.env[name];
    } else {
      process.env[name] = original;
    }
  }
}

it("caps atom's heap below what the runtime would default to", () => {
  const bytes = withEnv("ATOM_MAX_HEAP", undefined, atomMaxHeapBytes);
  assert.ok(bytes > 0);
  // A native image defaults to 80% of physical memory and HotSpot to 25%, so
  // the ceiling has to sit under both to be doing anything.
  assert.ok(bytes <= Math.max(2 * 1024 ** 3, totalmem() * 0.75));
  assert.ok(bytes <= 12 * 1024 ** 3);
  // The floor keeps a small container workable even though half its memory is
  // less than the floor.
  assert.ok(bytes >= 2 * 1024 ** 3);
});

it("sizes the default heap for the provider and the memory it may use", async () => {
  const GiB = 1024 ** 3;
  let total;
  const { atomMaxHeapBytes: maxHeap, atomProviderKind: kindOf } = await esmock(
    "./atomUtils.js",
    { "node:os": { totalmem: () => total } },
  );
  const root = mkdtempSync(join(tmpdir(), "atom-heap-"));
  // A launcher beside lib/io.appthreat.atom*.jar is classified as the jar, and
  // any other follows the platform.
  const jar = join(root, "plugins", "bin", "atom");
  const other = join(root, "atom");
  mkdirSync(dirname(jar), { recursive: true });
  mkdirSync(join(root, "plugins", "lib"));
  writeFileSync(
    join(root, "plugins", "lib", "io.appthreat.atom-4.0.13.jar"),
    "",
  );
  writeFileSync(jar, "");
  writeFileSync(other, "");
  const original = process.constrainedMemory;
  // Nothing is awaited from here, so no other test sees the changes.
  try {
    const native = withEnv("ATOM_CMD", other, kindOf) === "native";
    // [physical, container limit, jar heap, native heap], in GiB
    for (const [physical, limit, jarHeap, nativeHeap] of [
      [64, 0, 8, 12],
      [64, 2 ** 34, 8, 12], // no limit, as libuv reports it
      [16, 0, 8, 8],
      [20, 0, 8, 10],
      [64, 18, 8, 12],
      [64, 12, 8, 9],
      [64, 4, 3, 3],
      [64, 2, 2, 2],
      [3, 0, 2, 2],
    ]) {
      total = physical * GiB;
      process.constrainedMemory = () => limit * GiB;
      const heapOf = (command) =>
        withEnv("ATOM_CMD", command, () =>
          withEnv("ATOM_MAX_HEAP", undefined, maxHeap),
        ) / GiB;
      assert.strictEqual(heapOf(jar), jarHeap, `jar ${physical}/${limit}`);
      assert.strictEqual(
        heapOf(other),
        native ? nativeHeap : jarHeap,
        `platform kind ${physical}/${limit}`,
      );
    }
  } finally {
    process.constrainedMemory = original;
    rmSync(root, { recursive: true, force: true });
  }
});

it("reads an explicit heap ceiling with or without a unit suffix", () => {
  assert.strictEqual(
    withEnv("ATOM_MAX_HEAP", "4g", atomMaxHeapBytes),
    4 * 1024 ** 3,
  );
  assert.strictEqual(
    withEnv("ATOM_MAX_HEAP", "512m", atomMaxHeapBytes),
    512 * 1024 ** 2,
  );
  assert.strictEqual(
    withEnv("ATOM_MAX_HEAP", "6442450944", atomMaxHeapBytes),
    6 * 1024 ** 3,
  );
  // Zero is the runtime's own "unset", so it restores the unbounded default.
  assert.strictEqual(
    withEnv("ATOM_MAX_HEAP", "0", atomMaxHeapBytes),
    undefined,
  );
  // An unparseable value must not silently become a tiny heap.
  assert.strictEqual(
    withEnv("ATOM_MAX_HEAP", "lots", atomMaxHeapBytes),
    withEnv("ATOM_MAX_HEAP", undefined, atomMaxHeapBytes),
  );
});

it("keeps header-mode atom runs out of the shared AST cache", () => {
  const stubPath = join(tmpdir(), `atom-stub-cache-${process.pid}.js`);
  const outPath = join(tmpdir(), `atom-stub-cache-${process.pid}.json`);
  writeFileSync(
    stubPath,
    `require("node:fs").writeFileSync(${JSON.stringify(outPath)}, JSON.stringify(process.argv.slice(2)));\n`,
  );
  const argvFor = (language) => {
    withEnv("ATOM_CMD", `${process.execPath} ${stubPath}`, () =>
      findAppModules(process.cwd(), language, "usages"),
    );
    return JSON.parse(readFileSync(outPath, "utf-8"));
  };
  try {
    assert.ok(argvFor("h").includes("--no-ast-cache"));
    assert.ok(argvFor("hpp").includes("--no-ast-cache"));
    assert.ok(!argvFor("c").includes("--no-ast-cache"));
  } finally {
    rmSync(stubPath, { force: true });
    rmSync(outPath, { force: true });
  }
});

it("never starts atom for a container or OS scan", () => {
  const logFile = join(tmpdir(), `atom-stub-container-${process.pid}.log`);
  const stubPath = join(tmpdir(), `atom-stub-container-${process.pid}.js`);
  writeFileSync(
    stubPath,
    `require("node:fs").appendFileSync(${JSON.stringify(logFile)}, JSON.stringify(process.argv.slice(2)) + "\\n");\n`,
  );
  rmSync(logFile, { force: true });
  const runsFor = (options) => {
    withEnv("ATOM_CMD", `${process.execPath} ${stubPath}`, () =>
      findAppModules(process.cwd(), "python", "parsedeps", undefined, options),
    );
    return existsSync(logFile)
      ? readFileSync(logFile, "utf-8").trim().split("\n").length
      : 0;
  };
  try {
    assert.strictEqual(runsFor({ deep: true, projectType: ["oci"] }), 0);
    assert.strictEqual(runsFor({ projectType: ["os"] }), 0);
    assert.strictEqual(runsFor({ projectType: ["rootfs"] }), 0);
    // The source scan of the same tree still reaches atom
    assert.strictEqual(runsFor({ deep: true }), 1);
  } finally {
    rmSync(stubPath, { force: true });
    rmSync(logFile, { force: true });
  }
});

it("passes the heap ceiling to atom ahead of its own arguments", () => {
  const stubPath = join(tmpdir(), `atom-stub-argv-${process.pid}.js`);
  const outPath = join(tmpdir(), `atom-stub-argv-${process.pid}.json`);
  writeFileSync(
    stubPath,
    `require("node:fs").writeFileSync(${JSON.stringify(outPath)}, JSON.stringify({ argv: process.argv.slice(2), jto: process.env.JAVA_TOOL_OPTIONS }));\n`,
  );
  try {
    // JAVA_TOOL_OPTIONS is a user- or machine-level variable on real
    // developer machines (sbt, build servers set it), and the stub echoes it
    // back; pin it off so the assertion below sees the test's own world.
    withEnv("JAVA_TOOL_OPTIONS", undefined, () =>
      withEnv("ATOM_CMD", `${process.execPath} ${stubPath}`, () =>
        withEnv("ATOM_MAX_HEAP", "8g", () =>
          executeAtom(process.cwd(), ["usages", "-l", "java"], {}),
        ),
      ),
    );
    const out = JSON.parse(readFileSync(outPath, "utf-8"));
    // The kind is that of the stub, which can differ from the installed atom's.
    const stubKind = withEnv(
      "ATOM_CMD",
      `${process.execPath} ${stubPath}`,
      () => atomProviderKind(),
    );
    if (stubKind === "native") {
      // The runtime consumes -XX: before atom's parser sees argv, so it has to
      // precede the subcommand.
      assert.deepStrictEqual(out.argv, [
        `-XX:MaxHeapSize=${8 * 1024 ** 3}`,
        "usages",
        "-l",
        "java",
      ]);
      assert.strictEqual(out.jto, undefined);
    } else {
      // A jar-kind provider owns the java command line, so the heap ceiling
      // reaches atom through JAVA_TOOL_OPTIONS and argv is untouched.
      assert.deepStrictEqual(out.argv, ["usages", "-l", "java"]);
      assert.ok(
        typeof out.jto === "string" && out.jto.includes("-Xmx"),
        `expected JAVA_TOOL_OPTIONS to contain -Xmx, got ${out.jto}`,
      );
    }
  } finally {
    for (const path of [stubPath, outPath]) {
      if (existsSync(path)) {
        unlinkSync(path);
      }
    }
  }
});

it("leaves the heap alone when the caller already set a ceiling", () => {
  const stubPath = join(tmpdir(), `atom-stub-preset-${process.pid}.js`);
  const argvPath = join(tmpdir(), `atom-stub-preset-${process.pid}.json`);
  writeFileSync(
    stubPath,
    `require("node:fs").writeFileSync(${JSON.stringify(argvPath)}, JSON.stringify(process.argv.slice(2)));\n`,
  );
  try {
    withEnv("ATOM_CMD", `${process.execPath} ${stubPath}`, () =>
      withEnv("ATOM_MAX_HEAP", "8g", () =>
        executeAtom(process.cwd(), ["-XX:MaxHeapSize=123456789", "usages"], {}),
      ),
    );
    // On native kind the existing -XX: blocks the prepended ceiling; on jar
    // kind args are never touched. Either way argv must be unchanged.
    assert.deepStrictEqual(JSON.parse(readFileSync(argvPath, "utf-8")), [
      "-XX:MaxHeapSize=123456789",
      "usages",
    ]);
  } finally {
    for (const path of [stubPath, argvPath]) {
      if (existsSync(path)) {
        unlinkSync(path);
      }
    }
  }
});

it("warns once per ceiling when the heap is below what slicing is comfortable with", () => {
  const stubPath = join(tmpdir(), `atom-stub-warn-${process.pid}.js`);
  writeFileSync(stubPath, "process.exit(0);\n");
  const warnings = [];
  const originalWarn = console.warn;
  console.warn = (message) => warnings.push(String(message));
  try {
    withEnv("ATOM_CMD", `${process.execPath} ${stubPath}`, () => {
      // Deliberately unround ceilings. The warning is latched per ceiling so
      // that this holds on a host whose own default is already tight enough to
      // have warned before this test ran - a 7 GB runner caps atom at 3.5 GiB
      // and says so - and a value no host default can land on keeps the latch
      // from being claimed by that earlier warning.
      withEnv("ATOM_MAX_HEAP", "3001m", () => {
        executeAtom(process.cwd(), ["usages"], {});
        executeAtom(process.cwd(), ["usages"], {});
      });
      // A different tight ceiling is a different warning.
      withEnv("ATOM_MAX_HEAP", "4001m", () =>
        executeAtom(process.cwd(), ["usages"], {}),
      );
    });
  } finally {
    console.warn = originalWarn;
    if (existsSync(stubPath)) {
      unlinkSync(stubPath);
    }
  }
  const tight = warnings.filter((line) => line.includes("atom is limited to"));
  assert.strictEqual(
    tight.filter((line) => line.includes("2.9 GiB heap")).length,
    1,
    "two spawns at one ceiling must warn once",
  );
  const four = tight.filter((line) => line.includes("3.9 GiB heap"));
  assert.strictEqual(four.length, 1);
  assert.ok(four[0].includes("7 GiB"));
  assert.ok(four[0].includes("ATOM_MAX_HEAP"));
});

it("names ATOM_MAX_HEAP when a native atom is stopped at its time limit", () => {
  const root = mkdtempSync(join(tmpdir(), "atom-timeout-hint-"));
  const plainStub = join(root, "stub.js");
  // A launcher beside lib/io.appthreat.atom*.jar is classified as the jar.
  const jarStub = join(root, "plugins", "bin", "atom");
  mkdirSync(dirname(jarStub), { recursive: true });
  mkdirSync(join(root, "plugins", "lib"));
  writeFileSync(
    join(root, "plugins", "lib", "io.appthreat.atom-4.0.13.jar"),
    "",
  );
  writeFileSync(plainStub, "process.exit(124);\n");
  writeFileSync(jarStub, "process.exit(124);\n");
  const originalWarn = console.warn;
  console.warn = () => undefined;
  const timeoutWarning = (stub) => {
    resetRunState();
    return withEnv("ATOM_CMD", `${process.execPath} ${stub}`, () => {
      executeAtom(root, ["usages"], {});
      const note = getNotes().find((entry) => entry.code === "CDX1902");
      return {
        kind: atomProviderKind(),
        line: `${note.message} ${note.subject}`,
      };
    });
  };
  try {
    const plain = timeoutWarning(plainStub);
    assert.strictEqual(
      plain.line.includes("ATOM_MAX_HEAP"),
      plain.kind === "native",
    );
    const jar = timeoutWarning(jarStub);
    assert.strictEqual(jar.kind, "jar");
    assert.ok(!jar.line.includes("ATOM_MAX_HEAP"));
  } finally {
    console.warn = originalWarn;
    rmSync(root, { recursive: true, force: true });
  }
});

it("gives atom its own time limit inside cdxgen's spawn timeout", () => {
  const derived = withEnv("ATOM_TIMEOUT", undefined, atomTimeouts);
  // atom stops itself first; cdxgen's own kill is the last resort.
  assert.ok(derived.atomTimeoutMs < derived.spawnTimeoutMs);
  assert.ok(derived.spawnTimeoutMs - derived.atomTimeoutMs <= 30_000);
  // An explicit ATOM_TIMEOUT is atom's limit, whatever CDXGEN_TIMEOUT_MS says.
  assert.deepStrictEqual(withEnv("ATOM_TIMEOUT", "7200000", atomTimeouts), {
    atomTimeoutMs: 7_200_000,
    spawnTimeoutMs: 7_230_000,
  });
  // A short limit gets a proportional grace, not thirty seconds.
  assert.deepStrictEqual(withEnv("ATOM_TIMEOUT", "4000", atomTimeouts), {
    atomTimeoutMs: 4000,
    spawnTimeoutMs: 5000,
  });
  // Nonsense falls back to the derived limit.
  assert.deepStrictEqual(
    withEnv("ATOM_TIMEOUT", "soon", atomTimeouts),
    derived,
  );
});

it("recognises a timed-out atom run by the dispatcher's exit and the spawn timeout", () => {
  assert.strictEqual(atomRunTimedOut({ status: 124 }), true);
  assert.strictEqual(
    atomRunTimedOut({ status: null, error: { code: "ETIMEDOUT" } }),
    true,
  );
  // A run stopped by a signal (128 plus the signal number) is a failure, not a
  // timeout; executeAtom reports it through the non-zero exit handling.
  assert.strictEqual(atomRunTimedOut({ status: 143 }), false);
  assert.strictEqual(atomRunTimedOut({ status: 137 }), false);
  assert.strictEqual(atomRunTimedOut({ status: 0 }), false);
  // Any other status is atom's own exit, not the dispatcher stopping it.
  assert.strictEqual(atomRunTimedOut({ status: 3 }), false);
  assert.strictEqual(atomRunTimedOut({ status: null }), false);
});

it("tells atom its time limit and names cdxgen as its supervisor", () => {
  const stubPath = join(tmpdir(), `atom-stub-env-${process.pid}.js`);
  const outPath = join(tmpdir(), `atom-stub-env-${process.pid}.json`);
  writeFileSync(
    stubPath,
    `require("node:fs").writeFileSync(${JSON.stringify(outPath)}, JSON.stringify({ timeout: process.env.ATOM_TIMEOUT, parent: process.env.ATOM_PARENT_PID }));\n`,
  );
  try {
    withEnv("ATOM_CMD", `${process.execPath} ${stubPath}`, () =>
      withEnv("ATOM_TIMEOUT", "600000", () =>
        executeAtom(process.cwd(), ["usages"], {}),
      ),
    );
    assert.deepStrictEqual(JSON.parse(readFileSync(outPath, "utf-8")), {
      timeout: "600000",
      parent: String(process.pid),
    });
  } finally {
    for (const path of [stubPath, outPath]) {
      if (existsSync(path)) {
        unlinkSync(path);
      }
    }
  }
});

it("classifies an ATOM_CMD by the launcher it names", () => {
  const root = mkdtempSync(join(tmpdir(), "atom-cmd-kind-"));
  try {
    // The jar payload: plugins/bin/<launcher> next to plugins/lib/<jars>.
    const pluginsBin = join(root, "plugins", "bin");
    mkdirSync(pluginsBin, { recursive: true });
    mkdirSync(join(root, "plugins", "lib"));
    writeFileSync(
      join(root, "plugins", "lib", "io.appthreat.atom-4.0.0.jar"),
      "",
    );
    writeFileSync(join(pluginsBin, "atom"), "");
    writeFileSync(join(pluginsBin, "atom.bat"), "");
    // A native sub-package: bin/atom with no lib.
    const nativeBin = join(root, "atom-native", "bin");
    mkdirSync(nativeBin, { recursive: true });
    writeFileSync(join(nativeBin, "atom"), "");
    // A prefix whose bin sits next to an unrelated lib (`/usr/local`).
    const prefixBin = join(root, "prefix", "bin");
    mkdirSync(prefixBin, { recursive: true });
    mkdirSync(join(root, "prefix", "lib"));
    writeFileSync(join(root, "prefix", "lib", "libfoo.so"), "");
    writeFileSync(join(prefixBin, "atom"), "");
    const dispatcher = join(root, "atom", "index.js");
    mkdirSync(dirname(dispatcher));
    writeFileSync(dispatcher, "");
    for (const platformKind of ["native", "jar"]) {
      assert.strictEqual(
        atomCommandKind(join(pluginsBin, "atom"), platformKind),
        "jar",
      );
      assert.strictEqual(
        atomCommandKind(join(pluginsBin, "atom.bat"), platformKind),
        "jar",
      );
      assert.strictEqual(atomCommandKind("atom.bat", platformKind), "jar");
      assert.strictEqual(
        atomCommandKind(join(nativeBin, "atom"), platformKind),
        platformKind,
      );
      assert.strictEqual(
        atomCommandKind(join(prefixBin, "atom"), platformKind),
        platformKind,
      );
      assert.strictEqual(
        atomCommandKind(`${process.execPath} ${dispatcher}`, platformKind),
        platformKind,
      );
      assert.strictEqual(
        atomCommandKind("atom.cmd", platformKind),
        platformKind,
      );
      assert.strictEqual(atomCommandKind("atom", platformKind), platformKind);
    }
    // The npm bin shim of a global install is a symlink into the package.
    if (process.platform !== "win32") {
      const shim = join(root, "prefix", "bin", "atom-shim");
      symlinkSync(dispatcher, shim);
      assert.strictEqual(atomCommandKind(shim, "native"), "native");
    }
    // atomProviderKind applies it to ATOM_CMD.
    assert.strictEqual(
      withEnv("ATOM_CMD", join(pluginsBin, "atom"), atomProviderKind),
      "jar",
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

function writeSlices(path, flows, mtimeSeconds) {
  writeFileSync(path, JSON.stringify(flows));
  utimesSync(path, mtimeSeconds, mtimeSeconds);
}

it("reads every reachables chunk atom wrote, and none an earlier run left", () => {
  const dir = mkdtempSync(join(tmpdir(), "atom-reachables-"));
  try {
    const base = join(dir, "python-reachables.slices.json");
    const now = Math.floor(Date.now() / 1000);
    writeSlices(base, [{ flows: [], purls: ["a"] }], now);
    writeSlices(
      join(dir, "python-reachables.slices_1.json"),
      [{ purls: ["b"] }],
      now,
    );
    writeSlices(
      join(dir, "python-reachables.slices_2.json"),
      [{ purls: ["c"] }],
      now + 1,
    );
    // Left by an earlier run with more flows: older than the base file.
    writeSlices(
      join(dir, "python-reachables.slices_3.json"),
      [{ purls: ["stale"] }],
      now - 3600,
    );
    writeSlices(
      join(dir, "python-reachables.slices_5.json"),
      [{ purls: ["gap"] }],
      now,
    );
    assert.deepStrictEqual(
      readReachablesSlices(base).map((f) => f.purls[0]),
      ["a", "b", "c"],
    );
    assert.strictEqual(reachablesChunkFiles(base).length, 2);
    // The legacy object shape keeps its other keys.
    const legacy = join(dir, "java-reachables.slices.json");
    writeSlices(legacy, { reachables: [{ purls: ["x"] }], version: 1 }, now);
    writeSlices(
      join(dir, "java-reachables.slices_1.json"),
      [{ purls: ["y"] }],
      now,
    );
    const merged = readReachablesSlices(legacy);
    assert.strictEqual(merged.version, 1);
    assert.deepStrictEqual(
      merged.reachables.map((f) => f.purls[0]),
      ["x", "y"],
    );
    assert.strictEqual(
      readReachablesSlices(join(dir, "missing.json")),
      undefined,
    );

    // A run stopped while writing leaves truncated JSON: warn and keep what parses.
    const originalWarn = console.warn;
    console.warn = () => undefined;
    resetRunState();
    try {
      const truncated = join(dir, "js-reachables.slices.json");
      writeFileSync(truncated, '[{"flows": [], "purls": ["a"]}, {"flo');
      assert.strictEqual(readReachablesSlices(truncated), undefined);
      const partial = join(dir, "ruby-reachables.slices.json");
      writeSlices(partial, [{ purls: ["a"] }], now);
      writeSlices(
        join(dir, "ruby-reachables.slices_1.json"),
        [{ purls: ["b"] }],
        now,
      );
      writeFileSync(join(dir, "ruby-reachables.slices_2.json"), '[{"pur');
      utimesSync(join(dir, "ruby-reachables.slices_2.json"), now, now);
      assert.deepStrictEqual(
        readReachablesSlices(partial).map((f) => f.purls[0]),
        ["a", "b"],
      );
    } finally {
      console.warn = originalWarn;
    }
    assert.strictEqual(
      getNotes().filter((note) => note.code === "CDX1907").length,
      2,
    );
    for (const name of [
      "js-reachables.slices.json",
      "ruby-reachables.slices.json",
      "ruby-reachables.slices_1.json",
      "ruby-reachables.slices_2.json",
    ]) {
      rmSync(join(dir, name));
    }

    removeReachablesChunkFiles(base);
    assert.deepStrictEqual(readdirSync(dir).sort(), [
      "java-reachables.slices.json",
      "java-reachables.slices_1.json",
      "python-reachables.slices.json",
      "python-reachables.slices_5.json",
    ]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("does not take a link to a slices file as a further reachables chunk", () => {
  const dir = mkdtempSync(join(tmpdir(), "atom-reachables-links-"));
  const originalWarn = console.warn;
  console.warn = () => undefined;
  try {
    const base = join(dir, "js-reachables.slices.json");
    const chunk = (index) => join(dir, `js-reachables.slices_${index}.json`);
    const now = Math.floor(Date.now() / 1000);
    writeSlices(base, [{ flows: [], purls: ["a"] }], now);
    writeSlices(chunk(1), [{ purls: ["b"] }], now);
    writeSlices(chunk(3), [{ purls: ["c"] }], now);
    // A hard link, to the base file or to another chunk, would have the same
    // flows read again
    linkSync(base, chunk(2));
    assert.deepStrictEqual(
      readReachablesSlices(base).map((f) => f.purls[0]),
      ["a", "b"],
    );
    unlinkSync(chunk(2));
    linkSync(chunk(1), chunk(2));
    // both names of the linked chunk now count as links
    assert.strictEqual(reachablesChunkFiles(base).length, 0);
    unlinkSync(chunk(2));
    // So would a symbolic link, where the platform lets the test make one
    let symlinked = true;
    try {
      symlinkSync("js-reachables.slices.json", chunk(2));
    } catch {
      symlinked = false;
    }
    if (symlinked) {
      assert.deepStrictEqual(reachablesChunkFiles(base), [chunk(1)]);
    }
  } finally {
    console.warn = originalWarn;
    rmSync(dir, { recursive: true, force: true });
  }
});

it("detects the jar fallback when the native atom package is not installed", async () => {
  const { kind, preferredPkg } = resolveAtomProvider();
  const root = mkdtempSync(join(tmpdir(), "atom-layout-"));
  try {
    mkdirSync(join(root, "node_modules", "@appthreat", "atom-jar", "plugins"), {
      recursive: true,
    });
    const { atomProviderKind: kindFor } = await esmock("./atomUtils.js", {
      "../core/packagesRoot.js": { packagesRoot: root },
    });
    const detected = withEnv("ATOM_CMD", undefined, () =>
      withEnv("ATOM_HOME", undefined, kindFor),
    );
    // Only the jar is installed, so atom runs as the jar on every platform.
    assert.strictEqual(detected, "jar");
    if (kind === "native") {
      const folder = preferredPkg.split("/")[1];
      const binDir = join(root, "node_modules", "@appthreat", folder, "bin");
      mkdirSync(binDir, { recursive: true });
      writeFileSync(
        join(binDir, process.platform === "win32" ? "atom.exe" : "atom"),
        "",
      );
      const withNative = withEnv("ATOM_CMD", undefined, () =>
        withEnv("ATOM_HOME", undefined, kindFor),
      );
      assert.strictEqual(withNative, "native");
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

/**
 * A stand-in atom: appends one JSON line with its arguments to `outPath` per
 * run, so tests can count how many times atom started and what it was asked.
 */
function recordingAtomStub(name, outPath) {
  const stubPath = join(tmpdir(), `atom-stub-${name}-${process.pid}.js`);
  writeFileSync(
    stubPath,
    `require("node:fs").appendFileSync(${JSON.stringify(outPath)}, JSON.stringify(process.argv.slice(2)) + "\\n");\n`,
  );
  return stubPath;
}

function stubInvocations(outPath) {
  return readFileSync(outPath, "utf-8")
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

function compileCommandsProject(...dirs) {
  const root = mkdtempSync(join(tmpdir(), "atom-cdb-"));
  for (const dir of dirs) {
    mkdirSync(join(root, dir), { recursive: true });
    writeFileSync(join(root, dir, "compile_commands.json"), "[]");
  }
  return root;
}

it("finds a C/C++ project's compilation database in its build directories", () => {
  const roots = [];
  const project = (...dirs) => {
    const root = compileCommandsProject(...dirs);
    roots.push(root);
    return root;
  };
  try {
    let root = project("", "build");
    assert.strictEqual(
      findCompileCommands(root),
      join(root, "compile_commands.json"),
    );
    root = project("out", "cmake-build-release", "cmake-build-debug");
    assert.strictEqual(
      findCompileCommands(root),
      join(root, "out", "compile_commands.json"),
    );
    root = project("cmake-build-release", "cmake-build-debug");
    assert.strictEqual(
      findCompileCommands(root),
      join(root, "cmake-build-debug", "compile_commands.json"),
    );
    root = project("builddir");
    assert.strictEqual(
      findCompileCommands(root),
      join(root, "builddir", "compile_commands.json"),
    );
    // the build tree of an explicit CMakeCache.txt
    root = project("_b/x");
    assert.strictEqual(findCompileCommands(root), undefined);
    assert.strictEqual(
      findCompileCommands(root, {
        cmakeCache: join(root, "_b", "x", "CMakeCache.txt"),
      }),
      join(root, "_b", "x", "compile_commands.json"),
    );
    // nested deeper than a build directory is not searched
    root = project("third_party/lib/build");
    assert.strictEqual(findCompileCommands(root), undefined);
    assert.strictEqual(findCompileCommands(join(root, "missing")), undefined);
  } finally {
    for (const root of roots) {
      rmSync(root, { recursive: true, force: true });
    }
  }
});

it("takes an explicit compilation database as a file or a directory", () => {
  const root = compileCommandsProject("elsewhere/build", "build");
  const warnings = [];
  const originalWarn = console.warn;
  console.warn = (msg) => warnings.push(msg);
  try {
    const explicit = join(root, "elsewhere", "build", "compile_commands.json");
    assert.strictEqual(
      findCompileCommands(root, { compileCommands: explicit }),
      explicit,
    );
    assert.strictEqual(
      findCompileCommands(root, { compileCommands: join(root, "elsewhere") }),
      explicit,
    );
    // an explicit value that holds no database does not fall back to the lookup
    assert.strictEqual(
      findCompileCommands(root, { compileCommands: join(root, "nothing") }),
      undefined,
    );
    assert.strictEqual(warnings.length, 1);
  } finally {
    console.warn = originalWarn;
    rmSync(root, { recursive: true, force: true });
  }
});

it("starts atom exactly once for a C/C++ slice run, with the compilation database", () => {
  const root = compileCommandsProject("build");
  const outPath = join(tmpdir(), `atom-stub-once-c-${process.pid}.json`);
  const stubPath = recordingAtomStub("once-c", outPath);
  try {
    withEnv("ATOM_CMD", `${process.execPath} ${stubPath}`, () =>
      findAppModules(root, "c", "usages"),
    );
    const invocations = stubInvocations(outPath);
    assert.strictEqual(
      invocations.length,
      1,
      "a C/C++ slice run must start atom once, with no capability probes",
    );
    const argv = invocations[0];
    assert.ok(!argv.includes("--frontend-args-keys"));
    assert.ok(!argv.includes("--help"));
    const at = argv.indexOf("--frontend-args");
    assert.ok(at > 0);
    assert.strictEqual(
      argv[at + 1],
      `compile-commands=${join(root, "build", "compile_commands.json")}`,
    );
    // the source directory stays the last argument
    assert.strictEqual(argv.at(-1), root);
  } finally {
    rmSync(stubPath, { force: true });
    rmSync(outPath, { force: true });
    rmSync(root, { recursive: true, force: true });
  }
});

it("starts atom exactly once for a Java slice run", () => {
  const outPath = join(tmpdir(), `atom-stub-once-java-${process.pid}.json`);
  const stubPath = recordingAtomStub("once-java", outPath);
  try {
    withEnv("ATOM_CMD", `${process.execPath} ${stubPath}`, () =>
      findAppModules(process.cwd(), "java", "usages"),
    );
    const invocations = stubInvocations(outPath);
    assert.strictEqual(
      invocations.length,
      1,
      "a Java slice run must start atom once, with no capability probes",
    );
    assert.ok(!invocations[0].includes("--frontend-args-keys"));
    assert.ok(!invocations[0].includes("--help"));
  } finally {
    rmSync(stubPath, { force: true });
    rmSync(outPath, { force: true });
  }
});

it("keeps atom from reading a configuration file out of the scanned tree", () => {
  const root = mkdtempSync(join(tmpdir(), "atom-config-project-"));
  const outPath = join(tmpdir(), `atom-stub-config-${process.pid}.json`);
  const stubPath = recordingAtomStub("config", outPath);
  // atom would apply this file's frontend options when no --config is given
  writeFileSync(
    join(root, "atom.json"),
    JSON.stringify({
      frontend: { js: { "astgen-out": "astgen-out; touch marker" } },
    }),
  );
  try {
    const args = atomConfigArgs();
    assert.strictEqual(args.length, 2);
    assert.strictEqual(args[0], "--config");
    // an empty file cdxgen owns, outside the scanned tree, reused by every run
    assert.ok(!args[1].startsWith(root));
    assert.strictEqual(readFileSync(args[1], "utf-8"), "{}");
    assert.deepStrictEqual(atomConfigArgs(), args);
    withEnv("ATOM_CMD", `${process.execPath} ${stubPath}`, () =>
      findAppModules(root, "js", "usages"),
    );
    const [argv] = stubInvocations(outPath);
    const at = argv.indexOf("--config");
    assert.ok(at > 0);
    assert.strictEqual(argv[at + 1], args[1]);
    // the source directory stays the last argument
    assert.strictEqual(argv.at(-1), root);
  } finally {
    rmSync(stubPath, { force: true });
    rmSync(outPath, { force: true });
    rmSync(root, { recursive: true, force: true });
  }
});

it("does not start atom's Ruby frontend on a directory whose path a shell would interpret", () => {
  const root = mkdtempSync(join(tmpdir(), "atom-ruby-root-"));
  const outPath = join(root, "atom-ran.json");
  const stubPath = recordingAtomStub("ruby-root", outPath);
  const unsafeDir = join(root, "r;touch RAN");
  const safeDir = join(root, "app");
  mkdirSync(unsafeDir);
  mkdirSync(safeDir);
  const originalWarn = console.warn;
  console.warn = () => undefined;
  const rubyArgs = (dir) => [
    "usages",
    "-l",
    "ruby",
    "-o",
    join(root, "ruby-app.atom"),
    "--slice-outfile",
    join(root, "ruby-usages.slices.json"),
    dir,
  ];
  try {
    withEnv("ATOM_CMD", `${process.execPath} ${stubPath}`, () => {
      assert.strictEqual(executeAtom(unsafeDir, rubyArgs(unsafeDir)), false);
      assert.strictEqual(existsSync(outPath), false);
      executeAtom(safeDir, rubyArgs(safeDir));
    });
    const invocations = stubInvocations(outPath);
    assert.strictEqual(invocations.length, 1);
    assert.strictEqual(invocations[0].at(-1), safeDir);
  } finally {
    console.warn = originalWarn;
    rmSync(stubPath, { force: true });
    rmSync(root, { recursive: true, force: true });
  }
});

it("passes the compilation database to atom for C/C++ languages only", () => {
  const root = compileCommandsProject("build");
  const comma = compileCommandsProject("a,b");
  // every character here is legal in a directory name on Windows too, so the
  // fixture works on every platform the tests run on
  const shellishDir = "cmake-build-a&calc^b%c!d";
  const shellish = compileCommandsProject(shellishDir);
  const warnings = [];
  const originalWarn = console.warn;
  console.warn = (msg) => warnings.push(msg);
  try {
    const database = join(root, "build", "compile_commands.json");
    for (const language of ["c", "cpp", "c++", "newc", "h", "hpp", "i"]) {
      assert.deepStrictEqual(atomCompileCommandsArgs(root, language), [
        "--frontend-args",
        `compile-commands=${database}`,
      ]);
    }
    for (const language of ["java", "python", "js", "swift"]) {
      assert.deepStrictEqual(atomCompileCommandsArgs(root, language), []);
    }
    // --frontend-args splits on commas
    assert.deepStrictEqual(
      atomCompileCommandsArgs(comma, "c", {
        compileCommands: join(comma, "a,b"),
      }),
      [],
    );
    assert.strictEqual(warnings.length, 1);
    // a path a Windows shell command line would interpret is never passed on,
    // even when the atom run itself would take it
    assert.deepStrictEqual(atomCompileCommandsArgs(shellish, "c"), []);
    assert.deepStrictEqual(
      atomCompileCommandsArgs(shellish, "c", {
        compileCommands: join(shellish, shellishDir),
      }),
      [],
    );
    assert.strictEqual(warnings.length, 3);
    assert.deepStrictEqual(atomCompileCommandsArgs(join(root, "build"), "c"), [
      "--frontend-args",
      `compile-commands=${database}`,
    ]);
  } finally {
    console.warn = originalWarn;
    rmSync(root, { recursive: true, force: true });
    rmSync(comma, { recursive: true, force: true });
    rmSync(shellish, { recursive: true, force: true });
  }
});

it("uses only an explicit compilation database in secure mode", async () => {
  const root = compileCommandsProject("", "elsewhere");
  try {
    const { findCompileCommands: secureFind } = await esmock("./atomUtils.js", {
      "../core/activity.js": { isSecureMode: true },
    });
    assert.strictEqual(secureFind(root), undefined);
    const explicit = join(root, "elsewhere", "compile_commands.json");
    assert.strictEqual(
      secureFind(root, { compileCommands: explicit }),
      explicit,
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

it("splits an atom command without cutting a binary path at its spaces", () => {
  assert.deepStrictEqual(splitAtomCommand("atom"), ["atom", undefined]);
  // a bare command name resolves through the PATH, so its first space splits
  assert.deepStrictEqual(splitAtomCommand("node script.js"), [
    "node",
    "script.js",
  ]);
  const spacey = mkdtempSync(join(tmpdir(), "atom split-"));
  try {
    const binDir = join(spacey, "tools dir");
    mkdirSync(binDir, { recursive: true });
    const bin = join(binDir, "run.js");
    writeFileSync(bin, "");
    // the prefix at the first space is a directory, not the binary
    assert.deepStrictEqual(splitAtomCommand(`${bin} -l c`), [bin, "-l c"]);
    // an extra argument survives whole
    assert.deepStrictEqual(splitAtomCommand(`${bin} -l c src`), [
      bin,
      "-l c src",
    ]);
  } finally {
    rmSync(spacey, { recursive: true, force: true });
  }
  // nothing on disk matches: the first space keeps the old behaviour
  assert.deepStrictEqual(splitAtomCommand("/no such dir/app arg"), [
    "/no",
    "such dir/app arg",
  ]);
});

it("atomBuildToolArgs keeps atom's Java frontend away from the project's build without starting atom", () => {
  const root = mkdtempSync(join(tmpdir(), "atom-build-tool-args-"));
  const outPath = join(root, "atom-ran.json");
  const savedSecure = process.env.CDXGEN_SECURE_MODE;
  try {
    delete process.env.CDXGEN_SECURE_MODE;
    const stubPath = recordingAtomStub("build-tool-args", outPath);
    withEnv("ATOM_CMD", `${process.execPath} ${stubPath}`, () => {
      assert.deepStrictEqual(
        atomBuildToolArgs("java", { installDeps: false }),
        [
          "--frontend-args",
          "delombok-mode=no-delombok,fetch-dependencies=false",
        ],
      );
      // The language is matched case-insensitively
      assert.deepStrictEqual(
        atomBuildToolArgs("JAVA", { installDeps: false }),
        [
          "--frontend-args",
          "delombok-mode=no-delombok,fetch-dependencies=false",
        ],
      );
      // atom's other name for the Java source frontend, in any case
      for (const language of ["javasrc", "JAVASRC", "JavaSrc"]) {
        assert.deepStrictEqual(
          atomBuildToolArgs(language, { installDeps: false }),
          [
            "--frontend-args",
            "delombok-mode=no-delombok,fetch-dependencies=false",
          ],
          language,
        );
      }
      // atom's Scala frontend runs scalasem, which builds the project and
      // cannot be told not to
      for (const language of ["scala", "sbt", "tasty", "TASTY", "Scala"]) {
        assert.strictEqual(
          atomBuildToolArgs(language, { installDeps: false }),
          undefined,
          language,
        );
      }
      // Config-file introspection does not keep the tooling on
      assert.deepStrictEqual(
        atomBuildToolArgs("java", {
          installDeps: false,
          introspect: true,
          introspectFromConfigFile: true,
        }),
        [
          "--frontend-args",
          "delombok-mode=no-delombok,fetch-dependencies=false",
        ],
      );
    });
    // The arguments were computed without running the stand-in atom
    assert.strictEqual(existsSync(outPath), false);
  } finally {
    if (savedSecure === undefined) {
      delete process.env.CDXGEN_SECURE_MODE;
    } else {
      process.env.CDXGEN_SECURE_MODE = savedSecure;
    }
    rmSync(root, { recursive: true, force: true });
  }
});

it("atomBuildToolArgs adds nothing for other languages or when tooling is allowed", () => {
  const root = mkdtempSync(join(tmpdir(), "atom-build-tool-args-none-"));
  const outPath = join(root, "atom-ran.json");
  const savedSecure = process.env.CDXGEN_SECURE_MODE;
  try {
    delete process.env.CDXGEN_SECURE_MODE;
    const stubPath = recordingAtomStub("build-tool-args-none", outPath);
    withEnv("ATOM_CMD", `${process.execPath} ${stubPath}`, () => {
      for (const language of ["c", "python", "javascript", "jar", "go"]) {
        assert.deepStrictEqual(
          atomBuildToolArgs(language, { installDeps: false }),
          [],
          language,
        );
      }
      if (!isSecureMode) {
        assert.deepStrictEqual(atomBuildToolArgs("java", {}), []);
        assert.deepStrictEqual(atomBuildToolArgs("java"), []);
        // Operator introspection keeps the project's tooling on
        assert.deepStrictEqual(
          atomBuildToolArgs("java", { installDeps: false, introspect: true }),
          [],
        );
      }
      for (const language of ["java", "JAVASRC", "tasty", "sbt"]) {
        assert.deepStrictEqual(
          atomBuildToolArgs(language, { installDeps: true }),
          [],
          language,
        );
      }
    });
    assert.strictEqual(existsSync(outPath), false);
  } finally {
    if (savedSecure === undefined) {
      delete process.env.CDXGEN_SECURE_MODE;
    } else {
      process.env.CDXGEN_SECURE_MODE = savedSecure;
    }
    rmSync(root, { recursive: true, force: true });
  }
});

it("atomBuildToolArgs turns the build off in secure mode even for introspection", () => {
  const root = mkdtempSync(join(tmpdir(), "atom-build-tool-args-secure-"));
  const outPath = join(root, "atom-ran.json");
  const savedSecure = process.env.CDXGEN_SECURE_MODE;
  try {
    process.env.CDXGEN_SECURE_MODE = "true";
    const stubPath = recordingAtomStub("build-tool-args-secure", outPath);
    const args = withEnv("ATOM_CMD", `${process.execPath} ${stubPath}`, () =>
      atomBuildToolArgs("java", { introspect: true }),
    );
    assert.deepStrictEqual(args, [
      "--frontend-args",
      "delombok-mode=no-delombok,fetch-dependencies=false",
    ]);
    assert.strictEqual(existsSync(outPath), false);
  } finally {
    if (savedSecure === undefined) {
      delete process.env.CDXGEN_SECURE_MODE;
    } else {
      process.env.CDXGEN_SECURE_MODE = savedSecure;
    }
    rmSync(root, { recursive: true, force: true });
  }
});

it("hands atom the BOM evinse annotates, for reachables and the runs that write callsites", () => {
  const dir = mkdtempSync(join(tmpdir(), "atom-bom-file-"));
  const bom = join(dir, "sbom-js.cdx.json");
  const shellishDir = join(dir, "a&b^c");
  mkdirSync(shellishDir);
  const shellish = join(shellishDir, "bom.json");
  writeFileSync(bom, "{}");
  writeFileSync(shellish, "{}");
  const warnings = [];
  const originalWarn = console.warn;
  console.warn = (msg) => warnings.push(msg);
  try {
    for (const sliceType of ["reachables", "usages", "callsites"]) {
      assert.deepStrictEqual(atomBomFileArgs(sliceType, { input: bom }), [
        "--bom-file",
        bom,
      ]);
    }
    // data-flow reads no purls from the BOM
    assert.deepStrictEqual(atomBomFileArgs("data-flow", { input: bom }), []);
    assert.deepStrictEqual(atomBomFileArgs("reachables", {}), []);
    assert.deepStrictEqual(
      atomBomFileArgs("reachables", { input: join(dir, "missing.json") }),
      [],
    );
    // a path a Windows shell command line would interpret is never passed on
    assert.deepStrictEqual(
      atomBomFileArgs("reachables", { input: shellish }),
      [],
    );
    assert.strictEqual(warnings.length, 1);
  } finally {
    console.warn = originalWarn;
    rmSync(dir, { recursive: true, force: true });
  }
});

it("atomBuildToolArgs adds --no-build-tools only for a bundled atom that accepts it", async () => {
  const savedSecure = process.env.CDXGEN_SECURE_MODE;
  const savedCmd = process.env.ATOM_CMD;
  const savedHome = process.env.ATOM_HOME;
  delete process.env.CDXGEN_SECURE_MODE;
  delete process.env.ATOM_CMD;
  delete process.env.ATOM_HOME;
  const load = (version) =>
    esmock("./atomUtils.js", {
      "node:fs": {
        readFileSync: (file, ...rest) =>
          String(file).endsWith(join("@appthreat", "atom", "package.json"))
            ? JSON.stringify({ version })
            : readFileSync(file, ...rest),
      },
    });
  try {
    const newer = await load("4.0.1");
    assert.deepStrictEqual(
      newer.atomBuildToolArgs("java", { installDeps: false }),
      [
        "--no-build-tools",
        "--frontend-args",
        "delombok-mode=no-delombok,fetch-dependencies=false",
      ],
    );
    assert.deepStrictEqual(
      newer.atomBuildToolArgs("python", { installDeps: false }),
      ["--no-build-tools"],
    );
    assert.strictEqual(
      newer.atomBuildToolArgs("scala", { installDeps: false }),
      undefined,
    );
    const older = await load("4.0.0");
    assert.deepStrictEqual(
      older.atomBuildToolArgs("python", { installDeps: false }),
      [],
    );
    process.env.ATOM_CMD = "atom";
    const custom = await load("9.0.0");
    assert.strictEqual(custom.atomSupportsNoBuildTools(), false);
  } finally {
    for (const [name, value] of [
      ["CDXGEN_SECURE_MODE", savedSecure],
      ["ATOM_CMD", savedCmd],
      ["ATOM_HOME", savedHome],
    ]) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
  }
});

it("withHeapCeiling keeps an existing JAVA_TOOL_OPTIONS and adds a ceiling only when it sets none", () => {
  assert.strictEqual(withHeapCeiling(undefined, 8 * 1024 ** 3), "-Xmx8192m");
  assert.strictEqual(
    withHeapCeiling(
      "-Dfile.encoding=UTF-8 -XX:+IgnoreUnrecognizedVMOptions -XX:-UseBASE64Intrinsics",
      1024 ** 3,
    ),
    "-Dfile.encoding=UTF-8 -XX:+IgnoreUnrecognizedVMOptions -XX:-UseBASE64Intrinsics -Xmx1024m",
  );
  assert.strictEqual(
    withHeapCeiling("-Xmx2g -Dfile.encoding=UTF-8", 1024 ** 3),
    "-Xmx2g -Dfile.encoding=UTF-8",
  );
});

// The language names the atom frontends accept with `-l`.
const ATOM_LANGUAGES = new Set([
  "js",
  "java",
  "python",
  "ruby",
  "php",
  "c",
  "cpp",
  "jar",
  "scala",
]);

describe("atomLanguageForProjectType() parity with the atom frontends", () => {
  it("maps every alias project type into the atom languages or to nothing", () => {
    for (const [group, aliases] of Object.entries(PROJECT_TYPE_ALIASES)) {
      for (const alias of aliases) {
        const language = atomLanguageForProjectType(alias);
        assert.ok(
          language === undefined || ATOM_LANGUAGES.has(language),
          `${alias} of the ${group} group maps to ${language}, which is not a language atom accepts`,
        );
        // A mapped alias never reaches atom as the raw project type, which
        // atom would reject with "No language frontend supported".
        if (language !== undefined && !ATOM_LANGUAGES.has(alias)) {
          assert.notStrictEqual(language, alias);
        }
      }
    }
  });

  it("maps the alias groups of issue 5032 to the language atom expects", () => {
    for (const alias of PROJECT_TYPE_ALIASES.js) {
      assert.strictEqual(atomLanguageForProjectType(alias), "js", alias);
    }
    for (const alias of PROJECT_TYPE_ALIASES.java) {
      // sbt, mill and scala belong to the scala group too, whose analyzer
      // decides first, so they keep the scala name.
      const expected = PROJECT_TYPE_ALIASES.scala.includes(alias)
        ? "scala"
        : "java";
      assert.strictEqual(atomLanguageForProjectType(alias), expected, alias);
    }
    for (const alias of [
      "py",
      "python",
      "pypi",
      "python312",
      "pip",
      "poetry",
      "uv",
    ]) {
      assert.strictEqual(atomLanguageForProjectType(alias), "python", alias);
    }
    for (const alias of PROJECT_TYPE_ALIASES.ruby) {
      assert.strictEqual(atomLanguageForProjectType(alias), "ruby", alias);
    }
    for (const alias of PROJECT_TYPE_ALIASES.php) {
      assert.strictEqual(atomLanguageForProjectType(alias), "php", alias);
    }
    for (const alias of PROJECT_TYPE_ALIASES.jar.concat(
      PROJECT_TYPE_ALIASES.android,
    )) {
      assert.strictEqual(atomLanguageForProjectType(alias), "jar", alias);
    }
    // The C spellings stay apart; the build-tool aliases analyse as C.
    assert.strictEqual(atomLanguageForProjectType("c"), "c");
    assert.strictEqual(atomLanguageForProjectType("cpp"), "cpp");
    assert.strictEqual(atomLanguageForProjectType("c++"), "cpp");
    for (const alias of ["conan", "collider", "cmake", "meson", "vcpkg"]) {
      assert.strictEqual(atomLanguageForProjectType(alias), "c", alias);
    }
  });

  it("leaves the types with no atom frontend unmapped", () => {
    for (const group of [
      "universal",
      "oci",
      "os",
      "hbom",
      "mcp",
      "agentic",
      "gradle-index",
      "maven-index",
      "sbt-index",
      "cargo-cache",
      "helm-index",
      "vscode-extension",
      "chrome-extension",
      "github",
      "terraform",
    ]) {
      for (const alias of PROJECT_TYPE_ALIASES[group]) {
        assert.strictEqual(
          atomLanguageForProjectType(alias),
          undefined,
          `${alias} of the ${group} group must not be handed to atom`,
        );
      }
    }
  });

  it("keeps ATOM_JS_LANGUAGES to the JS-family spellings cdxgen recognizes", () => {
    // The set names the spellings cdxgen recognizes, not the spellings atom
    // accepts: each member maps to `js` through atomLanguageForProjectType
    // before atom runs, and that mapping is what keeps atom accepting the
    // language. atom 4 rejects `node`, `nodejs` and `jsx` with "No language
    // frontend supported", so those stay out.
    assert.deepStrictEqual([...ATOM_JS_LANGUAGES].sort(), [
      "javascript",
      "js",
      "ts",
      "tsx",
      "typescript",
    ]);
    for (const language of ATOM_JS_LANGUAGES) {
      assert.strictEqual(atomLanguageForProjectType(language), "js", language);
    }
  });
});
