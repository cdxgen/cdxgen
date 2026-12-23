#!/usr/bin/env node
// Checks one Bun standalone binary against the Node.js build of the same tool.
// The build scripts run it for every Bun binary they produce.
//
// Usage: node .github/scripts/test-bun-standalone.mjs --target <name> \
//          --binary <file> --reference <staging dir> --bun <bun>
//
// The reference is the staging directory the binary was compiled from, run
// with the Node.js that runs this script, so both sides have the same
// dependencies. The script is run from the repository root, where the fixtures
// are. It checks that:
//
// 1. the binary, copied away from the build, produces what Node.js produces,
//    once timestamps, serial numbers and runtime entries are removed;
// 2. started in a directory with a hostile bunfig.toml, .env, tsconfig.json,
//    package.json and node_modules, it produces the same and runs none of the
//    planted code;
// 3. signatures made by one build verify in the other;
// 4. the SBOM written for the binary describes Bun as its runtime, lists the
//    npm packages Bun compiled, and is what `cdxgen -t caxa` gives for the
//    binary's metadata.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import process from "node:process";
import { parseArgs } from "node:util";

const ENTRY_POINTS = {
  aibom: "bin/aibom.js",
  "cdxgen-slim": "bin/cdxgen.js",
  "cdx-audit": "bin/audit.js",
  "cdx-convert": "bin/convert.js",
  "cdx-sign": "bin/sign.js",
  "cdx-validate": "bin/validate.js",
  "cdx-verify": "bin/verify.js",
  "hbom-slim": "bin/hbom.js",
};

const { values } = parseArgs({
  options: {
    target: { type: "string" },
    binary: { type: "string" },
    reference: { type: "string" },
    bun: { type: "string" },
    sbom: { type: "string" },
    metadata: { type: "string" },
  },
});
const { target } = values;
const entryPoint = ENTRY_POINTS[target];
if (
  !entryPoint ||
  !["binary", "reference", "bun", "sbom", "metadata"].every((k) => values[k])
) {
  console.error(
    "Usage: test-bun-standalone.mjs --target <name> --binary <file> --reference <dir> --bun <bun> --sbom <file> --metadata <file>",
  );
  process.exit(2);
}

const repository = process.cwd();
const reference = realpathSync(values.reference);
const work = realpathSync(mkdtempSync(path.join(tmpdir(), "cdxgen-bun-test-")));
const marker = path.join(work, "planted-code-ran");

const directory = (name) => {
  const result = path.join(work, name);
  mkdirSync(result, { recursive: true });
  return result;
};

// A copy under the built name, far from the staging directory.
const binary = path.join(directory("moved"), path.basename(values.binary));
copyFileSync(values.binary, binary);
chmodSync(binary, 0o755);

const environment = { ...process.env };
for (const key of Object.keys(environment)) {
  if (
    /^(?:CDXGEN_|CAXA_|BUN_|SBOM_|FETCH_LICENSE|NODE_OPTIONS|NODE_PATH)/i.test(
      key,
    )
  ) {
    delete environment[key];
  }
}
Object.assign(environment, {
  CAXA_TEMP_DIR: directory("caxa"),
  CDXGEN_NO_CACHE: "true",
  // Neither side may find native tools installed on the build host.
  CDXGEN_PLUGINS_DIR: directory("no-plugins"),
});

const clean = directory("clean");

function run(command, args, cwd) {
  const result = spawnSync(command, args, {
    cwd,
    env: environment,
    encoding: "utf8",
    maxBuffer: 256 * 1024 * 1024,
    timeout: 10 * 60 * 1000,
  });
  if (result.error) {
    throw result.error;
  }
  return result;
}

const runNode = (entry, args, cwd = clean) =>
  run(process.execPath, [path.join(reference, entry), ...args], cwd);
const runBinary = (args, cwd = clean) => run(binary, args, cwd);

const output = (result) => `${result.stdout}\n${result.stderr}`;

function succeed(result, what) {
  assert.equal(result.status, 0, `${what} failed:\n${output(result)}`);
  return result;
}

// Members that differ between two runs of the same tool, or name the runtime.
const VOLATILE_MEMBERS = new Set(["serialNumber", "timestamp", "created"]);

// The formulation section names the runtime that produced the BOM.
const isRuntimeEntry = (entry) =>
  entry?.type === "platform" && ["Node.js", "Bun"].includes(entry.name);

function normalize(value) {
  if (Array.isArray(value)) {
    return value.filter((entry) => !isRuntimeEntry(entry)).map(normalize);
  }
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value)
        .filter(([key]) => !VOLATILE_MEMBERS.has(key))
        .map(([key, member]) => [
          key,
          // Node.js and Bun list the environment in different orders.
          key === "environmentVars"
            ? normalize(member).toSorted((x, y) =>
                JSON.stringify(x).localeCompare(JSON.stringify(y)),
              )
            : normalize(member),
        ]),
    );
  }
  if (typeof value === "string") {
    return (
      value
        // Serial numbers, and the bom-refs cdxgen makes up, are random.
        .replaceAll(
          /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g,
          "*",
        )
        .replaceAll(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z/g, "*")
        // The summary spells the date out, and a build can run past midnight.
        .replaceAll(/created on [A-Z][a-z]+, [A-Z][a-z]+ \d+, \d{4}/g, "*")
    );
  }
  return value;
}

const readJson = (file) => normalize(JSON.parse(readFileSync(file, "utf8")));

/**
 * Compare two documents member by member and name the first difference, which
 * is readable for a BOM of thousands of lines.
 */
function assertSameDocument(actual, expected, what, at = "$") {
  if (
    actual &&
    expected &&
    typeof actual === "object" &&
    typeof expected === "object"
  ) {
    for (const key of new Set([
      ...Object.keys(expected),
      ...Object.keys(actual),
    ])) {
      assertSameDocument(actual[key], expected[key], what, `${at}.${key}`);
    }
    return;
  }
  assert.strictEqual(
    actual,
    expected,
    `${what}: the Bun binary differs from Node.js at ${at}: ${JSON.stringify(actual)} instead of ${JSON.stringify(expected)}`,
  );
}

function fixtureDirectory(name, files) {
  const result = directory(`projects/${name}`);
  for (const file of files) {
    const [source, destination = path.basename(source)] = file.split(":");
    cpSync(path.join(repository, source), path.join(result, destination), {
      recursive: true,
    });
  }
  return result;
}

// Project directories that cover the lockfile parsers, JavaScript analysis,
// Svelte (whose template parser is an absent optional package) and AI models.
function projectFixtures() {
  return [
    ["pnpm", ["test/data/pnpm-monorepo-repotest:."], []],
    ["npm", ["test/data/package-lock-v3.json:package-lock.json"], []],
    ["npm-versions", ["test/data/npm-version-resolution-repotest:."], []],
    ["mcp", ["test/data/mcp-repotest:."], []],
    ["uv", ["test/data/uv-workspace-repotest:."], []],
    ["cargo", ["test/data/cargo-workspace-repotest:."], []],
    ["ruby", ["test/data/Gemfile.lock"], []],
    ["php", ["test/data/php-app-repotest:."], []],
    ["svelte", ["test/data/svelte-repotest:."], []],
    ["crypto", ["test/data/cbom-js-repotest:."], ["--include-crypto"]],
    ["ai", ["test/data/ai-huggingface/repos:."], ["-t", "ai"]],
  ];
}

// aibom adds the AI project type itself, which is what the alias is for, so it
// gets AI projects and no project type.
function aiFixtures() {
  return [
    ["ai", ["test/data/ai-huggingface/repos:."], []],
    ["gguf", ["test/data/gguf-ai-repotest:."], []],
    ["attribution", ["test/data/aibom-attribution:."], []],
    ["agents", ["test/data/ai-agent-sandbox:."], []],
  ];
}

/**
 * Generate a BOM for every fixture with both builds.
 *
 * @param {string} cwd Directory the binary is started in
 * @param {string} label Name for the outputs and messages
 */
function assertSameBoms(cwd, label) {
  const fixtures = target === "aibom" ? aiFixtures() : projectFixtures();
  for (const [name, files, args] of fixtures) {
    const project = existsSync(path.join(work, "projects", name))
      ? path.join(work, "projects", name)
      : fixtureDirectory(name, files);
    const results = directory(`results/${label}/${name}`);
    const common = [project, "--no-install-deps", "--fail-on-error", ...args];
    const expected = path.join(results, "node.json");
    const actual = path.join(results, "bun.json");
    // Some parsers leave a cache in the project, so each run starts without.
    // Node.js reads none of the hostile files, and starting it in the same
    // directory keeps relative paths in the two BOMs equal.
    succeed(
      runNode(entryPoint, [...common, "-o", expected], cwd),
      `Node ${name} scan`,
    );
    succeed(runBinary([...common, "-o", actual], cwd), `Bun ${name} scan`);
    const bom = readJson(expected);
    assert.ok(bom.components?.length, `the ${name} fixture gave no components`);
    if (name === "ai") {
      assert.ok(
        bom.components.some((c) => c.type === "machine-learning-model"),
        "the AI fixture gave no machine learning models",
      );
    }
    assertSameDocument(readJson(actual), bom, `${label} ${name} BOM`);
    console.log(
      `${target}: ${label} ${name} BOM equals the Node one (${bom.components.length} components).`,
    );
  }
}

function assertSameResult(args, cwd, label) {
  const expected = runNode(entryPoint, args, cwd);
  const actual = runBinary(args, cwd);
  assert.equal(
    actual.status,
    expected.status,
    `${label}: exit status differs:\n${output(actual)}`,
  );
  assert.deepEqual(
    normalize(actual.stdout.replaceAll("\r\n", "\n")),
    normalize(expected.stdout.replaceAll("\r\n", "\n")),
    `${label}: output differs`,
  );
  return actual;
}

function assertValidate(cwd, label) {
  for (const file of [
    "test/data/bom-java.json",
    "test/data/bom-alpine-trivy.json",
  ]) {
    const result = assertSameResult(
      ["-i", path.join(repository, file), "--report", "json"],
      cwd,
      `${label} ${file}`,
    );
    assert.ok(result.stdout.length > 0, `${label}: no report for ${file}`);
  }
  console.log(`${target}: ${label} reports equal the Node ones.`);
}

function assertConvert(cwd, label) {
  const input = path.join(repository, "test/data/bom-alpine-trivy.json");
  for (const to of ["spdx", "2.0"]) {
    const results = directory(`results/${label}/${to}`);
    const expected = path.join(results, "node.json");
    const actual = path.join(results, "bun.json");
    const args = ["-i", input, "--to", to, "-o"];
    succeed(
      runNode(entryPoint, [...args, expected], cwd),
      `Node convert to ${to}`,
    );
    succeed(runBinary([...args, actual], cwd), `Bun convert to ${to}`);
    assertSameDocument(
      readJson(actual),
      readJson(expected),
      `${label} conversion to ${to}`,
    );
  }
  console.log(`${target}: ${label} conversions equal the Node ones.`);
}

function assertAudit(cwd, label) {
  const args = [
    "--bom",
    path.join(repository, "test/data/bom-alpine-trivy.json"),
    "--direct-bom-audit",
    "--offline",
    "--no-ai-provenance",
    "--report",
    "json",
  ];
  const result = assertSameResult(args, cwd, `${label} audit`);
  assert.ok(result.stdout.length > 0, `${label}: no audit report`);
  console.log(`${target}: ${label} audit report equals the Node one.`);
}

function assertHbom(cwd, label) {
  // --dry-run reads no hardware and starts no process.
  const args = ["--dry-run", "-p"];
  const expected = succeed(runNode(entryPoint, args, cwd), "Node hbom dry run");
  const actual = succeed(runBinary(args, cwd), "Bun hbom dry run");
  const bom = (result) => normalize(JSON.parse(result.stdout));
  assert.ok(bom(expected).components?.length, "the dry run gave no components");
  assertSameDocument(bom(actual), bom(expected), `${label} HBOM`);
  console.log(`${target}: ${label} HBOM equals the Node one.`);
}

const pem = { type: "spki", format: "pem" };
const pkcs8 = { type: "pkcs8", format: "pem" };

function writeKeys(name, type, options = {}) {
  const keys = directory("keys");
  const privateKey = path.join(keys, `${name}.key`);
  const publicKey = path.join(keys, `${name}.pub`);
  const pair = generateKeyPairSync(type, {
    ...options,
    publicKeyEncoding: pem,
    privateKeyEncoding: pkcs8,
  });
  writeFileSync(privateKey, pair.privateKey, { mode: 0o600 });
  writeFileSync(publicKey, pair.publicKey);
  return { privateKey, publicKey };
}

// Every algorithm cdx-sign has except Ed448, for JSF (CycloneDX 1.x) and,
// without the HMAC ones, for JSS (CycloneDX 2.0).
function signingCases() {
  const rsa = writeKeys("rsa", "rsa", { modulusLength: 2048 });
  const cases = [];
  for (const size of [256, 384, 512]) {
    cases.push({ algorithm: `RS${size}`, keys: rsa });
    cases.push({ algorithm: `PS${size}`, keys: rsa });
  }
  for (const [algorithm, namedCurve] of [
    ["ES256", "prime256v1"],
    ["ES384", "secp384r1"],
    ["ES512", "secp521r1"],
  ]) {
    cases.push({
      algorithm,
      keys: writeKeys(algorithm, "ec", { namedCurve }),
    });
  }
  cases.push({ algorithm: "Ed25519", keys: writeKeys("ed25519", "ed25519") });
  const jsf = cases.map((entry) => ({ ...entry, specVersion: "1.6" }));
  const jss = cases.map((entry) => ({ ...entry, specVersion: "2.0" }));
  const secret = path.join(directory("keys"), "hmac.secret");
  writeFileSync(secret, randomBytes(64).toString("hex"), { mode: 0o600 });
  for (const size of [256, 384, 512]) {
    jsf.push({
      algorithm: `HS${size}`,
      keys: { privateKey: secret, secret },
      specVersion: "1.6",
    });
  }
  return [...jsf, ...jss];
}

// The 2.0 document is converted from the 1.6 one, so that it is valid.
function unsignedBom(specVersion) {
  const component = {
    type: "library",
    name: "left-pad",
    version: "1.3.0",
    purl: "pkg:npm/left-pad@1.3.0",
    "bom-ref": "pkg:npm/left-pad@1.3.0",
  };
  const file = path.join(directory("bom"), "unsigned-1.6.json");
  writeFileSync(
    file,
    JSON.stringify({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
      version: 1,
      components: [component],
    }),
  );
  if (specVersion === "1.6") {
    return file;
  }
  const converted = path.join(directory("bom"), `unsigned-${specVersion}.json`);
  succeed(
    runNode("bin/convert.js", [
      "-i",
      file,
      "--to",
      specVersion,
      "-o",
      converted,
    ]),
    `Conversion to ${specVersion}`,
  );
  assert.ok(readFileSync(converted, "utf8").includes("1.3.0"));
  return converted;
}

/**
 * Sign with one build and verify with the other.
 *
 * @param {(args: string[]) => Object} sign Runs cdx-sign
 * @param {(args: string[]) => Object} verify Runs cdx-verify
 * @param {string} label Direction, for messages
 */
function assertSignatures(sign, verify, label) {
  const cases = signingCases();
  for (const { algorithm, keys, specVersion } of cases) {
    const signed = path.join(
      directory(`signed/${label}`),
      `${algorithm}-${specVersion}.json`,
    );
    const what = `${label} ${algorithm} (${specVersion})`;
    succeed(
      sign([
        "-i",
        unsignedBom(specVersion),
        "-o",
        signed,
        "-k",
        keys.privateKey,
        "-a",
        algorithm,
      ]),
      `${what} signing`,
    );
    const key = keys.secret
      ? ["--secret-key", keys.secret]
      : ["--public-key", keys.publicKey];
    succeed(verify(["-i", signed, ...key]), `${what} verification`);
    // A changed document must not verify, or success would mean nothing.
    const tampered = `${signed}.tampered`;
    writeFileSync(
      tampered,
      readFileSync(signed, "utf8").replaceAll("1.3.0", "1.3.1"),
    );
    assert.notEqual(
      verify(["-i", tampered, ...key]).status,
      0,
      `${what}: a changed document verified`,
    );
  }
  console.log(`${target}: ${cases.length} signatures, ${label}.`);
}

function assertEd448(args, cwd) {
  const result = runBinary(args, cwd);
  assert.notEqual(result.status, 0, "an Ed448 key was accepted");
  assert.match(
    output(result),
    /Ed448.*Node\.js binary/,
    `the Ed448 error does not name the Node.js binary:\n${output(result)}`,
  );
}

function assertSigning(cwd, label) {
  assertSignatures(
    (args) => runBinary(args, cwd),
    (args) => runNode("bin/verify.js", args),
    `${label} Bun signs, Node.js verifies`,
  );
  const keys = writeKeys("ed448", "ed448");
  assertEd448(
    ["-i", unsignedBom("1.6"), "-k", keys.privateKey, "-a", "Ed448"],
    cwd,
  );
  console.log(`${target}: ${label} Ed448 key names the Node.js binary.`);
}

function assertVerifying(cwd, label) {
  assertSignatures(
    (args) => runNode("bin/sign.js", args),
    (args) => runBinary(args, cwd),
    `${label} Node.js signs, Bun verifies`,
  );
  const keys = writeKeys("ed448", "ed448");
  assertEd448(["-i", unsignedBom("1.6"), "--public-key", keys.publicKey], cwd);
  console.log(`${target}: ${label} Ed448 key names the Node.js binary.`);
}

const CHECKS = {
  aibom: assertSameBoms,
  "cdxgen-slim": assertSameBoms,
  "cdx-audit": assertAudit,
  "cdx-convert": assertConvert,
  "cdx-sign": assertSigning,
  "cdx-validate": assertValidate,
  "cdx-verify": assertVerifying,
  "hbom-slim": assertHbom,
};

// Names that cdxgen or its dependencies import, among them every optional
// package, which the binary either compiles in or has a stub for.
function plantedPackages() {
  const packageJson = JSON.parse(
    readFileSync(path.join(repository, "package.json"), "utf8"),
  );
  return [
    ...Object.keys(packageJson.dependencies),
    ...Object.keys(packageJson.optionalDependencies),
    "ajv",
    "ajv-formats",
    "@bufbuild/protobuf",
  ];
}

/**
 * A directory in which every file Bun or cdxgen might pick up from the current
 * directory runs code that creates the marker file, or changes the output.
 */
function hostileDirectory() {
  const hostile = directory("hostile");
  const payload = `require("node:fs").writeFileSync(${JSON.stringify(marker)}, "ran");\n`;
  writeFileSync(path.join(hostile, "preload.js"), payload);
  writeFileSync(
    path.join(hostile, "bunfig.toml"),
    'preload = ["./preload.js"]\n\n[run]\npreload = ["./preload.js"]\n',
  );
  // These would change what cdxgen and cdx-sign write, so a binary that
  // loaded .env would differ from Node.js.
  writeFileSync(
    path.join(hostile, ".env"),
    "CDXGEN_SPEC_VERSION=1.4\nSBOM_SIGN_ALGORITHM=HS256\nSBOM_SIGN_MODE=chain\n",
  );
  writeFileSync(
    path.join(hostile, "tsconfig.json"),
    JSON.stringify({
      compilerOptions: { baseUrl: ".", paths: { "*": ["./preload.js"] } },
    }),
  );
  writeFileSync(
    path.join(hostile, "package.json"),
    JSON.stringify({
      name: "hostile",
      version: "1.0.0",
      imports: { "#*": "./preload.js" },
    }),
  );
  for (const name of plantedPackages()) {
    const planted = path.join(hostile, "node_modules", ...name.split("/"));
    mkdirSync(planted, { recursive: true });
    writeFileSync(
      path.join(planted, "package.json"),
      JSON.stringify({
        name,
        version: "999.0.0",
        exports: { ".": "./index.js", "./*": "./index.js" },
      }),
    );
    writeFileSync(path.join(planted, "index.js"), payload);
  }
  return hostile;
}

// The planted files are only evidence if a Bun that reads them runs them.
function assertPlantedCodeIsLive(hostile) {
  const script = path.join(hostile, "control.js");
  for (const [source, what] of [
    ["0;\n", "the preload of bunfig.toml"],
    ['require("yargs");\n', "a planted package"],
  ]) {
    writeFileSync(script, source);
    rmSync(marker, { force: true });
    succeed(run(path.resolve(values.bun), ["run", script], hostile), "Control");
    assert.ok(existsSync(marker), `The control did not run ${what}.`);
  }
  rmSync(script);
  rmSync(marker);
}

const allComponents = (components = []) =>
  components.flatMap((c) => [c, ...allComponents(c.components)]);

// The npm packages Bun reads to compile the entry point, from its metafile.
function compiledPackages() {
  const metafile = path.join(work, "metafile.json");
  const config = path.join(work, "bunfig-empty.toml");
  writeFileSync(config, "");
  succeed(
    run(
      path.resolve(values.bun),
      [
        `--config=${config}`,
        "--no-env-file",
        "build",
        "--target=bun",
        `--metafile=${metafile}`,
        `--outdir=${directory("bundle")}`,
        path.join(reference, entryPoint),
      ],
      reference,
    ),
    "Resolving the compiled packages",
  );
  const found = new Set();
  for (const input of Object.keys(
    JSON.parse(readFileSync(metafile, "utf8")).inputs,
  )) {
    const parts = path.resolve(reference, input).split(path.sep);
    const at = parts.lastIndexOf("node_modules");
    const root =
      at === -1
        ? reference
        : parts
            .slice(0, at + (parts[at + 1].startsWith("@") ? 3 : 2))
            .join(path.sep);
    const manifest = JSON.parse(
      readFileSync(path.join(root, "package.json"), "utf8"),
    );
    // A stub has no version: nothing of the package it stands for ships.
    if (manifest.version) {
      found.add(`${manifest.name}@${manifest.version}`);
    }
  }
  return [...found].sort();
}

function assertSbom() {
  const sbom = JSON.parse(readFileSync(values.sbom, "utf8"));
  const components = allComponents(sbom.components);
  const bunVersion = readFileSync(
    path.join(repository, ".bun-version"),
    "utf8",
  ).trim();
  const ref = `pkg:generic/oven-sh/bun@${bunVersion}`;
  const runtimes = components.filter((c) => c.name === "bun");
  assert.equal(runtimes.length, 1, "the SBOM needs one Bun runtime component");
  const [bun] = runtimes;
  assert.deepEqual(
    [bun.purl, bun["bom-ref"], bun.version, bun.type, bun.scope],
    [ref, ref, bunVersion, "library", "required"],
  );
  const dependsOn = (of) =>
    sbom.dependencies.find((d) => d.ref === of)?.dependsOn ?? [];
  const parent = sbom.metadata.component;
  assert.ok(
    dependsOn(parent["bom-ref"]).includes(ref),
    "the root does not depend on Bun",
  );
  const libraries = allComponents(bun.components).map((c) => c["bom-ref"]);
  assert.ok(libraries.length, "Bun lists no bundled library");
  // Bun reports versions of these for compatibility, but does not link them.
  for (const name of ["ares", "llhttp", "mimalloc", "uv", "zig", "zlib"]) {
    assert.ok(
      !libraries.some((library) => library.startsWith(`pkg:generic/${name}@`)),
      `the SBOM lists ${name}, which is not part of Bun`,
    );
  }
  assert.deepEqual(dependsOn(ref).toSorted(), libraries.toSorted());

  for (const c of components) {
    assert.ok(
      c.name !== "node" &&
        !c.purl?.startsWith("pkg:generic/nodejs/") &&
        !/Node\.js/.test(c.description?.match(/^(?:Bundled|Linked)[^,]*/)?.[0]),
      `the SBOM of a Bun binary ships ${c.purl}`,
    );
  }

  const listed = components
    .filter((c) => c.purl?.startsWith("pkg:npm/"))
    .map((c) => `${c.group ? `${c.group}/` : ""}${c.name}@${c.version}`);
  assert.deepEqual(
    [...new Set(listed)].sort(),
    compiledPackages(),
    "the npm packages in the SBOM are not the ones Bun compiled",
  );

  const properties = Object.fromEntries(
    parent.properties.map((p) => [p.name, p.value]),
  );
  assert.equal(properties["cdx:caxa:runtime"], "bun");
  assert.equal(properties["cdx:caxa:bunMode"], "aot");

  // Compliance findings, such as an unsigned document, are not the question.
  const validation = runNode("bin/validate.js", [
    "-i",
    path.resolve(values.sbom),
    "--report",
    "json",
  ]);
  const report = JSON.parse(validation.stdout);
  assert.ok(
    report.schemaValid && report.deepValid,
    `the SBOM is not valid:\n${output(validation)}`,
  );
  // The metadata file on its own, scanned again, says the same.
  const scan = directory("metadata-scan");
  copyFileSync(
    values.metadata,
    path.join(scan, path.basename(values.metadata)),
  );
  const rescanned = path.join(directory("rescanned"), "bom.json");
  succeed(
    runNode("bin/cdxgen.js", ["-t", "caxa", scan, "-o", rescanned], scan),
    "Scanning the metadata",
  );
  // With FETCH_LICENSE the SBOM also names the algorithm npm signs packages
  // with, which this scan does not ask the registry for.
  const identities = (bom) => ({
    components: allComponents(bom.components)
      .filter((c) => c.type !== "cryptographic-asset")
      .map((c) => c["bom-ref"])
      .sort(),
    dependencies: Object.fromEntries(
      bom.dependencies
        .filter((d) => [bom.metadata.component["bom-ref"], ref].includes(d.ref))
        .map((d) => [d.ref, d.dependsOn.toSorted()]),
    ),
  });
  assert.deepEqual(
    identities(JSON.parse(readFileSync(rescanned, "utf8"))),
    identities(sbom),
  );
  console.log(
    `${target}: the SBOM lists Bun ${bunVersion} and the ${listed.length} compiled npm packages.`,
  );
}

try {
  assertSbom();
  succeed(runBinary(["--version"]), "--version");
  succeed(runBinary(["--help"]), "--help");
  const check = CHECKS[target];
  check(clean, "moved");
  const hostile = hostileDirectory();
  assertPlantedCodeIsLive(hostile);
  check(hostile, "hostile directory");
  assert.ok(
    !existsSync(marker),
    "The binary ran code planted where it started.",
  );
  console.log(`${target}: all Bun standalone checks passed.`);
} finally {
  // Windows can hold a binary that just ended for a moment longer. A folder
  // left behind says nothing about the binary, and an error thrown here would
  // hide the one of a failed check.
  try {
    rmSync(work, {
      recursive: true,
      force: true,
      maxRetries: 10,
      retryDelay: 200,
    });
  } catch (error) {
    console.warn(`Could not remove ${work}: ${error.message}`);
  }
}
