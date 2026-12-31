// biome-ignore-all lint/suspicious/noTemplateCurlyInString: Maven expands ${name} in a POM
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { crc32 } from "node:zlib";

import esmock from "esmock";
import { assert, it } from "poku";

import { resetRunState } from "../core/runState.js";

// Maven is replaced by a function in place of safeSpawnSync, so the cases run
// without Maven, without a network and on Windows.

const actualFs = await import("../core/fs.js");
const actualMessages = await import("../core/messages.js");

const ENV_NAMES = [
  "MVN_ARGS",
  "MAVEN_ARGS",
  "MAVEN_OPTS",
  "MAVEN_CACHE_DIR",
  "MAVEN_CENTRAL_MIRROR",
];

/** A zip archive with one stored entry for a class. */
function jarWith(className) {
  const name = Buffer.from(`${className.replaceAll(".", "/")}.class`);
  const data = Buffer.from("class");
  const common = Buffer.alloc(26);
  common.writeUInt16LE(20, 0);
  common.writeUInt32LE(crc32(data), 10);
  common.writeUInt32LE(data.length, 14);
  common.writeUInt32LE(data.length, 18);
  common.writeUInt16LE(name.length, 22);
  const local = Buffer.concat([
    Buffer.from("PK\x03\x04", "latin1"),
    common,
    name,
    data,
  ]);
  const central = Buffer.concat([
    Buffer.from("PK\x01\x02\x14\x00", "latin1"),
    common,
    Buffer.alloc(14),
    name,
  ]);
  const end = Buffer.alloc(22);
  end.write("PK\x05\x06", "latin1");
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(central.length, 12);
  end.writeUInt32LE(local.length, 16);
  return Buffer.concat([local, central, end]);
}

/** Write an artifact in the layout of a Maven repository. */
function writeArtifact(repo, group, name, version, jar, opts = {}) {
  const dir = join(repo, ...group.split("."), name, version);
  mkdirSync(dir, { recursive: true });
  const suffix = opts.classifier ? `-${opts.classifier}` : "";
  writeFileSync(join(dir, `${name}-${version}${suffix}.jar`), jar);
  if (opts.pom !== false) {
    writeFileSync(
      join(dir, `${name}-${version}.pom`),
      `<project><groupId>${group}</groupId><artifactId>${name}</artifactId><version>${version}</version></project>`,
    );
  }
}

/** Put the environment back as `saved` holds it. */
function restoreEnv(saved) {
  for (const [name, value] of Object.entries(saved)) {
    if (value === undefined) {
      delete process.env[name];
    } else {
      process.env[name] = value;
    }
  }
  resetRunState();
}

/**
 * Collect the dependencies of a project with a stand-in for Maven.
 *
 * @param {Function} maven Receives the output directory and returns the
 *   result of the run
 * @param {Object} [opts]
 * @param {Object} [opts.env] Environment variables of the scan
 * @param {Object} [opts.files] Text of files to write below the project
 * @param {Object} [opts.mocks] Further modules to replace
 * @param {boolean} [opts.withOutcome] Whether the caller reports the loss
 */
async function collect(
  maven,
  { env = {}, files = {}, mocks = {}, withOutcome } = {},
) {
  const saved = Object.fromEntries(ENV_NAMES.map((n) => [n, process.env[n]]));
  const root = mkdtempSync(join(tmpdir(), "cdxgen-mvn-copy-"));
  const printed = [];
  const original = {
    log: console.log,
    warn: console.warn,
    error: console.error,
  };
  const calls = [];
  const outcome = withOutcome ? {} : undefined;
  let error;
  let mapping;
  try {
    for (const name of ENV_NAMES) {
      delete process.env[name];
    }
    Object.assign(process.env, { MAVEN_CACHE_DIR: join(root, "m2"), ...env });
    const project = join(root, "project", "module");
    mkdirSync(project, { recursive: true });
    for (const [name, text] of Object.entries(files)) {
      mkdirSync(join(root, "project", name, ".."), { recursive: true });
      writeFileSync(join(root, "project", name), text);
    }
    resetRunState();
    const { collectMvnDependencies } = await esmock("./deps.js", {
      "../core/fs.js": {
        ...actualFs,
        safeSpawnSync: (_command, args) => {
          const outputDir = args
            .find((arg) => arg.startsWith("-DoutputDirectory="))
            .slice("-DoutputDirectory=".length);
          calls.push({ args, outputDir });
          return maven(outputDir);
        },
      },
      "../core/messages.js": {
        ...actualMessages,
        reportMessage: (code, values) =>
          printed.push(actualMessages.formatMessage(code, values).text),
      },
      ...mocks,
    });
    for (const name of Object.keys(original)) {
      console[name] = (...args) => printed.push(args.join(" "));
    }
    try {
      mapping = await collectMvnDependencies(
        "mvn",
        project,
        true,
        false,
        outcome,
      );
    } catch (err) {
      error = err;
    }
    return {
      args: calls[0].args,
      error,
      mapping,
      outcome,
      outputDirLeft: existsSync(calls[0].outputDir),
      printed: printed.join("\n"),
    };
  } finally {
    Object.assign(console, original);
    restoreEnv(saved);
    rmSync(root, { recursive: true, force: true });
  }
}

const TEXT_PURL = "pkg:maven/org.example/text@1.9?type=jar";
const copyText = (dir) =>
  writeArtifact(dir, "org.example", "text", "1.9", jarWith("org.example.Text"));

await it("the jars Maven copied before it failed are read", async () => {
  for (const result of [
    { status: 1, stdout: "[ERROR] BUILD FAILURE", stderr: "" },
    // --fail-never: Maven exits with 0 and tells of the failure in its output
    { status: 0, stdout: "[INFO] BUILD FAILURE\n[ERROR] no a", stderr: "" },
    // --fail-never with -q in MVN_ARGS
    { status: 0, stdout: "[ERROR] no a", stderr: "" },
    // Stopped by the time limit
    { status: null, error: new Error("ETIMEDOUT"), stdout: "", stderr: "" },
  ]) {
    const { mapping, outcome, outputDirLeft, printed } = await collect(
      (dir) => {
        copyText(dir);
        return result;
      },
      { withOutcome: true },
    );
    assert.deepStrictEqual(Object.keys(mapping), [TEXT_PURL]);
    assert.deepStrictEqual(mapping[TEXT_PURL].namespaces, ["org.example.Text"]);
    assert.strictEqual(outcome.incomplete, true);
    assert.ok(!outputDirLeft, "the output directory is removed");
    // The caller knows what else was found, so it reports the loss.
    assert.ok(!printed.includes("could not copy"), printed);
  }
});

await it("a complete run is not reported as a failure", async () => {
  const { mapping, outcome, printed } = await collect(
    (dir) => {
      copyText(dir);
      // A plugin may log an error in a build that succeeds.
      return {
        status: 0,
        stdout: "[ERROR] a remark\n[INFO] BUILD SUCCESS",
        stderr: "",
      };
    },
    { withOutcome: true },
  );
  assert.deepStrictEqual(Object.keys(mapping), [TEXT_PURL]);
  assert.deepStrictEqual(outcome, {});
  assert.ok(!printed.includes("could not copy"), printed);
});

await it("a caller without an outcome gets a message that says what was read", async () => {
  const { printed } = await collect((dir) => {
    copyText(dir);
    return { status: 1, stdout: "", stderr: "" };
  });
  assert.match(printed, /Jars read for class names: 1\./);
  assert.match(printed, /mvn install/);
});

await it("a failure before the first copy prints one message", async () => {
  const { mapping, printed } = await collect(() => ({
    status: 1,
    stdout: "",
    stderr: "",
  }));
  assert.deepStrictEqual(mapping, {});
  assert.match(printed, /Jars read for class names: 0\./);
  assert.ok(!printed.includes("did not contain any jars"), printed);
});

await it("a jar whose copy was interrupted is left out", async () => {
  const { mapping } = await collect((dir) => {
    copyText(dir);
    const whole = jarWith("org.example.Cut");
    writeArtifact(dir, "org.example", "empty", "1", Buffer.alloc(0));
    writeArtifact(dir, "org.example", "cut", "1", whole.subarray(0, 40));
    // Maven copies the POM after the jar.
    writeArtifact(dir, "org.example", "nopom", "1", whole, { pom: false });
    return { status: 1, stdout: "", stderr: "" };
  });
  assert.deepStrictEqual(Object.keys(mapping), [TEXT_PURL]);
});

await it("a rate limited run keeps what it copied and prints the rate limit only", async () => {
  const { mapping, outcome, printed } = await collect(
    (dir) => {
      copyText(dir);
      return { status: 1, stdout: "[ERROR] status code: 429", stderr: "" };
    },
    { withOutcome: true },
  );
  assert.deepStrictEqual(Object.keys(mapping), [TEXT_PURL]);
  assert.deepStrictEqual(outcome, { incomplete: true, rateLimited: true });
  assert.match(printed, /HTTP 429/);
});

await it("the output directory is removed when reading the jars throws", async () => {
  const { error, outputDirLeft } = await collect(
    (dir) => {
      copyText(dir);
      return { status: 0, stdout: "BUILD SUCCESS", stderr: "" };
    },
    {
      mocks: {
        "../parsers/xml.js": {
          xml2js: () => {
            throw new Error("unreadable POM");
          },
        },
      },
    },
  );
  assert.strictEqual(error?.message, "unreadable POM");
  assert.ok(!outputDirLeft);
});

await it("dry run mode reports no failure", async () => {
  const { mapping, printed } = await collect(() => ({
    status: 1,
    error: Object.assign(new Error("blocked"), { dryRun: true }),
  }));
  assert.deepStrictEqual(mapping, {});
  assert.ok(!printed.includes("could not copy"), printed);
});

await it("the fail mode of the user is kept", async () => {
  const ok = () => ({ status: 0, stdout: "", stderr: "" });
  const modes = async (env) =>
    (await collect(ok, { env })).args.filter((arg) =>
      /^(-f[a-z]+|--fail-[a-z-]+)$/.test(arg),
    );
  assert.deepStrictEqual(await modes({}), ["-fn"]);
  assert.deepStrictEqual(await modes({ MVN_ARGS: "-q -o -pl a" }), ["-fn"]);
  for (const mode of ["-ff", "--fail-fast", "-fae", "--fail-at-end", "-fn"]) {
    assert.deepStrictEqual(await modes({ MVN_ARGS: `-q ${mode}` }), [mode]);
  }
  // With the output in a file only the exit code tells of a failure.
  assert.deepStrictEqual(await modes({ MVN_ARGS: "-l out.log" }), ["-fae"]);
  assert.deepStrictEqual(await modes({ MAVEN_ARGS: "--log-file=x" }), ["-fae"]);
});

// Every place and form of the log file option. A module that is run on its own
// uses the .mvn directory of the project above it.
const LOG_FILE_SETTINGS = [
  "-l build.log",
  "-lbuild.log",
  "-l=build.log",
  "--log-file build.log",
  "--log-file=build.log",
  "-Dorg.slf4j.simpleLogger.logFile=build.log",
].flatMap((option) => [
  { env: { MVN_ARGS: option } },
  { env: { MAVEN_ARGS: option } },
  { files: { ".mvn/maven.config": `${option.replace(" ", "\n")}\n` } },
  { files: { ".mvn/maven.config": option } },
]);
LOG_FILE_SETTINGS.push(
  { env: { MAVEN_OPTS: "-Dorg.slf4j.simpleLogger.logFile=build.log" } },
  {
    files: { ".mvn/jvm.config": "-Dorg.slf4j.simpleLogger.logFile=build.log" },
  },
);
const silent = (dir) => {
  copyText(dir);
  return { status: 0, stdout: "", stderr: "" };
};

await it("a log file set anywhere keeps the exit code of a failed run", async () => {
  for (const setting of LOG_FILE_SETTINGS) {
    const label = JSON.stringify(setting);
    const complete = await collect(silent, { ...setting, withOutcome: true });
    assert.ok(complete.args.includes("-fae"), label);
    assert.ok(!complete.args.includes("-fn"), label);
    // Without --fail-never the exit code of 0 is a success.
    assert.deepStrictEqual(complete.outcome, {}, label);
  }
});

await it("a silent run under --fail-never is no proof of a complete copy", async () => {
  // The user's own --fail-never with a log file, and output that went
  // somewhere cdxgen does not know of.
  for (const setting of [
    {},
    ...LOG_FILE_SETTINGS.filter(({ env }) => !env?.MAVEN_ARGS).map(
      ({ env, files }) => ({ env: { ...env, MAVEN_ARGS: "-fn" }, files }),
    ),
    { env: { MVN_ARGS: "-q -fn -lbuild.log" } },
  ]) {
    const label = JSON.stringify(setting);
    const { mapping, outcome, printed } = await collect(silent, {
      ...setting,
      withOutcome: true,
    });
    assert.strictEqual(outcome.incomplete, true, label);
    assert.deepStrictEqual(Object.keys(mapping), [TEXT_PURL], label);
    assert.ok(!printed.includes("could not copy"), printed);
  }
  // Nothing is claimed to a caller that did not ask for the outcome.
  assert.ok(!(await collect(silent)).printed.includes("could not copy"));
});

await it("a quiet run without an error is complete wherever quiet is set", async () => {
  for (const option of ["-q", "--quiet"]) {
    for (const setting of [
      { env: { MVN_ARGS: option } },
      { env: { MAVEN_ARGS: option } },
      { files: { ".mvn/maven.config": `-B\n${option}\n` } },
    ]) {
      const label = JSON.stringify(setting);
      const options = { ...setting, withOutcome: true };
      assert.deepStrictEqual(
        (await collect(silent, options)).outcome,
        {},
        label,
      );
      const failed = await collect(
        () => ({ status: 0, stdout: "[ERROR] no a", stderr: "" }),
        options,
      );
      assert.strictEqual(failed.outcome.incomplete, true, label);
    }
  }
});

await it("the fail mode in .mvn/maven.config is kept", async () => {
  const run = (mode) =>
    collect(silent, {
      files: { ".mvn/maven.config": mode },
      withOutcome: true,
    });
  const atEnd = await run("--fail-at-end");
  assert.ok(!atEnd.args.some((arg) => arg.startsWith("-f")));
  assert.deepStrictEqual(atEnd.outcome, {});
  assert.strictEqual((await run("-fn")).outcome.incomplete, true);
});

await it("the modules of the project and artifacts without a jar are not counted", async () => {
  const { countMavenJarsRead } = await import("./deps.js");
  const root = mkdtempSync(join(tmpdir(), "cdxgen-mvn-count-"));
  try {
    const pom = (name, text) => {
      writeFileSync(join(root, name), `<project>${text}</project>`);
      return join(root, name);
    };
    const poms = [
      pom(
        "a.xml",
        "<parent><groupId>lab</groupId><version>1</version></parent><artifactId>a</artifactId>",
      ),
      pom(
        "b.xml",
        "<groupId>lab</groupId><artifactId>b</artifactId><version>${revision}</version>",
      ),
      pom("broken.xml", "<oops"),
      join(root, "missing.xml"),
    ];
    const component = (group, name, version, qualifiers = "type=jar") => ({
      group,
      name,
      version,
      purl: `pkg:maven/${group}/${name}@${version}?${qualifiers}`,
    });
    const components = [
      component("lab", "a", "1"),
      component("lab", "a", "1", "classifier=tests&type=test-jar"),
      component("lab", "b", "2"),
      // A published release of the same library is a library.
      component("lab", "a", "0.9"),
      component("org.example", "dist", "1", "type=zip"),
      component("org.example", "text", "1.9"),
      component("org.example", "text", "1.9", "classifier=sources&type=jar"),
    ];
    assert.deepStrictEqual(
      countMavenJarsRead(components, { [TEXT_PURL]: {} }, poms),
      { found: 1, total: 2 },
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

await it("the jars Maven did not copy are read from the local repository", async () => {
  const saved = Object.fromEntries(ENV_NAMES.map((n) => [n, process.env[n]]));
  const root = mkdtempSync(join(tmpdir(), "cdxgen-mvn-repo-"));
  const { collectMavenRepositoryJars, countMavenJarsRead } = await import(
    "./deps.js"
  );
  try {
    process.env.MAVEN_CACHE_DIR = root;
    const component = (name, version, qualifiers = "type=jar", extra = {}) => ({
      group: "org.example",
      name,
      version,
      purl: `pkg:maven/org.example/${name}@${version}?${qualifiers}`,
      ...extra,
    });
    const write = (name, version, jar, opts) =>
      writeArtifact(root, "org.example", name, version, jar, opts);
    write("io", "2.7", jarWith("org.example.Old"));
    write("io", "2.11", jarWith("org.example.New"));
    write("cut", "1", Buffer.from("PK\x03\x04", "latin1"));
    write("known", "1", jarWith("org.example.K"));
    write("base", "1", jarWith("org.example.T"), { classifier: "tests" });
    const components = [
      component("io", "2.7"),
      component("io", "2.11"),
      component("cut", "1"),
      component("known", "1"),
      component("base", "1"),
      component("base", "1", "classifier=tests&type=test-jar"),
      component("bom", "1", "type=pom"),
      component("known", "1", "type=ejb", { type: "application" }),
      { name: "x", version: "1", purl: "pkg:npm/x@1" },
    ];
    const known = { [components[3].purl]: { namespaces: ["copied"] } };
    const found = await collectMavenRepositoryJars(components, known);
    assert.deepStrictEqual(
      Object.fromEntries(
        Object.entries(found).map(([purl, entry]) => [purl, entry.namespaces]),
      ),
      {
        [components[0].purl]: ["org.example.Old"],
        [components[1].purl]: ["org.example.New"],
        [components[5].purl]: ["org.example.T"],
      },
    );
    assert.deepStrictEqual(
      countMavenJarsRead(components, { ...known, ...found }),
      { found: 4, total: 6 },
    );
    // A jar Maven downloads after a lookup that missed it is found.
    const late = component("late", "1");
    assert.deepStrictEqual(await collectMavenRepositoryJars([late]), {});
    write("late", "1", jarWith("org.example.Late"));
    assert.deepStrictEqual(
      Object.keys(await collectMavenRepositoryJars([late])),
      [late.purl],
    );
  } finally {
    restoreEnv(saved);
    rmSync(root, { recursive: true, force: true });
  }
});
