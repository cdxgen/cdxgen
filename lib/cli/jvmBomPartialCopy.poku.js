// biome-ignore-all lint/suspicious/noTemplateCurlyInString: Maven expands ${name} in the output path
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

// A project of four modules that was not installed, where b and d use a. Maven
// is replaced by a function in place of safeSpawnSync, so the cases run
// without Maven, without a network and on Windows.

const actualFs = await import("../core/fs.js");
const actualMessages = await import("../core/messages.js");

const MODULES = ["a", "b", "c", "d"];
const ENV_NAMES = [
  "MVN_ARGS",
  "MAVEN_ARGS",
  "MAVEN_OPTS",
  "MAVEN_CACHE_DIR",
  "MAVEN_CENTRAL_MIRROR",
];
const NOT_INSTALLED =
  "[ERROR] Failed to execute goal on project b: Could not resolve dependencies\n[INFO] BUILD FAILURE\n";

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

/** Write the library a module depends on in the layout of a repository. */
function writeLibrary(repo, module) {
  const dir = join(repo, "org", "example", `${module}-lib`, "1");
  mkdirSync(dir, { recursive: true });
  writeFileSync(
    join(dir, `${module}-lib-1.jar`),
    jarWith(`org.example.${module}.Lib`),
  );
  writeFileSync(
    join(dir, `${module}-lib-1.pom`),
    `<project><groupId>org.example</groupId><artifactId>${module}-lib</artifactId><version>1</version></project>`,
  );
}

const node = (artifactId, children = [], extra = {}) => ({
  groupId: artifactId.endsWith("-lib") ? "org.example" : "lab",
  artifactId,
  version: "1",
  type: "jar",
  scope: "compile",
  children,
  ...extra,
});

/** The tree of a module, in a run that also builds module a or without it. */
function moduleTree(module, inReactor) {
  const own = node(`${module}-lib`);
  if (module !== "b" && module !== "d") {
    return node(module, [own]);
  }
  return node(module, [node("a", inReactor ? [node("a-lib")] : []), own]);
}

/**
 * Scan the project with a stand-in for Maven.
 *
 * @param {Object} opts
 * @param {string[]} opts.copied Modules whose libraries Maven copies
 * @param {string[]} opts.downloaded Modules whose libraries it downloads
 * @param {string} [opts.copyOutput] What the copy run prints
 * @param {string} [opts.failing] Module whose tree cannot be built
 * @param {string} [opts.cutTree] Module whose tree file is not finished
 */
async function scan({
  copied,
  downloaded,
  copyOutput = NOT_INSTALLED,
  failing,
  cutTree,
}) {
  const saved = Object.fromEntries(ENV_NAMES.map((n) => [n, process.env[n]]));
  const root = mkdtempSync(join(tmpdir(), "cdxgen-partial-copy-"));
  const project = join(root, "project");
  const repo = join(root, "m2");
  const runs = [];
  const outputDirs = [];
  const printed = [];
  const original = {
    log: console.log,
    warn: console.warn,
    error: console.error,
  };
  const spawn = (_command, args, options) => {
    const module = MODULES.find((m) => options.cwd === join(project, m));
    const outputDir = args
      .find((arg) => arg.startsWith("-DoutputDirectory="))
      ?.slice("-DoutputDirectory=".length);
    if (outputDir) {
      runs.push(`copy ${module || "root"}`);
      outputDirs.push(outputDir);
      for (const m of copied) {
        writeLibrary(outputDir, m);
      }
      for (const m of downloaded) {
        writeLibrary(repo, m);
      }
      return { status: 0, stdout: copyOutput, stderr: "" };
    }
    const outputFile = args
      .find((arg) => arg.startsWith("-DoutputFile="))
      ?.slice("-DoutputFile=".length);
    if (!outputFile) {
      return { status: 0, stdout: "", stderr: "" };
    }
    const single = args.includes("-N");
    runs.push(`${single ? "parent" : "tree"} ${module || "root"}`);
    if (!args.includes("-DoutputType=json")) {
      return { status: 1, stdout: "[ERROR] no", stderr: "" };
    }
    const write = (artifactId, text) =>
      writeFileSync(
        outputFile
          .replaceAll("${project.groupId}", "lab")
          .replaceAll("${project.artifactId}", artifactId),
        text,
      );
    if (!module) {
      write("app", JSON.stringify(node("app", [], { type: "pom" })));
    }
    const built = module ? [module] : single ? [] : MODULES;
    for (const m of built.filter((name) => name !== failing)) {
      const text = JSON.stringify(moduleTree(m, !module));
      write(m, m === cutTree && !module ? text.slice(0, 30) : text);
    }
    return built.includes(failing) || (cutTree && !module && !single)
      ? { status: 1, stdout: "[ERROR] no\n[INFO] BUILD FAILURE", stderr: "" }
      : { status: 0, stdout: "[INFO] BUILD SUCCESS", stderr: "" };
  };
  try {
    mkdirSync(project);
    writeFileSync(
      join(project, "pom.xml"),
      `<project><modelVersion>4.0.0</modelVersion><groupId>lab</groupId><artifactId>app</artifactId><version>1</version><packaging>pom</packaging><modules>${MODULES.map((m) => `<module>${m}</module>`).join("")}</modules></project>`,
    );
    for (const m of MODULES) {
      mkdirSync(join(project, m));
      writeFileSync(
        join(project, m, "pom.xml"),
        `<project><modelVersion>4.0.0</modelVersion><groupId>lab</groupId><artifactId>${m}</artifactId><version>1</version><dependencies><dependency><groupId>org.example</groupId><artifactId>${m}-lib</artifactId><version>1</version></dependency></dependencies></project>`,
      );
    }
    for (const name of ENV_NAMES) {
      delete process.env[name];
    }
    process.env.MAVEN_CACHE_DIR = repo;
    resetRunState();
    const fsMock = {
      "../core/fs.js": { ...actualFs, safeSpawnSync: spawn },
      "../core/messages.js": {
        ...actualMessages,
        reportMessage: (code, values) =>
          printed.push(actualMessages.formatMessage(code, values).text),
      },
    };
    const deps = await esmock("../inventory/deps.js", fsMock);
    const { createJavaBom } = await esmock("./jvmBom.js", {
      ...fsMock,
      "../inventory/deps.js": deps,
    });
    for (const name of Object.keys(original)) {
      console[name] = (...args) => printed.push(args.join(" "));
    }
    const { bomJson } = await createJavaBom(project, {
      deep: true,
      installDeps: true,
      multiProject: true,
      projectType: ["java"],
      specVersion: 1.6,
    });
    const withNames = bomJson.components
      .filter((c) =>
        c.properties?.some((p) => p.name === "internal:Namespaces" && p.value),
      )
      .map((c) => c.name)
      .sort();
    const edges = Object.fromEntries(
      bomJson.dependencies.map((d) => [
        d.ref.replace(/^.*\/(.*)@.*$/, "$1"),
        d.dependsOn.map((ref) => ref.replace(/^.*\/(.*)@.*$/, "$1")).sort(),
      ]),
    );
    return {
      copyLines: printed.filter((line) => line.includes("could not copy")),
      edges,
      outputDirsLeft: outputDirs.filter((dir) => existsSync(dir)),
      printed: printed.join("\n"),
      runs,
      withNames,
    };
  } finally {
    Object.assign(console, original);
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) {
        delete process.env[name];
      } else {
        process.env[name] = value;
      }
    }
    resetRunState();
    rmSync(root, { recursive: true, force: true });
  }
}

await it("class names survive a module whose dependencies Maven cannot copy", async () => {
  const { copyLines, outputDirsLeft, printed, runs, withNames } = await scan({
    copied: ["a", "c"],
    downloaded: ["a", "b", "c"],
  });
  // a-lib and c-lib were copied, b-lib was only downloaded.
  assert.deepStrictEqual(withNames, ["a-lib", "b-lib", "c-lib"]);
  assert.strictEqual(copyLines.length, 1, printed);
  // d-lib is nowhere. Module a has no jar either, but it is no library.
  assert.match(copyLines[0], /3 of 4/);
  assert.match(copyLines[0], /mvn install/);
  assert.deepStrictEqual(outputDirsLeft, []);
  assert.deepStrictEqual(runs, ["copy root", "parent root", "tree root"]);
});

await it("no message is printed when the jar of every library was read", async () => {
  // The second output is that of a run whose output went to a file.
  for (const copyOutput of [NOT_INSTALLED, ""]) {
    const { copyLines, withNames } = await scan({
      copied: ["a"],
      copyOutput,
      downloaded: MODULES,
    });
    assert.deepStrictEqual(withNames, ["a-lib", "b-lib", "c-lib", "d-lib"]);
    assert.deepStrictEqual(copyLines, []);
  }
});

await it("a silent copy run that lost a library is reported", async () => {
  const { copyLines } = await scan({
    copied: ["a"],
    copyOutput: "",
    downloaded: ["b", "c"],
  });
  assert.strictEqual(copyLines.length, 1);
  assert.match(copyLines[0], /3 of 4/);
});

await it("a complete copy reads nothing else and prints no message", async () => {
  const { copyLines, withNames } = await scan({
    copied: ["a"],
    copyOutput: "[INFO] BUILD SUCCESS",
    downloaded: ["a", "b"],
  });
  assert.deepStrictEqual(withNames, ["a-lib"]);
  assert.deepStrictEqual(copyLines, []);
});

await it("the trees of the other modules survive one that fails", async () => {
  const { edges, printed, runs } = await scan({
    copied: MODULES,
    copyOutput: "[INFO] BUILD SUCCESS",
    downloaded: [],
    failing: "c",
  });
  // On their own, b and d would lose what module a brings in.
  assert.deepStrictEqual(edges.a, ["a-lib"]);
  assert.deepStrictEqual(edges.b, ["a", "b-lib"]);
  assert.deepStrictEqual(edges.d, ["a", "d-lib"]);
  // Only the module that failed runs again.
  assert.deepStrictEqual(runs, [
    "copy root",
    "parent root",
    "tree root",
    "copy c",
    "tree c",
    "tree c",
  ]);
  assert.match(printed, /CDX1206/);
  assert.match(printed, /CDX1205 [^\n]*c,/);
});

await it("a tree Maven did not finish is not taken for the module's tree", async () => {
  const { edges, runs } = await scan({
    copied: MODULES,
    copyOutput: "[INFO] BUILD SUCCESS",
    cutTree: "d",
    downloaded: [],
  });
  assert.deepStrictEqual(edges.b, ["a", "b-lib"]);
  assert.deepStrictEqual(edges.d, ["a", "d-lib"]);
  assert.ok(runs.includes("tree d"), runs.join(", "));
});
