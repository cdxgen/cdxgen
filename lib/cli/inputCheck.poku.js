// The input check of createBom for the cases a command line run does not
// reach, and the registry of the project types that take no path.

import { spawnSync } from "node:child_process";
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
import process from "node:process";
import { fileURLToPath, pathToFileURL } from "node:url";

import { assert, describe, it } from "poku";

import {
  areAllProjectTypesPathless,
  isPathlessProjectType,
  PATH_READING_ALIASES,
  PROJECT_TYPE_ALIASES,
  PROJECT_TYPE_PATH_USAGE,
} from "../core/env.js";
import { createBom } from "./index.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, "..", "..");

const scratch = mkdtempSync(join(tmpdir(), "cdxgen-input-check-"));
process.on("exit", () => rmSync(scratch, { recursive: true, force: true }));

function goProject(name) {
  const dir = join(scratch, name);
  mkdirSync(dir, { recursive: true });
  writeFileSync(
    join(dir, "go.mod"),
    "module example.com/acme\n\ngo 1.21\n\nrequire github.com/pkg/errors v0.9.1\n",
  );
  writeFileSync(
    join(dir, "go.sum"),
    "github.com/pkg/errors v0.9.1 h1:FEBLx1zS214owpjy7qsBeixbURkuhQAwrK5UwLGTwt4=\ngithub.com/pkg/errors v0.9.1/go.mod h1:bwawxfHBFNV+L2hUp1rHADufV3IMtnDRdBVrkSNKUVE=\n",
  );
  return dir;
}

describe("createBom() with a list of paths", () => {
  it("fails for a missing entry, as the command line does", async () => {
    const project = goProject("list-go");
    const result = await createBom([project, join(scratch, "nope")], {
      projectType: ["go"],
      installDeps: false,
    });
    assert.ok(!result.bomJson);
    assert.match(result.exportFailure, /nope does not exist/);
  });

  it("does not take an entry for an image, as the command line does not", async () => {
    const project = goProject("list-go-image");
    for (const entry of ["nope:latest", "ghcr.io/a/b:1", "pkg:npm/x@1"]) {
      const result = await createBom([project, entry], {
        projectType: ["go"],
        installDeps: false,
      });
      assert.ok(!result.bomJson, entry);
      assert.match(result.exportFailure, /does not exist/, entry);
    }
  });

  it("scans every entry when all exist", async () => {
    const project = goProject("list-go-ok");
    const result = await createBom([project, project], {
      projectType: ["go"],
      installDeps: false,
    });
    assert.strictEqual(result.exportFailure, undefined);
    assert.ok(result.bomJson?.components?.length);
  });
});

describe("createBom() with a link as the scan root", () => {
  it("scans the directory the link points to", async () => {
    const project = goProject("link-target-go");
    const link = join(scratch, "link-to-go");
    symlinkSync(
      project,
      link,
      process.platform === "win32" ? "junction" : "dir",
    );
    const viaLink = await createBom(link, {
      projectType: ["go"],
      installDeps: false,
    });
    const direct = await createBom(project, {
      projectType: ["go"],
      installDeps: false,
    });
    assert.strictEqual(viaLink.exportFailure, undefined);
    assert.ok(viaLink.bomJson.components.length > 0);
    assert.deepStrictEqual(
      viaLink.bomJson.components.map((c) => c.purl),
      direct.bomJson.components.map((c) => c.purl),
    );
  });
});

// Builders that take the path and pass it on without opening it themselves.
// `dynamic` hands it to the traced process as its working directory, which a
// dry run does not start.
const PASSES_PATH_THROUGH = ["ai-provenance", "dynamic"];
// The oci group is decided in createBomForPath, before the dispatcher: the
// path is read by the image export, the archive reader or the directory walk,
// so the dispatcher has no branch of it to probe. The test asserts that below.
const PROBE_SKIPPED = ["oci"];

// Calls the dispatcher with a path that records every use, for each project
// type, in a process whose home directory is empty, and prints which types
// used the path. A builder that ignores the path never touches it.
const PROBE = `
import { PROJECT_TYPE_ALIASES } from ${JSON.stringify(pathToFileURL(resolve(HERE, "..", "core", "env.js")).href)};
import { createBomForProjectType, createHBom } from ${JSON.stringify(pathToFileURL(resolve(HERE, "index.js")).href)};
const skipped = ${JSON.stringify(PROBE_SKIPPED)};
const types = [
  ...new Set([
    ...Object.entries(PROJECT_TYPE_ALIASES)
      .filter(([group]) => !skipped.includes(group))
      .map(([, aliases]) => aliases[0]),
    "maven-repo",
  ]),
];
const used = {};
for (const type of types) {
  const touched = [];
  const target = new String("/sentinel-that-does-not-exist");
  const path = new Proxy(target, {
    get(t, key) {
      touched.push(String(key));
      const value = Reflect.get(t, key, t);
      return typeof value === "function" ? value.bind(t) : value;
    },
  });
  let error;
  try {
    const options = { projectType: [type], installDeps: false, specVersion: 1.7 };
    // The hardware inventory is chosen before the dispatcher, in createBomForPath.
    const run = type === "hbom"
      ? createHBom(path, options)
      : createBomForProjectType(path, options, [type], { viaMultiType: false });
    await Promise.race([
      run,
      new Promise((_, reject) => setTimeout(() => reject(new Error("timeout")), 20000)),
    ]);
  } catch (err) {
    error = err;
  }
  // A path of the wrong kind that a builder hands to the file system is a use too.
  used[type] = touched.length > 0 || error?.code === "ERR_INVALID_ARG_TYPE";
}
console.log("PROBE:" + JSON.stringify(used));
process.exit(0);
`;

describe("the project types that take no path", () => {
  it("is what the dispatcher does with the path", () => {
    const home = join(scratch, "probe-home");
    mkdirSync(home, { recursive: true });
    // A dry run blocks the host inventory, the tools and the network, so the
    // probe is fast and reads nothing of this machine.
    const env = {
      ...process.env,
      HOME: home,
      USERPROFILE: home,
      CDXGEN_DRY_RUN: "true",
    };
    delete env.NODE_PATH;
    delete env.CDXGEN_SECURE_MODE;
    const probeFile = join(scratch, "path-usage-probe.mjs");
    writeFileSync(probeFile, PROBE);
    // The dispatcher is the same under every runtime; node runs the probe.
    const result = spawnSync(
      process.versions.bun || process.versions.deno ? "node" : process.execPath,
      [probeFile],
      { encoding: "utf-8", env, cwd: scratch, timeout: 240000 },
    );
    // The only tolerated failure is a bun or deno run on a machine without
    // node on its path; the node run covers that case.
    if (result.error?.code === "ENOENT") {
      return;
    }
    assert.ok(!result.error, `the probe did not finish: ${result.error}`);
    assert.strictEqual(result.status, 0, result.stderr);
    const line = result.stdout.split("\n").find((l) => l.startsWith("PROBE:"));
    assert.ok(line, `no result: ${result.stderr}`);
    const used = JSON.parse(line.slice("PROBE:".length));
    for (const [type, reads] of Object.entries(used)) {
      const key = Object.keys(PROJECT_TYPE_PATH_USAGE).find(
        (name) => name === type || PROJECT_TYPE_ALIASES[name]?.includes(type),
      );
      const ignores = PROJECT_TYPE_PATH_USAGE[key] === "ignored";
      if (PASSES_PATH_THROUGH.includes(type)) {
        continue;
      }
      assert.strictEqual(
        reads,
        !ignores,
        ignores
          ? `${type} is listed as ignoring the path, but its builder uses it`
          : `${type} is not listed as ignoring the path, but its builder never uses it`,
      );
    }
    assert.ok(Object.keys(used).length > 30, "the probe ran too few types");
    // Every type of the table, and the path-reading ones that were left out
    // of the first version, are probed.
    for (const type of ["hbom", "os", "universal", "binary", "dynamic"]) {
      assert.ok(type in used, `${type} was not probed`);
    }
    assert.strictEqual(used.hbom, false, "hbom must not read the path");
    assert.strictEqual(used.universal, true);
    assert.strictEqual(used.binary, true);
    // oci cannot be probed through the dispatcher (see PROBE_SKIPPED), and is
    // a type that reads its path.
    assert.ok(!("oci" in used));
    assert.strictEqual(isPathlessProjectType("docker"), false);
    assert.ok(!("oci" in PROJECT_TYPE_PATH_USAGE));
  });

  it("names groups of PROJECT_TYPE_ALIASES or types the dispatcher handles by name, each as ignored or optional", () => {
    const source = readFileSync(resolve(HERE, "index.js"), "utf-8");
    for (const [key, usage] of Object.entries(PROJECT_TYPE_PATH_USAGE)) {
      assert.ok(
        PROJECT_TYPE_ALIASES[key] || source.includes(`case "${key}":`),
        `${key} is neither a type group nor a type of the dispatcher`,
      );
      assert.ok(["ignored", "optional"].includes(usage), `${key}: ${usage}`);
    }
  });

  it("lists no alias that the dispatcher would hand to another group first", () => {
    // The dispatcher tests the groups in the order of its source; an alias
    // that two groups list goes to the first one it tests.
    const source = readFileSync(resolve(HERE, "index.js"), "utf-8");
    const position = (group) => {
      const index = source.indexOf(
        `PROJECT_TYPE_ALIASES["${group}"].includes(`,
      );
      return index === -1 ? Number.POSITIVE_INFINITY : index;
    };
    for (const group of Object.keys(PROJECT_TYPE_PATH_USAGE)) {
      for (const alias of PROJECT_TYPE_ALIASES[group] || []) {
        if (PATH_READING_ALIASES.has(alias)) {
          continue;
        }
        const others = Object.entries(PROJECT_TYPE_ALIASES)
          .filter(
            ([name, aliases]) => name !== group && aliases.includes(alias),
          )
          .map(([name]) => name);
        for (const other of others) {
          assert.ok(
            position(group) < position(other),
            `${alias} is listed by ${group} and ${other}, and ${other} is tested first`,
          );
        }
        assert.strictEqual(isPathlessProjectType(alias), true, alias);
      }
    }
  });

  it("treats every other alias as taking a path", () => {
    for (const [group, aliases] of Object.entries(PROJECT_TYPE_ALIASES)) {
      if (group in PROJECT_TYPE_PATH_USAGE) {
        continue;
      }
      for (const alias of aliases) {
        const claimedByPathless = Object.keys(PROJECT_TYPE_PATH_USAGE).some(
          (name) => PROJECT_TYPE_ALIASES[name]?.includes(alias),
        );
        assert.strictEqual(isPathlessProjectType(alias), claimedByPathless);
      }
    }
  });

  it("decides for a list of types as a whole", () => {
    assert.strictEqual(areAllProjectTypesPathless(["os", "hbom"]), true);
    assert.strictEqual(areAllProjectTypesPathless("os,gradle-index"), true);
    assert.strictEqual(areAllProjectTypesPathless(["os", "go"]), false);
    assert.strictEqual(areAllProjectTypesPathless([]), false);
    assert.strictEqual(areAllProjectTypesPathless(undefined), false);
    assert.strictEqual(isPathlessProjectType("gradle-cache"), true);
    assert.strictEqual(isPathlessProjectType("cargo-index"), true);
    assert.strictEqual(isPathlessProjectType("vsix"), true);
    assert.strictEqual(isPathlessProjectType("go"), false);
    assert.strictEqual(isPathlessProjectType("maven-repo"), true);
    assert.strictEqual(isPathlessProjectType("maven-core"), false);
  });

  it("is the list that the documentation gives", () => {
    const expected = Object.keys(PROJECT_TYPE_PATH_USAGE).sort();
    const listed = (file, pattern) => {
      const text = readFileSync(resolve(REPO, file), "utf-8");
      const match = text.match(pattern);
      assert.ok(match, `${file} has no sentence matching ${pattern}`);
      return [...match[1].matchAll(/`([^`]+)`/g)].map((m) => m[1]).sort();
    };
    assert.deepStrictEqual(
      listed(
        "docs/CLI.md",
        /except the ones that ignore the path[^(]*\(([^)]*)\)/,
      ),
      expected,
    );
    assert.deepStrictEqual(
      listed(
        "MIGRATING-TO-V13.md",
        /Types that ignore the path or fall back to a default location \(([^)]*)\)/,
      ),
      expected,
    );
  });
});
