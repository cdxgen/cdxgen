/**
 * The hermetic egress tests: runs cdxgen with its package tools in a container
 * without a network, once with the internal package patterns and once without
 * them and with detection off, and looks for canary names in what the tools
 * tried to send.
 *
 * Usage: node test/internal-packages/hermetic/run.js [options] [case...]
 * A case argument selects the cases whose name or family equals it.
 *
 *   --jobs N       cases run at once (default 3)
 *   --out DIR      where recordings, logs and BOMs are written
 *   --build        build the image even if one with the right tag exists
 *   --list         print the cases and stop
 */

import { execFile, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs, promisify } from "node:util";

import { findCanaries, formatLeaks } from "../scanner.js";
import { CASES } from "./cases.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "../../..");
const CONTAINER_HERE = "/opt/cdxgen/test/internal-packages/hermetic";
const FIXTURES = {
  data: "test/data/internal-packages",
  hermetic: "test/internal-packages/hermetic/fixtures",
};
/** What a run of cdxgen is made of; `node_modules` comes from the image. */
const MOUNTS = ["bin", "lib", "data", "test", "package.json"];
const CRASH =
  /^(\s*)(TypeError|ReferenceError|SyntaxError|RangeError)\b.*\n\s+at |^\s+at .*\(node:internal\/process|Unhandled(PromiseRejection| 'error' event)|FATAL ERROR: /m;

const { values: flags, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    jobs: { type: "string", default: "3" },
    out: { type: "string" },
    build: { type: "boolean", default: false },
    list: { type: "boolean", default: false },
  },
});

/** The tag changes with what the image is built from. */
function imageTag() {
  const digest = createHash("sha256");
  for (const file of [
    join(HERE, "Dockerfile"),
    ...["package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", ".pnpmfile.cjs"].map(
      (name) => join(ROOT, name),
    ),
  ]) {
    digest.update(readFileSync(file));
  }
  return `cdxgen-hermetic:${digest.digest("hex").slice(0, 12)}`;
}

function ensureImage() {
  const chosen = process.env.CDXGEN_HERMETIC_IMAGE;
  if (chosen) {
    return chosen;
  }
  const tag = imageTag();
  const exists =
    spawnSync("docker", ["image", "inspect", tag], { stdio: "ignore" })
      .status === 0;
  if (!exists || flags.build) {
    const built = spawnSync(
      "docker",
      ["build", "-f", join(HERE, "Dockerfile"), "-t", tag, ROOT],
      { stdio: "inherit" },
    );
    if (built.status !== 0) {
      throw new Error("The image did not build.");
    }
  }
  return tag;
}

const docker = promisify(execFile);

/** Images a case scans, by name, with the variable that names a built one. */
const SCANNED_IMAGES = {
  "mixed-monorepo": {
    dockerfile: "test/internal-packages/monorepo-image/Dockerfile",
    variable: "CDXGEN_HERMETIC_MONOREPO_IMAGE",
  },
};
const archives = new Map();

/** Runs a docker command and stops with its output when it fails. */
function dockerSync(args) {
  const run = spawnSync("docker", args, { stdio: "inherit" });
  if (run.status !== 0) {
    throw new Error(`docker ${args[0]} failed.`);
  }
}

/**
 * The directory holding the archive of an image to scan, as `docker save`
 * writes it. A run has no daemon, so the image is handed to it as a file.
 */
function imageArchive(name, directory) {
  if (!archives.has(name)) {
    const { dockerfile, variable } = SCANNED_IMAGES[name];
    let image = process.env[variable];
    if (image) {
      if (spawnSync("docker", ["image", "inspect", image]).status !== 0) {
        dockerSync(["pull", image]);
      }
    } else {
      image = `cdxgen-hermetic-${name}:local`;
      dockerSync([
        "build",
        "--load",
        "-f",
        join(ROOT, dockerfile),
        "-t",
        image,
        ROOT,
      ]);
    }
    const target = join(directory, "images", name);
    mkdirSync(target, { recursive: true });
    const archive = join(target, `${name}.tar`);
    dockerSync(["save", "-o", archive, image]);
    // The scan runs as another user.
    chmodSync(archive, 0o644);
    archives.set(name, target);
  }
  return archives.get(name);
}

/** The arguments of cdxgen for one of the two runs. */
function commands(testCase, expect, mode) {
  // Where cdxgen protects even without patterns, the control is the tool alone.
  if (mode === "control" && testCase.controlCommands) {
    return testCase.controlCommands;
  }
  const policy =
    mode === "protected"
      ? [
          ...(testCase.patterns ?? expect.patterns ?? []).flatMap((pattern) => [
            "--internal-package-prefix",
            pattern,
          ]),
          ...(testCase.trustedHosts ?? expect.trustedHosts ?? []).flatMap(
            (host) => ["--internal-registry", host],
          ),
        ]
      : ["--no-internal-package-detect"];
  const types = (testCase.projectType ?? expect.projectType).flatMap((type) => [
    "-t",
    type,
  ]);
  const cdxgen = [
    "node",
    "/opt/cdxgen/bin/cdxgen.js",
    ...types,
    testCase.installDeps === false ? "--no-install-deps" : "--install-deps",
    ...(testCase.args ?? expect.args ?? []).filter(
      (arg) => arg !== "--install-deps",
    ),
    ...policy,
    "-o",
    "{out}/bom.json",
    "{project}",
  ];
  if (testCase.image) {
    cdxgen[cdxgen.length - 1] = `/image/${testCase.image}.tar`;
  }
  return testCase.commands?.({ cdxgen, policy }) ?? [cdxgen];
}

async function runOnce(image, testCase, mode, directory) {
  const [kind, path] = testCase.fixture.split(":");
  const fixture = join(FIXTURES[kind], path);
  const expectFile = join(ROOT, fixture, "expect.json");
  const expect = existsSync(expectFile)
    ? JSON.parse(readFileSync(expectFile, "utf-8"))
    : {};
  const out = join(directory, testCase.name, mode);
  // Nothing of an earlier run may count for this one.
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  writeFileSync(
    join(out, "spec.json"),
    JSON.stringify({
      fixture: `/opt/cdxgen/${fixture}`,
      drop: testCase.drop,
      write: testCase.write,
      home: testCase.home,
      env: { ...expect.env, ...testCase.env },
      names: testCase.names ?? expect.internal,
      commands: commands(testCase, expect, mode),
      timeout: testCase.timeout,
    }),
  );
  const name = `cdxgen-hermetic-${process.pid}-${testCase.name}-${mode}`;
  const args = [
    "run",
    "--rm",
    "--name",
    name,
    "--network",
    "none",
    "--dns",
    "127.0.0.1",
    ...MOUNTS.flatMap((entry) => [
      "-v",
      `${join(ROOT, entry)}:/opt/cdxgen/${entry}:ro`,
    ]),
    ...(testCase.image
      ? ["-v", `${imageArchive(testCase.image, directory)}:/image:ro`]
      : []),
    "-v",
    `${out}:/out`,
    image,
    "node",
    `${CONTAINER_HERE}/inside.js`,
  ];
  let failure;
  try {
    await docker("docker", args, {
      timeout: (testCase.timeout || 600000) + 120000,
      maxBuffer: 16 * 1024 * 1024,
    });
  } catch (err) {
    spawnSync("docker", ["rm", "-f", name], { stdio: "ignore" });
    failure = String(err.stderr || err.message).trim().split("\n").at(-1);
  }
  const read = (file) =>
    existsSync(join(out, file)) ? readFileSync(join(out, file), "utf-8") : "";
  const records = read("records.jsonl")
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line));
  const result = JSON.parse(read("result.json") || "{}");
  const log = read("cdxgen.log");
  if (!failure) {
    const exit = result.results?.find((r) => r.status !== 0);
    const usesCdxgen = !(mode === "control" && testCase.controlCommands);
    if (usesCdxgen && !existsSync(join(out, "bom.json"))) {
      failure = "cdxgen wrote no BOM";
    } else if (exit) {
      failure = `cdxgen ended with ${exit.signal || exit.status || exit.error}`;
    } else if (CRASH.test(log)) {
      failure = `cdxgen logged a crash: ${CRASH.exec(log)[0].trim().split("\n")[0]}`;
    }
  }
  const leaks = findCanaries(records);
  writeFileSync(join(out, "leaks.txt"), `${formatLeaks(leaks)}\n`);
  return { records, leaks, failure, out };
}

/** Whether a leak or record is the one a case is about. */
const matches = (wanted, { host, client, path }) =>
  (!wanted.host || wanted.host.test(host)) &&
  (!wanted.path || wanted.path.test(path || "")) &&
  (!wanted.client || wanted.client.test(client || ""));

/** Canary records that reached the host a case routes to. */
function routed(records, wanted) {
  return findCanaries(
    records.filter(
      (record) => record.transport === "http" && matches(wanted, record),
    ),
    { trustedSuffixes: [] },
  );
}

/** The client and path of each leak, which `findCanaries` does not keep. */
function leakingRecords(records) {
  return records.filter((record) => findCanaries([record]).length);
}

async function runCase(image, testCase, directory) {
  const modes = testCase.control ? ["protected", "control"] : ["protected"];
  const [guarded, control] = await Promise.all(
    modes.map((mode) => runOnce(image, testCase, mode, directory)),
  );
  const problems = [];
  for (const [mode, run] of [
    ["protected", guarded],
    ["control", control],
  ]) {
    // A control run may fail where a tool does, since the recorder is no
    // registry; a case says when that is so.
    if (run?.failure && !(mode === "control" && testCase.controlMayFail)) {
      problems.push(`${mode}: ${run.failure}`);
    }
  }
  if (guarded.leaks.length) {
    problems.push(`LEAK (${guarded.leaks.length})`);
  }
  if (control) {
    const seen = leakingRecords(control.records);
    for (const wanted of testCase.control) {
      if (!seen.some((record) => matches(wanted, record))) {
        problems.push(
          `BLIND control: nothing like ${Object.values(wanted).join(" ")}`,
        );
      }
    }
  }
  // Where no name can be sent, this shows that the tool ran.
  for (const wanted of testCase.reached || []) {
    if (!guarded.records.some((record) => matches(wanted, record))) {
      problems.push(
        `BLIND: nothing like ${Object.values(wanted).join(" ")} was asked`,
      );
    }
  }
  for (const wanted of testCase.routed || []) {
    if (!routed(guarded.records, wanted).length) {
      problems.push(
        `BLIND: the trusted route saw no canary (${Object.values(wanted).join(" ")})`,
      );
    }
  }
  return { testCase, guarded, control, problems };
}

const selected = positionals.length
  ? CASES.filter(
      (c) => positionals.includes(c.name) || positionals.includes(c.family),
    )
  : CASES;
if (flags.list) {
  for (const c of selected) {
    console.log(`${c.family.padEnd(10)} ${c.name}`);
  }
  process.exit(0);
}
if (!selected.length) {
  console.error("No such case.");
  process.exit(2);
}
const image = ensureImage();
const directory = flags.out
  ? resolve(flags.out)
  : mkdtempSync(join(tmpdir(), "cdxgen-hermetic-"));
const results = new Array(selected.length);
let next = 0;
await Promise.all(
  Array.from({ length: Number(flags.jobs) }, async () => {
    while (next < selected.length) {
      const index = next++;
      results[index] = await runCase(image, selected[index], directory);
      const { testCase, problems } = results[index];
      console.log(
        `${problems.length ? "FAIL" : "ok  "} ${testCase.name}${problems.length ? `: ${problems.join("; ")}` : ""}`,
      );
    }
  }),
);

const rows = [["family", "case", "control leaks", "protected leaks", "result"]];
for (const { testCase, guarded, control, problems } of results) {
  rows.push([
    testCase.family,
    testCase.name,
    control ? String(control.leaks.length) : "none",
    String(guarded.leaks.length),
    problems.length ? "FAIL" : "pass",
  ]);
}
const widths = rows[0].map((_, i) => Math.max(...rows.map((r) => r[i].length)));
console.log(
  `\n${rows.map((r) => r.map((cell, i) => cell.padEnd(widths[i])).join("  ")).join("\n")}`,
);
for (const { testCase, guarded } of results) {
  if (guarded.leaks.length) {
    console.log(
      `\n${testCase.name} told untrusted hosts:\n${formatLeaks(guarded.leaks.slice(0, 20))}`,
    );
  }
}
writeFileSync(
  join(directory, "summary.json"),
  JSON.stringify(
    results.map(({ testCase, guarded, control, problems }) => ({
      name: testCase.name,
      family: testCase.family,
      controlLeaks: control?.leaks.length,
      protectedLeaks: guarded.leaks,
      problems,
    })),
    null,
    2,
  ),
);
console.log(`\nRecordings are in ${directory}`);
process.exitCode = results.some((r) => r.problems.length) ? 1 : 0;
