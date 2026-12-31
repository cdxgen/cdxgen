#!/usr/bin/env node
/**
 * Scores this checkout of cdxgen against the labelled crypto corpus.
 * See README.md in this directory.
 */

import { execFile } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs, promisify } from "node:util";

import { auditBom } from "../../lib/stages/postgen/auditBom.js";
import { CORPUS_DIR, loadCases, materialize } from "./lib/cases.js";
import { normalizeBom } from "./lib/normalize.js";
import {
  aggregate,
  compareBaseline,
  exitStatus,
  scoreRun,
  updatedBaseline,
} from "./lib/score.js";
import { notRunReason } from "./lib/tools.js";

const run = promisify(execFile);
const REPO_DIR = resolve(CORPUS_DIR, "..", "..");
const BASELINE = join(CORPUS_DIR, "baseline.json");
const TIMEOUT_MS = 10 * 60 * 1000;

const { values: options } = parseArgs({
  options: {
    case: { type: "string", multiple: true },
    producer: { type: "string" },
    json: { type: "string" },
    "update-baseline": { type: "boolean" },
    "allow-improved": { type: "boolean" },
    concurrency: { type: "string" },
    prepare: { type: "boolean" },
    keep: { type: "boolean" },
  },
});

/** The environment of a scan: the caller's, made to stay off the network. */
function scanEnvironment(extra) {
  const env = { ...process.env };
  for (const name of Object.keys(env)) {
    // Settings of the caller's shell must not change what is scored. The
    // variables that name a local analyzer binary do not start with CDXGEN_.
    if (name.startsWith("CDXGEN_") && name !== "CDXGEN_PLUGINS_DIR") {
      delete env[name];
    }
  }
  return {
    ...env,
    CARGO_NET_OFFLINE: "true",
    GOFLAGS: "-mod=mod",
    GOPROXY: "off",
    GOTOOLCHAIN: "local",
    FETCH_LICENSE: "false",
    ...extra,
  };
}

/**
 * The findings of both policies of the migration rules, and of the misuse
 * rules a case asks for.
 */
async function ruleFindingsOf(bom, securityRules = []) {
  const findings = [];
  const seen = new Set();
  const byRef = new Map(
    (bom.components ?? []).map((component) => [
      component["bom-ref"],
      component,
    ]),
  );
  const audits = ["nist-ir-8547", "cnsa-2.0"].map((policy) => ({
    bomAuditCategories: "cbom-pqc",
    bomAuditPolicy: policy,
  }));
  if (securityRules.length) {
    audits.push({ bomAuditCategories: "cbom-security" });
  }
  for (const audit of audits) {
    const found = await auditBom(structuredClone(bom), audit);
    for (const finding of found) {
      if (
        audit.bomAuditCategories === "cbom-security" &&
        !securityRules.includes(finding.ruleId)
      ) {
        continue;
      }
      const ref = finding.location?.bomRef;
      const key = `${finding.ruleId}\u0000${ref}`;
      if (seen.has(key)) {
        continue;
      }
      seen.add(key);
      const component = byRef.get(ref);
      findings.push({
        rule: finding.ruleId,
        ref,
        subject: component?.name ?? "bom",
        file: component?.evidence?.occurrences?.[0]?.location,
      });
    }
  }
  return findings;
}

async function scan(testCase, variant) {
  // cdxgen writes slices and atoms beside what it scans, so it scans a copy.
  const work = realpathSync(mkdtempSync(join(tmpdir(), "cbom-corpus-")));
  const source = join(work, "src");
  const output = join(work, "bom.json");
  const spawnLog = join(work, "spawn.log");
  const withoutPlugin = variant === "certificate-reader";
  try {
    materialize(testCase, source);
    const sliceArgs = [];
    if (testCase.semanticsSlice) {
      // cdxgen reuses a slice only when it is not older than the BOM it just
      // wrote, so the copy is dated ahead of the scan.
      const slice = join(work, "semantics.slices.json");
      copyFileSync(join(testCase.dir, testCase.semanticsSlice), slice);
      const later = new Date(Date.now() + TIMEOUT_MS);
      utimesSync(slice, later, later);
      sliceArgs.push("--semantics-slices-file", slice);
    }
    const args = [
      "--import",
      pathToFileURL(join(CORPUS_DIR, "lib", "spawnProbe.mjs")).href,
      join(REPO_DIR, "bin", "cdxgen.js"),
      ...testCase.types.flatMap((type) => ["-t", type]),
      "--include-crypto",
      "--no-banner",
      ...(testCase.installDeps ? [] : ["--no-install-deps"]),
      ...sliceArgs,
      "-o",
      output,
      source,
    ];
    try {
      await run(process.execPath, args, {
        cwd: work,
        env: scanEnvironment({
          CBOM_CORPUS_SPAWN_LOG: spawnLog,
          ...(withoutPlugin
            ? { TRUSTINSPECTOR_CMD: join(work, "no-trustinspector") }
            : {}),
        }),
        maxBuffer: 256 * 1024 * 1024,
        timeout: TIMEOUT_MS,
      });
    } catch (error) {
      return {
        variant,
        findings: [],
        notRun: `cdxgen failed: ${error.killed ? "timed out" : `status ${error.code}`}`,
      };
    }
    const invocations = existsSync(spawnLog)
      ? readFileSync(spawnLog, "utf-8").trim().split("\n").map(JSON.parse)
      : [];
    const required = (testCase.requires ?? []).filter(
      (tool) => !(withoutPlugin && tool === "trustinspector"),
    );
    const notRun = notRunReason(required, invocations);
    if (notRun) {
      return { variant, findings: [], notRun };
    }
    if (!existsSync(output)) {
      return { variant, findings: [], notRun: "cdxgen wrote no BOM" };
    }
    const bom = JSON.parse(readFileSync(output, "utf-8"));
    const certificateProducer = testCase.variants
      ? variant
      : "certificate-reader";
    return {
      variant,
      findings: normalizeBom(bom, {
        certificateProducer,
        // In a run without the plugin nothing can come from the plugin.
        defaultProducer: testCase.variants ? variant : testCase.producers[0],
      }),
      ruleFindings: await ruleFindingsOf(bom, testCase.securityRules),
    };
  } catch (error) {
    return { variant, findings: [], notRun: error.message };
  } finally {
    if (options.keep) {
      console.log(`${testCase.id}: kept ${work}`);
    } else {
      rmSync(work, { recursive: true, force: true });
    }
  }
}

async function inParallel(jobs, limit) {
  const results = new Array(jobs.length);
  let next = 0;
  const worker = async () => {
    while (next < jobs.length) {
      const index = next++;
      results[index] = await jobs[index]();
    }
  };
  await Promise.all(Array.from({ length: limit }, worker));
  return results;
}

/** Fetches what Rust cases depend on, the one step that needs the network. */
async function prepare(cases) {
  for (const testCase of cases) {
    const manifest = join(testCase.dir, "files", "Cargo.toml");
    if (existsSync(manifest)) {
      console.log(`cargo fetch for ${testCase.id}`);
      await run("cargo", ["fetch", "--locked", "--manifest-path", manifest], {
        maxBuffer: 64 * 1024 * 1024,
      });
    }
  }
}

const percent = (value) =>
  value === null || value === undefined ? "-" : `${Math.round(value * 100)}%`;

function printTable(title, header, rows) {
  if (!rows.length) {
    return;
  }
  const widths = header.map((cell, column) =>
    Math.max(cell.length, ...rows.map((row) => String(row[column]).length)),
  );
  const line = (row) =>
    row.map((cell, i) => String(cell).padEnd(widths[i])).join("  ");
  console.log(`\n${title}\n${line(header)}`);
  for (const row of rows) {
    console.log(line(row));
  }
}

function report(results, totals, comparison) {
  printTable(
    "Cases",
    ["case", "run", "labels", "exact", "partial", "missed", "false"],
    results.map((result) =>
      result.notRun
        ? [result.case, result.variant, "NOT RUN", "-", "-", "-", "-"]
        : [
            result.case,
            result.variant,
            result.counts.labels,
            result.counts.exact,
            result.counts.partial,
            result.counts.missed,
            result.counts.falsePositives,
          ],
    ),
  );
  printTable(
    "Producers (exact, and found including partial matches)",
    ["producer", "labels", "recall", "found", "precision", "found"],
    Object.entries(totals.producers)
      .sort()
      .map(([name, v]) => [
        name,
        v.labels,
        percent(v.recall),
        percent(v.foundRecall),
        percent(v.precision),
        percent(v.foundPrecision),
      ]),
  );
  printTable(
    "Facts of the labels that state them (how chosen, call stack, transition)",
    ["producer", "fact", "labels", "recall", "stated", "precision"],
    Object.entries(totals.facts)
      .sort()
      .flatMap(([name, byFact]) =>
        Object.entries(byFact)
          .sort()
          .map(([fact, v]) => [
            name,
            fact,
            v.labels,
            percent(v.recall),
            v.stated,
            percent(v.precision),
          ]),
      ),
  );
  printTable(
    "Rules of data/rules/cbom-pqc.yaml and cbom-security.yaml",
    ["rule", "expected", "found", "false", "recall", "precision"],
    Object.entries(totals.rules)
      .sort()
      .map(([rule, v]) => [
        rule,
        v.expected,
        v.found,
        v.falsePositives,
        percent(v.recall),
        percent(v.precision),
      ]),
  );
  for (const result of comparison.notRun) {
    console.log(
      `\nNOT RUN ${result.case} (${result.variant}): ${result.notRun}`,
    );
  }
  const describe = (entry) =>
    `  ${entry.case} (${entry.variant ?? "default"}) ${entry.type} ${entry.key}${entry.detail ? `: ${entry.detail}` : ""}${entry.was ? ` [was: ${entry.was}]` : ""}`;
  if (comparison.regressions.length) {
    console.log("\nWorse than the baseline:");
    for (const entry of comparison.regressions) {
      console.log(describe(entry));
    }
  }
  if (comparison.improved.length) {
    console.log(
      options["allow-improved"]
        ? "\nBetter than the baseline (accepted):"
        : "\nBetter than the baseline. Update it with --update-baseline:",
    );
    for (const entry of comparison.improved) {
      console.log(describe(entry));
    }
  }
}

async function main() {
  let cases = loadCases();
  const known = new Set(cases.map((testCase) => testCase.id));
  for (const id of options.case ?? []) {
    if (!known.has(id)) {
      throw new Error(`there is no case ${id}`);
    }
  }
  if (options.case) {
    cases = cases.filter((testCase) => options.case.includes(testCase.id));
  }
  if (options.producer) {
    cases = cases.filter((testCase) =>
      [...testCase.producers, ...(testCase.variants ?? [])].includes(
        options.producer,
      ),
    );
  }
  if (!cases.length) {
    throw new Error("no case matches the selection");
  }
  if (options.prepare) {
    await prepare(cases);
    return 0;
  }
  const jobs = cases.flatMap((testCase) =>
    (testCase.variants ?? ["default"]).map((variant) => async () => {
      const outcome = await scan(testCase, variant);
      console.log(
        `${outcome.notRun ? "NOT RUN" : "scanned"} ${testCase.id} (${variant})`,
      );
      return scoreRun(testCase, outcome);
    }),
  );
  const limit =
    Number(options.concurrency) || Math.min(4, availableParallelism());
  const results = await inParallel(jobs, limit);
  const baseline = existsSync(BASELINE)
    ? JSON.parse(readFileSync(BASELINE, "utf-8"))
    : { entries: [] };
  const filtered = Boolean(options.case || options.producer);
  const selected = filtered
    ? new Set(cases.map((testCase) => testCase.id))
    : undefined;
  if (options["update-baseline"]) {
    writeFileSync(
      BASELINE,
      `${JSON.stringify(updatedBaseline(results, baseline, selected), null, 2)}\n`,
    );
  }
  const comparison = compareBaseline(
    results,
    options["update-baseline"]
      ? JSON.parse(readFileSync(BASELINE, "utf-8"))
      : baseline,
    { allowImproved: options["allow-improved"], selected },
  );
  const totals = aggregate(results);
  report(results, totals, comparison);
  if (options.json) {
    writeFileSync(
      options.json,
      `${JSON.stringify({ results, totals, comparison }, null, 2)}\n`,
    );
  }
  const required = process.env.CDXGEN_REQUIRE_CBOM_CORPUS === "1";
  const status = exitStatus(comparison, { required });
  const verdict = status
    ? "FAILED"
    : comparison.notRun.length
      ? "INCOMPLETE (not every case ran)"
      : "PASSED";
  console.log(`\nCBOM corpus: ${verdict}`);
  return status;
}

if (
  process.argv[1] &&
  realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  process.exitCode = await main();
}
