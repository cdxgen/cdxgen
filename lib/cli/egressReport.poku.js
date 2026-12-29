import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import process from "node:process";
import { pathToFileURL } from "node:url";

import Ajv from "ajv";
import { assert, it } from "poku";

import { createPackagePolicy } from "../core/packagePolicy.js";
import {
  addSummary,
  buildEgressReport,
  hasPolicyResult,
  INTERNAL_POLICY_EXIT_CODE,
  strictViolation,
  summaryLine,
} from "./egressReport.js";

const schema = JSON.parse(
  readFileSync(join("data", "egress-report.schema.json"), "utf-8"),
);
const validate = new Ajv().compile(schema);

function busyPolicy(level = "safe") {
  const policy = createPackagePolicy({
    options: {
      internalPackagePrefix: ["@cdxcanary/", "cdxcanary-"],
      internalRegistry: [
        "https://registry.corp.invalid",
        "forge.corp.invalid:8443",
      ],
      internalPackagePolicy: level,
    },
    env: {},
  });
  policy.recordRequest("registry.npmjs.org");
  policy.recordRequest("registry.corp.invalid");
  policy.recordRequest("forge.corp.invalid");
  policy.recordRequest("127.0.0.1");
  policy.recordSuppressed("npm", "internal-name");
  policy.recordRefused("forge.corp.invalid", "npm");
  policy.recordTool("npm", "unsafe", "internal.js.configure-route");
  return policy;
}

it("reports counts and public hosts, and no pattern, name or trusted host", () => {
  const policy = busyPolicy();
  const report = buildEgressReport(policy.summary(), { policy, exitCode: 0 });
  assert.ok(validate(report), JSON.stringify(validate.errors));
  const text = JSON.stringify(report);
  assert.ok(!text.includes("cdxcanary"), text);
  assert.ok(!text.includes("corp.invalid"), text);
  assert.deepStrictEqual(
    report.requests.hosts.map((entry) => entry.host),
    ["127.0.0.1", "registry.npmjs.org"],
  );
  assert.deepStrictEqual(report.requests.otherHosts, { hosts: 2, count: 2 });
  assert.strictEqual(report.requests.total, 4);
  assert.strictEqual(report.refused.total, 1);
  assert.strictEqual(report.policy.patternCounts.operator, 2);
});

it("fails a strict run only for a skipped tool or a refused request", () => {
  assert.strictEqual(strictViolation(busyPolicy().summary()), undefined);
  assert.deepStrictEqual(strictViolation(busyPolicy("strict").summary()), {
    skippedTools: 1,
    refusedRequests: 1,
  });
  const quiet = createPackagePolicy({
    options: {
      internalPackagePrefix: ["cdxcanary-"],
      internalPackagePolicy: "strict",
    },
    env: {},
  });
  quiet.recordTool("go", "made-safe", "internal.go.configure-route");
  assert.strictEqual(strictViolation(quiet.summary()), undefined);
  assert.match(summaryLine(quiet.summary()), /0 package tool run\(s\) skipped/);
});

it("has a result only when the policy changed something", () => {
  const policy = createPackagePolicy({
    options: { internalPackagePrefix: ["cdxcanary-"] },
    env: {},
  });
  assert.strictEqual(hasPolicyResult(policy.summary()), false);
  policy.recordTool("go", "made-safe", "internal.go.configure-route");
  assert.strictEqual(hasPolicyResult(policy.summary()), true);
});

it("adds the counts of several policies", () => {
  const total = structuredClone(busyPolicy().summary());
  addSummary(total, busyPolicy().summary());
  assert.strictEqual(total.requests["registry.npmjs.org"], 2);
  assert.strictEqual(total.suppressed.total, 2);
  assert.strictEqual(total.suppressed.byEcosystem.npm, 2);
  assert.strictEqual(total.tools[0].count, 2);
});

const moduleUrl = (path) => pathToFileURL(resolve(path)).href;

function runChild(ending) {
  const dir = mkdtempSync(join(tmpdir(), "cdxgen-egress-"));
  const report = join(dir, "nested", "egress.json");
  const script = join(dir, "run.mjs");
  writeFileSync(
    script,
    `import { createPackagePolicy } from "${moduleUrl("lib/core/packagePolicy.js")}";
import { reportOnExit } from "${moduleUrl("lib/cli/egressReport.js")}";
const policy = createPackagePolicy({ options: { internalPackagePrefix: ["cdxcanary-"], internalPackagePolicy: "strict" }, env: {} });
reportOnExit(policy, { command: "test", reportPath: ${JSON.stringify(report)} });
${ending}
`,
  );
  const result = spawnSync(process.execPath, [script], { encoding: "utf-8" });
  const written = existsSync(report)
    ? JSON.parse(readFileSync(report, "utf-8"))
    : undefined;
  rmSync(dir, { recursive: true, force: true });
  return { result, written };
}

const SKIP =
  'policy.recordTool("npm", "unsafe", "internal.js.configure-route");';

it("exits with its own status when a strict run skipped a tool", () => {
  for (const ending of [SKIP, `${SKIP}\nprocess.exit(0);`]) {
    const { result, written } = runChild(ending);
    assert.strictEqual(result.status, INTERNAL_POLICY_EXIT_CODE, result.stderr);
    assert.match(result.stderr, /Internal package policy strict/);
    assert.strictEqual(written.exitCode, INTERNAL_POLICY_EXIT_CODE);
  }
  const clean = runChild("");
  assert.strictEqual(clean.result.status, 0);
  assert.strictEqual(clean.written.exitCode, 0);
});

it("writes the report of a run that fails, keeping its status", () => {
  const failed = runChild(`${SKIP}\nprocess.exit(1);`);
  assert.strictEqual(failed.result.status, 1);
  assert.strictEqual(failed.written.exitCode, 1);
  const thrown = runChild('throw new Error("boom");');
  assert.strictEqual(thrown.result.status, 1);
  assert.ok(thrown.written, thrown.result.stderr);
});
