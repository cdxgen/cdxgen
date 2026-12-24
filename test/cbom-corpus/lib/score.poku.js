import { assert, describe, it } from "poku";

import {
  aggregate,
  compareBaseline,
  exitStatus,
  scoreRun,
  updatedBaseline,
} from "./score.js";
import { notRunReason, toolOf } from "./tools.js";

const testCase = {
  id: "c",
  producers: ["js"],
  labels: [
    {
      id: "rsa",
      kind: "algorithm",
      name: "RSA-2048",
      parameterSet: "2048",
      file: "a.js",
      line: 1,
    },
    { id: "md5", kind: "algorithm", name: "MD5", file: "a.js", line: 2 },
  ],
  absent: [{ name: "SHA-1", reason: "only a word" }],
  rules: [{ rule: "PQC-010", labels: ["md5"] }],
};

const finding = (name, line, extra) => ({
  kind: "algorithm",
  name,
  canonical: name.replaceAll("-", ""),
  ref: name,
  file: "a.js",
  line,
  functions: [],
  producers: ["js"],
  parameterSet: name === "RSA-2048" ? "2048" : undefined,
  ...extra,
});

const GOOD = [finding("RSA-2048", 1), finding("MD5", 2)];
const RULE = [{ rule: "PQC-010", ref: "MD5", subject: "MD5" }];

const score = (findings, ruleFindings = RULE, extra = {}) =>
  scoreRun(testCase, { findings, ruleFindings, ...extra });

const EMPTY = { entries: [] };

/** The exit status of a run compared with a baseline, the corpus required. */
const status = (result, baseline = EMPTY, options = {}) =>
  exitStatus(compareBaseline([result], baseline, options), { required: true });

await describe("a run of the corpus", () => {
  it("passes when every label is found and nothing else", () => {
    assert.strictEqual(status(score(GOOD)), 0);
  });

  it("fails on a lost label", () => {
    assert.strictEqual(status(score([GOOD[0]], [])), 1);
  });

  it("fails on a new false positive, and names the forbidden one", () => {
    const result = score([...GOOD, finding("SHA-1", 5)]);
    assert.strictEqual(status(result), 1);
    assert.strictEqual(result.issues[0].detail, "must be absent: only a word");
  });

  it("fails on a wrong size", () => {
    const wrong = finding("RSA-3072", 1, { parameterSet: "3072" });
    const result = score([wrong, GOOD[1]]);
    assert.strictEqual(result.issues[0].type, "partial");
    assert.strictEqual(status(result), 1);
  });

  it("fails on a duplicate finding", () => {
    assert.strictEqual(status(score([...GOOD, GOOD[0]])), 1);
  });

  it("fails on a second duplicate when one is already known", () => {
    const once = score([...GOOD, GOOD[0]]);
    const baseline = updatedBaseline([once], EMPTY);
    assert.strictEqual(status(once, baseline), 0);
    assert.strictEqual(status(score([...GOOD, GOOD[0], GOOD[0]]), baseline), 1);
  });

  it("fails on a lost and on a new rule finding", () => {
    assert.strictEqual(status(score(GOOD, [])), 1);
    assert.strictEqual(
      status(
        score(GOOD, [...RULE, { rule: "PQC-001", ref: "MD5", subject: "MD5" }]),
      ),
      1,
    );
  });

  it("fails on a crashed tool when the corpus is required", () => {
    const reason = notRunReason(["kosi"], [{ tool: "kosi", status: 3 }]);
    assert.strictEqual(reason, "kosi exited with status 3");
    const result = scoreRun(testCase, { findings: [], notRun: reason });
    const comparison = compareBaseline([result], EMPTY);
    assert.strictEqual(exitStatus(comparison, { required: true }), 1);
    assert.strictEqual(comparison.notRun.length, 1);
    // It counts neither as zero findings nor as a pass.
    assert.strictEqual(comparison.regressions.length, 0);
    assert.deepStrictEqual(aggregate([result]).producers, {});
  });

  it("changes a known miss to partial only as a failure", () => {
    const missed = updatedBaseline([score([GOOD[0]], [])], EMPTY);
    assert.strictEqual(
      status(score([GOOD[0], finding("MD5", 9)], []), missed),
      1,
    );
  });

  it("fails on an improvement unless it is allowed", () => {
    const baseline = updatedBaseline([score([GOOD[0]], [])], EMPTY);
    assert.strictEqual(status(score(GOOD), baseline), 1);
    assert.strictEqual(
      status(score(GOOD), baseline, { allowImproved: true }),
      0,
    );
  });

  it("treats a partial with fewer differences as improved", () => {
    const worse = score([
      finding("RSA-3072", 9, { parameterSet: "3072" }),
      GOOD[1],
    ]);
    const baseline = updatedBaseline([worse], EMPTY);
    const better = score([finding("RSA-2048", 9), GOOD[1]]);
    assert.strictEqual(status(better, baseline, { allowImproved: true }), 0);
    assert.strictEqual(status(worse, updatedBaseline([better], EMPTY)), 1);
  });

  it("keeps reasons, and the entries of a run that did not happen", () => {
    const result = score([GOOD[0]], []);
    const first = updatedBaseline([result], EMPTY);
    first.entries[0].reason = "known";
    assert.strictEqual(
      updatedBaseline([result], first).entries[0].reason,
      "known",
    );
    const skipped = scoreRun(testCase, { findings: [], notRun: "gone" });
    assert.deepStrictEqual(updatedBaseline([skipped], first), first);
  });

  it("states precision and recall per producer and per rule", () => {
    const totals = aggregate([score([GOOD[0], finding("SHA-1", 5)], [])]);
    assert.strictEqual(totals.producers.js.recall, 0.5);
    assert.strictEqual(totals.producers.js.precision, 0.5);
    assert.strictEqual(totals.rules["PQC-010"].recall, 0);
  });
});

await describe("the facts of a label", () => {
  const withFacts = {
    id: "f",
    producers: ["js"],
    labels: [
      { ...testCase.labels[0], source: "literal" },
      { ...testCase.labels[1], source: "constant" },
    ],
  };
  const run = (findings) =>
    scoreRun(withFacts, { findings, ruleFindings: [] });
  const stated = (name, line, source) =>
    finding(name, line, { sources: source ? [source] : [] });
  const result = run([
    stated("RSA-2048", 1, "literal"),
    stated("MD5", 2, "literal"),
  ]);

  it("are scored apart from the assets", () => {
    assert.deepStrictEqual(result.producers, score(GOOD, []).producers);
    const { source } = aggregate([result]).facts.js;
    assert.strictEqual(source.recall, 0.5);
    assert.strictEqual(source.precision, 0.5);
  });

  it("follow the baseline", () => {
    assert.deepStrictEqual(result.issues, [
      {
        type: "source",
        key: "md5",
        detail: "expected constant, found literal",
      },
    ]);
    assert.strictEqual(status(result), 1);
    assert.strictEqual(
      status(result, updatedBaseline([result], EMPTY)),
      0,
    );
  });

  it("are not stated by a finding without them", () => {
    const { source } = aggregate([
      run([stated("RSA-2048", 1), stated("MD5", 2)]),
    ]).facts.js;
    assert.strictEqual(source.stated, 0);
    assert.strictEqual(source.precision, null);
    assert.strictEqual(source.recall, 0);
  });

  it("stay the same entry when a missed label is found without them", () => {
    const missed = run([]);
    const baseline = updatedBaseline([missed], EMPTY);
    const found = run([stated("RSA-2048", 1), stated("MD5", 2)]);
    const comparison = compareBaseline([found], baseline, {
      allowImproved: true,
    });
    assert.deepStrictEqual(comparison.regressions, []);
    assert.strictEqual(comparison.failed, false);
  });
});

await describe("the tool probe", () => {
  it("knows an analyzer by its name or by the variable that names it", () => {
    assert.strictEqual(toolOf("/x/kosi-linux-amd64"), "kosi");
    assert.strictEqual(toolOf("/x/mine", [], { RUSI_CMD: "/x/mine" }), "rusi");
    assert.strictEqual(
      toolOf("node", ["/m/node_modules/@appthreat/atom/index.js"], {}),
      "atom",
    );
    assert.strictEqual(toolOf("/x/dosai-linux-amd64"), "dosai");
    assert.strictEqual(
      toolOf("/x/mine", [], { DOSAI_CMD: "/x/mine" }),
      "dosai",
    );
    assert.strictEqual(toolOf("cargo", ["metadata"], {}), undefined);
  });

  it("counts a missing tool, a signal and a degraded report as not run", () => {
    assert.match(notRunReason(["rusi"], []), /was not started/u);
    assert.match(notRunReason(["dosai"], []), /was not started/u);
    assert.match(
      notRunReason(["golem"], [{ tool: "golem", signal: "SIGKILL" }]),
      /SIGKILL/u,
    );
    assert.match(
      notRunReason(["kosi"], [{ tool: "kosi", status: 0, degraded: "no-jdk" }]),
      /degraded/u,
    );
    assert.strictEqual(
      notRunReason(["kosi"], [{ tool: "kosi", status: 0, report: "written" }]),
      undefined,
    );
  });
});
