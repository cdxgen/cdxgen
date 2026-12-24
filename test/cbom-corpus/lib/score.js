/**
 * Scores the findings of a case against its labels, adds up precision and
 * recall per producer and per rule, and compares the result with the baseline.
 */

import { factsOf, matchFindings, violates } from "./match.js";

const findingKey = (finding) =>
  [
    finding.kind,
    finding.kind === "protocol-setting"
      ? `${finding.protocol}/${finding.setting}/${finding.canonical}`
      : (finding.canonical ?? "unknown"),
    finding.keyType ?? "",
    finding.file ?? "nowhere",
    finding.line ?? "",
  ]
    .filter((part) => part !== "")
    .join("|");

/** Gives repeated keys a number, so that a second copy is its own entry. */
function numbered(keys) {
  const seen = new Map();
  return keys.map((key) => {
    const count = (seen.get(key) ?? 0) + 1;
    seen.set(key, count);
    return count === 1 ? key : `${key}#${count}`;
  });
}

/**
 * @param {Object} testCase the parsed case.json
 * @param {Object} run
 * @param {string} run.variant name of the run
 * @param {Object[]} run.findings normalised findings
 * @param {Object[]} [run.ruleFindings] `{rule, subject, file}`
 * @param {string} [run.notRun] why the run does not count
 * @returns {Object} result of the run
 */
export function scoreRun(testCase, run) {
  const base = { case: testCase.id, variant: run.variant ?? "default" };
  if (run.notRun) {
    return { ...base, notRun: run.notRun };
  }
  const result = matchFindings(testCase.labels ?? [], run.findings);
  const { missed, extra } = result;
  // What an optional label absorbed is neither right nor wrong.
  const labels = (testCase.labels ?? []).filter((label) => !label.optional);
  const matches = result.matches.filter((match) => !match.label.optional);
  const issues = [];
  for (const label of missed) {
    issues.push({ type: "missed", key: label.id });
  }
  for (const match of matches.filter((entry) => entry.differences.length)) {
    issues.push({
      type: "partial",
      key: match.label.id,
      detail: match.differences.join("; "),
    });
  }
  const extraKeys = numbered(extra.map(findingKey));
  extra.forEach((finding, index) => {
    const negative = (testCase.absent ?? []).find((entry) =>
      violates(entry, finding),
    );
    issues.push({
      type: "false-positive",
      key: extraKeys[index],
      ...(negative ? { detail: `must be absent: ${negative.reason}` } : {}),
    });
  });
  // A rule finding is right when it sits on a component that was matched to
  // one of the labels the rule is expected on.
  const labelsOfRef = new Map();
  for (const match of result.matches) {
    const ids = labelsOfRef.get(match.finding.ref) ?? new Set();
    ids.add(match.label.id);
    labelsOfRef.set(match.finding.ref, ids);
  }
  const expectedRules = testCase.rules ?? [];
  const hit = new Set();
  const wrong = [];
  for (const found of run.ruleFindings ?? []) {
    const ids = labelsOfRef.get(found.ref);
    const accepted = expectedRules.filter(
      (expected) =>
        expected.rule === found.rule &&
        expected.labels.some((id) => ids?.has(id)),
    );
    if (!accepted.length) {
      wrong.push(found);
    }
    for (const expected of accepted) {
      hit.add(expected);
    }
  }
  const rules = [];
  for (const expected of expectedRules.filter((entry) => !entry.optional)) {
    const found = hit.has(expected);
    rules.push({ rule: expected.rule, expected: true, found });
    if (!found) {
      issues.push({
        type: "rule-missed",
        key: `${expected.rule}|${expected.labels.join(",")}`,
      });
    }
  }
  const ruleKeys = numbered(
    wrong.map(
      (found) => `${found.rule}|${found.subject}|${found.file ?? "nowhere"}`,
    ),
  );
  wrong.forEach((found, index) => {
    rules.push({ rule: found.rule, expected: false, found: true });
    issues.push({ type: "rule-false-positive", key: ruleKeys[index] });
  });
  // Per producer: a matched label counts for the analyzers that reported it,
  // and a missed one against those the case expects to find it.
  const producers = {};
  const bucket = (name) => {
    producers[name] ??= {
      labels: 0,
      found: 0,
      exact: 0,
      findings: 0,
      trueFindings: 0,
      exactFindings: 0,
    };
    return producers[name];
  };
  const expectedProducers =
    run.variant && run.variant !== "default"
      ? [run.variant]
      : testCase.producers;
  for (const label of labels) {
    const match = matches.find((entry) => entry.label === label);
    for (const name of label.producers ?? expectedProducers) {
      const entry = bucket(name);
      entry.labels++;
      if (match?.finding.producers.includes(name)) {
        entry.found++;
        if (!match.differences.length) {
          entry.exact++;
        }
      }
    }
  }
  for (const match of matches) {
    for (const name of match.finding.producers) {
      const entry = bucket(name);
      entry.findings++;
      entry.trueFindings++;
      if (!match.differences.length) {
        entry.exactFindings++;
      }
    }
  }
  for (const finding of extra) {
    for (const name of finding.producers) {
      bucket(name).findings++;
    }
  }
  // The optional facts, per producer. They have their own counts, so that
  // they never change the scores of the assets.
  const facts = {};
  const factBucket = (name, fact) => {
    facts[name] ??= {};
    facts[name][fact] ??= {
      labels: 0,
      correct: 0,
      stated: 0,
      statedCorrect: 0,
    };
    return facts[name][fact];
  };
  for (const label of labels) {
    const match = matches.find((entry) => entry.label === label);
    for (const judged of factsOf(label, match?.finding)) {
      for (const name of label.producers ?? expectedProducers) {
        const entry = factBucket(name, judged.fact);
        entry.labels++;
        if (judged.correct && match.finding.producers.includes(name)) {
          entry.correct++;
        }
      }
      if (judged.found !== undefined) {
        for (const name of match.finding.producers) {
          const entry = factBucket(name, judged.fact);
          entry.stated++;
          entry.statedCorrect += judged.correct ? 1 : 0;
        }
      }
      // A missed label is recorded too, so that an analyzer that starts to
      // find the asset without the fact is not read as a new failure.
      if (!judged.correct) {
        issues.push({
          type: judged.fact,
          key: label.id,
          detail: `expected ${judged.expected}, found ${judged.found ?? "none"}`,
        });
      }
    }
  }
  return {
    ...base,
    facts,
    counts: {
      labels: labels.length,
      exact: matches.filter((entry) => !entry.differences.length).length,
      partial: matches.filter((entry) => entry.differences.length).length,
      missed: missed.length,
      falsePositives: extra.length,
    },
    issues,
    producers,
    rules,
  };
}

const ratio = (part, whole) => (whole ? part / whole : null);

/** Adds up the runs that counted. */
export function aggregate(results) {
  const producers = {};
  const rules = {};
  for (const result of results.filter((entry) => !entry.notRun)) {
    for (const [name, values] of Object.entries(result.producers)) {
      producers[name] ??= {};
      for (const [field, value] of Object.entries(values)) {
        producers[name][field] = (producers[name][field] ?? 0) + value;
      }
    }
    for (const entry of result.rules) {
      rules[entry.rule] ??= { expected: 0, found: 0, falsePositives: 0 };
      if (entry.expected) {
        rules[entry.rule].expected++;
        rules[entry.rule].found += entry.found ? 1 : 0;
      } else {
        rules[entry.rule].falsePositives++;
      }
    }
  }
  const facts = {};
  for (const result of results.filter((entry) => !entry.notRun)) {
    for (const [name, byFact] of Object.entries(result.facts ?? {})) {
      facts[name] ??= {};
      for (const [fact, values] of Object.entries(byFact)) {
        facts[name][fact] ??= {};
        for (const [field, value] of Object.entries(values)) {
          facts[name][fact][field] = (facts[name][fact][field] ?? 0) + value;
        }
      }
    }
  }
  for (const byFact of Object.values(facts)) {
    for (const values of Object.values(byFact)) {
      values.recall = ratio(values.correct, values.labels);
      values.precision = ratio(values.statedCorrect, values.stated);
    }
  }
  for (const values of Object.values(producers)) {
    values.recall = ratio(values.exact, values.labels);
    values.foundRecall = ratio(values.found, values.labels);
    values.precision = ratio(values.exactFindings, values.findings);
    values.foundPrecision = ratio(values.trueFindings, values.findings);
  }
  for (const values of Object.values(rules)) {
    values.recall = ratio(values.found, values.expected);
    values.precision = ratio(
      values.found,
      values.found + values.falsePositives,
    );
  }
  return { producers, facts, rules };
}

const entryId = (entry) =>
  [entry.case, entry.variant ?? "default", entry.type, entry.key].join(" ");

/**
 * @param {Object[]} results results of the runs
 * @param {Object} baseline `{entries: []}`
 * @param {Object} [options]
 * @param {boolean} [options.allowImproved] accept entries that no longer occur
 * @param {Set<string>} [options.selected] case ids of this run; entries of
 *   other cases are not compared
 * @returns {{regressions: Object[], improved: Object[], notRun: Object[], failed: boolean}}
 */
export function compareBaseline(results, baseline, options = {}) {
  const current = new Map();
  const ran = new Set();
  const notRun = results.filter((result) => result.notRun);
  for (const result of results.filter((entry) => !entry.notRun)) {
    ran.add(`${result.case} ${result.variant}`);
    for (const issue of result.issues) {
      const entry = { case: result.case, variant: result.variant, ...issue };
      current.set(entryId(entry), entry);
    }
  }
  const known = new Map(
    (baseline.entries ?? []).map((entry) => [entryId(entry), entry]),
  );
  const regressions = [];
  const improved = [];
  for (const [id, entry] of current) {
    const before = known.get(id);
    if (!before) {
      regressions.push(entry);
      continue;
    }
    if ((before.detail ?? "") === (entry.detail ?? "")) {
      continue;
    }
    // A partial match that lost one of its differences and gained none is
    // better than before; any other change is a regression.
    const was = new Set((before.detail ?? "").split("; "));
    const fewer = (entry.detail ?? "").split("; ").every((d) => was.has(d));
    if (entry.type === "partial" && fewer) {
      improved.push(entry);
    } else {
      regressions.push({ ...entry, was: before.detail });
    }
  }
  for (const [id, entry] of known) {
    if (current.has(id)) {
      continue;
    }
    const key = `${entry.case} ${entry.variant ?? "default"}`;
    const selected = !options.selected || options.selected.has(entry.case);
    const skipped = notRun.some(
      (result) => `${result.case} ${result.variant}` === key,
    );
    // An entry of a case that no longer exists is stale.
    if (selected && !skipped) {
      improved.push(entry);
    }
  }
  return {
    regressions,
    improved,
    notRun,
    failed:
      regressions.length > 0 || (!options.allowImproved && improved.length > 0),
  };
}

/**
 * The exit status of a run: non-zero for a regression, for an improvement that
 * was not accepted, and, when the corpus is required, for a run that did not
 * happen.
 */
export function exitStatus(comparison, { required = false } = {}) {
  if (comparison.failed) {
    return 1;
  }
  return required && comparison.notRun.length ? 1 : 0;
}

/**
 * The baseline after this run. Reasons and links written for an entry that
 * still occurs are kept, and so are the entries of runs that did not happen.
 */
export function updatedBaseline(results, baseline, selected) {
  const known = new Map(
    (baseline.entries ?? []).map((entry) => [entryId(entry), entry]),
  );
  const ran = new Set(
    results
      .filter((result) => !result.notRun)
      .map((result) => `${result.case} ${result.variant}`),
  );
  const entries = (baseline.entries ?? []).filter((entry) => {
    const key = `${entry.case} ${entry.variant ?? "default"}`;
    if (ran.has(key)) {
      return false;
    }
    return (
      (selected && !selected.has(entry.case)) ||
      results.some((result) => `${result.case} ${result.variant}` === key)
    );
  });
  for (const result of results.filter((entry) => !entry.notRun)) {
    for (const issue of result.issues) {
      const entry = { case: result.case, variant: result.variant, ...issue };
      const before = known.get(entryId(entry));
      entries.push({
        ...entry,
        reason: before?.reason ?? "TODO",
        ...(before?.issue ? { issue: before.issue } : {}),
      });
    }
  }
  entries.sort((a, b) => (entryId(a) < entryId(b) ? -1 : 1));
  return { entries };
}
