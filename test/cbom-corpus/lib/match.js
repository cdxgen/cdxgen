/**
 * Assigns findings to labels. A finding satisfies at most one label and a
 * label takes at most one finding. A match is exact when everything the label
 * states agrees, and partial when the asset is the same but something about it
 * differs.
 */

import {
  canonicalCurve,
  canonicalName,
  canonicalSetting,
  nameFamily,
} from "./names.js";

/**
 * An elliptic curve key is named `EC-P256` by a label when the file does not
 * say what the key is for (id-ecPublicKey), so ECDSA and ECDH name it too.
 */
function findingName(labelName, name) {
  return /^EC(?:P|[KB]\d)/u.test(canonicalName(labelName))
    ? canonicalName(name).replace(/^(ECDSA|ECDH)(?=P|SECP|[KB]\d)/u, "EC")
    : canonicalName(name);
}

const sameFamily = (labelName, name) =>
  nameFamily(labelName) === nameFamily(findingName(labelName, name ?? ""));

/** Whether a finding can be the asset a label describes. */
export function isCandidate(label, finding) {
  if (label.kind !== finding.kind) {
    return false;
  }
  if (finding.file !== undefined && finding.file !== label.file) {
    return false;
  }
  switch (label.kind) {
    case "algorithm":
      return sameFamily(label.name, finding.name);
    case "key":
      if (finding.keyType !== label.keyType) {
        return false;
      }
      // A key of unknown algorithm is still this key, with the name missing.
      return (
        label.name === undefined ||
        finding.name === undefined ||
        sameFamily(label.name, finding.name)
      );
    case "certificate":
      return label.name === finding.name;
    case "protocol-setting":
      return (
        label.protocol === finding.protocol &&
        label.setting === finding.setting &&
        canonicalSetting(label.setting, label.name) === finding.canonical
      );
    default:
      return true;
  }
}

/** The stated fields on which a candidate disagrees with its label, sorted. */
export function differences(label, finding) {
  const diffs = [];
  const check = (field, expected, actual) => {
    if (expected !== undefined && expected !== (actual ?? null)) {
      diffs.push(`${field}: expected ${expected}, found ${actual ?? "none"}`);
    }
  };
  check("file", label.file, finding.file);
  check("line", label.line, finding.line);
  // A key whose algorithm the file does not reveal must not be given one.
  if (label.kind === "key" && !label.name && finding.name) {
    diffs.push(`name: expected none, found ${finding.canonical}`);
  }
  if (label.kind === "algorithm" || label.kind === "key") {
    check("size", label.size, finding.size);
  }
  if (label.kind === "algorithm" || (label.kind === "key" && label.name)) {
    check(
      "name",
      canonicalName(label.name),
      finding.name === undefined
        ? undefined
        : findingName(label.name, finding.name),
    );
    check("oid", label.oid, finding.oid);
    check("parameterSet", label.parameterSet, finding.parameterSet);
    check(
      "curve",
      label.curve === null ? null : canonicalCurve(label.curve),
      finding.curve,
    );
  }
  if (label.kind === "certificate") {
    check(
      "subjectKey",
      label.subjectKey && canonicalName(label.subjectKey),
      label.subjectKey && finding.subjectKey
        ? findingName(label.subjectKey, finding.subjectKey)
        : finding.subjectKey,
    );
    check(
      "signature",
      label.signature && canonicalName(label.signature),
      finding.signature,
    );
  }
  // What a BOM does not state about these is not held against it; what it
  // states wrongly is.
  if (
    label.function?.length &&
    finding.functions?.length &&
    !label.function.some((value) => finding.functions.includes(value))
  ) {
    diffs.push(
      `function: expected ${label.function.join(",")}, found ${[...finding.functions].sort().join(",")}`,
    );
  }
  if (label.enclosing && finding.enclosing) {
    check("enclosing", label.enclosing, finding.enclosing);
  }
  if (
    label.quantumVulnerable !== undefined &&
    finding.quantumVulnerable !== undefined
  ) {
    check(
      "quantumVulnerable",
      label.quantumVulnerable,
      finding.quantumVulnerable,
    );
  }
  return diffs.sort();
}

/** The last part of a function name, without its class or signature. */
function shortFunction(name) {
  const bare = String(name).split("(")[0];
  return bare.split(/[.:/#]/u).at(-1);
}

const namesEntry = (entry, frame) =>
  (entry.function === undefined ||
    (frame.function !== undefined &&
      shortFunction(frame.function) === entry.function)) &&
  (entry.file === undefined ||
    frame.file === entry.file ||
    Boolean(frame.file?.endsWith(`/${entry.file}`)));

/** A transition in words: the status, then the years it changes after. */
function transitionText(transition) {
  return [
    transition.status ?? "no status",
    ...["deprecatedAfter", "disallowedAfter"]
      .filter((field) => transition[field] !== undefined)
      .map((field) => `${field} ${transition[field]}`),
  ].join(", ");
}

/**
 * The optional facts a label states, each judged on the finding that took the
 * label. They are scored apart from the asset, so they never change a match.
 *
 * @param {Object} label
 * @param {Object} [finding] absent when the label was missed
 * @returns {{fact: string, expected: string, found: string|undefined, correct: boolean}[]}
 */
export function factsOf(label, finding) {
  const facts = [];
  if (label.source) {
    const found = finding?.sources?.length
      ? finding.sources.join(",")
      : undefined;
    facts.push({
      fact: "source",
      expected: label.source,
      found,
      correct: found === label.source,
    });
  }
  if (label.callstack) {
    const { function: name, file } = label.callstack;
    const frames = finding?.callstack ?? [];
    const names = [
      ...new Set(frames.map((frame) => frame.function ?? "?")),
    ].slice(0, 8);
    facts.push({
      fact: "callstack",
      expected: [name, file].filter(Boolean).join(" in "),
      found: frames.length ? `frames of ${names.join(", ")}` : undefined,
      correct: frames.some((frame) => namesEntry(label.callstack, frame)),
    });
  }
  if (label.transition) {
    const expected = transitionText(label.transition);
    const found = finding?.transition && transitionText(finding.transition);
    facts.push({
      fact: "transition",
      expected,
      found,
      correct: found === expected,
    });
  }
  return facts;
}

const sortKey = (finding) =>
  [
    finding.kind,
    finding.file ?? "",
    String(finding.line ?? 0).padStart(6, "0"),
    finding.canonical ?? "",
    finding.keyType ?? "",
    finding.setting ?? "",
    finding.ref ?? "",
  ].join("\u0000");

/**
 * @param {Object[]} labels
 * @param {Object[]} findings
 * @returns {{matches: {label: Object, finding: Object, differences: string[]}[], missed: Object[], extra: Object[]}}
 */
export function matchFindings(labels, findings) {
  const ordered = [...findings].sort((a, b) =>
    sortKey(a) < sortKey(b) ? -1 : sortKey(a) > sortKey(b) ? 1 : 0,
  );
  const edges = labels.map((label) =>
    ordered.map((finding) =>
      isCandidate(label, finding) ? differences(label, finding) : undefined,
    ),
  );
  const labelOf = new Array(ordered.length).fill(-1);
  const findingOf = new Array(labels.length).fill(-1);
  // As many exact matches as there can be, by augmenting paths, so that an
  // unlucky order never leaves an exact finding to a label that could have
  // taken another one.
  const augment = (labelIndex, visited) => {
    for (let f = 0; f < ordered.length; f++) {
      if (visited.has(f) || edges[labelIndex][f]?.length !== 0) {
        continue;
      }
      visited.add(f);
      if (labelOf[f] === -1 || augment(labelOf[f], visited)) {
        labelOf[f] = labelIndex;
        findingOf[labelIndex] = f;
        return true;
      }
    }
    return false;
  };
  // Required labels are served before optional ones, which only take what
  // nothing else claims.
  const order = labels
    .map((_, index) => index)
    .sort(
      (a, b) => Number(!!labels[a].optional) - Number(!!labels[b].optional),
    );
  for (const index of order) {
    augment(index, new Set());
  }
  // Then the closest partial matches among what is left.
  const partial = [];
  labels.forEach((_, l) => {
    ordered.forEach((_finding, f) => {
      if (edges[l][f]?.length) {
        partial.push([edges[l][f].length, l, f]);
      }
    });
  });
  partial.sort(
    (a, b) =>
      Number(!!labels[a[1]].optional) - Number(!!labels[b[1]].optional) ||
      a[0] - b[0] ||
      a[1] - b[1] ||
      a[2] - b[2],
  );
  for (const [, l, f] of partial) {
    if (findingOf[l] === -1 && labelOf[f] === -1) {
      findingOf[l] = f;
      labelOf[f] = l;
    }
  }
  const matches = [];
  const missed = [];
  labels.forEach((label, l) => {
    if (findingOf[l] === -1) {
      if (!label.optional) {
        missed.push(label);
      }
      return;
    }
    matches.push({
      label,
      finding: ordered[findingOf[l]],
      differences: edges[l][findingOf[l]],
    });
  });
  return {
    matches,
    missed,
    extra: ordered.filter((_, f) => labelOf[f] === -1),
  };
}

/** Whether a finding is one that a case says must not exist. */
export function violates(negative, finding) {
  const wanted = (field, actual) =>
    negative[field] === undefined || negative[field] === actual;
  return (
    wanted("kind", finding.kind) &&
    wanted("file", finding.file) &&
    wanted("line", finding.line) &&
    (negative.name === undefined ||
      canonicalName(negative.name) === canonicalName(finding.name))
  );
}
