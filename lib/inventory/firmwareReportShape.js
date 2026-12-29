/**
 * Structural validation of a `romi/1` report. The rules are those of
 * thirdparty/romi/schemas/romi-1.schema.json in cdxgen-plugins-bin, together
 * with the shape of the tree, which a JSON schema cannot express.
 */

export const ROMI_SCHEMA = "romi/1";

const NODE_ID = /^0(?:\.[0-9]{1,10}){0,256}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const FORMAT = /^[a-z0-9][a-z0-9-]{0,63}$/;
const ATTRIBUTE = /^[a-z][a-zA-Z0-9]*$/;

const NODE_KINDS = [
  "image",
  "region",
  "volume",
  "file",
  "section",
  "filesystem",
  "entry",
  "variable",
  "blob",
];
const COMPRESSIONS = [
  "gzip",
  "zlib",
  "deflate",
  "lzma",
  "lzma-x86",
  "xz",
  "lz4",
  "zstd",
  "bzip2",
  "brotli",
  "lzo",
  "efi",
  "tiano",
  "rtime",
];
const TECHNIQUES = [
  "source-code-analysis",
  "binary-analysis",
  "manifest-analysis",
  "ast-fingerprint",
  "hash-comparison",
  "instrumentation",
  "dynamic-analysis",
  "filename",
  "attestation",
  "other",
];
const DIAGNOSTIC_CODES = [
  "depth-limit",
  "section-budget",
  "input-budget",
  "ratio-limit",
  "node-limit",
  "item-limit",
  "time-limit",
  "extract-budget",
  "truncated",
  "malformed",
  "checksum-mismatch",
  "decompression-failed",
  "sbom-malformed",
  "signature-malformed",
  "cycle",
  "compression-unsupported",
  "section-unsupported",
  "filesystem-unsupported",
  "format-unsupported",
  "encrypted",
  "unsafe-path",
  "unsafe-link",
  "special-file",
  "duplicate-entry",
  "extract-failed",
  "identity-conflict",
  "digest-mismatch",
];
const DIAGNOSTIC_CATEGORIES = [
  "limit-reached",
  "parse-failed",
  "unsupported",
  "skipped-for-safety",
  "finding",
];

// A rule returns undefined for a valid value, or what is wrong with it.
const isObject = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const text = (value) =>
  typeof value === "string" ? undefined : "is not a string";
const flag = (value) =>
  typeof value === "boolean" ? undefined : "is not a boolean";
const count = (value) =>
  Number.isInteger(value) && value >= 0
    ? undefined
    : "is not a non-negative integer";
const positive = (value) =>
  Number.isInteger(value) && value >= 1
    ? undefined
    : "is not a positive integer";
const share = (value) =>
  typeof value === "number" && value >= 0 && value <= 1
    ? undefined
    : "is not a number from 0 to 1";
const matching = (pattern) => (value) =>
  typeof value === "string" && pattern.test(value)
    ? undefined
    : "does not have the expected form";
const oneOf = (values) => {
  const allowed = new Set(values);
  return (value) => (allowed.has(value) ? undefined : "is not a known value");
};
const mapOf = (rule) => (value) => {
  if (!isObject(value)) {
    return "is not an object";
  }
  for (const key of Object.keys(value)) {
    const problem = rule(value[key]);
    if (problem) {
      return `has an entry that ${problem}`;
    }
  }
  return undefined;
};
const attributes = (value) => {
  if (!isObject(value) || !Object.keys(value).length) {
    return "is not an object with members";
  }
  return Object.keys(value).every((key) => ATTRIBUTE.test(key))
    ? undefined
    : "has a member with an unexpected name";
};

const nodeId = matching(NODE_ID);
const sha256 = matching(SHA256);

/**
 * Rules for one object: `required` and `optional` members by name. A member
 * that neither names is an error, as in the published schema.
 */
function record(required, optional = {}) {
  const known = { ...required, ...optional };
  const requiredNames = Object.keys(required);
  return (value) => {
    if (!isObject(value)) {
      return "is not an object";
    }
    for (const name of requiredNames) {
      if (value[name] === undefined) {
        return `has no ${name}`;
      }
    }
    for (const name of Object.keys(value)) {
      if (!Object.hasOwn(known, name)) {
        return "has a member that the schema does not define";
      }
      const problem = known[name](value[name]);
      if (problem) {
        return `has a ${name} that ${problem}`;
      }
    }
    return undefined;
  };
}

const listOf =
  (rule, minimum = 0) =>
  (value) => {
    if (!Array.isArray(value)) {
      return "is not a list";
    }
    if (value.length < minimum) {
      return "is empty";
    }
    for (let index = 0; index < value.length; index++) {
      const problem = rule(value[index]);
      if (problem) {
        return `has an item (${index}) that ${problem}`;
      }
    }
    return undefined;
  };

const nodeMembers = record(
  {
    id: nodeId,
    kind: oneOf(NODE_KINDS),
    format: matching(FORMAT),
    size: count,
  },
  {
    parent: nodeId,
    name: text,
    offset: count,
    sha256,
    compression: oneOf(COMPRESSIONS),
    decodedSize: count,
    decodedSha256: sha256,
    carved: oneOf(["low", "medium", "high"]),
    extractedTo: text,
    attributes,
  },
);
const node = (value) =>
  nodeMembers(value) ||
  (value.compression !== undefined &&
  (value.decodedSize === undefined || value.decodedSha256 === undefined)
    ? "is compressed and does not describe the decoded data"
    : undefined);

const evidence = record(
  {
    source: text,
    technique: oneOf(TECHNIQUES),
    confidence: share,
    value: text,
  },
  { offset: count },
);

const report = record({
  schema: oneOf([ROMI_SCHEMA]),
  romi: record({ version: text, databases: mapOf(text) }),
  input: record({ name: text, size: count, sha256 }),
  nodes: listOf(node, 1),
  identities: listOf(
    record(
      {
        node: nodeId,
        subject: oneOf(["module", "program", "library", "firmware"]),
        name: text,
        confidence: share,
        evidence: listOf(evidence, 1),
      },
      { version: text, group: text, purl: text, cpe: text },
    ),
  ),
  sboms: listOf(
    record(
      {
        node: nodeId,
        format: oneOf(["coswid", "cyclonedx", "spdx"]),
        size: count,
        sha256,
      },
      {
        specVersion: text,
        document: (value) => (isObject(value) ? undefined : "is not an object"),
      },
    ),
  ),
  diagnostics: listOf(
    record({
      code: oneOf(DIAGNOSTIC_CODES),
      category: oneOf(DIAGNOSTIC_CATEGORIES),
      node: nodeId,
      count: positive,
      message: text,
    }),
  ),
  stats: record({
    complete: flag,
    nodes: count,
    decodedBytes: count,
    entryBytes: count,
    formats: mapOf(count),
    diagnostics: mapOf(count),
  }),
});

function treeProblem(value) {
  const seen = new Set();
  for (const { id, parent } of value.nodes) {
    const expected = id === "0" ? undefined : id.slice(0, id.lastIndexOf("."));
    if (parent !== expected || (expected && !seen.has(expected))) {
      return `has a node ${id} that is not below its parent`;
    }
    if (seen.has(id)) {
      return `has two nodes with the id ${id}`;
    }
    seen.add(id);
  }
  for (const list of [value.identities, value.sboms, value.diagnostics]) {
    for (const item of list) {
      if (!seen.has(item.node)) {
        return `refers to the missing node ${item.node}`;
      }
    }
  }
  return undefined;
}

/**
 * Check a parsed report against the `romi/1` schema. Nothing of the report's
 * own text is quoted in the answer.
 *
 * @param {*} value Parsed report
 * @returns {string|undefined} What is wrong with the report, or undefined when
 *   it is valid
 */
export function romiReportProblem(value) {
  if (isObject(value) && value.schema !== ROMI_SCHEMA) {
    return `the report does not have the schema ${ROMI_SCHEMA}`;
  }
  const problem = report(value) || treeProblem(value);
  return problem ? `the report ${problem}` : undefined;
}
