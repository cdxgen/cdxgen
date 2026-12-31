// The parts of a golem report cdxgen uses, for a report too large for one
// JavaScript string. The call graph is nearly all of such a report, and its
// entries repeat names, purls and flags that no reader in cdxgen looks at.

import { statSync } from "node:fs";

import { heapCanHold, readJsonFile } from "../parsers/largeJson.js";

// Heap one byte of the report can take while it is read and turned into
// evidence, with a margin over the reports measured.
const HEAP_PER_BYTE = 1.5;

const POSITION = { filename: true, line: true, column: true };
const MODULE = { purl: true, PURL: true, replace: { purl: true } };

/**
 * The fields kept of a golem report that is read in pieces. `true` keeps a
 * value whole, and the fields of a list are those of its entries. Everything
 * else is dropped, so a field that collectGolemEvidence, collectGolemServices
 * or mergeGolemReports starts to read has to be added here.
 * golemReport.poku.js fails when one of them reads a field that is missing.
 */
export const GOLEM_REPORT_FIELDS = {
  tool: true,
  runtime: true,
  options: true,
  rootModules: true,
  modules: true,
  diagnostics: true,
  stats: true,
  supplyChain: true,
  cgo: true,
  crypto: true,
  services: true,
  apiEndpoints: true,
  buildDirectives: true,
  nativeArtifacts: true,
  securitySignals: true,
  memorySafetyFindings: true,
  files: { generatedBy: true },
  imports: {
    module: MODULE,
    range: { start: { filename: true, line: true } },
    usageScope: true,
    direct: true,
    aliasKind: true,
  },
  usages: {
    id: true,
    kind: true,
    symbolKind: true,
    usageScope: true,
    call: true,
    module: MODULE,
    range: { start: POSITION },
    enclosing: { id: true, kind: true, name: true },
  },
  callGraph: {
    mode: true,
    algorithm: true,
    stats: true,
    roots: true,
    literalNodes: true,
    literalEdges: true,
    nodes: {
      id: true,
      name: true,
      label: true,
      kind: true,
      packagePath: true,
      purl: true,
      module: { path: true },
      position: POSITION,
    },
    edges: {
      id: true,
      sourceId: true,
      targetId: true,
      sourceName: true,
      targetName: true,
      sourcePurl: true,
      sinkPurl: true,
      targetPurl: true,
      purls: true,
      callType: true,
      static: true,
      synthetic: true,
      collapsed: true,
      position: POSITION,
    },
  },
  dataFlow: {
    mode: true,
    stats: true,
    nodes: {
      id: true,
      name: true,
      symbol: true,
      kind: true,
      category: true,
      function: true,
      packagePath: true,
      purl: true,
      module: MODULE,
      position: POSITION,
    },
    // Merging two reports counts these.
    edges: { id: true },
    summaries: { id: true },
    slices: true,
  },
};

/**
 * Keep the given fields of a parsed value.
 *
 * @param {*} value Parsed JSON value
 * @param {Object|boolean} fields Fields to keep, or true for the whole value
 * @param {(a: string) => string} shared Returns one copy of equal strings
 * @returns {*} The value with only these fields
 */
function keepFields(value, fields, shared) {
  if (typeof value === "string") {
    return shared(value);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((entry) => keepFields(entry, fields, shared));
  }
  if (fields === true) {
    return value;
  }
  const kept = {};
  for (const name of Object.keys(fields)) {
    if (Object.hasOwn(value, name)) {
      kept[name] = keepFields(value[name], fields[name], shared);
    }
  }
  return kept;
}

/**
 * The readJsonFile spec that keeps the given fields. A list is narrowed entry
 * by entry, so that no more than one run of whole entries is in memory.
 *
 * @param {Object|boolean} fields Fields to keep, or true for the whole value
 * @param {(a: string) => string} shared Returns one copy of equal strings
 * @returns {Object|undefined} The spec
 */
function fieldSpec(fields, shared) {
  if (fields === true) {
    return undefined;
  }
  return {
    members: Object.fromEntries(
      Object.entries(fields).map(([name, value]) => [
        name,
        fieldSpec(value, shared),
      ]),
    ),
    map: (entry) => keepFields(entry, fields, shared),
  };
}

// Entries repeat ids, purls and file names that JSON.parse makes a new string
// of every time.
function sharedStrings() {
  const known = new Map();
  return (value) => {
    const first = known.get(value);
    if (first !== undefined) {
      return first;
    }
    known.set(value, value);
    return value;
  };
}

/**
 * Read a golem report in pieces, keeping the fields cdxgen uses.
 *
 * @param {string} jsonFile Report golem wrote
 * @param {Object} [options] Size overrides, for tests, as for readJsonFile
 * @returns {*} The narrowed report, or undefined when the heap of this process
 *   is too small for it
 * @throws {SyntaxError} When the file is malformed
 */
export function readLargeGolemReport(jsonFile, options = {}) {
  if (!heapCanHold(statSync(jsonFile).size * HEAP_PER_BYTE)) {
    return undefined;
  }
  return readJsonFile(
    jsonFile,
    fieldSpec(GOLEM_REPORT_FIELDS, sharedStrings()),
    options,
  );
}
