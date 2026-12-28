// How atom's reachables flows reach a crypto call. A flow that starts at a
// framework input, such as a request parameter, and runs into the call is a
// path from an entry point: the functions it passes through are the call
// stack, the tags of its first node name the sensitive data the call handles,
// and the route annotation of its first function names what exposes it.

import { compareCodeUnits } from "../core/compare.js";
import { callFrame, MAX_CALL_FRAMES } from "../inventory/cryptoReach.js";

// Operations that process the data they are given, so tainted data reaching
// one of them is data the algorithm protects.
const DATA_OPERATIONS = new Set([
  "digest",
  "encrypt",
  "keyderive",
  "sign",
  "tag",
]);

// A flow that builds a key from its data makes it a key, not protected data.
const KEY_CONSTRUCTION = /KeySpec|SecretKey|KeyFactory|Key\s*\(|\.init\s*\(/;

const CALLED_NAME = /([\p{ID_Start}_$][\p{ID_Continue}$]*)\s*\(/gu;

/**
 * Identifies the call a flow node stands for, so the flow that names an
 * algorithm and the flow that carries data into the same call meet.
 *
 * @param {Object} node Flow node
 * @returns {string} Key of the call
 */
export function operationNodeKey(node) {
  return JSON.stringify([
    node.parentFileName,
    node.lineNumber,
    node.columnNumber,
    node.code,
  ]);
}

/**
 * Whether a flow node is a call tagged as cryptographic.
 *
 * @param {Object} node Flow node
 * @returns {boolean}
 */
export function isCryptoCallNode(node) {
  return node.label === "CALL" && (node.tags || "").includes("crypto");
}

function protectedKind(source) {
  const tags = (source.tags || "").split(",").map((tag) => tag.trim());
  if (!tags.some((tag) => tag === "secret" || tag === "pii")) {
    return undefined;
  }
  const name = String(source.name || source.code || "").toLowerCase();
  const word = ["password", "passwd", "token", "credential"].find((entry) =>
    name.includes(entry),
  );
  if (word) {
    return word === "passwd" ? "password" : word;
  }
  return tags.includes("secret") ? "secret" : "pii";
}

/**
 * The call stack along a flow, updated node by node. Data also moves between
 * functions that do not call each other, so a function joins the stack only
 * when the code of the one on top calls it by name.
 *
 * @param {Object[]} stack Frames so far, changed in place
 * @param {Object} node Next node of the flow
 * @returns {boolean} false when the node's function is not called from the stack
 */
export function followStack(stack, node) {
  const key = JSON.stringify([
    node.parentFileName,
    node.parentClassName,
    node.parentMethodName,
  ]);
  const at = stack.findIndex((entry) => entry.key === key);
  if (at >= 0) {
    stack.length = at + 1;
  } else {
    const caller = stack[stack.length - 1];
    if (
      stack.length >= MAX_CALL_FRAMES ||
      (caller && !caller.calls.has(node.parentMethodName))
    ) {
      return false;
    }
    stack.push({ key, calls: new Set() });
  }
  const top = stack[stack.length - 1];
  top.node = node;
  for (const match of String(node.code || "").matchAll(CALLED_NAME)) {
    top.calls.add(match[1]);
  }
  return true;
}

/**
 * The CycloneDX frame of one `followStack` entry.
 *
 * @param {{node: Object}} entry
 * @returns {Object}
 */
export const stackFrame = ({ node }) =>
  callFrame({
    module: node.parentClassName,
    function: node.parentMethodName,
    fullFilename: node.parentFileName,
    line: node.lineNumber,
    column: node.columnNumber,
  });

/**
 * Indexes, for every cryptographic call an entry flow runs into, the shortest
 * call stack to it, the kinds of sensitive data carried there and the entry
 * functions it was carried from.
 *
 * @param {Object[]} reachables Flows of atom's reachables slice
 * @returns {Map<string, {frames: Object[], protects: Set<string>, entries: Map<string, Object>}>}
 *   Facts by `operationNodeKey`
 */
export function indexEntryFlows(reachables) {
  const calls = new Map();
  for (const reachable of reachables) {
    const flows = reachable.flows || [];
    const source = flows[0];
    if (!source || !(source.tags || "").includes("framework-input")) {
      continue;
    }
    const entry = {
      file: source.parentFileName,
      className: source.parentClassName,
      method: source.parentMethodName,
    };
    const entryKey = JSON.stringify(Object.values(entry));
    const kind = protectedKind(source);
    const stack = [];
    let buildsKey = false;
    for (const node of flows) {
      // The return marker of a function is not a place the flow runs.
      if (node.label === "METHOD_RETURN" || !node.parentFileName) {
        continue;
      }
      if (!followStack(stack, node)) {
        break;
      }
      buildsKey ||= KEY_CONSTRUCTION.test(node.code || "");
      if (!isCryptoCallNode(node)) {
        continue;
      }
      const key = operationNodeKey(node);
      let facts = calls.get(key);
      if (!facts) {
        facts = { frames: undefined, protects: new Set(), entries: new Map() };
        calls.set(key, facts);
      }
      facts.entries.set(entryKey, entry);
      if (kind && !buildsKey) {
        facts.protects.add(kind);
      }
      if (!facts.frames || stack.length < facts.frames.length) {
        facts.frames = stack.map(stackFrame);
      }
    }
  }
  return calls;
}

/**
 * The facts of the entry flows that run into any of a component's calls.
 *
 * @param {Map} calls Result of `indexEntryFlows`
 * @param {Iterable<string>} keys Calls of the component
 * @param {Set<string>} operations What the component's calls do
 * @returns {{frames: (Object[]|undefined), protects: string[], entries: Object[]}}
 */
export function entryFlowFacts(calls, keys, operations) {
  let frames;
  const protects = new Set();
  const entries = new Map();
  const processesData = [...operations].some((operation) =>
    DATA_OPERATIONS.has(operation),
  );
  for (const key of [...keys].sort(compareCodeUnits)) {
    const facts = calls.get(key);
    if (!facts) {
      continue;
    }
    if (!frames || facts.frames.length < frames.length) {
      frames = facts.frames;
    }
    for (const [entryKey, entry] of facts.entries) {
      entries.set(entryKey, entry);
    }
    if (processesData) {
      for (const kind of facts.protects) {
        protects.add(kind);
      }
    }
  }
  return {
    frames,
    protects: [...protects].sort(compareCodeUnits),
    entries: [...entries.keys()]
      .sort(compareCodeUnits)
      .map((entryKey) => entries.get(entryKey)),
  };
}

const METHOD_MAPPING =
  /^(Get|Post|Put|Delete|Patch)Mapping$|^(GET|POST|PUT|DELETE|PATCH)$/;

function annotationValue(annotation) {
  const match = /\(\s*(?:(?:value|path)\s*=\s*)?"([^"?#]{1,256})"/.exec(
    String(annotation || ""),
  );
  return match?.[1];
}

/**
 * The routes of JVM handler functions, from the annotations of atom's usages
 * slice: `POST /login`, with the class-level prefix when the file states one.
 *
 * A route is left out when it cannot be told apart, which is when a file that
 * holds several types also holds a class-level mapping.
 *
 * @param {Object} usageSlice atom usages slice
 * @returns {(entry: {file: string, className: string, method: string}) => string[]}
 */
export function annotatedRoutes(usageSlice) {
  const prefixes = new Map();
  const methods = new Map();
  const types = new Map();
  for (const type of usageSlice?.userDefinedTypes || []) {
    types.set(type.fileName, (types.get(type.fileName) || 0) + 1);
  }
  for (const slice of usageSlice?.objectSlices || []) {
    const fullName = String(slice.fullName || "");
    // A class annotation is listed as a type of its own, with its code.
    if (/(^|\.)(RequestMapping|Path)$/.test(fullName)) {
      const value = annotationValue(slice.code);
      if (value) {
        if (!prefixes.has(slice.fileName)) {
          prefixes.set(slice.fileName, new Set());
        }
        prefixes.get(slice.fileName).add(value);
      }
      continue;
    }
    const name = fullName.split(":", 1)[0];
    const key = JSON.stringify([slice.fileName, name]);
    for (const usage of slice.usages || []) {
      const target = usage.targetObj;
      if (target?.label !== "ANNOTATION") {
        continue;
      }
      const verb = METHOD_MAPPING.exec(target.name);
      if (!verb && target.name !== "RequestMapping" && target.name !== "Path") {
        continue;
      }
      const route = methods.get(key) || { verbs: new Set(), paths: new Set() };
      methods.set(key, route);
      if (verb) {
        route.verbs.add((verb[1] || verb[2]).toUpperCase());
      }
      const value = annotationValue(target.resolvedMethod);
      if (value) {
        route.paths.add(value);
      }
    }
  }
  const join = (...parts) =>
    `/${parts.join("/").split("/").filter(Boolean).join("/")}`;
  return (entry) => {
    const route = methods.get(
      JSON.stringify([entry.file, `${entry.className}.${entry.method}`]),
    );
    const prefix = [...(prefixes.get(entry.file) || [])];
    if (
      !route ||
      prefix.length > 1 ||
      (prefix.length && types.get(entry.file) !== 1) ||
      (!prefix.length && !route.paths.size)
    ) {
      return [];
    }
    const paths = route.paths.size ? [...route.paths] : [""];
    return paths.flatMap((path) => {
      const full = join(prefix[0] || "", path);
      return route.verbs.size
        ? [...route.verbs].map((verb) => `${verb} ${full}`)
        : [full];
    });
  };
}
