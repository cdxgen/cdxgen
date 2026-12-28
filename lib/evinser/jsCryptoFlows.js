// How each JavaScript and TypeScript cryptographic call is reached. The source
// scan finds the call sites; atom's slices hold the data flows and the calls.
// The two are joined by file and line, not by the algorithm name a flow states,
// so a call whose algorithm comes from a constant or a key is still explained.
//
// A call on a data flow gets the functions the flow passes on the way to it. A
// call on no flow gets a path over the calls atom proves. Both are written with
// the call stack first frame first, ending at the cryptographic call.

import { compareCodeUnits } from "../core/compare.js";
import { mergeOccurrenceContexts } from "../inventory/cryptoMerge.js";
import {
  applyCryptoReach,
  callFrame,
  frameFile,
  indexCallEdges,
  walkCallGraph,
} from "../inventory/cryptoReach.js";
import { followStack, stackFrame } from "./atomReach.js";

const JS_FILE = /\.(?:[cm]?[jt]sx?|vue|svelte)$/i;
// Every call of a minified file shares a few lines.
const MINIFIED_FILE = /\.min\.[cm]?js$/i;
// Built output and tests give a stack only when nothing else does.
const SECONDARY_FILE =
  /(?:^|\/)(?:dist|build|tap|tests?|test-[\w-]+|__tests__)\//;
// The most lines one call is taken to span.
const MAX_CALL_LINES = 100;
const STACK_PROPERTIES = new Set([
  "cdx:atom:crypto:callstackEngine",
  "cdx:atom:crypto:callstackGranularity",
]);

const siteKey = (file, line) => `${file}:${line}`;
const normalizePath = (file) => String(file || "").replaceAll("\\", "/");
const squash = (text) =>
  String(text || "")
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "");

const isCryptoAsset = (component) => component?.type === "cryptographic-asset";

const hasSourceType = (component, prefix) =>
  (component.properties || []).some(
    ({ name, value }) =>
      name === "cdx:crypto:sourceType" && String(value).startsWith(prefix),
  );

// A table or label entry states what the code can select, and a JWK file is
// data: neither is a call.
function isCallOccurrence(occurrence) {
  const symbol = occurrence.symbol || "";
  const file = normalizePath(occurrence.location);
  return (
    occurrence.line > 0 &&
    JS_FILE.test(file) &&
    !MINIFIED_FILE.test(file) &&
    !/^jose-algorithm-(?:table|label)/.test(symbol) &&
    symbol !== "jwk-file" &&
    !String(occurrence.additionalContext || "").includes("usage=declaration")
  );
}

// `node:crypto.createHmac:hash` calls createHmac. A symbol without a dot, such
// as the method name atom writes, names no called function.
function calledName(symbol) {
  const text = String(symbol || "");
  if (!text.includes(".")) {
    return undefined;
  }
  return /^[\w$]+/.exec(text.slice(text.lastIndexOf(".") + 1))?.[0];
}

// The spellings of an algorithm name that a call's code may use.
function needlesOf(name) {
  const full = squash(name);
  return [...new Set([full, full.replace(/^hmac/, "")])].filter(Boolean);
}

const mentions = (code, needles) => {
  const text = squash(code);
  return needles.some((needle) => text.includes(needle));
};

const isCallNode = (node) =>
  node.label === "CALL" && !String(node.name || "").startsWith("<operator>");

const nodeCalls = (node, name) =>
  node.name === name ||
  String(node.fullName || "")
    .split(/[.:]/)
    .pop() === name;

const codeCalls = (code, name) => {
  const text = String(code || "");
  for (let at = text.indexOf(name); at >= 0; at = text.indexOf(name, at + 1)) {
    if (
      !/[\w$]/.test(text[at - 1] || "") &&
      /^\s*\(/.test(text.slice(at + name.length, at + name.length + 8))
    ) {
      return true;
    }
  }
  return false;
};

// The id atom gives a method: `src/a.js::program:multi`, and the module body
// is `src/a.js::program`.
function methodIdOfNode(node) {
  const file = normalizePath(node.parentFileName);
  const method = node.parentMethodName;
  if (!method || method === ":program") {
    return `${file}::program`;
  }
  return `${normalizePath(node.parentClassName)}:${method}`;
}

function idFrame(id, line, column, base) {
  const at = id.indexOf("::program");
  const file = at >= 0 ? id.slice(0, at) : "";
  const isModule = at >= 0 && at + "::program".length === id.length;
  const split = id.lastIndexOf(":");
  return callFrame({
    module: isModule ? id : id.slice(0, split),
    function: isModule ? ":program" : id.slice(split + 1),
    fullFilename: frameFile(file, base),
    line,
    column,
  });
}

// The calls atom's usages slice proves, and the methods that list each call.
function usageCalls(usageSlice) {
  const slices = usageSlice?.objectSlices || [];
  const methods = new Set();
  for (const slice of slices) {
    methods.add(normalizePath(slice.fullName));
  }
  const proven = new Map();
  const bySite = new Map();
  const list = (file, line, record) => {
    if (!(line > 0)) {
      return;
    }
    const key = siteKey(file, line);
    let listed = bySite.get(key);
    if (!listed) {
      bySite.set(key, (listed = []));
    }
    listed.push(record);
  };
  for (const slice of slices) {
    const caller = normalizePath(slice.fullName);
    const file = normalizePath(slice.fileName);
    for (const usage of slice.usages || []) {
      // A call whose result is bound is listed as the object, not as a call
      // made on it. A function's own declaration reads the same way, so these
      // locate a method but prove no edge.
      for (const object of [usage.targetObj, usage.definedBy]) {
        if (object?.label === "CALL" && object.resolvedMethod) {
          list(file, object.lineNumber, {
            method: caller,
            name: object.name,
            column: object.columnNumber,
          });
        }
      }
      for (const calls of [usage.invokedCalls, usage.argToCalls]) {
        for (const call of calls || []) {
          if (!(call.lineNumber > 0)) {
            continue;
          }
          const key = siteKey(file, call.lineNumber);
          list(file, call.lineNumber, {
            method: caller,
            name: call.callName,
            column: call.columnNumber,
          });
          const target = normalizePath(call.resolvedMethod);
          if (call.isExternal !== false || !methods.has(target)) {
            continue;
          }
          // The module body and every enclosing function list the call too:
          // the innermost method is the caller.
          const id = JSON.stringify([key, call.columnNumber, target]);
          const known = proven.get(id);
          if (!known || caller.length > known.sourceId.length) {
            proven.set(id, {
              sourceId: caller,
              targetId: target,
              position: {
                line: call.lineNumber,
                column: call.columnNumber,
              },
            });
          }
        }
      }
    }
  }
  const edges = [...proven.values()].filter((e) => e.sourceId !== e.targetId);
  return { edges, bySite };
}

/**
 * Joins the JavaScript crypto call sites of a BOM with atom's slices.
 *
 * @param {Object} slices
 * @param {Object|Object[]} [slices.reachables] atom reachables slice
 * @param {Object} [slices.usageSlice] atom usages slice
 * @param {Object} [slices.callsitesSlice] atom callsites slice
 * @param {Object[]} components Every component whose sites will be asked for,
 *   the BOM's and the ones atom's flows made
 * @param {string} [base] Analyzed directory
 * @returns {{absorbFlowSightings: Function, applyCallStacks: Function}}
 */
export function createJsCryptoJoin(
  { reachables, usageSlice, callsitesSlice } = {},
  components = [],
  base = undefined,
) {
  const flows = Array.isArray(reachables)
    ? reachables
    : reachables?.reachables || [];
  const relative = (file) => frameFile(normalizePath(file), base);
  const wanted = new Set();
  for (const component of components) {
    if (!isCryptoAsset(component)) {
      continue;
    }
    for (const occurrence of component.evidence?.occurrences || []) {
      if (isCallOccurrence(occurrence)) {
        wanted.add(
          siteKey(normalizePath(occurrence.location), occurrence.line),
        );
      }
    }
  }

  // Flow nodes by the lines asked about, read once. A crypto call written over
  // several lines is listed at each of them.
  const nodesAt = new Map();
  const positionsByFlow = new Map();
  const handlers = new Set();
  const addNode = (key, hit) => {
    let list = nodesAt.get(key);
    if (!list) {
      nodesAt.set(key, (list = []));
    }
    list.push(hit);
    let positions = positionsByFlow.get(hit.flow);
    if (!positions) {
      positionsByFlow.set(hit.flow, (positions = new Set()));
    }
    positions.add(hit.at);
  };
  for (let flow = 0; flow < flows.length; flow++) {
    const nodes = flows[flow].flows || [];
    if (String(nodes[0]?.tags || "").includes("framework-input")) {
      handlers.add(methodIdOfNode(nodes[0]));
    }
    for (let at = 0; at < nodes.length; at++) {
      const node = nodes[at];
      const line = node.lineNumber;
      if (!(line > 0) || !node.parentFileName) {
        continue;
      }
      const file = relative(node.parentFileName);
      let last = line;
      if (isCallNode(node) && String(node.tags || "").includes("crypto")) {
        const breaks = String(node.code || "").split("\n").length - 1;
        last += Math.min(breaks, MAX_CALL_LINES);
      }
      for (let covered = line; covered <= last; covered++) {
        const key = siteKey(file, covered);
        if (wanted.has(key)) {
          addNode(key, { flow, at, node });
        }
      }
    }
  }

  const callsAt = new Map();
  for (const record of callsitesSlice?.callsites || []) {
    if (record.kind && record.kind !== "call" && record.kind !== "new") {
      continue;
    }
    const key = siteKey(normalizePath(record.file), record.line);
    let list = callsAt.get(key);
    if (!list) {
      callsAt.set(key, (list = []));
    }
    list.push({
      method: normalizePath(record.method),
      name: String(record.path || "")
        .split(".")
        .pop(),
      column: record.col,
    });
  }

  const { edges, bySite } = usageCalls(usageSlice);
  const graph = indexCallEdges(edges);
  const callPosition = new Map(
    edges.map((edge) => [
      JSON.stringify([edge.sourceId, edge.targetId]),
      edge.position,
    ]),
  );
  const frameId = (frame) =>
    frame.function === ":program"
      ? normalizePath(frame.module)
      : `${normalizePath(frame.module)}:${frame.function}`;
  const called = new Set(edges.map((edge) => edge.targetId));
  const fromHandlers = walkCallGraph({
    edges: graph,
    entries: new Map(),
    roots: [...handlers],
  });
  const fromTops = walkCallGraph({
    edges: graph,
    entries: new Map(),
    roots: [...graph.keys()].filter((id) => !called.has(id)),
  });

  // The calls of one name on a line, as far as the slices tell them apart.
  const callsNamed = (key, name) => {
    const listed = (callsAt.get(key) || []).filter((c) => c.name === name);
    return listed.length
      ? listed
      : (bySite.get(key) || []).filter((c) => c.name === name);
  };

  // Which nodes on the line stand for the call of this site.
  function matchingNodes(site) {
    const hits = nodesAt.get(site.key) || [];
    const onLine = hits.filter((hit) => hit.node.lineNumber === site.line);
    if (!site.name) {
      // A sighting on an argument line belongs to the innermost call around
      // it, and atom's own sightings name no called function.
      const cryptoCalls = hits.filter(
        (hit) =>
          isCallNode(hit.node) &&
          String(hit.node.tags || "").includes("crypto"),
      );
      const start = Math.max(...cryptoCalls.map((hit) => hit.node.lineNumber));
      return cryptoCalls.filter((hit) => hit.node.lineNumber === start);
    }
    const ambiguous =
      new Set(callsNamed(site.key, site.name).map((c) => c.column)).size > 1;
    const direct = onLine.filter(
      (hit) =>
        isCallNode(hit.node) &&
        nodeCalls(hit.node, site.name) &&
        (!ambiguous || mentions(hit.node.code, site.needles)),
    );
    if (direct.length || ambiguous) {
      return direct;
    }
    // An identifier or literal the flow passes repeats the call's code.
    return onLine.filter(
      (hit) => !isCallNode(hit.node) && codeCalls(hit.node.code, site.name),
    );
  }

  // The stacks of a flow at every node asked about, in one pass over the flow,
  // however many components meet on it.
  const walked = new Map();
  function stacksAlong(flow) {
    let stacks = walked.get(flow);
    if (stacks) {
      return stacks;
    }
    const positions = [...positionsByFlow.get(flow)].sort((a, b) => a - b);
    const nodes = flows[flow].flows;
    stacks = new Map();
    walked.set(flow, stacks);
    const fromInput = String(nodes[0]?.tags || "").includes("framework-input");
    let unbroken = true;
    let stack = [];
    let next = 0;
    for (let at = 0; at <= positions[positions.length - 1]; at++) {
      const node = nodes[at];
      if (node.label !== "METHOD_RETURN" && node.parentFileName) {
        if (!followStack(stack, node)) {
          stack = [];
          unbroken = false;
          followStack(stack, node);
        }
      }
      if (at === positions[next]) {
        next++;
        stacks.set(at, {
          frames: stack.map((entry) => stackFrame(entry)),
          fromInput: fromInput && unbroken,
          entry:
            fromInput && unbroken
              ? { file: nodes[0].parentFileName, line: nodes[0].lineNumber }
              : undefined,
        });
      }
    }
    return stacks;
  }

  function dataFlowStacks(sites) {
    const matches = sites.map((site) => matchingNodes(site));
    return matches.map((hits) =>
      hits.map(({ flow, at, node }) => {
        const found = stacksAlong(flow).get(at);
        const frames = found.frames.map((frame) => ({
          ...frame,
          ...(frame.fullFilename
            ? { fullFilename: relative(frame.fullFilename) }
            : {}),
        }));
        // A frame a proven call leaves is placed at that call, not at the
        // argument of it the flow passed.
        for (let at = 0; at + 1 < frames.length; at++) {
          const position = callPosition.get(
            JSON.stringify([frameId(frames[at]), frameId(frames[at + 1])]),
          );
          if (position) {
            frames[at].line = position.line;
            if (position.column > 0) {
              frames[at].column = position.column;
            }
          }
        }
        // The last frame is the call itself, not whatever argument of it the
        // flow passed.
        const last = frames[frames.length - 1];
        if (last) {
          last.line = node.lineNumber;
          if (node.columnNumber > 0) {
            last.column = node.columnNumber;
          }
        }
        const entry = found.entry || {
          file: frames[0]?.fullFilename,
          line: frames[0]?.line,
        };
        return {
          by: "data-flow",
          fromInput: found.fromInput,
          frames,
          entry: { file: relative(entry.file), line: entry.line },
        };
      }),
    );
  }

  // The method holding the call, from the callsites or usages slice, and the
  // column when the line has one such call.
  function enclosing(site) {
    const listed = site.name ? callsNamed(site.key, site.name) : [];
    if (!listed.length) {
      return [];
    }
    let found = listed;
    const columns = new Set(found.map((call) => call.column));
    const method = found
      .map((call) => call.method)
      .sort((a, b) => b.length - a.length || compareCodeUnits(a, b))[0];
    found = found.filter((call) => call.method === method);
    return [
      {
        method,
        column: columns.size === 1 ? found[0].column : undefined,
      },
    ];
  }

  function callPathStacks(site) {
    return enclosing(site).map(({ method, column }) => {
      const handled = fromHandlers.pathTo(method);
      const path = handled || fromTops.pathTo(method) || [];
      const frames = path.map((edge) =>
        idFrame(edge.sourceId, edge.position.line, edge.position.column, base),
      );
      frames.push(idFrame(method, site.line, column, base));
      return {
        by: "call-path",
        fromInput: Boolean(handled),
        frames,
        entry: { file: frames[0].fullFilename, line: frames[0].line },
      };
    });
  }

  // A stack in the project's own sources first, then one from a framework
  // input, one with a caller, a data flow, and the shortest.
  const rank = (stack) => [
    SECONDARY_FILE.test(stack.frames.at(-1)?.fullFilename || "") ? 1 : 0,
    stack.fromInput ? 0 : 1,
    stack.frames.length > 1 ? 0 : 1,
    stack.by === "data-flow" ? 0 : 1,
    stack.frames.length,
  ];
  const compareStacks = (left, right) => {
    const a = rank(left);
    const b = rank(right);
    for (let at = 0; at < a.length; at++) {
      if (a[at] !== b[at]) {
        return a[at] - b[at];
      }
    }
    return compareCodeUnits(
      JSON.stringify(left.frames),
      JSON.stringify(right.frames),
    );
  };

  const first = (stacks) => {
    let best;
    for (const stack of stacks) {
      if (!best || compareStacks(stack, best) < 0) {
        best = stack;
      }
    }
    return best;
  };

  const siteOf = (component, occurrence) => {
    const file = normalizePath(occurrence.location);
    const atomOnly = !hasSourceType(component, "js-ast:");
    return {
      occurrence,
      line: occurrence.line,
      key: siteKey(file, occurrence.line),
      name: atomOnly ? undefined : calledName(occurrence.symbol),
      needles: needlesOf(component.name),
    };
  };

  /**
   * Removes, from the components atom's flows made, the sightings at calls the
   * source scan covers. Their flow still explains the call; their algorithm
   * name and operations are read from neighbouring statements and are weaker
   * than the source scan's.
   *
   * @param {Object[]} known BOM components
   * @param {Object[]} found Components of atom's flows
   * @returns {{components: Object[], replaced: Map<string, string[]>}} The
   *   sightings that stay, and the covering bom-refs of each ref that is gone
   */
  function absorbFlowSightings(known, found) {
    const covered = new Map();
    for (const component of known || []) {
      if (
        !isCryptoAsset(component) ||
        component.cryptoProperties?.assetType !== "algorithm" ||
        !hasSourceType(component, "js-ast:")
      ) {
        continue;
      }
      for (const occurrence of component.evidence?.occurrences || []) {
        if (!isCallOccurrence(occurrence)) {
          continue;
        }
        const site = siteOf(component, occurrence);
        let list = covered.get(site.key);
        if (!list) {
          covered.set(site.key, (list = []));
        }
        list.push({ component, site });
      }
    }
    const byRef = new Map(
      (known || []).map((component) => [component["bom-ref"], component]),
    );
    // A constant such as `const DIGEST = "sha384"` is no use of the algorithm.
    // The calls its flows lead to are, when the source scan read the same
    // algorithm at each of them.
    const callsOfConstant = (key, flowName) => {
      const needles = needlesOf(flowName);
      const read = [];
      for (const { flow, at, node } of nodesAt.get(key) || []) {
        if (
          node.label !== "LITERAL" ||
          !String(node.tags || "").includes("crypto-algorithm") ||
          !mentions(node.code, needles)
        ) {
          continue;
        }
        const call = flows[flow].flows.findLast(
          (later, index) =>
            index > at &&
            isCallNode(later) &&
            String(later.tags || "").includes("crypto"),
        );
        const same = (
          (call &&
            covered.get(
              siteKey(relative(call.parentFileName), call.lineNumber),
            )) ||
          []
        ).filter(({ site }) => mentions(site.needles.join(" "), needles));
        if (!same.length) {
          return undefined;
        }
        read.push(...same);
      }
      return read.length ? read : undefined;
    };
    const callsCovered = (occurrence, flowName) => {
      const file = normalizePath(occurrence.location);
      let key = siteKey(file, occurrence.line);
      if (!covered.has(key)) {
        // An argument line of a call that starts on a covered line.
        const around = matchingNodes({ key, line: occurrence.line });
        if (!around.length) {
          return callsOfConstant(key, flowName);
        }
        key = siteKey(file, around[0].node.lineNumber);
      }
      const read = covered.get(key);
      if (!read) {
        return undefined;
      }
      // A second call on the line that the source scan did not read keeps
      // what atom says about it.
      const needles = needlesOf(flowName);
      const unread = (nodesAt.get(key) || []).some(({ node }) => {
        if (
          !isCallNode(node) ||
          !String(node.tags || "").includes("crypto") ||
          !mentions(node.code, needles)
        ) {
          return false;
        }
        const named = read.filter(
          ({ site }) => site.name && nodeCalls(node, site.name),
        );
        return (
          !named.length ||
          (callsNamed(key, named[0].site.name).length > 1 &&
            !named.some(({ site }) => mentions(node.code, site.needles)))
        );
      });
      return unread ? undefined : read;
    };
    const components = [];
    const replaced = new Map();
    for (const flow of found || []) {
      const ref = flow["bom-ref"];
      const occurrences = flow.evidence?.occurrences || [];
      const same = byRef.get(ref);
      const covering = new Set();
      const kept = occurrences.filter((occurrence) => {
        const read = isCallOccurrence(occurrence)
          ? callsCovered(occurrence, flow.name)
          : undefined;
        if (!read) {
          return true;
        }
        let targets = read.filter(
          ({ component }) => component["bom-ref"] === ref,
        );
        if (!targets.length) {
          const name = squash(flow.name);
          targets = read.filter(({ component }) =>
            squash(component.name).startsWith(name),
          );
        }
        for (const { component } of targets.length ? targets : read) {
          covering.add(component);
        }
        return false;
      });
      if (kept.length === occurrences.length) {
        components.push(flow);
        continue;
      }
      for (const component of covering) {
        component.properties ??= [];
        if (!hasSourceType(component, "atom:crypto-flow")) {
          component.properties.push({
            name: "cdx:crypto:sourceType",
            value: "atom:crypto-flow",
          });
        }
        for (const [name, key] of [
          ["cdx:crypto:exposedBy", "exposedBy"],
          ["cdx:crypto:protects", "protects"],
        ]) {
          const value = flow.properties?.find((p) => p.name === name)?.value;
          if (value) {
            applyCryptoReach(component, { [key]: value.split(", ") });
          }
        }
      }
      if (kept.length) {
        const { callstack: _callstack, ...evidence } = flow.evidence;
        components.push({
          ...flow,
          evidence: { ...evidence, occurrences: kept },
        });
      } else if (!same) {
        replaced.set(ref, [...covering].map((c) => c["bom-ref"]).sort());
      }
    }
    return { components, replaced };
  }

  /**
   * Gives each JavaScript crypto component the best call stack of its call
   * sites, and states on each occurrence how that call is reached.
   *
   * @param {Object[]} list Components, changed in place
   * @returns {void}
   */
  function applyCallStacks(list) {
    for (const component of list || []) {
      if (!isCryptoAsset(component)) {
        continue;
      }
      const sites = (component.evidence?.occurrences || [])
        .filter(isCallOccurrence)
        .map((occurrence) => siteOf(component, occurrence));
      if (!sites.length) {
        continue;
      }
      const flowStacks = dataFlowStacks(sites);
      const chosen = [];
      for (let at = 0; at < sites.length; at++) {
        const candidates = flowStacks[at].filter((s) => s.frames.length);
        if (!candidates.some((stack) => stack.fromInput)) {
          candidates.push(...callPathStacks(sites[at]));
        }
        const best = first(candidates);
        if (!best) {
          continue;
        }
        chosen.push(best);
        const { occurrence } = sites[at];
        // A lone frame with no known caller says nothing about how the call
        // is reached.
        if (
          best.entry.file &&
          (best.fromInput ||
            best.frames.length > 1 ||
            best.frames[0].function === ":program")
        ) {
          occurrence.additionalContext = mergeOccurrenceContexts(
            occurrence.additionalContext,
            `reachedFrom=${best.entry.file}#${best.entry.line}`,
            `reachedBy=${best.by}`,
          );
        }
      }
      const best = first(chosen);
      if (!best) {
        continue;
      }
      delete component.evidence.callstack;
      component.properties = (component.properties || []).filter(
        ({ name }) => !STACK_PROPERTIES.has(name),
      );
      applyCryptoReach(component, {
        tool: "atom",
        frames: best.frames,
        engine: best.by === "data-flow" ? "atom-reachables" : "atom-callgraph",
        granularity: "function",
      });
    }
  }

  return { absorbFlowSightings, applyCallStacks };
}
