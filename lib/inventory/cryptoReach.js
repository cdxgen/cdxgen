// How a crypto use is reached, for any engine that reports a call graph: the
// shortest path from an entry point becomes the call stack, and the entry
// points that reach the use name what exposes it. The callers decide which
// edges of their report are proven calls; only those belong in the graph.

import { isAbsolute, relative, sep } from "node:path";

import { compareCodeUnits } from "../core/compare.js";
import { appendUniqueProperty } from "./depsUtils.js";

// The most frames a call stack keeps. A longer shortest path is not stated.
export const MAX_CALL_FRAMES = 64;

// The most functions a walk visits. A graph beyond it states nothing about
// the functions past the limit.
const MAX_REACHED_NODES = 1_000_000;

const EXPOSED_BY = "cdx:crypto:exposedBy";
const PROTECTS = "cdx:crypto:protects";

/**
 * Indexes proven call edges by caller, in an order that makes ties between
 * equally short paths resolve the same way on every run.
 *
 * @param {Iterable<{sourceId: string, targetId: string, position: (Object|undefined)}>} edges
 *   Calls the program makes as written
 * @returns {Map<string, Object[]>} Edges by caller
 */
export function indexCallEdges(edges) {
  const byCaller = new Map();
  for (const edge of edges) {
    let list = byCaller.get(edge.sourceId);
    if (!list) {
      byCaller.set(edge.sourceId, (list = []));
    }
    list.push(edge);
  }
  for (const list of byCaller.values()) {
    list.sort(
      (left, right) =>
        compareCodeUnits(left.targetId, right.targetId) ||
        (left.position?.line || 0) - (right.position?.line || 0) ||
        (left.position?.column || 0) - (right.position?.column || 0),
    );
  }
  return byCaller;
}

// Breadth-first from all sources at once, so every function is reached over
// one of its shortest paths. The walk stops at the frame limit.
function shortestParents(edges, sources) {
  const reached = new Map();
  const queue = [];
  for (const source of sources) {
    if (!reached.has(source)) {
      reached.set(source, { edge: undefined, depth: 0 });
      queue.push(source);
    }
  }
  for (let next = 0; next < queue.length; next++) {
    const depth = reached.get(queue[next]).depth + 1;
    if (depth >= MAX_CALL_FRAMES) {
      continue;
    }
    for (const edge of edges.get(queue[next]) || []) {
      if (reached.size >= MAX_REACHED_NODES) {
        return reached;
      }
      if (!reached.has(edge.targetId)) {
        reached.set(edge.targetId, { edge, depth });
        queue.push(edge.targetId);
      }
    }
  }
  return reached;
}

// The strongly connected components of what the sources reach, found without
// recursion. Tarjan's algorithm emits a component after every component it
// can call, so the list read backwards is in calling order.
function stronglyConnected(edges, sources) {
  const index = new Map();
  const low = new Map();
  const onStack = new Set();
  const stack = [];
  const componentOf = new Map();
  const components = [];
  let counter = 0;
  const visit = (node, work) => {
    index.set(node, counter);
    low.set(node, counter);
    counter++;
    stack.push(node);
    onStack.add(node);
    work.push({ node, next: 0 });
  };
  for (const source of sources) {
    if (index.has(source)) {
      continue;
    }
    const work = [];
    visit(source, work);
    while (work.length) {
      const top = work[work.length - 1];
      const out = edges.get(top.node) || [];
      if (top.next < out.length) {
        const target = out[top.next++].targetId;
        if (!index.has(target)) {
          if (counter < MAX_REACHED_NODES) {
            visit(target, work);
          }
        } else if (onStack.has(target)) {
          low.set(top.node, Math.min(low.get(top.node), index.get(target)));
        }
        continue;
      }
      work.pop();
      const parent = work[work.length - 1];
      if (parent) {
        low.set(parent.node, Math.min(low.get(parent.node), low.get(top.node)));
      }
      if (low.get(top.node) === index.get(top.node)) {
        const members = [];
        let member;
        do {
          member = stack.pop();
          onStack.delete(member);
          componentOf.set(member, components.length);
          members.push(member);
        } while (member !== top.node);
        components.push(members);
      }
    }
  }
  return { components, componentOf };
}

// Which entry points reach which function. One bit per entry label travels
// down the condensed graph, so every edge is looked at once however many
// entry points there are.
function labelReach(edges, entries) {
  if (!entries.size) {
    return () => [];
  }
  const labels = [
    ...new Set([...entries.values()].flatMap((set) => [...set])),
  ].sort(compareCodeUnits);
  const bit = new Map(labels.map((label, at) => [label, 1n << BigInt(at)]));
  const sources = [...entries.keys()].sort(compareCodeUnits);
  const { components, componentOf } = stronglyConnected(edges, sources);
  const masks = new Array(components.length).fill(0n);
  for (const source of sources) {
    const at = componentOf.get(source);
    for (const label of entries.get(source)) {
      masks[at] |= bit.get(label);
    }
  }
  for (let at = components.length - 1; at >= 0; at--) {
    if (!masks[at]) {
      continue;
    }
    for (const node of components[at]) {
      for (const edge of edges.get(node) || []) {
        const target = componentOf.get(edge.targetId);
        if (target !== undefined && target !== at) {
          masks[target] |= masks[at];
        }
      }
    }
  }
  return (id) => {
    const mask = masks[componentOf.get(id)];
    if (!mask) {
      return [];
    }
    const bits = mask.toString(2);
    const found = [];
    for (let at = 0; at < bits.length; at++) {
      if (bits[bits.length - 1 - at] === "1") {
        found.push(labels[at]);
      }
    }
    return found;
  };
}

/**
 * Walks a call graph from its entry points.
 *
 * @param {Object} graph
 * @param {Map<string, Object[]>} graph.edges Proven calls, as `indexCallEdges` gives them
 * @param {Map<string, Set<string>>} graph.entries Functions that serve an
 *   entry point, each with the labels of what it serves
 * @param {string[]} [graph.roots] Functions that start the program but expose
 *   nothing, such as `main`
 * @returns {{pathTo: (id: string) => (Object[]|undefined), labelsAt: (id: string) => string[]}}
 *   `pathTo` gives the calls of one shortest path, none for a function that
 *   is itself a source, or undefined when no source reaches it
 */
export function walkCallGraph({ edges, entries, roots = [] }) {
  const parents = shortestParents(
    edges,
    [...entries.keys(), ...roots].sort(compareCodeUnits),
  );
  return {
    pathTo(id) {
      if (!parents.has(id)) {
        return undefined;
      }
      const path = [];
      for (let edge = parents.get(id).edge; edge; ) {
        path.push(edge);
        edge = parents.get(edge.sourceId).edge;
      }
      return path.reverse();
    },
    labelsAt: labelReach(edges, entries),
  };
}

/**
 * Picks, among the sites of one component, the one with the shortest path from
 * an entry point, and collects the labels of every entry point that reaches
 * any of them. Among equally short paths the first site wins, so the caller
 * gives the sites in a fixed order.
 *
 * @param {Object} walk Result of `walkCallGraph`
 * @param {Array<{functionId: string}>} sites Places the component is used
 * @returns {{site: (Object|undefined), path: (Object[]|undefined), exposedBy: string[]}}
 */
export function reachOfSites(walk, sites) {
  let shortest;
  const exposedBy = new Set();
  for (const site of sites) {
    for (const label of walk.labelsAt(site.functionId)) {
      exposedBy.add(label);
    }
    const path = walk.pathTo(site.functionId);
    if (path && (!shortest || path.length < shortest.path.length)) {
      shortest = { site, path };
    }
  }
  return {
    site: shortest?.site,
    path: shortest?.path,
    exposedBy: [...exposedBy].sort(compareCodeUnits),
  };
}

/**
 * The file of a frame as the BOM may hold it: relative to the analyzed
 * directory, or nothing when it lies outside it.
 *
 * @param {string} file File as the analyzer reports it
 * @param {string} [base] Analyzed directory
 * @returns {string|undefined}
 */
export function frameFile(file, base) {
  if (!file) {
    return undefined;
  }
  let name = String(file);
  if (isAbsolute(name)) {
    if (!base) {
      return undefined;
    }
    name = relative(base, name);
    if (name === ".." || name.startsWith(`..${sep}`) || isAbsolute(name)) {
      return undefined;
    }
  }
  return name.replaceAll("\\", "/");
}

/**
 * Builds one call stack frame. `module` is required by CycloneDX 1.5 and
 * later, so it is the empty string when the engine names none.
 *
 * @param {Object} parts
 * @returns {Object}
 */
export function callFrame({
  module,
  package: packageName,
  function: functionName,
  fullFilename,
  line,
  column,
}) {
  const frame = { module: module || "" };
  if (packageName) {
    frame.package = packageName;
  }
  if (functionName) {
    frame.function = functionName;
  }
  if (fullFilename) {
    frame.fullFilename = fullFilename;
  }
  if (line > 0) {
    frame.line = line;
  }
  if (column > 0) {
    frame.column = column;
  }
  return frame;
}

function addListProperty(component, name, values) {
  if (!values?.length) {
    return;
  }
  component.properties ??= [];
  const existing = component.properties.find((entry) => entry.name === name);
  if (!existing) {
    appendUniqueProperty(component.properties, name, values.join(", "));
    return;
  }
  existing.value = [...new Set([...existing.value.split(", "), ...values])]
    .sort(compareCodeUnits)
    .join(", ");
}

/**
 * Writes what a walk proved about one crypto component.
 *
 * @param {Object} component Crypto component
 * @param {Object} facts
 * @param {string} facts.tool Engine name used in the property namespace
 * @param {Object[]} [facts.frames] Call stack, entry point first
 * @param {string} [facts.engine] Which engine answered
 * @param {string} [facts.granularity] What one frame stands for
 * @param {string[]} [facts.exposedBy] Entry points reaching the use
 * @param {string[]} [facts.protects] Sensitive data the use handles
 * @returns {void}
 */
export function applyCryptoReach(
  component,
  { tool, frames, engine, granularity = "function", exposedBy, protects },
) {
  if (frames?.length && !component.evidence?.callstack) {
    component.evidence = { ...component.evidence, callstack: { frames } };
    component.properties ??= [];
    appendUniqueProperty(
      component.properties,
      `cdx:${tool}:crypto:callstackEngine`,
      engine,
    );
    appendUniqueProperty(
      component.properties,
      `cdx:${tool}:crypto:callstackGranularity`,
      granularity,
    );
  }
  addListProperty(component, EXPOSED_BY, exposedBy);
  addListProperty(component, PROTECTS, protects);
}
