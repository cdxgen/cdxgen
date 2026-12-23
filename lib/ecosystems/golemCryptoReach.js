// Where a Go crypto use is reached from, read from the facts of a golem
// report: the call graph gives the shortest path from an entry point, a route
// registration names the HTTP handler that exposes the use, and a data-flow
// slice names a secret a password function protects. Nothing is stated that
// the report does not prove.

import { compareCodeUnits } from "../core/compare.js";

// The most frames a call stack keeps. A longer shortest path is not stated.
const MAX_FRAMES = 64;

// The argument of each password-based function that holds the password.
const PASSWORD_ARGUMENTS = new Map([
  ["crypto/pbkdf2.Key", 1],
  ["golang.org/x/crypto/bcrypt.GenerateFromPassword", 0],
  ["golang.org/x/crypto/pbkdf2.Key", 0],
  ["golang.org/x/crypto/scrypt.Key", 0],
]);

// Edges golem resolved to one callee, which the program makes as written.
// The dynamic edges of the other graphs are possibilities, not proof.
function staticEdges(callGraph) {
  const edges = new Map();
  for (const edge of callGraph?.edges || []) {
    if (!edge.static || edge.synthetic || edge.collapsed) {
      continue;
    }
    if (!edges.has(edge.sourceId)) {
      edges.set(edge.sourceId, []);
    }
    edges.get(edge.sourceId).push(edge);
  }
  for (const list of edges.values()) {
    list.sort(
      (left, right) =>
        compareCodeUnits(left.targetId, right.targetId) ||
        (left.position?.line || 0) - (right.position?.line || 0),
    );
  }
  return edges;
}

/**
 * Breadth-first from the sources, so every function is reached over one of
 * its shortest paths.
 *
 * @param {Map<string, Object[]>} edges Static edges by caller
 * @param {string[]} sources Function ids, the preferred one first
 * @returns {Map<string, Object|null>} For every reached function, the edge it
 *   was reached over, or null for a source
 */
function reach(edges, sources) {
  const parents = new Map(sources.map((source) => [source, null]));
  const queue = [...parents.keys()];
  for (let next = 0; next < queue.length; next++) {
    for (const edge of edges.get(queue[next]) || []) {
      if (!parents.has(edge.targetId)) {
        parents.set(edge.targetId, edge);
        queue.push(edge.targetId);
      }
    }
  }
  return parents;
}

// The edges from a source to the function, in calling order.
function pathTo(parents, functionId) {
  const path = [];
  for (let edge = parents.get(functionId); edge; ) {
    path.unshift(edge);
    edge = parents.get(edge.sourceId);
  }
  return path;
}

/**
 * The function ids of the handlers of the HTTP routes, each with the label of
 * its routes. golem 4.7.0 names a handler only as written at the
 * registration, which identifies a function of that package by name and
 * nothing else.
 */
function routeHandlers(golemReport, nodes, routeOf) {
  const handlers = new Map();
  for (const endpoint of golemReport.apiEndpoints || []) {
    if (endpoint.kind !== "http-route") {
      continue;
    }
    const handler = endpoint.handler || "";
    const functionId =
      endpoint.properties?.handlerFunction ||
      (handler && !handler.includes(".") && !handler.includes(" ")
        ? `${endpoint.packagePath}.${handler}`
        : undefined);
    const route = routeOf(endpoint);
    if (!route?.endpoint || !nodes.has(functionId)) {
      continue;
    }
    const label = route.method
      ? `${route.method.toUpperCase()} ${route.endpoint}`
      : route.endpoint;
    if (!handlers.has(functionId)) {
      handlers.set(functionId, new Set());
    }
    handlers.get(functionId).add(label);
  }
  return handlers;
}

function frame(node, position, fileName) {
  const value = {
    module: node.module?.path || node.packagePath || "",
    package: node.packagePath || undefined,
    function: node.name || node.id,
    fullFilename: position?.filename ? fileName(position.filename) : undefined,
    line: position?.line || undefined,
    column: position?.column || undefined,
  };
  return Object.fromEntries(
    Object.entries(value).filter(([, entry]) => entry !== undefined),
  );
}

// The secret a password function is given, named by the source golem traced
// to that argument.
function protectedSecrets(golemReport) {
  const nodes = new Map(
    (golemReport.dataFlow?.nodes || []).map((node) => [node.id, node]),
  );
  const secrets = [];
  for (const slice of golemReport.dataFlow?.slices || []) {
    if (
      PASSWORD_ARGUMENTS.get(slice.sinkSymbol) !== slice.sinkArgumentIndex ||
      !(slice.taintKinds || []).includes("secret")
    ) {
      continue;
    }
    const position = nodes.get(slice.sinkId)?.position;
    if (!position?.line) {
      continue;
    }
    const source = String(slice.sourceName || "").toLowerCase();
    const kind =
      ["password", "passwd", "token", "credential"].find((word) =>
        source.includes(word),
      ) || "secret";
    secrets.push({
      symbol: slice.sinkSymbol,
      filename: position.filename,
      line: position.line,
      kind: kind === "passwd" ? "password" : kind,
    });
  }
  return secrets;
}

/**
 * Describes how the sites of one crypto component are reached.
 *
 * @param {Object} golemReport Parsed golem report
 * @param {(a: string) => string} fileName Names a file as the BOM keeps it
 * @param {(a: Object) => ({endpoint: string, method: (string|undefined)}|undefined)} routeOf
 *   The route a golem endpoint registers
 * @returns {(a: Object[]) => {callstack: (Object|undefined), exposedBy: string[], protects: string[], engine: (string|undefined)}}
 *   Takes the sites of a component, each `{functionId, range, symbol}`
 */
export function golemCryptoReach(golemReport, fileName, routeOf) {
  const callGraph = golemReport.callGraph;
  const nodes = new Map(
    (callGraph?.nodes || []).map((node) => [node.id, node]),
  );
  const edges = staticEdges(callGraph);
  const handlers = routeHandlers(golemReport, nodes, routeOf);
  const roots = (callGraph?.roots || [])
    .map((root) => root.id)
    .filter((id) => nodes.has(id));
  // A handler starts a path of its own, and is preferred over main when both
  // are as far from the use.
  const fromEntry = reach(edges, [...handlers.keys(), ...roots].sort());
  const handlerReach = [...handlers].map(([id, labels]) => ({
    labels,
    parents: reach(edges, [id]),
  }));
  const secrets = protectedSecrets(golemReport);
  const engine = callGraph
    ? `golem-callgraph-${callGraph.algorithm || callGraph.mode}`
    : undefined;

  return (sites) => {
    let shortest;
    const exposedBy = new Set();
    const protects = new Set();
    for (const site of sites) {
      const start = site.range?.start;
      for (const secret of secrets) {
        if (
          secret.symbol === site.symbol &&
          secret.line === start?.line &&
          secret.filename === start?.filename
        ) {
          protects.add(secret.kind);
        }
      }
      const node = nodes.get(site.functionId);
      if (!node) {
        continue;
      }
      for (const { labels, parents } of handlerReach) {
        if (parents.has(node.id)) {
          for (const label of labels) {
            exposedBy.add(label);
          }
        }
      }
      if (!fromEntry.has(node.id)) {
        continue;
      }
      const path = pathTo(fromEntry, node.id);
      if (
        path.length < MAX_FRAMES &&
        path.every((edge) => nodes.has(edge.sourceId)) &&
        (!shortest || path.length < shortest.path.length)
      ) {
        shortest = { path, node, start };
      }
    }
    const frames = shortest && [
      ...shortest.path.map((edge) =>
        frame(nodes.get(edge.sourceId), edge.position, fileName),
      ),
      frame(shortest.node, shortest.start, fileName),
    ];
    return {
      callstack: frames ? { frames } : undefined,
      exposedBy: [...exposedBy].sort(compareCodeUnits),
      protects: [...protects].sort(compareCodeUnits),
      engine: frames ? engine : undefined,
    };
  };
}
