// Where a Go crypto use is reached from, read from the facts of a golem
// report: the call graph gives the shortest path from an entry point, a route
// registration names the HTTP handler that exposes the use, and a data-flow
// slice names a secret a password function protects. Nothing is stated that
// the report does not prove.

import { compareCodeUnits } from "../core/compare.js";
import {
  indexCallEdges,
  reachOfSites,
  walkCallGraph,
} from "../inventory/cryptoReach.js";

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
  // literalEdges are the calls into and out of function literals, which golem
  // keeps apart from the graph.
  return indexCallEdges(
    [...(callGraph?.edges || []), ...(callGraph?.literalEdges || [])].filter(
      (edge) => edge.static && !edge.synthetic && !edge.collapsed,
    ),
  );
}

/**
 * The function ids of the handlers of the HTTP routes, each with the label of
 * its routes. golem names every function a registered handler runs; 4.7.0
 * only writes the handler as at the registration, which identifies a function
 * of that package by name and nothing else.
 */
function routeHandlers(golemReport, nodes, routeOf) {
  const handlers = new Map();
  for (const endpoint of golemReport.apiEndpoints || []) {
    if (endpoint.kind !== "http-route") {
      continue;
    }
    const route = routeOf(endpoint);
    if (!route?.endpoint) {
      continue;
    }
    const label = route.method
      ? `${route.method.toUpperCase()} ${route.endpoint}`
      : route.endpoint;
    const handler = endpoint.handler || "";
    const functionIds =
      endpoint.handlerFunctions ||
      (handler && !handler.includes(".") && !handler.includes(" ")
        ? [`${endpoint.packagePath}.${handler}`]
        : []);
    for (const functionId of functionIds) {
      if (!nodes.has(functionId)) {
        continue;
      }
      if (!handlers.has(functionId)) {
        handlers.set(functionId, new Set());
      }
      handlers.get(functionId).add(label);
    }
  }
  return handlers;
}

// golem names an instantiation of a generic function with its type arguments,
// such as derive[hash.Hash]. A frame shows the function as the source names it.
function readableName(name) {
  let readable = "";
  let depth = 0;
  for (const character of name) {
    if (character === "[") {
      depth++;
    } else if (character === "]" && depth > 0) {
      depth--;
    } else if (depth === 0) {
      readable += character;
    }
  }
  return readable;
}

function frame(node, position, fileName) {
  const value = {
    module: node.module?.path || node.packagePath || "",
    package: node.packagePath || undefined,
    function: readableName(node.name || node.id),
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
    // A generic function is named with its type arguments.
    const symbol = String(slice.sinkSymbol || "").split("[", 1)[0];
    if (
      PASSWORD_ARGUMENTS.get(symbol) !== slice.sinkArgumentIndex ||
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
      symbol,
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
    [...(callGraph?.nodes || []), ...(callGraph?.literalNodes || [])].map(
      (node) => [node.id, node],
    ),
  );
  const edges = staticEdges(callGraph);
  const handlers = routeHandlers(golemReport, nodes, routeOf);
  const roots = (callGraph?.roots || [])
    .map((root) => root.id)
    .filter((id) => nodes.has(id));
  // A handler starts a path of its own, and is preferred over main when both
  // are as far from the use.
  const walk = walkCallGraph({ edges, entries: handlers, roots });
  const secrets = protectedSecrets(golemReport);
  const engine = callGraph
    ? `golem-callgraph-${callGraph.algorithm || callGraph.mode}`
    : undefined;

  return (sites) => {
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
    }
    const { site, path, exposedBy } = reachOfSites(
      walk,
      sites.filter((entry) => nodes.has(entry.functionId)),
    );
    // A secret traced from a source that names it says more than one that
    // does not.
    if (protects.size > 1) {
      protects.delete("secret");
    }
    const frames = path?.every((edge) => nodes.has(edge.sourceId))
      ? [
          ...path.map((edge) =>
            frame(nodes.get(edge.sourceId), edge.position, fileName),
          ),
          frame(nodes.get(site.functionId), site.range?.start, fileName),
        ]
      : undefined;
    return {
      callstack: frames ? { frames } : undefined,
      exposedBy,
      protects: [...protects].sort(compareCodeUnits),
      engine: frames ? engine : undefined,
    };
  };
}
