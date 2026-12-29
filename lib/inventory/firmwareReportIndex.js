/**
 * Lookups in a `romi/1` report: nodes by id and by parent, identities by node.
 */

const isExecutable = (node) => node.format === "pe" || node.format === "te";

/**
 * Index the nodes of a report by id and by parent, and the identities by node.
 *
 * @param {Object} report Valid romi report
 * @returns {{nodes: Map<string, Object>, children: Map<string, Object[]>,
 *   identities: Map<string, Object[]>}} The index
 */
export function indexFirmwareReport(report) {
  const nodes = new Map();
  const children = new Map();
  const identities = new Map();
  for (const node of report.nodes) {
    nodes.set(node.id, node);
    if (node.parent !== undefined) {
      const siblings = children.get(node.parent);
      if (siblings) {
        siblings.push(node);
      } else {
        children.set(node.parent, [node]);
      }
    }
  }
  for (const identity of report.identities) {
    const known = identities.get(identity.node);
    if (known) {
      known.push(identity);
    } else {
      identities.set(identity.node, [identity]);
    }
  }
  return { nodes, children, identities };
}

/**
 * The strongest identity of a node. A library inside the part is not what the
 * part itself is.
 *
 * @param {Object} index Index of the report
 * @param {string} id Node id
 * @returns {Object|undefined} Identity
 */
export function strongestIdentity(index, id) {
  let best;
  for (const identity of index.identities.get(id) || []) {
    if (
      identity.subject !== "library" &&
      (!best || identity.confidence > best.confidence)
    ) {
      best = identity;
    }
  }
  return best;
}

/**
 * The nodes below a node in the order of the report, up to a limit.
 *
 * @param {Object} index Index of the report
 * @param {string} id Node id
 * @param {(node: Object) => boolean} [enter] Whether to look below a node
 * @param {number} [limit] Most nodes to visit
 * @returns {Generator<Object>} Nodes
 */
export function* nodesBelow(index, id, enter = () => true, limit = 10_000) {
  const pending = [...(index.children.get(id) || [])].reverse();
  let visited = 0;
  while (pending.length && visited++ < limit) {
    const node = pending.pop();
    yield node;
    if (enter(node)) {
      const below = index.children.get(node.id) || [];
      for (let at = below.length - 1; at >= 0; at--) {
        pending.push(below[at]);
      }
    }
  }
}

/**
 * The executable of a module: the node itself, or the first one in the
 * sections of a UEFI file.
 *
 * @param {Object} node Node of the module
 * @param {Object} index Index of the report
 * @returns {Object|undefined} Node of the executable
 */
export function moduleExecutable(node, index) {
  if (isExecutable(node)) {
    return node;
  }
  for (const below of nodesBelow(
    index,
    node.id,
    (inner) =>
      inner.format === "ffs-section" &&
      inner.attributes?.type !== "firmware-volume-image",
    500,
  )) {
    if (isExecutable(below)) {
      return below;
    }
  }
  return undefined;
}
