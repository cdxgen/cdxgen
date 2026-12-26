// Walks over the components of a BOM. A component can hold further components,
// and in a BOM from another tool the interesting one is often a nested one.

/**
 * Every component of a list, nested ones included: a component first, then
 * what it holds, then its next sibling. The walk is iterative, because the
 * nesting depth is the document's choice and must not exhaust the stack.
 *
 * @param {Object[]} components The components of a BOM
 * @returns {{component: Object, path: string}[]} The components, each with its
 *   place below the list, such as `[2].components[0]`
 */
export function walkComponents(components) {
  const found = [];
  const pending = [];
  const push = (list, base) => {
    if (Array.isArray(list)) {
      for (let index = list.length - 1; index >= 0; index--) {
        pending.push({ component: list[index], path: `${base}[${index}]` });
      }
    }
  };
  push(components, "");
  while (pending.length) {
    const entry = pending.pop();
    if (!entry.component || typeof entry.component !== "object") {
      continue;
    }
    found.push(entry);
    push(entry.component.components, `${entry.path}.components`);
  }
  return found;
}

/**
 * Every component of a list, nested ones included.
 *
 * @param {Object[]} components The components of a BOM
 * @returns {Object[]} The components in document order
 */
export function flattenComponents(components) {
  return walkComponents(components).map(({ component }) => component);
}
