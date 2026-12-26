/**
 * Every component of a list, nested ones included: a component first, then
 * what it holds, then its next sibling. The walk is iterative, because the
 * nesting depth is the document's choice and must not exhaust the stack.
 *
 * @param {Object[]} components The components of a BOM
 * @returns {{component: Object, path: string}[]} The components, each with its
 *   place below the list, such as `[2].components[0]`
 */
export declare function walkComponents(components: Object[]): {
    component: Object;
    path: string;
}[];
/**
 * Every component of a list, nested ones included.
 *
 * @param {Object[]} components The components of a BOM
 * @returns {Object[]} The components in document order
 */
export declare function flattenComponents(components: Object[]): Object[];
//# sourceMappingURL=componentTree.d.ts.map