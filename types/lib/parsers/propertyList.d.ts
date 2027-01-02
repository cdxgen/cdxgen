/**
 * Parse an XML property list.
 *
 * A dictionary becomes an object without a prototype, an array an array, and
 * a string, a number or a date its text. The bytes of `data` are left out. In
 * a list that is cut off or damaged, every entry of the outermost dictionary
 * that was closed is kept, and the unfinished one is dropped.
 *
 * @param {string} text Text of the property list
 * @param {Object} [limits] Limits of the document
 * @param {number} [limits.maxDepth] Deepest nesting of dictionaries and arrays
 * @param {number} [limits.maxValues] Most values read
 * @returns {{value: Object|Object[]|undefined, isComplete: boolean}} The
 *   outermost dictionary or array, and whether all of it was read
 */
export declare function parsePropertyList(text: string, { maxDepth, maxValues }?: {
    maxDepth?: number;
    maxValues?: number;
}): {
    value: Object | Object[] | undefined;
    isComplete: boolean;
};
//# sourceMappingURL=propertyList.d.ts.map