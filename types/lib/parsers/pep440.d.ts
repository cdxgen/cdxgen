/**
 * PEP 440 version comparison, and the constraint syntax python lock files
 * record for a dependency.
 */
/**
 * Parse a PEP 440 version.
 *
 * @param {string} text Version
 * @returns {{epoch: number, release: number[], pre?: number[], post?: number, dev?: number, local?: string[]}|undefined}
 *   The parts, or undefined when the text is not a PEP 440 version
 */
export declare function parsePep440Version(text: string): {
    epoch: number;
    release: number[];
    pre?: number[];
    post?: number;
    dev?: number;
    local?: string[];
} | undefined;
/**
 * Compare two parsed PEP 440 versions.
 *
 * @param {Object} left Version from {@link parsePep440Version}
 * @param {Object} right Version from {@link parsePep440Version}
 * @returns {number} -1, 0 or 1
 */
export declare function comparePep440Versions(left: Object, right: Object): number;
/**
 * Whether a version satisfies a constraint: clauses joined by commas, with
 * alternatives separated by `||` as poetry writes them.
 *
 * @param {string} version Version
 * @param {string} constraint Constraint. An empty one admits every version
 * @returns {boolean|undefined} undefined when the version, or a clause the
 *   answer depends on, cannot be read
 */
export declare function satisfiesPep440Constraint(version: string, constraint: string): boolean | undefined;
//# sourceMappingURL=pep440.d.ts.map