/**
 * The areas of a machine that the osquery packs read, progress for each query,
 * and the counts by area of a finished OBOM.
 */
/**
 * The area a query pack category belongs to.
 *
 * @param {string} category Category name, such as `deb_packages`
 * @returns {{id: string, name: string}} Area
 */
export declare function areaOfCategory(category: string): {
    id: string;
    name: string;
};
/**
 * The name a reader knows a query by: its category in the pack.
 *
 * @param {string} query SQL
 * @returns {string} Category name, or `custom query`
 */
export declare function osQueryName(query: string): string;
/**
 * Report one query of the pack as a step of its area. A query that is not part
 * of the pack, such as a probe for a language runtime, is not reported.
 *
 * @param {string} query SQL about to run
 * @returns {((outcome: "ok"|"empty"|"failed", rows: number) => void)|undefined}
 *   Called once when the query has answered
 */
export declare function startOsQueryStep(query: string): ((outcome: "ok" | "empty" | "failed", rows: number) => void) | undefined;
/**
 * Count the components of an OBOM by area, and say what could not be read.
 *
 * @param {Object} bomJson CycloneDX document
 * @returns {{areas: {id: string, name: string, components: number}[], total: number, gaps: string[]}}
 *   Areas with at least one component, largest first; the number of components;
 *   and sentences about what needs more rights
 */
export declare function summarizeOsInventory(bomJson: Object): {
    areas: {
        id: string;
        name: string;
        components: number;
    }[];
    total: number;
    gaps: string[];
};
//# sourceMappingURL=osqueryAreas.d.ts.map