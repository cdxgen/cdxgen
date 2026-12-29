/**
 * Maps a `romi/1` report to the components of a firmware BOM. The model is
 * described in docs/FIRMWARE.md.
 */
/**
 * Record on a component that something was not read, or contradicts itself.
 *
 * @param {Object} component CycloneDX component
 * @param {string} code Short code, such as `truncated`
 * @param {string} message What happened
 * @returns {void}
 */
export declare function addFirmwareDiagnostic(component: Object, code: string, message: string): void;
/**
 * Record on an image that a part of it was not read.
 *
 * @param {Object} image Component of the image
 * @returns {void}
 */
export declare function markFirmwareIncomplete(image: Object): void;
/**
 * Create the component of an image from what is known without opening it.
 *
 * @param {{name: string, sha256: string, size?: number, format?: string}} facts
 *   Facts of the file
 * @returns {Object} CycloneDX component of type `firmware`
 */
export declare function createFirmwareImage({ name, sha256, size, format }: {
    name: string;
    sha256: string;
    size?: number;
    format?: string;
}): Object;
/**
 * Map a valid `romi/1` report to components. Components are nested in the ones
 * that contain them, and those that lie directly in the image are returned
 * beside it.
 *
 * @param {Object} report Report that passed `romiReportProblem()`
 * @param {{name?: string}} [options] `name` replaces the name of the image
 * @returns {{image: Object, components: Object[], dependencies: Object[],
 *   byPath: Map<string, Object>}} `byPath` gives the component of each node of
 *   the report, or the nearest one around a node that has none
 */
export declare function firmwareComponentsFromReport(report: Object, options?: {
    name?: string;
}): {
    image: Object;
    components: Object[];
    dependencies: Object[];
    byPath: Map<string, Object>;
};
//# sourceMappingURL=firmwareReport.d.ts.map