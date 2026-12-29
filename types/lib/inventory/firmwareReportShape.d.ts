/**
 * Structural validation of a `romi/1` report. The rules are those of
 * thirdparty/romi/schemas/romi-1.schema.json in cdxgen-plugins-bin, together
 * with the shape of the tree, which a JSON schema cannot express.
 */
export declare const ROMI_SCHEMA = "romi/1";
/**
 * Check a parsed report against the `romi/1` schema. Nothing of the report's
 * own text is quoted in the answer.
 *
 * @param {*} value Parsed report
 * @returns {string|undefined} What is wrong with the report, or undefined when
 *   it is valid
 */
export declare function romiReportProblem(value: any): string | undefined;
//# sourceMappingURL=firmwareReportShape.d.ts.map