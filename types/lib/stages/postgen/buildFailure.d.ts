/**
 * Record a package-manager invocation whose output the BOM cannot be trusted
 * on, as annotations on the finished document.
 *
 * The case at hand is a gradle build that failed outright: cdxgen still
 * writes the BOM with whatever it collected, which a CI pipeline reads as a
 * complete result. The annotation says otherwise, the same way the opt-in
 * introspection verdict does for the runs that ask for it. A document at a
 * spec version that predates annotations carries a metadata property instead.
 *
 * @param {Object} bomJson The finished CycloneDX BOM
 * @param {Object} options CLI options
 * @returns {Object} The same BOM, annotated when a build failure was recorded
 */
export declare function applyBuildFailureAnnotation(bomJson: Object, options: Object): Object;
//# sourceMappingURL=buildFailure.d.ts.map