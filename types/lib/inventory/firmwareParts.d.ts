/**
 * Decides which parts of a romi report are components of a firmware BOM, and
 * what kind of component each one is. Parts that are not components are
 * described on the component around them.
 */
/**
 * CPE of a Linux kernel or of U-Boot. The build suffix of a vendor, as in
 * `6.8.0-31-generic`, is left out, since no vulnerability record knows it.
 *
 * @param {"kernel"|"u-boot"} product What was found
 * @param {string|undefined} release Release the image states
 * @returns {string|undefined} CPE, or undefined without a usable version
 */
export declare function firmwareSoftwareCpe(product: "kernel" | "u-boot", release: string | undefined): string | undefined;
/**
 * Describe the component that a node becomes.
 *
 * @param {Object} node Node of the report
 * @param {Object} index Index of the report
 * @param {boolean} holdsParts Whether a node below this one is a component
 * @returns {{kind: string, type: string, name: string, version?: string,
 *   supplier?: string, cpe?: string, identity?: Object}|undefined} The
 *   component, or undefined when the node is described on the one around it
 */
export declare function describeFirmwarePart(node: Object, index: Object, holdsParts: boolean): {
    kind: string;
    type: string;
    name: string;
    version?: string;
    supplier?: string;
    cpe?: string;
    identity?: Object;
} | undefined;
/**
 * Whether what lies below a component is part of it and has no component of
 * its own.
 *
 * @param {Object} node Node that is a component
 * @returns {(below: Object) => boolean} Whether a node below it can be one
 */
export declare function allowsPartsBelow(node: Object): (below: Object) => boolean;
//# sourceMappingURL=firmwareParts.d.ts.map