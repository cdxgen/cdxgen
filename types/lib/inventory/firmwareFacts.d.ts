/**
 * Facts about a whole firmware image that follow from the components in it.
 */
/**
 * Modules that make up the network stack of EDK II (NetworkPkg). Rule FWS-001
 * in data/rules/firmware-security.yaml reads the same names.
 */
export declare const NETWORK_STACK_MODULES: readonly string[];
/**
 * Whether a diagnostic says that a part of the image was not read.
 *
 * @param {string} diagnostic Value of `cdx:firmware:diagnostic`
 * @returns {boolean} false for a contradiction in data that was read
 */
export declare function isUnreadDiagnostic(diagnostic: string): boolean;
/**
 * The diagnostics of a component.
 *
 * @param {Object} component CycloneDX component
 * @returns {string[]} Every value of `cdx:firmware:diagnostic`
 */
export declare function firmwareDiagnostics(component: Object): string[];
/**
 * Record on an image whether it holds the UEFI network stack, as
 * `cdx:firmware:networkStack` with the value `present` or `absent`. An
 * `absent` can support a VEX statement `not_affected` with the justification
 * `vulnerable_code_not_present` for an advisory on those modules. It is
 * therefore only recorded when the image has UEFI modules, every part of it
 * was read, every executable is identified, and no part has a name that points to
 * networking. In all other cases no property is set, which means
 * that the question is open.
 *
 * @param {Object} image Component of the image, changed in place
 * @param {Object[]} components Components of the image, nested or flat
 * @returns {"present"|"absent"|undefined} The recorded value
 */
export declare function recordFirmwareNetworkStack(image: Object, components: Object[]): "present" | "absent" | undefined;
//# sourceMappingURL=firmwareFacts.d.ts.map