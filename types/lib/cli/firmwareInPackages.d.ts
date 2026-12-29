/**
 * Finds the firmware images that the packages of an operating system install,
 * such as the UEFI builds of OVMF that a hypervisor starts its guests with.
 */
import "../core/directoryOrder.js";
/**
 * Describe the firmware images that packages installed, and nest each one in
 * the component of its package. An image without a known package is added
 * beside the packages.
 *
 * @param {Object[]} components Components of the operating system, changed in
 *   place
 * @param {{rootDir?: string, ownerByPath?: Map<string, string>,
 *   executeOsQuery?: Function}} system Root directory of the system, the
 *   bom-ref of the package that owns each path relative to it when that is
 *   known, and a function to ask the packages of this host
 * @param {Object} options CLI options
 * @returns {Promise<{count: number, dependencies: Object[], tools: Object[]}>}
 *   Number of images, and the dependencies and tools of their components
 */
export declare function nestPackagedFirmware(components: Object[], system: {
    rootDir?: string;
    ownerByPath?: Map<string, string>;
    executeOsQuery?: Function;
}, options: Object): Promise<{
    count: number;
    dependencies: Object[];
    tools: Object[];
}>;
//# sourceMappingURL=firmwareInPackages.d.ts.map