/**
 * What the debug path and the release name of an EDK II module say about its
 * origin: the upstream tag, the package URL, the CPE and the build target.
 */
/**
 * Find the upstream tag for the way an image or a distribution writes an EDK II
 * release, such as `edk2-2024.02`, `edk2-stable202402` or
 * `edk2-edk2-stable202402`.
 *
 * @param {string|undefined} release Release as the image states it
 * @returns {{tag: string, version: string}|undefined} Upstream tag and the
 *   number alone, or undefined when the release has no known tag
 */
export declare function edk2UpstreamRelease(release: string | undefined): {
    tag: string;
    version: string;
} | undefined;
/**
 * The package URL and CPE of an EDK II module, which it has only when both its
 * release and its package are known upstream.
 *
 * @param {{name: string, packageName?: string, release?: string}} module
 *   Name, package and release of the module
 * @returns {{purl?: string, cpe?: string}} Identifiers, empty when unknown
 */
export declare function edk2ModuleIdentifiers({ name, packageName, release }: {
    name: string;
    packageName?: string;
    release?: string;
}): {
    purl?: string;
    cpe?: string;
};
/**
 * Read a debug path. EDK II writes
 * `<tree>/Build/<platform>/<target>_<toolchain>/<arch>/<package>/...`. The
 * directories before `Build` belong to the machine that built the image and
 * can name its user, so they are left out.
 *
 * @param {string|undefined} debugPath Path of the debug file
 * @returns {{path?: string, packagePath?: string, buildTarget?: string,
 *   release?: string}} The path without the build machine's directories, the
 *   path from the package on, the build target and the release that a
 *   directory of the path names
 */
export declare function readDebugPath(debugPath: string | undefined): {
    path?: string;
    packagePath?: string;
    buildTarget?: string;
    release?: string;
};
/**
 * Write a dependency expression the way it is read. The image stores it in
 * postfix order, so `PUSH A, PUSH B, AND, END` becomes `A AND B`.
 *
 * @param {string[]|undefined} operations Operations as romi lists them
 * @returns {string} The expression. Operations that do not form one are
 *   returned in their stored order.
 */
export declare function readableDepex(operations: string[] | undefined): string;
//# sourceMappingURL=firmwareEdk2.d.ts.map