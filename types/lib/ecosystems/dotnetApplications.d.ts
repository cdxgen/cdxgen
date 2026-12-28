/**
 * Self-hosted .NET applications in an extracted image or root filesystem.
 *
 * Advisories name such an application by its GitHub repository. Its main
 * assembly rarely names that repository, so the known applications are listed
 * here. The version comes from dosai: the `<app>.deps.json` beside the
 * assembly often holds the default 1.0.0 instead (jellyfin/1.0.0 in Jellyfin
 * 10.11.6).
 *
 * The scanned tree is untrusted. Assemblies are never run, and each must be a
 * file that resolves inside the root of the scan.
 */
import "../core/directoryOrder.js";
export declare const DOTNET_APP_VERSION_SOURCE_PROPERTY = "cdx:dotnet:appVersionSource";
/**
 * The applications cdxgen knows. `assembly` is the name of the main assembly,
 * and `versionParts` how many parts of its four-part file version the releases
 * of the application use.
 *
 * Kavita is left out, because its assembly holds 1.0.0.0 instead of the version
 * of the release.
 */
export declare const DOTNET_APPLICATIONS: {
    assembly: string;
    repository: string;
    versionParts: number;
}[];
export type DotnetApplication = {
    /**
     *   Table entry
     */
    app: {
        assembly: string;
        repository: string;
        versionParts: number;
    };
    /**
     * Absolute path of the main assembly
     */
    assemblyPath: string;
    /**
     * Path of the main assembly in the image, starting
     * with a slash
     */
    location: string;
};
/**
 * @typedef {Object} DotnetApplication
 * @property {{assembly: string, repository: string, versionParts: number}} app
 *   Table entry
 * @property {string} assemblyPath Absolute path of the main assembly
 * @property {string} location Path of the main assembly in the image, starting
 *   with a slash
 */
/**
 * Find the known applications of a root filesystem. The .NET host needs an
 * `<app>.runtimeconfig.json` beside the main assembly, which tells an
 * application from a library of the same name.
 *
 * @param {string} rootDir Extracted root filesystem
 * @param {string[]} [ownedPaths] Root-relative paths a package database owns
 * @returns {DotnetApplication[]} Applications, in path order
 */
export declare function findDotnetApplications(rootDir: string, ownedPaths?: string[]): DotnetApplication[];
/**
 * Turn the file version of a main assembly into the version of the application.
 *
 * @param {Object} app Table entry
 * @param {unknown} fileVersion Four-part file version, as dosai reports it
 * @returns {string|undefined} Version, or undefined when the file has none
 */
export declare function dotnetApplicationVersion(app: Object, fileVersion: unknown): string | undefined;
/**
 * Build the component of an application.
 *
 * @param {DotnetApplication} application Application found in the image
 * @param {unknown} fileVersion File version of its main assembly
 * @returns {Object|undefined} Component, or undefined without a version
 */
export declare function createDotnetApplicationComponent(application: DotnetApplication, fileVersion: unknown): Object | undefined;
/**
 * The NuGet packages and runtimes an application ships, which are those a
 * deps.json in its own directory lists.
 *
 * @param {DotnetApplication} application Application found in the image
 * @param {Object[]} components Components of `collectDotnetAppPackages()`
 * @returns {string[]} Sorted bom-refs
 */
export declare function dotnetApplicationDependencies(application: DotnetApplication, components: Object[]): string[];
//# sourceMappingURL=dotnetApplications.d.ts.map