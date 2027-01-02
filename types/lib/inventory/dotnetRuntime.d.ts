import "../core/directoryOrder.js";
/**
 * Read the runtime pack a shared framework's deps.json was built from.
 *
 * @param {Object} depsJson parsed <framework>.deps.json
 * @param {string} framework framework directory name
 * @returns {{pack: string, version: string, rid: string}|undefined}
 */
export declare function runtimePackFromDepsJson(depsJson: Object, framework: string): {
    pack: string;
    version: string;
    rid: string;
} | undefined;
/**
 * The CPE NVD uses for a shared framework version, with the version and update
 * fields spelled the way the NVD CPE dictionary spells them.
 *
 * The product is `.net` from 5.0 on, `.net_core` before it, and `asp.net_core`
 * for ASP.NET Core. NVD names a .NET Core x.y.0 release and its pre-releases
 * with two version parts (`.net_core:3.1`, `.net_core:3.0:preview9`), and the
 * .NET 5.0 pre-releases the same way (`.net:5.0:rc1`); every other version
 * keeps three. A release candidate is `rc<N>`, and a preview is
 * `preview.<N>` for .NET 7, 8 and 10 and `preview<N>` otherwise. A release
 * keeps the `*` update, which is the only one NVD lists for some releases. A
 * pre-release of any other kind names no version NVD has, so it gets no CPE.
 *
 * @param {string} framework framework directory name
 * @param {string} version runtime version
 * @returns {string|undefined} CPE 2.3 string
 */
export declare function dotnetCpe(framework: string, version: string): string | undefined;
/**
 * Create the platform component for one installed shared framework.
 *
 * @param {string} framework framework directory name
 * @param {{pack: string, version: string, rid: string}} runtime runtime pack
 * @param {string} [location] root-relative path of the deps.json. A runtime
 *   found on the scanning host gets none, since host paths can name the user's
 *   home directory.
 * @returns {Object|undefined} component, or undefined when no purl can be built
 */
export declare function createDotnetRuntimeComponent(framework: string, runtime: {
    pack: string;
    version: string;
    rid: string;
}, location?: string): Object | undefined;
/**
 * Parse the output of `dotnet --list-runtimes`, one `<framework> <version>
 * [<directory>]` line per installed runtime. Warnings, update notices, blank
 * lines, unknown frameworks and versions of a shape no runtime pack names are
 * left out, and no more than MAX_FRAMEWORKS runtimes are kept.
 *
 * https://learn.microsoft.com/dotnet/core/install/how-to-detect-installed-versions
 *
 * @param {string} output output of `dotnet --list-runtimes`
 * @returns {{framework: string, version: string, frameworkDir: string}[]} one
 *   entry per installed runtime
 */
export declare function parseDotnetListRuntimes(output: string): {
    framework: string;
    version: string;
    frameworkDir: string;
}[];
/**
 * Create the platform component for one runtime the host install reports.
 *
 * The identity comes from the deps.json in the runtime's own directory, read
 * with the directory as the root so the read cannot leave it and a symlink is
 * not followed. Only an absolute directory is read, which is what the dotnet
 * host prints. A runtime whose deps.json is missing, unreadable or names
 * another version keeps its name, its version and its CPE, without a purl:
 * without the runtime identifier of the pack there is no correct nuget purl.
 *
 * @param {{framework: string, version: string, frameworkDir: string}} entry
 *   one entry of parseDotnetListRuntimes
 * @returns {Object} platform component
 */
export declare function createHostDotnetRuntimeComponent(entry: {
    framework: string;
    version: string;
    frameworkDir: string;
}): Object;
/**
 * Find the .NET shared frameworks installed under a root, and return one
 * platform component per runtime pack. Those an OS package installed are listed
 * too, since no distro names the runtime pack; the caller marks them with their
 * package (see markOsInstalledOccurrences).
 *
 * @param {string} rootDir extracted root file system
 * @returns {Object[]} platform components
 */
export declare function collectDotnetRuntimes(rootDir: string): Object[];
/**
 * The entry of `targets` that lists what an application runs with.
 *
 * @param {Object|undefined} depsJson parsed deps.json
 * @returns {Object|undefined} the target, or undefined when none is named
 */
export declare function runtimeTargetOf(depsJson: Object | undefined): Object | undefined;
/**
 * List the NuGet packages and the runtime packs one deps.json names.
 *
 * @param {Object} depsJson parsed deps.json
 * @param {string} file path of the deps.json, or of the file that holds it,
 *   relative to the scanned root
 * @param {Set<string>} [claimed] files other deps.json documents of the same
 *   directory already account for. A package that only names such files is
 *   left out, and the files of this document are added.
 * @param {(published: string) => boolean} [isShipped] whether a file of the
 *   application is there. A package without any such file is left out
 * @param {(published: string, fileVersion: string) => string|undefined} [findCopy]
 *   where another directory has a file with the same name and file version
 * @returns {Object[]} library and platform components
 */
export declare function componentsFromDepsJson(depsJson: Object, file: string, claimed?: Set<string>, isShipped?: (published: string) => boolean, findCopy?: (published: string, fileVersion: string) => string | undefined): Object[];
/**
 * List the NuGet packages and the runtime a published .NET application ships.
 *
 * `dotnet publish` writes <app>.deps.json beside the application. Its runtime
 * target lists the files each package contributes. A package without files was
 * replaced by the runtime and is not in the image, so it is left out, and so
 * is one whose files are not beside the deps.json. The .NET SDK keeps some of
 * them in another directory: a file with the name and the file version that the
 * deps.json states is proof of the package as well. A self-contained application
 * also names the runtime packs it carries.
 *
 * A directory can also hold the deps.json of class libraries, which name the
 * versions those were built against. The directory has one file of each name,
 * and it is the application's, so a library's deps.json only adds a package
 * whose files the application does not list.
 *
 * An application published as a single file keeps its deps.json inside the
 * executable, so every regular file large enough is checked for one, whatever
 * its name, its folder and its mode: an image can hold a program for another
 * system, or one that lost its mode when it was copied.
 *
 * @param {string} rootDir extracted root file system
 * @param {string[]} [ownedPaths] root-relative paths a package database owns.
 *   Executables among them are not searched for a bundle
 * @param {Object} [run] what else the caller needs
 * @param {(bundle: {file: string, files: import("./dotnetBundle.js").BundledFile[]}) => void} [run.onBundle]
 *   called with each single-file application, by its path relative to the root.
 *   The list of its files can be long and is not kept here
 * @param {{left: number}} [run.budget] bytes that may be read from executables,
 *   reduced by those that were
 * @param {string[]} [run.files] listRootfsFiles() of the root
 * @param {(ref: string, dependsOn: string[]) => void} [run.onDependencies]
 *   called with each package that needs others of its application
 * @returns {Object[]} library and platform components
 */
export declare function collectDotnetAppPackages(rootDir: string, ownedPaths?: string[], { onBundle, onDependencies, budget, files, }?: {
    onBundle?: (bundle: {
        file: string;
        files: import("./dotnetBundle.js").BundledFile[];
    }) => void;
    budget?: {
        left: number;
    };
    files?: string[];
    onDependencies?: (ref: string, dependsOn: string[]) => void;
}): Object[];
//# sourceMappingURL=dotnetRuntime.d.ts.map