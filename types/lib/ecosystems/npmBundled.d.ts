import "../core/directoryOrder.js";
/**
 * Find the files of installed npm packages that can hold a list of components.
 *
 * Every package directory is visited once, by its real path. The links that a
 * package manager makes inside node_modules are followed as long as they stay
 * inside the scanned directory. Links inside a package are not followed.
 *
 * @param {string} scanRoot Directory being scanned
 * @param {string[]} projectDirs Directories whose node_modules are searched
 * @param {{left: number}} [directoryBudget] How many directories may be read.
 *   The search ends when they are used up
 * @returns {{dir: string, enclosing: Object|undefined, files: {path: string, kind: string}[]}[]}
 *   the packages with such files. `enclosing` is the package whose own
 *   node_modules holds this one.
 */
export declare function findBundledFiles(scanRoot: string, projectDirs: string[], directoryBudget?: {
    left: number;
}): {
    dir: string;
    enclosing: Object | undefined;
    files: {
        path: string;
        kind: string;
    }[];
}[];
/**
 * Split a file name such as `org.msgpack.msgpack-core-0.9.10.jar`, which
 * sbt-native-packager and similar tools write, into Maven coordinates.
 *
 * Where the group ends is not marked in the name. The manifest usually tells:
 * it states the group, or the name of the bundle. When it does not, the last
 * part is taken for the name.
 *
 * @param {string} jarName File name
 * @param {Object} manifest Parsed manifest
 * @returns {{group: string, name: string, version: string, fromFileName: boolean}|undefined}
 *   undefined when the file name does not start with a dotted group
 */
export declare function coordinatesFromJarName(jarName: string, manifest: Object): {
    group: string;
    name: string;
    version: string;
    fromFileName: boolean;
} | undefined;
/**
 * Collect the third-party components that the installed npm packages of a scan
 * carry inside them.
 *
 * @param {string} scanPath Directory being scanned
 * @param {Object} context What is known about the scan
 * @param {string[]} context.projectDirs Directories that may have a node_modules
 * @param {Object[]} context.components Components of the BOM. One that an npm
 *   package also carries gains the `cdx:npm:bundledIn` property in place
 * @param {(file: string) => Object|undefined} [context.readProgram] Returns
 *   the BOM blint writes for a program, or undefined when it writes none.
 *   Without it no program is read
 * @param {Object} [context.options] CLI options, for `exclude`
 * @param {{directories?: number, bytes?: number, nestedJarBytes?: number}} [context.limits] Bounds on
 *   the work of the whole collection
 * @returns {Promise<{components: Object[], dependencies: Object[], stoppedBy: string|undefined}>}
 *   package list entries to add, the edges from the npm packages to them, and
 *   the bound that ended the collection early, if one did
 */
export declare function collectBundledComponents(scanPath: string, { projectDirs, components, readProgram, options, limits }: {
    projectDirs: string[];
    components: Object[];
    readProgram?: (file: string) => Object | undefined;
    options?: Object;
    limits?: {
        directories?: number;
        bytes?: number;
        nestedJarBytes?: number;
    };
}): Promise<{
    components: Object[];
    dependencies: Object[];
    stoppedBy: string | undefined;
}>;
//# sourceMappingURL=npmBundled.d.ts.map