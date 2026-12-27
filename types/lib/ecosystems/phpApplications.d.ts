/**
 * Self-hosted PHP applications, identified by the file each one keeps its own
 * version in.
 *
 * The scanned tree is untrusted. Version files are read as text and never run,
 * only regular files of a bounded size are read, and each must resolve inside
 * the root of the scan.
 *
 * A detected application is a `DetectedApplication`. `detectPhpApplications()`
 * returns a list of them, and `applyPhpApplications()` writes such a list into
 * a BOM.
 */
export type DetectedApplication = {
    /**
     * Absolute directory of the application
     */
    directory: string;
    /**
     * Short name, such as `nextcloud`
     */
    name: string;
    /**
     * Version of the application
     */
    version?: string;
    /**
     * File the version was read from, relative
     * to the root of the scan, with forward slashes
     */
    versionSource?: string;
    /**
     * CycloneDX component type
     */
    type?: string;
    /**
     * Purl of the application
     */
    purl?: string;
    /**
     * Names under
     * which a manifest in `directory` names this application
     */
    manifestNames?: {
        npm?: string[];
        composer?: string[];
    };
    /**
     * Component that stands for the application
     */
    component?: Object;
    /**
     * Other components that come with it. An
     * entry may carry `sameAs`, a list of purls, and `sameAsDirectories`: when
     * the BOM already lists one of those purls, read from a file in one of those
     * directories, that component takes the evidence and the entry is not added
     */
    components?: Object[];
    /**
     * Subject of the BOM when no manifest names
     * the scanned project
     */
    rootComponent?: Object;
};
/**
 * The applications cdxgen knows. `pattern` captures the version in its last
 * group. A list of patterns holds the ways releases have declared it, in order
 * of preference: the first pattern that matches any line decides, even when the
 * value it finds is not a version. An application without a pattern keeps the
 * whole file as its version.
 * `headBytes` reads only the start of a version file.
 * `marker` is a second line the version file must hold, and `composerName` the
 * name the composer.json of the application must declare.
 */
export declare const PHP_APPLICATIONS: ({
    name: string;
    versionFile: string;
    pattern: RegExp[];
    repository: string[];
    manifestNames: {
        composer: string[];
        npm: string[];
    };
    headBytes?: undefined;
    composerName?: undefined;
    marker?: undefined;
} | {
    name: string;
    versionFile: string;
    pattern: RegExp;
    marker: RegExp;
    repository: string[];
    manifestNames: {
        npm: string[];
        composer?: undefined;
    };
    headBytes?: undefined;
    composerName?: undefined;
} | {
    name: string;
    versionFile: string;
    pattern: RegExp;
    marker: RegExp;
    repository: string[];
    manifestNames: {
        composer: string[];
        npm?: undefined;
    };
    headBytes?: undefined;
    composerName?: undefined;
} | {
    name: string;
    versionFile: string;
    pattern: RegExp;
    marker: RegExp;
    repository: string[];
    manifestNames: {
        composer: string[];
        npm: string[];
    };
    headBytes?: undefined;
    composerName?: undefined;
} | {
    name: string;
    versionFile: string;
    pattern: RegExp;
    repository: string[];
    manifestNames: {
        npm?: undefined;
        composer: string[];
    };
    headBytes?: undefined;
    composerName?: undefined;
    marker?: undefined;
} | {
    name: string;
    versionFile: string;
    headBytes: number;
    pattern: RegExp;
    repository: string[];
    manifestNames: {
        npm?: undefined;
        composer: string[];
    };
    composerName?: undefined;
    marker?: undefined;
} | {
    headBytes?: undefined;
    name: string;
    versionFile: string;
    composerName: string;
    repository: string[];
    manifestNames: {
        npm?: undefined;
        composer: string[];
    };
    pattern?: undefined;
    marker?: undefined;
} | {
    headBytes?: undefined;
    composerName?: undefined;
    name: string;
    versionFile: string;
    pattern: RegExp[];
    marker: RegExp;
    repository: string[];
    manifestNames: {
        npm?: undefined;
        composer: string[];
    };
})[];
/**
 * Find the self-hosted PHP applications of a scanned path.
 *
 * @param {string} scanPath Scanned path
 * @param {Object} [options] CLI options
 * @returns {DetectedApplication[]} Detected applications
 */
export declare function detectPhpApplications(scanPath: string, options?: Object): DetectedApplication[];
/**
 * The subject a BOM takes from an application when no manifest names the
 * scanned project. `--project-name`, `--project-group` and
 * `--project-version` are kept.
 *
 * @param {DetectedApplication[]} applications Applications of the scan root
 * @param {Object} options CLI options
 * @param {string} scanPath Scanned path
 * @returns {Object|undefined} Component
 */
export declare function applicationRootComponent(applications: DetectedApplication[], options: Object, scanPath: string): Object | undefined;
/**
 * Give the component a composer.json names the version of the application that
 * lives beside it, when the manifest has none.
 *
 * @param {Object} moduleParent Component built from the manifest
 * @param {string} directory Directory of the manifest
 * @param {DetectedApplication[]} applications Detected applications
 * @returns {void}
 */
export declare function applyModuleVersion(moduleParent: Object, directory: string, applications: DetectedApplication[]): void;
/**
 * Write detected applications into a BOM.
 *
 * The versions of the manifests of each application are corrected. With
 * `addComponents`, the component of each application and the components that
 * come with it are added, one for each bom-ref with the evidence of every
 * place it was found in, and the subject depends on each of them.
 *
 * @param {DetectedApplication[]} applications Detected applications
 * @param {Object} bom `components`, `parentComponent` and `dependencies`;
 *   the components are changed in place
 * @param {Object} options CLI options
 * @param {Object} context How to apply
 * @param {string} context.scanPath Scanned path
 * @param {boolean} [context.addComponents] Add the application components
 * @returns {{components: Object[], dependencies: Object[]}} The new lists
 */
export declare function applyPhpApplications(applications: DetectedApplication[], bom: Object, options: Object, { scanPath, addComponents }: {
    scanPath: string;
    addComponents?: boolean;
}): {
    components: Object[];
    dependencies: Object[];
};
//# sourceMappingURL=phpApplications.d.ts.map