/**
 * The command line options of the internal package policy, shared by every
 * entry point that accepts them.
 */
/**
 * yargs definitions, by option name. They have no `choices`, since yargs would
 * apply those to a project configuration's value too; the policy checks the
 * level itself.
 */
export declare const INTERNAL_PACKAGE_OPTIONS: Readonly<{
    "internal-package-prefix": {
        description: string;
        nargs: number;
        type: string;
    };
    "internal-package-prefix-file": {
        description: string;
        nargs: number;
        type: string;
    };
    "internal-registry": {
        description: string;
        nargs: number;
        type: string;
    };
    "internal-package-policy": {
        description: string;
        type: string;
    };
    "internal-package-detect": {
        type: string;
        default: boolean;
        description: string;
    };
    "internal-registry-only": {
        type: string;
        default: boolean;
        description: string;
    };
    "egress-report": {
        description: string;
        type: string;
    };
}>;
/**
 * The policy options of a run, with the operator's values kept apart from the
 * project's. yargs merges both into one value per option, so the operator's
 * are read from the command line here; the policy reads the CDXGEN_*
 * variables itself.
 *
 * @param {Object} input
 * @param {string[]} [input.argv] Command line arguments, without the program
 * @param {Object} [input.projectConfig] Sanitized project configuration
 * @returns {Object} Options for `createPackagePolicy`
 */
export declare function internalPackageOptions({ argv, projectConfig, }?: {
    argv?: string[];
    projectConfig?: Object;
}): Object;
//# sourceMappingURL=internalPackageOptions.d.ts.map