import "../core/directoryOrder.js";
/** The most files named perl that one scan looks at. */
export declare const MAX_PERL_PROBES = 64;
/**
 * Whether a file has a name that Perl installs its interpreter with.
 *
 * @param {string} filePath Path, with either separator
 * @returns {boolean} true for `perl`, `perl5.44.0` and `perl.exe`
 */
export declare function isPerlBinaryName(filePath: string): boolean;
/**
 * Read the version of an installed Perl from the library directory that belongs
 * to its executable: `lib/perl5/<version>` below the same prefix, or
 * `lib/<version>` when the prefix itself is named after Perl.
 *
 * With several releases below one prefix, only an executable that is named
 * after its release, such as `perl5.44.0`, tells which is its own.
 *
 * @param {string} perlPath Absolute path of the executable
 * @param {string} [rootDir] Root filesystem the files must be in
 * @returns {{version: string, source: string}|undefined}
 */
export declare function readPerlBuildVersion(perlPath: string, rootDir?: string): {
    version: string;
    source: string;
} | undefined;
/**
 * Tag the file component of a Perl with its version and link it to the runtime
 * component of that version, which is created on first use.
 *
 * @param {{runtimeComponents: Object[], dependencies: Object[]}} inventory
 *   Runtimes found so far, changed in place
 * @param {Object} component File component, with a `properties` array
 * @param {{version: string, source: string}} build Result of readPerlBuildVersion()
 * @returns {void}
 */
export declare function attachPerlBuild(inventory: {
    runtimeComponents: Object[];
    dependencies: Object[];
}, component: Object, { version, source }: {
    version: string;
    source: string;
}): void;
//# sourceMappingURL=perlBuildInfo.d.ts.map