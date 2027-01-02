import "../core/directoryOrder.js";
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
//# sourceMappingURL=perlBuildInfo.d.ts.map