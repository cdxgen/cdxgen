/**
 * Read the name, the version, the description and the needed applications out
 * of the text of an `.app` file.
 *
 * @param {string} text Text of the file
 * @returns {{name: string, version: string, description: string|undefined,
 *   applications: string[]}|undefined} The application, or undefined when the
 *   text is none, or gives no name or no usable version
 */
export declare function parseErlangApp(text: string): {
    name: string;
    version: string;
    description: string | undefined;
    applications: string[];
} | undefined;
/**
 * List the Erlang applications installed in a root filesystem, and the
 * Erlang/OTP that brought some of them.
 *
 * An application is `pkg:otp/<name>@<version>`, the purl type for applications
 * known by their resource file, or `pkg:hex` when the metadata of the Hex
 * package is beside it. The applications of Erlang/OTP are listed like the
 * others: each has its own version, and advisories name them one by one. The
 * runtime depends on those in its own library directory.
 *
 * @param {string} rootDir Root filesystem
 * @param {string[]} [files] listRootfsFiles() of it
 * @returns {Promise<{components: Object[], dependencies: Object[]}>} Components,
 *   and a dependency entry for each
 */
export declare function collectErlangApplications(rootDir: string, files?: string[]): Promise<{
    components: Object[];
    dependencies: Object[];
}>;
//# sourceMappingURL=erlangApplications.d.ts.map