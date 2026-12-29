/**
 * Parse the one value a Blood data file holds.
 *
 * A constructor or enum variant becomes `{ tag, fields }`, where `fields` is a
 * Map and `tag` is the last segment of its name (`Git` for `DepSource.Git`).
 * Strings, booleans, whole numbers and lists become their JavaScript values.
 *
 * @param {string} text Content of the file
 * @returns {{ value: any, doc: string[] }} The value and the lines of the
 *   `///` comment above it
 * @throws {Error} When the text is not Blood data
 */
export declare function parseBloodData(text: string): {
    value: any;
    doc: string[];
};
/**
 * Parse the content of a `package.blood` file.
 *
 * `caps` and `testCaps` are undefined when the manifest leaves them out: such
 * a package has no declared ceiling, while `caps: []` allows nothing.
 *
 * @param {string} text Content of the file
 * @returns {object} The manifest
 * @throws {Error} When the text is not a `Package` with a valid name
 */
export declare function parseBloodPackage(text: string): object;
/**
 * Parse the content of a `workspace.blood` file.
 *
 * @param {string} text Content of the file
 * @returns {{ members: string[], toolchain?: string, description?: string, grants: object[] }}
 * The workspace
 * @throws {Error} When the text is not a `Workspace`
 */
export declare function parseBloodWorkspace(text: string): {
    members: string[];
    toolchain?: string;
    description?: string;
    grants: object[];
};
/**
 * Parse the content of a Blood `package.lock` file.
 *
 * @param {string} text Content of the file
 * @returns {object[]} The locked dependencies
 * @throws {Error} When the text is not a `Lock`
 */
export declare function parseBloodLock(text: string): object[];
/**
 * Whether a workspace's `members` list covers a directory: by its own path,
 * by `*` or `<dir>/*` for direct children, or by `**` or `<dir>/**` for every
 * descendant. Wildcards do not match hidden directories.
 *
 * @param {string[]} members Entries of `Workspace.members`
 * @param {string} dir Directory relative to the workspace, with `/` separators
 * @returns {boolean} true when the directory is a member
 */
export declare function isBloodWorkspaceMember(members: string[], dir: string): boolean;
/**
 * Read the Blood projects of a directory into components and a dependency
 * graph.
 *
 * The package or workspace in the scanned directory itself is the parent
 * component. Every other package is one of its sub-components, since it is
 * part of what is scanned rather than something fetched for it.
 *
 * @param {string[]} packageFiles Paths of the `package.blood` files
 * @param {string[]} workspaceFiles Paths of the `workspace.blood` files
 * @param {string} scanRoot Directory being scanned
 * @param {boolean} [rootOnly] Leave out projects below the scanned directory
 * @returns {{ pkgList: object[], dependencies: object[], parentComponent: object, formulationList: object[] }}
 * Fetched components, the dependency graph, the parent component, which is
 * empty when no manifest could be read, and the native build settings for the
 * formulation section
 */
export declare function resolveBloodProjects(packageFiles: string[], workspaceFiles: string[], scanRoot: string, rootOnly?: boolean): {
    pkgList: object[];
    dependencies: object[];
    parentComponent: object;
    formulationList: object[];
};
//# sourceMappingURL=parsers-blood.d.ts.map