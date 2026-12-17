/**
 * Helpers shared by the harness registry readers: bounded reads, the bom-ref
 * and child-component shapes of a plugin's contents, and the hook manifest
 * reading that keeps command strings out of the BOM.
 */
export declare const MAX_REGISTRY_JSON_BYTES: number;
/**
 * Read a text file of bounded size, or undefined.
 *
 * @param {string} filePath Absolute path
 * @param {number} [maxBytes] Size limit
 * @returns {string|undefined} File text
 */
export declare function readBoundedText(filePath: string, maxBytes?: number): string | undefined;
export declare const MAX_LISTED_ENTRIES = 4096;
/**
 * List the entries of a directory, or an empty list when it is missing or
 * unreadable. The listing is capped at MAX_LISTED_ENTRIES and leaves out
 * symbolic links, so a plugin folder cannot point a walk at another place.
 *
 * @param {string} dirPath Directory to list
 * @param {Object} [listOptions] Listing options
 * @param {boolean} [listOptions.dirsOnly] Keep directories only
 * @returns {string[]} Entry names, sorted
 */
export declare function listNames(dirPath: string, listOptions?: {
    dirsOnly?: boolean;
}): string[];
/**
 * A folder under one of the Windows machine-wide roots, resolved from the
 * environment like Codex's %ProgramData% location rather than a hard-coded
 * drive.
 *
 * @param {"ProgramData"|"ProgramFiles"} variable Root variable
 * @param {...string} segments Path under the root
 * @returns {string} The folder
 */
export declare function windowsMachineDir(variable: "ProgramData" | "ProgramFiles", ...segments: string[]): string;
/**
 * A short, stable tag of an install location and scope, for bom-refs: two
 * installs of one plugin (two scopes, two versions, two projects) get
 * different refs.
 *
 * @param {...string} parts Values that tell the installs apart
 * @returns {string} Eight hex characters
 */
export declare function installTag(...parts: string[]): string;
/**
 * Whether a path lies strictly inside a directory, after symbolic links are
 * resolved. A record that names a location outside the harness's own folders
 * is not trusted.
 *
 * @param {string} candidate Path to check
 * @param {string} rootDir Directory it must lie inside
 * @returns {boolean} True when the path is inside the directory
 */
export declare function isPathInside(candidate: string, rootDir: string): boolean;
/**
 * Remove the origin vocabulary from a property list.
 *
 * @param {Object[]} properties Property list
 * @returns {Object[]} The properties that are not origin vocabulary
 */
export declare function withoutOriginProperties(properties: Object[]): Object[];
/**
 * Read a JSON object file of bounded size. The reader of the shared
 * classifier does the work, so every harness reader applies one limit.
 *
 * @param {string} filePath Path to read
 * @param {number} [maxBytes] Size limit
 * @returns {Object|undefined} Parsed object
 */
export declare function readJsonObject(filePath: string, maxBytes?: number): Object | undefined;
/**
 * Read the listing of a marketplace directory from the first of the given
 * relative locations that parses.
 *
 * @param {string} marketplacePath Marketplace directory
 * @param {string} name Marketplace name, for the log line
 * @param {string[][]} listingLocations Path segments of the candidate
 *   listing files, tried in order
 * @returns {{ name: string, listingPath: string|undefined, listing: Object|undefined }}
 *   The marketplace record
 */
export declare function readMarketplaceListing(marketplacePath: string, name: string, listingLocations: string[][]): {
    name: string;
    listingPath: string | undefined;
    listing: Object | undefined;
};
/**
 * Split an npm name into the scope namespace and the plain name, as cdx-purl
 * expects them: "@scope/pkg" becomes ["@scope", "pkg"].
 *
 * @param {string} name npm package name
 * @returns {[string|undefined, string]} Namespace and name
 */
export declare function splitNpmName(name: string): [string | undefined, string];
/**
 * The npm purl of a package.
 *
 * @param {string} name npm package name
 * @param {string} [version] Package version
 * @returns {string|undefined} The purl, or undefined when the name cannot
 *   form one
 */
export declare function npmPurl(name: string, version?: string): string | undefined;
/**
 * Whether a reduced marketplace source (`github:owner/repo` or
 * `git:github.com/owner/repo`) names a repository of the given GitHub
 * organisation.
 *
 * @param {string|undefined} reducedSource Source from
 *   reduceMarketplaceSource()
 * @param {string} org GitHub organisation name
 * @returns {boolean} True when the source is under the organisation
 */
export declare function isGithubOrgSource(reducedSource: string | undefined, org: string): boolean;
/**
 * A purl for a git-sourced plugin entry that pins a 40-hex commit. Other
 * sources have no pinned coordinate and get no purl.
 *
 * @param {Object} source Entry source object
 * @returns {string|undefined} The purl, or undefined
 */
export declare function purlForGitSource(source: Object): string | undefined;
/**
 * A purl for a plugin whose marketplace entry names an npm package, or pins
 * a 40-hex commit of a GitHub repository.
 *
 * @param {Object} source Entry source object
 * @param {string} [version] Version to use for an npm source that names none
 * @returns {string|undefined} The purl, or undefined
 */
export declare function purlForSource(source: Object, version?: string): string | undefined;
/**
 * A declared identity from a manifest: a plain string name, cut and passed
 * through the BOM sanitizer. An object, an array or an empty string gives
 * undefined, so a malformed manifest never reaches a component as a
 * non-string name.
 *
 * @param {unknown} value A declared name
 * @returns {string|undefined} The name, or undefined
 */
export declare function declaredName(value: unknown): string | undefined;
/**
 * The name of an `author` field, which a manifest writes as a string or as
 * an object with a `name`.
 *
 * @param {unknown} author The author value
 * @returns {string|undefined} The declared name, or undefined
 */
export declare function declaredAuthorName(author: unknown): string | undefined;
/**
 * Put a publisher's declared identity on a component. The `supplier` and
 * `authors` fields carry it only for a vendor marketplace whose origin
 * rests on more than a path convention, such as a registry record that
 * names the vendor's own source; for every other origin the name a manifest declares is not evidence of who
 * published the plugin, so it goes into `cdx:agent:publisherDeclared`
 * instead and no supplier is set.
 *
 * @param {Object} component Component, modified in place
 * @param {Object} record The origin record of the component
 * @param {Object} declared Declared identity
 * @param {string} [declared.ownerName] Marketplace owner name
 * @param {string} [declared.authorName] Plugin or extension author name
 */
export declare function applyDeclaredIdentity(component: Object, record: Object, declared?: {
    ownerName?: string;
    authorName?: string;
}): void;
/**
 * Read the MCP servers of one config file through the project scan's
 * parser, so the argument and credential redaction applies, and stamp each
 * service with the origin record of the artifact that ships it.
 *
 * @param {string} configPath Config or manifest file
 * @param {string} rootDir Root the file must stay inside
 * @param {Object} record Origin record of the shipping artifact
 * @param {Object} options Scan options
 * @param {string} [tag] Install tag appended to each service ref, so the
 *   same server shipped by two installs stays two services
 * @returns {{ services: Object[], refs: string[] }} The services and their
 *   bom-refs
 */
export declare function readMcpServices(configPath: string, rootDir: string, record: Object, options: Object, tag?: string): {
    services: Object[];
    refs: string[];
};
/**
 * A urn bom-ref with every part reduced to a safe token.
 *
 * @param {...string} parts Reference parts
 * @returns {string} The bom-ref
 */
export declare function urnRef(...parts: string[]): string;
/**
 * The `name` of a SKILL.md or agent markdown frontmatter.
 *
 * @param {string} raw File text
 * @returns {string|undefined} The name, or undefined
 */
export declare function frontmatterName(raw: string): string | undefined;
/**
 * The cdx:agent:* property list of an origin record.
 *
 * @param {Object} record Origin record
 * @returns {Object[]} Properties
 */
export declare function originPropertyList(record: Object): Object[];
/**
 * Summarize a hooks.json manifest into the properties a hook file component
 * carries: counts, allowlisted event names, plain tool-name matchers and
 * allowlisted hook types. The command strings are never read into a
 * property.
 *
 * @param {string} raw hooks.json text
 * @returns {Object[]} Property list without the origin properties
 */
export declare function hookSummaryProperties(raw: string): Object[];
/**
 * Read one installed plugin copy: the skills, agents, commands, hooks, MCP
 * servers and apps it ships, each as a child component of the plugin, and
 * the refs that hang them from it. MCP servers go through the same parser as
 * a project .mcp.json, so the argument and credential redaction of the
 * project scan applies.
 *
 * @param {string} installPath Installed copy of the plugin
 * @param {Object} record The plugin's origin record, carried onto every
 *   child
 * @param {Object} options Scan options, passed to the MCP parser
 * @param {Object} [shapes] What this harness's plugins can ship
 * @param {Object} [shapes.lspServers] LSP server map from the plugin
 *   manifest, counted without their commands
 * @param {boolean} [shapes.apps] Whether to read `.app.json` app manifests
 * @returns {{ components: Object[], services: Object[], contentRefs: string[] }}
 *   The plugin's children
 */
export declare function readPluginContents(installPath: string, record: Object, options: Object, shapes?: {
    lspServers?: Object;
    apps?: boolean;
}): {
    components: Object[];
    services: Object[];
    contentRefs: string[];
};
//# sourceMappingURL=agentHarnessUtils.d.ts.map