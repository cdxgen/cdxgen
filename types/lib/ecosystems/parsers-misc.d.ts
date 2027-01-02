import "../core/directoryOrder.js";
/**
 * Method to parse pubspec.lock files.
 *
 * @param pubLockData Contents of lock data
 * @param lockFile Filename for setting evidence
 *
 * @returns {Object}
 */
export declare function parsePubLockData(pubLockData: any, lockFile: any): Object;
/**
 * Parses a Dart pub package's pubspec.yaml content and returns a list containing
 * a single component object with name, description, version, homepage, and purl.
 *
 * @param {string} pubYamlData Raw YAML string contents of a pubspec.yaml file
 * @param {string} [pubYamlFile] File the contents were read from
 * @returns {Object[]} List containing a single Dart package component object
 */
export declare function parsePubYamlData(pubYamlData: string, pubYamlFile?: string): Object[];
/**
 * Parses Helm chart YAML data (Chart.yaml or repository index.yaml) and returns
 * a list of Helm chart component objects including the chart itself and any
 * declared dependencies or index entries.
 *
 * @param {string} helmData Raw YAML string contents of a Helm Chart.yaml or index.yaml file
 * @param {string} [helmFile] File the contents were read from. A YAML file
 *   other than a chart file can be a template, which is not valid YAML until it
 *   is rendered, so only a chart file is reported when it cannot be parsed.
 * @returns {Object[]} List of Helm chart component objects with name, version, and optional homepage/repository
 */
export declare function parseHelmYamlData(helmData: string, helmFile?: string): Object[];
/**
 * Recursively walks a parsed YAML/JSON object structure to find container image
 * references stored under common keys (image, repository, dockerImage, etc.) and
 * appends discovered image and service entries to pkgList while tracking seen
 * images in imgList to avoid duplicates.
 *
 * @param {Object|Array|string} keyValueObj The object, array, or string node to inspect
 * @param {Object[]} pkgList Accumulator array that receives {image} and {service} entries
 * @param {string[]} imgList Accumulator array of image name strings already seen
 * @param {WeakSet<Object>} [visited] Nodes that were already walked
 * @returns {string[]} The updated imgList
 */
export declare function recurseImageNameLookup(keyValueObj: Object | any[] | string, pkgList: Object[], imgList: string[], visited?: WeakSet<Object>): string[];
/**
 * Parses the contents of a Dockerfile or Containerfile and returns a list of
 * base image objects referenced by FROM instructions, substituting ARG default
 * values where possible and skipping multi-stage build alias references.
 * The entry for the final stage image also carries the dockerfile facts
 * collected from that stage: its effective USER, RUN security and mount
 * flags, and whether a RUN step granted setuid or setgid bits or file
 * capabilities. Each fact has a companion property with the 1-based line of
 * the instruction that established it. A final stage with no USER instruction
 * and no inheritable stage USER carries no finalUser property, and an
 * unresolved USER reference is reported as `unknown`.
 *
 * @param {string} fileContents Raw string contents of the Dockerfile/Containerfile
 * @returns {Object[]} Array of objects with an image property for each unique base image
 */
export declare function parseContainerFile(fileContents: string): Object[];
/**
 * Parses a Bitbucket Pipelines YAML file and extracts all Docker image references
 * used as build environments and pipe references (docker:// pipes are normalized).
 *
 * @param {string} fileContents Raw string contents of the bitbucket-pipelines.yml file
 * @returns {Object[]} Array of objects with an image property for each referenced image or pipe
 */
export declare function parseBitbucketPipelinesFile(fileContents: string): Object[];
/**
 * Largest manifest read by the workload walker. Larger input degrades to no
 * workload facts instead of exhausting memory on a hostile file.
 *
 * @type {number}
 */
export declare const MAX_CONTAINER_SPEC_BYTES: number;
/**
 * Extracts workload and Compose service facts from container spec text.
 *
 * The returned descriptors carry the frozen bom-ref, the image reference as
 * written in the manifest, and sorted cdx properties. Environment values,
 * command arguments, Secret and ConfigMap data, and free text annotations
 * are never copied. The AppArmor annotation contributes only the profile
 * type and, for a localhost profile, the profile name.
 *
 * @param {string} dcData Raw YAML string contents of the container spec file
 * @returns {{workloads: Object[], composeServices: Object[]}} Workload container and Compose service descriptors
 */
export declare function parseContainerWorkloads(dcData: string): {
    workloads: Object[];
    composeServices: Object[];
};
/**
 * Parses container specification data such as Docker Compose files, Kubernetes
 * manifests, Tekton tasks, Skaffold configs, or Kustomize overlays (YAML, possibly
 * multi-document) and returns a list of image, service, and OCI spec entries.
 * Workload kinds use the structured walker. Other kinds keep the recursive
 * image lookup, so Tekton, Skaffold, and Kustomize inputs are unchanged.
 *
 * @param {string} dcData Raw YAML string contents of the container spec file
 * @returns {Object[]} Array of objects with image, service, or ociSpec properties
 */
export declare function parseContainerSpecData(dcData: string): Object[];
/**
 * Identifies the data flow direction of a Privado processing object based on its
 * sinkId value: "write" sinks map to "inbound", "read" sinks to "outbound", and
 * HTTP/gRPC sinks to "bi-directional".
 *
 * @param {Object} processingObj Privado processing object, expected to have a sinkId property
 * @returns {string} Flow direction string: "inbound", "outbound", "bi-directional", or "unknown"
 */
export declare function identifyFlow(processingObj: Object): string;
/**
 * Parses a Privado data flow JSON file and returns a list of service objects
 * enriched with data classifications, endpoints, trust-boundary flag, violations,
 * and git metadata properties extracted from the scan result.
 *
 * @param {string} f Path to the Privado scan result JSON file
 * @returns {Object[]} List of service component objects suitable for a SaaSBOM
 */
export declare function parsePrivadoFile(f: string): Object[];
/**
 * Parses an OpenAPI specification (JSON or YAML string) and returns a list
 * containing a single service object with name, version, endpoints, and
 * authentication flag derived from the spec's info, servers, paths, and
 * securitySchemes sections.
 *
 * @param {string} oaData Raw JSON or YAML string contents of an OpenAPI specification
 * @returns {Object[]} List containing a single service component object
 */
export declare function parseOpenapiSpecData(oaData: string): Object[];
/**
 * Parses Haskell Cabal freeze file content and extracts package name and version
 * pairs from constraint lines (lines containing " ==").
 *
 * @param {string} cabalData Raw string contents of a Cabal freeze file
 * @returns {Object[]} List of package objects with name and version fields
 */
export declare function parseCabalData(cabalData: string): Object[];
/**
 * Parses an Elixir mix.lock file and lists the Hex packages and the git
 * checkouts it locks.
 *
 * @param {string} mixData Raw string contents of a mix.lock file
 * @returns {Object[]} List of package objects with name and version fields,
 *   the checksum of a Hex package and the purl of a git checkout
 */
export declare function parseMixLockData(mixData: string): Object[];
/**
 * Parses a GitHub Actions workflow YAML file and returns its action components
 * together with the dependency edges the workflow parser recorded, which for a
 * workflow joined to an actions lockfile are the edges from each direct action
 * to the transitive actions its composites call. Components pass the same
 * filter as `parseGitHubWorkflowData`.
 *
 * @param {string} f Path to the GitHub Actions workflow YAML file
 * @param {string} [rootDir] Scanned project root. The workflow path is
 * recorded relative to it.
 * @returns {{ components: Object[], dependencies: Object[] }} Action components
 * with purl, properties and evidence, plus the workflow's dependency edges
 */
export declare function parseGitHubWorkflowDataWithEdges(f: string, rootDir?: string): {
    components: Object[];
    dependencies: Object[];
};
/**
 * Parses a GitHub Actions workflow YAML file and returns a list of action
 * components for each step that uses an external action (steps with a "uses"
 * field). Each component captures the action name, group, version/commit SHA,
 * version pinning type, job context (runner, permissions, environment), and
 * workflow-level metadata (triggers, concurrency, write permissions).
 *
 * @param {string} f Path to the GitHub Actions workflow YAML file
 * @param {string} [rootDir] Scanned project root. The workflow path is
 * recorded relative to it.
 * @returns {Object[]} List of action component objects with purl, properties, and evidence
 */
export declare function parseGitHubWorkflowData(f: string, rootDir?: string): Object[];
/**
 * Parse Google Cloud Build YAML data and extract container image steps as packages.
 *
 * @param {string} cbwData Raw YAML string of a Cloud Build configuration file
 * @returns {Object[]} Array of package objects parsed from the build steps
 */
export declare function parseCloudBuildData(cbwData: string): Object[];
/**
 * Parse Conan lock file data (conan.lock) and return the package list, dependency map,
 * and parent component dependencies.
 *
 * Supports both the legacy `graph_lock.nodes` format (Conan 1.x) and the newer
 * `requires` format (Conan 2.x). A Conan 2.x lock lists its build, Python and
 * configuration requirements beside the host requirements, and a Conan 1.x
 * lock marks a node the graph reaches only through `build_requires` edges as
 * optional, since only the host requirements ship.
 *
 * @param {string} conanLockData Raw JSON string of the Conan lock file
 * @param {string} [conanLockFile] File the contents were read from
 * @returns {{ pkgList: Object[], dependencies: Object, parentComponentDependencies: string[] }}
 */
export declare function parseConanLockData(conanLockData: string, conanLockFile?: string): {
    pkgList: Object[];
    dependencies: Object;
    parentComponentDependencies: string[];
};
/**
 * Parse a Conan conanfile.txt and extract required and optional packages.
 *
 * Package references are read only inside a requirement section:
 * `[requires]` scopes its references required, and `[tool_requires]`,
 * `[test_requires]` and `[build_requires]` scope theirs optional, since tool
 * and test requirements do not ship with the product. Any other section
 * header, matched as the whole line, ends the requirement section. A `#` that
 * follows whitespace begins a comment, while one attached to the reference
 * names its recipe revision. A reference whose version is a range
 * expression, such as `fmt/[>=10 <11]`, constrains rather than pins, so its
 * component carries no version and keeps the range in the
 * `cdx:conan:declaredVersionRange` property.
 *
 * @param {string} conanData Raw text contents of a conanfile.txt
 * @returns {Object[]} Array of package objects with purl, name, version, and scope
 */
export declare function parseConanData(conanData: string): Object[];
/**
 * Parse Collider lock file data (collider.lock) and return the package list and
 * parent component dependencies.
 *
 * @param {string} colliderLockData Raw JSON string of the Collider lock file
 * @param {string} lockFile Source lock file path
 * @returns {{ pkgList: Object[], dependencies: Object, parentComponentDependencies: string[] }}
 */
export declare function parseColliderLockData(colliderLockData: string, lockFile: string): {
    pkgList: Object[];
    dependencies: Object;
    parentComponentDependencies: string[];
};
/**
 * Parse a flake reference, either the URL-like form of
 * https://nix.dev/manual/nix/latest/command-ref/new-cli/nix3-flake#flake-references
 * (`github:owner/repo/ref?dir=sub`, `git+https://...`, `path:./x`,
 * `nixpkgs/nixos-24.11`) or the attribute form a flake input can take.
 *
 * The result has a `kind` (github, gitlab, sourcehut, git, mercurial,
 * tarball, file, path, indirect), `owner`, `repo`, `ref`, `rev`, `dir`,
 * `host`, `url`, `path` and `id` as far as the reference gives them, and a
 * `forge` ("github", "gitlab" or "bitbucket") only when it identifies a
 * repository on that forge's public host.
 *
 * @param {string|Object} reference Flake reference string, or attribute set
 * with `type`, `owner`, `repo`, `ref`, `rev`, `dir`, `host`, `url`, `id` or
 * `path`
 * @returns {Object|undefined} Parsed reference, or undefined when it is not
 * a reference this parser understands
 */
export declare function parseFlakeReference(reference: string | Object): Object | undefined;
/**
 * The purl of a flake reference that identifies a repository on GitHub or
 * Bitbucket: `pkg:github/owner/repo@version`, with the commit as the version
 * when the reference pins one, else the ref, and `dir` as the subpath. Names
 * are lowercased, as the purl rules for these hosts say. GitLab has no
 * registered purl type, so a GitLab reference gets no purl here; see
 * {@link flakeGitlabPurl}.
 *
 * @param {Object} descriptor Result of parseFlakeReference
 * @returns {string|null} The purl, or null when the reference names no forge
 * repository
 */
export declare function flakeReferencePurl(descriptor: Object): string | null;
/**
 * Method to parse flake.nix files
 *
 * The inputs are read from the `inputs` attribute of the top-level attribute
 * set, in every form flakes use (`inputs = { a.url = ...; b = { ... }; }`,
 * `inputs.a.url = ...;`, attribute-style `type`/`owner`/`repo` inputs). An
 * input that names a repository on GitHub or Bitbucket gets a `pkg:github/...`
 * or `pkg:bitbucket/...` purl. A GitLab input is a `pkg:generic` purl with a
 * `vcs_url` qualifier and `cdx:purl:proposedType=gitlab`. An input on another
 * host (GitHub Enterprise, a self-hosted GitLab) is a `pkg:generic` purl with
 * that host as the `vcs_url`, and any other input keeps a plain `pkg:generic`
 * purl.
 *
 * @param {String} flakeNixFile flake.nix file to parse
 * @returns {Object} Object containing package information, no dependencies,
 * and the bom-refs of the inputs as `rootInputs`
 */
export declare function parseFlakeNix(flakeNixFile: string): Object;
/**
 * Merge the components that have the same bom-ref into one, keeping the first
 * and adding the properties of the others that it does not have. Lock nodes
 * of one repository and revision, and inputs that name one repository, have
 * one purl, and each of them adds its own `cdx:nix:inputName`.
 *
 * @param {Object[]} pkgs Components
 * @returns {Object[]} The components, one per bom-ref
 */
export declare function mergeNixPackages(pkgs: Object[]): Object[];
/**
 * Merge dependency entries by ref: one entry per ref, the union of the
 * `dependsOn` lists, in the order they were first seen, with no ref depending
 * on itself.
 *
 * @param {Object[]} dependencies Dependency entries
 * @returns {Object[]} One entry per ref; entries left with nothing to depend
 * on are dropped
 */
export declare function mergeNixDependencies(dependencies: Object[]): Object[];
/**
 * Method to parse flake.lock files
 *
 * A node that is not shaped as a lock file node is left out with one warning,
 * and the rest of the file is still read. The `inputs` of each node become
 * dependency edges, with `follows` paths resolved, so every locked node that
 * the root reaches has an incoming edge.
 *
 * @param {String} flakeLockFile flake.lock file to parse
 * @returns {Object} Object containing locked dependency information:
 * `pkgList`, `dependencies`, the bom-refs of the root's inputs as
 * `rootInputs`, the same by input name as `rootInputsByName`, and
 * `hasRootInputs`, which is true when the lock file names inputs of the root
 */
export declare function parseFlakeLock(flakeLockFile: string): Object;
/**
 * The repository a git or mercurial remote names, without credentials, query
 * or `.git`. The transport stays what the remote uses (https, http, ssh or
 * git), with its port. The `git` account of an ssh remote is the
 * conventional name of the shared user, not a secret, and stays in `url`;
 * any other user name is dropped.
 *
 * @param {string} urlString Remote URL (`https://...`, `ssh://git@host/...`)
 * @returns {{ transport: string, host: string, path: string, url: string }|undefined}
 * The parts of the repository address and the address, or undefined for a
 * local or malformed remote
 */
export declare function nixRemoteRepository(urlString: string): {
    transport: string;
    host: string;
    path: string;
    url: string;
} | undefined;
/**
 * The sources a Nix component names by locator: a repository (tool, host,
 * path, `dir`) or an archive (scheme, host, path, `dir`), as read from the
 * reference. The revision is not part of it: a flake.nix names a branch and
 * its flake.lock names the commit. A lock node has the source of its
 * `original` reference first, which is the text of the flake.nix input, and
 * the source of the `locked` reference second, which can be another host when
 * a server redirected a tarball to its immutable address.
 *
 * @param {Object} pkg Component from parseFlakeNix or parseFlakeLock
 * @returns {Object[]} The sources, none when the component names no locator
 * (a registry id, a `path:` input)
 */
export declare function nixPackageSource(pkg: Object): Object[];
/**
 * Parse composer.json file
 *
 * A manifest that does not parse, or that is not an object, names no project
 * and records `php.composer.manifest-unreadable`. A `name`, `version` or
 * `description` of the wrong type is read as absent.
 *
 * @param {string} composerJsonFile composer.json file
 *
 * @returns {Object} Object with rootRequires and parent component
 */
export declare function parseComposerJson(composerJsonFile: string): Object;
/**
 * Parse the `require` and `require-dev` maps of a composer.json manifest and
 * build one declared-dependency package object per entry, together with the
 * dependency-graph entry that lists them against the component that declares
 * them.
 *
 * The entries describe what the manifest declares, never what is installed:
 * Composer constraints are not versions, so none is invented. The constraint
 * as the manifest wrote it travels in the `cdx:composer:declaredVersionRange`
 * property, and a CycloneDX 1.7 document additionally marks the entries
 * `isExternal: true`, since a dependency the install step provides is not
 * part of the assembled product. Platform requirements (`php`, `ext-*`,
 * `lib-*`, `hhvm`) are constraints on the runtime, never Composer packages,
 * and are skipped the way the composer.lock parser skips them.
 *
 * @param {string} composerJsonFile Path to the composer.json file
 * @param {string} parentBomRef Bom-ref of the component that declares the
 *   dependencies; when set, the returned dependency graph lists the entries
 *   against it
 * @returns {{ components: Object[], dependencies: Object[] }} Declared
 *   dependency package objects and the dependency-graph entry for the parent;
 *   empty lists when the manifest does not parse
 */
export declare function parseComposerManifestDependencies(composerJsonFile: string, parentBomRef: string): {
    components: Object[];
    dependencies: Object[];
};
/**
 * Parse composer lock file
 *
 * @param {string} pkgLockFile composer.lock file
 * @param {array} rootRequires require section from composer.json
 * @param {{vendorDir: string, scanRoot: string}} [installation] Vendor
 *   directory of the lock and the directory nothing is read outside of. With
 *   it, packages get the `internal:DeclaredNames` and
 *   `cdx:composer:namesFrom` properties of composerDeclaredNames.
 * @returns {{pkgList: Object[], dependenciesList: Object[], rootList: Object[], platformProperties: {name: string, value: string}[]}|Array}
 *   The locked packages, the dependency edges between them, the packages the
 *   root requires, and the lock's `platform`, `platform-dev` and
 *   `platform-overrides` entries as `cdx:composer:*` properties. The platform
 *   entries are constraints and assumed versions, not the PHP that runs; the
 *   caller puts them on the module component. Every locked package carries its
 *   own `php`, `hhvm`, `ext-*` and `lib-*` requirements as
 *   `cdx:composer:require:<name>` properties. A lock that is not valid JSON
 *   gives an empty array.
 */
export declare function parseComposerLock(pkgLockFile: string, rootRequires: array, installation?: {
    vendorDir: string;
    scanRoot: string;
}): {
    pkgList: Object[];
    dependenciesList: Object[];
    rootList: Object[];
    platformProperties: {
        name: string;
        value: string;
    }[];
} | any[];
/**
 * Parse the `composer/installed.json` Composer keeps in a vendor directory,
 * which records what is installed there. Composer 2 writes
 * `{packages, dev, dev-package-names}`, and Composer 1 a bare array. The
 * packages named in `dev-package-names` are optional, the others required.
 *
 * Another file of the same name is told apart by its content: it must be one
 * of the two shapes, and be empty or hold at least one entry with a
 * `vendor/package` name and a version. Entries that do not are skipped.
 *
 * @param {string} installedFile composer/installed.json file
 * @param {Object} [rootRequires] require sections of the composer.json
 * @param {string} [scanRoot] Directory the file must resolve inside
 * @param {{vendorDir: string, scanRoot: string}} [installation] As for
 *   parseComposerLock
 * @returns {{pkgList: Object[], dependenciesList: Object[], rootList: Object[], platformProperties: Object[], unreadable?: boolean}|undefined}
 *   The shape parseComposerLock returns, or undefined for a file that is not
 *   Composer's. A file that cannot be read or parsed has no packages and
 *   `unreadable` set.
 */
export declare function parseComposerInstalled(installedFile: string, rootRequires?: Object, scanRoot?: string, installation?: {
    vendorDir: string;
    scanRoot: string;
}): {
    pkgList: Object[];
    dependenciesList: Object[];
    rootList: Object[];
    platformProperties: Object[];
    unreadable?: boolean;
} | undefined;
/**
 * Turn the entries of an installed.json into components and edges. Entries that
 * do not name a package are skipped.
 *
 * @param {unknown[]} entries Package entries
 * @param {unknown[]} devPackageNames Names of the optional packages
 * @param {string} srcFile File the entries were read from
 * @param {Object} [rootRequires] require sections of the composer.json
 * @param {{vendorDir: string, scanRoot: string}} [installation] As for
 *   parseComposerLock
 * @returns {{pkgList: Object[], dependenciesList: Object[], rootList: Object[]}}
 */
export declare function parseComposerEntries(entries: unknown[], devPackageNames: unknown[], srcFile: string, rootRequires?: Object, installation?: {
    vendorDir: string;
    scanRoot: string;
}): {
    pkgList: Object[];
    dependenciesList: Object[];
    rootList: Object[];
};
/**
 * Method to execute dpkg --listfiles to determine the files provided by a given package
 *
 * @param {string} pkgName deb package name
 * @returns
 */
export declare function executeDpkgList(pkgName: string): any;
/**
 * Method to execute dnf repoquery to determine the files provided by a given package
 *
 * @param {string} pkgName deb package name
 * @returns
 */
export declare function executeRpmList(pkgName: string): any;
/**
 * Method to execute apk -L info to determine the files provided by a given package
 *
 * @param {string} pkgName deb package name
 * @returns
 */
export declare function executeApkList(pkgName: string): any;
/**
 * Method to execute alpm -Ql to determine the files provided by a given package
 *
 * @param {string} pkgName deb package name
 * @returns
 */
export declare function executeAlpmList(pkgName: string): any;
/**
 * Method to execute equery files to determine the files provided by a given package
 *
 * @param {string} pkgName deb package name
 * @returns
 */
export declare function executeEqueryList(pkgName: string): any;
/**
 * Parse swift dependency tree output json object
 *
 * @param {Array} pkgList Package list
 * @param {Array} dependenciesList Dependencies
 * @param {string} jsonObject Swift dependencies json object
 * @param {string} pkgFile Package.swift file
 */
export declare function parseSwiftJsonTreeObject(pkgList: any[], dependenciesList: any[], jsonObject: string, pkgFile: string): any;
/**
 * Parse swift dependency tree output
 * @param {string} rawOutput Swift dependencies json output
 * @param {string} pkgFile Package.swift file
 */
export declare function parseSwiftJsonTree(rawOutput: string, pkgFile: string): {
    rootList?: undefined;
    pkgList?: undefined;
    dependenciesList?: undefined;
} | {
    rootList: any[];
    pkgList: any[];
    dependenciesList: any[];
};
/**
 * Parse swift package resolved file
 * @param {string} resolvedFile Package.resolved file
 */
export declare function parseSwiftResolved(resolvedFile: string): {
    name: any;
    group: any;
    version: any;
    properties: {
        name: string;
        value: string;
    }[];
    evidence: {
        identity: {
            field: string;
            confidence: number;
            methods: {
                technique: string;
                confidence: number;
                value: string;
            }[];
        };
    };
}[];
/**
 * Identify the targets of a Swift package that are part of what it ships.
 *
 * Production targets are the non-test targets that are part of a product,
 * executables, macros, plugins, targets nothing else depends on, and every
 * target they depend on. The remaining non-test targets only serve tests,
 * such as snapshot or fixture helper libraries.
 *
 * @param {Object} dumpJson `swift package dump-package` document
 * @returns {Set<string>} Lowercase names of the production targets
 */
export declare function collectSwiftProductionTargets(dumpJson: Object): Set<string>;
/**
 * Classify the dependencies of a Swift package into the packages its shipped
 * code needs and the packages only its tests need.
 *
 * Production targets are the non-test targets that are part of a product,
 * executables, macros, plugins, targets nothing else depends on, and every
 * target they depend on. The remaining non-test targets only serve tests
 * (test-support libraries). A package is test-only when only test and
 * test-support targets reference its products or use its plugins. With the dependency graph from
 * `swift package show-dependencies`, the packages reachable only through
 * test-only packages are test-only as well; a package reachable from a
 * production dependency, or from a declared dependency no target references,
 * stays required.
 *
 * Target dependencies reference products either as
 * `{"product": [name, package]}` or `{"byName": [name]}`; SwiftPM resolves a
 * `byName` product through the package of the same name. When a production
 * `byName` reference names neither a local target nor a package, the
 * classification is abandoned rather than risking a required package being
 * scoped optional.
 *
 * @param {Object|String} dumpJson `swift package dump-package` document, parsed or as text
 * @param {Object|String} [treeJson] `swift package show-dependencies --format json` document, parsed or as text
 * @returns {Object} `{ optionalRefs, requiredRefs, optionalNames, requiredNames }`:
 *   bom-refs from the dependency graph, and lowercase package identities,
 *   names, and repository names (the only result without a graph)
 */
export declare function classifySwiftDependencyScopes(dumpJson: Object | string, treeJson?: Object | string): Object;
/**
 * Decide whether a dump-package target is a test target. The `type` field is
 * usually the string `"test"`, but manifest APIs have also been observed
 * representing it as an object.
 *
 * @param {Object} atarget dump-package target
 * @returns {boolean} `true` for test targets
 */
export declare function isSwiftTestTarget(atarget: Object): boolean;
/**
 * Parse a CMake-generated dot/graphviz file and extract components and their dependency
 * relationships.
 *
 * The first `digraph` entry becomes the parent component. Subsequent `node` entries
 * with a `label` attribute are treated as direct dependencies, while commented
 * `node -> node` relationships are used to construct the dependency graph.
 *
 * @param {string} dotFile Path to the CMake-generated dot file
 * @param {string} pkgType PackageURL type to assign to extracted packages (e.g. `"generic"`)
 * @param {Object} options CLI options; may contain `projectGroup`, `projectName`, and `projectVersion`
 * @returns {{ parentComponent: Object, pkgList: Object[], dependenciesList: Object[] }}
 */
export declare function parseCmakeDotFile(dotFile: string, pkgType: string, options?: Object): {
    parentComponent: Object;
    pkgList: Object[];
    dependenciesList: Object[];
};
/**
 * The component for a dependency a CMake file downloads at configure time
 * (`FetchContent_Declare`, `ExternalProject_Add`, `CPMAddPackage`).
 *
 * A git repository becomes a `github` purl, or a `generic` one with a
 * `vcs_url`, at its tag or commit. A GitHub archive URL becomes a `github` purl
 * at the ref it names. Any other URL becomes a `generic` purl with a
 * `download_url`, and a `URL_HASH` becomes a hash. A version that still holds an
 * unresolved `${VAR}` is left out rather than published.
 *
 * @param {Object} dep Dependency facts from `cmakeFetchDependencies`
 * @param {string} srcFile The CMake file the dependency was read from
 * @returns {Object} The component
 */
export declare function cmakeFetchDependencyComponent(dep: Object, srcFile: string): Object;
/**
 * Read the wrap files of a meson project's subprojects directory: which
 * dependency names each wrap provides, and the version it pins.
 * https://mesonbuild.com/Wrap-dependency-system-manual.html
 *
 * A WrapDB wrap records `wrapdb_version = <upstream>-<wrap revision>`; any wrap
 * names its unpacked `directory` and its archive, which carry the upstream
 * version; a git wrap pins a `revision` that is often a version tag.
 *
 * @param {string} subprojectsDir path of the subprojects directory
 * @returns {Map<string, {wrap: string, version: string, source: string, revision?: string}>}
 *   by provided dependency name, lower-case
 */
export declare function readMesonWraps(subprojectsDir: string): Map<string, {
    wrap: string;
    version: string;
    source: string;
    revision?: string;
}>;
/**
 * Discard the wraps read in this run. Tests only.
 */
export declare function resetMesonWrapsCache(): void;
/**
 * Parse a CMake-like build file (CMakeLists.txt, meson.build, etc.) and extract the
 * parent component and list of dependency packages.
 *
 * Handles `set`, `project`, `find_package`, `find_library`, `find_dependency`,
 * `find_file` and `dependency()` directives (CMake command names in any case),
 * and, for CMake files, the dependencies downloaded at configure time by
 * `FetchContent_Declare`, `ExternalProject_Add` and `CPMAddPackage`.
 * Uses the MesonWrapDB to improve name resolution confidence.
 *
 * @param {string} cmakeListFile Path to the CMake-like build file
 * @param {string} pkgType PackageURL type to assign to extracted packages (e.g. `"generic"`)
 * @param {Object} options CLI options; may contain `projectGroup`, `projectName`, and `projectVersion`,
 *   and `scanRoot`, the directory being scanned, which a meson `subprojects`
 *   directory must then resolve inside
 * @returns {{ parentComponent: Object, pkgList: Object[] }}
 */
export declare function parseCmakeLikeFile(cmakeListFile: string, pkgType: string, options?: Object): {
    parentComponent: Object;
    pkgList: Object[];
};
/**
 * Parse an atom C/C++ usage-slice report into per-file package usage data.
 *
 * Walks the `objectSlices` of an atom report, collecting resolved method names
 * and full names per source file while skipping include globals and compiler
 * internals.
 *
 * @param {object} sliceData Parsed atom usage-slice report.
 * @returns {Object<string, Set<string>>|undefined} Map of file name to the set
 *   of used symbols, or undefined when sliceData is empty.
 */
export declare function parseCUsageSlice(sliceData: object): Record<string, Set<string>> | undefined;
/**
 * Function to parse the .d make files rustc writes beside its artifacts.
 *
 * The key is the crate name the file name carries: the `.d` extension and a
 * trailing `-<hash16>` build hash are stripped, so `zstd_sys-<hash16>.d`
 * yields `zstd_sys` and `build_script_build.d` yields `build_script_build`
 * instead of the shared `build_script_build.d` key every build script used to
 * overwrite. Turning the crate name into its package name is the caller's
 * job; see collectCargoDepInfoFiles.
 *
 * Only the bare `path:` rule per prerequisite is read, not the target rules,
 * because the target rules repeat the same paths space-separated and a path
 * with a space in it cannot be split reliably.
 *
 * @param {String} dfile .d file path
 * @param {Object} [context] Optional context
 * @param {String|String[]} [context.crateRoot] Crate root directory; absolute
 *   sources under it are recorded relative to it. With several directories,
 *   the first one that holds the source is used.
 * @param {String[]} [context.sourceRoots] Workspace roots a relative source
 *   path can start from. Such a path is located below its workspace first, and
 *   then recorded relative to the crate root like an absolute one.
 *
 * @returns {Object} pkgFilesMap Object with crate name and list of files
 */
export declare function parseMakeDFile(dfile: string, context?: {
    crateRoot?: string | string[];
    sourceRoots?: string[];
}): Object;
/**
 * Collect the dep-info files a scan found into a map keyed by package name,
 * which is the key `parseCargoData` and `parseCargoTomlData` look up.
 *
 * A package owns several dep-info files: a proc macro compiled for the build
 * host as well as the target, a library plus its build script, or two feature
 * sets. Their source lists are unioned, not overwritten, and the dep-info of
 * a build script lands on the package its directory names. When a known
 * package set is given, dep-info that resolves to no known package is stale
 * output of an earlier build in the same directory and is dropped.
 *
 * @param {Array<string>} makeDFiles .d file paths
 * @param {Object} [context] Collection context
 * @param {Map<string, string>} [context.crateToPackage] Crate to package
 *   names from `cargo metadata`
 * @param {Set<string>|Array<string>} [context.knownPackages] Package names
 *   the scan resolved
 * @param {String|String[]} [context.crateRoot] Crate root directories passed
 *   through to parseMakeDFile
 * @param {Array<{root: string, buildDirectories: string[], members: Set<string>}>} [context.workspaces]
 *   Workspaces of the scan, with the directories cargo builds each one in and
 *   the package names of its members. A source path that is relative to its
 *   workspace root is resolved through them.
 *
 * @returns {Object} pkgFilesMap Object with package name and list of files
 */
export declare function collectCargoDepInfoFiles(makeDFiles: Array<string>, context?: {
    crateToPackage?: Map<string, string>;
    knownPackages?: Set<string> | Array<string>;
    crateRoot?: string | string[];
    workspaces?: Array<{
        root: string;
        buildDirectories: string[];
        members: Set<string>;
    }>;
}): Object;
/**
 * Parse the contents of a 'Podfile.lock'
 *
 * @param {Object} podfileLock The content of the podfile.lock as an Object
 * @param {String} projectPath The path to the project root
 * @param {String} [scanRoot] Directory the scan was asked for. Local `:path`
 *   and `:podspec` sources outside it, and local podspecs that link out of it,
 *   are not read. Defaults to projectPath.
 * @returns {Map} Map of all dependencies with their direct dependencies
 */
export declare function parsePodfileLock(podfileLock: Object, projectPath: string, scanRoot?: string): Map<any, any>;
/**
 * Parse all targets and their direct dependencies from the 'Podfile'
 *
 * @param {Object} target A JSON-object representing a target
 * @param {Map} allDependencies The map containing all parsed direct dependencies for a target
 * @param {String} [prefix=undefined] Prefix to add to the targets name
 */
export declare function parsePodfileTargets(target: Object, allDependencies: Map<any, any>, prefix?: string): void;
/**
 * Parse a single line representing a dependency
 *
 * @param {String} dependencyLine The line that should be parsed as a dependency
 * @param {boolean} [parseVersion=true] Include parsing the version of the dependency
 * @returns {Object} Object representing a dependency
 */
export declare function parseCocoaDependency(dependencyLine: string, parseVersion?: boolean): Object;
/**
 * Execute the 'pod'-command with parameters
 *
 * Without a path, and without permission to run the project's tooling, `pod`
 * starts in the temporary directory. cdxgen's own working directory is often
 * the scanned project, and a version manager shim would pick the Ruby from
 * the files there.
 *
 * @param {String[]} parameters The parameters for the command
 * @param {String} path The path where the command should be executed
 * @param {Object} options CLI options
 * @returns {Object} The result of running the command
 */
export declare function executePodCommand(parameters: string[], path: string, options: Object): Object;
/**
 * Method that handles object creation for cocoa pods.
 *
 * @param {Object} dependency The dependency that is to be transformed into an SBOM object
 * @param {Object} options CLI options
 * @param {String} [type="library"] The type of Object to create
 * @param {String} [scanRoot] Directory the scan was asked for, which the
 *   `package.json` of a pod installed from node_modules must resolve inside.
 *   Defaults to the directory of that file
 * @returns {Object} An object representing the pod in SBOM-format
 */
export declare function buildObjectForCocoaPod(dependency: Object, options: Object, type?: string, scanRoot?: string): Object;
/**
 * Discard prefetched podspecs. Tests only.
 */
export declare function resetCocoaPodspecPrefetch(): void;
/**
 * Prefetch the remote podspecs a full CocoaPods scan is about to read.
 *
 * The probe is speculative — up to four URLs per pod — so batching all of them
 * at once would issue requests the serial path never makes: a pod whose podspec
 * sits on `main` is one request there and would be four here. Instead each
 * candidate position is its own round, and a round carries only the pods that
 * every earlier round missed. That is the same set of requests the serial path
 * makes, in the same order of preference, with the pods within a round
 * overlapped rather than queued. Rounds are bounded at four however many pods
 * there are.
 *
 * @param {Array<Object>} dependencies Pod metadata objects, each optionally
 *   carrying a `cdx:pods:podspecLocation` property.
 * @returns {Promise<void>}
 */
export declare function prefetchCocoaPodspecs(dependencies: Array<Object>): Promise<void>;
/**
 * Parse an xmake `xmake-requires.lock` file.
 *
 * The lock is a Lua table, written when the `package.requires_lock` policy is
 * enabled. Its top level holds a `__meta__` entry plus one section per build
 * configuration, keyed `platform|arch`; each section maps a requirement key
 * (`"zlib#31fecfc4"`, or `"sol2 v3.2.1#72267bd5"` when the requirement
 * carries a version) to a table with the resolved `version` and the
 * `repo` revision the package definition came from.
 *
 * The same package appears once per configuration, so entries are collapsed
 * by name and version, and the configurations a package was resolved for are
 * kept as a property. A requirement key without a `version` field names a
 * system package xmake did not resolve; it is inventoried without a version.
 *
 * No `xmake` purl type is registered, so packages are identified as generic
 * carrying a `cdx:purl:proposedType=xmake` property, following the
 * convention used for nix and zig.
 *
 * @param {string} lockFile Path to `xmake-requires.lock`
 * @returns {Object[]} Package records for the pinned requirements
 */
export declare function parseXmakeRequiresLock(lockFile: string): Object[];
//# sourceMappingURL=parsers-misc.d.ts.map