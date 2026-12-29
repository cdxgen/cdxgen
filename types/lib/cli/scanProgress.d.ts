/**
 * The steps of a scan: their names, how a builder is run as one, and how the
 * build tool it starts is reported.
 */
/** Display names of the steps, by step id. */
export declare const STEP_NAMES: Readonly<{
    "ai-provenance": "AI provenance";
    "ai-skill": "AI skills";
    "cargo-cache": "Cargo cache";
    "chrome-extension": "Chrome ext.";
    "gradle-index": "Gradle cache";
    "helm-index": "Helm repos";
    "maven-index": "Maven cache";
    "sbt-index": "sbt cache";
    "vscode-extension": "VS Code ext.";
    agentic: "AI tools";
    ai: "AI inventory";
    android: "Android";
    asar: "Electron";
    firmware: "Firmware";
    binary: "Binaries";
    blood: "Blood";
    c: "C/C++";
    caxa: "Caxa";
    cbom: "Cryptography";
    cloudbuild: "Cloud Build";
    clojure: "Clojure";
    cocoa: "CocoaPods";
    crystal: "Crystal";
    csharp: ".NET";
    dart: "Dart";
    dynamic: "Traced libs";
    elixir: "Elixir";
    elm: "Elm";
    erlang: "Erlang";
    github: "GitHub";
    gleam: "Gleam";
    go: "Go";
    haskell: "Haskell";
    hbom: "Hardware";
    helm: "Helm";
    jar: "JAR files";
    java: "Java";
    jenkins: "Jenkins";
    js: "JavaScript";
    julia: "Julia";
    lua: "Lua";
    mcp: "MCP";
    nim: "Nim";
    nix: "Nix";
    ocaml: "OCaml";
    os: "OS packages";
    perl: "Perl";
    php: "PHP";
    py: "Python";
    r: "R";
    ruby: "Ruby";
    rust: "Rust";
    spack: "Spack";
    swift: "Swift";
    terraform: "Terraform";
    zig: "Zig";
}>;
/**
 * The step of one explicit project type.
 *
 * @param {string} projectType Project type as given, such as `python`
 * @returns {{id: string, name: string}|null} The step, or null for a type that
 *   runs several builders
 */
export declare function stepForType(projectType: string): {
    id: string;
    name: string;
} | null;
/**
 * Whether the caller already runs as part of a step, so that its own work is
 * counted there.
 *
 * @returns {boolean} True inside {@link runStep}
 */
export declare function inScanStep(): boolean;
/**
 * Run a builder as one step of the scan. Inside another step the builder is
 * only run.
 *
 * @param {{id: string, name?: string}} step Step to run
 * @param {string} subject Path being scanned
 * @param {() => any} build The work of the step
 * @param {(result: any) => number} [count] Number of components in the result,
 *   by default those of its BOM
 * @returns {Promise<any>} The result of `build`
 */
export declare function runStep({ id, name }: {
    id: string;
    name?: string;
}, subject: string, build: () => any, count?: (result: any) => number): Promise<any>;
/**
 * Publish the steps a scan is going to run.
 *
 * @param {string} title What is being scanned
 * @param {{id: string, name: string}[]} steps Steps in the order they run
 * @returns {void}
 */
export declare function planScan(title: string, steps: {
    id: string;
    name: string;
}[]): void;
/**
 * The title of a scan, as the caller asked or from the paths.
 *
 * @param {Object} options CLI options
 * @param {string|string[]} path Scanned path or paths
 * @returns {string} Title
 */
export declare function scanTitle(options: Object, path: string | string[]): string;
/**
 * Name the build tool a step is waiting for.
 *
 * @returns {() => void} Stops the reports
 */
export declare function reportRunningTools(): () => void;
//# sourceMappingURL=scanProgress.d.ts.map