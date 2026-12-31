/**
 * Options of the evinse command.
 */
import { readEnvironmentVariable } from "../../core/activity.js";
import { INTERNAL_PACKAGE_OPTIONS } from "../../core/internalPackageOptions.js";
import { consoleOptions } from "./shared.js";

/**
 * Declare the options of the evinse command
 *
 * @returns {Record<string, object>} yargs option definitions, each with a `topic`
 */
export function evinseOptions() {
  return {
    input: {
      alias: "i",
      description: "Input SBOM file. Default bom.json",
      default: "bom.json",
      topic: "output",
    },
    output: {
      alias: "o",
      description: "Output file. Default bom.evinse.json",
      default: "bom.evinse.json",
      topic: "output",
    },
    language: {
      alias: "l",
      description: "Application language",
      default: "java",
      choices: [
        "java",
        "jar",
        "kotlin",
        "kt",
        "js",
        "ts",
        "javascript",
        "nodejs",
        "py",
        "python",
        "android",
        "go",
        "golang",
        "rust",
        "rs",
        "rust-lang",
        "csharp",
        "cs",
        "c",
        "cpp",
        "dotnet",
        "php",
        "swift",
        "ios",
        "ruby",
        "scala",
        "vb",
        "vbnet",
        "visualbasic",
        "f#",
        "fs",
        "fsharp",
      ],
      topic: "analysis",
    },
    profile: {
      description:
        "Evidence profile. The research profile enables data-flow and crypto analysis where supported.",
      default: "generic",
      choices: ["generic", "research"],
      topic: "analysis",
    },
    deep: {
      description:
        "Enable deeper evidence collection. For Go, this enables Golem data-flow with performance safeguards so crypto flows can be captured.",
      default: false,
      type: "boolean",
      topic: "analysis",
    },
    "compile-commands": {
      description:
        "Path to the compile_commands.json of a C/C++ build, or a directory holding one, for atom to parse each file as its build does. Overrides the lookup in the project root and its build directories (those of the CMake presets, build*/, out/, builddir/, cmake-build-*/), which is skipped in secure mode.",
      type: "string",
      topic: "analysis",
    },
    "golem-command": {
      description: "Use a specific golem binary for Go Evinse analysis.",
      default: readEnvironmentVariable("GOLEM_CMD"),
      topic: "analysis",
    },
    "golem-callgraph": {
      description: "Golem call graph mode for Go Evinse analysis.",
      choices: ["none", "static", "cha", "rta", "vta"],
      default: "static",
      topic: "analysis",
    },
    "golem-dataflow": {
      description:
        "Golem data-flow mode for Go Evinse analysis. Defaults to all with --with-data-flow, research profile, or --deep, and none otherwise.",
      choices: ["none", "security", "crypto", "all"],
      default: "all",
      topic: "analysis",
    },
    "golem-dataflow-callgraph": {
      description:
        "Golem call graph mode used only for data-flow dynamic summary replay.",
      default: "static",
      choices: ["none", "static", "cha", "rta", "vta"],
      topic: "analysis",
    },
    "golem-dataflow-patterns": {
      description: "Custom Golem data-flow pattern JSON file.",
      topic: "analysis",
    },
    "golem-dataflow-pattern-packs": {
      description:
        "Comma-separated Golem data-flow pattern packs: all, base, http, frameworks, data, filesystem, process, crypto, native, config, cloud.",
      topic: "analysis",
    },
    "golem-dataflow-max-slices": {
      description: "Maximum Golem data-flow slices to emit.",
      type: "number",
      topic: "analysis",
    },
    "golem-dataflow-workers": {
      description:
        "Golem data-flow worker count. Defaults to a capped CPU count for predictable performance.",
      type: "number",
      topic: "analysis",
    },
    "golem-dataflow-large-repo-functions": {
      description:
        "Function count at which Golem large-repo data-flow safeguards apply.",
      type: "number",
      topic: "analysis",
    },
    "golem-dataflow-max-function-instructions": {
      description:
        "Skip Golem per-function data-flow materialization above this SSA instruction count in large repos.",
      type: "number",
      topic: "analysis",
    },
    "golem-dataflow-max-trace-nodes": {
      description:
        "Maximum ordered Golem data-flow node IDs retained per trace.",
      type: "number",
      topic: "analysis",
    },
    "golem-dataflow-max-trace-edges": {
      description:
        "Maximum ordered Golem data-flow edge IDs retained per trace.",
      type: "number",
      topic: "analysis",
    },
    "golem-dataflow-skip-generated": {
      description: "Skip generated files during Golem data-flow analysis.",
      type: "boolean",
      topic: "analysis",
    },
    "golem-dataflow-skip-tests": {
      description:
        "Skip test/example/benchmark files during Golem data-flow analysis.",
      type: "boolean",
      topic: "analysis",
    },
    "golem-max-procs": {
      description:
        "Maximum Go scheduler threads for Golem. Defaults to a capped CPU count when data-flow is enabled.",
      type: "number",
      topic: "analysis",
    },
    "golem-memory-limit": {
      description:
        "Optional Golem Go soft memory limit such as 4GiB or 800MiB.",
      topic: "analysis",
    },
    "golem-progress": {
      description: "Emit coarse Golem progress logs to stderr during analysis.",
      default: false,
      type: "boolean",
      topic: "analysis",
    },
    "golem-patterns": {
      description:
        "Comma-separated go/packages patterns for golem, and for the Go components of the BOM when --golem-overlay, --golem-mod, --golem-tags or --golem-goexperiment is given.",
      default: "./...",
      topic: "analysis",
    },
    "golem-tags": {
      description:
        "Comma-separated Go build tags for golem and for the Go components of the BOM.",
      topic: "analysis",
    },
    "golem-overlay": {
      description:
        "JSON file that the project is built with as go build -overlay, relative to the working directory. The Go components of the BOM and the golem analysis are then those of that build.",
      type: "string",
      topic: "analysis",
    },
    "golem-mod": {
      description:
        "Module mode that the project is built with as go build -mod. The Go components of the BOM and the golem analysis are then those of that build.",
      choices: ["vendor", "readonly", "mod"],
      type: "string",
      topic: "analysis",
    },
    "golem-goexperiment": {
      description:
        "GOEXPERIMENT value that the project is built with, such as jsonv2. The Go components of the BOM and the golem analysis are then those of that build.",
      type: "string",
      topic: "analysis",
    },
    "golem-tests": {
      description: "Include Go test variants in golem analysis.",
      default: false,
      type: "boolean",
      topic: "analysis",
    },
    "golem-include-stdlib": {
      description:
        "Include the Go standard library in golem analysis. On by default; --no-golem-include-stdlib leaves it out, for a smaller report.",
      default: true,
      type: "boolean",
      topic: "analysis",
    },
    "golem-cgo": {
      description:
        "Let golem load Go packages with cgo enabled, which runs the host C compiler with flags taken from the analysed code. Off by default; a Go toolchain older than go1.26.11 or go1.27.4 turns #cgo directives into commands run on the scanning host.",
      default: false,
      type: "boolean",
      topic: "analysis",
    },
    "golem-memory-safety": {
      description:
        "Run golem's memory-safety inventory for Go projects, whose findings follow the shared rusi/golem/kosi contract. Needs a golem whose analyze help documents --memory-safety; an older one analyzes without the inventory. Implied by --memory-safety-sarif.",
      default: false,
      type: "boolean",
      topic: "analysis",
    },
    "rusi-command": {
      description: "Use a specific rusi binary for Rust Evinse analysis.",
      default: readEnvironmentVariable("RUSI_CMD"),
      topic: "analysis",
    },
    "rusi-mode": {
      description: "Rusi analysis mode.",
      choices: ["analyze", "cryptos"],
      default: "analyze",
      topic: "analysis",
    },
    "rusi-backend": {
      description: "Rusi analysis backend.",
      choices: ["stable", "compiler"],
      default: "stable",
      topic: "analysis",
    },
    "rusi-toolchain": {
      description:
        "Rust toolchain for the Rusi compiler backend (e.g., auto, nightly, stable).",
      default: "auto",
      topic: "analysis",
    },
    "rusi-callgraph": {
      description: "Rusi call graph mode.",
      choices: ["none", "static"],
      default: "static",
      topic: "analysis",
    },
    "rusi-dataflow": {
      description:
        "Rusi data-flow mode. Defaults to security with --with-data-flow, research profile, or --deep, and none otherwise.",
      choices: ["none", "security", "security-deps"],
      topic: "analysis",
    },
    "rusi-patterns": {
      description: "Custom Rusi data-flow pattern JSON file.",
      topic: "analysis",
    },
    "rusi-deps": {
      description:
        "Analyze the resolved dependency crates too, so a call into a dependency resolves into dependency evidence and reuse of the dependency analysis between runs pays off. Implied by --profile research; needs a rusi that documents --deps. The dependency package cache lives under the cdxgen cache directory unless RUSI_CACHE_DIR is set, and is disabled by --no-cache and in secure mode.",
      default: false,
      type: "boolean",
      topic: "analysis",
    },
    "rusi-memory-safety": {
      description:
        "Run rusi's memory-safety analysis for Rust projects, whose findings follow the shared rusi/golem/kosi contract. Needs a rusi that documents the memory-safety command; the compiler backend it drives makes the pass slower than the analyze run.",
      default: false,
      type: "boolean",
      topic: "analysis",
    },
    "memory-safety-sarif": {
      description:
        "Write the memory-safety findings of the run as one combined SARIF 2.1.0 document (one run per tool that produced findings) to this path, alongside the enriched BOM. For Go it implies --golem-memory-safety.",
      type: "string",
      topic: "analysis",
    },
    cache: {
      type: "boolean",
      default: true,
      description:
        "Use on-disk caches, such as rusi's dependency package cache. Pass --no-cache to run without them.",
      topic: "general",
    },
    force: {
      description: "Force creation of the database",
      default: false,
      type: "boolean",
      topic: "general",
    },
    "skip-maven-collector": {
      description:
        "Skip collecting jars from maven and gradle caches. Can speedup re-runs if the data was cached previously.",
      default: false,
      type: "boolean",
      topic: "analysis",
    },
    "install-deps": {
      description:
        "Let evinse run the project's own build tools, such as Maven and SwiftPM, to collect evidence. On by default, and off in secure mode. Pass --no-install-deps for projects you do not trust.",
      type: "boolean",
      topic: "analysis",
    },
    "with-deep-jar-collector": {
      description:
        "Enable collection of all jars from maven cache directory. Useful to improve the recall for callstack evidence.",
      default: false,
      type: "boolean",
      topic: "analysis",
    },
    annotate: {
      description: "Include contents of atom slices as annotations",
      default: false,
      type: "boolean",
      topic: "analysis",
    },
    "with-data-flow": {
      description: "Enable inter-procedural data-flow slicing.",
      default: false,
      type: "boolean",
      topic: "analysis",
    },
    "with-reachables": {
      description:
        "Enable auto-tagged reachable slicing. Requires SBOM generated with --deep mode.",
      default: false,
      type: "boolean",
      topic: "analysis",
    },
    exclude: {
      alias: "exclude-regex",
      description:
        "Additional glob pattern(s) to ignore during Atom evidence generation.",
      nargs: 1,
      type: "array",
      topic: "analysis",
    },
    "no-ignore": {
      type: "boolean",
      default: false,
      description: "Disable default ignore lists during scanning.",
      topic: "analysis",
    },
    "dosai-dependency-flows": {
      type: "string",
      choices: ["all", "reachable"],
      description:
        "Which package methods the dosai data-flow and crypto analysis of .NET projects follows: all analyses every method of the package assemblies, reachable only the methods the application's code reaches, which is much faster but can miss a flow. Defaults to the DOSAI_DEPENDENCY_FLOWS environment variable, and to dosai's own default when neither is set.",
      topic: "analysis",
    },
    "usages-slices-file": {
      description: "Use an existing usages slices file.",
      default: "usages.slices.json",
      topic: "analysis",
    },
    "callsites-slices-file": {
      description: "Use an existing callsites slices file.",
      topic: "analysis",
    },
    "scalasem-command": {
      description:
        "Use a specific scalasem script for Scala evidence analysis. Defaults to SCALASEM_CMD.",
      default: readEnvironmentVariable("SCALASEM_CMD"),
      topic: "analysis",
    },
    "scalasem-include-tests": {
      description:
        "Include test sources in the Scala semantic evidence, tagged with their usage scope.",
      default: false,
      type: "boolean",
      topic: "analysis",
    },
    scalasem: {
      description:
        "Run the Scala semantic analyzer for Scala projects. Use --no-scalasem to skip it and keep the plain BOM.",
      default: true,
      type: "boolean",
      topic: "analysis",
    },
    "data-flow-slices-file": {
      description: "Use an existing data-flow slices file.",
      default: "data-flow.slices.json",
      topic: "analysis",
    },
    "reachables-slices-file": {
      description: "Use an existing reachables slices file.",
      default: "reachables.slices.json",
      topic: "analysis",
    },
    "semantics-slices-file": {
      description: "Use an existing semantics slices file.",
      default: "semantics.slices.json",
      topic: "analysis",
    },
    "openapi-spec-file": {
      description: "Use an existing openapi specification file (SaaSBOM).",
      default: "openapi.json",
      topic: "analysis",
    },
    print: {
      alias: "p",
      type: "boolean",
      description: "Print the evidences as table",
      topic: "output",
    },
    "internal-package-prefix": {
      ...INTERNAL_PACKAGE_OPTIONS["internal-package-prefix"],
      topic: "internal-packages",
    },
    "internal-package-prefix-file": {
      ...INTERNAL_PACKAGE_OPTIONS["internal-package-prefix-file"],
      topic: "internal-packages",
    },
    "internal-registry": {
      ...INTERNAL_PACKAGE_OPTIONS["internal-registry"],
      topic: "internal-packages",
    },
    "internal-package-policy": {
      ...INTERNAL_PACKAGE_OPTIONS["internal-package-policy"],
      topic: "internal-packages",
    },
    "internal-package-detect": {
      ...INTERNAL_PACKAGE_OPTIONS["internal-package-detect"],
      topic: "internal-packages",
    },
    "internal-registry-only": {
      ...INTERNAL_PACKAGE_OPTIONS["internal-registry-only"],
      topic: "internal-packages",
    },
    "egress-report": {
      ...INTERNAL_PACKAGE_OPTIONS["egress-report"],
      topic: "internal-packages",
    },
    ...consoleOptions(),
  };
}
