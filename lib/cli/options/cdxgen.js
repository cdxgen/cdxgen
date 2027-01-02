/**
 * Options of the cdxgen command and the commands that share it (aibom, cbom, obom, saasbom, spdxgen and cdxgen-secure).
 */
import { INTERNAL_PACKAGE_OPTIONS } from "../../core/internalPackageOptions.js";
import { CDXGEN_DEFAULT_AUTHOR } from "../../core/state.js";
import {
  DEFAULT_CDX_SPEC_VERSION,
  getSupportedCycloneDxComponentTypes,
} from "../../inventory/bomUtils.js";
import { evinseOptions } from "./evinse.js";
import {
  consoleOptions,
  EVINSE_PASS_THROUGH,
  passThrough,
  traceOptions,
} from "./shared.js";

/**
 * Declare the options of the cdxgen command and the commands that share it (aibom, cbom, obom, saasbom, spdxgen and cdxgen-secure)
 *
 * @param {object} [context] Runtime facts that change the defaults
 * @param {boolean} [context.secureMode] Secure mode is active
 * @param {boolean} [context.dryRun] Dry-run mode is active
 * @param {boolean} [context.debug] Debug mode is active
 * @returns {Record<string, object>} yargs option definitions, each with a `topic`
 */
export function cdxgenOptions({
  secureMode = false,
  dryRun = false,
  debug = false,
} = {}) {
  const componentTypeChoices = getSupportedCycloneDxComponentTypes(
    DEFAULT_CDX_SPEC_VERSION,
  );
  return {
    output: {
      alias: "o",
      description:
        "Output file. Default bom.json. Use -o - to write the BOM to stdout.",
      default: "bom.json",
      nargs: 1,
      topic: "output",
    },
    "evinse-output": {
      description:
        "Create bom with evidence as a separate file. Default bom.json",
      topic: "output",
    },
    type: {
      alias: "t",
      description:
        "Project type. Please refer to https://cdxgen.github.io/cdxgen/#/PROJECT_TYPES for supported languages/platforms.",
      topic: "scan",
    },
    "exclude-type": {
      description:
        "Project types to exclude. Please refer to https://cdxgen.github.io/cdxgen/#/PROJECT_TYPES for supported languages/platforms.",
      topic: "scan",
    },
    recurse: {
      alias: "r",
      type: "boolean",
      default: true,
      description:
        "Recurse mode suitable for mono-repos. Defaults to true. Pass --no-recurse to disable.",
      topic: "scan",
    },
    print: {
      alias: "p",
      type: "boolean",
      description: "Print the SBOM as a table with tree.",
      topic: "output",
    },
    "resolve-class": {
      alias: "c",
      type: "boolean",
      description: "Resolve class names for packages. jars only for now.",
      topic: "scan",
    },
    deep: {
      type: "boolean",
      description:
        "Perform deep searches for components. Useful while scanning C/C++ apps, live OS and oci images.",
      topic: "scan",
    },
    "cmake-cache": {
      type: "string",
      description:
        "Path to the CMakeCache.txt of a configured C/C++ build. Overrides the lookup in the build directories of the CMake presets, build*/, out/, builddir/ and cmake-build-*/.",
      topic: "build-tools",
    },
    "compile-commands": {
      type: "string",
      description:
        "Path to the compile_commands.json of a C/C++ build, or a directory holding one. atom then parses each file with its build's include paths, macros and language. Overrides the lookup in the project root and its build directories (those of the CMake presets, build*/, out/, builddir/, cmake-build-*/), which is skipped in secure mode.",
      topic: "build-tools",
    },
    "git-branch": {
      description: "Git branch to clone when the source is a git URL or purl",
      type: "string",
      topic: "scan",
    },
    "purl-source": {
      description:
        "How a purl source is scanned: artifact downloads, verifies and extracts the release the registry publishes for the purl's version (default); repo clones the repository the registry points at",
      choices: ["artifact", "repo"],
      default: "artifact",
      topic: "scan",
    },
    "server-url": {
      description: "Dependency track url. Eg: https://deptrack.cyclonedx.io",
      type: "string",
      topic: "dependency-track",
    },
    "skip-dt-tls-check": {
      type: "boolean",
      default: false,
      description: "Skip TLS certificate check when calling Dependency-Track. ",
      topic: "dependency-track",
    },
    "api-key": {
      description: "Dependency track api key",
      type: "string",
      topic: "dependency-track",
    },
    "tea-fetch": {
      description:
        "Fetch upstream SBOMs for a Transparency Exchange Identifier (TEI, e.g. urn:tei:uuid:products.example.com:<uuid>) and merge them into the generated BOM.",
      type: "string",
      topic: "tea",
    },
    "tea-publish": {
      description:
        "Publish the generated BOM as a TEA Artifact in a Collection at the given TEA server URL (draft publisher API).",
      type: "string",
      topic: "tea",
    },
    "tea-leaf-identifier": {
      description:
        "UUID of the TEA leaf/release that the published Collection belongs to (required with --tea-publish).",
      type: "string",
      topic: "tea",
    },
    "tea-collection-name": {
      description:
        "Artifact name used with --tea-publish. Defaults to '<project> sbom'.",
      type: "string",
      topic: "tea",
    },
    "tea-reason": {
      description:
        "Collection update reason with --tea-publish: INITIAL_RELEASE, ARTIFACT_UPDATED, ARTIFACT_ADDED, ARTIFACT_REMOVED, or VEX_UPDATED.",
      type: "string",
      choices: [
        "INITIAL_RELEASE",
        "VEX_UPDATED",
        "ARTIFACT_UPDATED",
        "ARTIFACT_REMOVED",
        "ARTIFACT_ADDED",
      ],
      default: "INITIAL_RELEASE",
      topic: "tea",
    },
    "tea-author-name": {
      description: "Author name recorded in the published TEA Collection.",
      type: "string",
      topic: "tea",
    },
    "tea-author-email": {
      description: "Author email recorded in the published TEA Collection.",
      type: "string",
      topic: "tea",
    },
    "tea-artifact-url": {
      description:
        "Publicly reachable URL where the published BOM artifact can be downloaded. Defaults to the local output path, which a TEA server will usually not be able to fetch, so supply this whenever the BOM is hosted somewhere.",
      type: "string",
      topic: "tea",
    },
    "tea-token": {
      description:
        "Bearer token for TEA authentication. Sent only as an Authorization header and never logged. May also be supplied via the TEA_TOKEN environment variable.",
      type: "string",
      topic: "tea",
    },
    "project-group": {
      description: "Dependency track project group",
      topic: "dependency-track",
    },
    "project-name": {
      description:
        "Dependency track project name. Default use the directory name",
      topic: "dependency-track",
    },
    "project-version": {
      description: "Dependency track project version",
      default: "",
      type: "string",
      topic: "dependency-track",
    },
    "project-tag": {
      description: "Dependency track project tag. Multiple values allowed.",
      topic: "dependency-track",
    },
    "project-id": {
      description:
        "Dependency track project id. Either provide the id or the project name and version together",
      type: "string",
      topic: "dependency-track",
    },
    "parent-project-id": {
      description: "Dependency track parent project id",
      type: "string",
      topic: "dependency-track",
    },
    "parent-project-name": {
      description: "Dependency track parent project name",
      type: "string",
      topic: "dependency-track",
    },
    "parent-project-version": {
      description: "Dependency track parent project version",
      type: "string",
      topic: "dependency-track",
    },
    "auto-create": {
      description: "Dependency track autoCreate value for BOM uploads",
      type: "boolean",
      topic: "dependency-track",
    },
    "is-latest": {
      description: "Dependency track isLatest value for BOM uploads",
      type: "boolean",
      topic: "dependency-track",
    },
    "required-only": {
      type: "boolean",
      description:
        "Include only the packages with required scope on the SBOM. Would set compositions.aggregate to incomplete unless --no-auto-compositions is passed.",
      topic: "output",
    },
    "fail-on-error": {
      type: "boolean",
      default: secureMode,
      description: "Fail if any dependency extractor fails.",
      topic: "scan",
    },
    "dry-run": {
      type: "boolean",
      default: dryRun,
      description:
        "Read-only mode. cdxgen only performs file reads and reports blocked writes, command execution, temp creation, network access, and submissions.",
      topic: "scan",
    },
    "include-runtime": {
      type: "boolean",
      default: false,
      description:
        "For HBOM runs, also collect OBOM runtime inventory and emit a merged host view with strict hardware/runtime topology links.",
      topic: "hardware",
    },
    "activity-report": {
      choices: ["json", "jsonl"],
      description: "Render the activity report as JSON or JSON Lines.",
      type: "string",
      topic: "general",
    },
    "no-babel": {
      type: "boolean",
      description:
        "Do not use babel to perform usage analysis for JavaScript/TypeScript projects.",
      topic: "analysis",
    },
    "bundled-components": {
      type: "boolean",
      default: true,
      description:
        "List the Go modules, NuGet packages, crates and Java archives that installed npm packages carry in compiled programs and archives. The programs are read only with -t binary, by blint. Defaults to true. Pass --no-bundled-components to disable.",
      topic: "analysis",
    },
    "generate-key-and-sign": {
      type: "boolean",
      description:
        "Generate a public/private key pair for SBOM_SIGN_ALGORITHM and then sign the generated SBOM: with the JSON Signature Format (JSF, RS512 by default) at 1.x, or the JSON Signature Scheme (JSS, ITU-T X.590; Ed25519 by default) at --spec-version 2.0.",
      topic: "signing",
    },
    server: {
      type: "boolean",
      description: "Run cdxgen as a server",
      topic: "server",
    },
    "server-host": {
      description: "Listen address",
      default: "127.0.0.1",
      type: "string",
      topic: "server",
    },
    "server-port": {
      description: "Listen port",
      default: 9090,
      type: "number",
      topic: "server",
    },
    "install-deps": {
      type: "boolean",
      default: !secureMode,
      description:
        "Install dependencies automatically for some projects. Defaults to true but disabled for containers, oci and AI scans (the types ai, mcp and ai-skill, alone or combined), where it is opt-in. Use --no-install-deps to disable this feature.",
      topic: "build-tools",
    },
    "package-extensions": {
      type: "boolean",
      default: true,
      description:
        "Apply npm packageExtensions manifest repairs on --deep scans. Defaults to true, matching npm. Pass --no-package-extensions to produce a BOM that reflects manifests as published.",
      topic: "build-tools",
    },
    validate: {
      type: "boolean",
      default: true,
      description:
        "Validate the generated SBOM using json schema. Defaults to true. Pass --no-validate to disable.",
      topic: "output",
    },
    evidence: {
      type: "boolean",
      default: false,
      description:
        "Generate SBOM with evidence for supported languages. The cbom and saasbom commands turn this on; --no-evidence turns it off for cbom and for --include-crypto.",
      topic: "analysis",
    },
    scalasem: {
      type: "boolean",
      default: true,
      description:
        "Run the Scala semantic analyzer for the evidence of Scala projects. Use --no-scalasem to skip it.",
      topic: "analysis",
    },
    "scalasem-command": {
      type: "string",
      description:
        "Use a specific scalasem script for the Scala evidence. Defaults to SCALASEM_CMD.",
      topic: "analysis",
    },
    "scalasem-include-tests": {
      type: "boolean",
      default: false,
      description:
        "Include test sources in the Scala evidence, tagged with their usage scope.",
      topic: "analysis",
    },
    "deps-slices-file": {
      description: "Path for the parsedeps slice file created by atom.",
      default: "deps.slices.json",
      topic: "analysis",
    },
    "usages-slices-file": {
      description: "Path for the usages slices file created by atom.",
      topic: "analysis",
    },
    "callsites-slices-file": {
      description: "Path for the callsites slices file created by atom.",
      topic: "analysis",
    },
    "data-flow-slices-file": {
      description: "Path for the data-flow slices file created by atom.",
      topic: "analysis",
    },
    "reachables-slices-file": {
      description: "Path for the reachables slices file created by atom.",
      topic: "analysis",
    },
    "semantics-slices-file": {
      description: "Path for the semantics slices file.",
      default: "semantics.slices.json",
      topic: "analysis",
    },
    "openapi-spec-file": {
      description: "Path for the openapi specification file (SaaSBOM).",
      topic: "analysis",
    },
    "memory-safety-sarif": {
      description:
        "With --evidence, write the memory-safety findings of the run as one combined SARIF 2.1.0 document to this path.",
      type: "string",
      topic: "analysis",
    },
    "spec-version": {
      description:
        "CycloneDX Specification version to use. Defaults to 1.7. Accepted generation targets: 1.6, 1.7, 2.0. (1.4 and 1.5 are rejected as generation targets; downgrade the serialized output if a legacy document is required.)",
      default: DEFAULT_CDX_SPEC_VERSION,
      type: "number",
      topic: "output",
    },
    filter: {
      description:
        "Filter components containing this word in purl or component.properties.value. Multiple values allowed.",
      topic: "output",
    },
    only: {
      description:
        "Include components only containing this word in purl. Useful to generate BOM with first party components alone. Multiple values allowed.",
      topic: "output",
    },
    author: {
      description:
        "The person(s) who created the BOM. Set this value if you're intending the modify the BOM and claim authorship.",
      default: CDXGEN_DEFAULT_AUTHOR,
      topic: "output",
    },
    profile: {
      description: "BOM profile to use for generation. Default generic.",
      default: "generic",
      choices: [
        "appsec",
        "research",
        "operational",
        "threat-modeling",
        "license-compliance",
        "generic",
        "machine-learning",
        "ml",
        "deep-learning",
        "ml-deep",
        "ml-tiny",
        "introspect",
      ],
      topic: "scan",
    },
    introspect: {
      type: "boolean",
      description:
        "Reflect on how the build environment limited BOM completeness and write an introspection report. Enabled by --profile introspect or CDXGEN_INTROSPECT=true. Pass --no-introspect to keep it off.",
      topic: "analysis",
    },
    "introspect-report": {
      description:
        "Path for the markdown introspection report. Defaults to <output>.introspection.md; '-' writes the report to stderr.",
      topic: "analysis",
    },
    "introspect-json": {
      description:
        "Path for the JSON introspection report consumed by remediation loops. Defaults to <output>.introspection.json.",
      topic: "analysis",
    },
    "introspect-fail-below": {
      type: "number",
      description:
        "CI gate: exit with status 4 after the BOM is written when the overall introspection score is below this 0-100 threshold. Absent means the gate never fails.",
      topic: "analysis",
    },
    "introspect-annotate": {
      type: "boolean",
      default: true,
      description:
        "Carry the introspection verdict inside the BOM as metadata properties and annotations. Enabled with --introspect; pass --no-introspect-annotate to keep the BOM untouched.",
      topic: "analysis",
    },
    lifecycle: {
      description: "Product lifecycle for the generated BOM.",
      choices: ["pre-build", "build", "post-build"],
      topic: "output",
    },
    "include-release-notes": {
      type: "boolean",
      default: false,
      description:
        "Attach CycloneDX releaseNotes to the cdxgen tool component in metadata.",
      topic: "output",
    },
    "release-notes-current-tag": {
      type: "string",
      description:
        "Current git tag used to build CycloneDX releaseNotes for cdxgen metadata.",
      topic: "output",
    },
    "release-notes-previous-tag": {
      type: "string",
      description:
        "Previous git tag used to build CycloneDX releaseNotes for cdxgen metadata.",
      topic: "output",
    },
    "include-regex": {
      description:
        "glob pattern to include. This overrides the default pattern used during auto-detection.",
      type: "string",
      topic: "scan",
    },
    exclude: {
      alias: "exclude-regex",
      description: "Additional glob pattern(s) to ignore",
      nargs: 1,
      type: "array",
      topic: "scan",
    },
    "no-ignore": {
      type: "boolean",
      default: false,
      description: "Disable default ignore lists during scanning.",
      topic: "scan",
    },
    "caxa-app-dir": {
      type: "string",
      description:
        "Directory of the app a caxa binary extracts. With -t caxa, also records the native tools, the vendored PHP, Ruby and Java packages, and the npm integrity hashes found there.",
      topic: "scan",
    },
    "firmware-max-bytes": {
      type: "number",
      description:
        "Largest firmware image to open, in bytes. Larger images in a directory are named in the BOM and not opened. Defaults to 4 GiB.",
      topic: "scan",
    },
    "firmware-max-depth": {
      type: "number",
      description:
        "How many levels of nested parts are opened in a firmware image. Defaults to the limit of romi, which is 64.",
      topic: "scan",
    },
    "export-proto": {
      type: "boolean",
      default: false,
      description: "Serialize and export BOM as protobuf binary.",
      topic: "output",
    },
    format: {
      description:
        "Export format(s). Supports cyclonedx, spdx, repeated --format flags, or a comma-separated list such as cyclonedx,spdx.",
      topic: "output",
    },
    "proto-bin-file": {
      description: "Path for the serialized protobuf binary.",
      default: "bom.cdx",
      topic: "output",
    },
    "include-formulation": {
      type: "boolean",
      default: false,
      description:
        "Generate formulation section with git metadata, build tools and build inputs. On by default when CI=true, for BOM audits, the research and introspect profiles, OS project types and the cbom command; --no-include-formulation turns it off.",
      topic: "output",
    },
    "include-crypto": {
      type: "boolean",
      default: false,
      description: "Include crypto libraries as components.",
      topic: "analysis",
    },
    "dosai-dependency-flows": {
      type: "string",
      choices: ["all", "reachable"],
      description:
        "Which package methods the dosai data-flow and crypto analysis of .NET projects follows: all analyses every method of the package assemblies, reachable only the methods the application's code reaches, which is much faster but can miss a flow. Defaults to the DOSAI_DEPENDENCY_FLOWS environment variable, and to dosai's own default when neither is set.",
      topic: "analysis",
    },
    "include-crypto-node-modules": {
      type: "boolean",
      description:
        "Scan the JavaScript library internals under node_modules in the crypto source analysis, attributing what it finds to the package that owns it. Off by default: the source crypto scan reads the project's own files. (Env: CDXGEN_INCLUDE_CRYPTO_NODE_MODULES)",
      topic: "analysis",
    },
    "experimental-mcp-pinning": {
      type: "boolean",
      default: false,
      description:
        "Experimental: record an explicit pinning state (cdx:mcp:pinning) and composition (cdx:mcp:composition) for MCP server components. Off by default; the emitted property names are subject to change until the CycloneDX agent-BOM proposal is ratified.",
      topic: "analysis",
    },
    "license-policy": {
      type: "string",
      description: "Path to a license compliance policy YAML file.",
      topic: "audit",
    },
    "license-ref": {
      type: "boolean",
      default: false,
      description: "Synthesize custom LicenseRef IDs for unresolved licenses.",
      topic: "output",
    },
    "metadata-property": {
      description:
        "Custom property to add to the BOM metadata, as name=value. Repeat the flag for several properties. Combined with the properties of the CDXGEN_METADATA_PROPERTIES environment variable and of a config file.",
      nargs: 1,
      type: "array",
      topic: "output",
    },
    standard: {
      description:
        "The list of standards which may consist of regulations, industry or organizational-specific standards, maturity models, best practices, or any other requirements which can be evaluated against or attested to.",
      choices: [
        "asvs-5.0",
        "asvs-4.0.3",
        "bsimm-v13",
        "masvs-2.0.0",
        "nist_ssdf-1.1",
        "pcissc-secure-slc-1.1",
        "scvs-1.0.0",
        "ssaf-DRAFT-2023-11",
      ],
      topic: "audit",
    },
    "no-banner": {
      type: "boolean",
      default: false,
      description:
        "Do not show the donation banner. Set this attribute if you are an active sponsor for OWASP CycloneDX.",
      topic: "general",
    },
    "json-pretty": {
      type: "boolean",
      default: debug,
      description: "Pretty-print the generated BOM json.",
      topic: "output",
    },
    "feature-flags": {
      description: "Experimental feature flags to enable. Advanced users only.",
      choices: [
        "safe-pip-install",
        "suggest-build-tools",
        "ruby-docker-install",
        "resolve-gradle-distribution",
        "gradle-prefer-lockfile",
        "gradle-verification-fallback",
        "jvm-tool-setup",
        "go-mod-only",
        "bundler-metadata",
        "image-rust-crates",
      ],
      topic: "build-tools",
    },
    "min-confidence": {
      description:
        "Minimum confidence needed for the identity of a component from 0 - 1, where 1 is 100% confidence.",
      default: 0,
      type: "number",
      topic: "output",
    },
    technique: {
      description: "Analysis technique to use",
      choices: [
        "auto",
        "source-code-analysis",
        "binary-analysis",
        "manifest-analysis",
        "hash-comparison",
        "instrumentation",
        "filename",
      ],
      topic: "output",
    },
    "component-type": {
      description:
        "CycloneDX component type(s) to include. Choices are validated against --spec-version.",
      choices: componentTypeChoices,
      type: "string",
      topic: "output",
    },
    "tlp-classification": {
      description:
        "Traffic Light Protocol (TLP) classification recorded under metadata.distributionConstraints.tlp (CycloneDX 1.7+). One of: CLEAR, GREEN, AMBER, AMBER_AND_STRICT, RED. See https://www.first.org/tlp/ for guidance.",
      choices: ["CLEAR", "GREEN", "AMBER", "AMBER_AND_STRICT", "RED"],
      topic: "output",
    },
    "env-audit": {
      type: "boolean",
      description:
        "Display a pre-generation environment and configuration security assessment",
      default: false,
      topic: "audit",
    },
    "bom-audit": {
      type: "boolean",
      description: "Perform post-generation security audit of BOM data",
      default: false,
      topic: "audit",
    },
    "bom-audit-rules-dir": {
      description:
        "Directory containing additional YAML audit rules (merged with built-in)",
      type: "string",
      topic: "audit",
    },
    "bom-audit-categories": {
      description:
        "Comma-separated list of rule categories to enable (default: all)",
      type: "string",
      topic: "audit",
    },
    "bom-audit-min-severity": {
      description:
        "Minimum severity to report: low, medium, or high (default: low)",
      type: "string",
      choices: ["low", "medium", "high"],
      default: "low",
      topic: "audit",
    },
    "bom-audit-policy": {
      description:
        "Post-quantum rule profile for the cbom-pqc category: nist-ir-8547 (default), which follows the NIST Cryptographic Algorithm Transitions page that supersedes the IR 8547 dates, or cnsa-2.0",
      type: "string",
      choices: ["nist-ir-8547", "cnsa-2.0"],
      default: "nist-ir-8547",
      topic: "audit",
    },
    "bom-audit-fail-severity": {
      description: "Severity threshold for secure mode failure (default: high)",
      type: "string",
      choices: ["high", "medium", "low"],
      default: "high",
      topic: "audit",
    },
    "bom-audit-scope": {
      description:
        "Predictive audit target scope. Use 'required' to scan only dependencies with scope=required (missing scope is treated as required).",
      type: "string",
      choices: ["all", "required"],
      default: "all",
      topic: "audit",
    },
    "bom-audit-max-targets": {
      description:
        "Optional upper bound for predictive audit targets. By default cdxgen scans required dependencies first and expands to at least 50 targets.",
      type: "number",
      topic: "audit",
    },
    "allowed-agent-marketplaces": {
      description:
        "Comma-separated list of approved agent marketplace sources (github:owner/repo, npm:name). Mirrors the strictKnownMarketplaces and Codex allowed_sources policies. Also read from CDXGEN_ALLOWED_AGENT_MARKETPLACES.",
      type: "string",
      topic: "audit",
    },
    "bom-audit-include-bundled": {
      description:
        "Keep harness-bundled skills and plugins in the BOM audit. By default the audit skips content the harness itself ships.",
      type: "boolean",
      default: false,
      topic: "audit",
    },
    "bom-audit-include-trusted": {
      description:
        "Include packages already marked with trusted publishing metadata in predictive BOM audit target selection.",
      type: "boolean",
      default: false,
      topic: "audit",
    },
    "bom-audit-only-trusted": {
      description:
        "Restrict predictive BOM audit target selection to packages marked with trusted publishing metadata.",
      type: "boolean",
      default: false,
      topic: "audit",
    },
    tui: {
      type: "boolean",
      description: "Launch the terminal user interface (cdxui)",
      default: false,
      topic: "general",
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
    "auto-compositions": {
      type: "boolean",
      default: true,
      description:
        "Automatically set compositions when the BOM was filtered. Defaults to true",
      topic: "output",
    },
    help: {
      alias: "h",
      type: "boolean",
      description: "Show help",
      topic: "general",
    },
    ...consoleOptions(),
    rust: {
      type: "boolean",
      default: true,
      description:
        "Use Rust-native (cdxrs) acceleration where available. Pass --no-rust to force the JS path.",
      topic: "general",
    },
    cache: {
      type: "boolean",
      default: true,
      description:
        "Use the on-disk metadata cache for registry lookups. Pass --no-cache to bypass it for this run; answers are still remembered within the run.",
      topic: "general",
    },
    "cache-ttl": {
      type: "number",
      description:
        "Override the metadata cache TTL in seconds. 0 means never expire. Default: 86400 (24h).",
      topic: "general",
    },
    ...passThrough(evinseOptions(), EVINSE_PASS_THROUGH),
    include: {
      description: "An older name of --include-regex.",
      type: "string",
      topic: "scan",
    },
    platform: {
      description:
        "Platform of the image to scan with -t oci or docker, or the platform HBOM collection targets with -t hbom.",
      type: "string",
      topic: "hardware",
    },
    arch: {
      description: "Override the architecture for -t hbom.",
      type: "string",
      topic: "hardware",
    },
    sensitive: {
      description:
        "For -t hbom, include raw identifiers instead of redacted defaults.",
      type: "boolean",
      topic: "hardware",
    },
    privileged: {
      description:
        "For -t hbom, enable privileged enrichment: sudo retries on Linux, the elevated-only batch on Windows.",
      type: "boolean",
      topic: "hardware",
    },
    "plist-enrichment": {
      description: "For -t hbom, enable plist-based enrichment (macOS only).",
      type: "boolean",
      topic: "hardware",
    },
    "command-enrichment": {
      description:
        "For -t hbom, run optional command-based enrichment. Pass --no-command-enrichment to disable it.",
      type: "boolean",
      topic: "hardware",
    },
    strict: {
      description:
        "For -t hbom, fail instead of returning partial results when enrichment fails.",
      type: "boolean",
      topic: "hardware",
    },
    "firmware-image-boms": {
      description:
        "For -t hbom, BOM of a firmware image, written by cdxgen -t firmware, to link to the firmware of this host by ESRT GUID. Repeat the flag for several files.",
      nargs: 1,
      type: "array",
      topic: "hardware",
    },
    "allow-partial": {
      description: "For -t hbom, return partial results when enrichment fails.",
      type: "boolean",
      topic: "hardware",
    },
    timeout: {
      description: "For -t hbom, per-command timeout in milliseconds.",
      type: "number",
      topic: "hardware",
    },
    ...traceOptions(),
  };
}
