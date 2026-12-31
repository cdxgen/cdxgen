/**
 * Options of the cdx-audit command.
 */
import { INTERNAL_PACKAGE_OPTIONS } from "../../core/internalPackageOptions.js";
import { consoleOptions } from "./shared.js";

/**
 * Declare the options of the cdx-audit command
 *
 * @returns {Record<string, object>} yargs option definitions, each with a `topic`
 */
export function auditOptions() {
  return {
    bom: {
      description: "Path to a CycloneDX JSON BOM file.",
      type: "string",
      topic: "output",
    },
    "bom-dir": {
      description: "Directory containing one or more CycloneDX JSON BOM files.",
      type: "string",
      topic: "output",
    },
    "workspace-dir": {
      description:
        "Optional directory to reuse git clones for purl-to-source enrichment. With --direct-bom-audit, the git history under this directory is also read for AI provenance.",
      type: "string",
      topic: "output",
    },
    "reports-dir": {
      description:
        "Optional directory to store generated per-purl SBOMs and findings.",
      type: "string",
      topic: "output",
    },
    "direct-bom-audit": {
      default: false,
      description:
        "Evaluate audit rules directly against the supplied BOM(s) instead of running only the predictive dependency audit.",
      type: "boolean",
      topic: "audit",
    },
    "ai-provenance": {
      default: true,
      description:
        "Detect AI/LLM/agent authorship and tool-use signals during audit. Enabled by default. Pass --no-ai-provenance to disable.",
      type: "boolean",
      topic: "audit",
    },
    "git-ai-notes-ref": {
      type: "string",
      default: "refs/notes/ai",
      description:
        "Git notes reference path for git-ai line-level attribution. AI human-oversight / process-rigor evaluation runs automatically alongside AI provenance. Set GITHUB_TOKEN / GITLAB_TOKEN to enrich with pull/merge request review data.",
      topic: "audit",
    },
    "rules-dir": {
      description:
        "Directory containing additional YAML audit rules (merged with built-in). Applies to direct BOM audit and predictive child-SBOM rule evaluation.",
      type: "string",
      topic: "audit",
    },
    report: {
      choices: ["console", "json", "sarif", "markdown"],
      default: "console",
      description: "Output format.",
      topic: "output",
    },
    "report-file": {
      alias: "o",
      description: "Write the report to this file. Defaults to stdout.",
      type: "string",
      topic: "output",
    },
    categories: {
      description:
        "Comma-separated rule categories. In predictive mode this applies to generated child SBOMs (default: ai-agent, ci-permission, dependency-source, package-integrity). In direct BOM audit mode it applies to the supplied BOM(s) themselves (default: obom-runtime for OBOMs, all categories otherwise).",
      type: "string",
      topic: "audit",
    },
    "min-severity": {
      choices: ["low", "medium", "high", "critical"],
      default: "low",
      description:
        "Minimum final target severity to include in console, SARIF or markdown output.",
      type: "string",
      topic: "audit",
    },
    "fail-severity": {
      choices: ["low", "medium", "high", "critical"],
      default: "high",
      description:
        "Exit with code 3 when any target reaches this final severity or above.",
      type: "string",
      topic: "audit",
    },
    "max-targets": {
      description:
        "Optional safety limit for the number of unique npm/PyPI purls to analyze.",
      type: "number",
      topic: "audit",
    },
    scope: {
      choices: ["all", "required"],
      default: "all",
      description:
        "Target selection scope. Use 'required' to scan only components with CycloneDX scope=required (missing scope is treated as required).",
      type: "string",
      topic: "audit",
    },
    "include-trusted": {
      default: false,
      description:
        "Include packages already marked with trusted publishing metadata in predictive audit target selection.",
      type: "boolean",
      topic: "audit",
    },
    "only-trusted": {
      default: false,
      description:
        "Restrict predictive audit target selection to packages marked with trusted publishing metadata.",
      type: "boolean",
      topic: "audit",
    },
    "prioritize-direct-runtime": {
      default: true,
      description:
        "Prioritize direct runtime dependencies ahead of optional, development-only, or platform-specific transitive packages during target selection.",
      type: "boolean",
      topic: "audit",
    },
    "allowlist-file": {
      description:
        "Optional JSON array or newline-delimited file of purl prefixes to exclude from predictive audit target selection in addition to the built-in well-known allowlist.",
      type: "string",
      topic: "audit",
    },
    "private-namespace": {
      description:
        "Comma-separated private package namespaces or name prefixes; repeat the option to add more. An npm scope (@acme, or acme for a scoped package) matches that scope exactly; other names match exactly or at a -, _, . or / boundary, PyPI names after PEP 503 normalisation and Cargo names with _ read as -. In direct BOM audit mode the public registry is asked about each matching name and one it holds is reported as a dependency-confusion finding. Predictive mode only marks the matching components and counts them in its summary; it does not ask the public registries, so it reports no finding for them.",
      type: "string",
      topic: "audit",
    },
    "fetch-registry-metadata": {
      default: false,
      description:
        "Direct BOM audit mode: look the BOM's npm, PyPI and Cargo components up in their registries before the rules run, so the rules that read registry metadata (deprecation, yanked releases, missing versions, package age) can evaluate a BOM generated without it. Makes network requests; ignored with --offline.",
      type: "boolean",
      topic: "audit",
    },
    offline: {
      default: false,
      description:
        "Run without any network access. Direct BOM audit mode skips the registry lookups, the OCI registry probes and the forge API requests of AI oversight, and still reads the local git history for AI provenance; predictive mode plans its targets and reports every target as skipped with the reason.",
      type: "boolean",
      topic: "audit",
    },
    "time-budget-minutes": {
      description:
        "Stop starting new work once this many minutes have passed since the run began. The clock covers the registry lookups too. Predictive mode reports the targets it did not start as skipped and skips default-branch rechecks; direct BOM audit mode skips the remaining registry and public-registry lookups. The summary sets timeBudgetExhausted and counts what was cut.",
      type: "number",
      topic: "audit",
    },
    "skip-default-branch-recheck": {
      default: false,
      description:
        "Skip rechecking critical/high findings against the default branch to detect issues already fixed upstream.",
      type: "boolean",
      topic: "audit",
    },
    policy: {
      default: "nist-ir-8547",
      description:
        "Post-quantum rule profile for the cbom-pqc category: nist-ir-8547 (default), which follows the NIST Cryptographic Algorithm Transitions page that supersedes the IR 8547 dates, or cnsa-2.0. The profile selects which pack rules apply; every other category is unaffected.",
      type: "string",
      choices: ["nist-ir-8547", "cnsa-2.0"],
      topic: "audit",
    },
    "license-policy": {
      description:
        "Path to a license compliance policy YAML file. Evaluates every component license in the BOM(s) and reports prohibited and warning-level violations as a separate table. Error-level (prohibited) violations cause a non-zero exit.",
      type: "string",
      topic: "audit",
    },
    introspect: {
      description:
        "Include a build-fidelity introspection verdict for each audited BOM. The BOM was not generated by this run, so the verdict rests on BOM structure alone.",
      type: "boolean",
      topic: "audit",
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
    output: {
      description: "An older name of --report-file.",
      type: "string",
      topic: "output",
    },
    ...consoleOptions(),
  };
}
