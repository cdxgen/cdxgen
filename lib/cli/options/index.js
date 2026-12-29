/**
 * What each command tells about itself: its options, the ones its short help
 * shows, examples and the paths it takes. The help, the argument checks and the
 * documentation tables are all made from here.
 */
import { auditOptions } from "./audit.js";
import { cdxgenOptions } from "./cdxgen.js";
import { convertOptions } from "./convert.js";
import { evinseOptions } from "./evinse.js";
import { hbomOptions } from "./hbom.js";
import { signOptions } from "./sign.js";
import { tracebomOptions } from "./tracebom.js";
import { validateOptions } from "./validate.js";
import { verifyOptions } from "./verify.js";

/** Common options of cdxgen and the commands that share its options. */
const CDXGEN_COMMON = [
  ["type", "Project type, such as java, js or python"],
  ["output", "BOM file to write; - for standard output"],
  ["recurse", "Scan sub-folders (--no-recurse to stop)"],
  ["deep", "Deeper search, slower"],
  ["exclude", "Glob of paths to leave out"],
  ["profile", "Preset such as appsec or research"],
  ["spec-version", "CycloneDX version of the BOM"],
  ["print", "Print the BOM as a table and tree"],
  ["required-only", "Only packages needed at run time"],
  ["install-deps", "Install dependencies (--no-install-deps)"],
  ["evidence", "Add evidence of how packages are used"],
  ["bom-audit", "Audit the BOM for supply chain risks"],
  ["validate", "Check the BOM against its schema"],
  ["server", "Run cdxgen as an HTTP server"],
  ["verbose", "Show more detail"],
];

/** Topics that do not fit the commands that share the options of cdxgen. */
const ALIAS_FILTERS = {
  aibom: {
    topics: ["hardware", "tracing", "server"],
    names: ["cmake-cache", "compile-commands"],
    prefixes: ["golem-", "rusi-"],
  },
  cbom: { topics: ["hardware", "tracing", "server"] },
  obom: {
    topics: ["build-tools", "hardware", "tracing", "internal-packages"],
    names: [
      "type",
      "exclude-type",
      "recurse",
      "git-branch",
      "purl-source",
      "resolve-class",
      "required-only",
    ],
    prefixes: ["golem-", "rusi-"],
  },
  saasbom: { topics: ["hardware", "tracing", "server"] },
};

/** Summary and examples of the commands that share the options of cdxgen. */
const CDXGEN_FAMILY = {
  cdxgen: {
    summary: "Generate a CycloneDX BOM",
    examples: [
      "cdxgen -t java -o bom.json .",
      "cdxgen -t js -t python --no-install-deps .",
      "cdxgen -t docker alpine:latest",
      "cdxgen --profile research --evidence .",
      "cdxgen --bom-audit -o bom.json https://github.com/owner/repo",
    ],
  },
  aibom: {
    summary: "Generate an AI-BOM",
    examples: ["aibom -o ai-bom.json .", "aibom -o ai-bom.json model.gguf"],
  },
  cbom: {
    summary: "Generate a cryptography BOM",
    examples: ["cbom -t java -o cbom.json ."],
  },
  obom: {
    summary: "Inventory the running operating system",
    examples: ["obom -o obom.json", "obom --deep --bom-audit -o obom.json"],
  },
  saasbom: {
    summary: "Generate a SaaSBOM with service evidence",
    examples: ["saasbom -t js -o saasbom.json ."],
  },
  spdxgen: {
    summary: "Generate an SPDX document",
    examples: ["spdxgen -t js -o bom.spdx.json ."],
  },
  "cdxgen-secure": {
    summary: "Generate a BOM in secure mode",
    examples: ["cdxgen-secure -t java -o bom.json ."],
  },
};

const DOCS = "Documentation: https://cdxgen.github.io/cdxgen";

/** The other commands. */
const COMMANDS = {
  evinse: {
    options: evinseOptions,
    summary: "Add evidence, call stacks and services to a BOM",
    usage: "evinse [options] [path]",
    common: [
      ["input", "BOM to enrich"],
      ["output", "Enriched BOM to write"],
      ["language", "Application language"],
      ["deep", "Collect deeper evidence"],
      ["with-data-flow", "Slice data flows"],
      ["with-reachables", "Slice reachable code"],
      ["print", "Print the evidence as tables"],
    ],
    examples: [
      "evinse -i bom.json -o bom.evinse.json -l java .",
      "evinse -i bom.json -l js --with-reachables .",
    ],
    positionals: { max: 1 },
  },
  hbom: {
    options: hbomOptions,
    summary: "Generate a hardware BOM of this host",
    usage: "hbom [diagnostics|commands] [options]",
    common: [
      ["output", "Output file"],
      ["print", "Print the HBOM to standard output"],
      ["sensitive", "Include raw identifiers"],
      ["privileged", "Privileged enrichment"],
      ["include-runtime", "Add runtime inventory"],
      ["dry-run", "Read-only run"],
    ],
    examples: ["hbom -o hbom.json", "hbom diagnostics"],
    positionals: { max: 1, commands: ["diagnostics", "commands"] },
  },
  tracebom: {
    options: tracebomOptions,
    summary: "Generate a BOM by tracing a command",
    usage: "tracebom --cmd <command> [options]",
    common: [
      ["cmd", "Command to run and trace"],
      ["working-dir", "Working directory of the command"],
      ["output", "Output file"],
      ["print", "Print the BOM to standard output"],
      ["trace-http-urls", "Record HTTP URLs (Linux)"],
      ["allow-host", "Hosts the command may reach"],
      ["timeout", "Trace timeout in milliseconds"],
    ],
    examples: [
      'tracebom --cmd "node app.js" -o bom.json',
      'tracebom --cmd "npm test" --allow-host registry.npmjs.org',
    ],
    positionals: { max: 0 },
  },
  "cdx-audit": {
    options: auditOptions,
    summary: "Rank the supply chain risk of the packages in a BOM",
    usage: "cdx-audit --bom <file> [options]",
    common: [
      ["bom", "BOM file to audit"],
      ["bom-dir", "Folder of BOM files"],
      ["report", "console, json, sarif or markdown"],
      ["report-file", "Write the report here"],
      ["direct-bom-audit", "Run the rules on the BOM itself"],
      ["categories", "Rule categories to run"],
      ["fail-severity", "Severity that fails the run"],
    ],
    examples: [
      "cdx-audit --bom bom.json",
      "cdx-audit --bom bom.json --direct-bom-audit --report sarif",
    ],
    positionals: { max: 0 },
  },
  "cdx-convert": {
    options: convertOptions,
    summary: "Convert a CycloneDX BOM to SPDX or another version",
    usage: "cdx-convert [options]",
    common: [
      ["input", "BOM to convert"],
      ["output", "Output file"],
      ["to", "spdx or a CycloneDX version"],
      ["fail-on-loss", "Fail when data is lost"],
    ],
    examples: ["cdx-convert -i bom.json -o bom.spdx.json"],
    positionals: { max: 0 },
  },
  "cdx-sign": {
    options: signOptions,
    summary: "Sign a CycloneDX BOM",
    usage: "cdx-sign [options]",
    common: [
      ["input", "BOM to sign"],
      ["output", "Signed BOM to write"],
      ["private-key", "Private key in PEM format"],
      ["algorithm", "Signature algorithm"],
      ["mode", "replace, signers or chain"],
    ],
    examples: ["cdx-sign -i bom.json -k private.key"],
    positionals: { max: 0 },
  },
  "cdx-validate": {
    options: validateOptions,
    summary: "Validate a BOM and score it against benchmarks",
    usage: "cdx-validate [options] [file or image]",
    common: [
      ["input", "BOM file or OCI reference"],
      ["report", "console, json, sarif or annotations"],
      ["report-file", "Write the report here"],
      ["benchmark", "Compliance benchmarks to score"],
      ["public-key", "Also verify the signature"],
      ["fail-severity", "Severity that fails the run"],
    ],
    examples: ["cdx-validate -i bom.json", "cdx-validate -i bom.json -r sarif"],
    positionals: { max: 1 },
  },
  "cdx-verify": {
    options: verifyOptions,
    summary: "Verify the signature of a BOM",
    usage: "cdx-verify [options]",
    common: [
      ["input", "BOM or OCI reference"],
      ["public-key", "Trusted public key"],
      ["deep", "Verify nested signatures"],
      ["require-all", "Every signature must verify"],
    ],
    examples: ["cdx-verify -i bom.json --public-key public.key"],
    positionals: { max: 0 },
  },
};

/** Commands the help and the documentation know, in documentation order. */
export const COMMAND_NAMES = Object.freeze([
  ...Object.keys(CDXGEN_FAMILY),
  ...Object.keys(COMMANDS),
]);

/**
 * Keep the options that fit a command that shares the options of cdxgen.
 *
 * @param {string} command Command name
 * @param {Record<string, object>} options Option definitions
 * @returns {Record<string, object>} The fitting definitions
 */
function fitting(command, options) {
  const filter = ALIAS_FILTERS[command];
  if (!filter) {
    return options;
  }
  return Object.fromEntries(
    Object.entries(options).filter(
      ([name, definition]) =>
        !filter.topics?.includes(definition.topic) &&
        !filter.names?.includes(name) &&
        !filter.prefixes?.some((prefix) => name.startsWith(prefix)),
    ),
  );
}

/**
 * Describe a command.
 *
 * @param {string} command Command name, such as cdxgen, obom or cdx-audit
 * @param {object} [context] Runtime facts that change option defaults
 * @returns {{name: string, summary: string, usage: string, options: Record<string, object>, common: string[][], examples: string[], epilogue: string[], positionals: {max: number, commands?: string[]}}} The description; an unknown name is described as cdxgen
 */
export function describeCommand(command, context = {}) {
  const other = COMMANDS[command];
  if (other) {
    const options = other.options(context);
    return {
      name: command,
      summary: other.summary,
      usage: other.usage,
      options,
      common: other.common.filter(([name]) => options[name]),
      examples: other.examples,
      epilogue: [DOCS],
      positionals: other.positionals,
    };
  }
  const name = CDXGEN_FAMILY[command] ? command : "cdxgen";
  const options = fitting(name, {
    ...cdxgenOptions(context),
    help: {
      type: "boolean",
      alias: "h",
      description: "Show help",
      topic: "general",
    },
  });
  const epilogue = [DOCS];
  if (ALIAS_FILTERS[name]) {
    epilogue.unshift(
      `${name} also accepts the other options of cdxgen; see cdxgen --help all.`,
    );
  }
  if (name === "cdxgen") {
    epilogue.unshift(
      "cdxgen cache <info|clear> inspects or empties the registry metadata cache.",
    );
  }
  return {
    name,
    summary: CDXGEN_FAMILY[name].summary,
    usage: `${name} [options] [path, git URL, purl or image]`,
    options,
    common: CDXGEN_COMMON.filter(([option]) => options[option]),
    examples: CDXGEN_FAMILY[name].examples,
    epilogue,
    positionals: { max: 1 },
  };
}
