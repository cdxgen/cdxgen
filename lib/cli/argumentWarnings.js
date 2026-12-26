import { isKnownProjectType, projectTypeList } from "../core/projectConfig.js";

/**
 * Prefixes of the options that cdxgen hands to a helper without declaring them
 * itself. They have an effect, so they are not reported.
 */
const PASS_THROUGH_PREFIXES = ["golem-", "rusi-", "trace-"];

/**
 * Options of the hbom command that `cdxgen -t hbom` also reads without
 * declaring them.
 */
const HBOM_OPTIONS = [
  "allow-partial",
  "arch",
  "command-enrichment",
  "platform",
  "plist-enrichment",
  "privileged",
  "sensitive",
  "strict",
  "timeout",
];

/** Longest name a suggestion is looked up for. */
const MAX_SUGGESTION_LENGTH = 64;

/**
 * Count the single-character edits between two short texts, where swapping two
 * neighbouring characters is one edit.
 *
 * @param {string} left First text
 * @param {string} right Second text
 * @returns {number} Number of edits
 */
function editDistance(left, right) {
  let beforePrevious = [];
  let previous = Array.from({ length: right.length + 1 }, (_, i) => i);
  for (let i = 1; i <= left.length; i++) {
    const current = [i];
    for (let j = 1; j <= right.length; j++) {
      const cost = left[i - 1] === right[j - 1] ? 0 : 1;
      current[j] = Math.min(
        previous[j] + 1,
        current[j - 1] + 1,
        previous[j - 1] + cost,
      );
      if (
        i > 1 &&
        j > 1 &&
        left[i - 1] === right[j - 2] &&
        left[i - 2] === right[j - 1]
      ) {
        current[j] = Math.min(current[j], beforePrevious[j - 2] + 1);
      }
    }
    beforePrevious = previous;
    previous = current;
  }
  return previous[right.length];
}

/**
 * Find the known name a mistyped one most likely stands for.
 *
 * @param {string} name Name as typed
 * @param {Iterable<string>} candidates Known names
 * @returns {string|undefined} The closest name, or undefined when none is close
 */
export function suggestName(name, candidates) {
  if (!name || name.length > MAX_SUGGESTION_LENGTH) {
    return undefined;
  }
  const typed = name.toLowerCase();
  const allowed = typed.length < 5 ? 1 : 2;
  let best;
  let bestDistance = allowed + 1;
  for (const candidate of candidates) {
    if (Math.abs(candidate.length - typed.length) > allowed) {
      continue;
    }
    const distance = editDistance(typed, candidate.toLowerCase());
    if (distance < bestDistance) {
      best = candidate;
      bestDistance = distance;
    }
  }
  return best;
}

function toKebabCase(name) {
  return name.replace(/[A-Z]/g, (char) => `-${char.toLowerCase()}`);
}

/**
 * Collect the options on a command line that cdxgen does not declare.
 *
 * Only the names are returned. The value of a mistyped option can be a secret,
 * so it must not reach a message.
 *
 * @param {string[]} argv Arguments as typed, without the runtime and the script
 * @param {Set<string>} knownOptions Declared names and aliases, without dashes
 * @returns {string[]} Undeclared options as typed, without their values
 */
export function findUnknownOptions(argv, knownOptions) {
  const unknown = new Set();
  for (const token of argv) {
    if (token === "--") {
      break;
    }
    const dashes = token.startsWith("--") ? 2 : 1;
    if (!token.startsWith("-") || !/^[A-Za-z]/.test(token.slice(dashes))) {
      continue;
    }
    // Only the letter of a short option is kept: the rest can be its value.
    const option = dashes === 1 ? token.slice(0, 2) : token.split("=", 1)[0];
    const typed = option.slice(dashes);
    const name = knownOptions.has(typed) ? typed : toKebabCase(typed);
    const positive = name.startsWith("no-") ? name.slice(3) : name;
    if (
      knownOptions.has(name) ||
      knownOptions.has(positive) ||
      HBOM_OPTIONS.includes(positive) ||
      PASS_THROUGH_PREFIXES.some((prefix) => positive.startsWith(prefix))
    ) {
      continue;
    }
    unknown.add(option);
  }
  return [...unknown];
}

/**
 * Describe the arguments that will not do what the operator most likely
 * expects: options and project types cdxgen does not know, and paths after the
 * first.
 *
 * @param {Object} input Command line facts
 * @param {string[]} input.argv Arguments as typed, without the runtime and the script
 * @param {Object} input.args Parsed arguments
 * @param {Iterable<string>} input.optionNames Declared option names and aliases
 * @param {Iterable<string>} input.projectTypeNames Known project type names
 * @returns {string[]} One message per problem
 */
export function describeArgumentProblems({
  argv,
  args,
  optionNames,
  projectTypeNames,
}) {
  const messages = [];
  const knownOptions = new Set(optionNames);
  const longNames = [...knownOptions].filter(
    (name) => name.length > 1 && !/[A-Z]/.test(name),
  );
  for (const option of findUnknownOptions(argv, knownOptions)) {
    const name = toKebabCase(option.replace(/^--?/, ""));
    const negated = name.startsWith("no-");
    const match = suggestName(negated ? name.slice(3) : name, longNames);
    const suggestion = match
      ? ` Did you mean --${negated ? "no-" : ""}${match}?`
      : " Run with --help to see the options.";
    messages.push(
      `Unknown option ${option}. It may have no effect, and a path after it is taken as its value.${suggestion}`,
    );
  }
  const seenTypes = new Set();
  for (const [option, value] of [
    ["--type", args.type],
    ["--exclude-type", args.excludeType],
  ]) {
    for (const type of value === undefined ? [] : projectTypeList(value)) {
      if (isKnownProjectType(type) || seenTypes.has(type)) {
        continue;
      }
      seenTypes.add(type);
      const match = suggestName(type, projectTypeNames);
      messages.push(
        `Unknown project type '${type}' in ${option}.${match ? ` Did you mean '${match}'?` : ""} Project types are case-sensitive; see https://cdxgen.github.io/cdxgen/#/PROJECT_TYPES.`,
      );
    }
  }
  const extraPaths = (args._ || []).slice(1);
  if (extraPaths.length) {
    messages.push(
      `Only '${args._[0]}' is scanned. cdxgen takes one path, so ${extraPaths.length === 1 ? "this argument is" : "these arguments are"} not used: ${extraPaths.map((entry) => `'${entry}'`).join(", ")}.`,
    );
  }
  return messages;
}
