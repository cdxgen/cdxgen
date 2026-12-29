import process from "node:process";

import {
  isKnownProjectType,
  knownProjectTypeNames,
  projectTypeList,
} from "../core/projectConfig.js";
import { escapeControlCharacters } from "../core/text.js";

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
 * Collect the options on a command line that a command does not declare.
 *
 * Only the names are returned. The value of a mistyped option can be a secret,
 * so it must not reach a message.
 *
 * @param {string[]} argv Arguments as typed, without the runtime and the script
 * @param {Set<string>} knownOptions Declared names and aliases, without dashes
 * @returns {{option: string, glued?: boolean}[]} Undeclared options as typed,
 *   without their values; `glued` marks a short option written with its value
 */
export function findUnknownOptions(argv, knownOptions) {
  const unknown = new Map();
  for (const token of argv) {
    if (token === "--") {
      break;
    }
    const dashes = token.startsWith("--") ? 2 : 1;
    if (!token.startsWith("-") || !/^[A-Za-z]/.test(token.slice(dashes))) {
      continue;
    }
    const option = token.split("=", 1)[0];
    const typed = option.slice(dashes);
    const name = knownOptions.has(typed) ? typed : toKebabCase(typed);
    const positive = name.startsWith("no-") ? name.slice(3) : name;
    if (knownOptions.has(name) || knownOptions.has(positive)) {
      continue;
    }
    // The parser reads -tjava as an option called "tjava", not as -t java.
    if (dashes === 1 && typed.length > 1 && knownOptions.has(typed[0])) {
      unknown.set(`-${typed[0]}`, { option: `-${typed[0]}`, glued: true });
      continue;
    }
    unknown.set(option, { option });
  }
  return [...unknown.values()];
}

/**
 * Say which paths a command cannot use.
 *
 * @param {string} command Command name
 * @param {unknown[]} given Positional arguments
 * @param {{max: number, commands?: string[]}} rule What the command takes
 * @returns {string|undefined} The message, or undefined when all are used
 */
function describeExtraPaths(command, given, rule) {
  const values = given.map((entry) => `${entry}`);
  if (rule.commands && values.length && !rule.commands.includes(values[0])) {
    const match = suggestName(values[0], rule.commands);
    return `Unknown ${command} command '${escapeControlCharacters(values[0])}'.${match ? ` Did you mean '${match}'?` : ""}`;
  }
  const extra = values.slice(rule.max);
  if (!extra.length) {
    return undefined;
  }
  const list = extra
    .map((entry) => `'${escapeControlCharacters(entry)}'`)
    .join(", ");
  return rule.max
    ? `${command} takes one ${rule.commands ? "command" : "path"}. Not used: ${list}.`
    : `${command} takes no path. Not used: ${list}.`;
}

/**
 * Describe the arguments that cannot be honoured: options and project types
 * the command does not know, and paths it has no use for.
 *
 * @param {Object} input Command line facts
 * @param {string} input.command Command name
 * @param {string[]} input.argv Arguments as typed, without the runtime and the script
 * @param {Object} input.args Parsed arguments
 * @param {Iterable<string>} input.optionNames Declared option names and aliases
 * @param {{max: number, commands?: string[]}} input.positionals Paths the command takes
 * @param {unknown[]} [input.given] Positional arguments, when not `args._`
 * @param {string} [input.helpHint] Command line that lists the options
 * @returns {string[]} One message per problem
 */
export function describeArgumentProblems({
  command,
  argv,
  args,
  optionNames,
  positionals,
  given = args._ || [],
  helpHint = `${command} --help all`,
}) {
  const messages = [];
  const knownOptions = new Set(optionNames);
  const longNames = [...knownOptions].filter(
    (name) => name.length > 1 && !/[A-Z]/.test(name),
  );
  for (const { option, glued } of findUnknownOptions(argv, knownOptions)) {
    if (glued) {
      messages.push(`Write a space between ${option} and its value.`);
      continue;
    }
    const name = toKebabCase(option.replace(/^--?/, ""));
    const negated = name.startsWith("no-");
    const match = suggestName(negated ? name.slice(3) : name, longNames);
    const suggestion = match
      ? ` Did you mean --${negated ? "no-" : ""}${match}?`
      : ` Run ${helpHint} to see the options.`;
    messages.push(
      `Unknown option ${escapeControlCharacters(option)}.${suggestion}`,
    );
  }
  const seenTypes = new Set();
  for (const [option, value] of [
    ["--type", knownOptions.has("exclude-type") ? args.type : undefined],
    ["--exclude-type", args.excludeType],
  ]) {
    for (const type of value === undefined ? [] : projectTypeList(value)) {
      if (isKnownProjectType(type) || seenTypes.has(type)) {
        continue;
      }
      seenTypes.add(type);
      const match = suggestName(type, knownProjectTypeNames());
      let advice = match ? ` Did you mean '${match}'?` : "";
      if (type.toLowerCase() === "cbom") {
        advice =
          " It is a command: run cbom, or add --include-crypto to another type.";
      }
      messages.push(
        `Unknown project type '${escapeControlCharacters(type)}' in ${option}.${advice} Project types are case-sensitive; see https://cdxgen.github.io/cdxgen/#/PROJECT_TYPES.`,
      );
    }
  }
  const extraPaths = describeExtraPaths(command, given, positionals);
  if (extraPaths) {
    messages.push(extraPaths);
  }
  return messages;
}

/**
 * The option names and aliases a yargs parser declares.
 *
 * @param {object} parser yargs instance
 * @returns {string[]} Names without dashes
 */
export function declaredOptionNames(parser) {
  const declared = parser.getOptions();
  return [
    ...Object.keys(declared.key),
    ...Object.keys(declared.alias),
    ...Object.values(declared.alias).flat(),
    "help",
    "version",
  ];
}

/**
 * End the process with status 1 when a command line has a mistake, naming each
 * one. Call this after parsing and before anything is read or written.
 *
 * @param {object} input Command line facts
 * @param {string} input.command Command name
 * @param {object} input.parser yargs instance that parsed the arguments
 * @param {Object} input.args Parsed arguments
 * @param {{max: number, commands?: string[]}} input.positionals Paths the command takes
 * @param {unknown[]} [input.given] Positional arguments, when not `args._`
 */
export function exitOnArgumentProblems({
  command,
  parser,
  args,
  positionals,
  given,
}) {
  const problems = describeArgumentProblems({
    command,
    argv: process.argv.slice(2),
    args,
    optionNames: declaredOptionNames(parser),
    positionals,
    given,
  });
  if (problems.length) {
    process.stderr.write(`${problems.join("\n")}\n`);
    process.exit(1);
  }
}
