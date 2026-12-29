/**
 * Render the help of the commands: a short screen, one topic, everything, or
 * the options that mention a word.
 */
import process from "node:process";

import { escapeControlCharacters } from "../core/text.js";
import { suggestName } from "./argumentChecks.js";
import { describeCommand } from "./options/index.js";
import { HELP_TOPICS } from "./options/topics.js";

/** Widest line the help is wrapped to. */
const MAX_COLUMNS = 100;

/** Column the descriptions of the short help start at. */
const SHORT_COLUMN = 28;

/**
 * Find a request for help on a command line.
 *
 * @param {string[]} argv Arguments as typed, without the runtime and the script
 * @returns {{term?: string, path?: string}|null} null when no help is asked;
 *   `term` is the topic or word after the flag, `path` a path given there
 */
export function parseHelpRequest(argv) {
  const end = argv.indexOf("--");
  const tokens = end === -1 ? argv : argv.slice(0, end);
  const index = tokens.findIndex(
    (token) =>
      token === "-h" || token === "--help" || token.startsWith("--help="),
  );
  if (index === -1) {
    return null;
  }
  const word = tokens[index].startsWith("--help=")
    ? tokens[index].slice("--help=".length)
    : tokens[index + 1];
  if (!word || word.startsWith("-") || word === "true") {
    return {};
  }
  // A path is never a topic; it is reported as not scanned.
  if (word.startsWith(".") || word.includes("/") || word.includes("\\")) {
    return { path: word };
  }
  return { term: word };
}

/**
 * Break a text into lines no longer than the width, at spaces.
 *
 * @param {string} text Text to wrap
 * @param {number} width Longest line
 * @returns {string[]} The lines
 */
function wrap(text, width) {
  const lines = [];
  let line = "";
  for (const word of `${text || ""}`.split(/\s+/)) {
    if (!word) {
      continue;
    }
    if (line && line.length + 1 + word.length > width) {
      lines.push(line);
      line = word;
    } else {
      line = line ? `${line} ${word}` : word;
    }
  }
  if (line) {
    lines.push(line);
  }
  return lines;
}

/**
 * The way an option is typed, such as `-t, --type <value>`.
 *
 * @param {string} name Option name
 * @param {object} definition yargs definition
 * @returns {string} The flag text
 */
export function formatFlags(name, definition) {
  const aliases = [definition.alias ?? []].flat();
  const short = aliases.filter((alias) => alias.length === 1);
  const long = [name, ...aliases.filter((alias) => alias.length > 1)];
  const flags = [
    ...short.map((alias) => `-${alias}`),
    ...long.map((alias) => `--${alias}`),
  ].join(", ");
  if (definition.type === "boolean" || definition.count) {
    return flags;
  }
  return `${flags} <${definition.type === "number" ? "number" : "value"}>`;
}

/**
 * Describe an option in full: its text, choices and default.
 *
 * @param {object} definition yargs definition
 * @returns {string} The description
 */
export function formatDescription(definition) {
  const parts = [definition.description || ""];
  if (definition.choices) {
    parts.push(`Choices: ${definition.choices.join(", ")}.`);
  }
  const fallback = definition.defaultDescription ?? definition.default;
  const stated = /default/i.test(definition.description || "");
  if (!stated && ![undefined, "", false, 0].includes(fallback)) {
    parts.push(`Default: ${fallback}.`);
  }
  return parts.join(" ").trim();
}

/**
 * Render a list of options, each as its flags followed by the description.
 *
 * @param {Array<[string, object]>} entries Option names and definitions
 * @param {number} columns Line width
 * @returns {string[]} The lines
 */
function renderOptions(entries, columns) {
  return entries.flatMap(([name, definition]) => [
    `  ${formatFlags(name, definition)}`,
    ...wrap(formatDescription(definition), columns - 6).map(
      (line) => `      ${line}`,
    ),
  ]);
}

/**
 * The topics a command has options in, with their entries.
 *
 * @param {Record<string, object>} options Option definitions
 * @returns {Array<{id: string, title: string, aliases?: string[], entries: Array<[string, object]>}>} Topics in listing order
 */
export function topicsOf(options) {
  const entries = Object.entries(options);
  return HELP_TOPICS.map((topic) => ({
    ...topic,
    entries: entries.filter(([, definition]) => definition.topic === topic.id),
  })).filter((topic) => topic.entries.length);
}

/**
 * Render the short help: the common options and examples.
 *
 * @param {object} command Command description
 * @param {number} columns Line width
 * @returns {string[]} The lines
 */
function renderShort(command, columns) {
  const lines = [`Usage: ${command.usage}`, `${command.summary}.`, ""];
  lines.push("Common options:");
  for (const [name, text] of command.common) {
    const flags = `  ${formatFlags(name, command.options[name])}`;
    const room = columns - SHORT_COLUMN;
    const [first = "", ...rest] = wrap(text, room);
    if (flags.length >= SHORT_COLUMN) {
      lines.push(flags, `${" ".repeat(SHORT_COLUMN)}${first}`);
    } else {
      lines.push(`${flags.padEnd(SHORT_COLUMN)}${first}`);
    }
    lines.push(...rest.map((line) => `${" ".repeat(SHORT_COLUMN)}${line}`));
  }
  lines.push("", "Examples:", ...command.examples.map((line) => `  ${line}`));
  lines.push("", "More help:");
  const ids = topicsOf(command.options).map((topic) => topic.id);
  lines.push(
    ...wrap(
      `${command.name} --help <topic>, where the topic is ${ids.join(", ")}.`,
      columns - 2,
    ).map((line) => `  ${line}`),
    `  ${command.name} --help all lists every option.`,
    `  ${command.name} --help <word> searches, for example --help license.`,
    ...command.epilogue.flatMap((line) => wrap(line, columns)),
  );
  return lines;
}

/**
 * Render the help that was asked for.
 *
 * @param {string} commandName Command, such as cdxgen or cdx-audit
 * @param {{term?: string, path?: string}} request What followed --help
 * @param {object} [settings]
 * @param {number} [settings.columns] Terminal width
 * @param {object} [settings.context] Runtime facts that change option defaults
 * @param {string} [settings.name] Name the command was invoked as, shown in the
 *   usage line and the hints
 * @returns {{text: string, found: boolean}} The text; `found` is false when the
 *   word matched neither a topic nor an option
 */
export function renderHelp(commandName, request, settings = {}) {
  const columns = Math.max(40, Math.min(MAX_COLUMNS, settings.columns || 80));
  const described = describeCommand(commandName, settings.context);
  const command = settings.name
    ? {
        ...described,
        name: settings.name,
        usage: described.usage.replace(described.name, settings.name),
      }
    : described;
  const topics = topicsOf(command.options);
  const done = (lines, found = true) => ({
    text: lines.join("\n"),
    found,
  });
  const word = request.term?.toLowerCase();
  if (!word) {
    const lines = renderShort(command, columns);
    if (request.path) {
      lines.push(
        "",
        `'${escapeControlCharacters(request.path)}' was not scanned: --help only prints help.`,
      );
    }
    return done(lines);
  }
  if (word === "all") {
    return done(
      topics.flatMap((topic) => [
        `${topic.title} (--help ${topic.id}):`,
        ...renderOptions(topic.entries, columns),
        "",
      ]),
    );
  }
  const topic = topics.find(
    (entry) => entry.id === word || entry.aliases?.includes(word),
  );
  if (topic) {
    return done([
      `${topic.title} options of ${command.name}:`,
      ...renderOptions(topic.entries, columns),
    ]);
  }
  const needle = word.replace(/^-+/, "");
  const matches = topics.flatMap((entry) => {
    const found = entry.entries.filter(([name, definition]) =>
      `${formatFlags(name, definition)} ${formatDescription(definition)}`
        .toLowerCase()
        .includes(needle),
    );
    return found.length
      ? [`${entry.title}:`, ...renderOptions(found, columns), ""]
      : [];
  });
  const shown = escapeControlCharacters(request.term);
  if (needle && matches.length) {
    return done([
      `Options of ${command.name} that mention '${shown}':`,
      ...matches,
    ]);
  }
  const names = topics.flatMap((entry) => [entry.id, ...(entry.aliases || [])]);
  const close = suggestName(needle, [...names, "all"]);
  return done(
    [
      `No help topic or option matches '${shown}'.${close ? ` Did you mean ${command.name} --help ${close}?` : ""}`,
      `Topics: ${topics.map((entry) => entry.id).join(", ")}, all.`,
    ],
    false,
  );
}

/**
 * Print help and end the process when the command line asks for it. Call this
 * before the arguments are parsed, so that nothing else runs.
 *
 * @param {string} commandName Command, such as cdxgen or cdx-audit
 * @param {object} [context] Runtime facts that change option defaults
 * @param {string} [name] Name the command was invoked as
 */
export function exitOnHelpRequest(commandName, context, name) {
  const request = parseHelpRequest(process.argv.slice(2));
  if (!request) {
    return;
  }
  const { text, found } = renderHelp(commandName, request, {
    columns: process.stdout.columns,
    context,
    name,
  });
  (found ? process.stdout : process.stderr).write(`${text}\n`);
  process.exit(found ? 0 : 1);
}
