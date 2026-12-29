/**
 * The command line of cdxi, which takes one BOM to load and no options.
 */
import process from "node:process";

import { describeArgumentProblems } from "./argumentChecks.js";

/** What cdxi prints for --help. */
const REPL_HELP = `Usage: cdxi [bom file or OCI reference]

Explore a BOM interactively. Type .help at the prompt for the commands.
`;

/**
 * Answer --help, and end the process with status 1 for an option or a second
 * argument, before anything is printed or loaded.
 *
 * @param {string[]} argv Arguments as typed, without the runtime and the script
 */
export function exitOnReplArguments(argv) {
  if (argv.includes("-h") || argv.includes("--help")) {
    process.stdout.write(REPL_HELP);
    process.exit(0);
  }
  const problems = describeArgumentProblems({
    command: "cdxi",
    argv,
    args: {},
    optionNames: ["help"],
    positionals: { max: 1 },
    given: argv.filter((token) => !token.startsWith("-")),
    helpHint: "cdxi --help",
  });
  if (problems.length) {
    process.stderr.write(`${problems.join("\n")}\n`);
    process.exit(1);
  }
}
