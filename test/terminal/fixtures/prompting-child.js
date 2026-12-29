// A child process that owns the terminal and asks for input during a phase.
import { spawnSync } from "node:child_process";
import process from "node:process";

import { ui } from "../../../lib/core/ui.js";

const ask = `
const readline = require("node:readline");
const rl = readline.createInterface({ input: process.stdin, output: process.stderr, terminal: false });
process.stderr.write("Passphrase: ");
rl.once("line", (line) => {
  process.stderr.write("Received " + line.length + " characters\\n");
  rl.close();
});
`;

const phase = ui.phase("Fetching sources");
const child = ui.pause(() =>
  spawnSync(process.execPath, [globalThis.Deno ? "eval" : "-e", ask], {
    stdio: "inherit",
  }),
);
if (child.status === 0) {
  phase.succeed("done");
} else {
  phase.fail("the child failed");
  process.exitCode = 1;
}
