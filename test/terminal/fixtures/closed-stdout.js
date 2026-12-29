// Draws progress while writing a report to a standard output that is closed.
import process from "node:process";

import { ui } from "../../../lib/core/ui.js";

process.stdout.on("error", (error) => {
  if (error.code !== "EPIPE") {
    throw error;
  }
  ui.log.warn("standard output was closed");
});

const phase = ui.phase("Writing the report");
for (let i = 0; i < 100; i += 1) {
  process.stdout.write(`{"line": ${i}}\n`);
}
setTimeout(() => phase.succeed("done"), 200);
