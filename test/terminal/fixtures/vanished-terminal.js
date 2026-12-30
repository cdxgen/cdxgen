// A phase that goes on after its terminal is gone.
import { writeFileSync, writeSync } from "node:fs";
import { join } from "node:path";
import process from "node:process";
import { setTimeout as sleep } from "node:timers/promises";

import { ui } from "../../../lib/core/ui.js";

const terminalIsGone = () => {
  try {
    writeSync(2, " ");
    return false;
  } catch (error) {
    return error.code !== "EAGAIN";
  }
};

const phase = ui.phase("Scanning without a terminal");
while (!terminalIsGone()) {
  await sleep(20);
}
// Each turn of the event loop can report the failed write of the one before.
for (let i = 0; i < 10; i += 1) {
  ui.log.info(`step ${i}`);
  phase.detail(`step ${i}`);
  await sleep(20);
}
phase.succeed("done");
ui.stop();
await sleep(20);
writeFileSync(join(process.env.MARKER_DIR, "finished"), "");
