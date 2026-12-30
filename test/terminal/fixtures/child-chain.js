// Two child processes in a row without a turn of the event loop in between. The
// first one blocks for long enough that a signal has to end it or cdxgen, and
// each leaves a marker file.
import process from "node:process";

import { safeSpawnSync } from "../../../lib/core/fs.js";
import { ui } from "../../../lib/core/ui.js";

const { CHILD_SENDS, MARKER_DIR } = process.env;
const mark = (name) => `: > '${MARKER_DIR}/${name}'`;
// The child runs, so the main thread is blocked from here on.
const announce = CHILD_SENDS
  ? `kill -s ${CHILD_SENDS} $PPID`
  : "printf 'The child is blocking' > /dev/tty";

const phase = ui.phase("Resolving dependencies");
safeSpawnSync("sh", ["-c", ":"]);
safeSpawnSync("sh", [
  "-c",
  `${mark("blocking")}; ${announce}; sleep 30; ${mark("first-ended")}`,
]);
safeSpawnSync("sh", ["-c", mark("second-started")]);
phase.succeed("done");
