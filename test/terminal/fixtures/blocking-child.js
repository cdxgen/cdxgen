// A phase that is running while a child process blocks the main thread.
import { spawnSync } from "node:child_process";
import process from "node:process";

import { ui } from "../../../lib/core/ui.js";

const phase = ui.phase("Resolving dependencies");
spawnSync(process.execPath, [
  ...(globalThis.Deno ? ["eval"] : ["-e"]),
  "setTimeout(() => {}, 2000)",
]);
phase.succeed("done");
