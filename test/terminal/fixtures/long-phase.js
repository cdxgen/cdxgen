// A phase that runs until the user interrupts it.
import { ui } from "../../../lib/core/ui.js";

ui.phase("Waiting for Ctrl-C");
// The timer keeps the process alive.
setInterval(() => undefined, 600_000);
