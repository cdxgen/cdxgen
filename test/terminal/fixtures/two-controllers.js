// Two live regions at once, each with signal listeners of its own.
import { createUi } from "../../../lib/core/ui.js";

createUi().phase("First region");
createUi().phase("Second region");
// The timer keeps the process alive.
setInterval(() => undefined, 600_000);
