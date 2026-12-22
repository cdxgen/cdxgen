#!/usr/bin/env node
// obom has an entry file of its own so that it keeps its name when the script is
// run by path, as the shims of npm on Windows and of pnpm everywhere do.
import { setCommandName } from "../lib/core/invocation.js";

setCommandName("obom");
await import("./cdxgen.js");
