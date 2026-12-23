#!/usr/bin/env node
// spdxgen has an entry file of its own so that it keeps its name when the script is
// run by path, as the shims of npm on Windows and of pnpm everywhere do.
import "../lib/core/directoryOrder.js";

import { setCommandName } from "../lib/core/invocation.js";

setCommandName("spdxgen");
await import("./cdxgen.js");
