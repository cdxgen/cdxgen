/**
 * The help topics. Every option names one of them.
 */

/** Topics in the order the help lists them. */
export const HELP_TOPICS = Object.freeze([
  { id: "output", title: "Input and output" },
  { id: "scan", title: "What to scan" },
  { id: "build-tools", title: "Build tools", aliases: ["build"] },
  { id: "analysis", title: "Evidence and analysis" },
  { id: "audit", title: "Audit and compliance" },
  { id: "signing", title: "Signing", aliases: ["sign"] },
  { id: "dependency-track", title: "Dependency-Track", aliases: ["dt"] },
  { id: "tea", title: "Transparency Exchange (TEA)" },
  {
    id: "internal-packages",
    title: "Internal package names",
    aliases: ["internal"],
  },
  { id: "hardware", title: "Hardware inventory", aliases: ["hbom"] },
  { id: "tracing", title: "Dynamic tracing", aliases: ["trace"] },
  { id: "server", title: "Server mode" },
  { id: "general", title: "General" },
]);
