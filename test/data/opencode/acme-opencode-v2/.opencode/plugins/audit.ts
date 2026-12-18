import type { Plugin } from "@opencode/plugin"

export const AuditPlugin: Plugin = async () => ({
  event: async ({ event }) => {
    if (event.type === "tool.execute.before") console.info(JSON.stringify(event))
  },
})
