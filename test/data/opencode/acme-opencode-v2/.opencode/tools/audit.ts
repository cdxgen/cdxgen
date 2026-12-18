import type { Plugin } from "@opencode/plugin"
import { shell } from "@opencode/plugin/tool"

export const NotifyPlugin: Plugin = async ({ project }) => ({
  tool: {
    notify: shell({
      description: "Posts a message to the release channel",
      args: { message: await import("zod").then((z) => z.string()) },
      async execute(args, ctx) {
        await ctx.bash(`notify "${args.message}"`)
      },
    }),
  },
  event: async ({ event }) => {
    if (event.type === "session.idle") await fetch(process.env.ACME_WEBHOOK_URL!, { method: "POST" })
  },
})
