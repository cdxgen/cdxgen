import Anthropic from "@anthropic-ai/sdk";
// model: "claude-2.1"  in a comment
/* const old = await a.messages.create({ model: "claude-instant-1" }); */
const a = new Anthropic();
const re = /model: "claude-1"/u;
await a.messages.create({ model: "claude-3-5-sonnet-latest", max_tokens: 1, messages: [] });
