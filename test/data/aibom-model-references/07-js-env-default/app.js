import OpenAI from "openai";
const client = new OpenAI();
await client.chat.completions.create({
  model: process.env.OPENAI_MODEL || "gpt-4o-mini",
  messages: [],
});
