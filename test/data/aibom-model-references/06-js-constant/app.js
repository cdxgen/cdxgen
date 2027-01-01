import OpenAI from "openai";
const MODEL = "gpt-4o-mini";
const client = new OpenAI();
await client.chat.completions.create({ model: MODEL, messages: [] });
