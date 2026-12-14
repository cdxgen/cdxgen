const OpenAI = require("openai");
const client = new OpenAI({ apiKey: process.env.OPENROUTER_API_KEY, baseURL: "https://openrouter.ai/api/v1" });
client.chat.completions.create({ model: "meta-llama/llama-3.1-70b-instruct", messages: [] });
client.chat.completions.create({ model: "gpt-4o", messages: [] });
