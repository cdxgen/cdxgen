const { Ollama } = require("ollama");
const OpenAI = require("openai");
const ol = new Ollama({ host: "http://127.0.0.1:11434" });
ol.chat({ model: "qwen2.5", messages: [] });
const client = new OpenAI({ apiKey: process.env.OPENROUTER_API_KEY, baseURL: "https://openrouter.ai/api/v1" });
client.chat.completions.create({ model: "meta-llama/llama-3.1-70b-instruct", messages: [] });
