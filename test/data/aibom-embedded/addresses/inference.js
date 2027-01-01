import OpenAI from "openai";

const local = new OpenAI({ baseURL: "http://localhost:8080", apiKey: "none" });
const studioUrl = "http://localhost:1234/v1";
fetch("http://localhost:8000/v1/chat/completions");
console.log("Listening on http://localhost:11434\nStart a chat");
fetch("https://api.mistral.ai/v1/ocr");
