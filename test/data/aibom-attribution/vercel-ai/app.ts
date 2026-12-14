import OpenAI from "openai";
import Anthropic from "@anthropic-ai/sdk";
import { generateText } from "ai";
import { openai as oai } from "@ai-sdk/openai";
import { anthropic } from "@ai-sdk/anthropic";
// model: "gpt-3.5-turbo"  in a comment
/* const x = new OpenAI({ apiKey: "sk-comment" }); */
const o = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
const a = new Anthropic();
export class Svc {
  private client = new OpenAI({ baseURL: "http://localhost:11434/v1", apiKey: "ollama" });
  async go() {
    await this.client.chat.completions.create({ model: "llama3.2", messages: [] });
    await o.chat.completions.create({ model: "gpt-4o", messages: [] });
    await a.messages.create({ model: "claude-3-5-sonnet-latest", max_tokens: 1, messages: [] });
    await generateText({ model: oai("gpt-4o-mini"), prompt: "x" });
    await generateText({ model: anthropic("claude-3-haiku-20240307"), prompt: "x" });
  }
}
