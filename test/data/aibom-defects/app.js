import { pipeline } from "@huggingface/transformers";
import OpenAI from "openai";

const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
const completion = await client.chat.completions.create({
  model: "gpt-4o-mini",
  messages: [{ role: "user", content: "Say hello" }],
});
const classifier = await pipeline(
  "sentiment-analysis",
  "distilbert/distilbert-base-uncased-finetuned-sst-2-english",
);
