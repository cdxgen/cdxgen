import OpenAI from "openai";
import { MODELS } from "./models.js";

const client = new OpenAI();
export const ask = (content: string) =>
  client.chat.completions.create({
    model: MODELS.smart,
    messages: [{ role: "user", content }],
  });
