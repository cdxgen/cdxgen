import { createAnthropic } from "@ai-sdk/anthropic"
import { createGroq } from "@ai-sdk/groq"
import { createOpenAI } from "@ai-sdk/openai"
import { createOpenAICompatible } from "@ai-sdk/openai-compatible"
import { generateText } from "ai"

const env = process.env

// The OpenAI-compatible clients below point at hosts outside cdxgen's 27-row table.
const minimax = createOpenAICompatible({
  name: "minimax",
  baseURL: env.MINIMAX_BASE_URL ?? "https://api.minimax.io/v1",
  apiKey: env.MINIMAX_API_KEY,
})
const venice = createOpenAICompatible({ name: "venice", baseURL: "https://api.venice.ai/api/v1", apiKey: env.VENICE_API_KEY })
const moonshot = createOpenAICompatible({ name: "moonshot", baseURL: "https://api.moonshot.ai/v1", apiKey: env.MOONSHOT_API_KEY })
const cerebras = createOpenAICompatible({ name: "cerebras", baseURL: "https://api.cerebras.ai/v1", apiKey: env.CEREBRAS_API_KEY })
const zai = createOpenAICompatible({ name: "zai", baseURL: "https://api.z.ai/api/paas/v4", apiKey: env.ZHIPU_API_KEY })

export const summarise = (text: string) => generateText({ model: minimax("MiniMax-M2"), prompt: text })
export const draft = (text: string) => generateText({ model: venice("openai-gpt-oss-120b"), prompt: text })
export const translate = (text: string) => generateText({ model: moonshot("kimi-k2.7-code"), prompt: text })
export const classify = (text: string) => generateText({ model: cerebras("gpt-oss-120b"), prompt: text })
export const review = (text: string) => generateText({ model: zai("glm-5.3"), prompt: text })

const openai = createOpenAI({ apiKey: env.OPENAI_API_KEY })
const anthropic = createAnthropic({ apiKey: env.ANTHROPIC_API_KEY })
const groq = createGroq({ apiKey: env.GROQ_API_KEY })
export const quick = () => generateText({ model: openai("gpt-5.2") })
export const deep = () => generateText({ model: anthropic("claude-sonnet-4-5") })
export const fast = () => generateText({ model: groq("llama-3.3-70b-versatile") })
