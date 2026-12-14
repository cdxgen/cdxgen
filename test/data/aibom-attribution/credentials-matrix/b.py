import os, anthropic
from anthropic import Anthropic
from openai import AzureOpenAI
import litellm
from groq import Groq
from mistralai import Mistral

key = os.environ.get("ANTHROPIC_API_KEY")   # read but never passed
cl = Anthropic()
cl.messages.create(model="claude-sonnet-4-5", max_tokens=1)

az = AzureOpenAI(azure_endpoint="https://foo.openai.azure.com", api_key="sk-abcdefSECRETLITERAL123", api_version="2024")
az.chat.completions.create(model="my-gpt4-deployment", messages=[])

g = Groq(api_key=None)
g.chat.completions.create(model="llama-3.3-70b-versatile", messages=[])

litellm.completion(model="anthropic/claude-3-5-haiku", messages=[])
m = Mistral(api_key=cfg["mistral_key"])
m.chat.complete(model="mistral-large-latest", messages=[])
