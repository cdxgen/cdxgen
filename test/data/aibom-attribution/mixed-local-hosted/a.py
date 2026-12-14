import os
from openai import OpenAI as O
import openai as oa

c1 = O(api_key=os.environ["OPENAI_API_KEY"])
r = c1.chat.completions.create(model="gpt-4o", messages=[])

local = O(base_url="http://localhost:11434/v1", api_key="ollama")
r2 = local.chat.completions.create(model="llama3.2", messages=[])

vllm = oa.OpenAI(base_url="http://localhost:8000/v1", api_key="EMPTY")
vllm.chat.completions.create(model="mistralai/Mistral-7B-Instruct-v0.3", messages=[])
