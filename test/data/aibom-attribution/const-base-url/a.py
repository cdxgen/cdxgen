import os
from openai import OpenAI
URL = "http://localhost:8000/v1"
client = OpenAI(base_url=URL)
client.chat.completions.create(model="Qwen/Qwen2.5-7B-Instruct", messages=[])
cfg = {"api_key": os.getenv("OPENAI_API_KEY")}
