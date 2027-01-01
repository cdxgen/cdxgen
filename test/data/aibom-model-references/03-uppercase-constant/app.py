from openai import OpenAI

MODEL = "gpt-4o-mini"
client = OpenAI()
client.chat.completions.create(model=MODEL, messages=[])
