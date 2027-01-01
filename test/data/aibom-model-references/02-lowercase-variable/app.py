from openai import OpenAI

model = "gpt-4o-mini"
client = OpenAI()
client.chat.completions.create(model=model, messages=[])
