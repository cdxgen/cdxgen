from openai import OpenAI

chat_model = "gpt-4o-mini"
client = OpenAI()
client.chat.completions.create(model=chat_model, messages=[])
