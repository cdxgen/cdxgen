from openai import OpenAI

MODEL = "gpt-4o-mini"
OpenAI().chat.completions.create(model=MODEL, messages=[])
