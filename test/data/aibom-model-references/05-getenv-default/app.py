import os

from openai import OpenAI

client = OpenAI()
client.chat.completions.create(
    model=os.getenv("OPENAI_MODEL", "gpt-4o-mini"), messages=[]
)
