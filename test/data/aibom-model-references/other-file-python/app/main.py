from openai import OpenAI

from .config import CHAT_MODEL, Settings

client = OpenAI()
client.chat.completions.create(model=CHAT_MODEL, messages=[])
client.embeddings.create(model=Settings.embedder, input="x")
