import os

from ollama import Client

c = Client(
    host="https://ollama.com",
    headers={"Authorization": "Bearer " + os.environ["OLLAMA_API_KEY"]},
)
c.chat(model="gpt-oss:120b", messages=[])
