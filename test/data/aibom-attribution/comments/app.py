from openai import OpenAI

# model = "gpt-3.5-turbo" in a comment
client = OpenAI()
"""
Docstring example: client.chat.completions.create(model="gpt-4-turbo")
"""
note = "pass model='gpt-4.1' to the client"
client.chat.completions.create(model="gpt-4o", messages=[])
