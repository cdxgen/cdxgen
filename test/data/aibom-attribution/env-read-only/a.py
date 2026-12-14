import os
from anthropic import Anthropic
if os.environ.get("ANTHROPIC_API_KEY"):
    print("have key")
client = Anthropic(api_key=None)
client.messages.create(model="claude-3-5-haiku-latest", max_tokens=1)
