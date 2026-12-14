from openai import OpenAI as Client
from anthropic import Anthropic as Claude
cl = Claude()
oc = Client()
cl.messages.create(model="claude-3-5-sonnet-latest")
oc.chat.completions.create(model="gpt-4o")
