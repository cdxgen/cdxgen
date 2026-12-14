from openai import OpenAI
from anthropic import Anthropic
class App:
    def __init__(self):
        self.oai = OpenAI()
        self.cl = Anthropic()
    def run(self):
        self.cl.messages.create(model="claude-3-5-sonnet-latest")
        self.oai.chat.completions.create(model="gpt-4o")
def helper(client):
    return client.chat.completions.create(model="gpt-4o-mini")
