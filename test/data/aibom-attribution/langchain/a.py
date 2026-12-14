import os
from langchain_openai import ChatOpenAI
from langchain_anthropic import ChatAnthropic
from langchain_ollama import ChatOllama
a = ChatOpenAI(model="gpt-4o", temperature=0)
b = ChatAnthropic(model="claude-3-5-sonnet-latest")
c = ChatOllama(model="llama3.1")
d = ChatOpenAI(model=os.environ["MODEL"])
