from openai import OpenAI
c = OpenAI(base_url="http://gpu-box.corp.example.com:11434/v1", api_key="x")
c.chat.completions.create(model="llama3.2")
