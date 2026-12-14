from openai import OpenAI
c = OpenAI(base_url="https://api.together.xyz/v1", api_key="x")
d = OpenAI(base_url="https://api.deepinfra.com/v1/openai", api_key="x")
c.chat.completions.create(model="meta-llama/Llama-3-70b-chat-hf")
d.chat.completions.create(model="gpt-oss-120b")
