import httpx

URL = "https://openrouter.ai/api/v1/chat/completions"
MODEL = "google/gemini-3-pro-preview"
httpx.post(URL, json={"model": MODEL, "messages": []})
