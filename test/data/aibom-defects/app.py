import os
import pickle

import torch
from openai import OpenAI
from transformers import AutoModelForCausalLM, AutoTokenizer, pipeline

client = OpenAI(api_key=os.environ.get("OPENAI_API_KEY"))
response = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Say hello"}],
)
tokenizer = AutoTokenizer.from_pretrained(
    "mistralai/Mistral-7B-Instruct-v0.2", revision="main", trust_remote_code=True
)
model = AutoModelForCausalLM.from_pretrained(
    "mistralai/Mistral-7B-Instruct-v0.2", revision="main", trust_remote_code=True
)
classifier = pipeline(
    "sentiment-analysis",
    model="distilbert/distilbert-base-uncased-finetuned-sst-2-english",
)
with open("weights.pkl", "rb") as handle:
    loaded = pickle.load(handle)
weights = torch.load("weights.bin")
safe_weights = torch.load("safe-weights.bin", weights_only=True)
