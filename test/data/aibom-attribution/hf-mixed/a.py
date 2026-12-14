from transformers import AutoModelForCausalLM
from huggingface_hub import InferenceClient
m = AutoModelForCausalLM.from_pretrained("microsoft/phi-2")
ic = InferenceClient("meta-llama/Llama-3.1-8B-Instruct", token="hf_x")
ic.text_generation("hi")
