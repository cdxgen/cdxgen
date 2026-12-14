from transformers import pipeline, AutoModelForCausalLM, AutoTokenizer as Tok
from huggingface_hub import InferenceClient
import transformers as tf
p = pipeline("text-generation", model="gpt2")
q = pipeline("text-generation", "distilgpt2")
m = AutoModelForCausalLM.from_pretrained("microsoft/phi-2")
t = Tok.from_pretrained("microsoft/phi-2")
x = tf.AutoModel.from_pretrained("bert-base-uncased")
ic = InferenceClient("meta-llama/Llama-3.1-8B-Instruct", token="hf_xxxxSECRET")
ic2 = InferenceClient(model="mistralai/Mistral-7B-v0.1", base_url="http://localhost:8080")
