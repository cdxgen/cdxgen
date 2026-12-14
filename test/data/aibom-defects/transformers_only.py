from transformers import AutoTokenizer, pipeline

tokenizer = AutoTokenizer.from_pretrained("bert-base-uncased")
classifier = pipeline("text-generation", model="bert-base-uncased")
