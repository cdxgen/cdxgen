from transformers import AutoTokenizer, pipeline

tokenizer = AutoTokenizer.from_pretrained("google-bert/bert-base-uncased")
classifier = pipeline("text-generation", model="google-bert/bert-base-uncased")
