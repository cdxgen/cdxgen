from transformers import AutoModel

MODEL_ID = "Salesforce/blip2-opt-2.7b"
AutoModel.from_pretrained(MODEL_ID)
