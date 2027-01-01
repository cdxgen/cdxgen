from sentence_transformers import SentenceTransformer

EMBEDDER = "all-MiniLM-L6-v2"
SentenceTransformer(EMBEDDER)
SentenceTransformer("bert-base-uncased")
