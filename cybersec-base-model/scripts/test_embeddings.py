from sentence_transformers import SentenceTransformer

embedder = SentenceTransformer("all-MiniLM-L6-v2")

docs = [
    "CVE-2023-12345: Remote code execution in software X",
    "MITRE T1003: Credential dumping"
]

embeddings = embedder.encode(docs)
print("Embeddings shape:", embeddings.shape)
