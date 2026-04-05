# CyberSec Base Model

## Local RAG

The backend now supports local retrieval-augmented generation over the downloaded corpus in `rag_docs`.

- On startup, the API builds or reloads a FAISS index in `.rag_index`.
- The retriever embeds supported `rag_docs` files (`.json`, `.md`, `.txt`) and injects the top matches into the model prompt.
- `/api/chat` and the incident ingestion flow both use the same RAG pipeline automatically.
- If the sentence-transformer model is not available locally, the backend falls back to offline TF-IDF retrieval so RAG still works without external downloads.

### Environment

Set these values in `.env` if you want to tune retrieval:

- `RAG_ENABLED=true`
- `RAG_DOCS_DIR=rag_docs`
- `RAG_INDEX_DIR=.rag_index`
- `RAG_EMBED_MODEL=all-MiniLM-L6-v2`
- `RAG_LOCAL_FILES_ONLY=true`
- `RAG_TOP_K=4`
- `RAG_MAX_CONTEXT_CHARS=5000`

### Notes

- The first startup can take longer because embeddings must be created for the local corpus.
- Later startups reuse the cached index unless files in `rag_docs` change.
- The health endpoint now reports `rag_status`.
