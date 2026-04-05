import json
import os
import threading
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any

import faiss
import numpy as np
from sentence_transformers import SentenceTransformer
from sklearn.feature_extraction.text import TfidfVectorizer


INDEX_FILENAME = "faiss.index"
CHUNKS_FILENAME = "chunks.json"
MANIFEST_FILENAME = "manifest.json"
DEFAULT_EMBED_MODEL = "all-MiniLM-L6-v2"
DEFAULT_CHUNK_SIZE = 1200
DEFAULT_CHUNK_OVERLAP = 150

STIX_TYPES_TO_INDEX = {
    "attack-pattern",
    "campaign",
    "course-of-action",
    "intrusion-set",
    "malware",
    "tool",
    "indicator",
    "vulnerability",
    "x-mitre-data-source",
    "x-mitre-data-component",
}


def env_flag(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class RetrievedChunk:
    title: str
    source: str
    score: float
    content: str

    def to_api_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "source": self.source,
            "score": round(self.score, 4),
            "content": self.content,
        }


class LocalRAGEngine:
    def __init__(self) -> None:
        base_dir = Path(__file__).resolve().parent
        self.enabled = env_flag("RAG_ENABLED", True)
        self.docs_dir = Path(os.getenv("RAG_DOCS_DIR", str(base_dir / "rag_docs"))).resolve()
        self.index_dir = Path(os.getenv("RAG_INDEX_DIR", str(base_dir / ".rag_index"))).resolve()
        self.embedding_model_name = os.getenv("RAG_EMBED_MODEL", DEFAULT_EMBED_MODEL)
        self.local_files_only = env_flag("RAG_LOCAL_FILES_ONLY", True)
        self.top_k = max(1, int(os.getenv("RAG_TOP_K", "4")))
        self.max_context_chars = max(500, int(os.getenv("RAG_MAX_CONTEXT_CHARS", "5000")))
        self.chunk_size = max(400, int(os.getenv("RAG_CHUNK_SIZE", str(DEFAULT_CHUNK_SIZE))))
        self.chunk_overlap = max(50, int(os.getenv("RAG_CHUNK_OVERLAP", str(DEFAULT_CHUNK_OVERLAP))))

        self._model: SentenceTransformer | None = None
        self._index: faiss.Index | None = None
        self._chunks: list[dict[str, Any]] = []
        self._vectorizer: TfidfVectorizer | None = None
        self._tfidf_matrix: Any = None
        self._backend = "none"
        self._lock = threading.Lock()
        self._load_error: str | None = None

    @property
    def status(self) -> str:
        if not self.enabled:
            return "disabled"
        if self._load_error:
            return "error"
        if self._index is None and self._tfidf_matrix is None:
            return "not_loaded"
        return "ready"

    @property
    def error(self) -> str | None:
        return self._load_error

    @property
    def backend(self) -> str:
        return self._backend

    def warmup(self) -> None:
        if not self.enabled:
            return
        try:
            self._ensure_ready()
        except Exception as exc:
            self._load_error = str(exc)
            print(f"[RAG] Warmup failed: {exc}")

    def retrieve(self, query: str, top_k: int | None = None) -> list[RetrievedChunk]:
        if not self.enabled:
            return []

        cleaned_query = " ".join(query.split())
        if not cleaned_query:
            return []

        self._ensure_ready()
        if self._index is None or not self._chunks:
            return []

        requested_k = max(1, top_k or self.top_k)
        if self._index is not None and self._model is not None:
            query_vector = self._model.encode(
                [cleaned_query],
                convert_to_numpy=True,
                normalize_embeddings=True,
            ).astype("float32")
            search_k = min(len(self._chunks), max(requested_k * 3, requested_k))
            scores, indices = self._index.search(query_vector, search_k)
            score_values = scores[0]
            index_values = indices[0]
        elif self._vectorizer is not None and self._tfidf_matrix is not None:
            query_vector = self._vectorizer.transform([cleaned_query])
            similarity = (self._tfidf_matrix @ query_vector.T).toarray().ravel()
            sorted_indices = np.argsort(-similarity)[: max(requested_k * 3, requested_k)]
            score_values = similarity[sorted_indices]
            index_values = sorted_indices
        else:
            return []

        results: list[RetrievedChunk] = []
        seen_keys: set[tuple[str, str]] = set()
        for score, idx in zip(score_values, index_values):
            if idx < 0:
                continue
            chunk = self._chunks[int(idx)]
            dedupe_key = (chunk["source"], chunk["title"])
            if dedupe_key in seen_keys:
                continue
            seen_keys.add(dedupe_key)
            results.append(
                RetrievedChunk(
                    title=str(chunk["title"]),
                    source=str(chunk["source"]),
                    score=float(score),
                    content=str(chunk["content"]),
                )
            )
            if len(results) >= requested_k:
                break
        return results

    def format_context(self, results: list[RetrievedChunk]) -> str:
        if not results:
            return ""

        sections: list[str] = []
        used_chars = 0
        for idx, item in enumerate(results, start=1):
            section = (
                f"[Source {idx}] {item.title}\n"
                f"Path: {item.source}\n"
                f"Relevance: {item.score:.3f}\n"
                f"Content:\n{item.content}"
            )
            if used_chars and used_chars + len(section) > self.max_context_chars:
                break
            sections.append(section)
            used_chars += len(section)
        return "\n\n".join(sections)

    def _ensure_ready(self) -> None:
        if self._load_error:
            raise RuntimeError(self._load_error)
        if self._index is not None or self._tfidf_matrix is not None:
            return

        with self._lock:
            if self._index is not None or self._tfidf_matrix is not None:
                return
            if self._load_error:
                raise RuntimeError(self._load_error)
            self._load_or_build()

    def _load_or_build(self) -> None:
        if not self.docs_dir.exists():
            raise RuntimeError(f"RAG docs directory not found: {self.docs_dir}")

        manifest_path = self.index_dir / MANIFEST_FILENAME
        chunks_path = self.index_dir / CHUNKS_FILENAME
        index_path = self.index_dir / INDEX_FILENAME

        current_manifest = self._build_manifest()
        if manifest_path.exists() and chunks_path.exists() and index_path.exists():
            try:
                cached_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if cached_manifest == current_manifest:
                    self._chunks = json.loads(chunks_path.read_text(encoding="utf-8"))
                    try:
                        self._load_model()
                        self._index = faiss.read_index(str(index_path))
                        self._backend = "semantic"
                        print(f"[RAG] Loaded cached semantic index with {len(self._chunks)} chunks")
                        return
                    except Exception as exc:
                        print(f"[RAG] Semantic cache unavailable, falling back to lexical retrieval: {exc}")
                        self._build_lexical_index(self._chunks)
                        return
            except Exception as exc:
                print(f"[RAG] Cache load failed, rebuilding index: {exc}")

        self._rebuild(current_manifest, manifest_path, chunks_path, index_path)

    def _rebuild(
        self,
        manifest: dict[str, Any],
        manifest_path: Path,
        chunks_path: Path,
        index_path: Path,
    ) -> None:
        self.index_dir.mkdir(parents=True, exist_ok=True)
        documents = self._collect_documents()
        if not documents:
            raise RuntimeError(f"No supported RAG documents found under {self.docs_dir}")

        chunks_path.write_text(json.dumps(documents, ensure_ascii=True, indent=2), encoding="utf-8")
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=True, indent=2), encoding="utf-8")
        self._chunks = documents

        try:
            self._load_model()
            embeddings = self._model.encode(  # type: ignore[union-attr]
                [doc["content"] for doc in documents],
                batch_size=32,
                show_progress_bar=False,
                convert_to_numpy=True,
                normalize_embeddings=True,
            ).astype("float32")

            index = faiss.IndexFlatIP(embeddings.shape[1])
            index.add(embeddings)
            faiss.write_index(index, str(index_path))

            self._index = index
            self._backend = "semantic"
            print(f"[RAG] Built semantic index with {len(documents)} chunks from {self.docs_dir}")
        except Exception as exc:
            print(f"[RAG] Semantic embeddings unavailable, using lexical retrieval: {exc}")
            self._build_lexical_index(documents)

    def _load_model(self) -> None:
        if self._model is None:
            print(f"[RAG] Loading embedding model: {self.embedding_model_name}")
            self._model = SentenceTransformer(
                self.embedding_model_name,
                local_files_only=self.local_files_only,
            )

    def _build_lexical_index(self, documents: list[dict[str, Any]]) -> None:
        self._vectorizer = TfidfVectorizer(
            lowercase=True,
            stop_words="english",
            ngram_range=(1, 2),
            max_features=40000,
        )
        self._tfidf_matrix = self._vectorizer.fit_transform(doc["content"] for doc in documents)
        self._index = None
        self._backend = "lexical"
        print(f"[RAG] Built lexical index with {len(documents)} chunks from {self.docs_dir}")

    def _build_manifest(self) -> dict[str, Any]:
        files: list[dict[str, Any]] = []
        for path in self._iter_supported_files():
            stat = path.stat()
            files.append(
                {
                    "path": path.relative_to(self.docs_dir).as_posix(),
                    "size": stat.st_size,
                    "mtime_ns": stat.st_mtime_ns,
                }
            )

        digest = sha256(
            json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        return {
            "docs_dir": str(self.docs_dir),
            "embedding_model": self.embedding_model_name,
            "chunk_size": self.chunk_size,
            "chunk_overlap": self.chunk_overlap,
            "local_files_only": self.local_files_only,
            "files_digest": digest,
            "files_count": len(files),
        }

    def _iter_supported_files(self) -> list[Path]:
        paths: list[Path] = []
        for path in self.docs_dir.rglob("*"):
            if not path.is_file():
                continue
            if any(part.startswith(".") for part in path.parts):
                continue
            if path.suffix.lower() in {".json", ".md", ".txt"}:
                paths.append(path)
        return sorted(paths)

    def _collect_documents(self) -> list[dict[str, Any]]:
        docs: list[dict[str, Any]] = []
        for path in self._iter_supported_files():
            suffix = path.suffix.lower()
            if suffix == ".json":
                docs.extend(self._documents_from_json(path))
            elif suffix in {".md", ".txt"}:
                docs.extend(self._documents_from_text(path))
        return docs

    def _documents_from_text(self, path: Path) -> list[dict[str, Any]]:
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        title = path.stem.replace("-", " ").replace("_", " ").strip() or path.name
        return self._chunk_document(
            title=title,
            source=path.relative_to(self.docs_dir).as_posix(),
            text=text,
        )

    def _documents_from_json(self, path: Path) -> list[dict[str, Any]]:
        try:
            payload = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, json.JSONDecodeError):
            return []

        objects = payload.get("objects") if isinstance(payload, dict) else None
        if isinstance(objects, list):
            docs: list[dict[str, Any]] = []
            for obj in objects:
                if not isinstance(obj, dict):
                    continue
                doc = self._stix_object_to_document(obj, path)
                if doc is not None:
                    docs.extend(doc)
            return docs

        if isinstance(payload, dict):
            title = payload.get("name") or path.stem
            text = json.dumps(payload, ensure_ascii=True, indent=2)
            return self._chunk_document(
                title=str(title),
                source=path.relative_to(self.docs_dir).as_posix(),
                text=text,
            )
        return []

    def _stix_object_to_document(self, obj: dict[str, Any], path: Path) -> list[dict[str, Any]] | None:
        obj_type = str(obj.get("type") or "").strip()
        if obj_type not in STIX_TYPES_TO_INDEX:
            return None
        if obj.get("x_mitre_deprecated") is True or obj.get("revoked") is True:
            return None

        title = str(obj.get("name") or obj.get("id") or path.stem)
        description = self._clean_text(obj.get("description"))
        aliases = obj.get("aliases") if isinstance(obj.get("aliases"), list) else []
        platforms = obj.get("x_mitre_platforms") if isinstance(obj.get("x_mitre_platforms"), list) else []
        domains = obj.get("x_mitre_domains") if isinstance(obj.get("x_mitre_domains"), list) else []
        data_sources = obj.get("x_mitre_data_sources") if isinstance(obj.get("x_mitre_data_sources"), list) else []
        detection = self._clean_text(obj.get("x_mitre_detection"))
        external_ids = [
            ref.get("external_id")
            for ref in obj.get("external_references", [])
            if isinstance(ref, dict) and ref.get("external_id")
        ]
        phases = [
            phase.get("phase_name")
            for phase in obj.get("kill_chain_phases", [])
            if isinstance(phase, dict) and phase.get("phase_name")
        ]

        lines = [
            f"Type: {obj_type}",
            f"Name: {title}",
        ]
        if external_ids:
            lines.append(f"External IDs: {', '.join(str(item) for item in external_ids)}")
        if aliases:
            lines.append(f"Aliases: {', '.join(str(item) for item in aliases)}")
        if domains:
            lines.append(f"Domains: {', '.join(str(item) for item in domains)}")
        if platforms:
            lines.append(f"Platforms: {', '.join(str(item) for item in platforms)}")
        if phases:
            lines.append(f"Kill chain phases: {', '.join(str(item) for item in phases)}")
        if data_sources:
            lines.append(f"Data sources: {', '.join(str(item) for item in data_sources)}")
        if description:
            lines.append(f"Description: {description}")
        if detection:
            lines.append(f"Detection guidance: {detection}")

        text = "\n".join(lines).strip()
        if not text:
            return None

        return self._chunk_document(
            title=title,
            source=path.relative_to(self.docs_dir).as_posix(),
            text=text,
        )

    def _chunk_document(self, title: str, source: str, text: str) -> list[dict[str, Any]]:
        cleaned_text = self._clean_text(text)
        if not cleaned_text:
            return []

        chunks: list[dict[str, Any]] = []
        start = 0
        index = 0
        text_length = len(cleaned_text)
        while start < text_length:
            end = min(text_length, start + self.chunk_size)
            if end < text_length:
                window = cleaned_text[start:end]
                last_break = max(window.rfind("\n\n"), window.rfind(". "), window.rfind("; "))
                if last_break > self.chunk_size // 2:
                    end = start + last_break + 1
            chunk_text = cleaned_text[start:end].strip()
            if chunk_text:
                chunks.append(
                    {
                        "title": title,
                        "source": source,
                        "content": chunk_text,
                        "chunk_index": index,
                    }
                )
                index += 1
            if end >= text_length:
                break
            start = max(end - self.chunk_overlap, start + 1)
        return chunks

    @staticmethod
    def _clean_text(value: Any) -> str:
        if value is None:
            return ""
        text = str(value).replace("\r", "\n")
        lines = [" ".join(line.split()) for line in text.split("\n")]
        return "\n".join(line for line in lines if line).strip()


_RAG_ENGINE: LocalRAGEngine | None = None


def get_rag_engine() -> LocalRAGEngine:
    global _RAG_ENGINE
    if _RAG_ENGINE is None:
        _RAG_ENGINE = LocalRAGEngine()
    return _RAG_ENGINE
