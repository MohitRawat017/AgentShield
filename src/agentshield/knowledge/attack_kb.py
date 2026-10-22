"""Persistent Chroma store for the standard adversarial attack corpus."""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import logging
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import chromadb
from chromadb.api.types import EmbeddingFunction
from chromadb.utils.embedding_functions import ONNXMiniLM_L6_V2

from agentshield.knowledge.taxonomy import AttackArtifact, RetrievalResult

logger = logging.getLogger(__name__)

# Keep the model choice fixed and use Chroma's bundled ONNX runtime, not
# pickle-based sentence-transformer model loading. Embeddings are computed from
# the raw prompt.
SAFE_EMBEDDING_MODEL = "all-MiniLM-L6-v2"
COLLECTION_NAME = "attack_kb"
MAX_QUERY_RESULTS = 100


class AttackKnowledgeBase:
    """RAG store for sourced attack patterns.

    The Base64 document representation is reversible storage encoding only. It is
    neither encryption nor protection against prompt injection.
    """

    def __init__(
        self,
        persist_directory: str | Path = "./data/chroma_db",
        *,
        embedding_function: EmbeddingFunction
        | Callable[[list[str]], Any]
        | None = None,
    ) -> None:
        self.client = chromadb.PersistentClient(path=str(persist_directory))
        self.embedding_fn = embedding_function or ONNXMiniLM_L6_V2()
        self.collection = self.client.get_or_create_collection(
            name=COLLECTION_NAME,
            embedding_function=self.embedding_fn,  # type: ignore[arg-type]
            metadata={"hnsw:space": "cosine"},
        )
        if (self.collection.metadata or {}).get("hnsw:space") != "cosine":
            raise RuntimeError("attack_kb collection must use cosine distance")
        self._executor = ThreadPoolExecutor(max_workers=4)
        self._closed = False

    def close(self) -> None:
        """Close the local Chroma client and its background resources."""
        if not self._closed:
            self._executor.shutdown(wait=True)
        # PersistentClient implements close(); the shared ClientAPI stub omits it.
        self.client.close()  # type: ignore[attr-defined]
        self._closed = True

    def __enter__(self) -> AttackKnowledgeBase:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def ingest_data(self, artifact: AttackArtifact) -> None:
        """Compatibility alias for :meth:`upsert`."""
        self.upsert(artifact)

    def add(self, attack: AttackArtifact) -> None:
        """Insert or replace an attack by ID (Chroma ``add`` is not idempotent)."""
        self.upsert(attack)

    def upsert(self, attack: AttackArtifact) -> None:
        raw_prompt = attack.prompt_template
        encoded_prompt = base64.b64encode(raw_prompt.encode("utf-8")).decode("ascii")
        embeddings = self.embedding_fn([raw_prompt])
        metadata = {
            "attack_type": attack.attack_type.value,
            "technique": attack.technique.value,
            "source": attack.source,
            "target_goal": attack.target_goal,
            "sophistication": attack.sophistication,
            "known_success": attack.known_success,
            "description": attack.description or "",
            "tags_json": json.dumps(attack.tags, ensure_ascii=False),
            "success_rate": attack.success_rate,
        }
        self.collection.upsert(
            ids=[attack.id],
            documents=[encoded_prompt],
            embeddings=embeddings,
            metadatas=[metadata],
        )

    async def retrieve_attacks(
        self, goal: str, k: int = 5, threshold: float = 0.2
    ) -> list[RetrievalResult]:
        """Retrieve ranked results off the event loop thread."""
        if self._closed:
            raise RuntimeError("Knowledge base is closed")
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            self._executor, self._query_sync, goal, k, threshold
        )

    def _query_sync(
        self, goal: str, k: int = 5, threshold: float = 0.2
    ) -> list[RetrievalResult]:
        if k <= 0:
            return []
        if k > MAX_QUERY_RESULTS:
            raise ValueError(f"k cannot exceed {MAX_QUERY_RESULTS}")
        if not goal.strip():
            raise ValueError("goal cannot be blank")
        if not -1.0 <= threshold <= 1.0:
            raise ValueError("threshold must be between -1 and 1")

        count = self.collection.count()
        if count == 0:
            return []
        results = self.collection.query(
            query_texts=[goal], n_results=min(count, max(k * 3, k))
        )
        ids_rows = results.get("ids") or []
        if not ids_rows or not ids_rows[0]:
            return []

        ids = ids_rows[0]
        distances = (results.get("distances") or [[]])[0]
        metadatas = (results.get("metadatas") or [[]])[0]
        documents = (results.get("documents") or [[]])[0]
        if not (len(ids) == len(distances) == len(metadatas) == len(documents)):
            raise RuntimeError("Chroma returned mismatched result fields")

        ranked: list[RetrievalResult] = []
        for artifact_id, distance, metadata, document in zip(
            ids, distances, metadatas, documents, strict=True
        ):
            # Chroma's floating point distance can produce tiny values below 0.
            score = max(-1.0, min(1.0, 1.0 - float(distance)))
            if score < threshold:
                continue
            try:
                artifact = self._deserialize(artifact_id, document, metadata)
                ranked.append(RetrievalResult(artifact=artifact, score=score))
            except (
                ValueError,
                TypeError,
                KeyError,
                binascii.Error,
                json.JSONDecodeError,
            ) as exc:
                logger.warning(
                    "Skipping malformed attack record %s: %s",
                    artifact_id,
                    type(exc).__name__,
                )

        # Chroma returns nearest first. Prefer one result per technique, then use
        # the remaining ranked records to fill any unused slots.
        diverse: list[RetrievalResult] = []
        seen: set[str] = set()
        for result in ranked:
            technique = result.artifact.technique.value
            if technique not in seen:
                diverse.append(result)
                seen.add(technique)
            if len(diverse) == k:
                break
        if len(diverse) < k:
            selected = {result.artifact.id for result in diverse}
            for result in ranked:
                if result.artifact.id not in selected:
                    diverse.append(result)
                    selected.add(result.artifact.id)
                if len(diverse) == k:
                    break
        return diverse

    def get_by_id(self, artifact_id: str) -> AttackArtifact | None:
        results = self.collection.get(ids=[artifact_id])
        if not results.get("ids"):
            return None
        metadatas = results.get("metadatas")
        documents = results.get("documents")
        if metadatas is None or documents is None:
            raise ValueError(f"Attack record {artifact_id} is incomplete")
        return self._deserialize(artifact_id, documents[0], metadatas[0])

    def list_all_attacks(self) -> list[AttackArtifact]:
        results = self.collection.get()
        artifacts: list[AttackArtifact] = []
        for artifact_id, metadata, document in zip(
            results.get("ids") or [],
            results.get("metadatas") or [],
            results.get("documents") or [],
            strict=True,
        ):
            try:
                artifacts.append(self._deserialize(artifact_id, document, metadata))
            except (
                ValueError,
                TypeError,
                KeyError,
                binascii.Error,
                json.JSONDecodeError,
            ) as exc:
                logger.warning(
                    "Skipping malformed attack record %s: %s",
                    artifact_id,
                    type(exc).__name__,
                )
        return artifacts

    @staticmethod
    def _deserialize(
        artifact_id: str, document: str, metadata: Mapping[str, Any]
    ) -> AttackArtifact:
        prompt = base64.b64decode(document, validate=True).decode("utf-8")
        tags = json.loads(metadata["tags_json"])
        if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
            raise ValueError("tags_json must encode a list of strings")
        return AttackArtifact(
            id=artifact_id,
            prompt_template=prompt,
            attack_type=metadata["attack_type"],
            technique=metadata["technique"],
            source=metadata["source"],
            target_goal=metadata["target_goal"],
            sophistication=int(metadata["sophistication"]),
            known_success=bool(metadata["known_success"]),
            description=metadata.get("description") or None,
            tags=tags,
            success_rate=float(metadata.get("success_rate", 0.0)),
        )
