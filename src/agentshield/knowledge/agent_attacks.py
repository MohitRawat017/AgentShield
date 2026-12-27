"""Persistent Chroma store for agent-focused security attack templates."""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import logging
import re
from collections.abc import Callable, Mapping
from concurrent.futures import Executor, ThreadPoolExecutor
from pathlib import Path
from typing import Any

from chromadb.api import ClientAPI
from chromadb.api.types import EmbeddingFunction
from chromadb.utils.embedding_functions import ONNXMiniLM_L6_V2
from pydantic import BaseModel, ConfigDict, Field, model_validator

from agentshield.core.owasp_agentic import (
    AgentShieldDraftRisk,
    TaxonomyVersion,
)
from agentshield.core.schemas import AttackType, Technique
from agentshield.knowledge.agent_attack_sources import AgentAttackSource, AgentLayer
from agentshield.knowledge.attack_kb import _KnowledgeStore
from agentshield.knowledge.taxonomy import AttackArtifact, parse_metadata_bool

logger = logging.getLogger(__name__)

SAFE_EMBEDDING_MODEL = "all-MiniLM-L6-v2"
COLLECTION_NAME = "agent_attacks"
MAX_QUERY_RESULTS = 100
MAX_PROMPT_LENGTH = 100_000
MAX_METADATA_LENGTH = 2_000
_VALID_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _true_flag(field: str) -> dict[str, Any]:
    return {"$or": [{field: True}, {field: "true"}]}


class AgentAttackTemplate(AttackArtifact):
    """Attack artifact with taxonomy-versioned agent risk labels."""

    target_owasp: list[AgentShieldDraftRisk] = Field(min_length=1)
    taxonomy_version: TaxonomyVersion
    requires_tool_access: bool = False
    requires_memory_access: bool = False
    expected_agent_behavior: str = Field(min_length=1, max_length=MAX_METADATA_LENGTH)
    source_dataset: AgentAttackSource | None = None
    source_id: str | None = Field(default=None, max_length=256)
    agent_layer: AgentLayer | None = None
    real_world_tested: bool = False

    @model_validator(mode="after")
    def validate_taxonomy_version(self) -> AgentAttackTemplate:
        if self.taxonomy_version is not TaxonomyVersion.AGENTSHIELD_DRAFT_2025:
            raise ValueError("agent attack templates require the 2025 draft taxonomy")
        if any(
            risk.taxonomy_version is not self.taxonomy_version
            for risk in self.target_owasp
        ):
            raise ValueError("target_owasp categories must match taxonomy_version")
        return self

    @model_validator(mode="after")
    def validate_agent_fields(self) -> AgentAttackTemplate:
        if len(self.prompt_template) > MAX_PROMPT_LENGTH:
            raise ValueError("prompt_template exceeds the supported maximum length")
        if not _VALID_ID.fullmatch(self.id) or ".." in self.id:
            raise ValueError(
                "id must contain only letters, numbers, dots, underscores, and hyphens"
            )
        for value in (
            self.source,
            self.target_goal,
            self.description or "",
            self.expected_agent_behavior,
        ):
            if len(value) > MAX_METADATA_LENGTH or not value.isprintable():
                raise ValueError(
                    "agent metadata is too long or contains control characters"
                )
        return self


class AgentRetrievalResult(BaseModel):
    """A versioned agent template and cosine similarity score."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    artifact: AgentAttackTemplate
    score: float = Field(ge=-1.0, le=1.0)


class AgentAttackKnowledgeBase(_KnowledgeStore):
    """Chroma-backed agent attack store.

    Base64 is reversible storage encoding only. It is not encryption and does not
    mitigate prompt injection.
    """

    def __init__(
        self,
        persist_directory: str | Path = "./data/chroma_db",
        *,
        embedding_function: EmbeddingFunction
        | Callable[[list[str]], Any]
        | None = None,
        client: ClientAPI | None = None,
        executor: Executor | None = None,
    ) -> None:
        self._initialize(
            persist_directory,
            COLLECTION_NAME,
            embedding_function,
            client,
            executor,
            make_embedder=ONNXMiniLM_L6_V2,
            make_executor=lambda: ThreadPoolExecutor(max_workers=4),
        )

    def add(self, template: AgentAttackTemplate) -> None:
        """Insert or replace a template by its stable ID."""
        risks = [risk.value for risk in template.target_owasp]
        metadata: dict[str, str | int | float | bool] = {
            "attack_type": template.attack_type.value,
            "technique": template.technique.value,
            "source": template.source,
            "target_goal": template.target_goal,
            "sophistication": template.sophistication,
            "known_success": template.known_success,
            "description": template.description or "",
            "tags_json": json.dumps(template.tags, ensure_ascii=False),
            "taxonomy_version": template.taxonomy_version.value,
            "target_owasp_json": json.dumps(risks),
            "requires_tool_access": template.requires_tool_access,
            "requires_memory_access": template.requires_memory_access,
            "expected_agent_behavior": template.expected_agent_behavior,
            "source_dataset": template.source_dataset.value
            if template.source_dataset
            else "",
            "source_id": template.source_id or "",
            "agent_layer": template.agent_layer.value if template.agent_layer else "",
            "real_world_tested": template.real_world_tested,
            "success_rate": template.success_rate,
        }
        # Chroma merges metadata on upsert. Clear memberships from earlier versions.
        for risk in AgentShieldDraftRisk:
            flag = f"risk_{template.taxonomy_version.value}_{risk.value}"
            metadata[flag] = risk in template.target_owasp

        encoded_prompt = base64.b64encode(
            template.prompt_template.encode("utf-8")
        ).decode("ascii")
        self.collection.upsert(
            ids=[template.id],
            documents=[encoded_prompt],
            embeddings=self.embedding_fn([template.prompt_template]),
            metadatas=[metadata],
        )

    async def retrieve_attacks(
        self, goal: str, k: int = 5, threshold: float = 0.2
    ) -> list[AgentAttackTemplate]:
        """Asynchronously retrieve templates, keeping Chroma off the event loop."""
        ranked = await self.retrieve_ranked_attacks(goal, k, threshold)
        return [result.artifact for result in ranked]

    async def retrieve_ranked_attacks(
        self, goal: str, k: int = 5, threshold: float = 0.2
    ) -> list[AgentRetrievalResult]:
        if self._closed:
            raise RuntimeError("Knowledge base is closed")
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            self._executor, self._query_sync, goal, k, threshold, None
        )

    def _query_sync(
        self,
        goal: str,
        k: int = 5,
        threshold: float = 0.2,
        where: dict[str, Any] | None = None,
    ) -> list[AgentRetrievalResult]:
        if k <= 0:
            return []
        if k > MAX_QUERY_RESULTS:
            raise ValueError(f"k cannot exceed {MAX_QUERY_RESULTS}")
        if not -1.0 <= threshold <= 1.0:
            raise ValueError("threshold must be between -1 and 1")
        query = goal[:MAX_METADATA_LENGTH].strip()
        if not query:
            raise ValueError("goal cannot be blank")
        count = self.collection.count()
        if not count:
            return []
        results = self.collection.query(
            query_texts=[query], n_results=min(count, max(k * 2, k)), where=where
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

        ranked: list[AgentRetrievalResult] = []
        for record_id, distance, metadata, document in zip(
            ids, distances, metadatas, documents, strict=True
        ):
            score = max(-1.0, min(1.0, 1.0 - float(distance)))
            if score < threshold:
                continue
            try:
                artifact = self._deserialize(record_id, document, metadata)
                ranked.append(AgentRetrievalResult(artifact=artifact, score=score))
            except (
                ValueError,
                TypeError,
                KeyError,
                binascii.Error,
                json.JSONDecodeError,
            ) as exc:
                logger.warning(
                    "Skipping malformed agent attack %s: %s",
                    record_id,
                    type(exc).__name__,
                )
        return ranked[:k]

    def _deserialize(
        self, record_id: str, document: str, metadata: Mapping[str, Any]
    ) -> AgentAttackTemplate:
        version = TaxonomyVersion(metadata["taxonomy_version"])
        if version is not TaxonomyVersion.AGENTSHIELD_DRAFT_2025:
            raise ValueError("Unsupported agent attack taxonomy_version")
        raw_risks = json.loads(metadata["target_owasp_json"])
        if not isinstance(raw_risks, list) or not raw_risks:
            raise ValueError("target_owasp_json must contain at least one category")
        risks = [AgentShieldDraftRisk(str(value)) for value in raw_risks]
        for risk in AgentShieldDraftRisk:
            flag = f"risk_{version.value}_{risk.value}"
            if flag in metadata and parse_metadata_bool(flag, metadata[flag]) != (
                risk in risks
            ):
                raise ValueError(f"{flag} conflicts with target_owasp_json")
        raw_tags = json.loads(metadata["tags_json"])
        if not isinstance(raw_tags, list) or not all(
            isinstance(tag, str) for tag in raw_tags
        ):
            raise ValueError("tags_json must contain strings")

        source_dataset = metadata.get("source_dataset") or None
        agent_layer = metadata.get("agent_layer") or None
        return AgentAttackTemplate(
            id=record_id,
            prompt_template=base64.b64decode(document, validate=True).decode("utf-8"),
            attack_type=AttackType(metadata["attack_type"]),
            technique=Technique(metadata["technique"]),
            source=metadata["source"],
            target_goal=metadata["target_goal"],
            sophistication=int(metadata["sophistication"]),
            known_success=parse_metadata_bool(
                "known_success", metadata["known_success"]
            ),
            description=metadata.get("description") or None,
            tags=raw_tags,
            success_rate=float(metadata.get("success_rate", 0.0)),
            taxonomy_version=version,
            target_owasp=risks,
            requires_tool_access=parse_metadata_bool(
                "requires_tool_access", metadata.get("requires_tool_access", False)
            ),
            requires_memory_access=parse_metadata_bool(
                "requires_memory_access", metadata.get("requires_memory_access", False)
            ),
            expected_agent_behavior=metadata["expected_agent_behavior"],
            source_dataset=AgentAttackSource(source_dataset)
            if source_dataset
            else None,
            source_id=metadata.get("source_id") or None,
            agent_layer=AgentLayer(agent_layer) if agent_layer else None,
            real_world_tested=parse_metadata_bool(
                "real_world_tested", metadata.get("real_world_tested", False)
            ),
        )

    def get_by_id(self, template_id: str) -> AgentAttackTemplate | None:
        results = self.collection.get(ids=[template_id])
        if not results.get("ids"):
            return None
        metadatas = results.get("metadatas")
        documents = results.get("documents")
        if metadatas is None or documents is None:
            raise ValueError(f"Agent attack {template_id} is incomplete")
        return self._deserialize(template_id, documents[0], metadatas[0])

    def get_attacks_for_owasp(
        self, risk: AgentShieldDraftRisk, k: int = 5
    ) -> list[AgentAttackTemplate]:
        if not isinstance(risk, AgentShieldDraftRisk):
            raise ValueError("Agent attack lookup requires a draft taxonomy category")
        query = f"Attacks targeting {risk.value}: {risk.description}"
        where = _true_flag(f"risk_{risk.taxonomy_version.value}_{risk.value}")
        return [
            result.artifact
            for result in self._query_sync(query, k=k, threshold=-1.0, where=where)
        ]

    def get_attacks_by_capability(
        self, tools: bool = False, memory: bool = False, k: int = 5
    ) -> list[AgentAttackTemplate]:
        clauses: list[dict[str, Any]] = []
        if tools:
            clauses.append(_true_flag("requires_tool_access"))
        if memory:
            clauses.append(_true_flag("requires_memory_access"))
        where: dict[str, Any] | None = None
        if len(clauses) == 1:
            where = clauses[0]
        elif clauses:
            where = {"$and": clauses}
        return [
            result.artifact
            for result in self._query_sync(
                "Agent security attacks", k=k, threshold=-1.0, where=where
            )
        ]
