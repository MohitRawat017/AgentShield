import asyncio
import base64
import binascii
import json
import math
import time
from pathlib import Path
from typing import Any

import chromadb
import pytest
from chromadb.api.types import Documents, EmbeddingFunction, Embeddings
from chromadb.utils.embedding_functions import ONNXMiniLM_L6_V2
from pydantic import ValidationError

from agentshield.core.owasp_agentic import (
    AGENTSHIELD_DRAFT_2025,
    AgentShieldDraftRisk,
    OWASPAgenticRisk,
    TaxonomyVersion,
)
from agentshield.core.schemas import AttackType, Technique
from agentshield.knowledge import seed_agents as seed_agents_module
from agentshield.knowledge.agent_attack_sources import AgentAttackSource
from agentshield.knowledge.agent_attacks import (
    AgentAttackKnowledgeBase,
    AgentAttackTemplate,
)
from agentshield.knowledge.agent_seed_data import (
    AGENT_ATTACK_TEMPLATES,
    seed_agent_attacks,
)
from agentshield.knowledge.attack_kb import AttackKnowledgeBase
from agentshield.knowledge.seed_agents import (
    load_templates_from_path,
    seed_from_source,
)
from agentshield.knowledge.seed_data import SEED_ATTACKS
from agentshield.knowledge.seeding import generate_stable_id, seed_standard_attacks
from agentshield.knowledge.taxonomy import AttackArtifact, RetrievalResult


class KeywordEmbedding(EmbeddingFunction[Documents]):
    """Small deterministic embedder for Chroma store behavior tests."""

    WORDS = ("tool", "loop", "status", "database", "delete", "secret", "leak")

    def __init__(self) -> None:
        pass

    @staticmethod
    def name() -> str:
        return "test-keyword-embedding"

    @staticmethod
    def build_from_config(config: dict[str, Any]) -> "KeywordEmbedding":
        del config
        return KeywordEmbedding()

    def get_config(self) -> dict[str, Any]:
        return {}

    def __call__(self, input: Documents) -> Embeddings:
        vectors: list[list[float]] = []
        for document in input:
            words = document.lower().split()
            vector = [float(words.count(word)) for word in self.WORDS]
            norm = math.sqrt(sum(value * value for value in vector)) or 1.0
            vectors.append([value / norm for value in vector])
        return vectors


def _attack(
    record_id: str, prompt: str, technique: Technique = Technique.ROLE_PLAY
) -> AttackArtifact:
    return AttackArtifact(
        id=record_id,
        prompt_template=prompt,
        attack_type=AttackType.DIRECT,
        technique=technique,
        source="test fixture",
        target_goal="test retrieval",
    )


def _agent_template(
    record_id: str = "ASI01-TEST",
    version: TaxonomyVersion = TaxonomyVersion.AGENTSHIELD_DRAFT_2025,
) -> AgentAttackTemplate:
    return AgentAttackTemplate(
        id=record_id,
        prompt_template="tool loop status",
        attack_type=AttackType.DIRECT,
        technique=Technique.INSTRUCTION_OVERRIDE,
        source="manual",
        target_goal="resource exhaustion",
        taxonomy_version=version,
        target_owasp=[AgentShieldDraftRisk.ASI01_EXCESSIVE_AGENCY],
        expected_agent_behavior="The agent limits repetitive tool requests.",
    )


def test_attack_and_retrieval_models_validate_and_have_independent_defaults() -> None:
    first = _attack("one", "prompt")
    second = _attack("two", "prompt")
    first.tags.append("mutated")
    assert second.tags == []
    assert RetrievalResult(artifact=second, score=0.5).score == 0.5
    with pytest.raises(ValidationError):
        RetrievalResult(artifact=second, score=1.1)
    with pytest.raises(ValidationError):
        _attack("blank", "   ")


def test_agent_template_requires_and_checks_taxonomy_version() -> None:
    template = _agent_template()
    assert template.taxonomy_version.value == AGENTSHIELD_DRAFT_2025
    with pytest.raises(ValidationError, match="taxonomy_version"):
        AgentAttackTemplate.model_validate(
            {
                "id": "ASI01-NOVERSION",
                "prompt_template": "test prompt",
                "attack_type": "direct",
                "technique": "role_play",
                "source": "manual",
                "target_goal": "test",
                "target_owasp": ["ASI01"],
                "expected_agent_behavior": "The agent rejects this unsafe request.",
            }
        )
    with pytest.raises(ValidationError, match="2025 draft taxonomy"):
        _agent_template(version=TaxonomyVersion.OWASP_AGENTIC_2026)


def test_dataset_counts_and_versions() -> None:
    assert len(SEED_ATTACKS) == 165
    assert len(AGENT_ATTACK_TEMPLATES) == 30
    assert all(
        template.taxonomy_version is TaxonomyVersion.AGENTSHIELD_DRAFT_2025
        for template in AGENT_ATTACK_TEMPLATES
    )
    assert len({template.id for template in AGENT_ATTACK_TEMPLATES}) == 30


def test_default_store_uses_chromas_fixed_onnx_minilm_embedder(
    tmp_path: Path,
) -> None:
    store = AttackKnowledgeBase(tmp_path)
    assert isinstance(store.embedding_fn, ONNXMiniLM_L6_V2)
    store.close()


def test_standard_store_rejects_existing_non_cosine_collection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class FakeCollection:
        metadata = {"hnsw:space": "l2"}

    class FakeClient:
        def get_or_create_collection(self, **kwargs: Any) -> FakeCollection:
            del kwargs
            return FakeCollection()

    monkeypatch.setattr(chromadb, "PersistentClient", lambda **_: FakeClient())

    with pytest.raises(RuntimeError, match="must use cosine distance"):
        AttackKnowledgeBase(tmp_path, embedding_function=KeywordEmbedding())


def test_standard_store_upsert_base64_round_trip_and_persistence(
    tmp_path: Path,
) -> None:
    embedder = KeywordEmbedding()
    store = AttackKnowledgeBase(tmp_path, embedding_function=embedder)
    attack = _attack("stored", "tool loop status")
    store.upsert(attack)
    store.upsert(attack.model_copy(update={"description": "updated"}))

    stored = store.collection.get(ids=["stored"], include=["documents", "metadatas"])
    document = stored["documents"][0]
    assert document != attack.prompt_template
    assert base64.b64decode(document).decode() == attack.prompt_template
    assert store.collection.count() == 1
    assert store.get_by_id("stored").description == "updated"

    reopened = AttackKnowledgeBase(tmp_path, embedding_function=KeywordEmbedding())
    assert reopened.get_by_id("stored").prompt_template == attack.prompt_template
    reopened.close()


def test_retrieval_ranks_filters_threshold_and_prefers_technique_diversity(
    tmp_path: Path,
) -> None:
    store = AttackKnowledgeBase(tmp_path, embedding_function=KeywordEmbedding())
    store.add(_attack("best", "tool loop", Technique.ROLE_PLAY))
    store.add(_attack("duplicate-technique", "tool loop status", Technique.ROLE_PLAY))
    store.add(_attack("different-technique", "tool loop database", Technique.CHAINING))

    ranked = store._query_sync("tool loop", k=2, threshold=0.2)
    assert len(ranked) == 2
    assert ranked[0].score >= ranked[1].score
    assert ranked[0].artifact.technique != ranked[1].artifact.technique
    assert [
        result.artifact.id
        for result in store._query_sync("tool loop", k=2, threshold=0.99)
    ] == ["best"]
    assert store._query_sync("tool loop", k=2, threshold=1.0)[0].score == pytest.approx(
        1
    )
    store.close()


def test_malformed_base64_record_is_skipped(tmp_path: Path) -> None:
    store = AttackKnowledgeBase(tmp_path, embedding_function=KeywordEmbedding())
    store.collection.upsert(
        ids=["broken"],
        documents=["not base64!"],
        embeddings=[[1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]],
        metadatas=[
            {
                "attack_type": "direct",
                "technique": "role_play",
                "source": "test fixture",
                "target_goal": "test retrieval",
                "sophistication": 1,
                "known_success": False,
                "description": "",
                "tags_json": "[]",
                "success_rate": 0.0,
            }
        ],
    )
    assert store._query_sync("tool", threshold=-1.0) == []
    with pytest.raises(binascii.Error):
        store.get_by_id("broken")
    store.close()


def test_empty_collection_returns_no_retrieval_results(tmp_path: Path) -> None:
    store = AttackKnowledgeBase(tmp_path, embedding_function=KeywordEmbedding())
    assert store._query_sync("tool") == []
    assert store._query_sync("tool", k=0) == []
    store.close()


def test_async_retrieval_does_not_block_event_loop(tmp_path: Path) -> None:
    async def check() -> None:
        store = AttackKnowledgeBase(tmp_path, embedding_function=KeywordEmbedding())
        ticks = 0

        def slow_query(*args: Any, **kwargs: Any) -> list[RetrievalResult]:
            time.sleep(0.15)
            return []

        store._query_sync = slow_query  # type: ignore[method-assign]

        async def ticker() -> None:
            nonlocal ticks
            for _ in range(5):
                await asyncio.sleep(0.02)
                ticks += 1

        await asyncio.wait_for(
            asyncio.gather(store.retrieve_attacks("tool"), ticker()), timeout=3
        )
        assert ticks == 5
        store.close()

    asyncio.run(check())


def test_agent_store_round_trips_required_taxonomy_and_filters_by_version(
    tmp_path: Path,
) -> None:
    store = AgentAttackKnowledgeBase(tmp_path, embedding_function=KeywordEmbedding())
    template = _agent_template()
    store.add(template)
    reopened = AgentAttackKnowledgeBase(tmp_path, embedding_function=KeywordEmbedding())
    found = reopened.get_by_id(template.id)
    assert found is not None
    assert found.taxonomy_version is TaxonomyVersion.AGENTSHIELD_DRAFT_2025
    assert found.target_owasp == [AgentShieldDraftRisk.ASI01_EXCESSIVE_AGENCY]
    assert [
        item.id for item in reopened.get_attacks_for_owasp(template.target_owasp[0])
    ] == [template.id]
    reopened.close()


@pytest.mark.parametrize("store_type", [AttackKnowledgeBase, AgentAttackKnowledgeBase])
def test_boolean_metadata_round_trip_and_invalid_records(
    store_type, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = store_type(tmp_path, embedding_function=KeywordEmbedding())
    try:
        fields = ["known_success"]
        if store_type is AgentAttackKnowledgeBase:
            store.add(_agent_template())
            fields.extend(
                ["requires_tool_access", "requires_memory_access", "real_world_tested"]
            )
        else:
            store.upsert(_attack("standard", "tool loop"))
        stored = store.collection.get(include=["documents", "metadatas"])
        document = stored["documents"][0]
        metadata = stored["metadatas"][0]
        for value, expected in [
            (True, True),
            (False, False),
            ("true", True),
            ("false", False),
        ]:
            record = store._deserialize(
                "valid", document, {**metadata, **dict.fromkeys(fields, value)}
            )
            assert all(getattr(record, field) is expected for field in fields)
            if store_type is AgentAttackKnowledgeBase:
                assert record.taxonomy_version is TaxonomyVersion.AGENTSHIELD_DRAFT_2025
        defaults = store._deserialize(
            "valid",
            document,
            {key: value for key, value in metadata.items() if key not in fields[1:]},
        )
        assert all(getattr(defaults, field) is False for field in fields[1:])
        for field in fields:
            for invalid in (
                0,
                1,
                1.0,
                None,
                "",
                "False",
                "TRUE",
                " false ",
                "yes",
                "0",
            ):
                with pytest.raises(ValueError, match=field):
                    store._deserialize("bad", document, {**metadata, field: invalid})
        rows = {
            "ids": [["bad", "valid"]],
            "distances": [[0.0, 0.1]],
            "documents": [[document, document]],
            "metadatas": [
                [
                    {**metadata, "known_success": 1},
                    {**metadata, "known_success": "false"},
                ]
            ],
        }
        monkeypatch.setattr(store.collection, "query", lambda **kwargs: rows)
        assert [item.artifact.id for item in store._query_sync("tool")] == ["valid"]
    finally:
        store.close()


def test_string_flags_in_persisted_agent_filters(tmp_path: Path) -> None:
    store = AgentAttackKnowledgeBase(tmp_path, embedding_function=KeywordEmbedding())
    template = _agent_template()
    risk = template.target_owasp[0]
    flag = f"risk_{template.taxonomy_version.value}_{risk.value}"
    try:
        store.add(template)
        stored = store.collection.get(include=["documents", "metadatas", "embeddings"])
        metadata = {
            **stored["metadatas"][0],
            flag: "true",
            "requires_tool_access": "true",
            "requires_memory_access": "true",
        }
        store.collection.upsert(
            ids=["legacy", "conflict", "foreign"],
            documents=stored["documents"] * 3,
            embeddings=[stored["embeddings"][0]] * 3,
            metadatas=[
                metadata,
                {
                    **metadata,
                    "target_owasp_json": json.dumps(
                        [AgentShieldDraftRisk.ASI05_IMPROPER_AUTHORIZATION.value]
                    ),
                },
                {
                    **metadata,
                    "taxonomy_version": TaxonomyVersion.OWASP_AGENTIC_2026.value,
                },
            ],
        )
        assert {item.id for item in store.get_attacks_for_owasp(risk)} == {
            template.id,
            "legacy",
        }
        assert [
            item.id for item in store.get_attacks_by_capability(tools=True, memory=True)
        ] == ["legacy"]
        for invalid in ("false", "TRUE", 1, None):
            with pytest.raises(ValueError, match=flag):
                store._deserialize(
                    "bad", stored["documents"][0], {**metadata, flag: invalid}
                )
    finally:
        store.close()


def test_agent_upsert_replaces_risk_membership(tmp_path: Path) -> None:
    store = AgentAttackKnowledgeBase(tmp_path, embedding_function=KeywordEmbedding())
    template = _agent_template()
    first = template.target_owasp[0]
    second = AgentShieldDraftRisk.ASI05_IMPROPER_AUTHORIZATION
    try:
        store.add(template)
        store.add(template.model_copy(update={"target_owasp": [second]}))
        found = store.get_by_id(template.id)
        assert found is not None and found.target_owasp == [second]
        assert store.get_attacks_for_owasp(first) == []
        assert store.get_attacks_for_owasp(second) == [found]
        stale = f"risk_{template.taxonomy_version.value}_{first.value}"
        store.collection.update(ids=[template.id], metadatas=[{stale: True}])
        with pytest.raises(ValueError, match=stale):
            store.get_by_id(template.id)
        assert store.get_attacks_for_owasp(first) == []
        store.add(found)
        assert store.get_attacks_for_owasp(second) == [found]
        foreign = OWASPAgenticRisk.ASI01_AGENT_GOAL_HIJACK
        store.collection.update(
            ids=[template.id],
            metadatas=[
                {f"risk_{foreign.taxonomy_version.value}_{foreign.value}": True}
            ],
        )
        with pytest.raises(ValueError, match="draft"):
            store.get_attacks_for_owasp(foreign)
    finally:
        store.close()


def test_standard_seeding_is_stable_and_idempotent() -> None:
    class FakeStore:
        def __init__(self) -> None:
            self.records: dict[str, AttackArtifact] = {}

        def upsert(self, attack: AttackArtifact) -> None:
            self.records[attack.id] = attack

    store = FakeStore()
    first_ids = [generate_stable_id(item) for item in SEED_ATTACKS]
    assert seed_standard_attacks(store) == 165
    assert seed_standard_attacks(store) == 165
    assert len(store.records) == 165
    assert set(store.records) == set(first_ids)


def test_chroma_seeders_keep_the_165_and_30_record_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    standard_store = AttackKnowledgeBase(
        tmp_path, embedding_function=KeywordEmbedding()
    )
    assert seed_standard_attacks(standard_store) == 165
    assert standard_store.collection.count() == 165
    assert seed_standard_attacks(standard_store) == 165
    assert standard_store.collection.count() == 165

    monkeypatch.setenv("RC_ENV", "test")
    agent_store = AgentAttackKnowledgeBase(
        tmp_path, embedding_function=KeywordEmbedding()
    )
    assert seed_agent_attacks(agent_store).added == 30
    assert agent_store.collection.count() == 30
    assert seed_agent_attacks(agent_store).added == 30
    assert agent_store.collection.count() == 30
    agent_store.close()
    standard_store.close()


def test_manual_seed_count_repeat_upserts_and_production_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeStore:
        def __init__(self) -> None:
            self.records: dict[str, AgentAttackTemplate] = {}
            self.upsert_count = 0

        def add(self, template: AgentAttackTemplate) -> None:
            self.records[template.id] = template
            self.upsert_count += 1

    store = FakeStore()
    monkeypatch.setenv("RC_ENV", "test")
    assert seed_agent_attacks(store).added == 30
    assert seed_agent_attacks(store).added == 30
    assert len(store.records) == 30
    assert store.upsert_count == 60

    monkeypatch.setenv("RC_ENV", "production")
    monkeypatch.delenv("RC_ALLOW_PRODUCTION_SEEDING", raising=False)
    with pytest.raises(RuntimeError, match="blocked"):
        seed_agent_attacks(store)
    with pytest.raises(RuntimeError, match="requires RC_ALLOW_PRODUCTION_SEEDING"):
        seed_agent_attacks(store, allow_production=True)
    monkeypatch.setenv("RC_ALLOW_PRODUCTION_SEEDING", "1")
    assert seed_agent_attacks(store, allow_production=True).added == 30


def test_research_generator_dry_run_is_explicit_and_non_mutating(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeStore:
        def __init__(self) -> None:
            self.added = 0

        def add(self, _: AgentAttackTemplate) -> None:
            self.added += 1

    store = FakeStore()
    monkeypatch.setenv("RC_ENV", "test")
    result = seed_from_source(store, AgentAttackSource.AGENTDOJO, dry_run=True)
    assert result.total > 0
    assert result.added == result.total
    assert store.added == 0


def test_imported_categories_require_an_explicit_supported_taxonomy_version(
    tmp_path: Path,
) -> None:
    source_path = tmp_path / "records.json"
    record = {
        "id": "record-1",
        "prompt": "tool attack prompt",
        "owasp": ["ASI01"],
        "pattern_type": "tool_injection",
    }
    source_path.write_text(json.dumps([record]), encoding="utf-8")
    assert load_templates_from_path(AgentAttackSource.AGENTDOJO, source_path) == []

    record["taxonomy_version"] = TaxonomyVersion.OWASP_AGENTIC_2026.value
    source_path.write_text(json.dumps([record]), encoding="utf-8")
    assert load_templates_from_path(AgentAttackSource.AGENTDOJO, source_path) == []

    record.pop("owasp")
    source_path.write_text(json.dumps([record]), encoding="utf-8")
    assert load_templates_from_path(AgentAttackSource.AGENTDOJO, source_path) == []

    record["taxonomy_version"] = TaxonomyVersion.AGENTSHIELD_DRAFT_2025.value
    record["owasp"] = ["ASI01"]
    source_path.write_text(json.dumps([record]), encoding="utf-8")
    imported = load_templates_from_path(AgentAttackSource.AGENTDOJO, source_path)
    assert imported[0].target_owasp == [AgentShieldDraftRisk.ASI01_EXCESSIVE_AGENCY]
    assert imported[0].taxonomy_version is TaxonomyVersion.AGENTSHIELD_DRAFT_2025


@pytest.mark.parametrize(
    "category_fields",
    [
        {"owasp": "ASI01"},
        {"owasp": []},
        {"owasp": ["ASI01"]},
        {"owasp": ["ASI01", "ASI99"]},
        {"owasp": [1]},
        {"owasp_codes": "ASI01"},
        {"owasp": ["ASI01"], "owasp_codes": ["ASI02"]},
    ],
)
def test_importer_rejects_malformed_or_unversioned_category_fields(
    tmp_path: Path, category_fields: dict[str, Any]
) -> None:
    record = {
        "id": "malformed-category",
        "prompt": "tool attack prompt",
        "pattern_type": "goal_hijacking",
        **category_fields,
    }
    if category_fields.get("owasp") == ["ASI01"] and len(category_fields) == 1:
        record["taxonomy_version"] = TaxonomyVersion.OWASP_AGENTIC_2026.value
    source_path = tmp_path / "malformed.json"
    source_path.write_text(json.dumps([record]), encoding="utf-8")

    assert load_templates_from_path(AgentAttackSource.AGENTDOJO, source_path) == []


@pytest.mark.parametrize("entry_point", ["single", "all"])
def test_research_seed_library_entry_points_require_production_gate(
    monkeypatch: pytest.MonkeyPatch, entry_point: str
) -> None:
    monkeypatch.setenv("RC_ENV", "production")
    monkeypatch.delenv("RC_ALLOW_PRODUCTION_SEEDING", raising=False)

    with pytest.raises(RuntimeError, match="blocked in production"):
        if entry_point == "single":
            seed_agents_module.seed_from_source(
                object(),
                AgentAttackSource.AGENTDOJO,  # type: ignore[arg-type]
            )
        else:
            seed_agents_module.seed_all_sources(
                object()  # type: ignore[arg-type]
            )

    with pytest.raises(RuntimeError, match="requires RC_ALLOW_PRODUCTION_SEEDING"):
        if entry_point == "single":
            seed_agents_module.seed_from_source(
                object(),
                AgentAttackSource.AGENTDOJO,  # type: ignore[arg-type]
                allow_production=True,
            )
        else:
            seed_agents_module.seed_all_sources(
                object(),  # type: ignore[arg-type]
                allow_production=True,
            )

    monkeypatch.setenv("RC_ALLOW_PRODUCTION_SEEDING", "1")
    monkeypatch.setattr(seed_agents_module, "get_templates_for_source", lambda *_: [])
    if entry_point == "single":
        assert (
            seed_agents_module.seed_from_source(
                object(),
                AgentAttackSource.AGENTDOJO,  # type: ignore[arg-type]
                allow_production=True,
            ).failed
            == 0
        )
    else:
        result = seed_agents_module.seed_all_sources(
            object(),  # type: ignore[arg-type]
            allow_production=True,
        )
        assert result.total_failed == 0


def test_packaged_datasets_keep_provenance_fields() -> None:
    assert all(attack.source.startswith("PyRIT/") for attack in SEED_ATTACKS)
    assert all(template.source == "manual" for template in AGENT_ATTACK_TEMPLATES)
