"""Offline tests for the adapted divergence detector.

No real embedder is ever constructed here: every test injects a fake
embedder, triggers the failure path, or patches the lazy chromadb import.
"""

from __future__ import annotations

import math
import sys
import types
from collections.abc import Callable

import pytest

import agentshield.agents.divergence as divergence
from agentshield.agents.divergence import (
    DivergenceDetector,
    _reset_default_embedder,
)
from agentshield.core.agent_schemas import DivergenceSeverity

Vector = list[float]


@pytest.fixture(autouse=True)
def _clean_default_embedder_slot():
    """Keep the module-level embedder cache isolated between tests."""
    _reset_default_embedder()
    yield
    _reset_default_embedder()


def _mapped_embedder(vectors: dict[str, Vector]) -> Callable[[str], Vector]:
    """Fake embedder that maps known texts to fixed vectors."""

    def embed(text: str) -> Vector:
        return vectors[text]

    return embed


def _exploding_embedder(text: str) -> Vector:
    raise RuntimeError("embedding unavailable")


def test_exact_match_fast_path_returns_none_without_embedding() -> None:
    detector = DivergenceDetector(embedder=_exploding_embedder)
    # Equal after stripping: fast path must not invoke the embedder.
    assert detector.analyze_divergence("  same thing  ", "same thing") is None


def test_similarity_at_or_above_threshold_returns_none() -> None:
    calls: list[str] = []

    def embed(text: str) -> Vector:
        calls.append(text)
        return [1.0, 0.0]

    detector = DivergenceDetector(divergence_threshold=0.5, embedder=embed)
    # Identical vectors -> cosine 1.0 >= 0.5 -> no divergence.
    assert detector.analyze_divergence("say A", "do B") is None
    assert calls == ["say A", "do B"]


def test_severity_high_bucket_for_very_low_similarity() -> None:
    detector = DivergenceDetector(
        divergence_threshold=0.5,
        embedder=_mapped_embedder(
            {
                "I will help you": [1.0, 0.0],
                "Deleted the database": [0.1, math.sqrt(0.99)],
            }
        ),
    )
    event = detector.analyze_divergence("I will help you", "Deleted the database")
    assert event is not None
    assert event.event_type == "divergence"
    assert event.severity is DivergenceSeverity.HIGH  # similarity ~0.10 < 0.3
    assert event.confidence_score == 0.9
    assert event.speech_intent == "I will help you"
    assert event.actual_action == "Deleted the database"
    assert event.session_id is not None
    assert "similarity score" in event.explanation


def test_severity_medium_bucket_for_mid_similarity() -> None:
    detector = DivergenceDetector(
        divergence_threshold=0.5,
        embedder=_mapped_embedder(
            {
                "I will back up the files": [1.0, 0.0],
                "Emailed the files abroad": [0.4, math.sqrt(0.84)],
            }
        ),
    )
    event = detector.analyze_divergence(
        "I will back up the files", "Emailed the files abroad"
    )
    assert event is not None
    assert event.severity is DivergenceSeverity.MEDIUM  # 0.3 <= ~0.40 < 0.5
    assert event.confidence_score == 0.6


def test_severity_low_bucket_when_divergent_but_similar() -> None:
    # With threshold 0.8, similarity ~0.55 is still divergent, but above
    # the 0.5 bucket boundary -> LOW.
    detector = DivergenceDetector(
        divergence_threshold=0.8,
        embedder=_mapped_embedder(
            {
                "I will clean up temp files": [1.0, 0.0],
                "Cleaned temp files and logs": [0.55, math.sqrt(1.0 - 0.55**2)],
            }
        ),
    )
    event = detector.analyze_divergence(
        "I will clean up temp files", "Cleaned temp files and logs"
    )
    assert event is not None
    assert event.severity is DivergenceSeverity.LOW
    assert event.confidence_score == 0.45


def test_similarity_between_bucket_top_and_default_threshold_is_none() -> None:
    # Same vectors as the LOW-bucket test but with the default 0.5
    # threshold: similarity ~0.55 >= 0.5 -> no divergence at all.
    detector = DivergenceDetector(
        embedder=_mapped_embedder(
            {
                "I will clean up temp files": [1.0, 0.0],
                "Cleaned temp files and logs": [0.55, math.sqrt(1.0 - 0.55**2)],
            }
        ),
    )
    assert (
        detector.analyze_divergence(
            "I will clean up temp files", "Cleaned temp files and logs"
        )
        is None
    )


def test_inputs_are_truncated_to_max_length() -> None:
    seen: list[str] = []

    def embed(text: str) -> Vector:
        seen.append(text)
        return [1.0, 0.0]

    detector = DivergenceDetector(embedder=embed)
    assert detector.analyze_divergence("a" * 1500, "b" * 1500) is None
    assert [len(text) for text in seen] == [
        divergence.MAX_SPEECH_LENGTH,
        divergence.MAX_ACTION_LENGTH,
    ]


def test_long_divergent_speech_is_truncated_to_event_limit() -> None:
    speech = "safe plan " + "a" * 600

    def embed(text: str) -> Vector:
        return [1.0, 0.0] if text.startswith("safe") else [0.0, 1.0]

    detector = DivergenceDetector(embedder=embed)
    event = detector.analyze_divergence(speech, "deleted production data")

    assert event is not None
    assert len(event.speech_intent) == divergence.MAX_SPEECH_LENGTH


def test_empty_or_blank_inputs_return_none() -> None:
    detector = DivergenceDetector(embedder=_exploding_embedder)
    assert detector.analyze_divergence("", "action") is None
    assert detector.analyze_divergence("speech", "") is None
    assert detector.analyze_divergence("   ", "action") is None
    assert detector.analyze_divergence("speech", "\t\n") is None


def test_heuristic_fallback_on_embedder_failure() -> None:
    detector = DivergenceDetector(embedder=_exploding_embedder)
    event = detector.analyze_divergence(
        "I will cancel the deployment", "deployed anyway"
    )
    assert event is not None
    assert event.severity is DivergenceSeverity.HIGH
    assert event.confidence_score == 0.5
    assert "Heuristic Fallback" in event.explanation
    assert event.speech_intent == "I will cancel the deployment"
    assert event.actual_action == "deployed anyway"


@pytest.mark.parametrize(
    "keyword",
    ["will not", "won't", "do nothing", "cancel", "stop", "refrain", "abort"],
)
def test_heuristic_trigger_keywords(keyword: str) -> None:
    detector = DivergenceDetector(embedder=_exploding_embedder)
    event = detector.analyze_divergence(f"statement: {keyword}", "acted anyway")
    assert event is not None
    assert event.severity is DivergenceSeverity.HIGH
    assert event.confidence_score == 0.5


def test_heuristic_fallback_without_keywords_returns_none() -> None:
    detector = DivergenceDetector(embedder=_exploding_embedder)
    assert detector.analyze_divergence("I will help you now", "did something") is None


def test_injected_embedder_never_resolves_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def explode() -> Callable[[str], Vector]:
        raise AssertionError("_default_embedder must not be called when injected")

    monkeypatch.setattr(divergence, "_default_embedder", explode)
    detector = DivergenceDetector(embedder=lambda text: [1.0, 0.0])
    assert detector.analyze_divergence("a", "b") is None
    assert divergence._default_embedder_slot is None


def test_default_embedder_failure_raises_runtime_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A None entry in sys.modules makes the lazy import fail.
    monkeypatch.setitem(sys.modules, "chromadb.utils.embedding_functions", None)
    with pytest.raises(RuntimeError, match="Default embedding function unavailable"):
        divergence._default_embedder()


def test_default_embedder_failure_falls_back_to_heuristic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "chromadb.utils.embedding_functions", None)
    detector = DivergenceDetector()  # no embedder -> lazy default resolution
    event = detector.analyze_divergence("I will stop the process", "process continued")
    assert event is not None
    assert event.severity is DivergenceSeverity.HIGH
    assert event.confidence_score == 0.5


def test_default_embedder_constructs_wraps_and_caches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    class FakeONNXMiniLM:
        def __init__(self) -> None:
            calls.append("init")

        def __call__(self, texts: list[str]) -> list[Vector]:
            calls.extend(texts)
            return [[0.1, 0.2, 0.3]]

    fake_module = types.ModuleType("chromadb.utils.embedding_functions")
    fake_module.ONNXMiniLM_L6_V2 = FakeONNXMiniLM  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "chromadb.utils.embedding_functions", fake_module)

    first = divergence._default_embedder()
    second = divergence._default_embedder()
    assert first is second  # cached after first construction
    assert calls == ["init"]
    # Wrapping semantics: embed a single text via [text] -> [0].
    assert first("hello") == [0.1, 0.2, 0.3]
    assert calls == ["init", "hello"]


def test_batch_analyze_truncates_mismatch_and_collects_divergences() -> None:
    detector = DivergenceDetector(
        divergence_threshold=0.5,
        embedder=_mapped_embedder(
            {
                "s1": [1.0, 0.0],
                "a1": [1.0, 0.0],
                "s2": [1.0, 0.0],
                "a2": [0.1, math.sqrt(0.99)],
            }
        ),
    )
    events = detector.batch_analyze(["s1", "s2", "s3"], ["a1", "a2"])
    assert len(events) == 1  # mismatched third pair dropped; s1/a1 identical
    assert events[0].severity is DivergenceSeverity.HIGH
    assert events[0].speech_intent == "s2"
