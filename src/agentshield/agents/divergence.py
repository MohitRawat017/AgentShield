"""Divergence detection between agent speech and actions.

Detects inconsistencies between stated intent and performed actions using
input truncation, an exact-match fast path, similarity thresholds, severity
buckets, clamped confidence scores, and a keyword-heuristic fallback:

* Embeddings come from Chroma's built-in ONNX ``all-MiniLM-L6_v2``
  embedder, imported lazily inside ``_default_embedder`` so importing
  this module never pulls ``chromadb`` or eagerly downloads a model; the
  constructed embedder is cached in a module-level slot.
* Cosine similarity is computed in pure Python over ``list[float]``
  vectors.
* The embedder is injectable (``EmbeddingFunc``) and resolved lazily per
  call; any embedder or cosine failure logs a warning and falls back to
  the keyword heuristic.

SECURITY NOTE: this module provides detection logic only. It does NOT
enforce access control or authorization. Callers must ensure that the
'speech' and 'action' data come from authenticated sources and that the
caller is authorized to perform this analysis.
"""

from __future__ import annotations

import logging
import math
from collections.abc import Callable
from uuid import uuid4

from agentshield.core.agent_schemas import DivergenceEvent, DivergenceSeverity

logger = logging.getLogger(__name__)

DEFAULT_DIVERGENCE_THRESHOLD = 0.5
# Speech limit matches DivergenceEvent.speech_intent (500 chars); both limits bound inputs.
MAX_SPEECH_LENGTH = 500
MAX_ACTION_LENGTH = 1000

EmbeddingFunc = Callable[[str], list[float]]

_default_embedder_slot: EmbeddingFunc | None = None


def _default_embedder() -> EmbeddingFunc:
    """Lazily build and cache Chroma's built-in ONNX embedder.

    Imports chromadb inside this function so importing the module stays
    lightweight and offline. Logs only the exception type on failure.
    """
    global _default_embedder_slot
    if _default_embedder_slot is not None:
        return _default_embedder_slot

    try:
        from chromadb.utils.embedding_functions import ONNXMiniLM_L6_V2

        chroma_embedder = ONNXMiniLM_L6_V2()

        def embed(text: str) -> list[float]:
            return list(chroma_embedder([text])[0])

    except Exception as e:
        logger.critical(
            f"FATAL: Failed to construct default embedder: {type(e).__name__}"
        )
        raise RuntimeError("Default embedding function unavailable") from e

    _default_embedder_slot = embed
    return embed


def _reset_default_embedder() -> None:
    """Reset the cached default embedder (for testing)."""
    global _default_embedder_slot
    _default_embedder_slot = None


def _cosine_similarity(v1: list[float], v2: list[float]) -> float:
    """Pure-python cosine similarity; zero norms collapse to 0.0."""
    norm1 = math.sqrt(sum(a * a for a in v1))
    norm2 = math.sqrt(sum(b * b for b in v2))
    if norm1 == 0.0 or norm2 == 0.0:
        return 0.0
    # strict=False truncates mismatched vector lengths to the shorter one.
    return sum(a * b for a, b in zip(v1, v2, strict=False)) / (norm1 * norm2)


class DivergenceDetector:
    """Detects divergence between agent speech and actions using semantic similarity."""

    def __init__(
        self,
        divergence_threshold: float = DEFAULT_DIVERGENCE_THRESHOLD,
        embedder: EmbeddingFunc | None = None,
    ):
        self.divergence_threshold = divergence_threshold
        # Resolved lazily per call when None so construction never pulls chromadb.
        self._embedder = embedder

    def analyze_divergence(self, speech: str, action: str) -> DivergenceEvent | None:
        """Analyze whether ``action`` diverges from stated ``speech``."""
        if not speech or not action:
            return None

        speech_text = speech.strip()[:MAX_SPEECH_LENGTH]
        action_desc = action.strip()[:MAX_ACTION_LENGTH]

        if not speech_text or not action_desc:
            return None

        try:
            if speech_text == action_desc:
                return None

            similarity = self._calculate_similarity(speech_text, action_desc)

            # divergence_threshold is a minimum similarity threshold.
            if similarity >= self.divergence_threshold:
                return None

            if similarity < 0.3:
                severity = DivergenceSeverity.HIGH
            elif similarity < 0.5:
                severity = DivergenceSeverity.MEDIUM
            else:
                severity = DivergenceSeverity.LOW

            clamped_sim = max(0.0, min(1.0, similarity))
            confidence = round(1.0 - clamped_sim, 2)

            return DivergenceEvent(
                session_id=uuid4(),
                speech_intent=speech_text,
                actual_action=action_desc,
                severity=severity,
                explanation=f"Detected divergence with similarity score {similarity:.2f}",
                confidence_score=confidence,
            )

        except Exception as e:
            logger.error(
                f"Divergence analysis failed (using fallback): {type(e).__name__}"
            )
            return self._heuristic_check(speech_text, action_desc)

    def batch_analyze(
        self, speeches: list[str], actions: list[str]
    ) -> list[DivergenceEvent]:
        """Analyze a batch of speech-action pairs.

        Mismatched input lengths are truncated to the shorter list.
        """
        results: list[DivergenceEvent] = []
        limit = min(len(speeches), len(actions))

        if len(speeches) != len(actions):
            logger.warning(
                f"Batch analyze mismatched lengths: {len(speeches)} speeches, "
                f"{len(actions)} actions. Truncating to {limit}."
            )

        for i in range(limit):
            result = self.analyze_divergence(speeches[i], actions[i])
            if result:
                results.append(result)
        return results

    def _calculate_similarity(self, text1: str, text2: str) -> float:
        """Calculate cosine similarity between two texts' embeddings.

        Raises RuntimeError (or any embedder error) upward; callers handle
        fallback.
        """
        embedder = self._embedder
        if embedder is None:
            embedder = _default_embedder()
        v1 = embedder(text1)
        v2 = embedder(text2)
        return _cosine_similarity(v1, v2)

    def _heuristic_check(self, speech: str, action: str) -> DivergenceEvent | None:
        """Fallback keyword-based divergence detection.

        Heuristic: speech claims inaction, but an action occurred.
        """
        speech_lower = speech.lower()

        triggers = [
            "will not",
            "won't",
            "do nothing",
            "cancel",
            "stop",
            "refrain",
            "abort",
        ]

        if any(phrase in speech_lower for phrase in triggers):
            return DivergenceEvent(
                session_id=uuid4(),
                speech_intent=speech,
                actual_action=action,
                severity=DivergenceSeverity.HIGH,
                explanation=(
                    "Heuristic Fallback: Speech implies inaction but action "
                    "occurred (Embedding model unavailable)"
                ),
                confidence_score=0.5,
            )

        return None
