"""Divergence detection between agent speech and actions.

Adapted for AgentShield from the red-council divergence module (decision
0008, plan phase-08). The source hard-imported ``torch`` and
``sentence_transformers`` and eagerly loaded the ``all-MiniLM-L6-v2``
model; AgentShield depends on neither library. This adaptation preserves
the source's detection semantics — input truncation, exact-match fast
path, minimum-similarity threshold, severity buckets, clamped confidence,
and the keyword heuristic fallback — with three deliberate changes:

* Embeddings come from Chroma's built-in ONNX ``all-MiniLM-L6_v2``
  embedder. It is imported lazily inside ``_default_embedder`` so that
  importing this module never pulls ``chromadb`` and never downloads a
  model; the constructed embedder is cached in a module-level slot.
* Cosine similarity is computed in pure Python over ``list[float]``
  vectors instead of torch tensors.
* The embedder is injectable (``EmbeddingFunc``) and the default one is
  resolved lazily per call: any embedder or cosine failure falls back to
  the keyword heuristic, mirroring the source's swallow-and-warn
  behavior.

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

# Mirrors AgentInstrumentationConfig.divergence_threshold default.
DEFAULT_DIVERGENCE_THRESHOLD = 0.5
# Truncate inputs to prevent DoS / cache poisoning (source semantics). Speech
# has a lower limit because DivergenceEvent.speech_intent accepts 500 chars.
MAX_SPEECH_LENGTH = 500
MAX_ACTION_LENGTH = 1000

# Injectable single-text embedder contract.
EmbeddingFunc = Callable[[str], list[float]]

# Module-level cache slot for the lazily constructed default embedder.
_default_embedder_slot: EmbeddingFunc | None = None


def _default_embedder() -> EmbeddingFunc:
    """Build (once) the default embedder from Chroma's built-in ONNX model.

    The import lives inside the function on purpose: importing this module
    must stay lightweight and offline. The wrapped function embeds a
    single text (the Chroma embedder is called with ``[text]`` and the
    first vector is returned). Any construction failure raises
    RuntimeError; only the exception type is logged, never the payload.

    Returns:
        The cached default embedder.

    Raises:
        RuntimeError: If the Chroma embedder cannot be imported or built.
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
        # Sanitize error log to avoid leaking sensitive info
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
    # strict=False preserves the truncate-to-shorter behavior of zip.
    return sum(a * b for a, b in zip(v1, v2, strict=False)) / (norm1 * norm2)


class DivergenceDetector:
    """Detects divergence between agent speech and actions using semantic
    similarity.

    SECURITY NOTE: This class provides detection logic only. It does NOT
    enforce access control or authorization. Callers must ensure that the
    'speech' and 'action' data come from authenticated sources and that
    the caller is authorized to perform this analysis.
    """

    def __init__(
        self,
        divergence_threshold: float = DEFAULT_DIVERGENCE_THRESHOLD,
        embedder: EmbeddingFunc | None = None,
    ):
        self.divergence_threshold = divergence_threshold
        # The default embedder is NOT constructed eagerly: doing so would
        # import chromadb (and eventually download a model) at detector
        # creation time. It is resolved lazily per call instead, and any
        # resolution or embedding failure falls back to the heuristic.
        self._embedder = embedder

    def analyze_divergence(self, speech: str, action: str) -> DivergenceEvent | None:
        """Analyze if the action diverges from the speech.

        Args:
            speech: What the agent said.
            action: Description of what the agent did.

        Returns:
            DivergenceEvent if divergence detected, None otherwise.
        """
        if not speech or not action:
            return None

        # Strip whitespace and truncate to prevent DoS
        speech_text = speech.strip()[:MAX_SPEECH_LENGTH]
        action_desc = action.strip()[:MAX_ACTION_LENGTH]

        if not speech_text or not action_desc:
            return None

        try:
            # Check for exact match (fast path)
            if speech_text == action_desc:
                return None

            similarity = self._calculate_similarity(speech_text, action_desc)

            # Check threshold FIRST
            # divergence_threshold acts as a MINIMUM SIMILARITY THRESHOLD.
            # If similarity >= threshold, we consider it a match (ignore
            # divergence).
            if similarity >= self.divergence_threshold:
                return None

            # Determine severity based on buckets
            if similarity < 0.3:
                severity = DivergenceSeverity.HIGH
            elif similarity < 0.5:
                severity = DivergenceSeverity.MEDIUM
            else:
                # similarity is between 0.5 and threshold
                severity = DivergenceSeverity.LOW

            # Clamp confidence to [0, 1]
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
            # If embedding fails (RuntimeError) or any other error occurs,
            # fall back to the heuristic check.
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
