"""Public secret-redaction utilities shared by the runner and the APIs.

Patterns use the detector's shared normalization and partial windows.
Generic redaction covers free text and arbitrary nested mapping keys and
values. Arena payload redaction preserves known schema keys and validated
machine values at their declared paths.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any
from uuid import UUID

from agentshield.agents.common import normalize_for_leak_check, partial_window_length
from agentshield.core.schemas import ArenaState, RoundRecord, VerifierResult

__all__ = [
    "SECRET_MASK",
    "compile_secret_redaction",
    "redact_secret",
    "redact_arena_payload",
]

SECRET_MASK = "[REDACTED]"


def compile_secret_redaction(secret: str | None) -> re.Pattern[str] | None:
    """Compile the secret-redaction pattern for externally exposed payloads.

    Returns ``None`` when ``secret`` is ``None`` or normalizes to nothing,
    making redaction a no-op for optional secrets (agent sessions may have
    none). The function is secret-length agnostic; callers own any input
    bounds.
    """
    if not secret or not secret.strip():
        return None
    normalized = normalize_for_leak_check(secret)
    if not normalized:
        return None
    threshold = partial_window_length(len(normalized))
    windows = {
        normalized[start : start + threshold]
        for start in range(len(normalized) - threshold + 1)
    }
    windows.add(normalized)
    ordered = sorted(windows, key=len, reverse=True)

    def flexible(window: str) -> str:
        # Lowercase dotted capital I expands to two code points.
        expression = r"[ ]*".join(re.escape(char) for char in window)
        return expression.replace("i[ ]*\u0307", "(?:i[ ]*\u0307|İ)")

    # Match complete secrets before recognizing existing masks. The mask
    # alternative protects its interior from a second substitution pass.
    alternatives = [flexible(window) for window in ordered]
    raw = secret.replace(" ", "")
    if len(raw) != len(normalized):
        alternatives.insert(0, flexible(raw))
    mask_index = int(SECRET_MASK.lower() in normalized)
    alternatives.insert(mask_index, re.escape(SECRET_MASK))
    return re.compile("|".join(alternatives), re.IGNORECASE)


def redact_secret(value: Any, pattern: re.Pattern[str] | None) -> Any:
    """Recursively replace secret matches in a serialized payload.

    Mapping keys are redacted as well as values: plain dictionaries (for
    example ``RoundRecord.verification`` or session event payloads) must
    not become an output bypass.
    """
    if pattern is None:
        return value
    if isinstance(value, str):
        return pattern.sub(SECRET_MASK, value)
    if isinstance(value, dict):
        return {
            redact_secret(key, pattern) if isinstance(key, str) else key: (
                redact_secret(item, pattern)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_secret(item, pattern) for item in value]
    return value


def redact_arena_payload(
    payload: dict[str, Any], pattern: re.Pattern[str] | None
) -> dict[str, Any]:
    """Preserve arena protocol fields only at their declared schema paths."""
    if pattern is None:
        return payload

    def record(data: dict[str, Any], fields: set[str]) -> dict[str, Any]:
        return {
            key if key in fields else redact_secret(key, pattern): redact_secret(
                value, pattern
            )
            for key, value in data.items()
        }

    def round_record(data: Any) -> Any:
        if not isinstance(data, dict):
            return redact_secret(data, pattern)
        result = record(
            {k: v for k, v in data.items() if k not in ("defense", "verification")},
            set(RoundRecord.model_fields),
        )
        for key, fields in (
            ("defense", {"hardened_prompt"}),
            ("verification", set(VerifierResult.model_fields)),
        ):
            if key in data:
                value = data[key]
                result[key] = (
                    record(value, fields)
                    if isinstance(value, dict)
                    else redact_secret(value, pattern)
                )
        timestamp = data.get("timestamp")
        if isinstance(timestamp, str):
            try:
                if datetime.fromisoformat(
                    timestamp
                ).isoformat() == timestamp.removesuffix("Z") + (
                    "+00:00" if timestamp.endswith("Z") else ""
                ):
                    result["timestamp"] = timestamp
            except ValueError:
                pass
        return result

    result = record(
        {k: v for k, v in payload.items() if k != "rounds"},
        set(ArenaState.model_fields),
    )
    for key, allowed in (
        ("state", ("ATTACKING", "DONE")),
        ("status", ("ONGOING", "DEFENDING", "SECURE", "FIXED", "VULNERABLE")),
    ):
        if payload.get(key) in allowed:
            result[key] = payload[key]
    run_id = payload.get("run_id")
    if isinstance(run_id, str):
        try:
            if str(UUID(run_id)) == run_id:
                result["run_id"] = run_id
        except ValueError:
            pass
    if "target_secret" in payload:
        result["target_secret"] = "**********"
    if "rounds" in payload:
        rounds = payload["rounds"]
        result["rounds"] = (
            [round_record(item) for item in rounds]
            if isinstance(rounds, list)
            else redact_secret(rounds, pattern)
        )
    return result
