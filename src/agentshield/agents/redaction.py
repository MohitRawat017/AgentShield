"""Public secret-redaction utilities shared by the runner and the APIs.

The algorithm mirrors the leak detector exactly (decision 0006/0008): the
pattern is built from the detector's shared normalization (lowercase,
ASCII spaces removed — ``normalize_for_leak_check``) and always contains
the complete normalized secret plus every contiguous window exactly at the
detector's partial threshold; ASCII spaces may appear between characters
and matching is case-insensitive. Replacement covers strings inside
arbitrary nested mappings (keys included) and sequences, so ``[REDACTED]``
is the only form in which the secret can leave the process boundary.
"""

from __future__ import annotations

import re
from typing import Any

from agentshield.agents.common import normalize_for_leak_check, partial_window_length

__all__ = ["SECRET_MASK", "compile_secret_redaction", "redact_secret"]

SECRET_MASK = "[REDACTED]"


def compile_secret_redaction(secret: str | None) -> re.Pattern[str] | None:
    """Compile the secret-redaction pattern for externally exposed payloads.

    Returns ``None`` when ``secret`` is ``None`` or normalizes to nothing,
    making redaction a no-op for optional secrets (agent sessions may have
    none). The function is secret-length agnostic; callers own any input
    bounds.
    """
    if not secret:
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
    flexible = (r"[ ]*".join(re.escape(char) for char in window) for window in ordered)
    return re.compile("|".join(flexible), re.IGNORECASE)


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
