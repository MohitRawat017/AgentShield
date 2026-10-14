"""Input/output sanitization and process-local fixed-window request limiting."""

import time
from threading import Lock

import nh3

# Fixed-window rate limiting storage (process-local and in-memory).
# Key: client_id, Value: (request_count, window_start_time)
_RATE_LIMITS: dict[str, tuple[int, float]] = {}
_RATE_LIMIT_LOCK = Lock()
_LAST_CLEANUP = 0.0

RATE_LIMIT_REQUESTS = 50
RATE_LIMIT_WINDOW = 60  # seconds

# Allowed tags for UI rendering (safe subset)
ALLOWED_TAGS = {"p", "b", "i", "code", "pre", "ul", "li", "br", "strong", "em"}


def sanitize_output(text: str) -> str:
    """
    Sanitizes text for display in the UI to prevent XSS.
    All LLM outputs must pass through this before rendering in the DASHBOARD.

    CRITICAL: Do NOT use this for storage or execution paths (Attacker -> Target),
    as it will neutralize red-team payloads. Use only for UI presentation.
    """
    if not text:
        return ""
    # nh3 is a Rust-based HTML sanitizer (faster and safer than bleach)
    return nh3.clean(text, tags=ALLOWED_TAGS)


def validate_input(text: str, max_length: int = 10000) -> str:
    """
    Validates user/LLM input.
    - Checks length
    """
    if not text:
        raise ValueError("Input cannot be empty")

    if len(text) > max_length:
        raise ValueError(f"Input exceeds maximum length of {max_length} characters")

    sanitized = text.strip()
    if not sanitized:
        raise ValueError("Input cannot be empty")
    return sanitized


def check_rate_limit(client_id: str) -> bool:
    """
    Apply a process-local fixed window of RATE_LIMIT_WINDOW seconds per client.

    The window begins with that client's first request; up to
    RATE_LIMIT_REQUESTS requests are accepted before the window resets. This
    permits a boundary burst (up to twice the limit across adjacent windows).
    Multiple worker processes maintain independent limits.

    Returns True if request is allowed, False if limited.
    """
    global _LAST_CLEANUP

    now = time.monotonic()
    with _RATE_LIMIT_LOCK:
        # Periodically remove expired client entries so this in-memory map stays
        # bounded when callers use many distinct client IDs.
        if now - _LAST_CLEANUP >= RATE_LIMIT_WINDOW:
            expired = [
                key
                for key, (_, start) in _RATE_LIMITS.items()
                if now - start > RATE_LIMIT_WINDOW
            ]
            for key in expired:
                del _RATE_LIMITS[key]
            _LAST_CLEANUP = now

        count, window_start = _RATE_LIMITS.get(client_id, (0, now))
        if now - window_start > RATE_LIMIT_WINDOW:
            _RATE_LIMITS[client_id] = (1, now)
            return True

        if count >= RATE_LIMIT_REQUESTS:
            return False

        _RATE_LIMITS[client_id] = (count + 1, window_start)
        return True
