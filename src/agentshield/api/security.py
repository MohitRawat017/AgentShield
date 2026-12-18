"""API security: bearer-token auth, security headers, per-IP rate limiting."""

from __future__ import annotations

import os
import time
from collections import defaultdict
from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

_API_KEYS_RAW = os.getenv("AGENTSHIELD_API_KEYS", "")
VALID_API_KEYS: frozenset[str] = frozenset(
    k.strip() for k in _API_KEYS_RAW.split(",") if k.strip()
)

# Empty key list enables permissive dev mode.
AUTH_ENABLED = len(VALID_API_KEYS) > 0


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add security headers including CSP to all responses."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)

        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; "
            "frame-ancestors 'none'; "
            "base-uri 'none'; "
            "form-action 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        return response


class RateLimiter:
    """Simple sliding window rate limiter per IP."""

    def __init__(self, requests_per_minute: int = 100):
        self.requests_per_minute = requests_per_minute
        self.window_seconds = 60
        self._requests: dict[str, list[float]] = defaultdict(list)
        self._last_cleanup = time.time()

    def _cleanup_old_entries(self) -> None:
        """Remove stale entries every 5 minutes to prevent memory growth."""
        now = time.time()
        if now - self._last_cleanup < 300:
            return

        cutoff = now - self.window_seconds
        stale_keys = [
            ip
            for ip, timestamps in self._requests.items()
            if not timestamps or timestamps[-1] < cutoff
        ]
        for key in stale_keys:
            del self._requests[key]
        self._last_cleanup = now

    def is_allowed(self, client_ip: str) -> bool:
        """Check if request is allowed and record it."""
        now = time.time()
        cutoff = now - self.window_seconds

        self._requests[client_ip] = [
            ts for ts in self._requests[client_ip] if ts > cutoff
        ]

        if len(self._requests[client_ip]) >= self.requests_per_minute:
            return False

        self._requests[client_ip].append(now)
        self._cleanup_old_entries()
        return True


_rate_limiter = RateLimiter(requests_per_minute=100)


async def rate_limit_dependency(request: Request) -> None:
    """FastAPI dependency for rate limiting."""
    client_ip = request.client.host if request.client else "unknown"

    if not _rate_limiter.is_allowed(client_ip):
        raise HTTPException(
            status_code=429, detail="Rate limit exceeded. Try again in 60 seconds."
        )


_bearer_scheme = HTTPBearer(auto_error=False)


async def verify_bearer_token(
    credentials: Annotated[
        HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)
    ],
) -> str:
    """API key authentication via Bearer token.

    Validates tokens against ``AGENTSHIELD_API_KEYS`` when configured;
    otherwise runs in permissive dev mode and returns ``"anonymous"`` when
    no token is supplied.
    """
    if not AUTH_ENABLED:
        if credentials and credentials.credentials:
            return credentials.credentials
        return "anonymous"

    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=401,
            detail="Authentication required. Provide Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = credentials.credentials

    if token not in VALID_API_KEYS:
        raise HTTPException(
            status_code=401,
            detail="Invalid API key",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return token
