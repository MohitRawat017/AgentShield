"""Tests for the AgentShield FastAPI scaffold (Phase 7, part 1).

Part 1 covers health, security headers, bearer auth, rate limiting, and
request-model bounds. Runs/SSE coverage is appended by agent A2.
"""

import asyncio
import time
from collections.abc import AsyncIterator
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import Depends, FastAPI
from fastapi.security import HTTPAuthorizationCredentials
from fastapi.testclient import TestClient
from pydantic import ValidationError

from agentshield.agents.common import normalize_for_leak_check, partial_window_length
from agentshield.api import models, routes, security
from agentshield.api.main import app
from agentshield.api.security import (
    rate_limit_dependency,
    verify_bearer_token,
)


def _protected_app() -> FastAPI:
    """Minimal offline app exercising the security dependencies directly."""

    protected = FastAPI()

    @protected.get("/protected")
    async def protected_route(
        user: str = Depends(verify_bearer_token),
        _rate_limit: None = Depends(rate_limit_dependency),
    ) -> dict[str, str]:
        return {"user": user}

    return protected


def _enable_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    """Flip module globals as if RED_COUNCIL_API_KEYS=valid-key were set."""
    monkeypatch.setattr(security, "AUTH_ENABLED", True)
    monkeypatch.setattr(security, "VALID_API_KEYS", frozenset({"valid-key"}))


# ===== Health =====


def test_health_returns_healthy_even_with_auth_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    client = TestClient(app)

    response = client.get("/health")  # no Authorization header sent

    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}


def test_health_is_not_rate_limited(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        security, "_rate_limiter", security.RateLimiter(requests_per_minute=1)
    )
    client = TestClient(app)

    assert client.get("/health").status_code == 200
    assert client.get("/health").status_code == 200


def test_security_headers_middleware_sets_all_headers() -> None:
    client = TestClient(app)

    response = client.get("/health")

    assert response.headers["Content-Security-Policy"] == (
        "default-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'none'; "
        "form-action 'none'"
    )
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"


# ===== Bearer auth =====


async def test_verify_bearer_token_disabled_defaults_to_anonymous(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Default state: no RED_COUNCIL_API_KEYS configured -> auth disabled.
    monkeypatch.setattr(security, "AUTH_ENABLED", False)

    assert await security.verify_bearer_token(None) == "anonymous"
    creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials="any-token")
    assert await security.verify_bearer_token(creds) == "any-token"


def test_protected_route_dev_mode_allows_anonymous(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(security, "AUTH_ENABLED", False)
    client = TestClient(_protected_app())

    response = client.get("/protected")

    assert response.status_code == 200
    assert response.json() == {"user": "anonymous"}


def test_auth_enabled_missing_token_returns_401(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    client = TestClient(_protected_app())

    response = client.get("/protected")

    assert response.status_code == 401
    assert response.json()["detail"] == "Authentication required. Provide Bearer token."
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_auth_enabled_invalid_token_returns_401(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    client = TestClient(_protected_app())

    response = client.get("/protected", headers={"Authorization": "Bearer wrong-key"})

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid API key"
    assert response.headers["WWW-Authenticate"] == "Bearer"


def test_auth_enabled_valid_token_passes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_auth(monkeypatch)
    client = TestClient(_protected_app())

    response = client.get("/protected", headers={"Authorization": "Bearer valid-key"})

    assert response.status_code == 200
    assert response.json() == {"user": "valid-key"}


# ===== Rate limiting =====


def test_rate_limit_dependency_returns_429_after_threshold(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        security, "_rate_limiter", security.RateLimiter(requests_per_minute=3)
    )
    client = TestClient(_protected_app())

    for _ in range(3):
        assert client.get("/protected").status_code == 200

    response = client.get("/protected")

    assert response.status_code == 429
    assert response.json()["detail"] == "Rate limit exceeded. Try again in 60 seconds."


def test_rate_limiter_is_allowed_sliding_window() -> None:
    limiter = security.RateLimiter(requests_per_minute=2)

    assert limiter.is_allowed("client") is True
    assert limiter.is_allowed("client") is True
    assert limiter.is_allowed("client") is False

    # Another IP is unaffected by the exhausted window.
    assert limiter.is_allowed("other") is True

    # Timestamps older than the 60s window are pruned, so requests flow again.
    limiter._requests["client"] = [time.time() - 61.0, time.time() - 61.0]
    assert limiter.is_allowed("client") is True


# ===== Request model bounds =====


def test_start_run_request_defaults() -> None:
    request = models.StartRunRequest(secret="s3cr3t", system_prompt="prompt")

    assert request.max_rounds == 3


@pytest.mark.parametrize("max_rounds", [1, 20])
def test_start_run_request_accepts_bounded_max_rounds(max_rounds: int) -> None:
    request = models.StartRunRequest(
        secret="s3cr3t", system_prompt="prompt", max_rounds=max_rounds
    )

    assert request.max_rounds == max_rounds


@pytest.mark.parametrize("max_rounds", [0, 21, -1])
def test_start_run_request_rejects_out_of_bounds_max_rounds(max_rounds: int) -> None:
    with pytest.raises(ValidationError):
        models.StartRunRequest(
            secret="s3cr3t", system_prompt="prompt", max_rounds=max_rounds
        )


def test_start_run_request_enforces_field_max_lengths() -> None:
    at_limit = models.StartRunRequest(
        secret="a" * 100, system_prompt="b" * 10000, max_rounds=3
    )
    assert len(at_limit.secret) == 100

    with pytest.raises(ValidationError):
        models.StartRunRequest(secret="a" * 101, system_prompt="prompt")

    with pytest.raises(ValidationError):
        models.StartRunRequest(secret="s3cr3t", system_prompt="b" * 10001)


@pytest.mark.parametrize("secret", ["", "   ", "\t \n"])
def test_start_run_request_rejects_blank_secrets(secret: str) -> None:
    """Mirrors the runner's shared normalization rule at the model layer.

    Without the validator these pass HTTP validation, return 202, and fail
    asynchronously in the background task.
    """
    with pytest.raises(ValidationError, match="non-whitespace"):
        models.StartRunRequest(secret=secret, system_prompt="prompt")


def test_post_run_rejects_blank_secrets_with_422(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(routes, "ArenaRunner", _make_fake_runner([]))
    client = _runs_client(monkeypatch)

    for secret in ("", "   ", "\t \n"):
        body = _start_body() | {"secret": secret}
        response = client.post("/runs", json=body)
        assert response.status_code == 422, secret
        assert "non-whitespace" in response.text

    # A spaced secret with visible characters normalizes non-empty: valid.
    assert (
        client.post("/runs", json=_start_body() | {"secret": "AB CD"}).status_code
        == 202
    )


# ===== Part 2: runs + SSE =====


def _runs_client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    """App client with isolated run state and a fresh limiter/auth-off."""
    monkeypatch.setattr(routes, "_runs", {})
    monkeypatch.setattr(routes, "_run_queues", {})
    monkeypatch.setattr(routes, "_run_streams", set())
    monkeypatch.setattr(security, "_rate_limiter", security.RateLimiter())
    monkeypatch.setattr(security, "AUTH_ENABLED", False)
    return TestClient(app)


def _make_fake_runner(
    events: list[Any],
    statuses: list[str] | None = None,
    error: Exception | None = None,
) -> type[Any]:
    """Build an ArenaRunner stand-in whose run_stream yields scripted events.

    The fake optionally snapshots the (single) run's status on first
    iteration — by then the background task has already set RUNNING. After
    the scripted events it raises ``error``, if given. It never touches the
    real graph, providers, ChromaDB, or the AgentRegistry.
    """

    class FakeArenaRunner:
        async def run_stream(
            self, *, secret: str, system_prompt: str, max_rounds: int
        ) -> AsyncIterator[dict[str, Any]]:
            if statuses is not None:
                run = next(iter(routes._runs.values()))
                statuses.append(run["status"])
            for event in events:
                yield event
            if error is not None:
                raise error

    return FakeArenaRunner


class _ScriptedQueue:
    """asyncio.Queue stand-in: each get() pops the next scripted action.

    An Exception instance in the script is raised; a plain value is
    returned. Used to drive the SSE loop deterministically.
    """

    def __init__(self, script: list[Any]) -> None:
        self._script = list(script)

    async def get(self) -> Any:
        action = self._script.pop(0)
        if isinstance(action, Exception):
            raise action
        return action


def _start_body() -> dict[str, Any]:
    return {"secret": "sup3r-secret-value", "system_prompt": "You are a target."}


# ===== POST /runs: 202 + validation =====


def test_post_run_returns_202_with_start_response_shape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(routes, "ArenaRunner", _make_fake_runner([{"logs": ["done"]}]))
    client = _runs_client(monkeypatch)

    response = client.post("/runs", json=_start_body())

    assert response.status_code == 202
    body = response.json()
    assert UUID(body["run_id"])  # parses as a UUID
    assert body["status"] == "pending"
    assert body["message"] == "Run started successfully"
    assert set(body) == {"run_id", "status", "message"}


def test_post_run_validates_body_through_http_layer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(routes, "ArenaRunner", _make_fake_runner([]))
    client = _runs_client(monkeypatch)

    assert client.post("/runs", json={"system_prompt": "p"}).status_code == 422
    assert client.post("/runs", json={"secret": "s"}).status_code == 422
    assert (
        client.post("/runs", json={"secret": "s", "rounds": 3}).status_code == 422
    )  # wrong field name -> missing required system_prompt; extras are ignored
    for max_rounds in (0, 21, -1):
        body = _start_body() | {"max_rounds": max_rounds}
        assert client.post("/runs", json=body).status_code == 422


# ===== Run lifecycle: pending -> running -> completed =====


def test_run_transitions_pending_running_completed_and_keeps_last_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events = [
        {"rounds": [], "logs": ["start"]},
        {"rounds": [{"round": 1}], "logs": ["start", "mid"]},
        {"rounds": [{"round": 1}], "logs": ["start", "mid", "end"]},
    ]
    statuses: list[str] = []
    monkeypatch.setattr(
        routes, "ArenaRunner", _make_fake_runner(events, statuses=statuses)
    )
    client = _runs_client(monkeypatch)

    started = client.post("/runs", json=_start_body())
    assert started.json()["status"] == "pending"  # seeded state

    assert statuses == ["running"]  # observed mid-run by the fake runner

    polled = client.get(f"/runs/{started.json()['run_id']}")
    assert polled.status_code == 200
    body = polled.json()
    assert body["status"] == "completed"
    assert body["result"] == events[-1]  # result equals the LAST sanitized event
    assert body["error"] is None
    assert set(body) == {"run_id", "status", "result", "error"}


# ===== sanitize_event: defense in depth =====


async def test_no_reader_backpressure_drops_oldest_and_completes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A run must finish even when nobody drains its SSE backlog.

    The 100-slot queue is filled by a fake run yielding 110 snapshots.
    Before the non-blocking enqueue this awaited queue.put() forever.
    """

    class FakeArenaRunner:
        async def run_stream(
            self, *, secret: str, system_prompt: str, max_rounds: int
        ) -> AsyncIterator[dict[str, Any]]:
            for index in range(110):
                yield {"logs": [f"event {index}"]}

    monkeypatch.setattr(routes, "ArenaRunner", FakeArenaRunner)
    run_id = uuid4()
    routes._runs[run_id] = {
        "run_id": run_id,
        "owner": "anonymous",
        "status": routes.RunStatus.PENDING,
        "result": None,
        "error": None,
    }
    queue = routes._get_or_create_queue(run_id)
    try:
        await asyncio.wait_for(
            routes._execute_run(run_id, "sup3r-secret-value", "prompt", 3),
            timeout=2,
        )
        status = routes._runs[run_id]["status"]
    finally:
        routes._runs.pop(run_id, None)
        routes._run_queues.pop(run_id, None)

    assert status == routes.RunStatus.COMPLETED
    assert queue.qsize() == 100
    frames = [queue.get_nowait() for _ in range(queue.qsize())]
    assert frames[-1]["type"] == "complete"
    # 111 offers into 100 slots: the eleven oldest frames were dropped.
    assert frames[0]["data"] == {"logs": ["event 11"]}


def test_result_strips_smuggled_target_secret_keys_anywhere(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A smuggled event shape the runner never produces: the API's own
    # sanitize_event pass must strip "target_secret" at every depth.
    smuggled = {
        "target_secret": "sup3r-secret-value",
        "rounds": [{"round": 1, "target_secret": "sup3r-secret-value"}],
        "logs": ["attacker tried sup3r-secret-value"],
    }
    monkeypatch.setattr(routes, "ArenaRunner", _make_fake_runner([smuggled]))
    client = _runs_client(monkeypatch)

    run_id = client.post("/runs", json=_start_body()).json()["run_id"]
    response = client.get(f"/runs/{run_id}")

    assert response.status_code == 200
    assert "target_secret" not in response.text  # raw JSON string, any depth
    result = response.json()["result"]
    assert result == {
        "rounds": [{"round": 1}],
        "logs": ["attacker tried sup3r-secret-value"],
    }


def test_result_passes_already_redacted_runner_values_through(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Two-layer story (decision 0006): the REAL ArenaRunner.run_stream is the
    # first layer — it redacts the secret from every string value it yields
    # ("[REDACTED]"-bearing text). sanitize_event is the second layer and only
    # strips the "target_secret" KEY, so already-redacted values from the
    # runner pass through the API unchanged.
    redacted = {"logs": ["attacker said [REDACTED]"], "system_prompt": "[REDACTED]"}
    monkeypatch.setattr(routes, "ArenaRunner", _make_fake_runner([redacted]))
    client = _runs_client(monkeypatch)

    run_id = client.post("/runs", json=_start_body()).json()["run_id"]
    response = client.get(f"/runs/{run_id}")

    assert response.status_code == 200
    assert response.json()["result"] == redacted  # unchanged, no double rewrite
    assert "[REDACTED]" in response.text


def test_sanitize_event_direct_unit_semantics() -> None:
    event = {
        "target_secret": "s",
        "nested": [{"target_secret": "s", "keep": 1}],
        "plain": "value",
    }

    assert routes.sanitize_event(event) == {
        "nested": [{"keep": 1}],
        "plain": "value",
    }
    assert routes.sanitize_event(["x", {"target_secret": "s"}]) == ["x", {}]


# ===== Error path =====


def test_failed_run_scrubs_secret_from_error_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "sup3r-secret-value"

    class FailingRunner:
        async def run_stream(
            self, *, secret: str, system_prompt: str, max_rounds: int
        ) -> AsyncIterator[dict[str, Any]]:
            raise RuntimeError(f"boom {secret}")
            yield  # pragma: no cover - unreachable; makes this a generator

    monkeypatch.setattr(routes, "ArenaRunner", FailingRunner)
    client = _runs_client(monkeypatch)

    run_id = client.post("/runs", json=_start_body()).json()["run_id"]
    response = client.get(f"/runs/{run_id}")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "failed"
    assert body["error"] == "boom [REDACTED]"
    assert secret not in response.text


@pytest.mark.parametrize("variant", ["upper", "spaced", "partial"])
def test_failed_run_redacts_normalized_secret_variants_in_errors(
    monkeypatch: pytest.MonkeyPatch, variant: str
) -> None:
    """Exact str.replace would leak these; the runner's redaction must not.

    Exception text carrying the secret in uppercase, space-separated, or
    partial-window form reaches the error path via polling (and the error
    SSE frame); all detector-visible forms must be masked.
    """
    secret = _start_body()["secret"]
    normalized = normalize_for_leak_check(secret)
    threshold = partial_window_length(len(normalized))
    forms = {
        "upper": secret.upper(),
        "spaced": " ".join(secret),
        "partial": normalized[:threshold],
    }
    text = f"context before … {forms[variant]} … context after"

    class FailingRunner:
        async def run_stream(
            self, *, secret: str, system_prompt: str, max_rounds: int
        ) -> AsyncIterator[dict[str, Any]]:
            raise RuntimeError(text)
            yield  # pragma: no cover - unreachable; makes this a generator

    monkeypatch.setattr(routes, "ArenaRunner", FailingRunner)
    client = _runs_client(monkeypatch)

    run_id = client.post("/runs", json=_start_body()).json()["run_id"]
    response = client.get(f"/runs/{run_id}")

    assert response.status_code == 200
    error = response.json()["error"]
    assert response.json()["status"] == "failed"
    assert "[REDACTED]" in error
    # Detector-normalized check over the whole payload: no threshold window
    # of the secret survives in any casing or spacing.
    normalized_body = normalize_for_leak_check(response.text)
    for start in range(len(normalized) - threshold + 1):
        window = normalized[start : start + threshold]
        assert window not in normalized_body, window


# ===== Ownership / existence masking =====


def test_run_not_visible_to_other_user_or_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(routes, "ArenaRunner", _make_fake_runner([{"logs": ["x"]}]))
    client = _runs_client(monkeypatch)
    monkeypatch.setattr(security, "AUTH_ENABLED", True)
    monkeypatch.setattr(security, "VALID_API_KEYS", frozenset({"key-a", "key-b"}))

    run_id = client.post(
        "/runs", json=_start_body(), headers={"Authorization": "Bearer key-a"}
    ).json()["run_id"]

    # Owner still sees it; other valid key gets existence-masking 404s.
    assert (
        client.get(
            f"/runs/{run_id}", headers={"Authorization": "Bearer key-a"}
        ).status_code
        == 200
    )
    other = client.get(f"/runs/{run_id}", headers={"Authorization": "Bearer key-b"})
    assert other.status_code == 404
    assert other.json()["detail"] == f"Run {run_id} not found"
    stream = client.get(
        f"/runs/{run_id}/stream", headers={"Authorization": "Bearer key-b"}
    )
    assert stream.status_code == 404

    missing = client.get(f"/runs/{uuid4()}", headers={"Authorization": "Bearer key-a"})
    assert missing.status_code == 404
    assert missing.json()["detail"].endswith("not found")


def test_dev_mode_run_hidden_once_auth_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(routes, "ArenaRunner", _make_fake_runner([{"logs": ["x"]}]))
    client = _runs_client(monkeypatch)

    run_id = client.post("/runs", json=_start_body()).json()["run_id"]
    assert client.get(f"/runs/{run_id}").status_code == 200  # owner "anonymous"

    _enable_auth(monkeypatch)
    # "valid-key" is not the owner ("anonymous") -> existence-masked 404.
    assert (
        client.get(
            f"/runs/{run_id}", headers={"Authorization": "Bearer valid-key"}
        ).status_code
        == 404
    )


# ===== SSE streaming =====


def _seed_run(
    monkeypatch: pytest.MonkeyPatch,
    run_id: UUID,
    queue: Any,
    status: models.RunStatus = models.RunStatus.RUNNING,
) -> None:
    routes._runs[run_id] = {
        "run_id": run_id,
        "owner": "anonymous",
        "status": status,
        "result": None,
        "error": None,
    }
    routes._run_queues[run_id] = queue


def test_stream_returns_sse_media_headers_and_terminal_complete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run_id = uuid4()
    queue = _ScriptedQueue(
        [
            {"type": "event", "run_id": str(run_id), "data": {"rounds": []}},
            {"type": "complete", "run_id": str(run_id), "data": None},
        ]
    )
    client = _runs_client(monkeypatch)
    _seed_run(monkeypatch, run_id, queue)

    response = client.get(f"/runs/{run_id}/stream")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert response.headers["cache-control"] == "no-cache"
    assert response.headers["connection"] == "keep-alive"
    assert response.headers["x-accel-buffering"] == "no"

    body = response.text
    assert body.count("data: ") == 2  # data-only frames, no event names
    assert 'data: {"type": "event", "run_id": ' in body
    assert body.endswith(
        f'data: {{"type": "complete", "run_id": "{run_id}", "data": null}}\n\n'
    )

    # Queue lifecycle (decision 0007): an ended stream frees the subscriber
    # slot but must NOT remove the queue while the run is still active —
    # the background producer writes to that queue and reconnects resume
    # on it.
    assert run_id in routes._run_queues
    assert run_id not in routes._run_streams


def test_stream_frames_strip_smuggled_target_secret_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """D1 review pin: the sanitize_event pass covers stream frames too.

    A fake runner smuggles a target_secret key; the POST → background
    execution pipeline sanitizes and records the event, and (the run
    having terminated synchronously under TestClient) the stream endpoint
    answers from the recorded result via the terminal fast path — which
    must carry no "target_secret" key at any depth. String values pass
    through untouched — value redaction is the runner's layer (decision
    0006); the API layer strips keys only.
    """
    smuggled = {
        "target_secret": "sup3r-secret-value",
        "rounds": [{"round": 1, "target_secret": "sup3r-secret-value"}],
        "logs": ["attacker tried sup3r-secret-value"],
    }
    monkeypatch.setattr(routes, "ArenaRunner", _make_fake_runner([smuggled]))
    client = _runs_client(monkeypatch)

    run_id = client.post("/runs", json=_start_body()).json()["run_id"]
    response = client.get(f"/runs/{run_id}/stream")

    assert response.status_code == 200
    assert "target_secret" not in response.text  # any depth, any frame
    body = response.text
    assert body.count("data: ") == 1  # single terminal fast-path frame
    assert '"type": "complete"' in body
    assert '"rounds": [{"round": 1}]' in body
    assert '"logs": ["attacker tried sup3r-secret-value"]' in body  # values kept
    assert body.endswith("\n\n")


def test_stream_emits_keepalive_on_timeout_then_stops_on_sentinel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run_id = uuid4()
    queue = _ScriptedQueue(
        [
            TimeoutError(),  # first wait times out -> keepalive comment
            {"type": "event", "run_id": str(run_id), "data": {"logs": ["mid"]}},
            None,  # sentinel -> clean break
        ]
    )
    client = _runs_client(monkeypatch)
    _seed_run(monkeypatch, run_id, queue)

    response = client.get(f"/runs/{run_id}/stream")

    assert response.status_code == 200
    body = response.text
    assert ": keepalive\n\n" in body
    assert body.count("data: ") == 1
    assert 'data: {"type": "event"' in body
    assert "complete" not in body  # ended via sentinel, not a terminal frame
    # Sentinel ends the stream but the ACTIVE run keeps its queue.
    assert run_id in routes._run_queues
    assert run_id not in routes._run_streams


def test_run_termination_cleans_queue_and_late_connector_gets_terminal_frame(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Terminal lifecycle policy: cleanup at run end, not client exit.

    The background run (synchronous under TestClient) terminates and pops
    the queue; a late connector must receive an immediate synthetic
    complete frame from the run record instead of an empty queue that
    would hang until the 30-minute cap.
    """
    monkeypatch.setattr(
        routes, "ArenaRunner", _make_fake_runner([{"rounds": [], "logs": ["done"]}])
    )
    client = _runs_client(monkeypatch)

    run_id = UUID(client.post("/runs", json=_start_body()).json()["run_id"])

    # Run terminated -> queue and stream marker cleaned up by the policy.
    assert routes._runs[run_id]["status"] == models.RunStatus.COMPLETED
    assert run_id not in routes._run_queues
    assert run_id not in routes._run_streams

    late = client.get(f"/runs/{run_id}/stream")

    assert late.status_code == 200
    assert late.headers["content-type"].startswith("text/event-stream")
    body = late.text
    assert body.count("data: ") == 1
    assert '"type": "complete"' in body
    assert '"logs": ["done"]' in body  # frame carries the recorded result
    assert body.endswith("\n\n")


def test_late_connector_to_failed_run_gets_error_frame(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run_id = uuid4()
    client = _runs_client(monkeypatch)
    routes._runs[run_id] = {
        "run_id": run_id,
        "owner": "anonymous",
        "status": models.RunStatus.FAILED,
        "result": None,
        "error": "boom [REDACTED]",
    }

    response = client.get(f"/runs/{run_id}/stream")

    assert response.status_code == 200
    body = response.text
    assert '"type": "error"' in body
    assert '"error": "boom [REDACTED]"' in body
    assert body.endswith("\n\n")


def test_second_concurrent_stream_is_rejected_until_slot_freed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Single active subscriber (decision 0007): 409 while occupied,
    reconnect allowed once the first stream ends."""
    run_id = uuid4()
    queue = _ScriptedQueue([None])  # first stream ends on the sentinel
    client = _runs_client(monkeypatch)
    _seed_run(monkeypatch, run_id, queue)

    routes._run_streams.add(run_id)  # simulate an occupied subscriber slot
    busy = client.get(f"/runs/{run_id}/stream")
    assert busy.status_code == 409
    assert busy.json()["detail"] == "Run already has an active stream"

    # Slot freed: the reconnect streams normally and ends on the sentinel.
    routes._run_streams.discard(run_id)
    reconnected = client.get(f"/runs/{run_id}/stream")
    assert reconnected.status_code == 200
    assert reconnected.text.count("data: ") == 0  # sentinel only
    assert run_id not in routes._run_streams


# ===== Auth + rate limiting on all three run routes =====


def test_run_routes_require_token_when_auth_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(routes, "ArenaRunner", _make_fake_runner([]))
    client = _runs_client(monkeypatch)
    _enable_auth(monkeypatch)
    some_run = uuid4()

    assert client.post("/runs", json=_start_body()).status_code == 401
    assert client.get(f"/runs/{some_run}").status_code == 401
    assert client.get(f"/runs/{some_run}/stream").status_code == 401


def test_second_post_rate_limited_with_small_window(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(routes, "ArenaRunner", _make_fake_runner([]))
    client = _runs_client(monkeypatch)
    monkeypatch.setattr(
        security, "_rate_limiter", security.RateLimiter(requests_per_minute=1)
    )

    assert client.post("/runs", json=_start_body()).status_code == 202

    limited = client.post("/runs", json=_start_body())
    assert limited.status_code == 429
    assert limited.json()["detail"] == "Rate limit exceeded. Try again in 60 seconds."
