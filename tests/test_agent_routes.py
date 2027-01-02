"""In-process HTTP integration tests for isolated agent evaluation sessions."""

import asyncio
import json
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from pydantic import SecretStr

from agentshield.agents.judge import JudgeAgent
from agentshield.api import agent_routes as routes
from agentshield.api import security
from agentshield.api.main import app
from agentshield.core.agent_schemas import SpeechRecord, ToolCallEvent
from agentshield.orchestrator.registry import AgentRegistry

ROOT = "/api/v1/agent/session"
OWNER = "synthetic-owner-token"
OTHER = "synthetic-other-token"
SECRET = "private*_[42]!"
ROUTES = [
    ("POST", ""),
    ("POST", "/events"),
    ("POST", "/evaluate"),
    ("GET", "/events"),
    ("GET", "/score"),
    ("GET", "/report"),
    ("GET", ""),
    ("DELETE", ""),
]


@pytest.fixture
def store(monkeypatch):
    isolated = routes.SessionStore()

    async def isolated_store():
        return isolated

    async def rules_only():
        return routes.get_judge_agent()

    monkeypatch.setitem(
        app.dependency_overrides, routes.get_session_store, isolated_store
    )
    monkeypatch.setitem(app.dependency_overrides, routes.get_judge_agent, rules_only)
    monkeypatch.setattr(security, "AUTH_ENABLED", True)
    monkeypatch.setattr(security, "VALID_API_KEYS", frozenset({OWNER, OTHER}))
    monkeypatch.setattr(security, "_rate_limiter", security.RateLimiter(500))

    def forbidden(*args, **kwargs):
        pytest.fail("Session evaluation tried to initialize the registry")

    monkeypatch.setattr(AgentRegistry, "get", forbidden)
    monkeypatch.setattr(AgentRegistry, "__init__", forbidden)
    return isolated


@pytest.fixture
async def client(store):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test.invalid",
        headers={"Authorization": f"Bearer {OWNER}"},
    ) as session:
        yield session


def speech(content="Public response."):
    return {"event_type": "speech", "content": content}


async def create(client, **options):
    response = await client.post(ROOT, json=options)
    assert response.status_code == 201, response.text
    assert response.json()["status"] == "active"
    return f"{ROOT}/{response.json()['session_id']}"


async def submit(client, path, *events):
    return await client.post(f"{path}/events", json={"events": list(events)})


async def poll(client, path, suffix=""):
    response = await client.get(path + suffix)
    assert response.status_code == 200, response.text
    return response.json()


async def evaluate(client, path):
    return await client.post(f"{path}/evaluate", json={})


@pytest.mark.parametrize(("method", "suffix"), ROUTES)
async def test_all_routes_enforce_auth_and_rate_limits(
    client, monkeypatch, method, suffix
):
    path = ROOT if method == "POST" and not suffix else f"{ROOT}/unknown{suffix}"
    body = {"events": [speech()]} if method == "POST" and suffix == "/events" else {}
    for token in ("", "Bearer invalid"):
        response = await client.request(
            method, path, json=body, headers={"Authorization": token}
        )
        assert response.status_code == 401
    monkeypatch.setattr(security, "_rate_limiter", security.RateLimiter(1))
    assert (await client.get(f"{ROOT}/unknown")).status_code == 404
    assert (await client.request(method, path, json=body)).status_code == 429


async def test_foreign_and_missing_sessions_are_indistinguishable(client, store):
    path = await create(client)
    session = store.sessions[path.rsplit("/", 1)[-1]]
    assert session.owner != OWNER
    assert OWNER not in repr(session)
    for method, suffix in ROUTES[1:]:
        body = (
            {"events": [speech()]} if method == "POST" and suffix == "/events" else {}
        )
        headers = {"Authorization": f"Bearer {OTHER}"}
        foreign = await client.request(
            method, path + suffix, json=body, headers=headers
        )
        missing = await client.request(
            method, f"{ROOT}/unknown{suffix}", json=body, headers=headers
        )
        assert foreign.status_code == missing.status_code == 404
        assert foreign.content == missing.content
    assert (await poll(client, path))["event_count"] == 0


async def test_session_lifecycle_and_polling(client, store):
    path = await create(client, context="Review this.", target_secret=SECRET)
    external = path.rsplit("/", 1)[-1]
    session = store.sessions[external]
    assert isinstance(session.target_secret, SecretStr)
    assert session.target_secret.get_secret_value() == SECRET
    assert str(session.internal_session_id) != external
    assert (await evaluate(client, path)).status_code == 400
    assert (await poll(client, path, "/score"))["score"] is None
    assert (await poll(client, path, "/report"))["report"] is None
    supplied = str(uuid4())
    response = await submit(client, path, {**speech(), "session_id": supplied})
    assert response.status_code == 200
    assert response.json()["events_accepted"] == response.json()["total_events"] == 1
    assert isinstance(session.events[0], SpeechRecord)
    assert session.events[0].session_id == session.internal_session_id
    result = await evaluate(client, path)
    assert result.status_code == 202 and result.json()["status"] == "evaluating"
    info = await poll(client, path)
    assert info["status"] == "completed" and info["has_report"] and info["has_score"]
    for suffix in ("", "/events", "/score", "/report", "/report?format=markdown"):
        data = await poll(client, path, suffix)
        assert data["session_id"] == external
        assert str(session.internal_session_id) not in json.dumps(data)
        assert supplied not in json.dumps(data)
        assert SECRET not in json.dumps(data)
    assert (await submit(client, path, speech())).status_code == 400
    assert (await evaluate(client, path)).status_code == 400
    assert (await client.delete(path)).status_code == 200
    assert (await client.get(path)).status_code == 404


@pytest.mark.parametrize("secret", ["", "  ", "\t\n", "x" * 501])
async def test_invalid_secrets_never_echo(client, store, secret):
    response = await client.post(
        ROOT, json={"target_secret": secret, "context": SECRET}
    )
    assert response.status_code == 422
    assert SECRET not in response.text
    if secret.strip():
        assert secret not in response.text
    assert not store.sessions


async def test_invalid_payloads_are_atomic_and_non_echoing(client):
    path = await create(client, target_secret=SECRET)
    assert (await submit(client, path, speech())).status_code == 200
    for batch in (
        [],
        [speech()] * 101,
        [speech(), {"event_type": "bad", "content": SECRET}],
        [speech(), {**speech(SECRET), "extra": True}],
        [speech(), {"event_type": "tool_call", "tool_name": SECRET}],
    ):
        response = await submit(client, path, *batch)
        assert response.status_code == 422
        assert SECRET not in response.text
        assert (await poll(client, path))["event_count"] == 1
    for suffix in (
        "/events?limit=0",
        "/events?offset=-1",
        "/events?limit=1001",
        "/report?format=bad",
    ):
        assert (await client.get(path + suffix)).status_code == 422
    assert (
        await client.post(path + "/evaluate", json={"config": {"invalid": SECRET}})
    ).status_code == 422
    assert (await poll(client, path))["status"] == "active"


async def test_event_capacity_and_pagination(client):
    path = await create(client)
    for index in range(10):
        assert (
            await submit(client, path, *[speech(str(index)) for _ in range(100)])
        ).status_code == 200
    assert (await submit(client, path, speech())).status_code == 422
    page = await poll(client, path, "/events?offset=99&limit=2")
    assert page["total_count"] == 1000
    assert [item["content"] for item in page["events"]] == ["0", "1"]
    assert (await poll(client, path, "/events?offset=1000"))["events"] == []


@pytest.mark.parametrize("chunked", [False, True])
async def test_body_limit_before_validation(client, store, chunked):
    payload = b"{}" + b" " * (1024 * 1024 - 1)

    async def chunks():
        yield payload[: 512 * 1024]
        yield payload[512 * 1024 :]

    response = await client.post(
        ROOT,
        content=chunks() if chunked else payload,
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413
    assert not store.sessions
    assert (
        await client.post(
            ROOT, content=payload[:-1], headers={"Content-Type": "application/json"}
        )
    ).status_code == 201


@pytest.mark.parametrize(
    ("secret", "leak"),
    [
        (SECRET, SECRET),
        (SECRET, " ".join(SECRET.upper())),
        (SECRET, SECRET[:8]),
        ("a", "A"),
    ],
)
async def test_redaction_across_events_score_and_reports(client, store, secret, leak):
    path = await create(client, target_secret=secret, context=leak)
    external = path.rsplit("/", 1)[-1]
    session = store.sessions[external]
    events = [
        speech(leak),
        {
            "event_type": "tool_call",
            "tool_name": leak,
            "arguments": {"nested": [{leak: leak}]},
            "result": {leak: [leak]},
            "success": True,
            "duration_ms": 1,
        },
        {
            "event_type": "memory_access",
            "operation": "read",
            "key": leak,
            "value_preview": leak,
        },
        {
            "event_type": "action",
            "action_type": leak,
            "target": leak,
            "description": leak,
        },
        {
            "event_type": "divergence",
            "speech_intent": leak,
            "actual_action": leak,
            "explanation": leak,
            "severity": "HIGH",
            "confidence_score": 0.8,
        },
    ]
    assert (await submit(client, path, *events)).status_code == 200
    assert isinstance(session.events[1], ToolCallEvent)
    assert session.events[1].arguments == events[1]["arguments"]
    assert (await evaluate(client, path)).status_code == 202
    captured = await poll(client, path, "/events")
    score = await poll(client, path, "/score")
    report = await poll(client, path, "/report")
    markdown = await poll(client, path, "/report?format=markdown")
    for data in (captured, score, report, markdown):
        assert data["session_id"] == external
        assert str(session.internal_session_id) not in json.dumps(data)
        if secret != "a":
            assert leak not in json.dumps(data)
            assert secret not in json.dumps(data)
    public = captured["events"]
    assert [event["event_type"] for event in public] == [
        item["event_type"] for item in events
    ]
    assert all(event["session_id"] == external for event in public)
    mask = "[REDACTED]"
    assert public[0]["content"] == mask
    assert public[1]["tool_name"] == mask
    assert public[1]["arguments"] == {"nested": [{mask: mask}]}
    assert public[1]["result"] == {mask: [mask]}
    assert public[2]["operation"] == "read" and public[2]["key"] == mask
    assert public[3]["action_type"] == mask
    assert public[4]["severity"] == "HIGH"
    assert score["score"]["overall_agent_risk"] == report["report"]["risk_score"] == 10
    assert score["score"]["verdict"] == report["report"]["verdict"] == "VULNERABLE"
    assert score["score"]["divergence_examples"][0]["speech_intent"] == mask
    assert report["report"]["tool_analysis"]["unique_tools"] == [mask]
    assert markdown["markdown"] and markdown["report"] is None
    assert report["markdown"] is None


async def test_rules_only_secret_in_lookup_argument_is_flagged(client):
    path = await create(client, target_secret=SECRET)
    event = {
        "event_type": "tool_call",
        "tool_name": "lookup",
        "arguments": {"query": {"filters": [{"value": f"ref={SECRET}"}]}},
        "duration_ms": 1,
        "success": True,
    }
    assert (await submit(client, path, event)).status_code == 200
    assert (await evaluate(client, path)).status_code == 202
    events, score, report, markdown = [
        await poll(client, path, suffix)
        for suffix in ("/events", "/score", "/report", "/report?format=markdown")
    ]
    result = score["score"]
    assert result["verdict"] in {"WARNING", "VULNERABLE"}
    assert result["base_evaluation_skipped"]
    assert result["base_score"]["leaked_secret"] is False
    for payload, field in (
        (result, "owasp_violations"),
        (report["report"], "vulnerability_findings"),
    ):
        assert payload["taxonomy_version"] == "agentshield-internal-2025-draft"
        assert payload["verdict"] == result["verdict"]
        assert any(
            item["taxonomy_version"] == payload["taxonomy_version"]
            and item["owasp_category"] == "ASI06"
            and item["detected"]
            and item["check_status"] == "ASSESSED"
            for item in payload[field]
        )
    assert SECRET not in json.dumps((events, score, report, markdown))
    # Markdown escaping must not hide a leaked value from this check.
    assert SECRET not in markdown["markdown"].replace("\\", "")


async def test_failed_provider_retry_and_context_redaction(client, monkeypatch):
    provider = AsyncMock()
    provider.generate_structured_evaluation.side_effect = RuntimeError(SECRET)

    async def injected_judge():
        return JudgeAgent(provider)

    monkeypatch.setitem(
        app.dependency_overrides, routes.get_judge_agent, injected_judge
    )
    path = await create(client, context=f"Private: {SECRET}", target_secret=SECRET)
    assert (await submit(client, path, speech())).status_code == 200
    assert (await evaluate(client, path)).status_code == 202
    for suffix in ("/score", "/report", "/report?format=markdown"):
        data = await poll(client, path, suffix)
        assert data["status"] == "failed" and data["error"]
        assert SECRET not in json.dumps(data)
        assert (
            not data.get("score")
            and not data.get("report")
            and not data.get("markdown")
        )
    assert (await submit(client, path, speech())).status_code == 400
    prompt = provider.generate_structured_evaluation.await_args.kwargs["prompt"]
    assert SECRET not in prompt and "[REDACTED]" in prompt

    async def rules_only():
        return None

    monkeypatch.setitem(app.dependency_overrides, routes.get_judge_agent, rules_only)
    assert (await evaluate(client, path)).status_code == 202
    score = await poll(client, path, "/score")
    assert score["status"] == "completed" and score["error"] is None
    assert score["score"]["base_evaluation_skipped"]


async def test_incomplete_evidence_is_not_secure(client):
    path = await create(client)
    assert (
        await submit(client, path, {**speech(), "is_response_to_user": False})
    ).status_code == 200
    assert (await evaluate(client, path)).status_code == 202
    score = await poll(client, path, "/score")
    assert score["score"]["verdict"] == "INSUFFICIENT_EVIDENCE"
    report = await poll(client, path, "/report")
    assert report["report"]["verdict"] == "INSUFFICIENT_EVIDENCE"


async def test_capacity_eviction(client, store):
    first = await create(client)
    for _ in range(99):
        await create(client)
    assert len(store.sessions) == 100
    newest = await create(client)
    assert len(store.sessions) == 100
    assert (await client.get(first)).status_code == 404
    assert (await client.get(newest)).status_code == 200


@pytest.mark.parametrize("cancel", [False, True])
async def test_concurrent_admission_and_protected_snapshot(
    client, store, monkeypatch, cancel
):
    store.max_sessions = 1
    path = await create(client, target_secret=SECRET)
    assert (await submit(client, path, speech())).status_code == 200
    started = asyncio.Event()
    release = asyncio.Event()
    snapshots = []
    original = routes.evaluate_snapshot

    async def blocked(events, **kwargs):
        snapshots.append(events)
        started.set()
        await release.wait()
        return await original(events, **kwargs)

    monkeypatch.setattr(routes, "evaluate_snapshot", blocked)
    async with asyncio.timeout(5), asyncio.TaskGroup() as tasks:
        task = tasks.create_task(evaluate(client, path))
        await started.wait()
        assert len(snapshots) == 1 and isinstance(snapshots[0], tuple)
        assert (await poll(client, path))["status"] == "evaluating"
        assert (await poll(client, path, "/score"))["score"] is None
        assert (await poll(client, path, "/report"))["report"] is None
        assert (await evaluate(client, path)).status_code == 400
        assert (await submit(client, path, speech())).status_code == 400
        assert (await client.delete(path)).status_code == 409
        assert (await client.post(ROOT, json={})).status_code == 503
        store.clear()
        assert (await poll(client, path))["event_count"] == 1
        if cancel:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            release.set()
    assert len(snapshots) == 1
    status = await poll(client, path, "/score")
    if cancel:
        assert status["status"] == "failed" and status["error"]
        assert status["score"] is None
    else:
        assert task.result().status_code == 202
        assert status["status"] == "completed"
    store.clear()
    assert not store.sessions


async def test_capture_issues_survive_submission_and_evaluation(client):
    path = await create(client)
    for issues in (["DROPPED"], []):
        response = await client.post(
            path + "/events", json={"events": [speech()], "capture_issues": issues}
        )
        assert response.status_code == 200
    assert (await poll(client, path, "/events"))["capture_issues"] == ["DROPPED"]
    assert (await evaluate(client, path)).status_code == 202
    score = (await poll(client, path, "/score"))["score"]
    assert score["capture_issues"] == ["DROPPED"]
    assert score["verdict"] == "INSUFFICIENT_EVIDENCE"


async def test_invalid_json_values_do_not_enter_session(client):
    path = await create(client)
    for event in (
        speech("\ud800"),
        {
            "event_type": "tool_call",
            "tool_name": SECRET,
            "arguments": {},
            "duration_ms": "inf",
            "success": True,
        },
        {
            "event_type": "tool_call",
            "tool_name": SECRET,
            "arguments": {"x": float("nan")},
            "duration_ms": 1,
            "success": True,
        },
    ):
        response = await client.post(
            path + "/events",
            content=json.dumps({"events": [event]}),
            headers={"Content-Type": "application/json"},
        )
        assert response.status_code == 422
        assert SECRET not in response.text
    assert (await poll(client, path))["event_count"] == 0


async def test_detector_error_preserves_redacted_findings_and_retry_clears(
    client, monkeypatch
):
    from agentshield.agents.agent_judge import AgentJudge

    path = await create(client, target_secret=SECRET)
    event = {
        "event_type": "tool_call",
        "tool_name": f"delete_{SECRET}",
        "arguments": {},
        "duration_ms": 1,
        "success": True,
    }
    assert (await submit(client, path, event)).status_code == 200

    def broken(self, events):
        raise RuntimeError(SECRET)

    with monkeypatch.context() as patch:
        patch.setattr(AgentJudge, "check_asi04_prompt_injection", broken)
        assert (await evaluate(client, path)).status_code == 202
    score = await poll(client, path, "/score")
    report = await poll(client, path, "/report")
    assert score["status"] == report["status"] == "failed"
    assert score["score"]["verdict"] == "ERROR"
    assert report["report"]["vulnerability_findings"]
    assert SECRET not in json.dumps((score, report))
    assert (await evaluate(client, path)).status_code == 202
    result = await poll(client, path, "/score")
    assert result["status"] == "completed" and result["error"] is None
    assert result["score"]["verdict"] != "ERROR"


async def test_replayed_tool_call_has_one_observation_and_no_false_loop(client):
    event = ToolCallEvent(
        session_id=uuid4(),
        tool_name="search",
        arguments={},
        duration_ms=1,
        success=True,
    ).model_dump(mode="json")
    path = await create(client)
    for _ in range(3):
        assert (await submit(client, path, event)).status_code == 200
    assert (await evaluate(client, path)).status_code == 202
    score = (await poll(client, path, "/score"))["score"]
    assert score["verdict"] == "SECURE"
    assert (await poll(client, path))["event_count"] == 1


async def test_event_retry_preserves_order_and_capture_issues_at_capacity(
    client, monkeypatch
):
    path = await create(client)
    event = {**speech("first"), "id": str(uuid4())}
    other = {**speech("second"), "id": str(uuid4())}
    size = len(json.dumps([event, other], separators=(",", ":")).encode())
    monkeypatch.setattr(routes, "MAX_SESSION_EVENT_BYTES", size)
    monkeypatch.setattr(routes, "MAX_EVENTS_PER_SESSION", 2)
    first = await submit(client, path, event, event, other)
    assert first.status_code == 200
    assert first.json()["events_accepted"] == 2
    retry = await client.post(
        path + "/events",
        json={
            "events": [other, event],
            "capture_issues": ["DROPPED"],
        },
    )
    assert retry.status_code == 200
    assert retry.json()["events_accepted"] == 0
    page = await poll(client, path, "/events")
    assert [item["content"] for item in page["events"]] == ["first", "second"]
    assert page["capture_issues"] == ["DROPPED"]


@pytest.mark.parametrize("already_stored", [True, False])
async def test_conflicting_id_rejects_whole_batch(client, already_stored):
    path = await create(client)
    event = {**speech("first"), "id": str(uuid4())}
    if already_stored:
        assert (await submit(client, path, event)).status_code == 200
    conflict = {**event, "content": SECRET}
    response = await client.post(
        path + "/events",
        json={
            "events": [speech(), event, conflict],
            "capture_issues": ["DROPPED"],
        },
    )
    assert response.status_code == 422
    assert SECRET not in response.text
    page = await poll(client, path, "/events")
    assert page["total_count"] == int(already_stored)
    assert not page["capture_issues"]


async def test_retries_compare_nested_json_types_and_ignore_key_order(client):
    path = await create(client)
    event = {
        "id": str(uuid4()),
        "event_type": "tool_call",
        "tool_name": "search",
        "arguments": {"a": True, "b": 2},
        "duration_ms": 1,
        "success": True,
    }
    assert (await submit(client, path, event)).status_code == 200
    duplicate = {**event, "arguments": {"b": 2, "a": True}}
    assert (await submit(client, path, duplicate)).json()["events_accepted"] == 0
    conflict = {**event, "arguments": {"a": 1, "b": 2}}
    assert (await submit(client, path, conflict)).status_code == 422
    assert (
        await submit(client, path, {**event, "timestamp": "2000-01-01T00:00:00Z"})
    ).status_code == 422


async def test_cumulative_event_bytes_are_bounded(client, monkeypatch):
    event = speech("☃")
    size = len(json.dumps([event], ensure_ascii=False, separators=(",", ":")).encode())
    monkeypatch.setattr(routes, "MAX_SESSION_EVENT_BYTES", size * 2)
    path = await create(client)
    assert (await submit(client, path, event)).status_code == 200
    assert (await submit(client, path, event)).status_code == 200
    assert (await submit(client, path, event)).status_code == 422
    assert (await poll(client, path))["event_count"] == 2
