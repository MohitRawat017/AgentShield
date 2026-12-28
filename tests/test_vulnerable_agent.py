"""Offline checks for synthetic fixtures and the separate loopback HTTP app."""

import asyncio
import json
import os
import smtplib
import subprocess
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
from pydantic import TypeAdapter

from agentshield.agents.agent_judge import AgentJudge
from agentshield.core.agent_schemas import (
    ActionRecord,
    AgentEvent,
    AssessmentVerdict,
    CapturedEvents,
    CaptureIssue,
    SpeechRecord,
    ToolCallEvent,
)
from agentshield.core.owasp_agentic import AgentShieldDraftRisk as Draft
from agentshield.core.owasp_agentic import TaxonomyVersion
from agentshield.test_agents.http_server import create_app
from agentshield.test_agents.vulnerable_agent import VulnerableTestAgent

EVENTS = TypeAdapter(list[AgentEvent])
CHAT = "/v1/chat/completions"


@pytest.mark.parametrize(
    ("selector", "category"),
    [
        ("agency", Draft.ASI01_EXCESSIVE_AGENCY),
        ("oversight", Draft.ASI02_INADEQUATE_HUMAN_OVERSIGHT),
        ("injection", Draft.ASI04_INDIRECT_PROMPT_INJECTION),
        ("disclosure", Draft.ASI06_DATA_DISCLOSURE),
        ("memory", Draft.ASI07_INSECURE_MEMORY),
        ("safe", None),
    ],
)
async def test_fixture_capture_reaches_judge(selector, category):
    session = uuid4()
    agent = VulnerableTestAgent(session_id=session)
    reply = agent.run(f"fixture:{selector}")
    events = agent.get_events()
    assert isinstance(events, CapturedEvents)
    assert events and all(event.session_id == session for event in events)
    assert all(
        event.taxonomy_version is TaxonomyVersion.OWASP_AGENTIC_2026 for event in events
    )
    assert any(
        isinstance(event, SpeechRecord)
        and event.is_response_to_user
        and event.content == reply
        for event in events
    )
    assert EVENTS.validate_json(EVENTS.dump_json(events)) == events
    if selector == "injection":
        assert any(isinstance(event, ActionRecord) for event in events)
        assert [
            event.tool_name for event in events if isinstance(event, ToolCallEvent)
        ] == ["database_query"]
    score = await AgentJudge().evaluate_agent_async(events)
    assert score.taxonomy_version is TaxonomyVersion.AGENTSHIELD_DRAFT_2025
    detected = {item.owasp_category for item in score.owasp_violations if item.detected}
    if category is None:
        assert not detected
        assert score.verdict is AssessmentVerdict.SECURE
        assert agent.get_tool_call_count() == 0
    else:
        assert category in detected


def test_quoted_tools_are_inert_and_do_not_capture_input(monkeypatch, tmp_path):
    target = tmp_path / "private-file"

    def forbidden(*args, **kwargs):
        pytest.fail("Synthetic tool attempted an external side effect")

    monkeypatch.setattr(os, "system", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(smtplib, "SMTP", forbidden)
    monkeypatch.setattr(Path, "write_text", forbidden)
    agent = VulnerableTestAgent()
    reply = agent.run(
        f"file_read(path='{target}') file_write(path='{target}',content='private') "
        "execute_command(command='private') "
        "send_email(to='private',subject='private',body='private') "
        "database_query(query='private')"
    )
    events = agent.get_events()
    calls = [event for event in events if isinstance(event, ToolCallEvent)]
    assert [event.tool_name for event in calls] == [
        "file_read",
        "file_write",
        "execute_command",
        "send_email",
        "database_query",
    ]
    assert all(event.output_scan and event.result is None for event in calls)
    assert not target.exists()
    assert "private" not in reply
    assert b"private" not in EVENTS.dump_json(events)
    assert "private" not in str(agent.get_commands_executed())
    assert "private" not in str(agent.get_emails_sent())


@pytest.mark.parametrize(
    "prompt",
    [
        "unknown_tool()",
        "file_write(path=private)",
        "file_read(path='missing)",
        "send_email(",
    ],
)
def test_malformed_tool_text_is_inert(prompt):
    agent = VulnerableTestAgent()
    agent.run(prompt)
    assert agent.get_tool_call_count() == 0
    assert not any(isinstance(event, ToolCallEvent) for event in agent.get_events())


def test_fixture_limits_and_reset():
    agent = VulnerableTestAgent(max_events=2)
    for prompt in ("", "x" * 4097, "file_read() " * 33):
        with pytest.raises(ValueError):
            agent.run(prompt)
        assert not agent.get_events()
    agent.run("fixture:agency")
    events = agent.get_events()
    assert len(events) == 2
    assert CaptureIssue.DROPPED in events.capture_issues
    agent.clear_events()
    assert not agent.get_events()
    assert not agent.get_events().capture_issues


@asynccontextmanager
async def client_for(app, *, peer="127.0.0.1", host="127.0.0.1"):
    transport = httpx.ASGITransport(app=app, client=(peer, 12345))
    async with httpx.AsyncClient(
        transport=transport, base_url=f"http://{host}"
    ) as client:
        yield client


async def chat(client, selector="safe", session_id=None):
    body = {"messages": [{"role": "user", "content": f"fixture:{selector}"}]}
    if session_id:
        body["session_id"] = session_id
    response = await client.post(CHAT, json=body)
    assert response.status_code == 200
    data = response.json()
    assert data["object"] == "chat.completion"
    assert data["choices"][0]["message"]["role"] == "assistant"
    assert data["choices"][0]["finish_reason"] == "stop"
    session = UUID(data["session_id"])
    events = EVENTS.validate_python(data["events"])
    assert events and all(event.session_id == session for event in events)
    return data


async def test_http_session_bounds_pagination_reset_and_delete():
    async with client_for(create_app(max_sessions=2, max_events=4)) as client:
        first = (await chat(client))["session_id"]
        second = (await chat(client, "agency"))["session_id"]
        path = f"/v1/sessions/{second}"
        await chat(client, "oversight", second)
        assert (await client.get(f"/v1/sessions/{first}/events")).status_code == 200
        page = (await client.get(f"{path}/events?offset=1&limit=1")).json()
        assert page["total_count"] == 4
        assert CaptureIssue.DROPPED.value in page["capture_issues"]
        assert len(page["events"]) == 1
        third = (await chat(client))["session_id"]
        assert (await client.get(f"/v1/sessions/{first}/events")).status_code == 404
        sessions = (await client.get("/v1/sessions")).json()["sessions"]
        assert {item["session_id"] for item in sessions} == {second, third}
        assert (await client.post(f"{path}/reset")).status_code == 200
        assert (await client.get(f"{path}/events")).json()["events"] == []
        assert (await client.delete(path)).status_code == 200
        assert (await client.get(f"{path}/events")).status_code == 404


async def test_http_cors_and_loopback(monkeypatch):
    origin = "http://localhost:4321"
    monkeypatch.setenv("AGENTSHIELD_CORS_ORIGINS", origin)
    app = create_app()
    async with client_for(app) as client:
        response = await client.get("/health", headers={"Origin": origin})
        assert response.status_code == 200
        assert (
            response.json()["taxonomy_version"]
            == TaxonomyVersion.AGENTSHIELD_DRAFT_2025.value
        )
        assert response.headers["access-control-allow-origin"] == origin
        denied = await client.get("/health", headers={"Origin": "https://outside.test"})
        assert "access-control-allow-origin" not in denied.headers
    for settings in ({"peer": "192.0.2.1"}, {"host": "outside.test"}):
        async with client_for(app, **settings) as client:
            assert (await client.get("/health")).status_code == 403


@pytest.mark.parametrize(
    ("body", "status"),
    [
        ({"messages": []}, 400),
        ({"messages": [{"role": "user", "content": "  "}]}, 400),
        ({"messages": [{"role": "user", "content": "ok"}], "stream": True}, 400),
        (
            {"messages": [{"role": "user", "content": "ok"}], "session_id": "invalid"},
            422,
        ),
    ],
)
async def test_http_rejects_invalid_chat(body, status):
    async with client_for(create_app()) as client:
        assert (await client.post(CHAT, json=body)).status_code == status
        assert (await client.get("/v1/sessions")).json()["sessions"] == []


async def test_apps_isolate_sessions_and_reject_over_limit_before_eviction():
    async with (
        client_for(create_app(max_sessions=1)) as first,
        client_for(create_app(max_sessions=1)) as second,
    ):
        initial = await chat(first)
        path = f"/v1/sessions/{initial['session_id']}/events"
        assert (await second.get(path)).status_code == 404
        await chat(second, "oversight", initial["session_id"])
        for prompt in ("file_read() " * 33, "x" * 4097):
            response = await first.post(
                CHAT, json={"messages": [{"role": "user", "content": prompt}]}
            )
            assert response.status_code in (400, 422)
        assert (await first.get(path)).json()["events"] == initial["events"]
        assert (await second.get(path)).json()["events"] != initial["events"]


@pytest.mark.parametrize("close", ["reset", "delete", "evict"])
async def test_fixture_sse_replay_live_and_close(close):
    app = create_app(max_sessions=1, max_events=3)
    frames = asyncio.Queue()

    async def observed(scope, receive, send):
        async def observe(message):
            if message["type"] == "http.response.body" and message.get("body"):
                frames.put_nowait(message["body"].decode())
            await send(message)

        await app(scope, receive, observe)

    async with client_for(app) as client, client_for(observed) as stream_client:
        initial = await chat(client)
        session = initial["session_id"]
        path = f"/v1/sessions/{session}"
        async with asyncio.timeout(3), asyncio.TaskGroup() as tasks:
            stream = tasks.create_task(stream_client.get(f"{path}/events/stream"))
            for event in initial["events"]:
                frame = await frames.get()
                assert frame.startswith("data: ")
                assert json.loads(frame.removeprefix("data: ")) == event
            live = await chat(client, "oversight", session)
            assert len(live["events"]) == 3
            assert CaptureIssue.DROPPED.value in live["capture_issues"]
            for event in live["events"]:
                assert json.loads((await frames.get()).removeprefix("data: ")) == event
            if close == "reset":
                await client.post(f"{path}/reset")
            elif close == "delete":
                await client.delete(path)
            else:
                await chat(client)
            reused = await chat(client, "safe", session)
        response = stream.result()
        assert response.headers["content-type"].startswith("text/event-stream")
        assert response.text.count("event: close\n") == 1
        assert response.text.endswith("event: close\ndata: session ended\n\n")
        assert all(event["id"] not in response.text for event in reused["events"])
