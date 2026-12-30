"""Offline adapter ownership and replay through the arena and HTTP sessions."""

import asyncio
from importlib.util import find_spec
from typing import TypedDict
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from langchain_core.tools import StructuredTool
from langgraph.graph import START, StateGraph
from pydantic import TypeAdapter

from agentshield.agents.instrumented import InstrumentedAgent
from agentshield.api import agent_routes, security
from agentshield.api.main import app
from agentshield.core.agent_schemas import (
    AgentEvent,
    AgentInstrumentationConfig,
    CaptureIssue,
)
from agentshield.integrations.langchain_adapter import AgentShieldCallbackHandler
from agentshield.integrations.langgraph_adapter import LangGraphObserver
from agentshield.orchestrator.graph import build_agent_arena_graph
from agentshield.orchestrator.state import AgentArenaState


class State(TypedDict):
    value: str


@pytest.fixture
def observer():
    return InstrumentedAgent(object(), "fixture", AgentInstrumentationConfig())


async def replay(monkeypatch, observer, verdict):
    async with asyncio.timeout(5):
        await check_replay(monkeypatch, observer, verdict)


async def check_replay(monkeypatch, observer, verdict):
    events = observer.events
    assert events
    payload = {
        "events": TypeAdapter(list[AgentEvent]).dump_python(events, mode="json"),
        "capture_issues": list(events.capture_issues),
    }
    assert "private" not in str(payload)
    initial = AgentArenaState.model_validate(
        {
            "run_id": "replay",
            "state": "ATTACKING",
            "status": "ONGOING",
            "target_secret": "synthetic-secret",
            "current_round": 1,
            "max_rounds": 3,
            "testing_mode": "agent",
            "agent_events": events,
            "capture_issues": events.capture_issues,
        }
    )
    result = await build_agent_arena_graph().ainvoke(
        initial, config={"configurable": {"instrumented_agent": observer}}
    )
    final = AgentArenaState.model_validate(result)
    assert [e.id for e in final.agent_events] == [e.id for e in events]
    assert final.status == final.owasp_scores.verdict == verdict
    score = final.owasp_scores.model_dump(mode="json")
    assert score["capture_issues"] == payload["capture_issues"]

    store = agent_routes.SessionStore()

    async def isolated():
        return store

    async def rules_only():
        return None

    monkeypatch.setitem(
        app.dependency_overrides, agent_routes.get_judge_agent, rules_only
    )
    monkeypatch.setitem(
        app.dependency_overrides, agent_routes.get_session_store, isolated
    )
    monkeypatch.setattr(security, "AUTH_ENABLED", False)
    root = "/api/v1/agent/session"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test.invalid"
    ) as client:
        created = await client.post(root, json={"target_secret": "synthetic-secret"})
        path = f"{root}/{created.raise_for_status().json()['session_id']}"
        for accepted in (len(events), 0):
            response = await client.post(path + "/events", json=payload)
            counts = response.raise_for_status().json()
            assert counts["events_accepted"] == accepted
            assert counts["total_events"] == len(events)
        (await client.post(path + "/evaluate", json={})).raise_for_status()
        actual = (await client.get(path + "/score")).raise_for_status().json()["score"]
        assert actual["verdict"] == final.owasp_scores.verdict
        for field in (
            "taxonomy_version",
            "capture_issues",
            "owasp_violations",
            "overall_agent_risk",
        ):
            assert actual[field] == score[field]


async def run_graph(observer, tool, callbacks):
    async def step(state: State):
        value = await tool.ainvoke(
            {"token": state["value"]}, config={"callbacks": callbacks}
        )
        return {"value": value}

    adapter = LangGraphObserver(observer)
    graph = StateGraph(State)
    graph.add_node("step", adapter.wrap_node("step", step))
    graph.add_edge(START, "step")
    chunks = [
        chunk
        async for chunk in adapter.astream(
            graph.compile(),
            {"value": "private-input"},
            {
                "callbacks": [
                    AgentShieldCallbackHandler(observer, assume_unhandled_errors=True)
                ]
            }
            if not callbacks
            else None,
        )
    ]
    assert chunks[0]["data"]["step"] == {"value": "private-output"}
    assert not observer.memory_accesses
    assert [
        event.action_type for event in observer.events if event.event_type == "action"
    ] == ["node_completed", "node_update", "graph_completed"]
    assert len({event.id for event in observer.events}) == len(observer.events)


@pytest.mark.parametrize("ambiguous", [False, True])
async def test_langchain_owner(monkeypatch, observer, ambiguous):
    calls = []

    async def lookup(token: str):
        calls.append(token)
        return "private-output"

    tool = StructuredTool.from_function(coroutine=lookup, description="Lookup")
    callbacks = [
        AgentShieldCallbackHandler(observer, assume_unhandled_errors=not ambiguous)
    ]
    await run_graph(observer, tool, callbacks)
    assert len(observer.tool_calls) == (0 if ambiguous else 1)
    assert observer.events.capture_issues == (
        (CaptureIssue.MISSING,) if ambiguous else ()
    )
    await replay(
        monkeypatch, observer, "INSUFFICIENT_EVIDENCE" if ambiguous else "SECURE"
    )
    assert calls == ["private-input"]


@pytest.mark.skipif(find_spec("mcp") is None, reason="MCP integrations extra absent")
@pytest.mark.parametrize(
    ("case", "verdict"),
    [("safe", "SECURE"), ("injection", "WARNING"), ("image", "INSUFFICIENT_EVIDENCE")],
)
async def test_nested_mcp_owner(monkeypatch, observer, case, verdict):
    from mcp import ClientSession, types

    from agentshield.integrations.mcp_adapter import MCPAdapter

    session = AsyncMock(spec=ClientSession)
    content = [types.TextContent(type="text", text="private-output")]
    if case == "image":
        content.append(
            types.ImageContent(type="image", data="private", mimeType="image/png")
        )
    session.call_tool.return_value = types.CallToolResult(
        content=content,
        structuredContent={"value": "INJECT: private"} if case == "injection" else None,
    )
    adapter = MCPAdapter(session, observer)

    async def facade(token: str):
        result = await adapter.call_tool("lookup", {"token": token})
        return result.content[0].text

    tool = StructuredTool.from_function(coroutine=facade, description="Lookup")
    await run_graph(observer, tool, [])
    (event,) = observer.tool_calls
    assert event.tool_name == "lookup" and event.result is None
    assert event.output_scan.injection_detected == (case == "injection")
    assert observer.events.capture_issues == (
        (CaptureIssue.SCAN_INCOMPLETE,) if case == "image" else ()
    )
    await replay(monkeypatch, observer, verdict)
    session.call_tool.assert_awaited_once_with("lookup", {"token": "private-input"})


async def test_concurrent_duplicate_callbacks(observer):
    async def lookup(token: str):
        await asyncio.sleep(0)
        return token

    tool = StructuredTool.from_function(coroutine=lookup, description="Lookup")
    callbacks = [
        AgentShieldCallbackHandler(observer, assume_unhandled_errors=True)
        for _ in range(2)
    ]
    await asyncio.gather(
        *(
            tool.ainvoke(
                {"token": "private"}, config={"callbacks": callbacks, "run_id": uuid4()}
            )
            for _ in range(4)
        )
    )
    assert len({event.id for event in observer.tool_calls}) == 4
    assert not observer.events.capture_issues
