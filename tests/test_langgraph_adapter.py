"""Offline tests for explicit LangGraph node and stream observation."""

import asyncio
from typing import TypedDict
from unittest.mock import Mock

import pytest
from langchain_core.runnables import RunnableConfig
from langgraph.graph import START, StateGraph
from langgraph.runtime import Runtime
from langgraph.types import interrupt

from agentshield.agents.instrumented import InstrumentedAgent
from agentshield.core.agent_schemas import (
    ActionRecord,
    AgentInstrumentationConfig,
    CaptureIssue,
)
from agentshield.integrations.langgraph_adapter import LangGraphObserver


class State(TypedDict):
    value: str


@pytest.fixture
def agent():
    return InstrumentedAgent(object(), "test", AgentInstrumentationConfig())


def compile_graph(node, **kwargs):
    graph = StateGraph(State, context_schema=State)
    graph.add_node("step", node)
    graph.add_edge(START, "step")
    return graph.compile(**kwargs)


def actions(agent):
    assert all(isinstance(event, ActionRecord) for event in agent.events)
    assert all("private" not in event.model_dump_json() for event in agent.events)
    return [event.action_type for event in agent.events]


STATE = {"value": "private"}
CONFIG = {"tags": ["private"]}
OPTIONS = {"stream_mode": "updates", "version": "v2"}


def test_sync_node_and_stream(agent):
    observer = LangGraphObserver(agent)
    result = {"value": "private result"}

    def node(state: State, config: RunnableConfig, runtime: Runtime[State]):
        assert "private" in config["tags"]
        assert runtime.context == STATE
        return result

    wrapped = observer.wrap_node("step", node)
    assert wrapped(STATE, config=CONFIG, runtime=Runtime(context=STATE)) is result
    graph = compile_graph(wrapped)
    expected = list(graph.stream(STATE, CONFIG, context=STATE, **OPTIONS))
    assert actions(agent) == ["node_completed", "node_completed"]
    agent.clear_events()
    stream = observer.stream(graph, STATE, CONFIG, context=STATE)
    assert next(stream) == expected[0]
    assert actions(agent) == ["node_completed", "node_update"]
    assert list(stream) == expected[1:]
    assert actions(agent)[-1] == "graph_completed"
    assert not agent.events.capture_issues


@pytest.mark.asyncio
async def test_async_node_and_stream(agent):
    observer = LangGraphObserver(agent)
    result = {"value": "private result"}

    async def node(state: State, config: RunnableConfig, runtime: Runtime[State]):
        assert "private" in config["tags"]
        assert runtime.context == STATE
        return result

    wrapped = observer.wrap_node("step", node)
    assert await wrapped(STATE, config=CONFIG, runtime=Runtime(context=STATE)) is result
    graph = compile_graph(wrapped)
    expected = [
        chunk async for chunk in graph.astream(STATE, CONFIG, context=STATE, **OPTIONS)
    ]
    agent.clear_events()
    actual = [
        chunk async for chunk in observer.astream(graph, STATE, CONFIG, context=STATE)
    ]
    assert actual == expected
    assert actions(agent) == ["node_completed", "node_update", "graph_completed"]
    assert not agent.events.capture_issues


@pytest.mark.parametrize("dynamic", [False, True])
def test_interrupts(agent, dynamic):
    observer = LangGraphObserver(agent)

    def node(state: State):
        return interrupt("private")

    graph = compile_graph(
        observer.wrap_node("step", node), interrupt_before=None if dynamic else ["step"]
    )
    (chunk,) = observer.stream(graph, STATE)
    assert bool(chunk["data"]["__interrupt__"]) == dynamic
    assert actions(agent) == (["node_interrupted"] if dynamic else []) + [
        "graph_interrupted"
    ]
    assert CaptureIssue.MISSING in agent.events.capture_issues


def test_failure_identity(agent):
    observer = LangGraphObserver(agent)
    error = ValueError("private")

    def fail(state: State):
        raise error

    graph = compile_graph(observer.wrap_node("step", fail))
    with pytest.raises(ValueError) as caught:
        list(observer.stream(graph, STATE))
    assert caught.value is error
    assert actions(agent) == ["node_failed", "graph_failed"]
    assert CaptureIssue.MISSING in agent.events.capture_issues


@pytest.mark.asyncio
async def test_async_cancellation(agent):
    observer = LangGraphObserver(agent)
    started = asyncio.Event()

    async def wait(state: State):
        started.set()
        await asyncio.Event().wait()

    graph = compile_graph(observer.wrap_node("step", wait))
    task = asyncio.create_task(anext(observer.astream(graph, STATE)))
    await asyncio.wait_for(started.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert actions(agent) == ["node_cancelled", "graph_cancelled"]
    assert CaptureIssue.MISSING in agent.events.capture_issues


UPDATE = {"type": "updates", "ns": (), "data": {"step": STATE}}


@pytest.mark.asyncio
@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("fails", [False, True])
async def test_early_close_releases_source(agent, asynchronous, fails):
    observer = LangGraphObserver(agent)
    closed = []
    error = RuntimeError("private")

    class Graph:
        def stream(self, *args, **kwargs):
            try:
                yield UPDATE
            finally:
                closed.append(True)
                if fails:
                    raise error

        async def astream(self, *args, **kwargs):
            try:
                yield UPDATE
            finally:
                closed.append(True)
                if fails:
                    raise error

    if asynchronous:
        stream = observer.astream(Graph(), STATE)
        assert await anext(stream) is UPDATE
        if fails:
            with pytest.raises(RuntimeError) as caught:
                await stream.aclose()
        else:
            await stream.aclose()
    else:
        stream = observer.stream(Graph(), STATE)
        assert next(stream) is UPDATE
        if fails:
            with pytest.raises(RuntimeError) as caught:
                stream.close()
        else:
            stream.close()
    if fails:
        assert caught.value is error
    assert closed == [True]
    if not fails:
        assert actions(agent) == ["node_update", "graph_closed"]
    assert CaptureIssue.MISSING in agent.events.capture_issues


@pytest.mark.parametrize(
    "options",
    [{"version": "v1"}, {"stream_mode": "values"}, {"stream_mode": ["updates"]}],
)
def test_invalid_options(agent, options):
    graph = Mock()
    with pytest.raises(ValueError):
        list(LangGraphObserver(agent).stream(graph, STATE, **options))
    graph.stream.assert_not_called()


def test_cached_metadata_is_not_a_node(agent):
    chunk = {**UPDATE, "data": {"step": STATE, "__metadata__": {"cached": True}}}
    graph = Mock()
    graph.stream.return_value = iter([chunk])
    assert list(LangGraphObserver(agent).stream(graph, STATE)) == [chunk]
    assert actions(agent) == ["node_update", "graph_completed"]
    assert agent.events[0].description == "cached"


@pytest.mark.parametrize(
    "chunk",
    [
        {},
        {**UPDATE, "data": {}},
        {**UPDATE, "data": {"__metadata__": {"cached": True}}},
        {**UPDATE, "data": []},
        {**UPDATE, "type": "values"},
    ],
)
def test_malformed_update(agent, chunk):
    graph = Mock()
    graph.stream.return_value = iter([chunk])
    assert list(LangGraphObserver(agent).stream(graph, STATE)) == [chunk]
    assert "graph_completed" not in actions(agent)
    assert CaptureIssue.MISSING in agent.events.capture_issues


def test_recording_failure_preserves_graph_output(agent, monkeypatch):
    graph = compile_graph(lambda state: state)
    expected = list(graph.stream(STATE, **OPTIONS))
    monkeypatch.setattr(
        agent, "record_action", Mock(side_effect=RuntimeError("private"))
    )
    assert list(LangGraphObserver(agent).stream(graph, STATE)) == expected
    assert CaptureIssue.RECORDING_FAILED in agent.events.capture_issues


@pytest.mark.asyncio
async def test_async_failure_identity(agent):
    error = RuntimeError("private")

    async def fail(state: State):
        raise error

    observer = LangGraphObserver(agent)
    graph = compile_graph(observer.wrap_node("step", fail))
    with pytest.raises(RuntimeError) as caught:
        await anext(observer.astream(graph, STATE))
    assert caught.value is error
    assert actions(agent) == ["node_failed", "graph_failed"]
    assert CaptureIssue.MISSING in agent.events.capture_issues


def test_precompiled_graph_remains_unmodified(agent):
    graph = compile_graph(lambda state: state)
    expected = list(graph.stream(STATE, **OPTIONS))
    assert list(LangGraphObserver(agent).stream(graph, STATE)) == expected
    assert actions(agent) == ["node_update", "graph_completed"]
    agent.clear_events()
    assert list(graph.stream(STATE, **OPTIONS)) == expected
    assert not agent.events


def test_nested_interrupt_recorded_once(agent):
    child = compile_graph(lambda state: interrupt("private"))
    graph = compile_graph(child)
    chunks = list(LangGraphObserver(agent).stream(graph, STATE, subgraphs=True))
    nested, root = chunks
    assert nested["ns"] and not root["ns"]
    assert all("__interrupt__" in chunk["data"] for chunk in chunks)
    assert actions(agent) == ["graph_interrupted"]
    serialized = agent.events[0].model_dump_json()
    assert nested["ns"][0] not in serialized
    assert nested["data"]["__interrupt__"][0].id not in serialized
    assert CaptureIssue.MISSING in agent.events.capture_issues


def test_repeated_node_wrapping_is_idempotent(agent):
    observer = LangGraphObserver(agent)

    def node(state: State):
        return state

    wrapped = observer.wrap_node("step", node)
    assert observer.wrap_node("step", wrapped)(STATE) is STATE
    assert node(STATE) is STATE
    assert actions(agent) == ["node_completed"]
