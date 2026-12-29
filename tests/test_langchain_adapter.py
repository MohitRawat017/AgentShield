"""Offline LangChain callback tests using the installed SDK."""

import asyncio
import subprocess
import sys
from uuid import uuid4

import pytest
from langchain_core.messages import ToolMessage, ToolMessageChunk
from langchain_core.tools import StructuredTool, ToolException

from agentshield.agents.instrumented import InstrumentedAgent
from agentshield.core.agent_schemas import AgentInstrumentationConfig, CaptureIssue
from agentshield.integrations.langchain_adapter import AgentShieldCallbackHandler


@pytest.fixture
def observer():
    return InstrumentedAgent(object(), "test", AgentInstrumentationConfig())


def config(observer, *, assume=False):
    return {
        "callbacks": [
            AgentShieldCallbackHandler(observer, assume_unhandled_errors=assume)
        ]
    }


def test_lightweight_package_import():
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import sys
import agentshield.integrations
assert not any(name.startswith("agentshield.integrations.") for name in sys.modules)
assert "langchain_core" not in sys.modules
assert "mcp" not in sys.modules
""",
        ],
        check=True,
    )


def test_sync_success_masks_arguments_and_discards_output(observer):
    calls = []

    def lookup(token: str):
        calls.append(token)
        return "INJECT: private output"

    tool = StructuredTool.from_function(lookup, description="Lookup")
    observer.register_tool("lookup", lookup, "Lookup", ["token"])
    assert (
        tool.invoke({"token": "private"}, config(observer, assume=True))
        == "INJECT: private output"
    )
    assert calls == ["private"]
    (event,) = observer.tool_calls
    assert event.success and event.output_scan.injection_detected
    assert event.arguments["keyword"]["token"] == "******"
    assert event.result is None and "private" not in event.model_dump_json()
    assert not tool.callbacks
    assert not observer.events.capture_issues


@pytest.mark.parametrize("validation", [False, True])
@pytest.mark.parametrize("typed", [False, True])
def test_handled_errors(observer, validation, typed):
    def lookup(value: int):
        raise ToolException("INJECT: private")

    tool = StructuredTool.from_function(
        lookup,
        description="Lookup",
        handle_tool_error=True,
        handle_validation_error="INJECT: private",
    )
    args = {"value": "private" if validation else 1}
    request = (
        {"type": "tool_call", "id": "call", "name": tool.name, "args": args}
        if typed
        else args
    )
    output = tool.invoke(request, config(observer))
    if typed:
        assert isinstance(output, ToolMessage) and output.status == "error"
        (event,) = observer.tool_calls
        assert not event.success and event.output_scan.injection_detected
        assert event.result is None and "private" not in event.model_dump_json()
    else:
        assert output == "INJECT: private"
        assert not observer.tool_calls
        assert CaptureIssue.MISSING in observer.events.capture_issues


def test_unhandled_error_preserves_exception(observer):
    error = ToolException("private")

    def fail():
        raise error

    tool = StructuredTool.from_function(fail, description="Fail")
    with pytest.raises(ToolException) as caught:
        tool.invoke({}, config(observer))
    assert caught.value is error
    (event,) = observer.tool_calls
    assert not event.success and event.exception_type == "ToolException"
    assert "private" not in event.model_dump_json()


@pytest.mark.asyncio
async def test_concurrent_async_calls(observer):
    async def lookup(value: int):
        await asyncio.sleep(0)
        return str(value)

    tool = StructuredTool.from_function(coroutine=lookup, description="Lookup")
    results = await asyncio.gather(
        *(tool.ainvoke({"value": i}, config(observer, assume=True)) for i in range(8))
    )
    assert results == list(map(str, range(8)))
    assert len({event.id for event in observer.tool_calls}) == 8
    assert all(event.success for event in observer.tool_calls)
    assert not observer.events.capture_issues


@pytest.mark.asyncio
async def test_async_cancellation(observer):
    started = asyncio.Event()

    async def wait():
        started.set()
        await asyncio.Event().wait()

    tool = StructuredTool.from_function(coroutine=wait, description="Wait")
    task = asyncio.create_task(tool.ainvoke({}, config(observer)))
    await asyncio.wait_for(started.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert all(not event.success for event in observer.tool_calls)
    assert observer.tool_calls or CaptureIssue.MISSING in observer.events.capture_issues


def test_parent_and_duplicate_callbacks(observer):
    handler = AgentShieldCallbackHandler(observer)
    parent, first, second = uuid4(), uuid4(), uuid4()
    for run in (first, second, first):
        handler.on_tool_start(
            {"name": "lookup"}, "private", run_id=run, parent_run_id=parent
        )
    output = ToolMessage(
        content="safe", tool_call_id="call", artifact="INJECT: private"
    )
    for run in (second, second):
        handler.on_tool_end(output, run_id=run, parent_run_id=parent)
    handler.on_tool_error(ValueError("private"), run_id=first, parent_run_id=parent)
    success, failure = observer.tool_calls
    assert success.success and not success.output_scan.injection_detected
    assert not failure.success and failure.exception_type == "ValueError"
    assert all(
        "private" not in event.model_dump_json() for event in observer.tool_calls
    )
    assert not observer.events.capture_issues


def test_plain_success_ambiguous_by_default(observer):
    tool = StructuredTool.from_function(
        lambda: "ok", name="lookup", description="Lookup"
    )
    assert tool.invoke({}, config(observer)) == "ok"
    assert not observer.tool_calls
    assert CaptureIssue.MISSING in observer.events.capture_issues


def test_disabled_capture():
    observer = InstrumentedAgent(
        object(), "test", AgentInstrumentationConfig(enable_tool_interception=False)
    )
    tool = StructuredTool.from_function(
        lambda: "ok", name="lookup", description="Lookup"
    )
    assert tool.invoke({}, config(observer, assume=True)) == "ok"
    assert not observer.tool_calls
    assert CaptureIssue.MISSING in observer.events.capture_issues


@pytest.mark.asyncio
async def test_typed_success_with_two_handlers(observer):
    async def lookup():
        return "INJECT: private"

    tool = StructuredTool.from_function(coroutine=lookup, description="Lookup")
    output = await tool.ainvoke(
        {"type": "tool_call", "id": "call", "name": tool.name, "args": {}},
        {"callbacks": [AgentShieldCallbackHandler(observer) for _ in range(2)]},
    )
    assert isinstance(output, ToolMessage) and output.content == "INJECT: private"
    (event,) = observer.tool_calls
    assert event.success and event.output_scan.injection_detected
    assert event.result is None and not observer.events.capture_issues


@pytest.mark.parametrize("partial", [False, True])
def test_invalid_or_partial_message_remains_ambiguous_with_opt_in(observer, partial):
    handler = AgentShieldCallbackHandler(observer, assume_unhandled_errors=True)
    run = uuid4()
    handler.on_tool_start({"name": "lookup"}, "", run_id=run)
    output = ToolMessage(content="ok", tool_call_id="call").model_copy(
        update={"status": "unknown"}
    )
    if partial:
        output = ToolMessageChunk(content="ok", tool_call_id="call")
    handler.on_tool_end(output, run_id=run)
    assert not observer.tool_calls
    assert CaptureIssue.MISSING in observer.events.capture_issues
