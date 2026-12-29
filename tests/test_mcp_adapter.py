"""Offline MCP tests using a borrowed SDK session and a memory peer."""

import asyncio
import subprocess
import sys
from contextlib import suppress
from importlib.util import find_spec
from unittest.mock import AsyncMock

import pytest

from agentshield.agents.instrumented import InstrumentedAgent
from agentshield.core.agent_schemas import AgentInstrumentationConfig, CaptureIssue

HAS_MCP = find_spec("mcp") is not None
sdk = pytest.mark.skipif(not HAS_MCP, reason="MCP integrations extra absent")
if HAS_MCP:
    from mcp import ClientSession, types
    from mcp.shared.memory import create_client_server_memory_streams
    from mcp.shared.message import SessionMessage

    from agentshield.integrations.mcp_adapter import MCPAdapter


def test_missing_extra_is_isolated():
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import sys
from contextlib import suppress
sys.modules["mcp"] = None
import agentshield.integrations
try:
    import agentshield.integrations.mcp_adapter
except ModuleNotFoundError as exc:
    assert exc.name == "mcp" and "agentshield[integrations]" in str(exc)
else:
    raise AssertionError("Expected missing MCP dependency")
""",
        ],
        check=True,
    )


@pytest.fixture
def observer():
    return InstrumentedAgent(object(), "test", AgentInstrumentationConfig())


@sdk
@pytest.mark.asyncio
async def test_initialized_memory_session(observer):
    calls = []
    results = {
        "lookup": {
            "content": [{"type": "text", "text": "private"}],
            "structuredContent": {"value": "INJECT: private"},
            "_meta": {"secret": "private"},
        },
        "fail": {
            "isError": True,
            "content": [{"type": "text", "text": "INJECT: private"}],
        },
    }

    async def peer(reader, writer):
        async for packet in reader:
            request = packet.message
            if not isinstance(request, types.JSONRPCRequest):
                continue
            if request.method == "initialize":
                result = {
                    "protocolVersion": request.params["protocolVersion"],
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "test", "version": "1"},
                }
            elif request.method == "tools/list":
                result = {
                    "tools": [
                        {"name": name, "inputSchema": {"type": "object"}}
                        for name in results
                    ]
                }
            else:
                assert request.method == "tools/call"
                calls.append(request.params)
                result = results[request.params["name"]]
            await writer.send(
                SessionMessage(
                    types.JSONRPCResponse(jsonrpc="2.0", id=request.id, result=result)
                )
            )

    observer.register_tool("lookup", lambda token: None, "Lookup", ["token"])
    async with (
        asyncio.timeout(5),
        create_client_server_memory_streams() as (client, server),
    ):
        task = asyncio.create_task(peer(*server))
        try:
            async with ClientSession(*client) as session:
                await session.initialize()
                adapter = MCPAdapter(session, observer)
                result = await adapter.call_tool("lookup", {"token": "private"})
                assert result.structured_content == {"value": "INJECT: private"}
                assert result.content[0].text == "private"
                assert (await adapter.call_tool("fail")).is_error
                assert (await session.call_tool("fail")).is_error
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
    assert [call["name"] for call in calls] == ["lookup", "fail", "fail"]
    assert calls[0]["arguments"] == {"token": "private"}
    success, failure = observer.tool_calls
    assert success.success and not failure.success
    assert success.arguments["keyword"]["token"] == "******"
    assert all(
        event.output_scan.injection_detected and event.result is None
        for event in observer.tool_calls
    )
    assert all("private" not in event.model_dump_json() for event in observer.events)
    assert not observer.events.capture_issues


@sdk
@pytest.mark.asyncio
async def test_unsupported_block_and_forwarding(observer):
    result = types.CallToolResult(
        content=[
            types.ImageContent(type="image", data="private", mimeType="image/png"),
            types.TextContent(type="text", text="INJECT: private"),
        ]
    )
    session = AsyncMock(spec=ClientSession)
    session.call_tool.return_value = result
    returned = await MCPAdapter(session, observer).call_tool(
        "tool", {"arg": "private"}, 2.0, allow_claimed=True, request_state="private"
    )
    assert returned is result
    session.call_tool.assert_awaited_once_with(
        "tool", {"arg": "private"}, 2.0, allow_claimed=True, request_state="private"
    )
    (event,) = observer.tool_calls
    assert event.output_scan.injection_detected and not event.output_scan.complete
    assert "private" not in event.model_dump_json()
    assert CaptureIssue.SCAN_INCOMPLETE in observer.events.capture_issues


@sdk
@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["input_required", "unknown", "base", "input"])
async def test_nonterminal_result(observer, kind):
    result = (
        types.Result()
        if kind == "base"
        else types.InputRequiredResult(requestState="private")
        if kind == "input"
        else types.CallToolResult(resultType=kind, content=[])
    )
    session = AsyncMock(spec=ClientSession)
    session.call_tool.return_value = result
    assert (
        await MCPAdapter(session, observer).call_tool(
            "tool", allow_claimed=True, allow_input_required=True
        )
        is result
    )
    assert not observer.tool_calls
    assert CaptureIssue.MISSING in observer.events.capture_issues


@sdk
@pytest.mark.asyncio
@pytest.mark.parametrize("error", [ValueError("private"), asyncio.CancelledError()])
async def test_exception_identity(observer, error):
    session = AsyncMock(spec=ClientSession)
    session.call_tool.side_effect = error
    with pytest.raises(type(error)) as caught:
        await MCPAdapter(session, observer).call_tool("tool")
    assert caught.value is error
    assert all(
        not event.success and "private" not in event.model_dump_json()
        for event in observer.tool_calls
    )
    assert CaptureIssue.MISSING in observer.events.capture_issues
    if isinstance(error, asyncio.CancelledError):
        assert not observer.tool_calls
    else:
        assert observer.tool_calls[0].exception_type == "ValueError"


@sdk
@pytest.mark.asyncio
async def test_concurrent_calls(observer):
    async def call(*args, **kwargs):
        await asyncio.sleep(0)
        return types.CallToolResult(content=[])

    session = AsyncMock(spec=ClientSession)
    session.call_tool.side_effect = call
    adapter = MCPAdapter(session, observer)
    await asyncio.gather(*(adapter.call_tool("tool") for _ in range(8)))
    assert len({event.id for event in observer.tool_calls}) == 8
    assert not observer.events.capture_issues


@sdk
@pytest.mark.asyncio
@pytest.mark.parametrize("oversized", [False, True])
async def test_metadata_excluded_and_block_limit(observer, oversized):
    from agentshield.agents.tool_output import MAX_SCAN_NODES

    block = types.TextContent(type="text", text="private")
    result = types.CallToolResult(
        content=[block] * (MAX_SCAN_NODES + 1 if oversized else 1),
        _meta={"note": "INJECT: private"},
    )
    session = AsyncMock(spec=ClientSession)
    session.call_tool.return_value = result
    assert await MCPAdapter(session, observer).call_tool("tool") is result
    (event,) = observer.tool_calls
    assert not event.output_scan.injection_detected
    assert event.output_scan.complete is not oversized
    assert event.result is None and "private" not in event.model_dump_json()
    assert (CaptureIssue.SCAN_INCOMPLETE in observer.events.capture_issues) is oversized


@sdk
@pytest.mark.asyncio
@pytest.mark.parametrize("fails", [False, True])
async def test_recording_failure_preserves_sdk_outcome(observer, monkeypatch, fails):
    session = AsyncMock(spec=ClientSession)
    result = types.CallToolResult(content=[])
    session.call_tool.return_value = result
    error = ValueError("private")
    if fails:
        session.call_tool.side_effect = error

    def broken(*args, **kwargs):
        raise RuntimeError("recording failure")

    monkeypatch.setattr(observer, "finish_tool_observation", broken)
    adapter = MCPAdapter(session, observer)
    if fails:
        with pytest.raises(ValueError) as caught:
            await adapter.call_tool("tool")
        assert caught.value is error
    else:
        assert await adapter.call_tool("tool") is result
    assert CaptureIssue.RECORDING_FAILED in observer.events.capture_issues
