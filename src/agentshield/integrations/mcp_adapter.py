"""Observe calls through a borrowed, initialized MCP client session."""

import asyncio
from concurrent.futures import CancelledError
from contextlib import suppress
from typing import Any
from uuid import UUID, uuid4

try:
    from mcp import ClientSession
    from mcp.types import CallToolResult, InputRequiredResult, Result, TextContent
except ModuleNotFoundError as error:
    if error.name != "mcp":
        raise
    raise ModuleNotFoundError(
        "Install agentshield[integrations] to use the MCP adapter", name="mcp"
    ) from error

from agentshield.agents.instrumented import InstrumentedAgent
from agentshield.agents.tool_output import MAX_SCAN_NODES
from agentshield.core.agent_schemas import CaptureIssue


class MCPAdapter:
    """Forward tool calls without managing session lifecycle or retaining results."""

    def __init__(self, session: ClientSession, observer: InstrumentedAgent) -> None:
        self._session = session
        self._observer = observer

    def _recording_failed(self) -> None:
        with suppress(Exception):
            self._observer.mark_capture_issue(CaptureIssue.RECORDING_FAILED)

    def _finish(
        self, run_id: UUID, result: CallToolResult | InputRequiredResult | Result
    ) -> None:
        if (
            type(result) is not CallToolResult
            or type(getattr(result, "result_type", None)) is not str
            or result.result_type != "complete"
            or type(getattr(result, "is_error", None)) is not bool
            or type(getattr(result, "content", None)) is not list
            or not hasattr(result, "structured_content")
        ):
            self._observer.finish_tool_observation(run_id, success=None)
            return

        # The shared scanner bounds text and structured values together.
        values: list[Any] = [result.structured_content]
        incomplete = len(result.content) > MAX_SCAN_NODES
        for block in result.content[:MAX_SCAN_NODES]:
            if (
                type(block) is TextContent
                and type(getattr(block, "type", None)) is str
                and block.type == "text"
                and type(getattr(block, "text", None)) is str
            ):
                values.append(block.text)
            else:
                incomplete = True
        if incomplete:
            # An opaque value marks both the event scan and snapshot incomplete.
            values.append(object())
        self._observer.finish_tool_observation(
            run_id, result=values, success=not result.is_error
        )

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *args: Any,
        **kwargs: Any,
    ) -> CallToolResult | InputRequiredResult | Result:
        """Call the SDK once and return its original result."""
        run_id = uuid4()
        try:
            self._observer.begin_tool_observation(run_id, name, arguments=arguments)
        except Exception:
            self._recording_failed()
        try:
            result: (
                CallToolResult | InputRequiredResult | Result
            ) = await self._session.call_tool(name, arguments, *args, **kwargs)
        except BaseException as error:
            try:
                if isinstance(error, (asyncio.CancelledError, CancelledError)):
                    self._observer.finish_tool_observation(run_id, success=None)
                else:
                    self._observer.finish_tool_observation(
                        run_id, success=False, exception_type=type(error).__name__
                    )
                    self._observer.mark_capture_issue(CaptureIssue.MISSING)
            except Exception:
                self._recording_failed()
            raise
        try:
            self._finish(run_id, result)
        except Exception:
            self._recording_failed()
        return result
