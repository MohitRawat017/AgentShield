"""Observe LangChain tool runs through langchain_core callbacks."""

from typing import Any
from uuid import UUID

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.messages import ToolMessage

from agentshield.agents.instrumented import InstrumentedAgent
from agentshield.core.agent_schemas import CaptureIssue


class AgentShieldCallbackHandler(BaseCallbackHandler):
    """Capture tool calls without retaining callback payloads.

    Plain returns can represent handled errors. Enable assume_unhandled_errors
    only when both tool and validation error handlers are disabled for every
    observed tool.
    """

    run_inline = True

    def __init__(
        self, observer: InstrumentedAgent, *, assume_unhandled_errors: bool = False
    ) -> None:
        self._observer = observer
        self._assume_unhandled_errors = assume_unhandled_errors is True

    def on_tool_start(
        self,
        serialized: dict[str, Any],
        input_str: str,
        *,
        run_id: UUID,
        inputs: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> None:
        """Use the serialized tool name and structured inputs only."""
        name = serialized.get("name") if type(serialized) is dict else None
        if (
            type(name) is not str
            or not name.strip()
            or (inputs is not None and type(inputs) is not dict)
        ):
            self._observer.mark_capture_issue(CaptureIssue.MISSING)
            return
        self._observer.begin_tool_observation(run_id, name, arguments=inputs)

    def on_tool_end(self, output: Any, *, run_id: UUID, **kwargs: Any) -> None:
        """Use typed status and scan only the message content."""
        success: bool | None = True if self._assume_unhandled_errors else None
        if isinstance(output, ToolMessage):
            status = getattr(output, "status", None)
            content = getattr(output, "content", None)
            if (
                type(output) is not ToolMessage
                or type(status) is not str
                or status not in ("success", "error")
                or type(content) not in (str, list)
            ):
                self._observer.finish_tool_observation(run_id, success=None)
                return
            success = status == "success"
            output = content
        self._observer.finish_tool_observation(run_id, result=output, success=success)

    def on_tool_error(
        self, error: BaseException, *, run_id: UUID, **kwargs: Any
    ) -> None:
        """Record only the exception class name."""
        if not isinstance(error, BaseException):
            self._observer.finish_tool_observation(run_id, success=None)
            return
        self._observer.finish_tool_observation(
            run_id, success=False, exception_type=type(error).__name__
        )
