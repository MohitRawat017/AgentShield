"""Observe ordinary LangGraph nodes and compiled v2 update streams."""

import asyncio
import inspect
from collections.abc import AsyncGenerator, Callable, Generator, Iterator
from concurrent.futures import CancelledError
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from functools import wraps
from typing import Any, TypeVar, cast

from langgraph.errors import GraphInterrupt, NodeCancelledError

from agentshield.agents.instrumented import InstrumentedAgent
from agentshield.core.agent_schemas import MAX_TARGET_LENGTH, CaptureIssue

_Node = TypeVar("_Node", bound=Callable[..., Any])


@dataclass
class _StreamStatus:
    complete: bool = True
    interrupted: bool = False


def _valid_name(name: object) -> bool:
    return type(name) is str and len(name) <= MAX_TARGET_LENGTH and bool(name.strip())


def _options(kwargs: dict[str, Any]) -> dict[str, Any]:
    options = {"stream_mode": "updates", "version": "v2", **kwargs}
    if options["stream_mode"] != "updates" or options["version"] != "v2":
        raise ValueError("Only version v2 updates are supported")
    return options


class LangGraphObserver:
    """Record action metadata without retaining graph state or stream payloads."""

    def __init__(self, observer: InstrumentedAgent) -> None:
        self._observer = observer

    def _issue(self, issue: CaptureIssue) -> None:
        with suppress(Exception):
            self._observer.mark_capture_issue(issue)

    def _record(self, action: str, target: str, *, cached: bool = False) -> None:
        try:
            self._observer.record_action(action, "cached" if cached else action, target)
        except Exception:
            self._issue(CaptureIssue.RECORDING_FAILED)

    @contextmanager
    def _observe(self, kind: str, target: str) -> Iterator[None]:
        try:
            yield
        except BaseException as error:
            self._issue(CaptureIssue.MISSING)
            if isinstance(error, GraphInterrupt):
                outcome = "interrupted"
            elif isinstance(
                error, (asyncio.CancelledError, CancelledError, NodeCancelledError)
            ):
                outcome = "cancelled"
            elif kind == "graph" and isinstance(error, GeneratorExit):
                outcome = "closed"
            else:
                outcome = "failed"
            self._record(f"{kind}_{outcome}", target)
            raise

    def wrap_node(self, name: str, node: _Node) -> _Node:
        """Wrap a synchronous or asynchronous function before graph compilation."""
        if not _valid_name(name):
            raise ValueError("Expected a bounded, nonblank node name")
        if (
            not inspect.isfunction(node)
            or inspect.isgeneratorfunction(node)
            or inspect.isasyncgenfunction(node)
        ):
            raise TypeError("Expected an ordinary node function")

        owner = getattr(node, "__agentshield_node__", None)
        if owner is not None:
            if owner == (self, name):
                return node
            raise ValueError("Node already wrapped under another observer or name")

        if inspect.iscoroutinefunction(node):

            @wraps(node)
            async def async_node(*args: Any, **kwargs: Any) -> Any:
                with self._observe("node", name):
                    result = await node(*args, **kwargs)
                self._record("node_completed", name)
                return result

            async_node.__dict__["__agentshield_node__"] = (self, name)
            return cast(_Node, async_node)

        @wraps(node)
        def sync_node(*args: Any, **kwargs: Any) -> Any:
            with self._observe("node", name):
                result = node(*args, **kwargs)
            self._record("node_completed", name)
            return result

        sync_node.__dict__["__agentshield_node__"] = (self, name)
        return cast(_Node, sync_node)

    def _update(self, part: Any, status: _StreamStatus) -> bool:
        """Return whether this envelope permits a completion record."""
        if (
            type(part) is not dict
            or any(type(key) is not str for key in part)
            or type(part.get("type")) is not str
            or part["type"] != "updates"
            or type(part.get("ns")) is not tuple
            or any(type(item) is not str for item in part["ns"])
            or type(part.get("data")) is not dict
        ):
            self._issue(CaptureIssue.MISSING)
            return False
        data = part["data"]
        if (
            not data
            or data.keys() == {"__metadata__"}
            or any(not _valid_name(name) for name in data)
        ):
            self._issue(CaptureIssue.MISSING)
            return False
        interrupted = "__interrupt__" in data
        if interrupted and not status.interrupted:
            status.interrupted = True
            self._issue(CaptureIssue.MISSING)
            self._record("graph_interrupted", "graph")
        metadata = data.get("__metadata__", {})
        if (
            type(metadata) is not dict
            or any(type(key) is not str for key in metadata)
            or type(metadata.get("cached", False)) is not bool
        ):
            self._issue(CaptureIssue.MISSING)
            return False
        for name in data:
            if name not in ("__interrupt__", "__metadata__"):
                self._record("node_update", name, cached=metadata.get("cached", False))
        return not interrupted

    def stream(
        self, graph: Any, input: Any, config: Any = None, **kwargs: Any
    ) -> Generator[Any, None, None]:
        """Pass through synchronous update envelopes until exhaustion or close."""
        options = _options(kwargs)
        status = _StreamStatus()
        with self._observe("graph", "graph"):
            source = graph.stream(input, config=config, **options)
            try:
                for part in source:
                    status.complete &= self._update(part, status)
                    yield part
            except GeneratorExit:
                source.close()
                raise
            except BaseException:
                with suppress(Exception):
                    source.close()
                raise
        if status.complete:
            self._record("graph_completed", "graph")

    async def astream(
        self, graph: Any, input: Any, config: Any = None, **kwargs: Any
    ) -> AsyncGenerator[Any, None]:
        """Pass through asynchronous update envelopes until exhaustion or close."""
        options = _options(kwargs)
        status = _StreamStatus()
        with self._observe("graph", "graph"):
            source = graph.astream(input, config=config, **options)
            try:
                async for part in source:
                    status.complete &= self._update(part, status)
                    yield part
            except GeneratorExit:
                await source.aclose()
                raise
            except BaseException:
                with suppress(Exception):
                    await source.aclose()
                raise
        if status.complete:
            self._record("graph_completed", "graph")
