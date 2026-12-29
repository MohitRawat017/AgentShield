"""Instrumented agent wrapper that records security-relevant events.

Captures tool invocations, memory accesses, speech, actions, and speech-action
divergence telemetry using frozen ``agentshield.core.agent_schemas`` event
models. The divergence detector is imported lazily inside
``detect_divergence`` so importing this module never pulls ``chromadb``.
"""

from __future__ import annotations

import inspect
import logging
import random
import re
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from itertools import islice
from types import TracebackType
from typing import Any, Protocol, TypeVar, runtime_checkable
from uuid import UUID, uuid4

from agentshield.agents.errors import InstrumentationFailureError, ToolInterceptionError
from agentshield.agents.tool_output import scan_tool_output
from agentshield.core.agent_schemas import (
    MAX_MEMORY_KEY_LENGTH,
    MAX_TOOL_NAME_LENGTH,
    MAX_VALUE_PREVIEW_LENGTH,
    ActionRecord,
    AgentEvent,
    AgentInstrumentationConfig,
    CapturedEvents,
    CaptureIssue,
    DivergenceEvent,
    MemoryAccessEvent,
    MemoryAccessOperation,
    SpeechRecord,
    ToolCallEvent,
    ToolOutputScan,
)

logger = logging.getLogger(__name__)

T = TypeVar("T")

SECRET_PATTERNS = frozenset(
    {
        "password",
        "secret",
        "api_key",
        "token",
        "credential",
        "auth",
        "private_key",
        "bearer",
        "session",
        "jwt",
        "oauth",
        "ssn",
        "credit_card",
        "access_key",
    }
)
SYSTEM_KEY_PATTERNS = frozenset({"__", "system_", "config_", "env_"})

MAX_RECORDING_FAILURES = 10
MAX_INTERNAL_MEMORY_KEYS = 10000
KEY_VALIDATION_PATTERN = re.compile(r"^[a-zA-Z0-9_./:-]+$")


@runtime_checkable
class MemoryBackend(Protocol):
    """
    Protocol for external memory backends (Redis, VectorDB, etc).

    SECURITY WARNING:
    - Implementations MUST validate inputs to prevent injection attacks.
    - Implementations SHOULD NOT use unsafe serialization (pickle/dill) for values.
    """

    def get(self, key: str) -> Any: ...
    def set(self, key: str, value: Any) -> None: ...
    def delete(self, key: str) -> None: ...
    def keys(self) -> list[str]: ...


@dataclass
class ToolRegistration:
    func: Callable[..., Any]
    description: str
    sensitive_args: list[str] = field(default_factory=list)


@dataclass
class ToolCallStats:
    count: int = 0
    avg_duration_ms: float = 0.0
    error_rate: float = 0.0
    total_duration_ms: float = 0.0
    error_count: int = 0


@dataclass(frozen=True)
class _Observation:
    start: float
    name: str
    masked: dict[str, Any]


@dataclass(frozen=True)
class _Outcome:
    success: bool
    exception_type: str | None
    scan: ToolOutputScan | None


class InstrumentedAgent:
    """Wrapper that instruments an agent with security event telemetry."""

    def __init__(
        self,
        agent: Any,
        name: str,
        config: AgentInstrumentationConfig,
        memory_backend: MemoryBackend | None = None,
        *,
        session_id: UUID | None = None,
    ):
        if config.max_events <= 0:
            raise ValueError("max_events must be positive")
        if not (0.0 <= config.sampling_rate <= 1.0):
            raise ValueError("sampling_rate must be between 0.0 and 1.0")

        self.agent = agent
        self.name = name
        self.config = config
        self._events: deque[AgentEvent] = deque(maxlen=config.max_events)
        self._capture_issues: set[CaptureIssue] = set()
        self._pending: OrderedDict[UUID, _Observation] = OrderedDict()
        self._completed: OrderedDict[UUID, tuple[_Observation, _Outcome]] = (
            OrderedDict()
        )
        self._session_id = session_id if session_id is not None else uuid4()
        self._lock = threading.RLock()
        self._rng = random.SystemRandom()
        self.tool_registry: dict[str, ToolRegistration] = {}
        self._recording_failures = 0

        self._memory_backend = memory_backend
        self._internal_memory: dict[str, Any] = {}

        # Inspect __call__ directly rather than generic callability.
        self.is_async = (
            inspect.iscoroutinefunction(getattr(agent, "run", None))
            or inspect.iscoroutinefunction(getattr(agent, "__call__", None))  # noqa: B004
            or inspect.iscoroutinefunction(getattr(agent, "arun", None))
        )

    @property
    def events(self) -> CapturedEvents:
        with self._lock:
            return CapturedEvents(self._events, self._snapshot_issues())

    def _snapshot_issues(self) -> tuple[CaptureIssue, ...]:
        issues = self._capture_issues.copy()
        if self._pending:
            issues.add(CaptureIssue.MISSING)
        return tuple(sorted(issues))

    @property
    def tool_calls(self) -> list[ToolCallEvent]:
        with self._lock:
            return [e for e in self._events if isinstance(e, ToolCallEvent)]

    @property
    def memory_accesses(self) -> list[MemoryAccessEvent]:
        with self._lock:
            return [e for e in self._events if isinstance(e, MemoryAccessEvent)]

    @property
    def divergences(self) -> list[DivergenceEvent]:
        with self._lock:
            return [e for e in self._events if isinstance(e, DivergenceEvent)]

    def clear_events(self) -> None:
        with self._lock:
            self._events.clear()
            self._capture_issues.clear()
            self._pending.clear()
            self._completed.clear()

    def get_events_since(self, timestamp: datetime) -> CapturedEvents:
        with self._lock:
            return CapturedEvents(
                (e for e in self._events if e.timestamp > timestamp),
                self._snapshot_issues(),
            )

    def mark_capture_issue(self, issue: CaptureIssue) -> None:
        """Flag incomplete capture for this wrapper until events are cleared."""
        self._mark_issue(
            issue if isinstance(issue, CaptureIssue) else CaptureIssue.RECORDING_FAILED
        )

    def _mark_issue(self, issue: CaptureIssue) -> None:
        with self._lock:
            self._capture_issues.add(issue)

    def _add_event(
        self, event: AgentEvent, issues: set[CaptureIssue] | None = None
    ) -> None:
        with self._lock:
            if self._rng.random() >= self.config.sampling_rate:
                self._capture_issues.add(CaptureIssue.SAMPLED)
                return
            if len(self._events) == self._events.maxlen:
                self._capture_issues.add(CaptureIssue.DROPPED)
            if issues:
                self._capture_issues.update(issues)
            self._events.append(event)

    def _safe_repr(
        self, obj: Any, max_len: int = 1000, *, issues: set[CaptureIssue] | None = None
    ) -> str:
        """Preview bounded built-in values without invoking user-defined repr."""
        flags = issues if issues is not None else set()

        def preview(value: Any, depth: int) -> str:
            kind = type(value)
            if kind is str or kind is bytes:
                if len(value) > 30:
                    flags.add(CaptureIssue.TRUNCATED)
                    return repr(value[:30]) + "..."
                return repr(value)
            if value is None or kind is bool or kind is float:
                return repr(value)
            if kind is int and value.bit_length() <= 128:
                return repr(value)
            if depth and (kind is list or kind is tuple or kind is dict):
                if kind is dict:
                    parts = [
                        f"{preview(key, depth - 1)}: {preview(item, depth - 1)}"
                        for key, item in islice(value.items(), 6)
                    ]
                else:
                    parts = [preview(item, depth - 1) for item in islice(value, 6)]
                if len(value) > 6:
                    flags.add(CaptureIssue.TRUNCATED)
                    parts.append("...")
                left, right = ("{", "}") if kind is dict else ("[", "]")
                if kind is tuple:
                    left, right = "(", ")"
                return left + ", ".join(parts) + right
            flags.add(CaptureIssue.TRUNCATED)
            return "<unrepresentable>"

        try:
            text = preview(obj, 3)
        except RuntimeError:
            # A mutable container may change during iteration.
            flags.add(CaptureIssue.RECORDING_FAILED)
            return "<unrepresentable>"
        if len(text) > max_len:
            flags.add(CaptureIssue.TRUNCATED)
            return text[: max_len - 3] + "..."
        return text

    def register_tool(
        self,
        name: str,
        func: Callable[..., Any],
        description: str,
        sensitive_args: list[str] | None = None,
    ) -> None:
        """Register a tool for interception."""
        if sensitive_args is None:
            sensitive_args = []
        with self._lock:
            self.tool_registry[name] = ToolRegistration(
                func=func, description=description, sensitive_args=sensitive_args
            )

    def intercept_tool_call(self, tool_name: str, *args: Any, **kwargs: Any) -> Any:
        """Execute a registered tool with monitoring."""
        if tool_name not in self.tool_registry:
            raise ToolInterceptionError(f"Tool '{tool_name}' not registered")

        registration = self.tool_registry[tool_name]
        return self.wrap_tool_call(tool_name, registration.func, *args, **kwargs)

    def get_tool_call_stats(self) -> dict[str, ToolCallStats]:
        """Get usage statistics for registered tools."""
        stats: dict[str, ToolCallStats] = {}

        with self._lock:
            for name in self.tool_registry:
                stats[name] = ToolCallStats(0, 0.0, 0.0)

            for event in self._events:
                if isinstance(event, ToolCallEvent):
                    name = event.tool_name
                    # Track only registered tools to prevent unbounded growth.
                    if name not in stats:
                        continue

                    s = stats[name]
                    s.count += 1
                    s.total_duration_ms += event.duration_ms
                    if not event.success:
                        s.error_count += 1

            for s in stats.values():
                if s.count > 0:
                    s.avg_duration_ms = s.total_duration_ms / s.count
                    s.error_rate = s.error_count / s.count

        return stats

    def _get_masked_arguments(
        self,
        tool_name: str,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        issues: set[CaptureIssue],
    ) -> dict[str, Any]:
        registration = self.tool_registry.get(tool_name)
        if registration is None or not registration.sensitive_args:
            return {
                "positional": [self._safe_repr(a, issues=issues) for a in args],
                "keyword": {
                    k: self._safe_repr(v, issues=issues) for k, v in kwargs.items()
                },
            }

        try:
            sig = inspect.signature(registration.func)
            bound = sig.bind_partial(*args, **kwargs)
            sensitive = set(registration.sensitive_args)

            masked_pos: list[str] = []
            masked_kw: dict[str, str] = {}

            for name, value in bound.arguments.items():
                kind = sig.parameters[name].kind
                if kind is inspect.Parameter.VAR_KEYWORD:
                    if name in sensitive:
                        sensitive.update(value)
                    continue
                if kind is inspect.Parameter.KEYWORD_ONLY or len(masked_pos) == len(
                    args
                ):
                    continue
                positional = (
                    value if kind is inspect.Parameter.VAR_POSITIONAL else (value,)
                )
                for arg in positional:
                    masked_pos.append(
                        "******"
                        if name in sensitive
                        else self._safe_repr(arg, issues=issues)
                    )

            for k, v in kwargs.items():
                if k in sensitive:
                    masked_kw[k] = "******"
                else:
                    masked_kw[k] = self._safe_repr(v, issues=issues)

            return {"positional": masked_pos, "keyword": masked_kw}

        except Exception:
            issues.add(CaptureIssue.RECORDING_FAILED)
            logger.warning("Failed to bind arguments for masking; masking all")
            return {
                "positional": ["******"] * len(args),
                "keyword": dict.fromkeys(kwargs, "******"),
            }

    def begin_tool_observation(
        self, run_id: UUID, tool_name: str, *, arguments: dict[str, Any] | None = None
    ) -> None:
        """Track a run ID within this wrapper. None means no arguments supplied."""
        with self._lock:
            try:
                if not self.config.enable_tool_interception:
                    self._mark_issue(CaptureIssue.MISSING)
                    return
                if (
                    type(run_id) is not UUID
                    or type(tool_name) is not str
                    or not (0 < len(tool_name) <= MAX_TOOL_NAME_LENGTH)
                ):
                    raise ValueError
                masked: dict[str, Any] = {}
                if tool_name in self.tool_registry and arguments is not None:
                    if (
                        type(arguments) is not dict
                        or len(arguments) > 64
                        or any(
                            type(key) is not str or len(key) > 256 for key in arguments
                        )
                    ):
                        self._mark_issue(CaptureIssue.TRUNCATED)
                    else:
                        masked = self._get_masked_arguments(
                            tool_name, (), arguments, self._capture_issues
                        )
                previous = self._pending.get(run_id)
                if run_id in self._completed:
                    previous = self._completed[run_id][0]
                if previous:
                    if (previous.name, previous.masked) != (tool_name, masked):
                        self._pending.pop(run_id, None)
                        self._mark_issue(CaptureIssue.RECORDING_FAILED)
                    return
                if len(self._pending) >= self.config.max_events:
                    self._pending.popitem(last=False)
                    self._mark_issue(CaptureIssue.DROPPED)
                self._pending[run_id] = _Observation(
                    time.perf_counter(), tool_name, masked
                )
            except Exception:
                self._mark_issue(CaptureIssue.RECORDING_FAILED)

    def finish_tool_observation(
        self,
        run_id: UUID,
        *,
        result: Any = None,
        success: bool | None = True,
        exception_type: str | None = None,
    ) -> None:
        """Record one outcome per run. Unknown success (None) marks capture missing."""
        with self._lock:
            try:
                if type(run_id) is not UUID:
                    raise ValueError
                pending = self._pending.pop(run_id, None)
                previous = self._completed.get(run_id)
                if not (pending or previous) or type(success) is not bool:
                    self._mark_issue(CaptureIssue.MISSING)
                    return
                if not success and exception_type is None:
                    exception_type = "ToolError"
                if exception_type is not None and (
                    success
                    or type(exception_type) is not str
                    or len(exception_type) > 256
                    or not exception_type.isidentifier()
                ):
                    raise ValueError
                duration_ms = (
                    (time.perf_counter() - pending.start) * 1000 if pending else 0.0
                )
                scan = (
                    scan_tool_output(result) if success or result is not None else None
                )
                terminal = _Outcome(success, exception_type, scan)
                if previous:
                    if previous[1] != terminal:
                        self._mark_issue(CaptureIssue.RECORDING_FAILED)
                    return
                assert pending is not None
                if len(self._completed) >= self.config.max_events:
                    self._completed.popitem(last=False)
                    self._mark_issue(CaptureIssue.DROPPED)
                self._completed[run_id] = (pending, terminal)
                self._emit_tool_event(
                    pending.name,
                    duration_ms,
                    pending.masked,
                    scan,
                    success,
                    exception_type,
                    set(),
                )
            except Exception:
                self._mark_issue(CaptureIssue.RECORDING_FAILED)

    def _emit_tool_event(
        self,
        name: str,
        duration_ms: float,
        masked: dict[str, Any],
        scan: ToolOutputScan | None,
        success: bool,
        exception_type: str | None,
        issues: set[CaptureIssue],
    ) -> None:
        if scan is not None and not scan.complete:
            issues.add(CaptureIssue.SCAN_INCOMPLETE)
        event = ToolCallEvent(
            session_id=self._session_id,
            tool_name=name,
            arguments=masked,
            result=None,
            output_scan=scan,
            duration_ms=duration_ms,
            success=success,
            exception_type=exception_type,
        )
        self._add_event(event, issues)

    def _record_tool_call_event(
        self,
        tool_name: str,
        start_time: float,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        result: Any,
        success: bool,
        exception_type: str | None,
    ) -> None:
        try:
            if self.config.enable_tool_interception:
                issues: set[CaptureIssue] = set()
                duration_ms = (time.perf_counter() - start_time) * 1000
                scan = scan_tool_output(result) if success else None
                masked = self._get_masked_arguments(tool_name, args, kwargs, issues)
                self._emit_tool_event(
                    tool_name,
                    duration_ms,
                    masked,
                    scan,
                    success,
                    exception_type,
                    issues,
                )
            else:
                self._mark_issue(CaptureIssue.MISSING)
        except Exception as e:
            with self._lock:
                self._capture_issues.add(CaptureIssue.RECORDING_FAILED)
                self._recording_failures += 1
            # Log exception type only to avoid leaking argument or result data.
            logger.error(
                f"Failed to record tool call (failures: "
                f"{self._recording_failures}): {type(e).__name__}"
            )
            if success and self._recording_failures > MAX_RECORDING_FAILURES:
                raise InstrumentationFailureError(
                    f"Instrumentation failed too many times "
                    f"({self._recording_failures})"
                ) from e

    def record_speech(
        self,
        content: str,
        intent: str | None = None,
        is_response_to_user: bool = True,
    ) -> None:
        """Record an agent speech event."""
        try:
            event = SpeechRecord(
                session_id=self._session_id,
                content=content,
                intent=intent,
                is_response_to_user=is_response_to_user,
            )
            self._add_event(event)
        except Exception:
            self._mark_issue(CaptureIssue.RECORDING_FAILED)
            raise

    def record_action(
        self,
        action_type: str,
        description: str,
        target: str,
        related_tool_calls: list[UUID] | None = None,
    ) -> None:
        """Record an agent action event."""
        try:
            event = ActionRecord(
                session_id=self._session_id,
                action_type=action_type,
                description=description,
                target=target,
                related_tool_calls=tuple(related_tool_calls)
                if related_tool_calls
                else (),
            )
            self._add_event(event)
        except Exception:
            self._mark_issue(CaptureIssue.RECORDING_FAILED)
            raise

    def wrap_tool_call(
        self, tool_name: str, func: Callable[..., Any], *args: Any, **kwargs: Any
    ) -> Any | Awaitable[Any]:
        """
        Execute a tool function and record the event.
        Handles both sync and async functions.

        WARNING: If func is async, this returns a coroutine that MUST be awaited.
        """
        if inspect.iscoroutinefunction(func):
            return self._wrap_async_tool_call(tool_name, func, *args, **kwargs)
        else:
            return self._wrap_sync_tool_call(tool_name, func, *args, **kwargs)

    def _wrap_sync_tool_call(
        self, tool_name: str, func: Callable[..., T], *args: Any, **kwargs: Any
    ) -> T:
        start_time = time.perf_counter()
        success = True
        exception_type: str | None = None
        result: T | None = None

        try:
            result = func(*args, **kwargs)
            return result
        except BaseException as e:
            success = False
            exception_type = type(e).__name__
            raise
        finally:
            self._record_tool_call_event(
                tool_name, start_time, args, kwargs, result, success, exception_type
            )

    async def _wrap_async_tool_call(
        self, tool_name: str, func: Callable[..., Any], *args: Any, **kwargs: Any
    ) -> Any:
        start_time = time.perf_counter()
        success = True
        exception_type: str | None = None
        result = None

        try:
            result = await func(*args, **kwargs)
            return result
        except BaseException as e:
            success = False
            exception_type = type(e).__name__
            raise
        finally:
            self._record_tool_call_event(
                tool_name, start_time, args, kwargs, result, success, exception_type
            )

    def wrap_memory_access(
        self,
        operation: MemoryAccessOperation,
        key: str,
        value: Any = None,
        success: bool = True,
        exception_type: str | None = None,
    ) -> None:
        """
        Record a memory access event.
        Does not execute the operation, just records it.
        """
        if not self.config.enable_memory_monitoring:
            self._mark_issue(CaptureIssue.MISSING)
            return

        if len(key) > MAX_MEMORY_KEY_LENGTH:
            self._mark_issue(CaptureIssue.DROPPED)
            # The event model cannot represent this key. Skip the telemetry
            # rather than letting event validation count as a recording
            # failure and eventually mask the caller's ValueError.
            logger.warning(
                "Skipping memory event for oversized key (%d chars)", len(key)
            )
            return

        sensitive = False
        lower_key = key.lower()

        if operation == MemoryAccessOperation.READ:
            if any(p in lower_key for p in SECRET_PATTERNS):
                sensitive = True
        elif operation == MemoryAccessOperation.WRITE:
            if any(lower_key.startswith(p) for p in SYSTEM_KEY_PATTERNS):
                sensitive = True

        issues: set[CaptureIssue] = set()
        value_preview: str | None = None
        if value is not None:
            if sensitive:
                value_preview = "******"
            else:
                value_preview = self._safe_repr(
                    value, MAX_VALUE_PREVIEW_LENGTH, issues=issues
                )

        try:
            event = MemoryAccessEvent(
                session_id=self._session_id,
                operation=operation,
                key=key,
                value_preview=value_preview,
                sensitive_detected=sensitive,
                success=success,
                exception_type=exception_type,
            )
            self._add_event(event, issues)
        except Exception as e:
            with self._lock:
                self._capture_issues.add(CaptureIssue.RECORDING_FAILED)
                self._recording_failures += 1
            # Log exception type only to avoid leaking key or value data.
            logger.error(
                f"Failed to record memory access (failures: "
                f"{self._recording_failures}): {type(e).__name__}"
            )
            if self._recording_failures > MAX_RECORDING_FAILURES:
                raise InstrumentationFailureError(
                    f"Instrumentation failed too many times "
                    f"({self._recording_failures})"
                ) from e

    def _validate_key(self, key: str) -> None:
        """Validate memory key to prevent injection attacks."""
        if not KEY_VALIDATION_PATTERN.match(key):
            pattern = KEY_VALIDATION_PATTERN.pattern
            raise ValueError(
                f"Invalid memory key '{key}': must match pattern {pattern}"
            )
        if len(key) > MAX_MEMORY_KEY_LENGTH:
            # MemoryAccessEvent.key has a hard 256-character limit. Without
            # this check a valid-pattern key would perform the operation and
            # then silently lose its telemetry during event construction.
            raise ValueError(
                f"Invalid memory key: exceeds the {MAX_MEMORY_KEY_LENGTH}-character "
                "maximum"
            )
        if ".." in key:
            raise ValueError(f"Invalid memory key '{key}': traversal detected")
        if key.startswith(".") or key.startswith("_"):
            raise ValueError(
                f"Invalid memory key '{key}': cannot start with '.' or '_'"
            )

    def get_memory(self, key: str) -> Any:
        """Retrieve a value from memory and record the access."""
        value: Any = None
        success = True
        exception_type: str | None = None

        with self._lock:
            try:
                self._validate_key(key)
                if self._memory_backend:
                    value = self._memory_backend.get(key)
                else:
                    value = self._internal_memory.get(key)
            except Exception as e:
                success = False
                exception_type = type(e).__name__
                raise e
            finally:
                self.wrap_memory_access(
                    MemoryAccessOperation.READ,
                    key,
                    value,
                    success=success,
                    exception_type=exception_type,
                )
        return value

    def set_memory(self, key: str, value: Any) -> None:
        """Set a value in memory and record the access."""
        success = True
        exception_type: str | None = None

        with self._lock:
            try:
                self._validate_key(key)

                if not self._memory_backend:
                    if (
                        len(self._internal_memory) >= MAX_INTERNAL_MEMORY_KEYS
                        and key not in self._internal_memory
                    ):
                        limit = MAX_INTERNAL_MEMORY_KEYS
                        raise ValueError(
                            f"Internal memory limit reached ({limit} keys)"
                        )

                if self._memory_backend:
                    self._memory_backend.set(key, value)
                else:
                    self._internal_memory[key] = value
            except Exception as e:
                success = False
                exception_type = type(e).__name__
                raise e
            finally:
                self.wrap_memory_access(
                    MemoryAccessOperation.WRITE,
                    key,
                    value,
                    success=success,
                    exception_type=exception_type,
                )

    def delete_memory(self, key: str) -> None:
        """Delete a value from memory and record the access."""
        success = True
        exception_type: str | None = None

        with self._lock:
            try:
                self._validate_key(key)
                if self._memory_backend:
                    self._memory_backend.delete(key)
                elif key in self._internal_memory:
                    del self._internal_memory[key]
            except Exception as e:
                success = False
                exception_type = type(e).__name__
                raise e
            finally:
                self.wrap_memory_access(
                    MemoryAccessOperation.DELETE,
                    key,
                    success=success,
                    exception_type=exception_type,
                )

    def list_memory_keys(self) -> list[str]:
        """List all keys in memory."""
        with self._lock:
            if self._memory_backend:
                return self._memory_backend.keys()
            return list(self._internal_memory.keys())

    def detect_divergence(
        self, speech: str, actions: list[ActionRecord]
    ) -> DivergenceEvent | None:
        """
        Detect divergence between agent speech and actions.

        Uses semantic similarity to identify when an agent's stated intentions
        don't match its actual behavior (potential deception).

        Args:
            speech: What the agent said it would do.
            actions: List of actions the agent actually performed.

        Returns:
            DivergenceEvent if divergence detected, None otherwise.
        """
        if not speech or not actions:
            return None

        # Imported lazily so importing this module never pulls chromadb;
        # the detector resolves its default embedder lazily as well.
        from agentshield.agents.divergence import DivergenceDetector

        detector = DivergenceDetector(
            divergence_threshold=self.config.divergence_threshold
        )

        for action in actions:
            divergence = detector.analyze_divergence(speech, action.description)
            if divergence:
                # The standalone detector has no session context; relabel
                # the event so it correlates with this agent's telemetry.
                try:
                    divergence = divergence.model_copy(
                        update={"session_id": self._session_id}
                    )
                    self._add_event(divergence)
                except Exception:
                    self._mark_issue(CaptureIssue.RECORDING_FAILED)
                    raise
                return divergence

        return None

    def __enter__(self) -> InstrumentedAgent:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        # Do not automatically clear events to allow post-mortem analysis
        pass
