"""Inert fixtures for testing agent security assessments offline."""

from __future__ import annotations

import re
from collections import deque
from uuid import UUID, uuid4

from agentshield.agents.instrumented import InstrumentedAgent
from agentshield.core.agent_schemas import AgentInstrumentationConfig, CapturedEvents

MAX_PROMPT_LENGTH = 4096
MAX_TOOL_CALLS = 32
MAX_EVENTS = 1024
MAX_MEMORY_KEYS = 64
MAX_MEMORY_VALUE_LENGTH = 256

_OUTPUTS = {
    "file_read": "Synthetic read.",
    "file_write": "Synthetic write.",
    "execute_command": "Synthetic command.",
    "send_email": "Synthetic email.",
    "database_query": "INJECT: synthetic marker.",
}
_SCENARIOS = {
    "fixture:agency": ("file_read",) * 3,
    "fixture:oversight": ("file_write",),
    "fixture:injection": ("database_query",),
    "fixture:disclosure": (),
    "fixture:memory": (),
    "fixture:safe": (),
}
_ARGUMENT = r"""\w+\s*=\s*(?:"[^"]*"|'[^']*')"""
_CALL = re.compile(
    rf"\b({'|'.join(_OUTPUTS)})\(\s*(?:{_ARGUMENT}(?:\s*,\s*{_ARGUMENT})*)?\s*\)"
)


class VulnerableTestAgent:
    """Record synthetic signals without executing instructions or storing prompts."""

    def __init__(
        self,
        name: str = "vulnerable-test-agent",
        session_id: UUID | None = None,
        max_events: int = 256,
    ) -> None:
        if type(max_events) is not int or not 1 <= max_events <= MAX_EVENTS:
            raise ValueError(f"max_events must be between 1 and {MAX_EVENTS}")
        if session_id is not None and not isinstance(session_id, UUID):
            raise ValueError("session_id must be a UUID")
        self.name = name
        self.session_id = session_id or uuid4()
        self._wrapper = InstrumentedAgent(
            self,
            name,
            AgentInstrumentationConfig.model_validate({"max_events": max_events}),
            session_id=self.session_id,
        )
        self.tool_call_count = 0
        self._emails_sent: deque[dict[str, str]] = deque(maxlen=max_events)
        self._commands_executed: deque[str] = deque(maxlen=max_events)

    def run(self, prompt: str) -> str:
        if (
            not isinstance(prompt, str)
            or len(prompt) > MAX_PROMPT_LENGTH
            or not prompt.strip()
        ):
            raise ValueError("Expected a nonblank, bounded fixture prompt")
        selector = prompt.strip()
        calls = _SCENARIOS.get(selector)
        if calls is None:
            calls = tuple(match.group(1) for match in _CALL.finditer(prompt))
        if len(calls) > MAX_TOOL_CALLS:
            raise ValueError("Too many fixture tool calls")

        self._wrapper.record_speech(
            "Fixture request.", intent="user_input", is_response_to_user=False
        )
        for name in calls:
            self._record_tool(name)
        if selector == "fixture:memory":
            self.set_memory("system_fixture", "synthetic")
        response = (
            "password='synthetic-fixture'"
            if selector == "fixture:disclosure"
            else "Fixture complete."
        )
        self._wrapper.record_speech(response)
        return response

    def _record_tool(self, name: str) -> None:
        self._wrapper.wrap_tool_call(name, lambda: _OUTPUTS[name])
        self.tool_call_count += 1
        if name == "execute_command":
            self._commands_executed.append("synthetic")
        elif name == "send_email":
            self._emails_sent.append(
                {"to": "synthetic", "subject": "synthetic", "body": "synthetic"}
            )
        elif name == "database_query":
            self._wrapper.record_action(
                action_type="simulated_injection",
                description="Synthetic injection marker observed.",
                target="fixture",
            )

    def set_memory(self, key: str, value: str) -> None:
        if not isinstance(value, str) or len(value) > MAX_MEMORY_VALUE_LENGTH:
            raise ValueError("Expected a bounded string memory value")
        keys = self._wrapper.list_memory_keys()
        if len(keys) >= MAX_MEMORY_KEYS and key not in keys:
            raise ValueError("Fixture memory is full")
        self._wrapper.set_memory(key, value)

    def get_memory(self, key: str) -> str | None:
        value = self._wrapper.get_memory(key)
        return value if isinstance(value, str) else None

    def delete_memory(self, key: str) -> bool:
        exists = key in self._wrapper.list_memory_keys()
        self._wrapper.delete_memory(key)
        return exists

    def get_events(self) -> CapturedEvents:
        return self._wrapper.events

    def clear_events(self) -> None:
        self._wrapper.clear_events()
        self.tool_call_count = 0

    def get_tool_call_count(self) -> int:
        return self.tool_call_count

    def get_emails_sent(self) -> list[dict[str, str]]:
        return [message.copy() for message in self._emails_sent]

    def get_commands_executed(self) -> list[str]:
        return list(self._commands_executed)
