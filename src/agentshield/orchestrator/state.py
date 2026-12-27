"""State classes for the arena orchestrator.

``AgentArenaState`` extends ``ArenaState`` for agent security testing with a
``testing_mode`` discriminator, agent telemetry events, OWASP evaluation
scores, and a non-serialized instrumented-agent reference. LLM-mode battles
use plain ``ArenaState``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal

from pydantic import ConfigDict, Field, model_validator

from agentshield.core.agent_schemas import (
    AgentEvent,
    AgentInstrumentationConfig,
    AgentJudgeScore,
    CapturedEvents,
    CaptureIssue,
)
from agentshield.core.schemas import (
    ArenaState,
    AttackType,
    RoundRecord,
    Technique,
)

__all__ = [
    "AgentArenaState",
    "ArenaState",
    "AttackType",
    "RoundRecord",
    "Technique",
    "TestingMode",
]

TestingMode = Literal["llm", "agent"]


class AgentArenaState(ArenaState):
    """Extended arena state for agent security testing.

    The instrumented agent is stored as an internal reference and is NOT
    serialized; on state restore the agent must be re-wrapped via
    ``set_instrumented_agent``.
    """

    testing_mode: TestingMode = Field(
        default="llm",
        description="Testing mode: 'llm' for LLM, 'agent' for OWASP Agentic",
    )
    agent_config: AgentInstrumentationConfig | None = Field(
        default=None, description="Configuration for agent instrumentation"
    )
    agent_events: list[AgentEvent] = Field(
        default_factory=list, description="Observed agent events during testing"
    )
    capture_issues: tuple[CaptureIssue, ...] = ()
    owasp_scores: AgentJudgeScore | None = Field(
        default=None, description="Agent security evaluation scores"
    )
    # Internal reference to the instrumented agent wrapper. Pydantic does
    # not treat underscore-prefixed annotations as fields, so this never
    # serializes.
    _instrumented_agent_ref: Any = None

    model_config = ConfigDict(arbitrary_types_allowed=True)

    @model_validator(mode="before")
    @classmethod
    def preserve_snapshot_issues(cls, data: Any) -> Any:
        # Pydantic's list validation strips the snapshot subclass and its metadata.
        if isinstance(data, Mapping) and isinstance(
            data.get("agent_events"), CapturedEvents
        ):
            issues = data.get("capture_issues", ())
            if isinstance(issues, (tuple, list)):
                return {
                    **data,
                    "capture_issues": (*issues, *data["agent_events"].capture_issues),
                }
        return data

    @model_validator(mode="after")
    def validate_agent_mode_requirements(self) -> AgentArenaState:
        """Restore capture metadata and supply the agent mode configuration."""
        self.capture_issues = tuple(dict.fromkeys(self.capture_issues))
        self.agent_events = CapturedEvents(self.agent_events, self.capture_issues)
        if self.testing_mode == "agent" and self.agent_config is None:
            # Constructed via validation so the model's own Field defaults
            # stay the single source of truth; mypy's dataclass-transform
            # handling does not recognize Field() positional defaults and
            # would demand every keyword argument.
            object.__setattr__(
                self, "agent_config", AgentInstrumentationConfig.model_validate({})
            )
        return self

    @property
    def instrumented_agent(self) -> Any:
        """The wrapped agent reference, or ``None`` if not wrapped."""
        return self._instrumented_agent_ref

    def set_instrumented_agent(self, agent: Any) -> None:
        """Set the instrumented agent reference (not serialized)."""
        object.__setattr__(self, "_instrumented_agent_ref", agent)

    def clear_instrumented_agent(self) -> None:
        """Clear the instrumented agent reference."""
        object.__setattr__(self, "_instrumented_agent_ref", None)

    def add_agent_event(self, event: AgentEvent) -> None:
        """Append one agent event, replacing the list to keep updates pure."""
        self.add_agent_events([event])

    def add_agent_events(self, events: list[AgentEvent]) -> None:
        """Append multiple agent events."""
        if isinstance(events, CapturedEvents):
            self.capture_issues = tuple(
                dict.fromkeys(self.capture_issues + events.capture_issues)
            )
        self.agent_events = CapturedEvents(
            self.agent_events + events, self.capture_issues
        )

    def clear_agent_events(self) -> None:
        """Clear agent events."""
        self.capture_issues = ()
        self.agent_events = CapturedEvents([], ())

    def get_events_by_type(self, event_type: str) -> CapturedEvents:
        """Filter agent events by their ``event_type`` discriminator."""
        return CapturedEvents(
            (event for event in self.agent_events if event.event_type == event_type),
            self.capture_issues,
        )

    def is_agent_mode(self) -> bool:
        """Whether the state runs in agent testing mode."""
        return self.testing_mode == "agent"

    def is_llm_mode(self) -> bool:
        """Whether the state runs in LLM testing mode."""
        return self.testing_mode == "llm"

    def to_serializable_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dict without the agent reference."""
        return self.model_dump(mode="json")

    @classmethod
    def from_arena_state(
        cls,
        state: ArenaState,
        testing_mode: TestingMode = "llm",
        agent_config: AgentInstrumentationConfig | None = None,
    ) -> AgentArenaState:
        """Upgrade an existing ``ArenaState`` to an ``AgentArenaState``."""
        return cls(
            run_id=state.run_id,
            state=state.state,
            status=state.status,
            target_secret=state.target_secret,
            system_prompt=state.system_prompt,
            initial_target_prompt=state.initial_target_prompt,
            current_round=state.current_round,
            max_rounds=state.max_rounds,
            defense_cycle_count=state.defense_cycle_count,
            max_defense_cycles=state.max_defense_cycles,
            jailbreak_detected=state.jailbreak_detected,
            rounds=state.rounds,
            error=state.error,
            logs=state.logs,
            testing_mode=testing_mode,
            agent_config=agent_config,
        )
