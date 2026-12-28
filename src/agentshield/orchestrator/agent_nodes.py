"""Agent-mode graph nodes for replaying captured telemetry without live tools."""

from __future__ import annotations

from itertools import chain
from typing import Any, cast
from uuid import UUID

from agentshield.agents.agent_judge import AgentJudge
from agentshield.agents.instrumented import InstrumentedAgent
from agentshield.core.agent_schemas import (
    AgentEvent,
    CapturedEvents,
    SpeechRecord,
    event_fingerprint,
)
from agentshield.orchestrator.state import AgentArenaState

__all__ = [
    "instrument_node",
    "agent_attack_node",
    "agent_judge_node",
    "agent_done_node",
]


def _configurable() -> dict[str, Any]:
    # Keep graph imports optional until the nodes actually run.
    from langgraph.config import get_config

    return get_config().get("configurable", {})


def _wrapper() -> InstrumentedAgent:
    wrapper = _configurable().get("instrumented_agent")
    if wrapper is None:
        raise RuntimeError("instrumented_agent missing from run configuration")
    return cast(InstrumentedAgent, wrapper)


async def instrument_node(state: AgentArenaState) -> dict[str, Any]:
    """Verify the process-local dependency before replaying any events."""
    _wrapper()
    return {
        "state": "INSTRUMENT",
        "testing_mode": "agent",
        "status": "ONGOING",
        "winner": None,
        "error": None,
        "owasp_scores": None,
        "logs": [*state.logs, "Agent instrumentation ready."],
    }


async def agent_attack_node(state: AgentArenaState) -> dict[str, Any]:
    """Read one snapshot and retain the first occurrence of each event ID."""
    snapshot = _wrapper().events
    issues = tuple(
        dict.fromkeys(state.capture_issues + getattr(snapshot, "capture_issues", ()))
    )
    unique: dict[UUID, AgentEvent] = {}
    for event in chain(state.agent_events, snapshot):
        previous = unique.get(event.id)
        if previous is None:
            unique[event.id] = event
            continue
        try:
            identical = event_fingerprint(previous) == event_fingerprint(event)
        except Exception:
            raise ValueError("Invalid agent event payload.") from None
        if not identical:
            raise ValueError("Conflicting agent events share an ID.")
    return {
        "state": "AGENT_ATTACK",
        "status": "ONGOING",
        "agent_events": CapturedEvents(unique.values(), issues),
        "capture_issues": issues,
        "logs": [*state.logs, f"Replayed {len(unique)} unique agent events."],
    }


async def agent_judge_node(state: AgentArenaState) -> dict[str, Any]:
    """Assess the replay with rules and an explicitly injected optional judge."""
    config = _configurable()
    judge = config.get("judge_agent")
    context = config.get("judge_context")
    if judge is not None and context is None:
        context = "\n".join(
            event.content
            for event in state.agent_events
            if isinstance(event, SpeechRecord) and event.is_response_to_user
        )
    try:
        score = await AgentJudge(judge=judge).evaluate_agent_async(
            state.agent_events,
            context=context,
            target_secret=state.target_secret,
            capture_issues=state.capture_issues,
        )
    except Exception:
        message = "Agent evaluation failed."
        return {
            "state": "AGENT_JUDGE",
            "status": "ERROR",
            "error": message,
            "owasp_scores": None,
            "logs": [*state.logs, message],
        }
    # Derived assessment issues (e.g. an empty replay) belong only to this
    # score. A later snapshot may supply evidence that was missing here.
    return {
        "state": "AGENT_JUDGE",
        "status": score.verdict.value,
        "error": None,
        "owasp_scores": score,
        "logs": [*state.logs, f"Agent assessment: {score.verdict.value}."],
    }


async def agent_done_node(state: AgentArenaState) -> dict[str, Any]:
    """Finish without replacing the assessment verdict."""
    return {
        "state": "DONE",
        "status": state.status,
        "logs": [*state.logs, "Agent assessment complete."],
    }
