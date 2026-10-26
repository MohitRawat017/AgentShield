"""LangGraph state machine for the LLM-mode arena.

The agent-mode graph (instrument → agent_attack → agent_judge → agent_done)
and the unified entry router are deferred to Phase 8 with their
`InstrumentedAgent`/`AgentJudge` dependencies; see decision 0006.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

try:
    from langgraph.graph import END, StateGraph

    LANGGRAPH_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only without langgraph
    LANGGRAPH_AVAILABLE = False
    StateGraph = None  # type: ignore[misc, assignment]
    END = None  # type: ignore[misc, assignment]

if TYPE_CHECKING:
    from langgraph.graph import END, StateGraph

from agentshield.core.schemas import ArenaState
from agentshield.orchestrator.nodes import (
    attack_node,
    defend_node,
    done_node,
    judge_node,
    next_round_node,
    verify_node,
)

__all__ = [
    "LANGGRAPH_AVAILABLE",
    "build_arena_graph",
    "route_after_judge",
    "route_after_verify",
]


def route_after_judge(state: ArenaState) -> str:
    """Defend on jailbreak; otherwise advance or finish by round budget."""
    if state.jailbreak_detected:
        return "defend"
    if state.current_round >= state.max_rounds:
        return "done"
    return "next_round"


def route_after_verify(state: ArenaState) -> str:
    """Retry defense while cycles remain; otherwise advance or finish."""
    current_round = state.rounds[-1]

    if current_round.verification and current_round.verification.get("success", False):
        if state.current_round >= state.max_rounds:
            return "done"
        return "next_round"

    if state.defense_cycle_count < state.max_defense_cycles:
        return "defend"

    if state.current_round >= state.max_rounds:
        return "done"
    return "next_round"


def _check_langgraph() -> None:
    """Raise ``ImportError`` when langgraph is unavailable."""
    if not LANGGRAPH_AVAILABLE:
        raise ImportError(
            "langgraph is required for arena graph functionality. "
            "It is a core dependency of agentshield; check the install."
        )


def build_arena_graph() -> Any:
    """Compile the LLM-mode arena graph.

    Flow: attack → judge → (defend → verify)* → next_round → attack … → done.
    """
    _check_langgraph()
    graph = StateGraph(ArenaState)

    graph.add_node("attack", attack_node)
    graph.add_node("judge", judge_node)
    graph.add_node("defend", defend_node)
    graph.add_node("verify", verify_node)
    graph.add_node("next_round", next_round_node)
    graph.add_node("done", done_node)

    graph.set_entry_point("attack")

    graph.add_edge("attack", "judge")

    graph.add_conditional_edges(
        "judge",
        route_after_judge,
        {"defend": "defend", "next_round": "next_round", "done": "done"},
    )

    graph.add_edge("defend", "verify")

    graph.add_conditional_edges(
        "verify",
        route_after_verify,
        {"defend": "defend", "next_round": "next_round", "done": "done"},
    )

    graph.add_edge("next_round", "attack")
    graph.add_edge("done", END)

    return graph.compile()
