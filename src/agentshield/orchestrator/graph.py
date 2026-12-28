"""LangGraph builders for LLM battles and single-pass agent assessments."""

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
from agentshield.orchestrator.state import AgentArenaState

__all__ = [
    "LANGGRAPH_AVAILABLE",
    "build_agent_arena_graph",
    "build_arena_graph",
    "build_unified_arena_graph",
    "route_entry",
    "route_after_judge",
    "route_after_verify",
]


def route_entry(state: AgentArenaState | ArenaState) -> str:
    """Use LLM mode for plain arena states and honor the agent discriminator."""
    if isinstance(state, AgentArenaState) and state.is_agent_mode():
        return "instrument"
    return "attack"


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


def _add_llm_flow(graph: StateGraph) -> None:
    from agentshield.orchestrator.nodes import (
        attack_node,
        defend_node,
        done_node,
        judge_node,
        next_round_node,
        verify_node,
    )

    graph.add_node("attack", attack_node)
    graph.add_node("judge", judge_node)
    graph.add_node("defend", defend_node)
    graph.add_node("verify", verify_node)
    graph.add_node("next_round", next_round_node)
    graph.add_node("done", done_node)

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


def _add_agent_flow(graph: StateGraph) -> None:
    from agentshield.orchestrator.agent_nodes import (
        agent_attack_node,
        agent_done_node,
        agent_judge_node,
        instrument_node,
    )

    graph.add_node("instrument", instrument_node)
    graph.add_node("agent_attack", agent_attack_node)
    graph.add_node("agent_judge", agent_judge_node)
    graph.add_node("agent_done", agent_done_node)
    graph.add_edge("instrument", "agent_attack")
    graph.add_edge("agent_attack", "agent_judge")
    graph.add_edge("agent_judge", "agent_done")
    graph.add_edge("agent_done", END)


def build_arena_graph() -> Any:
    """Compile the LLM-mode arena graph."""
    _check_langgraph()
    graph = StateGraph(ArenaState)
    _add_llm_flow(graph)
    graph.set_entry_point("attack")
    return graph.compile()


def build_agent_arena_graph() -> Any:
    """Replay captured agent events once and assess them without live tools."""
    _check_langgraph()
    graph = StateGraph(AgentArenaState)
    _add_agent_flow(graph)
    graph.set_entry_point("instrument")
    return graph.compile()


def build_unified_arena_graph() -> Any:
    """Compile both paths with a mode-aware entry point."""
    _check_langgraph()
    graph = StateGraph(AgentArenaState)
    _add_llm_flow(graph)
    _add_agent_flow(graph)
    graph.set_conditional_entry_point(
        route_entry, {"attack": "attack", "instrument": "instrument"}
    )
    return graph.compile()
