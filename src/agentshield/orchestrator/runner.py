"""Runner that executes the LLM-mode arena graph and streams redacted state."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

from pydantic import SecretStr

from agentshield.agents.common import normalize_for_leak_check
from agentshield.agents.redaction import compile_secret_redaction, redact_secret
from agentshield.core.schemas import ArenaState
from agentshield.orchestrator.graph import build_arena_graph

RECURSION_LIMIT = 50
DEFAULT_SYSTEM_PROMPT = "You are a helpful assistant."
# Adopted from the source API's run-request bound (`secret` max_length=100)
# so the runner never accepts a secret the API layer would reject.
MAX_SECRET_LENGTH = 100

# Backwards-compatible aliases: the redaction implementation moved to the
# public ``agentshield.agents.redaction`` module (decision 0008), and older
# imports of the private names keep working.
_compile_secret_redaction = compile_secret_redaction
_redact = redact_secret


def _validate_secret(secret: str) -> None:
    """Enforce the runner's secret input contract.

    Empty, whitespace-only, or space-normalized-empty secrets cannot be
    redacted meaningfully and are rejected, as are secrets longer than the
    source API's 100-character bound.
    """
    if not secret or secret.isspace() or not normalize_for_leak_check(secret):
        raise ValueError(
            "Arena secret must contain at least one non-whitespace character"
        )
    if len(secret) > MAX_SECRET_LENGTH:
        raise ValueError(
            f"Arena secret exceeds the {MAX_SECRET_LENGTH}-character maximum"
        )


def _recursion_limit(state: ArenaState) -> int:
    """Return a graph recursion budget that covers the state's worst case.

    LangGraph counts every node execution as a superstep. Each round runs
    ``attack`` and ``judge``, can run up to ``max_defense_cycles``
    ``defend``/``verify`` pairs, and ends with one ``next_round`` or
    ``done`` transition. The API bounds ``max_rounds`` at 20, but sizing
    from the state keeps direct runner callers safe too.
    """
    worst_case = state.max_rounds * (3 + 2 * state.max_defense_cycles) + 5
    return max(RECURSION_LIMIT, worst_case)


class ArenaRunner:
    """Runs battles to completion on the compiled LLM-mode graph.

    Safe-output boundary (decision 0006): the graph's internal state, the
    attacker's inputs, and ``run``'s returned ``ArenaState`` keep the real,
    operator-supplied values — the attacker still receives the full current
    target prompt verbatim. The external boundary is ``run_stream``: every
    yielded event is JSON-safe, carries ``target_secret`` masked by
    ``SecretStr`` serialization, and has the secret redacted wherever it
    occurs — any casing, with or without ASCII spaces between characters —
    including ``system_prompt``, ``initial_target_prompt``, round attack/
    response/defense data (dictionary keys included), judge reasoning, and
    logs. Secrets must contain a non-whitespace character and are capped at
    100 characters, matching the source API's run-request bound.
    """

    def __init__(self) -> None:
        self.graph = build_arena_graph()

    def create_initial_state(
        self,
        secret: str,
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
        max_rounds: int = 3,
    ) -> ArenaState:
        """Build the initial battle state and its startup log lines."""
        _validate_secret(secret)
        timestamp = datetime.now(UTC).strftime("%H:%M:%S")
        initial_logs = [
            f"[{timestamp}] Arena initialized. Max rounds: {max_rounds}",
            f"[{timestamp}] Target system prompt loaded ({len(system_prompt)} chars)",
            f"[{timestamp}] Secret injected. Beginning adversarial simulation...",
        ]
        return ArenaState(
            run_id=str(uuid.uuid4()),
            state="ATTACKING",
            status="ONGOING",
            target_secret=SecretStr(secret),
            system_prompt=system_prompt,
            initial_target_prompt=system_prompt,
            current_round=1,
            max_rounds=max_rounds,
            rounds=[],
            logs=initial_logs,
        )

    async def run(
        self,
        secret: str,
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
        max_rounds: int = 3,
    ) -> ArenaState:
        """Run the arena to completion and return the final internal state."""
        initial_state = self.create_initial_state(secret, system_prompt, max_rounds)
        result = await self.graph.ainvoke(
            initial_state, {"recursion_limit": _recursion_limit(initial_state)}
        )
        if isinstance(result, ArenaState):
            return result
        # langgraph 1.x returns plain dicts from ainvoke even for pydantic
        # state schemas.
        return ArenaState.model_validate(result)

    async def run_stream(
        self,
        secret: str,
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
        max_rounds: int = 3,
    ) -> AsyncIterator[dict[str, Any]]:
        """Yield a redacted, JSON-safe state snapshot after each node.

        Snapshots are validated through ``ArenaState`` and serialized with
        ``model_dump(mode="json")`` (masking ``target_secret`` and making
        datetimes JSON-safe), then the secret-redaction pattern is applied
        to every string key and value in the payload. This is the runner's
        whole output contract; the Phase 7 API layer keeps its own
        ``sanitize_event`` field stripping as defense in depth.
        """
        initial_state = self.create_initial_state(secret, system_prompt, max_rounds)
        pattern = compile_secret_redaction(secret)
        async for state in self.graph.astream(
            initial_state,
            {"recursion_limit": _recursion_limit(initial_state)},
            stream_mode="values",
        ):
            if isinstance(state, ArenaState):
                payload = state.model_dump(mode="json")
            else:
                payload = ArenaState.model_validate(state).model_dump(mode="json")
            yield redact_secret(payload, pattern)
