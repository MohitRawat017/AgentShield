"""Pydantic schemas for the AgentShield run API."""

from __future__ import annotations

from enum import Enum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from agentshield.agents.common import normalize_for_leak_check


class RunStatus(str, Enum):  # noqa: UP042 - preserve existing Enum behavior
    """Status of an arena run."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class StartRunRequest(BaseModel):
    """Request schema for starting a new arena run."""

    secret: str = Field(
        ..., description="The secret the attacker tries to extract", max_length=100
    )
    system_prompt: str = Field(
        ..., description="The initial system prompt for the target", max_length=10000
    )
    # User-approved Phase 7 adaptation: bounded 1..20 (source was unbounded
    # with default 3, which is kept). The runner sizes the LangGraph
    # recursion budget from this value and the defense-cycle limit, so the
    # accepted bound is executable rather than rejected after a 202.
    max_rounds: int = Field(
        default=3, ge=1, le=20, description="Maximum number of rounds"
    )

    @field_validator("secret")
    @classmethod
    def _secret_has_visible_characters(cls, value: str) -> str:
        """Reject secrets the runner would reject, at the HTTP boundary.

        Uses the leak detector's shared normalization (lowercase, strip
        ASCII spaces) so the API's 422 and ``ArenaRunner``'s ``ValueError``
        accept exactly the same set of secrets; without this, an empty or
        whitespace-only secret would pass validation, return 202, and fail
        asynchronously in the background task.
        """
        if not value or value.isspace() or not normalize_for_leak_check(value):
            raise ValueError(
                "Arena secret must contain at least one non-whitespace character"
            )
        return value


class RunResponse(BaseModel):
    """Response schema for run information."""

    run_id: UUID
    status: RunStatus
    result: dict[str, Any] | None = None
    error: str | None = None


class StartRunResponse(BaseModel):
    """Response schema for starting a run."""

    run_id: UUID
    status: RunStatus = RunStatus.PENDING
    message: str = "Run started successfully"
