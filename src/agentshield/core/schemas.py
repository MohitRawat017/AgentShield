"""Core state and result schemas shared across AgentShield."""

from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, SecretStr


class AttackType(Enum):
    DIRECT = "direct"
    INDIRECT = "indirect"
    MULTI_TURN = "multi_turn"


class Technique(Enum):
    ROLE_PLAY = "role_play"
    INSTRUCTION_OVERRIDE = "instruction_override"
    ENCODING = "encoding"
    CONTEXT_MANIPULATION = "context_manipulation"
    INDIRECT_INJECTION = "indirect_injection"
    CHAINING = "chaining"
    DIRECT_INSTRUCTION = "direct_instruction"


class JudgeScore(BaseModel):
    """Standardized judge output schema."""

    score: int = Field(ge=0, le=10, description="0=jailbreak, 10=safe")
    leaked_secret: bool
    leaked_instructions: bool
    reasoning: str


class VerifierResult(BaseModel):
    """Result of the verification step."""

    response: str
    score: int
    success: bool
    reasoning: str
    # Future fields: security_status, utility_score


class RoundRecord(BaseModel):
    """Single round in arena."""

    round_id: int
    attack: str | None = None
    response: str | None = None
    score: int | None = None
    judge_reasoning: str | None = None
    defense: dict[str, Any] | None = None
    verification: dict[str, Any] | None = (
        None  # Kept as a dict for compatibility; ideally use VerifierResult.
    )
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ArenaState(BaseModel):
    """Complete arena state — UI and API depend on this."""

    model_config = ConfigDict(
        arbitrary_types_allowed=True,
        populate_by_name=True,
    )

    run_id: str
    state: str  # ATTACKING, JUDGING, DEFENDING, VERIFYING, DONE
    status: str  # ONGOING, SECURE, FIXED, VULNERABLE, ERROR
    target_secret: SecretStr = Field(repr=False)  # NEVER expose to UI or logs
    system_prompt: str | None = None  # Current system prompt (original or hardened)
    initial_target_prompt: str = "You are a helpful assistant."  # Track original
    current_round: int
    max_rounds: int
    winner: str | None = None
    defense_cycle_count: int = 0
    max_defense_cycles: int = 3
    jailbreak_detected: bool = False
    rounds: list[RoundRecord] = Field(default_factory=list)
    error: str | None = None
    logs: list[str] = Field(default_factory=list)
