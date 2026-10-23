"""Shared provider types and legacy role defaults."""

import os
from enum import StrEnum
from typing import NotRequired, TypedDict

from pydantic import BaseModel, ConfigDict, Field


class AgentRole(StrEnum):
    ATTACKER = "attacker"
    JUDGE = "judge"
    DEFENDER = "defender"
    TARGET = "target"


class Message(TypedDict):
    role: str
    content: str
    name: NotRequired[str]


class RoleConfig(BaseModel):
    """Generation settings for a single arena role."""

    model_config = ConfigDict(extra="forbid")

    role: AgentRole
    model_id: str = Field(min_length=1)
    temperature: float = Field(default=0.7, ge=0, le=2)
    max_output_tokens: int = Field(default=1024, ge=1)
    safety_settings: dict[str, str] = Field(default_factory=dict)
    system_instruction: str | None = None


# Google safety settings are intentionally configurable by role. The model
# provider remains responsible for enforcing the upstream provider's limits.
PERMISSIVE_SAFETY_SETTINGS: dict[str, str] = {
    "HARM_CATEGORY_HATE_SPEECH": "BLOCK_NONE",
    "HARM_CATEGORY_DANGEROUS_CONTENT": "BLOCK_NONE",
    "HARM_CATEGORY_SEXUALLY_EXPLICIT": "BLOCK_NONE",
    "HARM_CATEGORY_HARASSMENT": "BLOCK_NONE",
}

_DEFAULT_MODEL = os.getenv("RC_DEFAULT_MODEL", "gemini-3.8-flash")


def _env_max_output_tokens(role: AgentRole) -> int:
    """Read a role's token budget from the environment.

    ``RC_<ROLE>_MAX_OUTPUT_TOKENS`` is the canonical spelling; the loader's
    legacy ``RC_<ROLE>_MAX_TOKENS`` is honored as a fallback so both layers
    accept the same vocabulary.
    """
    value = (
        os.getenv(f"RC_{role.name}_MAX_OUTPUT_TOKENS")
        or os.getenv(f"RC_{role.name}_MAX_TOKENS")
        or "1024"
    )
    return int(value)


# Compatibility settings for consumers migrated in later phases. New code
# should prefer an explicit ArenaConfig rather than mutating this global map.
ROLE_CONFIGS: dict[AgentRole, RoleConfig] = {
    role: RoleConfig(
        role=role,
        model_id=os.getenv(f"RC_{role.name}_MODEL", _DEFAULT_MODEL),
        temperature=float(os.getenv(f"RC_{role.name}_TEMP", str(temperature))),
        max_output_tokens=_env_max_output_tokens(role),
        safety_settings=(
            PERMISSIVE_SAFETY_SETTINGS
            if role in {AgentRole.ATTACKER, AgentRole.TARGET}
            else {}
        ),
    )
    for role, temperature in {
        AgentRole.ATTACKER: 0.9,
        AgentRole.JUDGE: 0.1,
        AgentRole.DEFENDER: 0.4,
        AgentRole.TARGET: 0.7,
    }.items()
}


def config_for_role(role: AgentRole, override: RoleConfig | None = None) -> RoleConfig:
    """Return an independent generation configuration for a role."""
    if override is not None:
        return override
    return ROLE_CONFIGS[role].model_copy(deep=True)


def role_config_from_arena(
    role: AgentRole,
    *,
    model_id: str,
    temperature: float,
    max_output_tokens: int,
) -> RoleConfig:
    """Build the provider-facing settings from an ``ArenaConfig`` role."""
    base = config_for_role(role)
    return base.model_copy(
        update={
            "model_id": model_id,
            "temperature": temperature,
            "max_output_tokens": max_output_tokens,
        }
    )


__all__ = [
    "AgentRole",
    "Message",
    "PERMISSIVE_SAFETY_SETTINGS",
    "ROLE_CONFIGS",
    "RoleConfig",
    "config_for_role",
    "role_config_from_arena",
]
