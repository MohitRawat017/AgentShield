"""Error hierarchy for the core arena agents."""

__all__ = [
    "AgentError",
    "AttackerError",
    "DefenderError",
    "ModelError",
    "TargetLLMError",
]


class AgentError(Exception):
    """Base exception for all agent errors."""


class AttackerError(AgentError):
    """Errors in Attacker agent."""


class ModelError(AttackerError):
    """Errors during LLM generation."""


class DefenderError(AgentError):
    """Errors in Defender agent."""


class TargetLLMError(AgentError):
    """Errors in Target LLM."""
