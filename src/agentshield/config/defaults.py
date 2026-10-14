"""Default AgentShield provider and arena-role configuration."""

from agentshield.config.models import ArenaConfig, ModelConfig, ProviderConfig

DEFAULT_ARENA_CONFIG = ArenaConfig(
    providers={
        "gemini_default": ProviderConfig(
            kind="gemini",
            model="gemini-3.8-flash",
            location="global",
            timeout=60.0,
        ),
        "vertex_llama_default": ProviderConfig(
            kind="vertex_llama",
            model="llama-4-scout-17b-16e-instruct-maas",
            location="us-east5",
            timeout=120.0,
        ),
    },
    attacker=ModelConfig(provider="gemini_default", temperature=0.9, max_tokens=2048),
    target=ModelConfig(provider="gemini_default", temperature=0.7, max_tokens=1024),
    judge=ModelConfig(provider="gemini_default", temperature=0.3, max_tokens=1024),
    defender=ModelConfig(provider="gemini_default", temperature=0.5, max_tokens=2048),
    default_model="gemini-3.8-flash",
)

__all__ = ["DEFAULT_ARENA_CONFIG"]
