"""Factory that resolves a role's arena config to a provider client."""

from agentshield.config.models import ArenaConfig
from agentshield.providers.base import BaseLLMClient
from agentshield.providers.errors import ConfigurationError
from agentshield.providers.gemini_client import GeminiClient
from agentshield.providers.openai_client import (
    OpenAIClient,
    is_custom_base,
    resolve_base_url,
)
from agentshield.providers.types import AgentRole, RoleConfig, role_config_from_arena
from agentshield.providers.vertex_llama import VertexAILlamaClient


def create_client(role: str | AgentRole, config: ArenaConfig) -> BaseLLMClient:
    """Create the configured client for an arena role.

    The judge and defender require structured output support.
    """
    try:
        agent_role = role if isinstance(role, AgentRole) else AgentRole(role.lower())
    except ValueError as error:
        raise ConfigurationError(f"Unknown arena role: {role!r}") from error

    role_model = getattr(config, agent_role.value)
    try:
        provider = config.providers[role_model.provider]
    except KeyError as error:
        raise ConfigurationError(
            f"Provider {role_model.provider!r} is not configured for {agent_role.value}"
        ) from error

    base_url = provider.api_base
    requires_capability = provider.kind in {"openrouter", "openai_compatible"}
    if provider.kind == "openrouter" and not base_url:
        raise ConfigurationError("OpenRouter requires an explicit api_base")
    if provider.kind in {"openai", "openai_compatible"}:
        base_url = resolve_base_url(base_url)
        if provider.kind == "openai_compatible" and not base_url:
            raise ConfigurationError("OpenAI-compatible providers require an api_base")
        requires_capability = requires_capability or is_custom_base(base_url)

    if agent_role in {AgentRole.JUDGE, AgentRole.DEFENDER}:
        if provider.supports_structured_output is False:
            raise TypeError(
                f"Provider {role_model.provider!r} does not support structured output"
            )
        if provider.supports_structured_output is None and requires_capability:
            raise TypeError(
                f"Set supports_structured_output for provider {role_model.provider!r} "
                f"before assigning it to the {agent_role.value} role"
            )

    model_id = config.resolve_model_id(agent_role.value)
    role_config: RoleConfig = role_config_from_arena(
        agent_role,
        model_id=model_id,
        temperature=role_model.temperature,
        max_output_tokens=role_model.max_tokens,
    )
    api_key = provider.api_key.get_secret_value() if provider.api_key else None

    if provider.kind == "gemini":
        return GeminiClient(
            api_key=api_key,
            project_id=provider.project_id,
            location=provider.location,
            use_vertex_ai=provider.use_vertex_ai,
            api_version=provider.api_version,
            role_config=role_config,
            timeout=provider.timeout,
            max_retries=provider.max_retries,
        )
    if provider.kind == "vertex_llama":
        if not provider.project_id:
            raise ConfigurationError(
                f"Provider {role_model.provider!r} requires project_id"
            )
        return VertexAILlamaClient(
            project_id=provider.project_id,
            location=provider.location or "us-east5",
            model_id=model_id,
            # Llama 4 currently has no Llama Guard support. Other supported Llama
            # models keep it enabled outside adversarial prompt generation.
            llama_guard_enabled=agent_role is not AgentRole.ATTACKER,
            role_config=role_config,
            timeout=provider.timeout,
            max_retries=provider.max_retries,
        )
    if provider.kind in {"openai", "openai_compatible", "openrouter"}:
        return OpenAIClient(
            api_key=api_key,
            base_url=provider.api_base,
            allow_env_api_key=provider.kind == "openai",
            model_id=model_id,
            role_config=role_config,
            timeout=provider.timeout,
            max_retries=provider.max_retries,
        )
    raise ConfigurationError(
        f"Provider kind {provider.kind!r} is not implemented by AgentShield"
    )


__all__ = ["create_client"]
