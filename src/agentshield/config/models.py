"""Validated provider and arena configuration models."""

from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    field_validator,
    model_validator,
)


class ModelConfig(BaseModel):
    """Provider assignment and generation parameters for one arena role."""

    model_config = ConfigDict(extra="forbid")

    provider: str = Field(min_length=1, description="Key into the providers map")
    model_id: str | None = Field(default=None, description="Optional model override")
    temperature: float = Field(default=0.7, ge=0, le=2)
    max_tokens: int = Field(default=4096, ge=1, le=128_000)
    extra: dict[str, Any] = Field(default_factory=dict)

    @field_validator("provider", "model_id")
    @classmethod
    def validate_nonblank(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("value cannot be empty or whitespace")
        return value


class ProviderConfig(BaseModel):
    """Configuration shared by models served from one provider endpoint."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal[
        "openai",
        "openai_compatible",
        "openrouter",
        "vertex_llama",
        "gemini",
    ]
    model: str = Field(min_length=1, description="Default model ID")
    api_key: SecretStr | None = None
    api_base: str | None = None
    api_version: str = Field(default="v1", min_length=1)
    timeout: float = Field(default=60.0, gt=0)
    max_retries: int = Field(default=2, ge=0, le=10)
    project_id: str | None = None
    location: str | None = None
    use_vertex_ai: bool = False
    supports_structured_output: bool | None = None

    @field_validator("model", "api_base", "api_version", "project_id", "location")
    @classmethod
    def validate_nonblank(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("value cannot be empty or whitespace")
        return value


class ArenaConfig(BaseModel):
    """Top-level configuration for all four arena roles."""

    model_config = ConfigDict(extra="forbid")

    providers: dict[str, ProviderConfig] = Field(default_factory=dict)
    attacker: ModelConfig
    target: ModelConfig
    judge: ModelConfig
    defender: ModelConfig
    default_model: str | None = None

    @field_validator("default_model")
    @classmethod
    def validate_default_model(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("value cannot be empty or whitespace")
        return value

    def resolve_model_id(self, role: str) -> str:
        """Resolve a role override, an explicit default Gemini model, or the provider model."""
        role_config: ModelConfig = getattr(self, role)
        if role_config.model_id is not None:
            return role_config.model_id
        provider = self.providers[role_config.provider]
        if role_config.provider == "gemini_default" and provider.kind == "gemini":
            return self.default_model or provider.model
        return provider.model

    @model_validator(mode="after")
    def validate_provider_references(self) -> "ArenaConfig":
        for role in ("attacker", "target", "judge", "defender"):
            role_config = getattr(self, role)
            if role_config.provider not in self.providers:
                raise ValueError(
                    f"{role}.provider {role_config.provider!r} is not defined in providers"
                )
        return self


__all__ = ["ArenaConfig", "ModelConfig", "ProviderConfig"]
