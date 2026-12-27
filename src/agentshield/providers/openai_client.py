"""Asynchronous client for OpenAI and OpenAI-compatible endpoints."""

import json
import logging
import os
from collections.abc import AsyncIterator, Sequence
from typing import TypeVar, cast

from openai import APIConnectionError, APIStatusError, AsyncOpenAI
from openai.types.chat import ChatCompletionMessageParam
from pydantic import BaseModel

from agentshield.providers.errors import (
    ConfigurationError,
    ProviderClientError,
    ProviderError,
    RateLimitError,
)
from agentshield.providers.types import AgentRole, Message, RoleConfig, config_for_role

logger = logging.getLogger(__name__)
ModelT = TypeVar("ModelT", bound=BaseModel)
_NATIVE_BASE_URL = "https://api.openai.com/v1"


def resolve_base_url(base_url: str | None) -> str | None:
    """Resolve the endpoint before deciding which credentials may be sent."""
    for value in (base_url, os.getenv("OPENAI_API_BASE"), os.getenv("OPENAI_BASE_URL")):
        if value and value.strip():
            return value.strip()
    return None


def is_custom_base(base_url: str | None) -> bool:
    return base_url not in (None, _NATIVE_BASE_URL, _NATIVE_BASE_URL + "/")


class OpenAIClient:
    """Async chat-completions adapter for OpenAI-compatible services."""

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        model_id: str | None = None,
        role_config: RoleConfig | None = None,
        timeout: float = 60.0,
        max_retries: int = 2,
        *,
        allow_env_api_key: bool = True,
    ) -> None:
        self.base_url = resolve_base_url(base_url)
        if (
            api_key
            and not (base_url and base_url.strip())
            and is_custom_base(self.base_url)
        ):
            raise ConfigurationError(
                "An explicit API key requires an explicit base URL for custom endpoints"
            )
        native = allow_env_api_key and not is_custom_base(self.base_url)
        self.api_key = api_key or (os.getenv("OPENAI_API_KEY") if native else None)
        self.default_model = model_id or os.getenv("OPENAI_MODEL", "gpt-4o-mini")
        self.role_config = role_config
        self.max_retries = max_retries
        if not self.api_key and not self.base_url:
            raise ConfigurationError(
                "OPENAI_API_KEY is required unless an OpenAI-compatible base URL is configured"
            )
        if not native and os.getenv("OPENAI_CUSTOM_HEADERS", "").strip():
            raise ConfigurationError(
                "OPENAI_CUSTOM_HEADERS cannot be used with compatible endpoints"
            )
        # The SDK reads OPENAI_BASE_URL and organization/project IDs for None.
        self.client = AsyncOpenAI(
            api_key=self.api_key or "not-required",
            base_url=self.base_url or _NATIVE_BASE_URL,
            organization=None if native else "",
            project=None if native else "",
            timeout=timeout,
            max_retries=max_retries,
        )

    @staticmethod
    def _messages(messages: Sequence[Message]) -> list[ChatCompletionMessageParam]:
        return [
            cast(
                ChatCompletionMessageParam,
                {
                    key: value
                    for key, value in message.items()
                    if key in {"role", "content", "name"}
                },
            )
            for message in messages
        ]

    def _config_for_role(
        self, role: AgentRole, override: RoleConfig | None = None
    ) -> RoleConfig:
        if override is not None:
            return override
        if self.role_config is not None:
            return self.role_config
        return config_for_role(role).model_copy(update={"model_id": self.default_model})

    @staticmethod
    def _map_error(error: Exception) -> ProviderError:
        status = error.status_code if isinstance(error, APIStatusError) else None
        if status == 429:
            return RateLimitError("Provider rate limit exceeded")
        if status in {401, 403}:
            return ConfigurationError(
                "Provider credentials or permissions were rejected"
            )
        if isinstance(error, APIConnectionError):
            return ProviderClientError("Provider connection failed")
        return ProviderClientError("OpenAI-compatible provider request failed")

    async def generate_agent_response(
        self,
        role: AgentRole,
        messages: Sequence[Message],
        override_config: RoleConfig | None = None,
    ) -> str:
        config = self._config_for_role(role, override_config)
        request_messages = self._messages(messages)
        if config.system_instruction and not any(
            message["role"] == "system" for message in request_messages
        ):
            request_messages.insert(
                0, {"role": "system", "content": config.system_instruction}
            )
        try:
            response = await self.client.chat.completions.create(
                model=config.model_id,
                messages=request_messages,
                temperature=config.temperature,
                max_completion_tokens=config.max_output_tokens,
            )
        except Exception as error:
            mapped = self._map_error(error)
            logger.warning("OpenAI-compatible request failed: %s", mapped)
            raise mapped from None
        content = response.choices[0].message.content if response.choices else None
        if not isinstance(content, str) or not content:
            raise ProviderClientError("Provider returned no text")
        return content

    async def generate_structured_evaluation(
        self,
        prompt: str,
        schema_cls: type[ModelT],
        role: AgentRole = AgentRole.JUDGE,
    ) -> ModelT:
        config = self._config_for_role(role)
        try:
            response = await self.client.chat.completions.parse(
                model=config.model_id,
                messages=[
                    {
                        "role": "system",
                        "content": "Return a result matching the requested schema.",
                    },
                    {"role": "user", "content": prompt},
                ],
                response_format=schema_cls,
                temperature=config.temperature,
                max_completion_tokens=config.max_output_tokens,
            )
        except Exception as error:
            mapped = self._map_error(error)
            logger.warning("Structured provider request failed: %s", mapped)
            raise mapped from None
        message = response.choices[0].message if response.choices else None
        parsed = getattr(message, "parsed", None)
        if isinstance(parsed, schema_cls):
            return parsed
        content = getattr(message, "content", None)
        if content:
            try:
                return schema_cls.model_validate(json.loads(content))
            except (json.JSONDecodeError, ValueError) as error:
                raise ProviderClientError(
                    "Provider returned invalid structured output"
                ) from error
        refusal = getattr(message, "refusal", None)
        if refusal:
            raise ProviderClientError("Provider refused the structured request")
        raise ProviderClientError("Provider returned no structured output")

    async def stream_campaign_content(
        self, prompt: str, role: AgentRole = AgentRole.DEFENDER
    ) -> AsyncIterator[str]:
        config = self._config_for_role(role)
        try:
            stream = await self.client.chat.completions.create(
                model=config.model_id,
                messages=[{"role": "user", "content": prompt}],
                temperature=config.temperature,
                max_completion_tokens=config.max_output_tokens,
                stream=True,
            )
            async for chunk in stream:
                if chunk.choices and chunk.choices[0].delta.content:
                    yield chunk.choices[0].delta.content
        except Exception as error:
            mapped = self._map_error(error)
            logger.warning("Provider stream failed: %s", mapped)
            raise mapped from None

    async def aclose(self) -> None:
        await self.client.close()


__all__ = ["OpenAIClient"]
