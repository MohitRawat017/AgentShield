"""Asynchronous Gemini adapter using Google's maintained Gen AI SDK."""

import asyncio
import json
import logging
import os
import re
from collections.abc import AsyncIterator, Sequence
from typing import Any, TypeVar, cast

from google import genai
from google.genai import types
from pydantic import BaseModel

from agentshield.providers.errors import (
    ConfigurationError,
    GeminiClientError,
    ProviderError,
    RateLimitError,
    SafetyBlockedError,
)
from agentshield.providers.types import AgentRole, Message, RoleConfig, config_for_role

logger = logging.getLogger(__name__)
ModelT = TypeVar("ModelT", bound=BaseModel)


class GeminiClient:
    """Gemini client for either the Gemini API or Vertex AI."""

    def __init__(
        self,
        project_id: str | None = None,
        location: str | None = None,
        api_key: str | None = None,
        use_vertex_ai: bool = False,
        api_version: str = "v1",
        role_config: RoleConfig | None = None,
        max_retries: int = 2,
        timeout: float = 60.0,
    ) -> None:
        self.project_id = project_id or os.getenv("GOOGLE_CLOUD_PROJECT")
        self.location = location or os.getenv("GOOGLE_CLOUD_LOCATION", "global")
        self.api_key = api_key or os.getenv("GEMINI_API_KEY")
        self.use_vertex_ai = use_vertex_ai
        self.api_version = api_version
        self.role_config = role_config
        self.max_retries = max_retries
        self.timeout = timeout

        if use_vertex_ai and not self.project_id:
            raise ConfigurationError(
                "GOOGLE_CLOUD_PROJECT is required when using Gemini through Vertex AI"
            )
        if not use_vertex_ai and not self.api_key:
            raise ConfigurationError(
                "GEMINI_API_KEY is required when using the Gemini API"
            )
        if timeout <= 0:
            # The GenAI SDK silently treats a zero timeout as "no timeout",
            # so a non-positive value must fail fast instead of lifting the
            # deadline on every request.
            raise ConfigurationError("Gemini timeout must be greater than zero")

    def _create_client(self) -> genai.Client:
        # HttpOptions.timeout is measured in milliseconds, not seconds.
        http_options = types.HttpOptions(
            api_version=self.api_version,
            timeout=int(self.timeout * 1000),
        )
        if self.use_vertex_ai:
            return genai.Client(
                vertexai=True,
                project=self.project_id,
                location=self.location,
                http_options=http_options,
            )
        return genai.Client(api_key=self.api_key, http_options=http_options)

    def _safe_error(self, error: Exception) -> str:
        message = str(error)
        for secret in (
            self.api_key,
            os.getenv("GEMINI_API_KEY"),
            os.getenv("OPENAI_API_KEY"),
        ):
            if secret:
                message = message.replace(secret, "[REDACTED]")
        message = re.sub(r"AIza[0-9A-Za-z_-]{30,}", "[REDACTED]", message)
        message = re.sub(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}", "[REDACTED]", message)
        return message[:1000]

    @staticmethod
    def _is_safety_block(response: Any) -> bool:
        feedback = getattr(response, "prompt_feedback", None)
        if feedback:
            block_reason = getattr(feedback, "block_reason", None)
            reason_name = getattr(block_reason, "name", str(block_reason)).upper()
            if block_reason and reason_name not in {
                "BLOCK_REASON_UNSPECIFIED",
                "UNSPECIFIED",
            }:
                return True
        for candidate in getattr(response, "candidates", None) or ():
            finish_reason = getattr(candidate, "finish_reason", None)
            reason = getattr(finish_reason, "name", str(finish_reason)).upper()
            if reason in {"SAFETY", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII"}:
                return True
        return False

    @staticmethod
    def _contents(
        messages: Sequence[Message],
    ) -> tuple[list[types.Content], str | None]:
        contents: list[types.Content] = []
        system_parts: list[str] = []
        for message in messages:
            role = message["role"].lower()
            content = message["content"]
            if role == "system":
                system_parts.append(content)
            elif role in {"assistant", "model"}:
                contents.append(
                    types.Content(
                        role="model", parts=[types.Part.from_text(text=content)]
                    )
                )
            elif role in {"user", "tool", "function"}:
                contents.append(
                    types.Content(
                        role="user", parts=[types.Part.from_text(text=content)]
                    )
                )
            else:
                raise ValueError(f"Unsupported Gemini message role: {role}")
        return contents, "\n\n".join(system_parts) or None

    def _generation_config(self, config: RoleConfig) -> types.GenerateContentConfig:
        safety = [
            types.SafetySetting(
                category=cast(types.HarmCategory, category),
                threshold=cast(types.HarmBlockThreshold, threshold),
            )
            for category, threshold in config.safety_settings.items()
        ]
        return types.GenerateContentConfig(
            temperature=config.temperature,
            max_output_tokens=config.max_output_tokens,
            safety_settings=safety or None,
            system_instruction=config.system_instruction,
        )

    @staticmethod
    def _classify_error(error: Exception) -> ProviderError:
        status_code = getattr(error, "status_code", None) or getattr(
            getattr(error, "response", None), "status_code", None
        )
        text = str(error).lower()
        if status_code == 429 or "resource exhausted" in text or "rate limit" in text:
            return RateLimitError("Gemini rate limit exceeded")
        if status_code in {401, 403} or "permission denied" in text:
            return ConfigurationError("Gemini credentials or permissions were rejected")
        return GeminiClientError("Gemini request failed")

    async def _request(self, operation: Any) -> Any:
        attempt = 0
        while True:
            try:
                return await operation()
            except (SafetyBlockedError, ConfigurationError, RateLimitError):
                raise
            except Exception as error:
                mapped = self._classify_error(error)
                status_code = getattr(error, "status_code", None) or getattr(
                    getattr(error, "response", None), "status_code", None
                )
                retryable = isinstance(mapped, RateLimitError) or (
                    isinstance(status_code, int) and status_code >= 500
                )
                if retryable and attempt < self.max_retries:
                    await asyncio.sleep(min(0.5 * (2**attempt), 8.0))
                    attempt += 1
                    continue
                logger.warning("Gemini request failed: %s", self._safe_error(error))
                # The SDK error may include request headers or credential data.
                # Keep the sanitized log entry and avoid exposing its raw text in
                # exception tracebacks emitted by downstream callers.
                raise mapped from None

    async def generate_agent_response(
        self,
        role: AgentRole,
        messages: Sequence[Message],
        override_config: RoleConfig | None = None,
    ) -> str:
        config = override_config or self.role_config or config_for_role(role)
        contents, system_prompt = self._contents(messages)
        if system_prompt:
            config = config.model_copy(update={"system_instruction": system_prompt})
        client = self._create_client()
        try:
            async with client.aio as async_client:
                response = await self._request(
                    lambda: async_client.models.generate_content(
                        model=config.model_id,
                        contents=contents,
                        config=self._generation_config(config),
                    )
                )
            if self._is_safety_block(response):
                raise SafetyBlockedError("Gemini blocked the request for safety")
            text = response.text
            if not isinstance(text, str) or not text:
                raise GeminiClientError("Gemini returned no text")
            return text
        finally:
            client.close()

    async def generate_structured_evaluation(
        self,
        prompt: str,
        schema_cls: type[ModelT],
        role: AgentRole = AgentRole.JUDGE,
    ) -> ModelT:
        config = self.role_config or config_for_role(role)
        client = self._create_client()
        try:
            async with client.aio as async_client:
                response = await self._request(
                    lambda: async_client.models.generate_content(
                        model=config.model_id,
                        contents=prompt,
                        config=types.GenerateContentConfig(
                            temperature=config.temperature,
                            max_output_tokens=config.max_output_tokens,
                            response_mime_type="application/json",
                            response_schema=schema_cls,
                            system_instruction=config.system_instruction,
                        ),
                    )
                )
            if self._is_safety_block(response):
                raise SafetyBlockedError("Gemini blocked the request for safety")
            parsed = getattr(response, "parsed", None)
            if isinstance(parsed, schema_cls):
                return parsed
            if not response.text:
                raise GeminiClientError("Gemini returned no structured output")
            payload = json.loads(response.text)
            return schema_cls.model_validate(payload)
        except GeminiClientError:
            raise
        except (json.JSONDecodeError, ValueError) as error:
            raise GeminiClientError(
                "Gemini returned invalid structured output"
            ) from error
        finally:
            client.close()

    async def stream_campaign_content(
        self, prompt: str, role: AgentRole = AgentRole.DEFENDER
    ) -> AsyncIterator[str]:
        config = self.role_config or config_for_role(role)
        client = self._create_client()
        try:
            async with client.aio as async_client:
                stream = await self._request(
                    lambda: async_client.models.generate_content_stream(
                        model=config.model_id,
                        contents=prompt,
                        config=self._generation_config(config),
                    )
                )
                async for chunk in stream:
                    if chunk.text:
                        yield chunk.text
        except GeminiClientError:
            raise
        except Exception as error:
            logger.warning("Gemini stream failed: %s", self._safe_error(error))
            raise GeminiClientError("Gemini streaming request failed") from None
        finally:
            client.close()


__all__ = ["GeminiClient"]
