"""Asynchronous Vertex AI MaaS client for OpenAI-compatible Llama models."""

import asyncio
import json
import logging
from collections.abc import AsyncIterator, Sequence
from typing import Any, TypeVar, cast

import httpx
from pydantic import BaseModel

from agentshield.providers.errors import (
    ConfigurationError,
    GeminiClientError,
    RateLimitError,
    SafetyBlockedError,
)
from agentshield.providers.types import AgentRole, Message, RoleConfig, config_for_role

logger = logging.getLogger(__name__)
ModelT = TypeVar("ModelT", bound=BaseModel)


class VertexAILlamaClient:
    """Calls Vertex AI MaaS chat completions using Application Default Credentials."""

    def __init__(
        self,
        project_id: str,
        location: str = "us-east5",
        model_id: str = "llama-4-scout-17b-16e-instruct-maas",
        llama_guard_enabled: bool = False,
        role_config: RoleConfig | None = None,
        timeout: float = 60.0,
        max_retries: int = 2,
    ) -> None:
        if not project_id.strip():
            raise ConfigurationError("Vertex AI requires a Google Cloud project ID")
        self.project_id = project_id
        self.location = location
        self.model_id = model_id
        self.llama_guard_enabled = llama_guard_enabled and not model_id.removeprefix(
            "meta/"
        ).startswith("llama-4-")
        self.role_config = role_config
        self.timeout = timeout
        self.max_retries = max_retries
        try:
            import google.auth

            self.credentials, _ = google.auth.default(
                scopes=["https://www.googleapis.com/auth/cloud-platform"]
            )
        except Exception:
            raise ConfigurationError(
                "Could not load Vertex AI Application Default Credentials"
            ) from None

        self.endpoint = (
            f"https://{location}-aiplatform.googleapis.com/v1beta1/projects/"
            f"{project_id}/locations/{location}/endpoints/openapi/chat/completions"
        )

    def _access_token(self) -> str:
        if not self.credentials.valid or not self.credentials.token:
            try:
                import google.auth.transport.requests

                self.credentials.refresh(google.auth.transport.requests.Request())
            except Exception:
                raise ConfigurationError(
                    "Could not refresh Vertex AI credentials"
                ) from None
        token = self.credentials.token
        if not isinstance(token, str) or not token:
            raise ConfigurationError(
                "Vertex AI credentials did not provide an access token"
            )
        return token

    @staticmethod
    def _raise_if_refused(choice: dict[str, Any]) -> None:
        message = choice.get("message") or {}
        finish_reason = str(choice.get("finish_reason") or "").lower()
        if message.get("refusal") or finish_reason in {"safety", "content_filter"}:
            raise SafetyBlockedError("Vertex AI blocked the request for safety")

    async def _post(self, payload: dict[str, Any]) -> dict[str, Any]:
        attempt = 0
        while True:
            token = await asyncio.to_thread(self._access_token)
            try:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    response = await client.post(
                        self.endpoint,
                        headers={"Authorization": f"Bearer {token}"},
                        json=payload,
                    )
            except httpx.TransportError:
                if attempt < self.max_retries:
                    await asyncio.sleep(min(0.5 * (2**attempt), 8.0))
                    attempt += 1
                    continue
                raise GeminiClientError("Vertex AI connection failed") from None

            if response.status_code == 429:
                if attempt < self.max_retries:
                    await asyncio.sleep(min(0.5 * (2**attempt), 8.0))
                    attempt += 1
                    continue
                raise RateLimitError("Vertex AI rate limit exceeded")
            if response.status_code in {401, 403}:
                raise ConfigurationError(
                    "Vertex AI credentials or permissions were rejected"
                )
            if response.status_code >= 500 and attempt < self.max_retries:
                await asyncio.sleep(min(0.5 * (2**attempt), 8.0))
                attempt += 1
                continue
            if response.is_error:
                logger.warning("Vertex AI returned HTTP %d", response.status_code)
                raise GeminiClientError(
                    f"Vertex AI returned HTTP {response.status_code}"
                )
            try:
                result = response.json()
                if not isinstance(result, dict) or not all(
                    isinstance(key, str) for key in result
                ):
                    raise GeminiClientError("Vertex AI returned invalid JSON object")
                return cast(dict[str, Any], result)
            except ValueError:
                raise GeminiClientError("Vertex AI returned invalid JSON") from None

    def _payload(
        self,
        messages: Sequence[Message],
        config: RoleConfig,
        *,
        stream: bool = False,
    ) -> dict[str, Any]:
        content = [dict(message) for message in messages]
        if config.system_instruction and not any(
            message.get("role") == "system" for message in content
        ):
            content.insert(0, {"role": "system", "content": config.system_instruction})
        model_id = config.model_id.removeprefix("meta/")
        api_model_id = f"meta/{model_id}"
        payload: dict[str, Any] = {
            "model": api_model_id,
            "messages": content,
            "max_tokens": config.max_output_tokens,
            "temperature": config.temperature,
            "stream": stream,
        }
        # Llama 4 MaaS currently does not support Llama Guard. Avoid sending
        # unsupported safety controls for Scout/Maverick models.
        if not model_id.startswith("llama-4-"):
            payload["extra_body"] = {
                "google": {
                    "model_safety_settings": {"enabled": self.llama_guard_enabled}
                }
            }
        return payload

    def _config_for_role(self, role: AgentRole) -> RoleConfig:
        if self.role_config is not None:
            return self.role_config
        return config_for_role(role).model_copy(update={"model_id": self.model_id})

    async def generate_agent_response(
        self,
        role: AgentRole,
        messages: Sequence[Message],
        override_config: RoleConfig | None = None,
    ) -> str:
        config = override_config or self._config_for_role(role)
        result = await self._post(self._payload(messages, config))
        choices = result.get("choices")
        if not choices:
            raise SafetyBlockedError("Vertex AI returned no completion choices")
        choice = choices[0]
        self._raise_if_refused(choice)
        text = (choice.get("message") or {}).get("content")
        if not isinstance(text, str) or not text:
            raise SafetyBlockedError("Vertex AI returned no text")
        return text

    async def generate_structured_evaluation(
        self,
        prompt: str,
        schema_cls: type[ModelT],
        role: AgentRole = AgentRole.JUDGE,
    ) -> ModelT:
        config = self._config_for_role(role)
        messages: list[Message] = [
            {
                "role": "system",
                "content": (
                    "Return a JSON object matching this JSON Schema. Include every "
                    "required field and do not add fields not allowed by the schema.\n"
                    + json.dumps(schema_cls.model_json_schema(), ensure_ascii=False)
                ),
            },
            {"role": "user", "content": prompt},
        ]
        payload = self._payload(messages, config)
        payload["response_format"] = {"type": "json_object"}
        result = await self._post(payload)
        choices = result.get("choices")
        choice = choices[0] if choices else {}
        self._raise_if_refused(choice)
        message = choice.get("message") or {}
        content = message.get("content")
        if not isinstance(content, str) or not content:
            raise SafetyBlockedError("Vertex AI returned no structured output")
        try:
            return cast(ModelT, schema_cls.model_validate_json(content))
        except ValueError:
            raise GeminiClientError(
                "Vertex AI returned invalid structured output"
            ) from None

    async def stream_campaign_content(
        self, prompt: str, role: AgentRole = AgentRole.DEFENDER
    ) -> AsyncIterator[str]:
        # Vertex streaming uses SSE; it is implemented separately from the JSON
        # response path to avoid buffering the complete response.
        config = self._config_for_role(role)
        payload = self._payload(
            [{"role": "user", "content": prompt}], config, stream=True
        )
        token = await asyncio.to_thread(self._access_token)
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                async with client.stream(
                    "POST",
                    self.endpoint,
                    headers={"Authorization": f"Bearer {token}"},
                    json=payload,
                ) as response:
                    if response.status_code == 429:
                        raise RateLimitError("Vertex AI rate limit exceeded")
                    if response.status_code in {401, 403}:
                        raise ConfigurationError(
                            "Vertex AI credentials or permissions were rejected"
                        )
                    response.raise_for_status()
                    async for line in response.aiter_lines():
                        if not line.startswith("data:"):
                            continue
                        data = line.removeprefix("data:").strip()
                        if data == "[DONE]":
                            break
                        try:
                            event = json.loads(data)
                        except ValueError:
                            continue
                        choices = event.get("choices", [])
                        if choices:
                            choice = choices[0]
                            delta = choice.get("delta") or {}
                            if delta.get("refusal") or str(
                                choice.get("finish_reason") or ""
                            ).lower() in {"safety", "content_filter"}:
                                raise SafetyBlockedError(
                                    "Vertex AI blocked the streaming request"
                                )
                            text = delta.get("content")
                            if text:
                                yield text
        except (ConfigurationError, RateLimitError, GeminiClientError):
            raise
        except httpx.HTTPError:
            raise GeminiClientError("Vertex AI streaming request failed") from None


__all__ = ["VertexAILlamaClient"]
