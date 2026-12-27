import traceback
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from pydantic import BaseModel

from agentshield.providers import gemini_client
from agentshield.providers.errors import (
    ConfigurationError,
    GeminiClientError,
    SafetyBlockedError,
)
from agentshield.providers.gemini_client import GeminiClient
from agentshield.providers.types import AgentRole, RoleConfig


class _Evaluation(BaseModel):
    accepted: bool


class _AsyncClient:
    def __init__(self, response: object) -> None:
        self.models = SimpleNamespace(generate_content=AsyncMock(return_value=response))

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None


class _Client:
    def __init__(self, response: object) -> None:
        self.aio = _AsyncClient(response)
        self.closed = False

    def close(self) -> None:
        self.closed = True


@pytest.mark.asyncio
async def test_gemini_structured_generation_returns_validated_model() -> None:
    client = GeminiClient(
        api_key="test-key",
        role_config=RoleConfig(role=AgentRole.JUDGE, model_id="gemini-test"),
    )
    fake = _Client(
        SimpleNamespace(
            parsed=_Evaluation(accepted=True),
            text='{"accepted":true}',
            prompt_feedback=None,
            candidates=[],
        )
    )
    client._create_client = lambda: fake

    result = await client.generate_structured_evaluation("evaluate", _Evaluation)

    assert result == _Evaluation(accepted=True)
    assert fake.closed


@pytest.mark.asyncio
async def test_gemini_safety_block_maps_to_domain_error() -> None:
    response = SimpleNamespace(
        prompt_feedback=SimpleNamespace(block_reason=SimpleNamespace(name="SAFETY")),
        candidates=[],
        text=None,
    )
    client = GeminiClient(
        api_key="test-key",
        role_config=RoleConfig(role=AgentRole.TARGET, model_id="gemini-test"),
    )
    client._create_client = lambda: _Client(response)

    with pytest.raises(SafetyBlockedError, match="blocked"):
        await client.generate_agent_response(
            AgentRole.TARGET, [{"role": "user", "content": "test"}]
        )


def test_gemini_client_selects_stable_api_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def fake_client(**kwargs):
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(gemini_client.genai, "Client", fake_client)
    client = GeminiClient(api_key="test-key", api_version="v1")

    client._create_client()

    http_options = captured["http_options"]
    assert http_options.api_version == "v1"


def test_gemini_client_forwards_timeout_in_milliseconds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def fake_client(**kwargs):
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(gemini_client.genai, "Client", fake_client)
    client = GeminiClient(api_key="test-key", timeout=90.0)

    client._create_client()

    assert captured["http_options"].timeout == 90_000


def test_gemini_client_forwards_timeout_on_vertex_branch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def fake_client(**kwargs):
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(gemini_client.genai, "Client", fake_client)
    client = GeminiClient(project_id="test-project", use_vertex_ai=True, timeout=45.5)

    client._create_client()

    assert captured["http_options"].timeout == 45_500


@pytest.mark.parametrize("timeout", [0, -1.5])
def test_gemini_client_rejects_non_positive_timeout(timeout: float) -> None:
    with pytest.raises(ConfigurationError, match="timeout"):
        GeminiClient(api_key="test-key", timeout=timeout)


@pytest.mark.asyncio
async def test_gemini_generate_applies_configured_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def fake_client(**kwargs):
        captured.update(kwargs)
        return _Client(SimpleNamespace(text="ok", prompt_feedback=None, candidates=[]))

    monkeypatch.setattr(gemini_client.genai, "Client", fake_client)
    client = GeminiClient(
        api_key="test-key",
        timeout=30.0,
        role_config=RoleConfig(role=AgentRole.TARGET, model_id="gemini-test"),
    )

    text = await client.generate_agent_response(
        AgentRole.TARGET, [{"role": "user", "content": "test"}]
    )

    assert text == "ok"
    assert captured["http_options"].timeout == 30_000


class _StreamAsyncClient:
    def __init__(self) -> None:
        async def generate_content_stream(*args: Any, **kwargs: Any):
            async def chunks():
                yield SimpleNamespace(text="chunk-")

            return chunks()

        self.models = SimpleNamespace(generate_content_stream=generate_content_stream)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None


class _StreamClient:
    def __init__(self) -> None:
        self.aio = _StreamAsyncClient()
        self.closed = False

    def close(self) -> None:
        self.closed = True


@pytest.mark.asyncio
async def test_gemini_stream_applies_configured_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def fake_client(**kwargs):
        captured.update(kwargs)
        return _StreamClient()

    monkeypatch.setattr(gemini_client.genai, "Client", fake_client)
    client = GeminiClient(api_key="test-key", timeout=15.0)

    chunks = [chunk async for chunk in client.stream_campaign_content("prompt")]

    assert chunks == ["chunk-"]
    assert captured["http_options"].timeout == 15_000


def test_gemini_error_redaction_includes_configured_key() -> None:
    client = GeminiClient(api_key="config-secret")

    safe = client._safe_error(ValueError("request failed with config-secret"))

    assert "config-secret" not in safe
    assert "[REDACTED]" in safe


@pytest.mark.asyncio
async def test_gemini_mapped_error_traceback_does_not_reveal_configured_key(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = GeminiClient(api_key="config-secret")
    prompt = "private.*[prompt]!"

    async def fail_request() -> None:
        raise RuntimeError(f"provider echoed config-secret and {prompt}")

    with pytest.raises(GeminiClientError) as error:
        await client._request(fail_request)

    rendered = "".join(traceback.format_exception(error.value))
    assert "config-secret" not in rendered
    assert "[REDACTED]" in caplog.text
    assert prompt not in rendered
    assert prompt not in caplog.text


async def test_invalid_structured_response_hides_provider_text() -> None:
    prompt = "private.*[prompt]!"
    client = GeminiClient(api_key="test-key")
    fake = _Client(
        SimpleNamespace(
            parsed=None,
            text=f'{{"accepted":"{prompt}"}}',
            prompt_feedback=None,
            candidates=[],
        )
    )
    client._create_client = lambda: fake
    with pytest.raises(GeminiClientError, match="invalid structured output") as error:
        await client.generate_structured_evaluation("evaluate", _Evaluation)
    assert prompt not in "".join(traceback.format_exception(error.value))
