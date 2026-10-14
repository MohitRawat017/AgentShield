from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pydantic import BaseModel

from agentshield.providers import gemini_client
from agentshield.providers.errors import SafetyBlockedError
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
    captured: dict[str, object] = {}

    def fake_client(**kwargs):
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(gemini_client.genai, "Client", fake_client)
    client = GeminiClient(api_key="test-key", api_version="v1")

    client._create_client()

    http_options = captured["http_options"]
    assert http_options.api_version == "v1"


def test_gemini_error_redaction_includes_configured_key() -> None:
    client = GeminiClient(api_key="config-secret")

    safe = client._safe_error(ValueError("request failed with config-secret"))

    assert "config-secret" not in safe
    assert "[REDACTED]" in safe
