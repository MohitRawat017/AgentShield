import importlib

import pytest

from agentshield.config.models import ArenaConfig, ModelConfig, ProviderConfig
from agentshield.providers.errors import ConfigurationError

pytest.importorskip("openai")
factory = importlib.import_module("agentshield.providers.universal")


def _config(
    provider: ProviderConfig,
    *,
    provider_key: str = "selected",
    role: str = "attacker",
) -> ArenaConfig:
    roles = {
        name: ModelConfig(provider=provider_key)
        for name in ("attacker", "target", "judge", "defender")
    }
    roles[role] = ModelConfig(provider=provider_key)
    return ArenaConfig(providers={provider_key: provider}, **roles)


@pytest.mark.parametrize(
    ("kind", "client_attr", "kwargs"),
    [
        ("gemini", "GeminiClient", {"api_key": "test-key"}),
        (
            "vertex_llama",
            "VertexAILlamaClient",
            {"project_id": "test-project", "location": "us-east5"},
        ),
        (
            "openai_compatible",
            "OpenAIClient",
            {"api_base": "https://example.test/v1"},
        ),
    ],
)
def test_factory_routes_supported_provider_kinds(
    monkeypatch: pytest.MonkeyPatch, kind: str, client_attr: str, kwargs: dict
) -> None:
    provider = ProviderConfig(kind=kind, model="test-model", **kwargs)
    expected = object()
    monkeypatch.setattr(factory, client_attr, lambda **options: expected)

    client = factory.create_client("attacker", _config(provider))

    assert client is expected


def test_factory_forwards_timeout_to_gemini_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict = {}

    def fake_gemini_client(**options):
        captured.update(options)
        return object()

    monkeypatch.setattr(factory, "GeminiClient", fake_gemini_client)
    provider = ProviderConfig(
        kind="gemini", model="test-model", api_key="test-key", timeout=123.0
    )

    factory.create_client("attacker", _config(provider))

    assert captured["timeout"] == 123.0


def test_factory_rejects_unverified_structured_judge_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = ProviderConfig(
        kind="openai_compatible",
        model="remote-model",
        api_base="https://example.test/v1",
    )
    monkeypatch.setattr(factory, "OpenAIClient", lambda **options: object())

    with pytest.raises(TypeError, match="supports_structured_output"):
        factory.create_client("judge", _config(provider, role="judge"))


def test_factory_rejects_unknown_role() -> None:
    config = _config(ProviderConfig(kind="gemini", model="test-model"))

    with pytest.raises(ConfigurationError, match="Unknown arena role"):
        factory.create_client("verifier", config)
