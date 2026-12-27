import importlib
import shlex
from pathlib import Path

import pytest
from pydantic import SecretStr

from agentshield.config.loader import load_config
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


@pytest.fixture
def sdk(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    calls = []
    monkeypatch.setattr(
        "agentshield.providers.openai_client.AsyncOpenAI",
        lambda **options: calls.append(options),
    )
    monkeypatch.setenv("OPENAI_API_KEY", "generic-key")
    monkeypatch.delenv("OPENAI_API_BASE", raising=False)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    monkeypatch.delenv("OPENAI_CUSTOM_HEADERS", raising=False)
    return calls


@pytest.mark.parametrize(
    ("filename", "prefix"), [(".env.example", "# "), ("BACKEND.md", "export ")]
)
@pytest.mark.parametrize("keyless", [False, True])
def test_documented_compatible_endpoint(
    filename: str, prefix: str, keyless: bool, sdk: list[dict]
) -> None:
    document = Path(__file__).resolve().parents[1] / filename
    sample = {}
    for line in document.read_text(encoding="utf-8").splitlines():
        assignment = line.removeprefix(prefix)
        if assignment == line or not assignment.startswith(
            ("RC_PROVIDERS__CUSTOM__", "RC_JUDGE__PROVIDER=", "RC_DEFENDER__PROVIDER=")
        ):
            continue
        (setting,) = shlex.split(assignment, comments=True)
        name, value = setting.split("=", 1)
        sample[name] = value

    key = "RC_PROVIDERS__CUSTOM__API_KEY"
    assert sample[key]
    if keyless:
        del sample[key]
    config = load_config(environ=sample)
    assert config.providers["custom"].kind == "openai_compatible"
    for role in ("judge", "defender"):
        assert getattr(config, role).provider == "custom"
        client = factory.create_client(role, config)
        assert client.role_config.model_id == sample["RC_PROVIDERS__CUSTOM__MODEL"]
        options = sdk.pop()
        assert options["base_url"] == sample["RC_PROVIDERS__CUSTOM__API_BASE"]
        assert options["api_key"] == sample.get(key, "not-required")
        assert options["api_key"] != "generic-key"


@pytest.mark.parametrize("kind", ["openrouter", "openai_compatible"])
def test_factory_rejects_missing_base_before_sdk(
    kind: str, sdk: list[dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    if kind == "openrouter":
        monkeypatch.setenv("OPENAI_API_BASE", "https://example.test/v1")
    provider = ProviderConfig(kind=kind, model="remote-model", api_key="provider-key")
    with pytest.raises(ConfigurationError):
        factory.create_client("attacker", _config(provider))
    assert sdk == []


@pytest.mark.parametrize("role", ["judge", "defender"])
@pytest.mark.parametrize("kind", ["openai", "openai_compatible", "openrouter"])
def test_factory_requires_explicit_structured_support_for_custom_routes(
    role: str, kind: str, sdk: list[dict]
) -> None:
    provider = ProviderConfig(
        kind=kind, model="remote", api_base="https://example.test/v1"
    )
    with pytest.raises(TypeError, match="supports_structured_output"):
        factory.create_client(role, _config(provider))
    assert sdk == []
    provider.supports_structured_output = True
    factory.create_client(role, _config(provider))
    assert len(sdk) == 1


@pytest.mark.parametrize("role", ["judge", "defender"])
@pytest.mark.parametrize(
    "kind", ["openai", "openai_compatible", "openrouter", "gemini", "vertex_llama"]
)
def test_factory_rejects_explicitly_unsupported_structured_roles(
    role: str, kind: str, sdk: list[dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    provider = ProviderConfig(
        kind=kind,
        model="remote",
        api_base="https://example.test/v1",
        project_id="test",
        supports_structured_output=False,
    )
    monkeypatch.setattr(factory, "GeminiClient", lambda **options: object())
    monkeypatch.setattr(factory, "VertexAILlamaClient", lambda **options: object())
    with pytest.raises(TypeError, match="structured output"):
        factory.create_client(role, _config(provider))
    assert sdk == []


@pytest.mark.parametrize("role", ["attacker", "target"])
@pytest.mark.parametrize("kind", ["openai", "openrouter", "openai_compatible"])
@pytest.mark.parametrize("key", [None, "provider-key"])
def test_factory_isolates_credentials_on_custom_routes(
    role: str, kind: str, key: str | None, sdk: list[dict]
) -> None:
    provider = ProviderConfig(
        kind=kind,
        model="remote",
        api_base="https://example.test/v1",
        api_key=key,
        supports_structured_output=False,
    )
    factory.create_client(role, _config(provider))
    assert sdk[0]["api_key"] == (key or "not-required")
    assert sdk[0]["base_url"] == provider.api_base


@pytest.mark.parametrize("kind", ["openai", "openrouter", "openai_compatible"])
def test_factory_canonical_base_key_inheritance(kind: str, sdk: list[dict]) -> None:
    provider = ProviderConfig(
        kind=kind, model="remote", api_base="https://api.openai.com/v1"
    )
    factory.create_client("target", _config(provider))
    assert sdk[0]["api_key"] == ("generic-key" if kind == "openai" else "not-required")


@pytest.mark.parametrize("role", ["judge", "defender"])
def test_factory_default_openai_route(role: str, sdk: list[dict]) -> None:
    config = _config(ProviderConfig(kind="openai", model="provider-model"))
    config.default_model = "gemini-default"
    client = factory.create_client(role, config)
    assert sdk[0]["api_key"] == "generic-key"
    assert sdk[0]["base_url"] == "https://api.openai.com/v1"
    assert isinstance(client, factory.OpenAIClient)
    assert client.role_config is not None
    assert client.role_config.model_id == "provider-model"


@pytest.mark.parametrize("env_name", ["OPENAI_API_BASE", "OPENAI_BASE_URL"])
def test_factory_resolves_environment_base_before_capability_check(
    env_name: str, sdk: list[dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(env_name, "https://example.test/v1")
    for kind in ("openai", "openai_compatible"):
        provider = ProviderConfig(kind=kind, model="remote")
        with pytest.raises(TypeError, match="supports_structured_output"):
            factory.create_client("judge", _config(provider))
        assert sdk == []
        factory.create_client("target", _config(provider))
        assert sdk.pop()["api_key"] == "not-required"
        provider.api_key = SecretStr("provider-key")
        with pytest.raises(ConfigurationError):
            factory.create_client("target", _config(provider))
        assert sdk == []


@pytest.mark.parametrize(
    ("provider_key", "override", "expected"),
    [
        ("gemini_default", None, "selected-default"),
        ("gemini_default", "selected-role", "selected-role"),
        ("custom", None, "provider-model"),
    ],
)
def test_factory_model_precedence(
    provider_key: str,
    override: str | None,
    expected: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = ProviderConfig(kind="gemini", model="provider-model")
    config = _config(provider, provider_key=provider_key)
    config.default_model = "selected-default"
    config.target.model_id = override
    captured = {}
    monkeypatch.setattr(
        factory, "GeminiClient", lambda **options: captured.update(options)
    )
    factory.create_client("target", config)
    assert captured["role_config"].model_id == expected
