import importlib
import traceback
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from pydantic import BaseModel

pytest.importorskip("openai")
openai_client = importlib.import_module("agentshield.providers.openai_client")
provider_errors = importlib.import_module("agentshield.providers.errors")
provider_types = importlib.import_module("agentshield.providers.types")


class _Evaluation(BaseModel):
    accepted: bool


NATIVE = "https://api.openai.com/v1"
CUSTOM = "https://compatible.example/v1"


@pytest.fixture
def sdk(monkeypatch: pytest.MonkeyPatch) -> Mock:
    for name in ("OPENAI_API_BASE", "OPENAI_BASE_URL", "OPENAI_CUSTOM_HEADERS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "native-sentinel")
    factory = Mock()
    monkeypatch.setattr(openai_client, "AsyncOpenAI", factory)
    return factory


@pytest.mark.parametrize(
    ("explicit", "api_base", "sdk_base", "expected", "key"),
    [
        (CUSTOM, NATIVE, NATIVE, CUSTOM, "not-required"),
        (None, CUSTOM, NATIVE, CUSTOM, "not-required"),
        (None, "", CUSTOM, CUSTOM, "not-required"),
        (None, "  ", CUSTOM, CUSTOM, "not-required"),
        (None, "", "", None, "native-sentinel"),
        (NATIVE, CUSTOM, CUSTOM, NATIVE, "native-sentinel"),
        (None, NATIVE + "/", CUSTOM, NATIVE + "/", "native-sentinel"),
        (NATIVE + "/proxy", "", "", NATIVE + "/proxy", "not-required"),
        (
            "https://api.openai.com.example/v1",
            "",
            "",
            "https://api.openai.com.example/v1",
            "not-required",
        ),
    ],
)
def test_endpoint_key_isolation(
    monkeypatch: pytest.MonkeyPatch,
    sdk: Mock,
    explicit: str | None,
    api_base: str,
    sdk_base: str,
    expected: str | None,
    key: str,
) -> None:
    monkeypatch.setenv("OPENAI_API_BASE", api_base)
    monkeypatch.setenv("OPENAI_BASE_URL", sdk_base)
    client = openai_client.OpenAIClient(base_url=explicit)
    assert client.base_url == expected
    assert sdk.call_args.kwargs["base_url"] == (expected or NATIVE)
    assert sdk.call_args.kwargs["api_key"] == key


@pytest.mark.parametrize("base", [CUSTOM, NATIVE])
@pytest.mark.parametrize("key", [None, "explicit-sentinel"])
def test_compatible_key_isolation(sdk: Mock, base: str, key: str | None) -> None:
    openai_client.OpenAIClient(base_url=base, api_key=key, allow_env_api_key=False)
    assert sdk.call_args.kwargs["api_key"] == (key or "not-required")


def test_explicit_custom_key_wins(sdk: Mock) -> None:
    openai_client.OpenAIClient(base_url=CUSTOM, api_key="explicit-sentinel")
    assert sdk.call_args.kwargs["api_key"] == "explicit-sentinel"


@pytest.mark.parametrize("name", ["OPENAI_API_BASE", "OPENAI_BASE_URL"])
def test_explicit_key_requires_explicit_custom_base(
    monkeypatch: pytest.MonkeyPatch, sdk: Mock, name: str
) -> None:
    monkeypatch.setenv(name, CUSTOM)
    with pytest.raises(provider_errors.ConfigurationError) as error:
        openai_client.OpenAIClient(api_key="explicit-sentinel")
    assert "explicit-sentinel" not in str(error.value)
    sdk.assert_not_called()


@pytest.mark.parametrize("base", [CUSTOM, NATIVE, None])
def test_reject_ambient_headers_before_sdk(
    monkeypatch: pytest.MonkeyPatch, sdk: Mock, base: str | None
) -> None:
    monkeypatch.setenv("OPENAI_BASE_URL", CUSTOM)
    monkeypatch.setenv("OPENAI_CUSTOM_HEADERS", "Authorization: Bearer header-sentinel")
    with pytest.raises(provider_errors.ConfigurationError) as error:
        openai_client.OpenAIClient(base_url=base, allow_env_api_key=base != NATIVE)
    assert "header-sentinel" not in str(error.value)
    sdk.assert_not_called()


def test_native_default_requires_key(
    monkeypatch: pytest.MonkeyPatch, sdk: Mock
) -> None:
    monkeypatch.delenv("OPENAI_API_KEY")
    with pytest.raises(provider_errors.ConfigurationError):
        openai_client.OpenAIClient()
    sdk.assert_not_called()


@pytest.mark.parametrize("base", [CUSTOM, NATIVE])
async def test_sdk_headers_exclude_native_metadata(
    monkeypatch: pytest.MonkeyPatch, base: str
) -> None:
    monkeypatch.setenv("OPENAI_ORG_ID", "org-sentinel")
    monkeypatch.setenv("OPENAI_PROJECT_ID", "project-sentinel")
    monkeypatch.setenv("OPENAI_CUSTOM_HEADERS", " ")
    client = openai_client.OpenAIClient(
        base_url=base, api_key="explicit-sentinel", allow_env_api_key=base == CUSTOM
    )
    async with client.client as sdk_client:
        assert "org-sentinel" not in sdk_client.default_headers.values()
        assert "project-sentinel" not in sdk_client.default_headers.values()


@pytest.mark.asyncio
async def test_openai_structured_generation_returns_parsed_model() -> None:
    client = object.__new__(openai_client.OpenAIClient)
    client.role_config = provider_types.RoleConfig(
        role=provider_types.AgentRole.JUDGE, model_id="test-model"
    )
    parsed = _Evaluation(accepted=True)
    client.client = SimpleNamespace(
        chat=SimpleNamespace(
            completions=SimpleNamespace(
                parse=AsyncMock(
                    return_value=SimpleNamespace(
                        choices=[
                            SimpleNamespace(
                                message=SimpleNamespace(
                                    parsed=parsed, content=None, refusal=None
                                )
                            )
                        ]
                    )
                )
            )
        )
    )

    result = await client.generate_structured_evaluation("evaluate", _Evaluation)

    assert result == parsed
    request = client.client.chat.completions.parse.await_args.kwargs
    assert request["response_format"] is _Evaluation


@pytest.mark.asyncio
async def test_openai_invalid_structured_output_hides_response_details() -> None:
    class Score(BaseModel):
        score: int

    client = object.__new__(openai_client.OpenAIClient)
    client.role_config = provider_types.RoleConfig(
        role=provider_types.AgentRole.JUDGE, model_id="test-model"
    )
    client.client = Mock()
    message = SimpleNamespace(parsed=None, content='{"score":"private-sentinel"}')
    client.client.chat.completions.parse = AsyncMock(
        return_value=SimpleNamespace(choices=[SimpleNamespace(message=message)])
    )
    with pytest.raises(
        provider_errors.ProviderClientError, match="invalid structured output"
    ) as error:
        await client.generate_structured_evaluation("evaluate", Score)
    assert "private-sentinel" not in "".join(traceback.format_exception(error.value))


@pytest.mark.asyncio
async def test_openai_structured_refusal_maps_to_provider_error() -> None:
    client = object.__new__(openai_client.OpenAIClient)
    client.role_config = provider_types.RoleConfig(
        role=provider_types.AgentRole.JUDGE, model_id="test-model"
    )
    client.client = SimpleNamespace(
        chat=SimpleNamespace(
            completions=SimpleNamespace(
                parse=AsyncMock(
                    return_value=SimpleNamespace(
                        choices=[
                            SimpleNamespace(
                                message=SimpleNamespace(
                                    parsed=None, content=None, refusal="declined"
                                )
                            )
                        ]
                    )
                )
            )
        )
    )

    with pytest.raises(provider_errors.ProviderClientError, match="refused"):
        await client.generate_structured_evaluation("evaluate", _Evaluation)


def test_openai_generic_transport_error_is_mapped_without_leaking_details() -> None:
    error = openai_client.OpenAIClient._map_error(
        RuntimeError("secret-bearing transport details")
    )

    assert isinstance(error, provider_errors.ProviderClientError)
    assert "secret-bearing" not in str(error)


@pytest.mark.asyncio
async def test_openai_request_traceback_does_not_reveal_raw_provider_error() -> None:
    client = object.__new__(openai_client.OpenAIClient)
    client.role_config = provider_types.RoleConfig(
        role=provider_types.AgentRole.ATTACKER, model_id="test-model"
    )
    client.client = SimpleNamespace(
        chat=SimpleNamespace(
            completions=SimpleNamespace(
                create=AsyncMock(side_effect=RuntimeError("secret-bearing details"))
            )
        )
    )

    with pytest.raises(provider_errors.ProviderClientError) as error:
        await client.generate_agent_response(
            provider_types.AgentRole.ATTACKER,
            [{"role": "user", "content": "test"}],
        )

    rendered = "".join(traceback.format_exception(error.value))
    assert "secret-bearing" not in rendered
