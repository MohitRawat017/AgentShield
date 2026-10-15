import importlib
import traceback
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pydantic import BaseModel

pytest.importorskip("openai")
openai_client = importlib.import_module("agentshield.providers.openai_client")
provider_errors = importlib.import_module("agentshield.providers.errors")
provider_types = importlib.import_module("agentshield.providers.types")


class _Evaluation(BaseModel):
    accepted: bool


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
