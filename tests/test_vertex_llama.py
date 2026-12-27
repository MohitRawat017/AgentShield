import traceback
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from pydantic import BaseModel

from agentshield.providers.errors import (
    ConfigurationError,
    GeminiClientError,
    RateLimitError,
    SafetyBlockedError,
)
from agentshield.providers.types import AgentRole, RoleConfig
from agentshield.providers.vertex_llama import VertexAILlamaClient


class _Evaluation(BaseModel):
    score: int


def _client(
    model_id: str = "llama-4-scout-17b-16e-instruct-maas",
) -> VertexAILlamaClient:
    client = object.__new__(VertexAILlamaClient)
    client.project_id = "test-project"
    client.location = "us-east5"
    client.model_id = model_id
    client.llama_guard_enabled = True
    client.role_config = RoleConfig(role=AgentRole.JUDGE, model_id=model_id)
    client.timeout = 10.0
    client.max_retries = 0
    client.endpoint = "https://us-east5-aiplatform.googleapis.com/test"
    return client


def test_payload_uses_vertex_model_namespace_and_omits_unsupported_guard() -> None:
    client = _client()

    payload = client._payload(
        [{"role": "user", "content": "evaluate"}], client.role_config
    )

    assert payload["model"] == "meta/llama-4-scout-17b-16e-instruct-maas"
    assert "extra_body" not in payload


def test_payload_keeps_guard_setting_for_models_that_support_it() -> None:
    client = _client("llama-3.3-70b-instruct-maas")
    config = RoleConfig(role=AgentRole.TARGET, model_id=client.model_id)

    payload = client._payload([{"role": "user", "content": "test"}], config)

    assert payload["model"] == "meta/llama-3.3-70b-instruct-maas"
    assert payload["extra_body"]["google"]["model_safety_settings"]["enabled"]


@pytest.mark.asyncio
async def test_vertex_structured_request_includes_schema_and_validates_response() -> (
    None
):
    client = _client()
    client._post = AsyncMock(
        return_value={"choices": [{"message": {"content": '{"score": 7}'}}]}
    )

    result = await client.generate_structured_evaluation("judge this", _Evaluation)

    assert result == _Evaluation(score=7)
    payload = client._post.await_args.args[0]
    schema_prompt = payload["messages"][0]["content"]
    assert '"properties": {"score"' in schema_prompt
    assert payload["response_format"] == {"type": "json_object"}


@pytest.mark.asyncio
async def test_vertex_structured_request_rejects_schema_invalid_json() -> None:
    client = _client()
    client._post = AsyncMock(
        return_value={
            "choices": [{"message": {"content": '{"score":"private-sentinel"}'}}]
        }
    )

    with pytest.raises(GeminiClientError, match="invalid structured output") as error:
        await client.generate_structured_evaluation("judge this", _Evaluation)
    assert "private-sentinel" not in "".join(traceback.format_exception(error.value))


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["connection", "json", "stream"])
async def test_vertex_transport_traceback_hides_private_details(
    monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    client = _client()
    monkeypatch.setattr(
        "agentshield.providers.vertex_llama.asyncio.to_thread",
        AsyncMock(return_value="adc-token"),
    )
    transport = MagicMock()
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: transport)
    http = transport.__aenter__.return_value
    http.post = AsyncMock()
    if failure == "json":
        http.post.return_value = httpx.Response(200, content=b"invalid")
        http.post.return_value.json = MagicMock(
            side_effect=ValueError("private-sentinel")
        )
    elif failure == "connection":
        http.post.side_effect = httpx.ConnectError("private-sentinel")
    else:
        http.stream = MagicMock(side_effect=httpx.ReadError("private-sentinel"))
    with pytest.raises(GeminiClientError) as error:
        if failure == "stream":
            await anext(client.stream_campaign_content("test"))
        else:
            await client._post({"model": "test"})
    assert "private-sentinel" not in "".join(traceback.format_exception(error.value))


@pytest.mark.asyncio
async def test_vertex_refusal_maps_to_safety_error() -> None:
    client = _client()
    client._post = AsyncMock(
        return_value={
            "choices": [
                {
                    "message": {"refusal": "blocked", "content": ""},
                    "finish_reason": "stop",
                }
            ]
        }
    )

    with pytest.raises(SafetyBlockedError, match="blocked"):
        await client.generate_structured_evaluation("judge this", _Evaluation)


def test_vertex_auth_uses_valid_adc_token() -> None:
    client = _client()
    client.credentials = SimpleNamespace(valid=True, token="adc-token")

    assert client._access_token() == "adc-token"


def test_vertex_auth_load_failure_hides_private_details(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import google.auth

    monkeypatch.setattr(
        google.auth, "default", MagicMock(side_effect=RuntimeError("private-sentinel"))
    )
    with pytest.raises(
        ConfigurationError, match="Application Default Credentials"
    ) as error:
        VertexAILlamaClient(project_id="test-project")
    assert "private-sentinel" not in "".join(traceback.format_exception(error.value))


def test_vertex_auth_refresh_failure_hides_private_details() -> None:
    client = _client()
    client.credentials = SimpleNamespace(
        valid=False,
        token=None,
        refresh=MagicMock(side_effect=RuntimeError("private-sentinel")),
    )
    with pytest.raises(ConfigurationError, match="refresh") as error:
        client._access_token()
    assert "private-sentinel" not in "".join(traceback.format_exception(error.value))


def test_vertex_auth_missing_token_after_refresh() -> None:
    client = _client()
    client.credentials = SimpleNamespace(valid=False, token=None, refresh=MagicMock())
    with pytest.raises(ConfigurationError, match="did not provide an access token"):
        client._access_token()
    client.credentials.refresh.assert_called_once()


def test_vertex_constructor_uses_application_default_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import google.auth

    credentials = SimpleNamespace(valid=True, token="adc-token")
    captured: dict[str, list[str]] = {}

    def fake_default(*, scopes):
        captured["scopes"] = list(scopes)
        return credentials, "credential-project"

    monkeypatch.setattr(google.auth, "default", fake_default)
    client = VertexAILlamaClient(project_id="configured-project")

    assert client.credentials is credentials
    assert "https://www.googleapis.com/auth/cloud-platform" in captured["scopes"]
    assert client.endpoint.startswith(
        "https://us-east5-aiplatform.googleapis.com/v1beta1/projects/"
    )


@pytest.mark.asyncio
async def test_vertex_request_sends_adc_bearer_header_and_maps_rate_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _client()
    client._access_token = lambda: "adc-token"
    captured: dict[str, object] = {}

    async def run_in_thread(function, *args, **kwargs):
        return function(*args, **kwargs)

    monkeypatch.setattr(
        "agentshield.providers.vertex_llama.asyncio.to_thread", run_in_thread
    )

    class _Response:
        status_code = 429
        is_error = True

    class _HTTPClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def post(self, url, *, headers, json):
            captured.update(url=url, headers=headers, payload=json)
            return _Response()

    monkeypatch.setattr(
        "agentshield.providers.vertex_llama.httpx.AsyncClient",
        lambda **kwargs: _HTTPClient(),
    )

    with pytest.raises(RateLimitError, match="rate limit"):
        await client._post({"model": "test"})

    assert captured["headers"] == {"Authorization": "Bearer adc-token"}
    assert captured["payload"] == {"model": "test"}


def test_vertex_rejects_missing_project_before_authentication() -> None:
    with pytest.raises(ConfigurationError, match="project ID"):
        VertexAILlamaClient(project_id=" ")
