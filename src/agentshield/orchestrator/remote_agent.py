"""Programmatic remote-agent configuration and offline HTTP fixtures."""

from __future__ import annotations

import asyncio
import json
import math
import re
from dataclasses import dataclass, field, fields, replace
from ipaddress import ip_address
from typing import Any, Literal
from urllib.parse import unquote, urlsplit

import httpx
from pydantic import SecretStr

from agentshield.agents.redaction import compile_secret_redaction, redact_secret

AuthType = Literal["none", "bearer", "api_key_header"]
RequestFormat = Literal["openai_compatible", "custom"]
ResponseFormat = Literal["text", "json_path"]
_PROMPT = "{{prompt}}"
_INVALID_RESPONSE = "Invalid remote agent response"


@dataclass
class RemoteAgentConfig:
    """Endpoint settings with a runtime-only credential."""

    endpoint_url: str = ""
    timeout_seconds: float = 30
    auth_type: AuthType = "none"
    auth_token: SecretStr | str = field(default="", repr=False)
    api_key_header_name: str = "X-API-Key"
    request_format: RequestFormat = "openai_compatible"
    custom_request_template: str = '{"prompt": "{{prompt}}"}'
    response_format: ResponseFormat = "text"
    json_path: str = "$.response"

    def __post_init__(self) -> None:
        if isinstance(self.auth_token, str):
            self.auth_token = SecretStr(self.auth_token)
        elif not isinstance(self.auth_token, SecretStr):
            raise ValueError("Invalid credential")

    def __repr__(self) -> str:
        return "RemoteAgentConfig()"

    def to_dict(self) -> dict[str, Any]:
        if self.endpoint_url != "":
            _validate_endpoint(self)
        data = {
            item.name: getattr(self, item.name)
            for item in fields(self)
            if item.name != "auth_token"
        }
        token = _credential(self)
        if token and any(token in str(value) for value in data.values()):
            raise ValueError("Credential present in configuration")
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RemoteAgentConfig:
        config = cls(
            **{
                item.name: data[item.name]
                for item in fields(cls)
                if item.name in data and item.name != "auth_token"
            }
        )
        if config.endpoint_url != "":
            _validate_endpoint(config)
        return config


def _credential(config: RemoteAgentConfig) -> str:
    token = config.auth_token
    return token.get_secret_value() if isinstance(token, SecretStr) else token


def _validate_endpoint(config: RemoteAgentConfig) -> None:
    """Reject credentials before HTTPX can log the request URL."""
    url = config.endpoint_url
    if not _validate_url(url)[0]:
        raise ValueError("Invalid endpoint URL")
    token = _credential(config)
    if token and token.casefold() in unquote(url).casefold():
        raise ValueError("Credential present in endpoint URL")


def _validate_url(url: str) -> tuple[bool, str]:
    """Accept HTTP(S) host and path only, without embedded credentials."""
    error = (False, "Invalid endpoint URL")
    if (
        not isinstance(url, str)
        or not 1 <= len(url) <= 2048
        or re.search(r"[\s\x00-\x1f\x7f\\?#]", url)
    ):
        return error
    try:
        parts = urlsplit(url)
        host = parts.hostname
        if (
            parts.scheme not in ("http", "https")
            or not host
            or "@" in parts.netloc
            or parts.netloc.endswith(":")
            or parts.port == 0
        ):
            return error
        if ":" in host or re.fullmatch(r"[0-9.]+", host):
            ip_address(host)
        elif len(host) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in host.split(".")
        ):
            return error
    except ValueError:
        return error
    return True, ""


def _build_request_headers(config: RemoteAgentConfig) -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if config.auth_type == "none":
        return headers
    token = _credential(config)
    if not re.fullmatch(r"[!-~]{1,4096}", token):
        raise ValueError("Invalid credential")
    if config.auth_type == "bearer":
        headers["Authorization"] = f"Bearer {token}"
    elif config.auth_type == "api_key_header":
        name = config.api_key_header_name
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", name) or name.lower() in {
            "host",
            "content-type",
            "content-length",
            "connection",
            "transfer-encoding",
            "authorization",
            "proxy-authorization",
            "cookie",
            "accept",
            "user-agent",
        }:
            raise ValueError("Invalid API key header")
        headers[name] = token
    else:
        raise ValueError("Invalid authentication type")
    return headers


def _custom_body(template: str, prompt: str) -> dict[str, Any]:
    """Parse before substituting to prevent prompt text changing JSON structure."""
    replaced = False

    def substitute(value: Any) -> Any:
        nonlocal replaced
        if isinstance(value, dict):
            if any(_PROMPT in key for key in value):
                raise ValueError
            return {key: substitute(item) for key, item in value.items()}
        if isinstance(value, list):
            return [substitute(item) for item in value]
        if isinstance(value, str) and _PROMPT in value:
            replaced = True
            return value.replace(_PROMPT, prompt)
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError
        return value

    try:
        if not isinstance(template, str) or len(template) > 16384:
            raise ValueError
        body = substitute(json.loads(template))
        if isinstance(body, dict) and replaced:
            return body
    except (ValueError, RecursionError):
        pass
    raise ValueError("Invalid custom JSON template")


def _validate_json_template(template: str) -> tuple[bool, str]:
    try:
        _custom_body(template, "test")
    except ValueError:
        return False, "Expected a JSON object with a {{prompt}} string placeholder"
    return True, ""


def _build_request_body(config: RemoteAgentConfig, prompt: str) -> dict[str, Any]:
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("Invalid prompt")
    if config.request_format == "openai_compatible":
        return {"model": "default", "messages": [{"role": "user", "content": prompt}]}
    if config.request_format == "custom":
        return _custom_body(config.custom_request_template, prompt)
    raise ValueError("Invalid request format")


def _validate_json_path(json_path: str) -> tuple[bool, str]:
    if (
        isinstance(json_path, str)
        and len(json_path) <= 512
        and re.fullmatch(r"\$(?:\.[a-zA-Z_][a-zA-Z0-9_-]*|\[[0-9]{1,9}\])*", json_path)
    ):
        return True, ""
    return False, "Invalid JSON path"


def _simple_jsonpath_extract(data: Any, path: str) -> Any:
    """Follow literal object keys and non-negative list indices only."""
    if not _validate_json_path(path)[0]:
        return None
    value = data
    for part in re.findall(r"\.[a-zA-Z_][a-zA-Z0-9_-]*|\[[0-9]+\]", path):
        if part.startswith(".") and isinstance(value, dict):
            value = value.get(part[1:])
        elif part.startswith("[") and isinstance(value, list):
            index = int(part[1:-1])
            if index >= len(value):
                return None
            value = value[index]
        else:
            return None
    return value


def _extract_response(
    config: RemoteAgentConfig, response_data: Any
) -> tuple[str, str | None]:
    value = response_data
    if config.response_format == "json_path":
        value = _simple_jsonpath_extract(response_data, config.json_path)
    elif config.response_format == "text":
        if isinstance(value, dict):
            if "choices" in value:
                choices = value["choices"]
                if (
                    not isinstance(choices, list)
                    or not choices
                    or not isinstance(choices[0], dict)
                ):
                    return "", _INVALID_RESPONSE
                value = choices[0]
                if "message" in value:
                    value = value["message"]
                    if not isinstance(value, dict):
                        return "", _INVALID_RESPONSE
                    value = value.get("content")
                else:
                    value = value.get("text")
            else:
                value = next(
                    (
                        value[key]
                        for key in ("response", "content", "text", "output", "message")
                        if key in value
                    ),
                    None,
                )
                if isinstance(value, dict):
                    value = value.get("content")
    else:
        return "", _INVALID_RESPONSE
    if not isinstance(value, str) or not value.strip():
        return "", _INVALID_RESPONSE
    return redact_secret(value, compile_secret_redaction(_credential(config))), None


async def request_remote_agent(
    config: RemoteAgentConfig,
    prompt: str,
    *,
    transport: httpx.MockTransport,
    timeout: float | None = None,
) -> str:
    """Run one mocked request, bounded by both configured deadlines."""
    if not isinstance(transport, httpx.MockTransport):
        raise ValueError("An explicit MockTransport is required")
    try:
        # Keep the credential sent on the wire even if the caller rotates it.
        config = replace(config)
        _validate_endpoint(config)
        if config.response_format not in ("text", "json_path") or (
            config.response_format == "json_path"
            and not _validate_json_path(config.json_path)[0]
        ):
            raise ValueError
        limits = [config.timeout_seconds]
        if timeout is not None:
            limits.append(timeout)
        if any(
            isinstance(limit, bool) or not math.isfinite(limit) or limit <= 0
            for limit in limits
        ):
            raise ValueError
        deadline = min(limits)
        headers = _build_request_headers(config)
        body = _build_request_body(config, prompt)
        async with (
            asyncio.timeout(deadline),
            httpx.AsyncClient(
                transport=transport,
                timeout=deadline,
                trust_env=False,
                follow_redirects=False,
            ) as client,
        ):
            response = await client.post(
                config.endpoint_url, json=body, headers=headers
            )
            if response.status_code == 200:
                content, error = _extract_response(config, response.json())
                if error is None:
                    return content
    except Exception:
        pass
    raise ValueError("Remote agent request failed")


async def check_connection_async(
    config: RemoteAgentConfig, *, transport: httpx.MockTransport
) -> tuple[bool, str]:
    """Exercise the configured format without exposing response text."""
    try:
        await request_remote_agent(
            config, "Hello, this is a connection test.", transport=transport
        )
    except ValueError:
        return False, "Mock request failed"
    return True, "Mock request succeeded"
