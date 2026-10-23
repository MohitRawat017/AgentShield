"""Tests for the legacy role-settings environment vocabulary."""

import pytest

from agentshield.providers import types as provider_types
from agentshield.providers.types import AgentRole


def _clear_token_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RC_JUDGE_MAX_OUTPUT_TOKENS", raising=False)
    monkeypatch.delenv("RC_JUDGE_MAX_TOKENS", raising=False)


def test_role_env_prefers_canonical_max_output_tokens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_token_env(monkeypatch)
    monkeypatch.setenv("RC_JUDGE_MAX_TOKENS", "128")
    monkeypatch.setenv("RC_JUDGE_MAX_OUTPUT_TOKENS", "512")

    assert provider_types._env_max_output_tokens(AgentRole.JUDGE) == 512


def test_role_env_falls_back_to_deprecated_max_tokens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_token_env(monkeypatch)
    monkeypatch.setenv("RC_JUDGE_MAX_TOKENS", "128")

    assert provider_types._env_max_output_tokens(AgentRole.JUDGE) == 128


def test_role_env_defaults_token_budget_when_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_token_env(monkeypatch)

    assert provider_types._env_max_output_tokens(AgentRole.JUDGE) == 1024
