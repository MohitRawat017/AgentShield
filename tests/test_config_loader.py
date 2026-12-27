import json

import pytest

from agentshield.config.defaults import DEFAULT_ARENA_CONFIG
from agentshield.config.loader import load_config
from agentshield.providers.errors import ConfigurationError


@pytest.mark.parametrize("suffix", [".yaml", ".json"])
def test_config_file_environment_and_runtime_precedence(tmp_path, suffix: str) -> None:
    file_data = {
        "judge": {"temperature": 0.4},
        "providers": {"gemini_default": {"model": "file-model"}},
    }
    config_path = tmp_path / f"arena{suffix}"
    if suffix == ".json":
        config_path.write_text(json.dumps(file_data), encoding="utf-8")
    else:
        import yaml

        config_path.write_text(yaml.safe_dump(file_data), encoding="utf-8")

    config = load_config(
        config_path,
        environ={
            "RC_JUDGE_TEMP": "0.2",
            "RC_PROVIDERS__GEMINI_DEFAULT__MODEL": "environment-model",
        },
        overrides={"judge": {"temperature": 0.8}},
    )

    assert config.providers["gemini_default"].model == "environment-model"
    assert config.judge.temperature == 0.8


def test_config_uses_defaults_when_no_file_or_environment_is_supplied() -> None:
    config = load_config(environ={})

    assert config == DEFAULT_ARENA_CONFIG
    assert config.default_model is None
    assert config.providers["gemini_default"].api_version == "v1"


@pytest.mark.parametrize("model", ["123", "false", "none", "1.0"])
def test_environment_model_ids_are_strings(model: str) -> None:
    config = load_config(
        environ={
            "RC_DEFAULT_MODEL": model,
            "RC_TARGET_MODEL": model,
            "RC_PROVIDERS__GEMINI_DEFAULT__MODEL": model,
        }
    )
    assert config.default_model == config.target.model_id == model
    assert config.providers["gemini_default"].model == model


@pytest.mark.parametrize(
    "key",
    ["RC_DEFAULT_MODEL", "RC_TARGET_MODEL", "RC_PROVIDERS__GEMINI_DEFAULT__MODEL"],
)
def test_blank_model_ids_are_rejected(key: str) -> None:
    with pytest.raises(ConfigurationError, match="invalid"):
        load_config(environ={key: "  "})


def test_nested_environment_strings_are_limited_to_config_fields() -> None:
    config = load_config(
        environ={
            "RC_TARGET__MODEL_ID": "123",
            "RC_TARGET__EXTRA__MODEL": "123",
            "RC_PROVIDERS__GEMINI_DEFAULT__API_KEY": "none",
        }
    )
    assert config.target.model_id == "123"
    assert config.target.extra["model"] == 123
    key = config.providers["gemini_default"].api_key
    assert key is not None and key.get_secret_value() == "none"


def test_model_precedence_and_provider_scope(tmp_path) -> None:
    path = tmp_path / "config.json"
    path.write_text(
        json.dumps(
            {
                "default_model": "file-default",
                "providers": {"other": {"kind": "gemini", "model": "other-model"}},
                "attacker": {"provider": "other"},
            }
        )
    )
    env = {"RC_DEFAULT_MODEL": "env-default", "RC_TARGET_MODEL": "target-override"}
    assert load_config(path, environ={}).resolve_model_id("judge") == "file-default"
    config = load_config(path, environ=env)
    assert config.resolve_model_id("target") == "target-override"
    assert config.resolve_model_id("judge") == "env-default"
    assert config.resolve_model_id("attacker") == "other-model"
    config = load_config(path, environ=env, overrides={"default_model": "runtime"})
    assert config.resolve_model_id("judge") == "runtime"
    config.providers["gemini_default"].kind = "openai"
    assert config.resolve_model_id("judge") == config.providers["gemini_default"].model
    config = load_config(
        environ={"RC_PROVIDERS__GEMINI_DEFAULT__MODEL": "provider-only"}
    )
    assert config.resolve_model_id("target") == "provider-only"


def test_config_rejects_invalid_runtime_override() -> None:
    with pytest.raises(ConfigurationError, match="invalid"):
        load_config(environ={}, overrides={"judge": {"temperature": 3.0}})


def test_config_rejects_unknown_environment_key() -> None:
    with pytest.raises(ConfigurationError, match="Unknown arena configuration"):
        load_config(environ={"RC_UNRECOGNIZED__VALUE": "1"})


@pytest.mark.parametrize("role", ["attacker", "target", "judge", "defender"])
def test_config_accepts_max_output_tokens_alias(role: str) -> None:
    config = load_config(environ={f"RC_{role.upper()}_MAX_OUTPUT_TOKENS": "256"})

    assert getattr(config, role).max_tokens == 256


@pytest.mark.parametrize("role", ["attacker", "target", "judge", "defender"])
def test_config_accepts_deprecated_max_tokens_alias(role: str) -> None:
    config = load_config(environ={f"RC_{role.upper()}_MAX_TOKENS": "128"})

    assert getattr(config, role).max_tokens == 128


def test_config_rejects_conflicting_token_aliases() -> None:
    with pytest.raises(ConfigurationError, match="RC_JUDGE_MAX_OUTPUT_TOKENS"):
        load_config(
            environ={
                "RC_JUDGE_MAX_TOKENS": "128",
                "RC_JUDGE_MAX_OUTPUT_TOKENS": "256",
            }
        )


def test_config_allows_identical_token_aliases() -> None:
    config = load_config(
        environ={
            "RC_JUDGE_MAX_TOKENS": "256",
            "RC_JUDGE_MAX_OUTPUT_TOKENS": "256",
        }
    )

    assert config.judge.max_tokens == 256


def test_config_applies_each_roles_own_token_spelling() -> None:
    config = load_config(
        environ={
            "RC_ATTACKER_MAX_TOKENS": "512",
            "RC_JUDGE_MAX_OUTPUT_TOKENS": "256",
        }
    )

    assert config.attacker.max_tokens == 512
    assert config.judge.max_tokens == 256


def test_config_rejects_invalid_max_output_tokens_alias() -> None:
    with pytest.raises(ConfigurationError, match="invalid"):
        load_config(environ={"RC_JUDGE_MAX_OUTPUT_TOKENS": "not-a-number"})
