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
    assert config.providers["gemini_default"].api_version == "v1"


def test_config_rejects_invalid_runtime_override() -> None:
    with pytest.raises(ConfigurationError, match="invalid"):
        load_config(environ={}, overrides={"judge": {"temperature": 3.0}})


def test_config_rejects_unknown_environment_key() -> None:
    with pytest.raises(ConfigurationError, match="Unknown arena configuration"):
        load_config(environ={"RC_UNRECOGNIZED__VALUE": "1"})
