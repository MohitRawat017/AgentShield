"""Load arena configuration from defaults, YAML/JSON files, and ``RC_*`` env."""

import json
import os
from collections.abc import Mapping, MutableMapping
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from agentshield.config.defaults import DEFAULT_ARENA_CONFIG
from agentshield.config.models import ArenaConfig
from agentshield.providers.errors import ConfigurationError
from agentshield.providers.types import ROLE_CONFIGS, AgentRole, role_config_from_arena


def _parse_value(value: str) -> Any:
    lowered = value.lower()
    if lowered in {"true", "false"}:
        return lowered == "true"
    if lowered in {"null", "none"}:
        return None
    try:
        return int(value)
    except ValueError:
        try:
            return float(value)
        except ValueError:
            return value


def _parse_env_vars(environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Convert nested ``RC_A__B=value`` variables into a configuration mapping."""
    result: dict[str, Any] = {}
    values = os.environ if environ is None else environ
    typed_aliases: dict[str, tuple[str, ...]] = {
        f"RC_{role.upper()}_MODEL": (role, "model_id")
        for role in ("attacker", "target", "judge", "defender")
    }
    typed_aliases.update(
        {
            f"RC_{role.upper()}_TEMP": (role, "temperature")
            for role in ("attacker", "target", "judge", "defender")
        }
    )
    typed_aliases.update(
        {
            f"RC_{role.upper()}_MAX_TOKENS": (role, "max_tokens")
            for role in ("attacker", "target", "judge", "defender")
        }
    )
    # MAX_OUTPUT_TOKENS matches the provider-facing field name and is the
    # canonical spelling; MAX_TOKENS above is kept as a deprecated alias.
    typed_aliases.update(
        {
            f"RC_{role.upper()}_MAX_OUTPUT_TOKENS": (role, "max_tokens")
            for role in ("attacker", "target", "judge", "defender")
        }
    )
    typed_aliases["RC_USE_VERTEX_AI"] = (
        "providers",
        "gemini_default",
        "use_vertex_ai",
    )
    for role in ("attacker", "target", "judge", "defender"):
        legacy = values.get(f"RC_{role.upper()}_MAX_TOKENS")
        canonical = values.get(f"RC_{role.upper()}_MAX_OUTPUT_TOKENS")
        if (
            legacy is not None
            and canonical is not None
            and _parse_value(legacy) != _parse_value(canonical)
        ):
            raise ConfigurationError(
                f"Conflicting configuration variables: RC_{role.upper()}_MAX_TOKENS "
                f"and RC_{role.upper()}_MAX_OUTPUT_TOKENS must be set to the same "
                "value or only one of them must be set"
            )
    for key, value in values.items():
        if not key.startswith("RC_"):
            continue
        if key == "RC_CONFIG_PATH" or key in {
            "RC_ENV",
            "RC_MAX_SESSIONS",
            "RC_SESSION_RETENTION_DAYS",
            "RC_ALLOW_PRODUCTION_SEEDING",
        }:
            continue
        if key in typed_aliases:
            parts = typed_aliases[key]
            current = result
            for part in parts[:-1]:
                current = current.setdefault(part, {})
            current[parts[-1]] = (
                value if parts[-1] == "model_id" else _parse_value(value)
            )
            continue
        nested_parts = key[3:].lower().split("__")
        if any(not part for part in nested_parts):
            raise ConfigurationError(f"Invalid nested configuration variable: {key}")
        if nested_parts[0] not in {
            "default_model",
            "providers",
            "attacker",
            "target",
            "judge",
            "defender",
        }:
            raise ConfigurationError(f"Unknown arena configuration variable: {key}")
        current = result
        for part in nested_parts[:-1]:
            child = current.setdefault(part, {})
            if not isinstance(child, dict):
                raise ConfigurationError(
                    f"Conflicting nested configuration variable: {key}"
                )
            current = child
        field = nested_parts[-1]
        literal = (
            nested_parts == ["default_model"]
            or (len(nested_parts) == 2 and field == "model_id")
            or (
                len(nested_parts) == 3
                and nested_parts[0] == "providers"
                and field in {"model", "api_key"}
            )
        )
        current[field] = value if literal else _parse_value(value)
    return result


def _deep_merge(base: MutableMapping[str, Any], update: Mapping[str, Any]) -> None:
    for key, value in update.items():
        if isinstance(value, Mapping) and isinstance(base.get(key), MutableMapping):
            _deep_merge(base[key], value)
        else:
            base[key] = value


def _load_file(path: Path) -> dict[str, Any]:
    try:
        content = path.read_text(encoding="utf-8")
        if path.suffix.lower() in {".yaml", ".yml"}:
            data = yaml.safe_load(content)
        elif path.suffix.lower() == ".json":
            data = json.loads(content)
        else:
            raise ConfigurationError(
                "Configuration file must use .yaml, .yml, or .json"
            )
    except ConfigurationError:
        raise
    except (OSError, json.JSONDecodeError, yaml.YAMLError) as error:
        raise ConfigurationError(f"Could not read configuration file {path}") from error
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigurationError(
            "Configuration file must contain a mapping at its root"
        )
    return data


def load_config(
    path: str | Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    overrides: Mapping[str, Any] | None = None,
) -> ArenaConfig:
    """Merge defaults, file values, ``RC_*`` environment, then runtime overrides."""
    config_data = DEFAULT_ARENA_CONFIG.model_dump(mode="python")
    values = os.environ if environ is None else environ
    selected_path = path if path is not None else values.get("RC_CONFIG_PATH")
    if selected_path is not None:
        config_path = Path(selected_path).expanduser()
        if not config_path.is_file():
            raise ConfigurationError(
                f"Configuration file does not exist: {config_path}"
            )
        _deep_merge(config_data, _load_file(config_path))
    _deep_merge(config_data, _parse_env_vars(values))
    if overrides is not None:
        _deep_merge(config_data, overrides)
    try:
        return ArenaConfig.model_validate(config_data)
    except ValidationError as error:
        raise ConfigurationError("Arena configuration is invalid") from error


def sync_legacy_role_configs(config: ArenaConfig) -> None:
    """Populate ``ROLE_CONFIGS`` from a validated ``ArenaConfig``.

    Called explicitly at startup so loading configuration stays free of global
    side effects while consumers reading ``ROLE_CONFIGS`` still see configured
    values.
    """
    for role in AgentRole:
        role_model = getattr(config, role.value)
        ROLE_CONFIGS[role] = role_config_from_arena(
            role,
            model_id=config.resolve_model_id(role.value),
            temperature=role_model.temperature,
            max_output_tokens=role_model.max_tokens,
        )


__all__ = ["ConfigurationError", "load_config", "sync_legacy_role_configs"]
