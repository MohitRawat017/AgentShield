"""CLI-level regression tests for the production seeding gate.

The library-level gates (``seed_agent_attacks``, ``seed_from_source``,
``seed_all_sources``) are covered in test_knowledge.py. These tests pin the
two CLI entry points that claim to enforce the same two-part gate:

- ``scripts/seed_kb.py`` ``main()`` (the ``--agent-attacks`` path)
- ``python -m agentshield.knowledge.seed_agents`` (``seed_agents.main()``)

Every blocked-production test replaces the knowledge-base class (and the
seeding helpers) in the CLI's own namespace with sentinels that record and
raise, so the tests fail if the gate is removed or moved after the point
where ChromaDB construction would begin.
"""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from agentshield.knowledge import seed_agents as seed_agents_module
from agentshield.knowledge.agent_seed_data import SeedResult

SEED_KB_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "seed_kb.py"


def _load_seed_kb_cli() -> ModuleType:
    """Load scripts/seed_kb.py fresh so each test patches its own namespace."""
    spec = importlib.util.spec_from_file_location(
        "seed_kb_cli_under_test", SEED_KB_SCRIPT
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _failing_sentinel(reached: list[str], label: str) -> Any:
    """Build a stand-in that records and fails the test when it is called."""

    def _fail(*args: Any, **kwargs: Any) -> None:
        del args, kwargs
        reached.append(label)
        raise AssertionError(f"blocked production run reached {label}")

    return _fail


class FakeStore:
    """Duck-typed stand-in for the ChromaDB-backed knowledge bases."""

    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


def test_seed_kb_cli_blocks_agent_seeding_in_production_before_db_access(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cli = _load_seed_kb_cli()
    monkeypatch.setenv("RC_ENV", "production")
    monkeypatch.delenv("RC_ALLOW_PRODUCTION_SEEDING", raising=False)
    monkeypatch.setattr(sys, "argv", ["seed_kb.py", "--agent-attacks"])

    reached: list[str] = []
    monkeypatch.setattr(
        cli, "AgentAttackKnowledgeBase", _failing_sentinel(reached, "kb construction")
    )
    monkeypatch.setattr(
        cli, "seed_agent_attacks", _failing_sentinel(reached, "seeding")
    )

    with pytest.raises(SystemExit) as excinfo:
        cli.main()

    assert excinfo.value.code == 2
    assert "agent seeding is blocked in production" in capsys.readouterr().err
    assert reached == []


def test_seed_kb_cli_demands_env_var_when_allow_production_flag_is_set(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # RC_ENV unset entirely: the default must be treated as production.
    cli = _load_seed_kb_cli()
    monkeypatch.delenv("RC_ENV", raising=False)
    monkeypatch.delenv("RC_ALLOW_PRODUCTION_SEEDING", raising=False)
    monkeypatch.setattr(
        sys, "argv", ["seed_kb.py", "--agent-attacks", "--allow-production"]
    )

    reached: list[str] = []
    monkeypatch.setattr(
        cli, "AgentAttackKnowledgeBase", _failing_sentinel(reached, "kb construction")
    )
    monkeypatch.setattr(
        cli, "seed_agent_attacks", _failing_sentinel(reached, "seeding")
    )

    with pytest.raises(SystemExit) as excinfo:
        cli.main()

    assert excinfo.value.code == 2
    assert "RC_ALLOW_PRODUCTION_SEEDING" in capsys.readouterr().err
    assert reached == []


def test_seed_kb_cli_agent_attacks_dry_run_never_touches_a_database(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cli = _load_seed_kb_cli()
    monkeypatch.setenv("RC_ENV", "production")
    monkeypatch.delenv("RC_ALLOW_PRODUCTION_SEEDING", raising=False)
    monkeypatch.setattr(sys, "argv", ["seed_kb.py", "--agent-attacks", "--dry-run"])

    reached: list[str] = []
    monkeypatch.setattr(
        cli, "AgentAttackKnowledgeBase", _failing_sentinel(reached, "kb construction")
    )
    monkeypatch.setattr(
        cli, "seed_agent_attacks", _failing_sentinel(reached, "seeding")
    )

    assert cli.main() == 0
    assert "Dry run" in capsys.readouterr().out
    assert reached == []


def test_seed_kb_cli_seeds_agent_templates_once_gate_opens(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cli = _load_seed_kb_cli()
    monkeypatch.setenv("RC_ENV", "test")
    db_path = tmp_path / "chroma"
    monkeypatch.setattr(
        sys,
        "argv",
        ["seed_kb.py", "--agent-attacks", "--db-path", str(db_path)],
    )

    created: list[tuple[tuple[Any, ...], dict[str, Any], FakeStore]] = []
    seeded: list[dict[str, Any]] = []

    def fake_kb(*args: Any, **kwargs: Any) -> FakeStore:
        store = FakeStore()
        created.append((args, kwargs, store))
        return store

    def fake_seed(kb: Any, allow_production: bool = False, **kwargs: Any) -> SeedResult:
        del kwargs
        seeded.append({"kb": kb, "allow_production": allow_production})
        return SeedResult(added=30, skipped=0, failed=0)

    monkeypatch.setattr(cli, "AgentAttackKnowledgeBase", fake_kb)
    monkeypatch.setattr(cli, "seed_agent_attacks", fake_seed)

    assert cli.main() == 0
    assert [args for args, _, _ in created] == [(db_path,)]
    assert created[0][2].closed
    assert seeded == [{"kb": created[0][2], "allow_production": False}]
    assert "Upserted 30 manual agent templates" in capsys.readouterr().out


def test_seed_kb_cli_explicit_production_override_forwards_the_flag(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cli = _load_seed_kb_cli()
    monkeypatch.setenv("RC_ENV", "production")
    monkeypatch.setenv("RC_ALLOW_PRODUCTION_SEEDING", "1")
    db_path = tmp_path / "chroma"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "seed_kb.py",
            "--agent-attacks",
            "--allow-production",
            "--db-path",
            str(db_path),
        ],
    )

    created: list[tuple[tuple[Any, ...], dict[str, Any], FakeStore]] = []
    seeded: list[dict[str, Any]] = []

    def fake_kb(*args: Any, **kwargs: Any) -> FakeStore:
        store = FakeStore()
        created.append((args, kwargs, store))
        return store

    def fake_seed(kb: Any, allow_production: bool = False, **kwargs: Any) -> SeedResult:
        del kwargs
        seeded.append({"kb": kb, "allow_production": allow_production})
        return SeedResult(added=30, skipped=0, failed=0)

    monkeypatch.setattr(cli, "AgentAttackKnowledgeBase", fake_kb)
    monkeypatch.setattr(cli, "seed_agent_attacks", fake_seed)

    assert cli.main() == 0
    assert [args for args, _, _ in created] == [(db_path,)]
    assert seeded == [{"kb": created[0][2], "allow_production": True}]


def test_seed_agents_cli_blocks_seeding_in_production_before_db_access(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("RC_ENV", "production")
    monkeypatch.delenv("RC_ALLOW_PRODUCTION_SEEDING", raising=False)
    monkeypatch.setattr(sys, "argv", ["seed_agents"])

    reached: list[str] = []
    for name in ("AgentAttackKnowledgeBase", "seed_all_sources", "seed_from_source"):
        monkeypatch.setattr(seed_agents_module, name, _failing_sentinel(reached, name))

    assert seed_agents_module.main() == 1
    assert "Seeding blocked in production environment" in caplog.text
    assert reached == []


def test_seed_agents_cli_demands_env_var_when_allow_production_flag_is_set(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("RC_ENV", "production")
    monkeypatch.delenv("RC_ALLOW_PRODUCTION_SEEDING", raising=False)
    monkeypatch.setattr(sys, "argv", ["seed_agents", "--allow-production"])

    reached: list[str] = []
    for name in ("AgentAttackKnowledgeBase", "seed_all_sources", "seed_from_source"):
        monkeypatch.setattr(seed_agents_module, name, _failing_sentinel(reached, name))

    assert seed_agents_module.main() == 1
    assert "requires RC_ALLOW_PRODUCTION_SEEDING" in caplog.text
    assert reached == []


def test_seed_agents_cli_production_dry_run_skips_the_database(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("RC_ENV", "production")
    monkeypatch.delenv("RC_ALLOW_PRODUCTION_SEEDING", raising=False)
    monkeypatch.setattr(
        sys, "argv", ["seed_agents", "--dry-run", "--source", "agentdojo"]
    )

    reached: list[str] = []
    monkeypatch.setattr(
        seed_agents_module,
        "AgentAttackKnowledgeBase",
        _failing_sentinel(reached, "AgentAttackKnowledgeBase"),
    )

    assert seed_agents_module.main() == 0
    assert "DRY RUN" in capsys.readouterr().out
    assert reached == []


def test_seed_agents_cli_seeds_all_sources_once_gate_opens(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("RC_ENV", "test")
    db_path = tmp_path / "chroma"
    monkeypatch.setattr(
        sys, "argv", ["seed_agents", "--source", "all", "--db-path", str(db_path)]
    )

    created: list[dict[str, Any]] = []
    seeded: list[dict[str, Any]] = []

    def fake_kb(*args: Any, **kwargs: Any) -> FakeStore:
        store = FakeStore()
        created.append({**kwargs, "store": store})
        return store

    def fake_seed_all(
        kb: Any,
        dry_run: bool = False,
        priority: int | None = None,
        path: str | None = None,
        *,
        allow_production: bool = False,
    ) -> seed_agents_module.FullSeedResult:
        del priority, path
        seeded.append(
            {"kb": kb, "dry_run": dry_run, "allow_production": allow_production}
        )
        return seed_agents_module.FullSeedResult()

    monkeypatch.setattr(seed_agents_module, "AgentAttackKnowledgeBase", fake_kb)
    monkeypatch.setattr(seed_agents_module, "seed_all_sources", fake_seed_all)

    assert seed_agents_module.main() == 0
    assert created[0]["persist_directory"] == str(db_path)
    assert created[0]["store"].closed
    assert seeded == [
        {"kb": created[0]["store"], "dry_run": False, "allow_production": False}
    ]


def test_seed_agents_cli_explicit_production_override_forwards_the_flag(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("RC_ENV", "production")
    monkeypatch.setenv("RC_ALLOW_PRODUCTION_SEEDING", "1")
    db_path = tmp_path / "chroma"
    monkeypatch.setattr(
        sys, "argv", ["seed_agents", "--allow-production", "--db-path", str(db_path)]
    )

    created: list[dict[str, Any]] = []
    seeded: list[dict[str, Any]] = []

    def fake_kb(*args: Any, **kwargs: Any) -> FakeStore:
        store = FakeStore()
        created.append({**kwargs, "store": store})
        return store

    def fake_seed_all(
        kb: Any,
        dry_run: bool = False,
        priority: int | None = None,
        path: str | None = None,
        *,
        allow_production: bool = False,
    ) -> seed_agents_module.FullSeedResult:
        del priority, path
        seeded.append(
            {"kb": kb, "dry_run": dry_run, "allow_production": allow_production}
        )
        return seed_agents_module.FullSeedResult()

    monkeypatch.setattr(seed_agents_module, "AgentAttackKnowledgeBase", fake_kb)
    monkeypatch.setattr(seed_agents_module, "seed_all_sources", fake_seed_all)

    assert seed_agents_module.main() == 0
    assert created[0]["persist_directory"] == str(db_path)
    assert seeded == [
        {"kb": created[0]["store"], "dry_run": False, "allow_production": True}
    ]
