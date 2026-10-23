import subprocess
import sys

import pytest

from agentshield import __version__, cli


def _invoke(monkeypatch: pytest.MonkeyPatch, *args: str) -> int:
    monkeypatch.setattr(sys, "argv", ["agentshield", *args])
    return cli.main()


def _forbid_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fail(*cmd: object, **kwargs: object) -> int:
        raise AssertionError(f"must not spawn a subprocess: {cmd}")

    for func in ("call", "run", "Popen"):
        monkeypatch.setattr(subprocess, func, _fail)


def test_default_invocation_shows_help(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _forbid_subprocess(monkeypatch)
    code = _invoke(monkeypatch)
    out = capsys.readouterr().out
    assert code == 1
    assert "usage:" in out
    assert "agentshield" in out
    assert "streamlit" not in out.lower()


def test_dashboard_reports_pending_migration(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _forbid_subprocess(monkeypatch)
    code = _invoke(monkeypatch, "dashboard")
    out = capsys.readouterr().out
    assert code == 1
    assert "dashboard has not been migrated" in out
    assert "--help" in out


def test_api_reports_pending_migration(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code = _invoke(monkeypatch, "api")
    out = capsys.readouterr().out
    assert code == 1
    assert "API server has not been migrated" in out
    assert "--help" in out


def test_server_options_still_parse(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code = _invoke(
        monkeypatch, "dashboard", "--host", "127.0.0.1", "--port", "9000", "-v"
    )
    out = capsys.readouterr().out
    assert code == 1
    assert "dashboard has not been migrated" in out


def test_version_reports_version(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code = _invoke(monkeypatch, "version")
    out = capsys.readouterr().out
    assert code == 0
    assert f"AgentShield v{__version__}" in out


def test_unknown_command_exits_nonzero(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["agentshield", "bogus"])
    with pytest.raises(SystemExit) as excinfo:
        cli.main()
    assert excinfo.value.code == 2
    assert "invalid choice" in capsys.readouterr().err
