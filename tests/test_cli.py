import subprocess
import sys
import types
from unittest.mock import MagicMock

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


def _install_fake_uvicorn(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    """Stub the uvicorn module so the api command stays offline in tests."""
    fake_uvicorn = types.ModuleType("uvicorn")
    fake_uvicorn.run = MagicMock()
    monkeypatch.setitem(sys.modules, "uvicorn", fake_uvicorn)
    return fake_uvicorn.run


def test_offline_demo_is_repeatable(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _forbid_subprocess(monkeypatch)
    for _ in range(2):
        assert _invoke(monkeypatch, "demo") == 0
        output = capsys.readouterr().out
        assert "Rejected an empty message" in output
        assert output.count("<img") == 1
        assert output.count("<strong>ready</strong>") == 2
        assert "blocked the next" in output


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


def test_dashboard_reports_unavailable(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _forbid_subprocess(monkeypatch)
    code = _invoke(monkeypatch, "dashboard")
    out = capsys.readouterr().out
    assert code == 1
    assert "dashboard is not available" in out
    assert "--help" in out


def test_api_starts_uvicorn_with_defaults(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _forbid_subprocess(monkeypatch)
    uvicorn_run = _install_fake_uvicorn(monkeypatch)
    code = _invoke(monkeypatch, "api")
    out = capsys.readouterr().out
    assert code == 0
    assert out == ""
    uvicorn_run.assert_called_once_with(
        "agentshield.api.main:app",
        host="127.0.0.1",
        port=8000,
        reload=False,
    )


@pytest.mark.parametrize("port", [9000, 8501, 0])
def test_api_honors_host_port_and_verbose(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], port: int
) -> None:
    _forbid_subprocess(monkeypatch)
    uvicorn_run = _install_fake_uvicorn(monkeypatch)
    code = _invoke(monkeypatch, "api", "--host", "127.0.0.1", "--port", str(port), "-v")
    out = capsys.readouterr().out
    assert code == 0
    assert f"Starting API server on 127.0.0.1:{port}" in out
    uvicorn_run.assert_called_once_with(
        "agentshield.api.main:app",
        host="127.0.0.1",
        port=port,
        reload=True,
    )


def test_server_options_still_parse(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code = _invoke(
        monkeypatch, "dashboard", "--host", "127.0.0.1", "--port", "9000", "-v"
    )
    out = capsys.readouterr().out
    assert code == 1
    assert "dashboard is not available" in out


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
