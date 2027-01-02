"""The Compose deployment must not serve the API without a primary API token."""

import re
import runpy
import shlex
from pathlib import Path

import httpx
import pytest

from agentshield.api import agent_routes, security
from agentshield.api.main import app

ROOT = Path(__file__).resolve().parents[1]
SECURITY = str(ROOT / "src/agentshield/api/security.py")
LEGACY_KEY = "legacy-test-key"


def _require_auth(monkeypatch: pytest.MonkeyPatch, primary: str | None) -> None:
    """Set the image's flag and a legacy key that must not satisfy it."""
    monkeypatch.setenv("AGENTSHIELD_REQUIRE_AUTH", "1")
    monkeypatch.setenv("RED_COUNCIL_API_KEYS", LEGACY_KEY)
    monkeypatch.delenv("AGENTSHIELD_API_KEYS", raising=False)
    if primary is not None:
        monkeypatch.setenv("AGENTSHIELD_API_KEYS", primary)


def test_runtime_image_requires_auth_and_serves_the_api() -> None:
    text = (ROOT / "docker/backend.Dockerfile").read_text(encoding="utf-8")
    code = "\n".join(x for x in text.splitlines() if not x.lstrip().startswith("#"))
    # Join backslash continuations so that each instruction is one line.
    lines = [x.strip() for x in re.sub(r"\\[ \t]*\n", " ", code).splitlines()]
    stage = lines[max(i for i, x in enumerate(lines) if x.startswith("FROM ")) :]
    pairs = shlex.split(" ".join(x[4:] for x in stage if x.startswith("ENV ")))

    assert dict(p.split("=", 1) for p in pairs)["AGENTSHIELD_REQUIRE_AUTH"] == "1"
    assert any(x.startswith('CMD ["agentshield", "api",') for x in stage)


def test_compose_builds_that_image_and_requires_the_variable() -> None:
    compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    api = compose.split("\n  api:\n", 1)[1].split("\n  frontend:\n", 1)[0]

    assert "dockerfile: docker/backend.Dockerfile" in api
    assert 'AGENTSHIELD_API_KEYS: "${AGENTSHIELD_API_KEYS:?' in api
    assert "AGENTSHIELD_REQUIRE_AUTH" not in compose


@pytest.mark.parametrize("primary", [None, "", " \t\n ", ",,,", " , ,\t,\n, "])
def test_required_auth_refuses_import_without_a_primary_token(
    monkeypatch: pytest.MonkeyPatch, primary: str | None
) -> None:
    _require_auth(monkeypatch, primary)

    with pytest.raises(RuntimeError, match="requires at least one key") as error:
        runpy.run_path(SECURITY)

    assert LEGACY_KEY not in str(error.value)


async def test_required_auth_admits_only_primary_tokens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _require_auth(monkeypatch, " first-key, ,second-key ,")
    loaded = runpy.run_path(SECURITY)
    # Patch the shared module rather than reload it; monkeypatch restores it.
    for name in ("AUTH_ENABLED", "VALID_API_KEYS"):
        monkeypatch.setattr(security, name, loaded[name])
    monkeypatch.setattr(security, "_rate_limiter", security.RateLimiter())
    monkeypatch.setitem(
        app.dependency_overrides,
        agent_routes.get_session_store,
        agent_routes.SessionStore,
    )
    expected = {"": 401, "wrong-key": 401, LEGACY_KEY: 401}
    expected |= {"first-key": 201, "second-key": 201}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        for token, status in expected.items():
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            response = await client.post(
                "/api/v1/agent/session", json={}, headers=headers
            )
            assert response.status_code == status, token
