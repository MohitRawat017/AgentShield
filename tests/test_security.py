import pytest

from agentshield.core import security


@pytest.fixture(autouse=True)
def reset_rate_limit_state() -> None:
    security._RATE_LIMITS.clear()
    security._LAST_CLEANUP = 0.0


def test_fixed_window_limit_and_reset(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 100.0
    monkeypatch.setattr(security.time, "monotonic", lambda: now)

    assert all(security.check_rate_limit("client-a") for _ in range(50))
    assert security.check_rate_limit("client-a") is False

    now = 160.1
    assert security.check_rate_limit("client-a") is True


def test_fixed_window_is_independent_per_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(security.time, "monotonic", lambda: 10.0)

    assert all(security.check_rate_limit("client-a") for _ in range(50))
    assert security.check_rate_limit("client-a") is False
    assert security.check_rate_limit("client-b") is True


def test_validate_input_rejects_whitespace_and_trims_valid_input() -> None:
    with pytest.raises(ValueError, match="empty"):
        security.validate_input(" \t\n ")
    assert security.validate_input("  prompt  ") == "prompt"


def test_sanitize_output_removes_unsafe_markup_and_keeps_safe_formatting() -> None:
    cleaned = security.sanitize_output(
        '<script>alert("xss")</script><b>safe</b><img src=x onerror=alert(1)>'
    )

    assert "<script" not in cleaned.lower()
    assert "<img" not in cleaned.lower()
    assert "onerror" not in cleaned.lower()
    assert "<b>safe</b>" in cleaned
    assert security.sanitize_output("") == ""
