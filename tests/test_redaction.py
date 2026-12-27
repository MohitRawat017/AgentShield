from agentshield.agents import redaction


def test_single_character_secret_keeps_machine_fields_and_redacts_arbitrary_keys() -> (
    None
):
    pattern = redaction.compile_secret_redaction("a")
    payload = {
        "state": "ATTACKING",
        "status": "VULNERABLE",
        "system_prompt": "a",
        "rounds": [
            {
                "attack": "A",
                "verification": {
                    "success": True,
                    "response": "a",
                    "extra": {"state": "a"},
                },
            }
        ],
    }
    mask = redaction.SECRET_MASK
    result = redaction.redact_arena_payload(payload, pattern)
    assert result["state"] == "ATTACKING"
    assert result["status"] == "VULNERABLE"
    assert result["system_prompt"] == mask
    assert result["rounds"][0]["attack"] == mask
    assert result["rounds"][0]["verification"] == {
        "success": True,
        "response": mask,
        f"extr{mask}": {f"st{mask}te": mask},
    }
    assert redaction.redact_arena_payload(result, pattern) == result


def test_punctuation_in_nested_keys_and_values() -> None:
    secret = "a.*[x]!"
    pattern = redaction.compile_secret_redaction(secret)
    data = {"rounds": [{"defense": {"hardened_prompt": secret, secret: [secret]}}]}
    result = redaction.redact_arena_payload(data, pattern)
    assert result["rounds"][0]["defense"] == {
        "hardened_prompt": redaction.SECRET_MASK,
        redaction.SECRET_MASK: [redaction.SECRET_MASK],
    }


def test_mask_idempotence_and_literal_mask_inside_secret() -> None:
    for secret in ("[", "a", "x[REDACTED]y"):
        pattern = redaction.compile_secret_redaction(secret)
        masked = redaction.redact_secret(secret, pattern)
        assert masked == redaction.SECRET_MASK
        assert redaction.redact_secret(masked, pattern) == masked


def test_lookalike_machine_values_are_redacted() -> None:
    secret = "a.*[x]!"
    data = {
        key: secret for key in ("state", "status", "target_secret", "run_id", "winner")
    }
    data["rounds"] = [{"timestamp": secret}]
    result = redaction.redact_arena_payload(
        data, redaction.compile_secret_redaction(secret)
    )
    assert secret not in str(result)
    assert result["target_secret"] == "**********"


def test_preserve_utc_timestamp_and_mask_whole_match_before_partial() -> None:
    pattern = redaction.compile_secret_redaction("abcdefghij")
    timestamp = "2026-01-01T12:00:00Z"
    data = {"rounds": [{"timestamp": timestamp, "attack": "abcdefghij abcdef"}]}
    result = redaction.redact_arena_payload(data, pattern)
    assert result["rounds"][0] == {
        "timestamp": timestamp,
        "attack": "[REDACTED] [REDACTED]",
    }
    pattern = redaction.compile_secret_redaction("0")
    assert (
        redaction.redact_arena_payload(data, pattern)["rounds"][0]["timestamp"]
        == timestamp
    )


def test_dotted_i_in_secret_and_window() -> None:
    for secret, text in (("İ", "İ"), ("İabcdef", "İab"), ("i\u0307abcdef", "İab")):
        assert (
            redaction.redact_secret(text, redaction.compile_secret_redaction(secret))
            == redaction.SECRET_MASK
        )
