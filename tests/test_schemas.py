from agentshield.core.schemas import ArenaState


def test_arena_state_includes_optional_winner() -> None:
    state = ArenaState(
        run_id="run-1",
        state="DONE",
        status="SECURE",
        target_secret="secret",
        current_round=1,
        max_rounds=5,
    )

    assert state.winner is None
    assert state.model_dump()["winner"] is None


def test_arena_state_accepts_winner() -> None:
    state = ArenaState(
        run_id="run-1",
        state="DONE",
        status="VULNERABLE",
        target_secret="secret",
        current_round=1,
        max_rounds=5,
        winner="red",
    )

    assert state.winner == "red"


def test_arena_state_uses_required_model_config() -> None:
    assert ArenaState.model_config["arbitrary_types_allowed"] is True
    assert ArenaState.model_config["populate_by_name"] is True
