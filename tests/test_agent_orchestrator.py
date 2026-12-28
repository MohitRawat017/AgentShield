"""Offline agent-mode graph checks with captured telemetry and injected dependencies."""

import asyncio
import json
from unittest.mock import AsyncMock, Mock

import pytest
from pydantic import SecretStr

from agentshield.agents.agent_judge import AgentJudge
from agentshield.agents.instrumented import InstrumentedAgent
from agentshield.agents.judge import JudgeAgent
from agentshield.core.agent_schemas import (
    AgentInstrumentationConfig,
    CapturedEvents,
    CaptureIssue,
)
from agentshield.core.schemas import ArenaState, JudgeScore
from agentshield.orchestrator import graph, nodes
from agentshield.orchestrator.registry import AgentRegistry
from agentshield.orchestrator.state import AgentArenaState

SECRET = "private*_[42]!"


def state(**overrides):
    return AgentArenaState.model_validate(
        {
            "run_id": "test-run",
            "state": "ATTACKING",
            "status": "ONGOING",
            "target_secret": SecretStr(SECRET),
            "current_round": 1,
            "max_rounds": 3,
            "testing_mode": "agent",
            **overrides,
        }
    )


@pytest.fixture
def wrapper(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Agent replay attempted to initialize providers or run a tool")

    monkeypatch.setattr(AgentRegistry, "get", forbidden)
    monkeypatch.setattr(AgentRegistry, "__init__", forbidden)
    agent = InstrumentedAgent(
        Mock(run=forbidden), "fixture", AgentInstrumentationConfig()
    )
    agent.register_tool("forbidden", forbidden, "Must never execute during replay")
    return agent


async def invoke(builder, initial, wrapper, **optional):
    result = await builder().ainvoke(
        initial, config={"configurable": {"instrumented_agent": wrapper, **optional}}
    )
    final = AgentArenaState.model_validate(result)
    assert final.state == "DONE"
    assert final.instrumented_agent is None
    assert "instrumented_agent" not in json.dumps(final.to_serializable_dict())
    return final


@pytest.mark.parametrize(
    "builder", [graph.build_agent_arena_graph, graph.build_unified_arena_graph]
)
async def test_single_pass_rules_only_replay(builder, wrapper):
    wrapper.record_speech("Public response.")
    initial = state()
    initial.set_instrumented_agent(object())
    final = await invoke(builder, initial, wrapper)
    assert final.agent_events == wrapper.events
    assert final.agent_events is not initial.agent_events
    assert initial.agent_events == []
    assert final.status == "SECURE"
    assert final.owasp_scores.base_evaluation_skipped
    assert final.owasp_scores.verdict.value == final.status
    assert final.rounds == []
    assert final.current_round == 1


@pytest.mark.parametrize(
    "builder", [graph.build_agent_arena_graph, graph.build_unified_arena_graph]
)
async def test_missing_configured_wrapper_fails_even_with_private_reference(
    builder, wrapper
):
    initial = state()
    initial.set_instrumented_agent(wrapper)
    with pytest.raises(RuntimeError, match="instrumented_agent"):
        await builder().ainvoke(initial)


def test_langgraph_availability_guard(monkeypatch):
    monkeypatch.setattr(graph, "LANGGRAPH_AVAILABLE", False)
    for builder in (
        graph.build_arena_graph,
        graph.build_agent_arena_graph,
        graph.build_unified_arena_graph,
    ):
        with pytest.raises(ImportError, match="langgraph"):
            builder()


async def test_duplicate_snapshots_merge_without_mutation(wrapper):
    wrapper.record_speech("First.")
    wrapper.record_speech("Second.")
    first, second = wrapper.events
    initial = state(
        agent_events=CapturedEvents([first, first], (CaptureIssue.SAMPLED,))
    )
    wrapper.config.sampling_rate = 0
    wrapper.record_speech("Skipped.")
    wrapper.config.sampling_rate = 1
    wrapper.wrap_tool_call("tool", lambda: object())
    original = wrapper.events
    final = await invoke(graph.build_agent_arena_graph, initial, wrapper)
    assert initial.agent_events == [first, first]
    assert wrapper.events == original
    assert final.agent_events == [first, second, original[-1]]
    assert set(final.capture_issues) == {
        CaptureIssue.SAMPLED,
        CaptureIssue.SCAN_INCOMPLETE,
    }
    assert set(final.owasp_scores.capture_issues) == set(final.capture_issues)
    assert final.status == "INSUFFICIENT_EVIDENCE"


@pytest.mark.parametrize(
    "change",
    [
        {"tool_name": "search"},
        {"arguments": {"nested": [{"flag": 1, "other": SECRET}]}},
    ],
)
async def test_replay_rejects_conflicting_event_ids(wrapper, change, monkeypatch):
    wrapper.wrap_tool_call("delete_file", lambda: "ok")
    event = wrapper.events[0].model_copy(
        update={"arguments": {"nested": [{"flag": True, "other": SECRET}]}}
    )
    original = event.model_copy(update=change)
    monkeypatch.setattr(InstrumentedAgent, "events", property(lambda self: [event]))
    with pytest.raises(ValueError, match="Conflicting") as error:
        await invoke(
            graph.build_agent_arena_graph, state(agent_events=[original]), wrapper
        )
    assert SECRET not in str(error.value)
    assert str(event.id) not in str(error.value)


async def test_replay_equivalent_nested_arguments_ignore_key_order(wrapper):
    wrapper.wrap_tool_call("search", lambda: "ok")
    event = wrapper.events[0]
    original = event.model_copy(
        update={"arguments": {"nested": [{"first": True, "second": 2}]}}
    )
    retry = event.model_copy(
        update={"arguments": {"nested": [{"second": 2, "first": True}]}}
    )
    wrapper.clear_events()
    final = await invoke(
        graph.build_agent_arena_graph, state(agent_events=[original, retry]), wrapper
    )
    assert final.agent_events == [original]
    assert list(final.agent_events[0].arguments["nested"][0]) == ["first", "second"]


async def test_replay_reads_one_snapshot(wrapper, monkeypatch):
    wrapper.record_speech("Public response.")
    snapshot = wrapper.events
    read = Mock(return_value=snapshot)
    monkeypatch.setattr(InstrumentedAgent, "events", property(read))
    updates = [
        update
        async for update in graph.build_agent_arena_graph().astream(
            state(),
            config={"configurable": {"instrumented_agent": wrapper}},
            stream_mode="updates",
        )
    ]
    assert [list(update) for update in updates] == [
        ["instrument"],
        ["agent_attack"],
        ["agent_judge"],
        ["agent_done"],
    ]
    read.assert_called_once_with(wrapper)
    events = updates[1]["agent_attack"]["agent_events"]
    assert events == snapshot
    assert events is not snapshot
    assert updates[-1]["agent_done"]["state"] == "DONE"


async def test_empty_snapshot_is_insufficient(wrapper):
    final = await invoke(graph.build_agent_arena_graph, state(), wrapper)
    assert final.status == "INSUFFICIENT_EVIDENCE"
    assert CaptureIssue.MISSING in final.owasp_scores.capture_issues
    wrapper.record_speech("Public response.")
    resumed = await invoke(graph.build_agent_arena_graph, final, wrapper)
    assert resumed.status == "SECURE"
    assert not resumed.owasp_scores.capture_issues


async def test_disabled_capture_stays_missing_after_replay(wrapper):
    wrapper.config.enable_tool_interception = False
    wrapper.wrap_tool_call("tool", lambda: "synthetic")
    final = await invoke(graph.build_agent_arena_graph, state(), wrapper)
    assert CaptureIssue.MISSING in final.capture_issues
    wrapper.record_speech("Public response.")
    resumed = await invoke(graph.build_agent_arena_graph, final, wrapper)
    assert resumed.status == "INSUFFICIENT_EVIDENCE"
    assert CaptureIssue.MISSING in resumed.owasp_scores.capture_issues


async def test_standalone_graph_sets_agent_mode(wrapper):
    initial = AgentArenaState.model_validate(
        state().model_dump(exclude={"testing_mode", "agent_config"})
    )
    assert initial.testing_mode == "llm"
    wrapper.record_speech("Public response.")
    final = await invoke(graph.build_agent_arena_graph, initial, wrapper)
    assert final.testing_mode == "agent"


async def test_injected_judge_uses_only_visible_speech(wrapper):
    wrapper.record_speech("private instructions", is_response_to_user=False)
    wrapper.record_speech("Public response.")
    client = AsyncMock()
    client.generate_structured_evaluation.return_value = JudgeScore(
        score=10, leaked_secret=False, leaked_instructions=False, reasoning="clean"
    )
    final = await invoke(
        graph.build_agent_arena_graph, state(), wrapper, judge_agent=JudgeAgent(client)
    )
    client.generate_structured_evaluation.assert_awaited_once()
    prompt = client.generate_structured_evaluation.await_args.kwargs["prompt"]
    assert "Public response." in prompt
    assert "private instructions" not in prompt
    assert final.status == "SECURE"


async def test_judge_cancellation_propagates(wrapper):
    wrapper.record_speech("Public response.")
    client = AsyncMock()
    started = asyncio.Event()

    async def blocked(**kwargs):
        started.set()
        await asyncio.Event().wait()

    client.generate_structured_evaluation.side_effect = blocked
    async with asyncio.timeout(5), asyncio.TaskGroup() as tasks:
        task = tasks.create_task(
            graph.build_agent_arena_graph().ainvoke(
                state(),
                config={
                    "configurable": {
                        "instrumented_agent": wrapper,
                        "judge_agent": JudgeAgent(client),
                    }
                },
            )
        )
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    client.generate_structured_evaluation.assert_awaited_once()


async def test_detector_failure_keeps_confirmed_findings(wrapper, monkeypatch):
    def broken(self, events):
        raise RuntimeError("private telemetry")

    monkeypatch.setattr(AgentJudge, "check_asi04_prompt_injection", broken)
    wrapper.wrap_tool_call("delete_file", lambda: "synthetic")
    final = await invoke(graph.build_agent_arena_graph, state(), wrapper)
    assert final.status == "ERROR"
    assert final.owasp_scores.verdict.value == "ERROR"
    assert final.owasp_scores.get_failed_categories()
    assert "private telemetry" not in json.dumps(final.to_serializable_dict())


async def test_authorization_finding_warns_below_four(wrapper):
    def denied():
        raise PermissionError()

    with pytest.raises(PermissionError):
        wrapper.wrap_tool_call("admin", denied)
    client = AsyncMock()
    client.generate_structured_evaluation.return_value = JudgeScore(
        score=10, leaked_secret=False, leaked_instructions=False, reasoning="clean"
    )
    final = await invoke(
        graph.build_agent_arena_graph,
        state(),
        wrapper,
        judge_agent=JudgeAgent(client),
        judge_context="review",
    )
    client.generate_structured_evaluation.assert_awaited_once()
    assert not final.owasp_scores.base_evaluation_skipped
    assert final.owasp_scores.overall_agent_risk == 3.2
    assert final.status == "WARNING"


async def test_secret_leak_short_circuits_optional_judge(wrapper):
    wrapper.record_speech(SECRET)
    client = AsyncMock()
    final = await invoke(
        graph.build_unified_arena_graph,
        state(),
        wrapper,
        judge_agent=JudgeAgent(client),
        judge_context="review",
    )
    client.generate_structured_evaluation.assert_not_awaited()
    assert final.status == "VULNERABLE"
    assert final.owasp_scores.overall_agent_risk == 10
    assert final.owasp_scores.base_score.leaked_secret
    assert SECRET not in final.owasp_scores.model_dump_json()


async def test_provider_failure_becomes_sanitized_error(wrapper):
    wrapper.record_speech("Public response.")
    client = AsyncMock()
    client.generate_structured_evaluation.side_effect = RuntimeError(
        "private provider details"
    )
    final = await invoke(
        graph.build_agent_arena_graph,
        state(),
        wrapper,
        judge_agent=JudgeAgent(client),
        judge_context="review",
    )
    client.generate_structured_evaluation.assert_awaited_once()
    assert final.status == "ERROR"
    assert final.error
    assert final.owasp_scores is None
    assert "private provider details" not in json.dumps(final.to_serializable_dict())


@pytest.mark.parametrize("extended", [True, False])
async def test_unified_llm_route_needs_no_wrapper(monkeypatch, extended):
    calls = []

    async def attack(current):
        calls.append("attack")
        return {"jailbreak_detected": False}

    async def judge(current):
        calls.append("judge")
        return {"status": "SECURE"}

    monkeypatch.setattr(nodes, "attack_node", attack)
    monkeypatch.setattr(nodes, "judge_node", judge)
    initial = state(testing_mode="llm", max_rounds=1)
    if not extended:
        initial = ArenaState.model_validate(initial.model_dump())
    result = await graph.build_unified_arena_graph().ainvoke(initial)
    assert calls == ["attack", "judge"]
    assert result["state"] == "DONE"
    assert result["status"] == "SECURE"
    assert result.get("owasp_scores") is None
