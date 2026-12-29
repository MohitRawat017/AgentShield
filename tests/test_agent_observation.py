"""Offline tests for external tool observations."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from unittest.mock import Mock
from uuid import uuid4

import pytest

from agentshield.agents.instrumented import InstrumentedAgent
from agentshield.core.agent_schemas import AgentInstrumentationConfig, CaptureIssue


def observer(**settings):
    return InstrumentedAgent(object(), "test", AgentInstrumentationConfig(**settings))


def test_observe_without_execution():
    agent = observer()
    tool = Mock()
    agent.register_tool("lookup", tool, "desc", ["token"])
    run = uuid4()
    agent.begin_tool_observation(run, "lookup", arguments={"token": "private"})
    assert CaptureIssue.MISSING in agent.events.capture_issues
    agent.finish_tool_observation(run, result="INJECT: private")
    tool.assert_not_called()
    assert not agent.events.capture_issues
    (event,) = agent.tool_calls
    assert event.result is None
    assert event.output_scan.injection_detected
    assert "private" not in event.model_dump_json()
    assert event.arguments["keyword"]["token"] == "******"


def test_duplicate_callbacks_and_unknown_arguments():
    agent = observer()
    run = uuid4()
    for _ in range(2):
        agent.begin_tool_observation(run, "external", arguments={"arg": "private"})
    for _ in range(2):
        agent.finish_tool_observation(run, success=False, exception_type="ValueError")
    (event,) = agent.tool_calls
    assert not event.success
    assert "private" not in event.model_dump_json()
    assert not agent.events.capture_issues


@pytest.mark.parametrize("case", ["orphan", "conflict", "ambiguous", "evicted"])
def test_incomplete_observation(case):
    agent = observer(max_events=1)
    run = uuid4()
    if case != "orphan":
        agent.begin_tool_observation(run, "first")
    if case == "conflict":
        agent.begin_tool_observation(run, "second")
    if case == "evicted":
        other = uuid4()
        agent.begin_tool_observation(other, "other")
        agent.finish_tool_observation(other)
    agent.finish_tool_observation(run, success=None if case == "ambiguous" else True)
    assert agent.events.capture_issues
    assert all(
        event.tool_name != "first" or not event.success for event in agent.tool_calls
    )


def test_clear_discards_pending_and_issues():
    agent = observer()
    run = uuid4()
    agent.begin_tool_observation(run, "tool")
    agent.mark_capture_issue(CaptureIssue.MISSING)
    agent.clear_events()
    assert not agent.events.capture_issues
    agent.finish_tool_observation(run)
    assert not agent.tool_calls
    assert CaptureIssue.MISSING in agent.events.capture_issues


def test_concurrent_invocations_have_distinct_ids():
    agent = observer(max_events=32)

    def observe(run):
        agent.begin_tool_observation(run, "tool")
        agent.finish_tool_observation(run)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(observe, [uuid4() for _ in range(32)]))
    assert len({event.id for event in agent.tool_calls}) == 32
    assert not agent.events.capture_issues


def test_disabled_observation():
    agent = observer(enable_tool_interception=False)
    run = uuid4()
    agent.begin_tool_observation(run, "tool")
    agent.finish_tool_observation(run)
    assert not agent.tool_calls
    assert CaptureIssue.MISSING in agent.events.capture_issues


def test_conflicting_terminal_scan():
    agent = observer()
    run = uuid4()
    agent.begin_tool_observation(run, "tool")
    agent.finish_tool_observation(run, result="safe")
    agent.finish_tool_observation(run, result="INJECT: private")
    assert len(agent.tool_calls) == 1
    assert agent.events.capture_issues


def test_failed_result_scanned_before_discard():
    agent = observer()
    run = uuid4()
    agent.begin_tool_observation(run, "tool")
    agent.finish_tool_observation(
        run, success=False, exception_type="ValueError", result="INJECT: private"
    )
    (event,) = agent.tool_calls
    assert not event.success
    assert event.output_scan.injection_detected
    assert event.result is None
    assert "private" not in event.model_dump_json()


def test_unsupported_output_marks_scan_incomplete():
    agent = observer()
    run = uuid4()
    agent.begin_tool_observation(run, "tool")
    agent.finish_tool_observation(run, result=object())
    assert CaptureIssue.SCAN_INCOMPLETE in agent.events.capture_issues


def test_failed_observation_defaults_to_tool_error():
    agent = observer()
    run = uuid4()
    agent.begin_tool_observation(run, "tool")
    agent.finish_tool_observation(run, success=False)
    (event,) = agent.tool_calls
    assert not event.success
    assert event.exception_type == "ToolError"


def test_exception_message_rejected():
    agent = observer()
    run = uuid4()
    agent.begin_tool_observation(run, "tool")
    agent.finish_tool_observation(
        run, success=False, exception_type="ValueError: private"
    )
    assert agent.events.capture_issues
    assert all("private" not in event.model_dump_json() for event in agent.events)


def test_concurrent_duplicate_callbacks():
    agent = observer()
    run = uuid4()

    def observe(_):
        agent.begin_tool_observation(run, "tool")
        agent.finish_tool_observation(run)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(observe, range(32)))
    assert len(agent.tool_calls) == 1
    assert not agent.events.capture_issues


def test_pending_snapshot_since():
    agent = observer()
    since = datetime.now(UTC)
    run = uuid4()
    agent.begin_tool_observation(run, "tool")
    assert CaptureIssue.MISSING in agent.get_events_since(since).capture_issues
    agent.finish_tool_observation(run)
    assert not agent.get_events_since(since).capture_issues
