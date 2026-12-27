import pytest
from pydantic import SecretStr

from agentshield.agents.agent_defender import AgentDefender
from agentshield.agents.agent_judge import AgentJudge
from agentshield.agents.instrumented import InstrumentedAgent
from agentshield.core.agent_report import AgentSecurityReport
from agentshield.core.agent_schemas import (
    AgentInstrumentationConfig,
    AssessmentVerdict,
    CapturedEvents,
    CaptureIssue,
)
from agentshield.core.owasp_agentic import AgentShieldDraftRisk
from agentshield.orchestrator.state import AgentArenaState


def state(**kwargs) -> AgentArenaState:
    return AgentArenaState(
        run_id="integration",
        state="INSTRUMENT",
        status="ONGOING",
        target_secret=SecretStr("private"),
        current_round=1,
        max_rounds=1,
        testing_mode="agent",
        **kwargs,
    )


@pytest.mark.parametrize("name", ["search", "delete_file"])
async def test_evicted_speech_survives_as_capture_issue(name: str) -> None:
    wrapper = InstrumentedAgent(
        object(), "test", AgentInstrumentationConfig(max_events=1)
    )
    wrapper.record_speech("Earlier response")
    raw = "private tool output"
    assert wrapper.wrap_tool_call(name, lambda: raw) == raw
    original = state()
    original.add_agent_events(wrapper.events)
    payload = original.model_dump_json()
    restored = AgentArenaState.model_validate_json(payload)
    score = await AgentJudge().evaluate_agent_async(restored.agent_events)
    assert score.verdict is AssessmentVerdict.INSUFFICIENT_EVIDENCE
    assert score.capture_issues == (CaptureIssue.DROPPED,)
    assert original.to_serializable_dict()["capture_issues"] == ["DROPPED"]
    report = AgentSecurityReport.from_score(score, summary="Review")
    assert report.verdict is score.verdict
    assert report.capture_issues == score.capture_issues
    plan = await AgentDefender().generate_hardening_async(score)
    assert (
        raw
        not in payload
        + score.model_dump_json()
        + report.to_json()
        + report.to_markdown()
        + plan.model_dump_json()
    )
    if name == "delete_file":
        assert (
            report.vulnerability_findings[0].owasp_category
            is AgentShieldDraftRisk.ASI02_INADEQUATE_HUMAN_OVERSIGHT
        )
        control = plan.tool_controls[0]
        assert control.tool_name == name and control.rate_limit == 3
        assert control.requires_approval


def test_snapshot_metadata_survives_state_helpers() -> None:
    wrapper = InstrumentedAgent(object(), "test", AgentInstrumentationConfig())
    wrapper.record_speech("Hello")
    initial = CapturedEvents(wrapper.events, (CaptureIssue.SAMPLED,))
    session = state(agent_events=initial)
    assert session.agent_events.capture_issues == initial.capture_issues
    merged = state(agent_events=initial, capture_issues=(CaptureIssue.TRUNCATED,))
    assert merged.agent_events.capture_issues == (
        CaptureIssue.TRUNCATED,
        CaptureIssue.SAMPLED,
    )
    assert (
        AgentArenaState.model_validate(
            merged.to_serializable_dict()
        ).agent_events.capture_issues
        == merged.capture_issues
    )
    session.add_agent_event(initial[0])
    session.add_agent_events(
        CapturedEvents([], (CaptureIssue.DROPPED, CaptureIssue.SAMPLED))
    )
    assert session.capture_issues == (CaptureIssue.SAMPLED, CaptureIssue.DROPPED)
    assert (
        session.get_events_by_type("tool_call").capture_issues == session.capture_issues
    )
    assert session.get_events_by_type("speech").capture_issues == session.capture_issues
    session.clear_agent_events()
    assert session.agent_events == []
    assert session.agent_events.capture_issues == session.capture_issues == ()
