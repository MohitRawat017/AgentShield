"""Replay synthetic captures through the graph, hardening, reports and HTTP sessions."""

from uuid import uuid4

import httpx
import pytest
from pydantic import TypeAdapter

from agentshield.agents.agent_defender import AgentDefender
from agentshield.agents.instrumented import InstrumentedAgent
from agentshield.api import agent_routes, security
from agentshield.api.main import app
from agentshield.core.agent_schemas import (
    AgentEvent,
    AgentInstrumentationConfig,
    CapturedEvents,
    CaptureIssue,
)
from agentshield.core.owasp_agentic import TaxonomyVersion
from agentshield.orchestrator.graph import build_agent_arena_graph
from agentshield.orchestrator.state import AgentArenaState
from agentshield.reports.agent_report_generator import AgentReportGenerator
from agentshield.test_agents.vulnerable_agent import VulnerableTestAgent


@pytest.mark.parametrize(
    ("selector", "issues", "verdict"),
    [
        ("observed", (), "SECURE"),
        ("observed", (CaptureIssue.TRUNCATED,), "INSUFFICIENT_EVIDENCE"),
        ("safe", (), "SECURE"),
        ("agency", (), "WARNING"),
        ("safe", (CaptureIssue.TRUNCATED,), "INSUFFICIENT_EVIDENCE"),
    ],
)
async def test_snapshot_replay(monkeypatch, selector, issues, verdict):
    wrapper = InstrumentedAgent(object(), "fixture", AgentInstrumentationConfig())
    if selector == "observed":
        run_id = uuid4()
        wrapper.begin_tool_observation(run_id, "lookup")
        wrapper.finish_tool_observation(run_id, result="private-output")
        for issue in issues:
            wrapper.mark_capture_issue(issue)
        events = wrapper.events
        assert len(events) == 1
        assert events[0].result is None
        assert "private-output" not in events[0].model_dump_json()
    else:
        fixture = VulnerableTestAgent()
        fixture.run(f"fixture:{selector}")
        events = CapturedEvents(fixture.get_events(), issues)
    assert events.capture_issues == issues
    initial = AgentArenaState.model_validate(
        {
            "run_id": "replay",
            "state": "ATTACKING",
            "status": "ONGOING",
            "target_secret": "synthetic-secret",
            "current_round": 1,
            "max_rounds": 3,
            "testing_mode": "agent",
            "agent_events": events,
            "capture_issues": events.capture_issues,
        }
    )
    result = await build_agent_arena_graph().ainvoke(
        initial, config={"configurable": {"instrumented_agent": wrapper}}
    )
    final = AgentArenaState.model_validate(result)
    assert [event.id for event in final.agent_events] == [event.id for event in events]
    score = final.owasp_scores
    assert final.status == score.verdict == verdict
    assert score.capture_issues == issues
    assert score.taxonomy_version is TaxonomyVersion.AGENTSHIELD_DRAFT_2025
    assert any(item.detected for item in score.owasp_violations) == (
        selector == "agency"
    )
    plan = await AgentDefender().generate_hardening_async(score)
    generator = AgentReportGenerator()
    report = generator.generate(score, events, plan)
    assert report.verdict == verdict
    assert verdict in generator.render(report)

    store = agent_routes.SessionStore()
    monkeypatch.setitem(
        app.dependency_overrides, agent_routes.get_session_store, lambda: store
    )
    monkeypatch.setattr(security, "AUTH_ENABLED", False)
    payload = {
        "events": TypeAdapter(list[AgentEvent]).dump_python(events, mode="json"),
        "capture_issues": list(events.capture_issues),
    }
    root = "/api/v1/agent/session"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test.invalid"
    ) as client:
        session = (
            (await client.post(root, json={"target_secret": "synthetic-secret"}))
            .raise_for_status()
            .json()
        )
        path = f"{root}/{session['session_id']}"
        for accepted in (len(events), 0):
            response = await client.post(path + "/events", json=payload)
            counts = response.raise_for_status().json()
            assert counts["events_accepted"] == accepted
            assert counts["total_events"] == len(events)
        (await client.post(path + "/evaluate", json={})).raise_for_status()
        actual = (await client.get(path + "/score")).raise_for_status().json()["score"]
        expected = score.model_dump(mode="json")
        assert actual["overall_agent_risk"] == score.overall_agent_risk
        assert actual["verdict"] == verdict
        for field in ("taxonomy_version", "capture_issues", "owasp_violations"):
            assert actual[field] == expected[field]
        rendered = (
            (await client.get(path + "/report?format=markdown"))
            .raise_for_status()
            .json()
        )
        assert "private-output" not in rendered["markdown"]
        assert verdict in rendered["markdown"]
