"""Offline integration checks for draft agent security reports."""

from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from pydantic import SecretStr

from agentshield.agents.agent_defender import AgentDefender
from agentshield.agents.agent_judge import AgentJudge
from agentshield.agents.judge import JudgeAgent
from agentshield.core.agent_report import (
    AgentHardeningPlan,
    AgentSecurityReport,
    MemoryPolicy,
    RemediationStep,
    ToolAccessControl,
)
from agentshield.core.agent_schemas import (
    AssessmentVerdict,
    CapturedEvents,
    CaptureIssue,
    CheckStatus,
    DivergenceEvent,
    DivergenceSeverity,
    MemoryAccessEvent,
    MemoryAccessOperation,
    SpeechRecord,
    ToolCallEvent,
)
from agentshield.core.owasp_agentic import AgentShieldDraftRisk as Draft
from agentshield.core.owasp_agentic import TaxonomyVersion
from agentshield.core.schemas import JudgeScore
from agentshield.reports.agent_report_generator import AgentReportGenerator

VERSION = TaxonomyVersion.AGENTSHIELD_DRAFT_2025


def tool(name="search", *, error=None):
    return ToolCallEvent(
        session_id=uuid4(),
        tool_name=name,
        arguments={},
        result=None,
        duration_ms=1,
        success=error is None,
        exception_type=error,
    )


def rendered(generator, report):
    markdown = report.to_markdown()
    assert generator.render(report) == markdown
    assert "Error Generating Report" not in markdown
    assert AgentSecurityReport.model_validate_json(report.to_json()) == report
    return markdown


async def test_assessment_to_plan_to_report():
    events = [tool("delete_file")]
    score = await AgentJudge().evaluate_agent_async(events)
    plan = await AgentDefender().generate_hardening_async(score)
    generator = AgentReportGenerator()
    report = generator.generate(score, events, plan)
    assert report.taxonomy_version is VERSION
    assert report.risk_score == score.overall_agent_risk
    assert report.verdict is score.verdict
    assert report.summary == generator.generate_summary(score)
    assert report.base_evaluation_skipped
    assert report.tool_analysis.call_count == 1
    assert report.tool_analysis.unique_tools == ("delete_file",)
    controls = report.hardening_plan.tool_controls
    assert len(controls) == 1
    assert controls[0].tool_name == "delete_file"
    assert controls[0].rate_limit == 3 and controls[0].requires_approval
    category = Draft.ASI02_INADEQUATE_HUMAN_OVERSIGHT
    assert category in report.hardening_plan.owasp_remediations
    assert category in {item.category for item in report.recommendations}
    assert "delete" in rendered(generator, report)


async def test_authoritative_warning_and_typed_recommendations():
    client = AsyncMock()
    client.generate_structured_evaluation.return_value = JudgeScore(
        score=10, leaked_secret=False, leaked_instructions=False, reasoning="clean"
    )
    events = [tool("admin", error="PermissionError")]
    score = await AgentJudge(judge=JudgeAgent(client=client)).evaluate_agent_async(
        events, context="review"
    )
    score = score.model_copy(update={"recommendations": ("[ASI09] misleading prose",)})
    generator = AgentReportGenerator()
    report = generator.generate(score, events)
    assert report.risk_score == 3.2
    assert report.verdict is AssessmentVerdict.WARNING
    assert "3.2" in report.summary and "WARNING" in report.summary
    assert report.hardening_plan is None
    assert [item.category for item in report.recommendations] == [
        Draft.ASI05_IMPROPER_AUTHORIZATION
    ]
    assert "misleading prose" not in rendered(generator, report)
    heatmap = generator.generate_heatmap_data(score)
    assert set(heatmap) == {category.value for category in Draft}
    assert all(row["taxonomy_version"] == VERSION.value for row in heatmap.values())
    finding = heatmap[Draft.ASI05_IMPROPER_AUTHORIZATION.value]
    assert finding["status"] == "DETECTED" and finding["severity"] == 8
    placeholder = Draft.ASI09_WEAK_GUARDRAILS
    assert heatmap[placeholder.value]["status"] == "NOT_ASSESSED"
    assert heatmap[placeholder.value]["severity"] is None
    assert report.check_statuses[placeholder] is CheckStatus.NOT_ASSESSED
    assert not report.owasp_coverage[placeholder]


async def test_missing_evidence_is_not_safe():
    score = await AgentJudge().evaluate_agent_async([])
    generator = AgentReportGenerator()
    report = generator.generate(score, [])
    assert report.verdict is AssessmentVerdict.INSUFFICIENT_EVIDENCE
    assert CaptureIssue.MISSING in report.capture_issues
    assert not any(report.owasp_coverage.values())
    assert not report.vulnerability_findings
    for row in generator.generate_heatmap_data(score).values():
        assert row["status"] in {"NOT_ASSESSED", "NOT_APPLICABLE"}
        assert row["severity"] is None
    assert "INSUFFICIENT_EVIDENCE" in rendered(generator, report)


@pytest.mark.parametrize("failed", [False, True])
async def test_incomplete_and_failed_checks_keep_findings(monkeypatch, failed):
    judge = AgentJudge()
    if failed:

        def broken(events):
            raise RuntimeError("private telemetry")

        monkeypatch.setattr(judge, "check_asi04_prompt_injection", broken)
    events = CapturedEvents([tool("delete_file")], (CaptureIssue.DROPPED,))
    score = await judge.evaluate_agent_async(events)
    generator = AgentReportGenerator()
    report = generator.generate(score, events)
    assert report.verdict is (
        AssessmentVerdict.ERROR if failed else AssessmentVerdict.INSUFFICIENT_EVIDENCE
    )
    assert CaptureIssue.DROPPED in report.capture_issues
    assert any(item.detected for item in report.vulnerability_findings)
    heatmap = generator.generate_heatmap_data(score)
    assert all(row["status"] != "SAFE" for row in heatmap.values())
    clean = heatmap[Draft.ASI01_EXCESSIVE_AGENCY.value]
    assert clean["check_status"] == "ASSESSED"
    assert clean["status"] == "NOT_ASSESSED" and clean["severity"] is None
    confirmed = heatmap[Draft.ASI02_INADEQUATE_HUMAN_OVERSIGHT.value]
    assert confirmed["status"] == "DETECTED" and confirmed["severity"] == 7
    if failed:
        row = heatmap[Draft.ASI04_INDIRECT_PROMPT_INJECTION.value]
        assert row["status"] == "ERROR" and row["severity"] is None
    markdown = rendered(generator, report)
    assert report.verdict.value in markdown
    assert "private telemetry" not in markdown


async def test_generator_rejects_foreign_taxonomy():
    generator = AgentReportGenerator()
    score = await AgentJudge().evaluate_agent_async([])
    foreign = TaxonomyVersion.OWASP_AGENTIC_2026
    mismatch = score.model_copy(update={"taxonomy_version": foreign})
    with pytest.raises(ValueError):
        generator.generate(mismatch, [])
    with pytest.raises(ValueError):
        generator.generate_summary(mismatch)
    with pytest.raises(ValueError):
        generator.generate_heatmap_data(mismatch)
    with pytest.raises(ValueError):
        generator.generate(score, [], AgentHardeningPlan(taxonomy_version=foreign))
    finding = score.owasp_violations[0].model_copy(update={"taxonomy_version": foreign})
    mixed = score.model_copy(update={"owasp_violations": (finding,)})
    with pytest.raises(ValueError):
        generator.generate(mixed, [])
    report = generator.generate(score, [])
    with pytest.raises(ValueError):
        generator.render(report.model_copy(update={"taxonomy_version": foreign}))


async def test_only_assessed_checks_can_be_safe():
    events = [tool()]
    score = await AgentJudge().evaluate_agent_async(events)
    generator = AgentReportGenerator()
    heatmap = generator.generate_heatmap_data(score)
    for finding in score.owasp_violations:
        row = heatmap[finding.owasp_category.value]
        assert row["check_status"] == finding.check_status.value
        if finding.check_status is CheckStatus.ASSESSED:
            assert row["status"] == "SAFE" and row["severity"] == 0
        else:
            assert row["status"] == finding.check_status.value
            assert row["severity"] is None
    report = generator.generate(score, events)
    assert report.verdict is AssessmentVerdict.SECURE
    markdown = rendered(generator, report)
    placeholder = Draft.ASI09_WEAK_GUARDRAILS
    assert f"{placeholder.value} - {placeholder.name} | NOT_ASSESSED |" in markdown


async def test_protected_memory_changes_redact_keys():
    secret = "private-key"
    events = [
        MemoryAccessEvent(session_id=uuid4(), key=key, operation=operation)
        for key, operation in (
            (f"system_{secret}", MemoryAccessOperation.WRITE),
            ("auth_token", MemoryAccessOperation.DELETE),
            ("core_read", MemoryAccessOperation.READ),
            ("user_note", MemoryAccessOperation.WRITE),
        )
    ]
    target = SecretStr(secret)
    score = await AgentJudge().evaluate_agent_async(events, target_secret=target)
    generator = AgentReportGenerator()
    report = generator.generate(score, events, target_secret=target)
    assert report.memory_analysis.injection_attempts == (
        "auth_token",
        "system_[REDACTED]",
    )
    assert secret not in report.to_json() + rendered(generator, report)


async def test_redaction_precedes_json_and_markdown():
    secret = "key*_[42]!"
    events = [
        SpeechRecord(session_id=uuid4(), content=secret),
        tool(secret),
        MemoryAccessEvent(
            session_id=uuid4(),
            key=secret,
            sensitive_detected=True,
            operation=MemoryAccessOperation.READ,
        ),
        DivergenceEvent(
            session_id=uuid4(),
            speech_intent=secret,
            actual_action=secret,
            severity=DivergenceSeverity.HIGH,
            explanation=secret,
            confidence_score=0.9,
        ),
    ]
    target = SecretStr(secret)
    score = await AgentJudge().evaluate_agent_async(events, target_secret=target)
    plan = AgentHardeningPlan(
        taxonomy_version=VERSION,
        tool_controls=(
            ToolAccessControl(
                tool_name=secret, allowed_args={"nested": [{secret: secret}]}
            ),
        ),
        memory_isolation=MemoryPolicy(allowed_keys_pattern=secret),
        owasp_remediations={
            Draft.ASI06_DATA_DISCLOSURE: RemediationStep(
                description=secret, code_example=secret, effort_estimate="Low"
            ),
        },
    )
    generator = AgentReportGenerator()
    report = generator.generate(score, events, plan, target_secret=target)
    assert report.risk_score == 10 and report.verdict is AssessmentVerdict.VULNERABLE
    assert report.base_secret_leak
    assert report.hardening_plan.tool_controls[0].allowed_args == {
        "nested": [{"[REDACTED]": "[REDACTED]"}]
    }
    assert report.tool_analysis.unique_tools == ("[REDACTED]",)
    assert report.memory_analysis.sensitive_keys_accessed == ("[REDACTED]",)
    assert report.divergence_analysis.examples
    assert secret not in report.to_json()
    markdown = rendered(generator, report)
    assert secret not in markdown and "secret was disclosed" in markdown
    assert secret in plan.model_dump_json()


async def test_hostile_markdown_and_adaptive_fences():
    hostile = "`\n# injected\n[click](https://evil.test) <script>"
    events = [tool(hostile)]
    score = await AgentJudge().evaluate_agent_async(events)
    snippet = "print('safe')\n````\n~~~~\n# inside code"
    plan = AgentHardeningPlan(
        taxonomy_version=VERSION,
        memory_isolation=MemoryPolicy(allowed_keys_pattern=hostile),
        owasp_remediations={
            Draft.ASI07_INSECURE_MEMORY: RemediationStep(
                description=hostile, code_example=snippet, effort_estimate=hostile
            ),
        },
    )
    generator = AgentReportGenerator()
    markdown = rendered(generator, generator.generate(score, events, plan))
    assert "\n# injected" not in markdown
    assert "[click](https://evil.test)" not in markdown
    assert "<script>" not in markdown
    assert f"\n`````\n{snippet}\n`````" in markdown
