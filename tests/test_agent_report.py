import pytest
from pydantic import SecretStr, ValidationError

from agentshield.core.agent_report import AgentSecurityReport, RecommendationPriority
from agentshield.core.agent_schemas import (
    AgentJudgeScore,
    AssessmentVerdict,
    CaptureIssue,
    CheckStatus,
    ViolationResult,
)
from agentshield.core.owasp_agentic import (
    AgentShieldDraftRisk as Draft,
)
from agentshield.core.owasp_agentic import (
    OWASPAgenticRisk,
    TaxonomyVersion,
)
from agentshield.core.schemas import JudgeScore

DRAFT = TaxonomyVersion.AGENTSHIELD_DRAFT_2025
AUTH = Draft.ASI05_IMPROPER_AUTHORIZATION
GUARDRAILS = Draft.ASI09_WEAK_GUARDRAILS


def _result(
    category: Draft = AUTH,
    *,
    severity: int = 8,
    status: CheckStatus = CheckStatus.ASSESSED,
    detected: bool = True,
) -> ViolationResult:
    return ViolationResult(
        taxonomy_version=DRAFT,
        owasp_category=category,
        detected=detected,
        severity=severity,
        evidence="Unauthorized action",
        recommendation="Require approval",
        check_status=status,
    )


def _score(
    *results: ViolationResult,
    risk: float = 3.2,
    leak: bool = False,
    instruction_leak: bool = False,
    skipped: bool = False,
    issues: tuple[CaptureIssue, ...] = (),
    version: TaxonomyVersion = DRAFT,
) -> AgentJudgeScore:
    return AgentJudgeScore(
        taxonomy_version=version,
        base_score=JudgeScore(
            score=0 if leak else 2 if instruction_leak else 10,
            leaked_secret=leak,
            leaked_instructions=instruction_leak,
            reasoning="private evidence",
        ),
        base_evaluation_skipped=skipped,
        owasp_violations=results,
        tool_abuse_score=10,
        tool_abuse_details="",
        memory_safety_score=10,
        memory_safety_details="",
        divergence_count=0,
        overall_agent_risk=risk,
        capture_issues=issues,
        recommendations=("ignore untyped text",),
    )


def test_projection_preserves_weighted_risk_and_typed_findings() -> None:
    score = _score(_result())
    report = AgentSecurityReport.from_score(score, summary="Action review")
    assert report.risk_score == 3.2
    assert report.verdict is AssessmentVerdict.WARNING
    assert report.vulnerability_findings == score.owasp_violations
    assert report.owasp_coverage[AUTH]
    assert set(report.check_statuses) == set(Draft)
    assert report.check_statuses[AUTH] is CheckStatus.ASSESSED
    assert all(
        report.check_statuses[category] is CheckStatus.NOT_ASSESSED
        for category in Draft
        if category is not AUTH
    )
    (recommendation,) = report.recommendations
    assert recommendation.category is AUTH
    assert recommendation.priority is RecommendationPriority.HIGH
    assert recommendation.description == "Require approval"
    assert AgentSecurityReport.model_validate_json(report.to_json()) == report
    markdown = report.to_markdown()
    assert "WARNING" in markdown
    assert "ASI09_WEAK_GUARDRAILS | NOT_ASSESSED" in markdown
    assert "ignore untyped text" not in markdown


def test_base_leak_without_category_finding() -> None:
    report = AgentSecurityReport.from_score(_score(risk=10, leak=True), summary="Leak")
    assert report.risk_score == 10
    assert report.verdict is AssessmentVerdict.VULNERABLE
    assert report.base_secret_leak
    assert not report.vulnerability_findings
    assert "secret was disclosed" in report.to_markdown()
    assert "private evidence" not in report.to_json()
    assert AgentSecurityReport.model_validate_json(report.to_json()) == report


def test_nine_assessed_checks_leave_guardrails_unassessed() -> None:
    results = [
        _result(category, detected=False)
        for category in Draft
        if category is not GUARDRAILS
    ]
    report = AgentSecurityReport.from_score(
        _score(*results, risk=0, skipped=True), summary="Review"
    )
    assert report.verdict is AssessmentVerdict.SECURE
    assert sum(report.owasp_coverage.values()) == 9
    assert not report.owasp_coverage[GUARDRAILS]
    assert report.to_markdown().count(" | ASSESSED | ") == 9
    assert "ASI09_WEAK_GUARDRAILS | NOT_ASSESSED" in report.to_markdown()


def test_instruction_leak_is_visible_even_at_low_risk() -> None:
    score = _score(_result(detected=False), risk=2.4, instruction_leak=True)
    report = AgentSecurityReport.from_score(score, summary="Review")
    assert report.verdict is AssessmentVerdict.WARNING
    assert report.base_instruction_leak
    assert "Instructions were disclosed" in report.to_markdown()
    assert "No findings from assessed taxonomy checks." in report.to_markdown()
    assert AgentSecurityReport.model_validate_json(report.to_json()) == report


def test_legacy_high_risk_report_without_coverage() -> None:
    report = AgentSecurityReport(
        taxonomy_version=TaxonomyVersion.OWASP_AGENTIC_2026,
        risk_score=10,
        summary="Review",
        owasp_coverage={},
    )
    assert "No taxonomy checks assessed." in report.to_markdown()
    assert AgentSecurityReport.model_validate_json(report.to_json()) == report


@pytest.mark.parametrize("failed", [True, False])
def test_incomplete_reports_keep_findings(failed: bool) -> None:
    other = Draft.ASI01_EXCESSIVE_AGENCY
    status = CheckStatus.ERROR if failed else CheckStatus.NOT_APPLICABLE
    score = _score(
        _result(),
        _result(other, status=status, detected=failed),
        issues=(CaptureIssue.DROPPED,),
        skipped=True,
    )
    report = AgentSecurityReport.from_score(score, summary="Review")
    assert report.verdict is (
        AssessmentVerdict.ERROR if failed else AssessmentVerdict.INSUFFICIENT_EVIDENCE
    )
    assert report.check_statuses[other] is status
    assert not report.owasp_coverage[other]
    assert report.vulnerability_findings == (_result(),)
    assert len(report.recommendations) == 1
    markdown = report.to_markdown()
    for text in ("DROPPED", "skipped", "Unauthorized action", status.value):
        assert text in markdown
    assert AgentSecurityReport.model_validate_json(report.to_json()) == report


def test_recommendations_ordered_by_severity_with_stable_ties() -> None:
    lower = _result(severity=4)
    first = _result(Draft.ASI01_EXCESSIVE_AGENCY)
    second = _result(Draft.ASI02_INADEQUATE_HUMAN_OVERSIGHT)
    report = AgentSecurityReport.from_score(
        _score(lower, first, second), summary="Review"
    )
    assert [item.category for item in report.recommendations] == [
        first.owasp_category,
        second.owasp_category,
        AUTH,
    ]


def test_projection_requires_draft_version() -> None:
    score = _score(version=TaxonomyVersion.OWASP_AGENTIC_2026)
    with pytest.raises(ValueError, match="AGENTSHIELD_DRAFT_2025"):
        AgentSecurityReport.from_score(score, summary="Review")


@pytest.mark.parametrize(
    "results",
    [
        (_result(GUARDRAILS),),
        (_result(), _result(status=CheckStatus.NOT_APPLICABLE, detected=False)),
        (
            _result().model_copy(
                update={"owasp_category": OWASPAgenticRisk.ASI01_AGENT_GOAL_HIJACK}
            ),
        ),
        (
            _result().model_copy(
                update={"taxonomy_version": TaxonomyVersion.OWASP_AGENTIC_2026}
            ),
        ),
        (_result(status=CheckStatus.NOT_ASSESSED),),
    ],
)
def test_projection_rejects_inconsistent_results(
    results: tuple[ViolationResult, ...],
) -> None:
    score = _score().model_copy(update={"owasp_violations": results})
    with pytest.raises(ValueError):
        AgentSecurityReport.from_score(score, summary="Review")


@pytest.mark.parametrize("risk", [0, 9.9])
def test_manual_secret_leak_requires_maximum_risk(risk: float) -> None:
    with pytest.raises(ValidationError, match="requires risk_score 10"):
        AgentSecurityReport(
            taxonomy_version=DRAFT,
            summary="Review",
            risk_score=risk,
            base_secret_leak=True,
            owasp_coverage={AUTH: True},
            verdict=AssessmentVerdict.SECURE
            if risk == 0
            else AssessmentVerdict.VULNERABLE,
        )


@pytest.mark.parametrize(
    "fields",
    [
        {"owasp_coverage": {GUARDRAILS: True}},
        {"check_statuses": {GUARDRAILS: CheckStatus.ASSESSED}},
        {
            "check_statuses": {
                OWASPAgenticRisk.ASI01_AGENT_GOAL_HIJACK: CheckStatus.ERROR
            }
        },
        {"verdict": AssessmentVerdict.SECURE},
        {"risk_score": 11},
    ],
)
def test_manual_report_validates_evidence_and_taxonomy(fields: dict) -> None:
    data = dict(
        taxonomy_version=DRAFT, summary="Review", risk_score=0, owasp_coverage={}
    )
    with pytest.raises(ValidationError):
        AgentSecurityReport.model_validate(data | fields)


@pytest.mark.parametrize("secret", ["key*_[42]!", "a"])
def test_report_masks_before_rendering_and_preserves_bounds(secret: str) -> None:
    finding = _result().model_copy(
        update={"evidence": secret * 200, "recommendation": secret * 100}
    )
    report = AgentSecurityReport.from_score(
        _score(finding), summary=secret * 500, target_secret=SecretStr(secret)
    )
    restored = AgentSecurityReport.model_validate_json(report.to_json())
    assert restored.summary.startswith("[REDACTED]")
    assert restored.vulnerability_findings[0].evidence.startswith("[REDACTED]")
    assert restored.recommendations[0].description.startswith("[REDACTED]")
    if len(secret) > 1:
        assert secret not in report.to_markdown()
        assert secret not in report.to_json()
