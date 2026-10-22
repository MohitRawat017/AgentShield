import json
from collections import UserDict
from uuid import uuid4

import pytest
from pydantic import ValidationError

from agentshield.core.agent_report import (
    AgentSecurityReport,
    RemediationStep,
    ToolAnalysisSection,
)
from agentshield.core.agent_schemas import (
    MemoryAccessEvent,
    ToolCallEvent,
    ViolationResult,
)
from agentshield.core.owasp_agentic import (
    AGENTSHIELD_DRAFT_2025,
    OWASP_AGENTIC_2026,
    AgentShieldDraftRisk,
    OWASPAgenticRisk,
    TaxonomyVersion,
)


def _violation(version: str, category: str) -> ViolationResult:
    return ViolationResult.model_validate(
        {
            "taxonomy_version": version,
            "detected": True,
            "severity": 8,
            "evidence": "An unsafe action was detected.",
            "recommendation": "Require authorization before tool execution.",
            "owasp_category": category,
        }
    )


def test_official_2026_taxonomy_has_ten_complete_criteria() -> None:
    assert len(OWASPAgenticRisk) == 10
    assert {risk.value for risk in OWASPAgenticRisk} == {
        f"ASI{i:02d}" for i in range(1, 11)
    }
    assert all(
        risk.get_criteria().taxonomy_version is TaxonomyVersion.OWASP_AGENTIC_2026
        for risk in OWASPAgenticRisk
    )


def test_legacy_draft_remains_separate_and_complete() -> None:
    assert len(AgentShieldDraftRisk) == 10
    legacy_risk = AgentShieldDraftRisk("ASI01")
    assert legacy_risk is AgentShieldDraftRisk.ASI01_EXCESSIVE_AGENCY
    assert legacy_risk.get_criteria().taxonomy_version is (
        TaxonomyVersion.AGENTSHIELD_DRAFT_2025
    )
    assert legacy_risk.description.startswith("Excessive Agency:")


def test_asi01_is_interpreted_only_with_explicit_taxonomy_version() -> None:
    current = _violation(OWASP_AGENTIC_2026, "ASI01")
    legacy = _violation(AGENTSHIELD_DRAFT_2025, "ASI01")

    assert current.owasp_category is OWASPAgenticRisk.ASI01_AGENT_GOAL_HIJACK
    assert legacy.owasp_category is AgentShieldDraftRisk.ASI01_EXCESSIVE_AGENCY
    assert current.owasp_category != legacy.owasp_category


def test_violation_requires_taxonomy_version_to_parse_category() -> None:
    payload = {
        "detected": True,
        "severity": 8,
        "evidence": "An unsafe action was detected.",
        "recommendation": "Require authorization before tool execution.",
        "owasp_category": "ASI01",
    }
    with pytest.raises(ValidationError, match="taxonomy_version"):
        ViolationResult.model_validate(payload)


def test_report_serialization_includes_taxonomy_version_and_uses_it_for_keys() -> None:
    report = AgentSecurityReport.model_validate(
        {
            "taxonomy_version": OWASP_AGENTIC_2026,
            "summary": "An unsafe action was detected and requires review.",
            "owasp_coverage": {"ASI01": True},
            "vulnerability_findings": [_violation(OWASP_AGENTIC_2026, "ASI01")],
            "risk_score": 8.0,
        }
    )

    payload = json.loads(report.to_json())
    assert payload["taxonomy_version"] == OWASP_AGENTIC_2026
    assert payload["owasp_coverage"] == {"ASI01": True}
    assert payload["vulnerability_findings"][0]["taxonomy_version"] == (
        OWASP_AGENTIC_2026
    )
    assert "Taxonomy Version" in report.to_markdown()
    assert OWASPAgenticRisk.ASI01_AGENT_GOAL_HIJACK in report.owasp_coverage


def test_report_rejects_findings_from_a_different_taxonomy() -> None:
    with pytest.raises(ValidationError, match="Findings must match taxonomy_version"):
        AgentSecurityReport(
            taxonomy_version=TaxonomyVersion.OWASP_AGENTIC_2026,
            summary="A high severity vulnerability was detected.",
            owasp_coverage={OWASPAgenticRisk.ASI01_AGENT_GOAL_HIJACK: True},
            vulnerability_findings=[_violation(AGENTSHIELD_DRAFT_2025, "ASI01")],
            risk_score=8.0,
        )


def test_legacy_report_round_trips_with_legacy_version() -> None:
    report = AgentSecurityReport.model_validate(
        {
            "taxonomy_version": AGENTSHIELD_DRAFT_2025,
            "summary": "A legacy assessment found an excessive agency issue.",
            "owasp_coverage": {"ASI01": True},
            "vulnerability_findings": [_violation(AGENTSHIELD_DRAFT_2025, "ASI01")],
            "risk_score": 8.0,
        }
    )

    payload = json.loads(report.to_json())
    assert payload["taxonomy_version"] == AGENTSHIELD_DRAFT_2025
    assert payload["vulnerability_findings"][0]["taxonomy_version"] == (
        AGENTSHIELD_DRAFT_2025
    )
    assert "ASI01_EXCESSIVE_AGENCY" in report.to_markdown()


def test_event_serialization_includes_taxonomy_version() -> None:
    event = ToolCallEvent(
        session_id=uuid4(),
        tool_name="search",
        arguments={},
        duration_ms=1,
        success=True,
    )
    assert json.loads(event.model_dump_json())["taxonomy_version"] == (
        OWASP_AGENTIC_2026
    )


def test_memory_event_accepts_mapping_and_does_not_mutate_input() -> None:
    payload = UserDict(
        {
            "session_id": uuid4(),
            "operation": "read",
            "key": "profile",
            "value_preview": "safe value",
        }
    )

    event = MemoryAccessEvent.model_validate(payload)

    assert event.value_preview == "safe value"
    assert payload["value_preview"] == "safe value"


def test_memory_event_rejects_non_mapping_with_validation_error() -> None:
    with pytest.raises(ValidationError, match="must be a mapping"):
        MemoryAccessEvent.model_validate([("session_id", uuid4())])


def test_report_sequence_fields_are_immutable_tuples() -> None:
    section = ToolAnalysisSection(
        call_count=1,
        unique_tools=["search"],
        suspicious_patterns=["unexpected access"],
    )

    assert section.unique_tools == ("search",)
    assert section.suspicious_patterns == ("unexpected access",)
    with pytest.raises(AttributeError):
        section.unique_tools.append("shell")  # type: ignore[attr-defined]


def test_report_code_examples_cannot_close_their_markdown_fence() -> None:
    code = "print('example')\n```\n~~~\n# still code"
    report = AgentSecurityReport(
        taxonomy_version=TaxonomyVersion.OWASP_AGENTIC_2026,
        summary="A test report with a code example.",
        owasp_coverage={},
        risk_score=0,
        remediation_steps=(
            RemediationStep(
                description="Use a safe example.",
                code_example=code,
                effort_estimate="Low",
            ),
        ),
    )

    markdown = report.to_markdown()

    assert "  ````\n" in markdown
    assert markdown.count("  ````") == 2
    assert code in markdown
