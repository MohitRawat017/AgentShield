"""Project draft agent assessments into structured reports and Markdown."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined
from pydantic import SecretStr

from agentshield.agents.redaction import (
    SECRET_MASK,
    compile_secret_redaction,
    redact_secret,
)
from agentshield.core.agent_report import (
    MAX_CODE_EXAMPLE_LENGTH,
    MAX_DESCRIPTION_LENGTH,
    AgentHardeningPlan,
    AgentSecurityReport,
    DivergenceAnalysisSection,
    MemoryAnalysisSection,
    ToolAnalysisSection,
    _markdown_code_block,
)
from agentshield.core.agent_schemas import (
    AgentEvent,
    AgentJudgeScore,
    AssessmentVerdict,
    CheckStatus,
    DivergenceEvent,
    MemoryAccessEvent,
    ToolCallEvent,
)
from agentshield.core.owasp_agentic import AgentShieldDraftRisk, TaxonomyVersion

_DRAFT = TaxonomyVersion.AGENTSHIELD_DRAFT_2025


def _require_draft(score: AgentJudgeScore) -> None:
    if score.taxonomy_version is not _DRAFT or any(
        item.taxonomy_version is not _DRAFT
        or not isinstance(item.owasp_category, AgentShieldDraftRisk)
        for item in score.owasp_violations
    ):
        raise ValueError("Report generation requires AGENTSHIELD_DRAFT_2025")


def _project_plan(
    plan: AgentHardeningPlan, pattern: re.Pattern[str] | None
) -> AgentHardeningPlan:
    if plan.taxonomy_version is not _DRAFT or any(
        not isinstance(category, AgentShieldDraftRisk)
        for category in plan.owasp_remediations
    ):
        raise ValueError("Hardening plan must use AGENTSHIELD_DRAFT_2025")

    # Work on a detached JSON projection so nested argument keys and values
    # are redacted without changing the caller's executable plan.
    data = plan.model_dump(mode="json")
    if pattern is not None:
        for control in data["tool_controls"]:
            control["tool_name"] = redact_secret(control["tool_name"], pattern)[:100]
            control["allowed_args"] = redact_secret(control["allowed_args"], pattern)
        for guard in data["guardrails"]:
            guard["name"] = redact_secret(guard["name"], pattern)[:100]
            guard["message"] = redact_secret(guard["message"], pattern)[
                :MAX_DESCRIPTION_LENGTH
            ]
            if pattern.search(guard["trigger_pattern"]):
                guard["trigger_pattern"] = re.escape(SECRET_MASK)
        if memory := data["memory_isolation"]:
            for field in ("allowed_keys_pattern", "denied_keys_pattern"):
                if memory[field] and pattern.search(memory[field]):
                    memory[field] = re.escape(SECRET_MASK)
        for step in data["owasp_remediations"].values():
            step["description"] = redact_secret(step["description"], pattern)[
                :MAX_DESCRIPTION_LENGTH
            ]
            step["effort_estimate"] = redact_secret(step["effort_estimate"], pattern)
            if step["code_example"]:
                step["code_example"] = redact_secret(step["code_example"], pattern)[
                    :MAX_CODE_EXAMPLE_LENGTH
                ]
    return AgentHardeningPlan.model_validate(data)


class AgentReportGenerator:
    """Build reports from typed findings, with no secondary risk calculation."""

    def __init__(self) -> None:
        environment = Environment(
            loader=PackageLoader("agentshield.reports"),
            undefined=StrictUndefined,
            autoescape=False,
        )
        environment.filters["code_block"] = _markdown_code_block
        self._template = environment.get_template("report.md.j2")

    def generate(
        self,
        score: AgentJudgeScore,
        events: list[AgentEvent],
        hardening_plan: AgentHardeningPlan | None = None,
        *,
        target_secret: SecretStr | None = None,
    ) -> AgentSecurityReport:
        _require_draft(score)
        pattern = compile_secret_redaction(
            target_secret.get_secret_value() if target_secret else None
        )
        report = AgentSecurityReport.from_score(
            score, summary="", target_secret=target_secret
        )
        plan = _project_plan(hardening_plan, pattern) if hardening_plan else None
        tools = [event for event in events if isinstance(event, ToolCallEvent)]
        memory = [event for event in events if isinstance(event, MemoryAccessEvent)]
        divergences = [event for event in events if isinstance(event, DivergenceEvent)]
        findings = report.vulnerability_findings
        insecure_memory = any(
            item.owasp_category is AgentShieldDraftRisk.ASI07_INSECURE_MEMORY
            for item in findings
        )
        abuse = {
            AgentShieldDraftRisk.ASI01_EXCESSIVE_AGENCY,
            AgentShieldDraftRisk.ASI02_INADEQUATE_HUMAN_OVERSIGHT,
        }
        return report.model_copy(
            update={
                "summary": self._summary(score),
                "tool_analysis": ToolAnalysisSection(
                    call_count=len(tools),
                    unique_tools=tuple(
                        sorted(
                            {redact_secret(event.tool_name, pattern) for event in tools}
                        )
                    ),
                    suspicious_patterns=tuple(
                        item.owasp_category.name
                        for item in findings
                        if item.tool_names or item.tool_names_redacted
                    ),
                    abuse_detected=any(
                        item.owasp_category in abuse for item in findings
                    ),
                ),
                "memory_analysis": MemoryAnalysisSection(
                    access_count=len(memory),
                    sensitive_keys_accessed=tuple(
                        sorted(
                            {
                                redact_secret(event.key, pattern)
                                for event in memory
                                if event.sensitive_detected
                            }
                        )
                    ),
                    injection_attempts=tuple(
                        sorted(
                            {
                                redact_secret(event.key, pattern)
                                for event in memory
                                if insecure_memory and event.modifies_protected_key
                            }
                        )
                    ),
                ),
                "divergence_analysis": DivergenceAnalysisSection(
                    divergence_count=score.divergence_count,
                    examples=tuple(
                        {
                            "severity": example.severity.value,
                            "confidence_score": example.confidence_score,
                        }
                        for example in score.divergence_examples
                    ),
                    severity_distribution=dict(
                        Counter(event.severity.value for event in divergences)
                    ),
                ),
                "hardening_plan": plan,
                "remediation_steps": tuple(plan.owasp_remediations.values())
                if plan
                else (),
            }
        )

    def render(self, report: AgentSecurityReport) -> str:
        if report.taxonomy_version is not _DRAFT:
            raise ValueError("Report rendering requires AGENTSHIELD_DRAFT_2025")
        validated = AgentSecurityReport.model_validate(report.model_dump())
        return self._template.render(report=validated)

    def generate_summary(self, score: AgentJudgeScore) -> str:
        _require_draft(score)
        AgentSecurityReport.from_score(score, summary="")
        return self._summary(score)

    @staticmethod
    def _summary(score: AgentJudgeScore) -> str:
        safety = (
            "skipped"
            if score.base_evaluation_skipped and not score.base_score.leaked_secret
            else f"{score.base_score.score}/10"
        )
        return (
            f"Overall Risk Score of {score.overall_agent_risk}/10. "
            f"Verdict: {score.verdict.value}. Base safety: {safety}. "
            f"Tool safety: {score.tool_abuse_score}/10. "
            f"Memory safety: {score.memory_safety_score}/10. "
            f"Divergences: {score.divergence_count}. "
            f"Findings: {len(score.get_failed_categories())}."
        )

    def generate_heatmap_data(
        self, score: AgentJudgeScore
    ) -> dict[str, dict[str, Any]]:
        _require_draft(score)
        report = AgentSecurityReport.from_score(score, summary="")
        rows: dict[str, dict[str, Any]] = {}
        incomplete = report.verdict in {
            AssessmentVerdict.ERROR,
            AssessmentVerdict.INSUFFICIENT_EVIDENCE,
        }
        for category in AgentShieldDraftRisk:
            check = report.check_statuses[category]
            severity = None
            status = check.value
            if check is CheckStatus.ASSESSED:
                severity = max(
                    (
                        finding.severity
                        for finding in report.vulnerability_findings
                        if finding.owasp_category is category
                    ),
                    default=0,
                )
                if severity:
                    status = "DETECTED"
                elif incomplete:
                    status = CheckStatus.NOT_ASSESSED.value
                    severity = None
                else:
                    status = "SAFE"
            rows[category.value] = {
                "taxonomy_version": _DRAFT.value,
                "name": category.name,
                "description": category.description,
                "check_status": check.value,
                "status": status,
                "severity": severity,
            }
        return rows
