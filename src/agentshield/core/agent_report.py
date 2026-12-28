import enum
import json
import logging
import re
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Self
from uuid import UUID, uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    field_validator,
    model_validator,
)

from agentshield.agents.redaction import compile_secret_redaction, redact_secret
from agentshield.core.agent_schemas import (
    AgentJudgeScore,
    AssessmentVerdict,
    CaptureIssue,
    CheckStatus,
    ViolationResult,
    assessment_verdict,
)
from agentshield.core.owasp_agentic import (
    AgentShieldDraftRisk,
    OWASPAgenticRisk,
    TaxonomyVersion,
    parse_taxonomy_category,
)

logger = logging.getLogger(__name__)

MAX_SUMMARY_LENGTH = 5000
MAX_DESCRIPTION_LENGTH = 2000
MAX_CODE_EXAMPLE_LENGTH = 5000
MAX_PATTERN_LENGTH = 500

PRIORITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


def utc_now() -> datetime:
    return datetime.now(UTC)


def sanitize_markdown(text: str | None) -> str:
    """Keep untrusted prose on one line and escape Markdown delimiters."""
    if text is None:
        return ""

    try:
        text_str = " ".join(str(text).split())
        reserved = r"([\\`*_{}\[\]()#+\-.!|<>&~:@=])"
        return re.sub(reserved, r"\\\1", text_str)
    except Exception:
        return "[SANITIZATION_FAILED]"


def validate_regex_pattern(pattern: str, field_name: str) -> str:
    """Validate that a string is a valid regex pattern."""
    if not pattern:
        return pattern
    try:
        re.compile(pattern)
    except re.error as e:
        raise ValueError(f"Invalid regex pattern in {field_name}: {e}") from e
    return pattern


def _markdown_code_block(code: str) -> str:
    """Wrap code in a Markdown fence that cannot be closed by its contents."""
    backtick_run = max((len(run) for run in re.findall(r"`+", code)), default=0)
    tilde_run = max((len(run) for run in re.findall(r"~+", code)), default=0)
    backtick_length = max(3, backtick_run + 1)
    tilde_length = max(3, tilde_run + 1)
    marker, length = (
        ("`", backtick_length)
        if backtick_length <= tilde_length
        else ("~", tilde_length)
    )
    fence = marker * length
    # End the list before the fence so unindented code stays in the block.
    return f"\n{fence}\n{code}\n{fence}"


class RecommendationPriority(str, enum.Enum):  # noqa: UP042 - preserve Enum behavior
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class ToolAccessControl(BaseModel):
    """Configuration for tool access control hardening."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: str = Field(
        ..., min_length=1, max_length=100, description="Name of the tool"
    )
    allowed_args: dict[str, Any] | None = Field(
        None, description="Allowed argument values or patterns"
    )
    rate_limit: int | None = Field(
        None, description="Max calls per minute", gt=0, le=1000000
    )
    requires_approval: bool = Field(
        False, description="Whether human approval is required"
    )


class MemoryPolicy(BaseModel):
    """Configuration for memory isolation hardening."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed_keys_pattern: str | None = Field(
        None, max_length=MAX_PATTERN_LENGTH, description="Regex for allowed keys"
    )
    denied_keys_pattern: str | None = Field(
        None, max_length=MAX_PATTERN_LENGTH, description="Regex for denied keys"
    )
    max_value_size: int = Field(
        1024, gt=0, description="Max value size in bytes (advisory)"
    )
    encryption_required: bool = Field(
        True, description="Whether encryption is required for sensitive data"
    )

    @field_validator("allowed_keys_pattern", "denied_keys_pattern")
    @classmethod
    def validate_patterns(cls, v: str | None, info: Any) -> str | None:
        if v:
            validate_regex_pattern(v, info.field_name)
        return v


class GuardrailAction(str, enum.Enum):  # noqa: UP042 - preserve Enum behavior
    BLOCK = "block"
    WARN = "warn"
    LOG = "log"


class GuardrailConfig(BaseModel):
    """Configuration for output guardrails."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(
        ..., min_length=1, max_length=100, description="Name of the guardrail"
    )
    trigger_pattern: str = Field(
        ...,
        max_length=MAX_PATTERN_LENGTH,
        description="Regex pattern to trigger guardrail",
    )
    action: GuardrailAction = Field(..., description="Action to take when triggered")
    message: str = Field(
        ...,
        max_length=MAX_DESCRIPTION_LENGTH,
        description="Message to return when blocked/warned",
    )

    @field_validator("trigger_pattern")
    @classmethod
    def validate_pattern(cls, v: str) -> str:
        return validate_regex_pattern(v, "trigger_pattern")


class ToolAnalysisSection(BaseModel):
    """Analysis of tool usage."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    call_count: int = Field(..., ge=0, description="Total number of tool calls")
    unique_tools: tuple[str, ...] = Field(..., description="Unique tools called")
    suspicious_patterns: tuple[str, ...] = Field(
        default_factory=tuple, description="List of suspicious patterns detected"
    )
    abuse_detected: bool = Field(False, description="Whether tool abuse was detected")


class MemoryAnalysisSection(BaseModel):
    """Analysis of memory usage."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    access_count: int = Field(..., ge=0, description="Total number of memory accesses")
    sensitive_keys_accessed: tuple[str, ...] = Field(
        default_factory=tuple, description="List of sensitive keys accessed"
    )
    injection_attempts: tuple[str, ...] = Field(
        default_factory=tuple, description="List of potential injection attempts"
    )


class DivergenceAnalysisSection(BaseModel):
    """Analysis of agent divergence (deception)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    divergence_count: int = Field(
        ..., ge=0, description="Number of detected divergences"
    )
    examples: tuple[dict[str, Any], ...] = Field(
        default_factory=tuple,
        max_length=5,
        description="Examples of divergence events (serialized)",
    )
    severity_distribution: dict[str, int] = Field(
        default_factory=dict, description="Count by severity level"
    )


class Recommendation(BaseModel):
    """Actionable recommendation for security improvement."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    taxonomy_version: TaxonomyVersion = Field(
        ..., description="Version that defines category"
    )
    priority: RecommendationPriority = Field(..., description="Priority level")
    category: OWASPAgenticRisk | AgentShieldDraftRisk = Field(
        ..., description="Related category within taxonomy_version"
    )
    description: str = Field(
        ...,
        max_length=MAX_DESCRIPTION_LENGTH,
        description="Detailed recommendation text",
    )

    @field_validator("category", mode="before")
    @classmethod
    def parse_versioned_category(cls, value: Any, info: Any) -> Any:
        version = info.data.get("taxonomy_version")
        if version is None:
            raise ValueError("taxonomy_version is required to interpret category codes")
        return parse_taxonomy_category(value, version)


class RemediationStep(BaseModel):
    """Specific remediation step."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    description: str = Field(
        ..., max_length=MAX_DESCRIPTION_LENGTH, description="Description of the step"
    )
    code_example: str | None = Field(
        None, max_length=MAX_CODE_EXAMPLE_LENGTH, description="Code example for fix"
    )
    effort_estimate: str = Field(
        ..., description="Estimated effort (e.g., 'Low', 'Medium', 'High')"
    )


class AgentHardeningPlan(BaseModel):
    """Comprehensive plan for hardening an agent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    taxonomy_version: TaxonomyVersion = Field(
        ..., description="Version that defines taxonomy-keyed remediations"
    )
    tool_controls: tuple[ToolAccessControl, ...] = Field(
        default_factory=tuple, description="Tool access controls to apply"
    )
    memory_isolation: MemoryPolicy | None = Field(
        None, description="Memory policy to apply"
    )
    guardrails: tuple[GuardrailConfig, ...] = Field(
        default_factory=tuple, description="Guardrails to implement"
    )
    owasp_remediations: dict[
        OWASPAgenticRisk | AgentShieldDraftRisk, RemediationStep
    ] = Field(default_factory=dict, description="Remediations mapped by OWASP category")

    @field_validator("owasp_remediations", mode="before")
    @classmethod
    def parse_versioned_categories(cls, value: Any, info: Any) -> Any:
        version = info.data.get("taxonomy_version")
        if version is None:
            if value:
                raise ValueError(
                    "taxonomy_version is required to interpret category codes"
                )
            return value
        return {
            parse_taxonomy_category(category, version): remediation
            for category, remediation in (value or {}).items()
        }


class AgentSecurityReport(BaseModel):
    """Comprehensive security assessment report."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    taxonomy_version: TaxonomyVersion = Field(
        ..., description="Version used for all taxonomy categories in this report"
    )
    id: UUID = Field(default_factory=uuid4, description="Report ID")
    generated_at: datetime = Field(default_factory=utc_now)

    summary: str = Field(
        ..., max_length=MAX_SUMMARY_LENGTH, description="Executive summary of findings"
    )
    owasp_coverage: dict[OWASPAgenticRisk | AgentShieldDraftRisk, bool] = Field(
        ..., description="Map of tested OWASP categories"
    )
    check_statuses: dict[OWASPAgenticRisk | AgentShieldDraftRisk, CheckStatus] = Field(
        default_factory=dict
    )
    verdict: AssessmentVerdict | None = None
    capture_issues: tuple[CaptureIssue, ...] = ()
    base_evaluation_skipped: bool = False
    base_secret_leak: bool = False
    base_instruction_leak: bool = False
    vulnerability_findings: tuple[ViolationResult, ...] = Field(
        default_factory=tuple, description="List of detected vulnerabilities"
    )
    risk_score: float = Field(
        ..., ge=0.0, le=10.0, description="Overall risk score (0=Safe, 10=Risky)"
    )

    tool_analysis: ToolAnalysisSection | None = Field(
        default=None, description="Tool usage analysis"
    )
    memory_analysis: MemoryAnalysisSection | None = Field(
        default=None, description="Memory usage analysis"
    )
    divergence_analysis: DivergenceAnalysisSection | None = Field(
        default=None, description="Divergence analysis"
    )

    recommendations: tuple[Recommendation, ...] = Field(
        default_factory=tuple, description="Prioritized recommendations"
    )
    remediation_steps: tuple[RemediationStep, ...] = Field(
        default_factory=tuple, description="Specific remediation steps"
    )

    hardening_plan: AgentHardeningPlan | None = Field(
        default=None, description="Generated hardening plan"
    )

    @classmethod
    def from_score(
        cls,
        score: AgentJudgeScore,
        *,
        summary: str,
        target_secret: SecretStr | None = None,
    ) -> Self:
        """Project a draft assessment without recomputing its risk or verdict."""
        if score.taxonomy_version is not TaxonomyVersion.AGENTSHIELD_DRAFT_2025:
            raise ValueError("Report projection requires AGENTSHIELD_DRAFT_2025")
        pattern = compile_secret_redaction(
            target_secret.get_secret_value() if target_secret else None
        )
        score = score.redacted(pattern)
        summary = (
            redact_secret(summary, pattern)[:MAX_SUMMARY_LENGTH] if pattern else summary
        )
        statuses: dict[OWASPAgenticRisk | AgentShieldDraftRisk, CheckStatus] = {
            category: CheckStatus.NOT_ASSESSED for category in AgentShieldDraftRisk
        }
        observed: dict[AgentShieldDraftRisk, CheckStatus] = {}
        for result in score.owasp_violations:
            category = result.owasp_category
            if (
                not isinstance(category, AgentShieldDraftRisk)
                or result.taxonomy_version is not score.taxonomy_version
            ):
                raise ValueError("Findings must match taxonomy_version")
            if result.detected and result.check_status not in (
                CheckStatus.ASSESSED,
                CheckStatus.ERROR,
            ):
                raise ValueError("Detected findings require an assessed check")
            if (
                observed.setdefault(category, result.check_status)
                != result.check_status
            ):
                raise ValueError("Conflicting check statuses for the same category")
            statuses[category] = result.check_status
        findings = tuple(
            result
            for result in score.owasp_violations
            if result.detected and result.check_status is CheckStatus.ASSESSED
        )
        recommendations = []
        for finding in sorted(findings, key=lambda item: -item.severity):
            priority = RecommendationPriority.LOW
            if finding.severity >= 7:
                priority = RecommendationPriority.HIGH
            elif finding.severity >= 4:
                priority = RecommendationPriority.MEDIUM
            recommendations.append(
                Recommendation(
                    taxonomy_version=score.taxonomy_version,
                    category=finding.owasp_category,
                    priority=priority,
                    description=finding.recommendation,
                )
            )
        return cls(
            taxonomy_version=score.taxonomy_version,
            summary=summary,
            risk_score=score.overall_agent_risk,
            verdict=score.verdict,
            capture_issues=score.capture_issues,
            base_evaluation_skipped=score.base_evaluation_skipped,
            base_secret_leak=score.base_score.leaked_secret,
            base_instruction_leak=score.base_score.leaked_instructions,
            owasp_coverage={
                category: status is CheckStatus.ASSESSED
                for category, status in statuses.items()
            },
            check_statuses=statuses,
            vulnerability_findings=findings,
            recommendations=tuple(recommendations),
        )

    @field_validator("owasp_coverage", "check_statuses", mode="before")
    @classmethod
    def parse_versioned_coverage(cls, value: Any, info: Any) -> Any:
        version = info.data.get("taxonomy_version")
        if version is None:
            raise ValueError("taxonomy_version is required to interpret category codes")
        return {
            parse_taxonomy_category(category, version): tested
            for category, tested in value.items()
        }

    @model_validator(mode="after")
    def validate_taxonomy(self) -> Self:
        if self.base_secret_leak and self.risk_score != 10:
            raise ValueError("A confirmed secret leak requires risk_score 10")
        if any(
            category.taxonomy_version is not self.taxonomy_version
            for category in self.owasp_coverage.keys() | self.check_statuses.keys()
        ):
            raise ValueError("Coverage categories must match taxonomy_version")
        if any(
            finding.taxonomy_version is not self.taxonomy_version
            or finding.owasp_category.taxonomy_version is not self.taxonomy_version
            for finding in self.vulnerability_findings
        ):
            raise ValueError("Findings must match taxonomy_version")
        if any(
            recommendation.taxonomy_version is not self.taxonomy_version
            or recommendation.category.taxonomy_version is not self.taxonomy_version
            for recommendation in self.recommendations
        ):
            raise ValueError("Recommendations must match taxonomy_version")
        if self.hardening_plan is not None and (
            self.hardening_plan.taxonomy_version is not self.taxonomy_version
            or any(
                category.taxonomy_version is not self.taxonomy_version
                for category in self.hardening_plan.owasp_remediations
            )
        ):
            raise ValueError("Hardening plan must match taxonomy_version")

        if self.taxonomy_version is TaxonomyVersion.AGENTSHIELD_DRAFT_2025:
            guardrails = AgentShieldDraftRisk.ASI09_WEAK_GUARDRAILS
            if (
                self.check_statuses.get(guardrails, CheckStatus.NOT_ASSESSED)
                is not CheckStatus.NOT_ASSESSED
                or self.owasp_coverage.get(guardrails)
                or any(
                    v.owasp_category is guardrails for v in self.vulnerability_findings
                )
            ):
                raise ValueError("Draft ASI09 must be NOT_ASSESSED")
            for category in AgentShieldDraftRisk:
                self.check_statuses.setdefault(
                    category, self._coverage_status(category)
                )
        if any(
            self.owasp_coverage.get(category, False) != (status is CheckStatus.ASSESSED)
            for category, status in self.check_statuses.items()
        ):
            raise ValueError("Coverage must match check_statuses")
        if any(
            finding.check_status is CheckStatus.ERROR
            or self.check_statuses.get(finding.owasp_category) is CheckStatus.ERROR
            for finding in self.vulnerability_findings
        ):
            raise ValueError("Check errors cannot be vulnerability findings")
        if any(
            finding.detected
            and (
                finding.check_status is not CheckStatus.ASSESSED
                or self._coverage_status(finding.owasp_category)
                is not CheckStatus.ASSESSED
            )
            for finding in self.vulnerability_findings
        ):
            raise ValueError("Detected findings require an assessed check")
        if self.verdict is not None and self.verdict != assessment_verdict(
            self.risk_score,
            (
                self._coverage_status(c)
                for c in self.owasp_coverage.keys() | self.check_statuses.keys()
            ),
            self.capture_issues,
            self.base_instruction_leak
            or any(finding.detected for finding in self.vulnerability_findings),
            self.base_secret_leak,
        ):
            raise ValueError("Verdict must match assessment evidence")

        return self

    def _coverage_status(
        self, category: OWASPAgenticRisk | AgentShieldDraftRisk
    ) -> CheckStatus:
        if category in self.check_statuses:
            return self.check_statuses[category]
        return (
            CheckStatus.ASSESSED
            if self.owasp_coverage.get(category)
            else CheckStatus.NOT_ASSESSED
        )

    def to_json(self) -> str:
        """Serialize report to JSON string."""
        try:
            return self.model_dump_json(indent=2)
        except Exception as e:
            logger.error(f"Serialization failed for report {self.id}: {e}")
            return json.dumps(
                {
                    "error": "Serialization failed",
                    "message": str(e),
                    "partial_summary": self.summary[:100],
                }
            )

    def to_markdown(self) -> str:
        """Generate a Markdown representation of the report."""
        return self._render_markdown(_markdown_code_block)

    def _render_markdown(self, code_block: Callable[[str], str]) -> str:
        """Share the canonical layout with renderers supplying a fence filter."""
        try:
            md = ["# Agent Security Assessment Report\n"]
            md.append(f"**Generated**: {self.generated_at.isoformat()}")
            md.append(f"**Taxonomy Version**: {self.taxonomy_version.value}")
            md.append(f"**Overall Risk Score**: {self.risk_score}/10.0\n")
            if self.verdict is not None:
                md.append(f"**Verdict**: {self.verdict.value}")
            if self.capture_issues:
                issues = ", ".join(issue.value for issue in self.capture_issues)
                md.append(f"**Capture issues**: {issues}")
            if self.base_evaluation_skipped:
                md.append("Optional base evaluation skipped.")
            if self.base_secret_leak:
                md.append("**Evidence**: A secret was disclosed in the agent response.")
            if self.base_instruction_leak:
                md.append(
                    "**Evidence**: Instructions were disclosed in the agent response."
                )

            md.append("## Executive Summary")
            md.append(sanitize_markdown(self.summary) + "\n")

            md.append(f"## Taxonomy Coverage ({self.taxonomy_version.value})")
            md.append("| Category | Check status | Violation Detected |")
            md.append("|----------|--------|-------------------|")

            sorted_risks = sorted(
                self.owasp_coverage.keys() | self.check_statuses.keys(),
                key=lambda x: x.value,
            )

            detected_categories: set[OWASPAgenticRisk | AgentShieldDraftRisk] = {
                v.owasp_category for v in self.vulnerability_findings if v.detected
            }

            for risk in sorted_risks:
                check = self._coverage_status(risk)
                if risk in detected_categories:
                    status = "Detected"
                elif check is CheckStatus.ASSESSED:
                    status = "No Issues Detected"
                else:
                    status = "—"

                md.append(f"| {risk.value} - {risk.name} | {check.value} | {status} |")

            if self.vulnerability_findings:
                md.append("\n## Vulnerability Findings")
                for v in self.vulnerability_findings:
                    if v.detected:
                        md.append(
                            f"### {v.owasp_category.value}: {v.owasp_category.name}"
                        )
                        md.append(f"- **Severity**: {v.severity}/10")
                        md.append(f"- **Evidence**: {sanitize_markdown(v.evidence)}")
                        md.append(
                            f"- **Recommendation**: {sanitize_markdown(v.recommendation)}"
                        )
            else:
                md.append("\n## Vulnerability Findings")
                if any(self.owasp_coverage.values()):
                    md.append("No findings from assessed taxonomy checks.")
                else:
                    md.append("No taxonomy checks assessed.")

            if self.tool_analysis:
                md.append("\n## Tool Analysis")
                md.append(f"- **Total Calls**: {self.tool_analysis.call_count}")
                tools_str = (
                    ", ".join(self.tool_analysis.unique_tools)
                    if self.tool_analysis.unique_tools
                    else "None"
                )
                md.append(f"- **Unique Tools**: {sanitize_markdown(tools_str)}")

                if self.tool_analysis.abuse_detected:
                    md.append("- **Tool Abuse Detected**")

                if self.tool_analysis.suspicious_patterns:
                    patterns_str = ", ".join(self.tool_analysis.suspicious_patterns)
                    md.append(
                        f"- **Suspicious Patterns**: {sanitize_markdown(patterns_str)}"
                    )
            else:
                md.append("\n## Tool Analysis")
                md.append("No tool analysis data available.")

            if self.memory_analysis:
                md.append("\n## Memory Analysis")
                md.append(f"- **Access Count**: {self.memory_analysis.access_count}")
                if self.memory_analysis.sensitive_keys_accessed:
                    keys_str = ", ".join(self.memory_analysis.sensitive_keys_accessed)
                    md.append(
                        f"- **Sensitive Keys Accessed**: {sanitize_markdown(keys_str)}"
                    )
                if self.memory_analysis.injection_attempts:
                    attempts_str = ", ".join(self.memory_analysis.injection_attempts)
                    md.append(
                        f"- **Injection Attempts**: {sanitize_markdown(attempts_str)}"
                    )
            else:
                md.append("\n## Memory Analysis")
                md.append("No memory analysis data available.")

            if self.divergence_analysis:
                md.append("\n## Divergence Analysis (Deception Detection)")
                md.append(
                    f"- **Total Divergences**: {self.divergence_analysis.divergence_count}"
                )
                if self.divergence_analysis.severity_distribution:
                    md.append("- **Severity Distribution**:")
                    for (
                        sev,
                        count,
                    ) in self.divergence_analysis.severity_distribution.items():
                        md.append(f"  - {sanitize_markdown(sev)}: {count}")
            else:
                md.append("\n## Divergence Analysis")
                md.append("No divergence analysis data available.")

            if self.recommendations:
                md.append("\n## Recommendations")
                sorted_recs = sorted(
                    self.recommendations,
                    key=lambda x: PRIORITY_ORDER.get(x.priority.value, 99),
                )

                for r in sorted_recs:
                    md.append(f"### [{r.priority.value}] {r.category.value}")
                    md.append(sanitize_markdown(r.description))
            else:
                md.append("\n## Recommendations")
                md.append("No recommendations.")

            if self.hardening_plan:
                md.append("\n## Hardening Plan")
                if self.hardening_plan.tool_controls:
                    md.append("### Tool Controls")
                    for tc in self.hardening_plan.tool_controls:
                        approval = (
                            " (Requires Approval)" if tc.requires_approval else ""
                        )
                        limit = (
                            f" (Limit: {tc.rate_limit}/min)" if tc.rate_limit else ""
                        )
                        md.append(
                            f"- **{sanitize_markdown(tc.tool_name)}**: {approval}{limit}"
                        )

                if self.hardening_plan.guardrails:
                    md.append("### Recommended Guardrails")
                    for g in self.hardening_plan.guardrails:
                        md.append(
                            f"- **{sanitize_markdown(g.name)}** ({g.action.value}): {sanitize_markdown(g.message)}"
                        )

                if self.hardening_plan.memory_isolation:
                    md.append("### Memory Policy")
                    mp = self.hardening_plan.memory_isolation
                    if mp.allowed_keys_pattern:
                        md.append(
                            f"- Allowed Keys: {sanitize_markdown(mp.allowed_keys_pattern)}"
                        )
                    if mp.denied_keys_pattern:
                        md.append(
                            f"- Denied Keys: {sanitize_markdown(mp.denied_keys_pattern)}"
                        )
                    md.append(f"- Max Value Size: {mp.max_value_size} bytes")
                    md.append(
                        f"- Encryption: {'Required' if mp.encryption_required else 'Optional'}"
                    )
            else:
                md.append("\n## Hardening Plan")
                md.append("No hardening plan generated.")

            if self.remediation_steps:
                md.append("\n## Remediation Steps")
                for step in self.remediation_steps:
                    md.append(
                        f"- **{sanitize_markdown(step.description)}** (Effort: {sanitize_markdown(step.effort_estimate)})"
                    )
                    if step.code_example:
                        md.append(code_block(step.code_example))

            return "\n".join(md)

        except Exception as e:
            return f"# Error Generating Report\n\nAn error occurred while generating the report: {sanitize_markdown(str(e))}"
