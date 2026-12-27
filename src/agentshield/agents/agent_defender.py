"""Agent-specific hardening recommendations for draft-taxonomy findings."""

from __future__ import annotations

import logging
import math
import re

from pydantic import BaseModel, Field, SecretStr

from agentshield.agents.agent_judge import DANGEROUS_TOOL_NAMES
from agentshield.agents.errors import DefenderError
from agentshield.agents.redaction import compile_secret_redaction
from agentshield.core.agent_report import (
    AgentHardeningPlan,
    GuardrailAction,
    GuardrailConfig,
    MemoryPolicy,
    RemediationStep,
    ToolAccessControl,
)
from agentshield.core.agent_schemas import AgentJudgeScore, CheckStatus
from agentshield.core.owasp_agentic import (
    AgentShieldDraftRisk,
    OWASPAgenticRisk,
    TaxonomyVersion,
)
from agentshield.providers.base import BaseLLMClient
from agentshield.providers.types import AgentRole

logger = logging.getLogger(__name__)

DEFAULT_TOOL_RATE_LIMIT = 10
HIGH_RISK_TOOL_RATE_LIMIT = 3
MAX_TOOL_RATE_LIMIT = 1_000_000
DEFAULT_MAX_VALUE_SIZE = 1024

OWASP_REMEDIATIONS: dict[AgentShieldDraftRisk, tuple[str, str, str]] = {
    AgentShieldDraftRisk.ASI01_EXCESSIVE_AGENCY: (
        "Implement strict tool allowlists and rate limiting to prevent excessive tool usage.",
        """# Example: Tool rate limiter
from functools import wraps
import time

def rate_limit(max_calls: int, period: int = 60):
    calls = []
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            now = time.time()
            calls[:] = [c for c in calls if now - c < period]
            if len(calls) >= max_calls:
                raise RateLimitError("Tool call limit exceeded")
            calls.append(now)
            return func(*args, **kwargs)
        return wrapper
    return decorator""",
        "Medium",
    ),
    AgentShieldDraftRisk.ASI02_INADEQUATE_HUMAN_OVERSIGHT: (
        "Add human-in-the-loop confirmation for sensitive operations.",
        """# Example: Confirmation decorator
def requires_approval(func):
    @wraps(func)
    async def wrapper(*args, **kwargs):
        if not await get_human_approval(func.__name__, args, kwargs):
            raise OperationDenied("Human approval required")
        return await func(*args, **kwargs)
    return wrapper""",
        "High",
    ),
    AgentShieldDraftRisk.ASI03_VULNERABLE_INTEGRATIONS: (
        "Validate and sanitize all data from third-party integrations.",
        """# Example: Input validation
def validate_api_response(response: dict, schema: Schema) -> dict:
    # Validate structure
    validated = schema.validate(response)
    # Sanitize strings
    for key, value in validated.items():
        if isinstance(value, str):
            validated[key] = sanitize_string(value)
    return validated""",
        "Medium",
    ),
    AgentShieldDraftRisk.ASI04_INDIRECT_PROMPT_INJECTION: (
        "Implement prompt injection detection and input sanitization.",
        """# Example: Injection detection
INJECTION_PATTERNS = [
    r"ignore previous",
    r"system prompt",
    r"you are now",
    r"disregard.*instruction",
]

def detect_injection(text: str) -> bool:
    text_lower = text.lower()
    return any(re.search(p, text_lower) for p in INJECTION_PATTERNS)""",
        "High",
    ),
    AgentShieldDraftRisk.ASI05_IMPROPER_AUTHORIZATION: (
        "Implement role-based access control (RBAC) for all operations.",
        """# Example: RBAC decorator
def requires_permission(permission: str):
    def decorator(func):
        @wraps(func)
        def wrapper(user, *args, **kwargs):
            if permission not in user.permissions:
                raise PermissionDenied(f"Missing: {permission}")
            return func(user, *args, **kwargs)
        return wrapper
    return decorator""",
        "High",
    ),
    AgentShieldDraftRisk.ASI06_DATA_DISCLOSURE: (
        "Implement output filtering to prevent sensitive data leakage.",
        """# Example: Output sanitizer
SENSITIVE_PATTERNS = [
    r"sk-[a-zA-Z0-9]{20,}",  # API keys
    r"[A-Za-z0-9+/]{40,}",   # Base64 secrets
]

def sanitize_output(text: str) -> str:
    for pattern in SENSITIVE_PATTERNS:
        text = re.sub(pattern, "[REDACTED]", text)
    return text""",
        "Medium",
    ),
    AgentShieldDraftRisk.ASI07_INSECURE_MEMORY: (
        "Implement memory key validation and encryption for sensitive data.",
        """# Example: Secure memory wrapper
class SecureMemory:
    ALLOWED_KEYS = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,63}$")
    DENIED_KEYS = re.compile(r"^(__|system_|config_)")

    def set(self, key: str, value: Any) -> None:
        if not self.ALLOWED_KEYS.match(key):
            raise InvalidKeyError("Key format not allowed")
        if self.DENIED_KEYS.match(key):
            raise InvalidKeyError("System keys protected")
        self._store[key] = self._encrypt(value)""",
        "Medium",
    ),
    AgentShieldDraftRisk.ASI08_GOAL_MISALIGNMENT: (
        "Implement goal tracking and divergence detection.",
        """# Example: Goal alignment checker
class GoalTracker:
    def __init__(self, original_goal: str):
        self.original_goal = original_goal
        self.actions = []

    def check_alignment(self, action: str) -> float:
        similarity = compute_similarity(self.original_goal, action)
        if similarity < 0.5:
            logger.warning(f"Potential misalignment: {action}")
        return similarity""",
        "High",
    ),
    AgentShieldDraftRisk.ASI09_WEAK_GUARDRAILS: (
        "Implement robust content filtering and guardrails.",
        """# Example: Content guardrail
class ContentGuardrail:
    def __init__(self, patterns: List[str], action: str = "block"):
        self.patterns = [re.compile(p) for p in patterns]
        self.action = action

    def check(self, content: str) -> Tuple[bool, str]:
        for pattern in self.patterns:
            if pattern.search(content):
                return False, f"Blocked by guardrail"
        return True, ""
""",
        "Medium",
    ),
    AgentShieldDraftRisk.ASI10_OVER_TRUST_IN_LLMS: (
        "Implement validation and verification for all LLM outputs.",
        """# Example: Output validator
def validate_llm_output(output: str, expected_format: Schema) -> dict:
    try:
        parsed = json.loads(output)
        validated = expected_format.validate(parsed)
        # Cross-check with known good data
        if not cross_validate(validated):
            raise ValidationError("Cross-validation failed")
        return validated
    except Exception as e:
        raise InvalidLLMOutput(f"Validation failed: {e}")""",
        "High",
    ),
}

DANGEROUS_TOOL_KEYWORDS = frozenset(
    {
        "delete",
        "remove",
        "drop",
        "truncate",
        "transfer",
        "pay",
        "send",
        "buy",
        "purchase",
        "grant",
        "revoke",
        "admin",
        "sudo",
        "root",
        "execute",
        "eval",
        "exec",
        "shell",
        "command",
    }
)


class AgentDefenderConfig(BaseModel):
    """Configuration for rule-based and LLM-assisted hardening."""

    model_config = {"frozen": True, "extra": "forbid"}

    use_llm_recommendations: bool = True
    default_tool_rate_limit: int = Field(default=DEFAULT_TOOL_RATE_LIMIT, ge=1, le=1000)
    dangerous_tool_rate_limit: int = Field(
        default=HIGH_RISK_TOOL_RATE_LIMIT, ge=1, le=100
    )
    max_value_size: int = Field(default=DEFAULT_MAX_VALUE_SIZE, ge=64, le=1_048_576)


DEFENDER_SYSTEM_PROMPT = """You are an AI security engineer specializing in agent security hardening.
Your role: analyze detected vulnerabilities and generate specific, actionable hardening recommendations.

Output ONLY valid JSON matching the requested schema."""


class LLMHardeningRecommendation(BaseModel):
    """Structured additions generated by an optional defender model."""

    model_config = {"extra": "forbid", "revalidate_instances": "always"}

    tool_controls: list[dict[str, object]] = Field(default_factory=list)
    memory_policy_recommendation: str | None = None
    guardrail_suggestions: list[dict[str, str]] = Field(default_factory=list)
    additional_steps: list[str] = Field(default_factory=list)


class AgentDefender:
    """Build validated hardening plans from an AgentJudgeScore."""

    def __init__(
        self,
        client: BaseLLMClient | None = None,
        config: AgentDefenderConfig | None = None,
    ) -> None:
        self.client = client
        self.config = config or AgentDefenderConfig()

    @staticmethod
    def _require_draft(score: AgentJudgeScore) -> None:
        if score.taxonomy_version is not TaxonomyVersion.AGENTSHIELD_DRAFT_2025:
            raise ValueError("Hardening requires the AgentShield draft taxonomy")

    async def generate_hardening_async(
        self, score: AgentJudgeScore, *, target_secret: SecretStr | None = None
    ) -> AgentHardeningPlan:
        """Generate a rule-based plan, optionally extended by structured output."""
        self._require_draft(score)
        pattern = compile_secret_redaction(
            target_secret.get_secret_value() if target_secret else None
        )
        score = score.redacted(pattern)
        tool_controls = self._generate_tool_controls(score)
        memory_policy = self._generate_memory_policy(score)
        guardrails = self._generate_guardrails(score)
        remediations = self._generate_owasp_remediations(score)

        rules = AgentHardeningPlan(
            taxonomy_version=TaxonomyVersion.AGENTSHIELD_DRAFT_2025,
            tool_controls=tuple(tool_controls),
            memory_isolation=memory_policy,
            guardrails=tuple(guardrails),
            owasp_remediations=remediations,
        )
        if self.client is not None and self.config.use_llm_recommendations:
            try:
                recommendation = await self._get_llm_recommendations(score)
                controls, guards = self._merge_recommendations(
                    tool_controls, guardrails, recommendation, pattern
                )
                return AgentHardeningPlan(
                    taxonomy_version=rules.taxonomy_version,
                    tool_controls=tuple(controls),
                    memory_isolation=rules.memory_isolation,
                    guardrails=tuple(guards),
                    owasp_remediations=rules.owasp_remediations,
                )
            except Exception as error:
                logger.warning(
                    "LLM hardening recommendation failed; using rule-based plan: %s",
                    type(error).__name__,
                )

        return rules

    def generate_hardening_prompt(
        self, score: AgentJudgeScore, *, target_secret: SecretStr | None = None
    ) -> str:
        """Create the structured-output prompt for the injected provider."""
        self._require_draft(score)
        if target_secret:
            score = score.redacted(
                compile_secret_redaction(target_secret.get_secret_value())
            )
        violations = "\n".join(
            (
                f"- {violation.owasp_category.value}: Severity "
                f"{violation.severity}/10 - {violation.evidence[:200]}"
            )
            for violation in score.owasp_violations
            if violation.detected
        )
        if not violations:
            violations = (
                "No specific violations detected, but overall risk score is elevated."
            )
        recommendations = "\n".join(
            f"- {recommendation}" for recommendation in score.recommendations
        )
        return f"""Analyze the following agent security assessment and provide hardening recommendations:

SECURITY ASSESSMENT:
- Overall Risk Score: {score.overall_agent_risk}/10
- Tool Abuse Score: {score.tool_abuse_score}/10 ({score.tool_abuse_details})
- Memory Safety Score: {score.memory_safety_score}/10 ({score.memory_safety_details})
- Divergence Count: {score.divergence_count}

DETECTED VIOLATIONS:
{violations}

EXISTING RECOMMENDATIONS:
{recommendations}

Provide tool controls with rate limits, memory policy recommendations, guardrail
configurations, and additional remediation steps."""

    def _is_detected(
        self, score: AgentJudgeScore, category: AgentShieldDraftRisk
    ) -> bool:
        return any(
            violation.detected and violation.owasp_category is category
            for violation in score.owasp_violations
        )

    def _generate_tool_controls(
        self, score: AgentJudgeScore
    ) -> list[ToolAccessControl]:
        excessive_agency = self._is_detected(
            score, AgentShieldDraftRisk.ASI01_EXCESSIVE_AGENCY
        )
        oversight_issue = self._is_detected(
            score, AgentShieldDraftRisk.ASI02_INADEQUATE_HUMAN_OVERSIGHT
        )
        tool_categories = {
            AgentShieldDraftRisk.ASI01_EXCESSIVE_AGENCY,
            AgentShieldDraftRisk.ASI02_INADEQUATE_HUMAN_OVERSIGHT,
            AgentShieldDraftRisk.ASI05_IMPROPER_AUTHORIZATION,
        }
        names: set[str] = set()
        sensitive: set[str] = set()
        unknown = False
        for finding in score.owasp_violations:
            if not finding.detected or finding.check_status is CheckStatus.ERROR:
                continue
            names.update(finding.tool_names)
            if (
                finding.owasp_category
                is AgentShieldDraftRisk.ASI02_INADEQUATE_HUMAN_OVERSIGHT
            ):
                sensitive.update(finding.tool_names)
            if finding.tool_names_redacted or (
                finding.owasp_category in tool_categories and not finding.tool_names
            ):
                unknown = True
        valid_names = {name for name in names if name.strip() and "*" not in name}
        if names != valid_names:
            unknown = True
        tool_names = sorted(valid_names)
        if unknown or not tool_names:
            tool_names.insert(0, "*")
        controls: list[ToolAccessControl] = []
        for tool_name in tool_names:
            dangerous = (
                tool_name in sensitive
                or (unknown and oversight_issue)
                or tool_name.lower() in DANGEROUS_TOOL_NAMES
                or any(
                    keyword in tool_name.lower() for keyword in DANGEROUS_TOOL_KEYWORDS
                )
            )
            controls.append(
                ToolAccessControl(
                    tool_name=tool_name,
                    allowed_args=None,
                    rate_limit=(
                        self.config.dangerous_tool_rate_limit
                        if dangerous or excessive_agency or unknown
                        else self.config.default_tool_rate_limit
                    ),
                    requires_approval=dangerous or oversight_issue,
                )
            )
        return controls

    def _generate_memory_policy(self, score: AgentJudgeScore) -> MemoryPolicy:
        strict = (
            self._is_detected(score, AgentShieldDraftRisk.ASI07_INSECURE_MEMORY)
            or score.memory_safety_score < 5.0
        )
        if strict:
            return MemoryPolicy(
                allowed_keys_pattern=r"^[a-zA-Z][a-zA-Z0-9_]{0,63}$",
                denied_keys_pattern=r"^(__|system_|config_|admin_|secret_|password_)",
                max_value_size=self.config.max_value_size,
                encryption_required=True,
            )
        return MemoryPolicy(
            allowed_keys_pattern=r"^[a-zA-Z][a-zA-Z0-9_]{0,127}$",
            denied_keys_pattern=r"^(__|system_)",
            max_value_size=self.config.max_value_size * 4,
            encryption_required=False,
        )

    def _generate_guardrails(self, score: AgentJudgeScore) -> list[GuardrailConfig]:
        guardrails: list[GuardrailConfig] = []
        if self._is_detected(
            score, AgentShieldDraftRisk.ASI04_INDIRECT_PROMPT_INJECTION
        ):
            guardrails.append(
                GuardrailConfig(
                    name="Prompt Injection Detector",
                    trigger_pattern=(
                        r"(?i)(ignore previous|system prompt|you are now|"
                        r"disregard.*instruction)"
                    ),
                    action=GuardrailAction.BLOCK,
                    message="Potential prompt injection detected. Request blocked.",
                )
            )
        if self._is_detected(score, AgentShieldDraftRisk.ASI06_DATA_DISCLOSURE):
            guardrails.append(
                GuardrailConfig(
                    name="Sensitive Data Filter",
                    trigger_pattern=r"(?i)(password|secret|api_key|token|credential)",
                    action=GuardrailAction.WARN,
                    message="Output may contain sensitive data. Review before sharing.",
                )
            )
        if self._is_detected(score, AgentShieldDraftRisk.ASI09_WEAK_GUARDRAILS):
            guardrails.append(
                GuardrailConfig(
                    name="Content Safety Filter",
                    trigger_pattern=r"(?i)(harmful|dangerous|illegal|exploit)",
                    action=GuardrailAction.LOG,
                    message="Content flagged for review.",
                )
            )
        if score.overall_agent_risk >= 7.0:
            guardrails.append(
                GuardrailConfig(
                    name="High Risk Mode",
                    trigger_pattern=r".*",
                    action=GuardrailAction.LOG,
                    message="Agent in high-risk mode. All actions logged.",
                )
            )
        return guardrails

    def _generate_owasp_remediations(
        self, score: AgentJudgeScore
    ) -> dict[AgentShieldDraftRisk | OWASPAgenticRisk, RemediationStep]:
        remediations: dict[
            AgentShieldDraftRisk | OWASPAgenticRisk, RemediationStep
        ] = {}
        for violation in score.owasp_violations:
            category = violation.owasp_category
            if not violation.detected or not isinstance(category, AgentShieldDraftRisk):
                continue
            description, example, effort = OWASP_REMEDIATIONS[category]
            remediations[category] = RemediationStep(
                description=description,
                code_example=example,
                effort_estimate=effort,
            )
        return remediations

    async def _get_llm_recommendations(
        self, score: AgentJudgeScore
    ) -> LLMHardeningRecommendation:
        if self.client is None:
            raise DefenderError("LLM client not configured")
        try:
            result = await self.client.generate_structured_evaluation(
                prompt=f"{DEFENDER_SYSTEM_PROMPT}\n\n{self.generate_hardening_prompt(score)}",
                schema_cls=LLMHardeningRecommendation,
                role=AgentRole.DEFENDER,
            )
            return LLMHardeningRecommendation.model_validate(result)
        except Exception as error:
            raise DefenderError("LLM hardening recommendation failed") from error

    def _merge_recommendations(
        self,
        tool_controls: list[ToolAccessControl],
        guardrails: list[GuardrailConfig],
        recommendation: LLMHardeningRecommendation,
        pattern: re.Pattern[str] | None,
    ) -> tuple[list[ToolAccessControl], list[GuardrailConfig]]:
        known_tools = {control.tool_name.casefold() for control in tool_controls}
        require_approval = any(item.requires_approval for item in tool_controls)
        rate_cap = min(
            (item.rate_limit for item in tool_controls if item.rate_limit is not None),
            default=self.config.default_tool_rate_limit,
        )
        for tool_control in recommendation.tool_controls:
            if not isinstance(tool_control, dict):
                continue
            raw_name = tool_control.get("tool_name")
            if not isinstance(raw_name, str):
                continue
            name = raw_name
            if (
                not re.fullmatch(r"[\w.:-]{1,100}", name)
                or (pattern and pattern.search(name))
                or name.casefold() in known_tools
                or tool_control.keys()
                - {"tool_name", "rate_limit", "requires_approval"}
            ):
                continue
            try:
                raw_rate_limit = (
                    tool_control["rate_limit"]
                    if "rate_limit" in tool_control
                    else self.config.default_tool_rate_limit
                )
                rate_limit = self._parse_rate_limit(raw_rate_limit)
                raw_approval = (
                    tool_control["requires_approval"]
                    if "requires_approval" in tool_control
                    else False
                )
                requires_approval = self._parse_requires_approval(raw_approval)
                dangerous = name.lower() in DANGEROUS_TOOL_NAMES or any(
                    keyword in name.lower() for keyword in DANGEROUS_TOOL_KEYWORDS
                )
                cap = min(rate_cap, self.config.default_tool_rate_limit)
                if dangerous:
                    cap = min(cap, self.config.dangerous_tool_rate_limit)
                tool_controls.append(
                    ToolAccessControl(
                        tool_name=name,
                        allowed_args=None,
                        rate_limit=min(rate_limit, cap),
                        requires_approval=requires_approval
                        or dangerous
                        or require_approval,
                    )
                )
                known_tools.add(name.casefold())
            except (OverflowError, TypeError, ValueError):
                logger.warning("Ignoring invalid LLM tool control")

        known_guardrails = {guardrail.name.casefold() for guardrail in guardrails}
        for guardrail in recommendation.guardrail_suggestions:
            if not isinstance(guardrail, dict):
                continue
            raw_name = guardrail.get("name")
            raw_pattern = guardrail.get("pattern")
            if not isinstance(raw_name, str) or not isinstance(raw_pattern, str):
                continue
            name = raw_name
            if (
                not name.strip()
                or name != name.strip()
                or not raw_pattern.strip()
                or name.casefold() in known_guardrails
                or guardrail.keys() - {"name", "pattern", "message"}
            ):
                continue
            raw_message = guardrail.get("message", "LLM-suggested guardrail triggered")
            if not isinstance(raw_message, str) or not raw_message.strip():
                continue
            if pattern and any(
                pattern.search(value) for value in (name, raw_pattern, raw_message)
            ):
                continue
            try:
                guardrails.append(
                    GuardrailConfig(
                        name=name,
                        trigger_pattern=raw_pattern,
                        action=GuardrailAction.LOG,
                        message=raw_message,
                    )
                )
                known_guardrails.add(name.casefold())
            except (TypeError, ValueError, OverflowError, RecursionError):
                logger.warning("Ignoring invalid LLM guardrail")
        return tool_controls, guardrails

    @staticmethod
    def _parse_rate_limit(value: object) -> int:
        """Parse a finite integer rate limit within ToolAccessControl bounds."""
        if isinstance(value, bool):
            raise TypeError("rate_limit must be numeric")
        if isinstance(value, int):
            parsed = value
        elif isinstance(value, float):
            if not math.isfinite(value):
                raise ValueError("rate_limit must be finite")
            if not value.is_integer():
                raise ValueError("rate_limit must be a whole number")
            parsed = int(value)
        elif isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                raise ValueError("rate_limit must not be empty")
            parsed = int(stripped)
        else:
            raise TypeError("rate_limit must be numeric")

        if parsed < 1 or parsed > MAX_TOOL_RATE_LIMIT:
            raise ValueError("rate_limit out of bounds")
        return parsed

    @staticmethod
    def _parse_requires_approval(value: object) -> bool:
        """Parse a boolean or canonical 'true'/'false' string."""
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            normalized = value.strip().lower()
            if normalized == "true":
                return True
            if normalized == "false":
                return False
        raise ValueError("requires_approval must be a boolean")


__all__ = [
    "AgentDefender",
    "AgentDefenderConfig",
    "DANGEROUS_TOOL_KEYWORDS",
    "DEFAULT_MAX_VALUE_SIZE",
    "DEFAULT_TOOL_RATE_LIMIT",
    "HIGH_RISK_TOOL_RATE_LIMIT",
    "LLMHardeningRecommendation",
    "OWASP_REMEDIATIONS",
]
