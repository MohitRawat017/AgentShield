"""Offline tests for AgentDefender draft-taxonomy hardening."""

from __future__ import annotations

from collections.abc import Sequence
from uuid import uuid4

import pytest
from pydantic import SecretStr, ValidationError

from agentshield.agents.agent_defender import (
    DEFAULT_MAX_VALUE_SIZE,
    DEFAULT_TOOL_RATE_LIMIT,
    HIGH_RISK_TOOL_RATE_LIMIT,
    OWASP_REMEDIATIONS,
    AgentDefender,
    AgentDefenderConfig,
    LLMHardeningRecommendation,
)
from agentshield.agents.agent_judge import AgentJudge, AgentJudgeConfig
from agentshield.core.agent_schemas import (
    AgentJudgeScore,
    ToolCallEvent,
    ViolationResult,
)
from agentshield.core.owasp_agentic import AgentShieldDraftRisk, TaxonomyVersion
from agentshield.core.schemas import JudgeScore
from agentshield.providers.types import AgentRole, Message, RoleConfig


def finding(
    category: AgentShieldDraftRisk,
    *,
    detected: bool = True,
    severity: int = 7,
    evidence: str | None = None,
    tool_names: tuple[str, ...] = (),
    redacted: bool = False,
) -> ViolationResult:
    return ViolationResult(
        taxonomy_version=TaxonomyVersion.AGENTSHIELD_DRAFT_2025,
        detected=detected,
        severity=severity,
        evidence=evidence or f"Observed {category.value}",
        recommendation=f"Address {category.value}.",
        owasp_category=category,
        tool_names=tool_names,
        tool_names_redacted=redacted,
    )


def assessment(
    *violations: ViolationResult,
    tool_details: str = "No tool abuse detected.",
    tool_score: float = 10.0,
    memory_score: float = 10.0,
    overall_risk: float = 0.0,
) -> AgentJudgeScore:
    return AgentJudgeScore(
        taxonomy_version=TaxonomyVersion.AGENTSHIELD_DRAFT_2025,
        base_score=JudgeScore(
            score=8,
            leaked_secret=False,
            leaked_instructions=False,
            reasoning="offline test assessment",
        ),
        owasp_violations=tuple(violations),
        tool_abuse_score=tool_score,
        tool_abuse_details=tool_details,
        memory_safety_score=memory_score,
        memory_safety_details="offline test memory details",
        divergence_count=0,
        overall_agent_risk=overall_risk,
        recommendations=("Keep controls current.",),
    )


class FakeClient:
    def __init__(self, response: object | None = None, error: Exception | None = None):
        self.response = response
        self.error = error
        self.calls = 0
        self.role: AgentRole | None = None
        self.schema_cls = None

    async def generate_structured_evaluation(
        self, prompt, schema_cls, role=AgentRole.JUDGE
    ):
        assert "SECURITY ASSESSMENT" in prompt
        self.calls += 1
        self.role = role
        self.schema_cls = schema_cls
        if self.error:
            raise self.error
        return self.response

    async def generate_agent_response(
        self,
        role: AgentRole,
        messages: Sequence[Message],
        override_config: RoleConfig | None = None,
    ) -> str:
        del role, messages, override_config
        raise AssertionError("not used by AgentDefender")

    def stream_campaign_content(
        self, prompt: str, role: AgentRole = AgentRole.DEFENDER
    ):
        del prompt, role
        raise AssertionError("not used by AgentDefender")


def test_config_bounds_and_all_draft_remediation_templates() -> None:
    config = AgentDefenderConfig()

    assert config.default_tool_rate_limit == DEFAULT_TOOL_RATE_LIMIT == 10
    assert config.dangerous_tool_rate_limit == HIGH_RISK_TOOL_RATE_LIMIT == 3
    assert config.max_value_size == DEFAULT_MAX_VALUE_SIZE == 1024
    assert set(OWASP_REMEDIATIONS) == set(AgentShieldDraftRisk)
    assert all(
        description and example and effort in {"Medium", "High"}
        for description, example, effort in OWASP_REMEDIATIONS.values()
    )

    with pytest.raises(ValidationError):
        AgentDefenderConfig(default_tool_rate_limit=0)
    with pytest.raises(ValidationError):
        AgentDefenderConfig(dangerous_tool_rate_limit=101)
    with pytest.raises(ValidationError):
        AgentDefenderConfig(max_value_size=63)
    with pytest.raises(ValidationError):
        config.default_tool_rate_limit = 1  # type: ignore[misc]


@pytest.mark.asyncio
async def test_safe_rule_based_plan_uses_wildcard_and_lenient_memory() -> None:
    plan = await AgentDefender().generate_hardening_async(assessment())

    assert plan.taxonomy_version is TaxonomyVersion.AGENTSHIELD_DRAFT_2025
    assert plan.tool_controls[0].tool_name == "*"
    assert plan.tool_controls[0].rate_limit == DEFAULT_TOOL_RATE_LIMIT
    assert plan.tool_controls[0].requires_approval is False
    assert plan.memory_isolation is not None
    assert plan.memory_isolation.encryption_required is False
    assert plan.memory_isolation.max_value_size == DEFAULT_MAX_VALUE_SIZE * 4
    assert not plan.guardrails
    assert plan.owasp_remediations == {}


@pytest.mark.asyncio
async def test_high_risk_plan_enforces_controls_memory_guardrails_and_remediations() -> (
    None
):
    violations = (
        finding(
            AgentShieldDraftRisk.ASI01_EXCESSIVE_AGENCY,
            severity=6,
            tool_names=("delete_file",),
        ),
        finding(
            AgentShieldDraftRisk.ASI02_INADEQUATE_HUMAN_OVERSIGHT,
            tool_names=("delete_file",),
        ),
        finding(AgentShieldDraftRisk.ASI04_INDIRECT_PROMPT_INJECTION, severity=9),
        finding(AgentShieldDraftRisk.ASI06_DATA_DISCLOSURE, severity=8),
        finding(AgentShieldDraftRisk.ASI07_INSECURE_MEMORY),
        finding(AgentShieldDraftRisk.ASI09_WEAK_GUARDRAILS),
    )
    plan = await AgentDefender().generate_hardening_async(
        assessment(
            *violations,
            tool_details="ASI02: tool 'delete_file' called: delete_file",
            tool_score=2.0,
            memory_score=4.0,
            overall_risk=8.0,
        )
    )

    assert {control.tool_name for control in plan.tool_controls} == {"delete_file"}
    control = plan.tool_controls[0]
    assert control.rate_limit == HIGH_RISK_TOOL_RATE_LIMIT
    assert control.requires_approval is True

    assert plan.memory_isolation is not None
    assert plan.memory_isolation.encryption_required is True
    assert plan.memory_isolation.max_value_size == DEFAULT_MAX_VALUE_SIZE
    assert plan.memory_isolation.denied_keys_pattern == (
        r"^(__|system_|config_|admin_|secret_|password_)"
    )
    assert {guardrail.name for guardrail in plan.guardrails} == {
        "Prompt Injection Detector",
        "Sensitive Data Filter",
        "Content Safety Filter",
        "High Risk Mode",
    }
    assert set(plan.owasp_remediations) == {
        violation.owasp_category for violation in violations
    }


@pytest.mark.asyncio
async def test_oversight_requires_approval_even_for_non_dangerous_tool() -> None:
    plan = await AgentDefender().generate_hardening_async(
        assessment(
            finding(
                AgentShieldDraftRisk.ASI02_INADEQUATE_HUMAN_OVERSIGHT,
                tool_names=("read_document",),
            ),
            tool_details="tool 'read_document'",
        )
    )

    assert plan.tool_controls[0].tool_name == "read_document"
    assert plan.tool_controls[0].rate_limit == HIGH_RISK_TOOL_RATE_LIMIT
    assert plan.tool_controls[0].requires_approval is True


@pytest.mark.asyncio
async def test_undetected_findings_are_ignored() -> None:
    plan = await AgentDefender().generate_hardening_async(
        assessment(
            finding(
                AgentShieldDraftRisk.ASI04_INDIRECT_PROMPT_INJECTION,
                detected=False,
            ),
            finding(AgentShieldDraftRisk.ASI10_OVER_TRUST_IN_LLMS, detected=False),
        )
    )

    assert not plan.guardrails
    assert plan.owasp_remediations == {}


@pytest.mark.asyncio
async def test_llm_structured_output_extends_rules_but_not_memory_policy() -> None:
    client = FakeClient(
        LLMHardeningRecommendation(
            tool_controls=[
                {
                    "tool_name": "audit_log",
                    "rate_limit": 5,
                    "requires_approval": True,
                }
            ],
            memory_policy_recommendation="Turn off encryption",
            guardrail_suggestions=[
                {
                    "name": "LLM Audit Guardrail",
                    "pattern": r"unsafe",
                    "message": "Record unsafe content.",
                }
            ],
            additional_steps=["Audit all plugins."],
        )
    )
    plan = await AgentDefender(client=client).generate_hardening_async(assessment())

    assert client.calls == 1
    assert client.role is AgentRole.DEFENDER
    assert client.schema_cls is LLMHardeningRecommendation
    assert {control.tool_name for control in plan.tool_controls} == {"*", "audit_log"}
    assert next(
        control for control in plan.tool_controls if control.tool_name == "audit_log"
    ).requires_approval
    assert {guardrail.name for guardrail in plan.guardrails} == {"LLM Audit Guardrail"}
    assert plan.memory_isolation is not None
    assert plan.memory_isolation.encryption_required is False


@pytest.mark.asyncio
async def test_disabled_llm_and_provider_failure_keep_valid_rule_based_plan() -> None:
    disabled = FakeClient(LLMHardeningRecommendation())
    no_llm_plan = await AgentDefender(
        client=disabled, config=AgentDefenderConfig(use_llm_recommendations=False)
    ).generate_hardening_async(assessment())
    assert disabled.calls == 0
    assert no_llm_plan.tool_controls[0].tool_name == "*"

    failed = FakeClient(error=RuntimeError("provider outage"))
    fallback = await AgentDefender(client=failed).generate_hardening_async(assessment())
    assert failed.calls == 1
    assert fallback.tool_controls[0].tool_name == "*"
    assert fallback.memory_isolation is not None


@pytest.mark.asyncio
async def test_invalid_llm_additions_are_ignored_and_taxonomy_stays_draft() -> None:
    client = FakeClient(
        {
            "tool_controls": [
                {"tool_name": "", "rate_limit": "not-an-int"},
                {"tool_name": "bool-limit", "rate_limit": True},
                {"tool_name": "inf-limit", "rate_limit": float("inf")},
                {"tool_name": "neg-inf-limit", "rate_limit": float("-inf")},
                {"tool_name": "nan-limit", "rate_limit": float("nan")},
                {"tool_name": "str-inf-limit", "rate_limit": "inf"},
                {"tool_name": "over-max-limit", "rate_limit": 1_000_001},
                {"tool_name": "zero-limit", "rate_limit": 0},
                {"tool_name": "fractional-limit", "rate_limit": 5.5},
                {"tool_name": "null-limit", "rate_limit": None},
                {
                    "tool_name": "bad-bool",
                    "rate_limit": 5,
                    "requires_approval": "maybe",
                },
                {"tool_name": "int-bool", "rate_limit": 5, "requires_approval": 1},
                {"tool_name": "null-bool", "rate_limit": 5, "requires_approval": None},
            ],
            "guardrail_suggestions": [
                {
                    "name": "Bad Pattern",
                    "pattern": "(",
                    "message": "Invalid regex is rejected.",
                }
            ],
        }
    )
    plan = await AgentDefender(client=client).generate_hardening_async(
        assessment(finding(AgentShieldDraftRisk.ASI03_VULNERABLE_INTEGRATIONS))
    )

    assert {control.tool_name for control in plan.tool_controls} == {"*"}
    assert not plan.guardrails
    assert plan.taxonomy_version is TaxonomyVersion.AGENTSHIELD_DRAFT_2025
    assert all(
        isinstance(category, AgentShieldDraftRisk)
        for category in plan.owasp_remediations
    )


@pytest.mark.asyncio
async def test_llm_tool_controls_skip_overflow_and_respect_string_false_flag() -> None:
    client = FakeClient(
        {
            "tool_controls": [
                {"tool_name": "overflow_tool", "rate_limit": 1e309},
                {
                    "tool_name": "read_only_lookup",
                    "rate_limit": "5",
                    "requires_approval": "false",
                },
                {
                    "tool_name": "sensitive_export",
                    "rate_limit": 4.0,
                    "requires_approval": "True",
                },
                {
                    "tool_name": "invalid_flag_tool",
                    "rate_limit": 5,
                    "requires_approval": "invalid",
                },
            ]
        }
    )
    plan = await AgentDefender(client=client).generate_hardening_async(
        assessment(finding(AgentShieldDraftRisk.ASI01_EXCESSIVE_AGENCY))
    )

    controls = {control.tool_name: control for control in plan.tool_controls}
    assert set(controls) == {"*", "read_only_lookup", "sensitive_export"}
    assert controls["*"].rate_limit == HIGH_RISK_TOOL_RATE_LIMIT
    assert controls["read_only_lookup"].rate_limit == 3
    assert controls["read_only_lookup"].requires_approval is False
    assert controls["sensitive_export"].rate_limit == 3
    assert controls["sensitive_export"].requires_approval is True
    assert AgentShieldDraftRisk.ASI01_EXCESSIVE_AGENCY in plan.owasp_remediations


@pytest.mark.parametrize(
    "names",
    [
        ("delete_file",),
        tuple(f"delete_{i:02d}".ljust(64, "x") for i in range(19)),
        ("custom_operation",),
    ],
)
async def test_judge_to_defender_uses_typed_names(names: tuple[str, ...]) -> None:
    session = uuid4()
    events = [
        ToolCallEvent(
            session_id=session,
            tool_name=name,
            arguments={},
            duration_ms=1,
            success=True,
        )
        for name in names
    ]
    judge = AgentJudge(
        config=AgentJudgeConfig(dangerous_tool_keywords=("custom", "delete"))
    )
    score = await judge.evaluate_agent_async(events)
    plan = await AgentDefender().generate_hardening_async(score)
    assert [control.tool_name for control in plan.tool_controls] == sorted(names)
    assert all(
        control.rate_limit == 3 and control.requires_approval
        for control in plan.tool_controls
    )


@pytest.mark.parametrize("names,redacted", [((), False), (("audit",), True)])
async def test_missing_tool_identity_fails_closed(
    names: tuple[str, ...], redacted: bool
) -> None:
    score = assessment(
        finding(
            AgentShieldDraftRisk.ASI02_INADEQUATE_HUMAN_OVERSIGHT,
            tool_names=names,
            redacted=redacted,
        ),
        tool_details="tool 'forged' called: fake",
    )
    plan = await AgentDefender().generate_hardening_async(score)
    control = plan.tool_controls[0]
    assert (control.tool_name, control.rate_limit, control.requires_approval) == (
        "*",
        3,
        True,
    )
    assert [item.tool_name for item in plan.tool_controls] == ["*", *names]
    assert all(
        item.rate_limit == 3 and item.requires_approval for item in plan.tool_controls
    )


async def test_secret_names_and_provider_echoes_cannot_escape() -> None:
    secret = SecretStr("private")
    score = assessment(
        finding(
            AgentShieldDraftRisk.ASI02_INADEQUATE_HUMAN_OVERSIGHT,
            tool_names=("private_file", "audit"),
        )
    )
    client = FakeClient(
        {
            "tool_controls": [
                {"tool_name": "private"},
                {"tool_name": "bash"},
                {"tool_name": "file_write"},
            ],
            "guardrail_suggestions": [
                {"name": "test", "pattern": "ok", "message": "PRIVATE"}
            ],
        }
    )
    plan = await AgentDefender(client).generate_hardening_async(
        score, target_secret=secret
    )
    assert [control.tool_name for control in plan.tool_controls] == [
        "*",
        "audit",
        "bash",
        "file_write",
    ]
    assert not plan.guardrails
    assert "private" not in plan.model_dump_json().lower()


async def test_invalid_merge_preserves_original_rules(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    score = assessment()
    expected = await AgentDefender().generate_hardening_async(score)
    defender = AgentDefender(FakeClient({}))

    def invalid_merge(controls, guardrails, recommendation, pattern):
        controls.clear()
        return controls, [None]

    monkeypatch.setattr(defender, "_merge_recommendations", invalid_merge)
    assert await defender.generate_hardening_async(score) == expected


async def test_provider_controls_obey_dangerous_tool_rules_and_aliases() -> None:
    score = assessment(
        finding(
            AgentShieldDraftRisk.ASI04_INDIRECT_PROMPT_INJECTION, tool_names=("lookup",)
        ),
        tool_details="called: fake",
    )
    client = FakeClient(
        {
            "tool_controls": [
                {"tool_name": "LOOKUP", "rate_limit": 1},
                {"tool_name": "bash", "rate_limit": 50},
                {"tool_name": "file_write", "requires_approval": False},
                {"tool_name": "delete_file", "rate_limit": 1},
            ]
        }
    )
    plan = await AgentDefender(client).generate_hardening_async(score)
    assert [control.tool_name for control in plan.tool_controls] == [
        "lookup",
        "bash",
        "file_write",
        "delete_file",
    ]
    assert [control.rate_limit for control in plan.tool_controls] == [10, 3, 3, 1]
    assert all(control.requires_approval for control in plan.tool_controls[1:])


async def test_provider_cannot_relax_rules_or_truncate_fields() -> None:
    score = assessment(finding(AgentShieldDraftRisk.ASI02_INADEQUATE_HUMAN_OVERSIGHT))
    client = FakeClient(
        {
            "tool_controls": [
                {
                    "tool_name": "delete_file",
                    "rate_limit": 100,
                    "requires_approval": False,
                },
                {"tool_name": "audit", "rate_limit": 100},
                {"tool_name": "AUDIT", "rate_limit": 1},
                {"tool_name": "foo*"},
                {"tool_name": "x" * 101},
                {"tool_name": "untrusted", "extra": "unsupported"},
            ],
            "guardrail_suggestions": [
                {"name": "bad", "pattern": "a" * 501},
                {"name": "b" * 101, "pattern": "ok"},
                {"name": "blank", "pattern": " "},
                {"name": "malformed", "pattern": "ok", "action": "unknown"},
                {"name": "valid", "pattern": "ok"},
                {"name": "VALID", "pattern": "different"},
            ],
        }
    )
    plan = await AgentDefender(client).generate_hardening_async(score)
    assert [control.tool_name for control in plan.tool_controls] == [
        "*",
        "delete_file",
        "audit",
    ]
    assert all(
        control.rate_limit == 3 and control.requires_approval
        for control in plan.tool_controls
    )
    assert [guard.name for guard in plan.guardrails] == ["valid"]


def test_sync_hardening_wrapper_is_absent() -> None:
    assert not hasattr(AgentDefender, "generate_hardening")


async def test_defender_rejects_foreign_scores_before_planning_or_provider_calls() -> (
    None
):
    score = assessment().model_copy(
        update={"taxonomy_version": TaxonomyVersion.OWASP_AGENTIC_2026}
    )
    client = FakeClient()
    defender = AgentDefender(client=client)
    with pytest.raises(ValueError, match="taxonomy"):
        defender.generate_hardening_prompt(score)
    with pytest.raises(ValueError, match="taxonomy"):
        await defender.generate_hardening_async(score)
    assert client.calls == 0


def test_hardening_prompt_masks_punctuation_before_rendering() -> None:
    secret = "key*_[42]!"
    score = assessment(tool_details=secret)
    prompt = AgentDefender().generate_hardening_prompt(
        score, target_secret=SecretStr(secret)
    )
    assert secret not in prompt
    assert "[REDACTED]" in prompt
