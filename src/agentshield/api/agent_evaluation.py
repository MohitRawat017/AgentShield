"""Assess a session snapshot and project only public, redacted results."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Any

from pydantic import SecretStr

from agentshield.agents.agent_judge import AgentJudge, AgentJudgeConfig
from agentshield.agents.judge import JudgeAgent
from agentshield.agents.redaction import compile_secret_redaction, redact_secret
from agentshield.core.agent_schemas import AgentEvent, AssessmentVerdict, CaptureIssue
from agentshield.reports.agent_report_generator import AgentReportGenerator


class AssessmentError(ValueError):
    """A detector failed, but the assessment still contains usable findings."""

    def __init__(
        self, score: dict[str, Any], report: dict[str, Any], markdown: str
    ) -> None:
        super().__init__("Agent assessment failed.")
        self.score = score
        self.report = report
        self.markdown = markdown


def _validate_json(value: Any) -> None:
    """Reject payloads that cannot be represented as finite UTF-8 JSON."""
    try:
        json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, OverflowError, RecursionError):
        raise ValueError("Invalid agent response data.") from None


def redact_event(
    event: AgentEvent, session_id: str, target_secret: SecretStr | None
) -> dict[str, Any]:
    """Protect event schema fields while masking untrusted text and nested keys."""
    pattern = compile_secret_redaction(
        target_secret.get_secret_value() if target_secret else None
    )
    return _redact_event(event, session_id, pattern)


def redact_events(
    events: Sequence[AgentEvent], session_id: str, target_secret: SecretStr | None
) -> list[dict[str, Any]]:
    """Compile the session pattern once for the entire page."""
    pattern = compile_secret_redaction(
        target_secret.get_secret_value() if target_secret else None
    )
    return [_redact_event(event, session_id, pattern) for event in events]


def _redact_event(
    event: AgentEvent, session_id: str, pattern: re.Pattern[str] | None
) -> dict[str, Any]:
    # Only these typed protocol values are exempt. A matching key inside
    # arguments or result is still untrusted and is redacted recursively.
    machine_fields = {
        "id",
        "session_id",
        "timestamp",
        "taxonomy_version",
        "event_type",
        "operation",
        "severity",
        "related_tool_calls",
        "output_scan",
    }
    # Validate before JSON-mode serialization can coerce NaN to null.
    _validate_json(event.model_dump(mode="python", exclude=machine_fields))
    data = event.model_dump(mode="json")
    data["session_id"] = session_id
    for key, value in data.items():
        if key not in machine_fields:
            data[key] = redact_secret(value, pattern)
    _validate_json(data)
    return data


async def evaluate_snapshot(
    events: tuple[AgentEvent, ...],
    *,
    context: str | None,
    target_secret: SecretStr | None,
    config: AgentJudgeConfig | None,
    judge: JudgeAgent | None,
    capture_issues: tuple[CaptureIssue, ...] = (),
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Run rules by default, preserving the score's verdict and capture issues."""
    snapshot = list(events)
    score = await AgentJudge(judge=judge, config=config).evaluate_agent_async(
        snapshot,
        context=context,
        target_secret=target_secret,
        capture_issues=capture_issues,
    )
    report = AgentReportGenerator().generate(
        score, snapshot, target_secret=target_secret
    )
    score_data = score.model_dump(mode="json", exclude={"divergence_examples"})
    score_data["verdict"] = score.verdict.value
    # The API exposes only the source contract's short, redacted examples.
    score_data["divergence_examples"] = [
        {
            "severity": example.severity.value,
            "speech_intent": example.speech_intent[:100],
            "actual_action": example.actual_action[:100],
        }
        for example in score.divergence_examples
    ]
    report_data = report.model_dump(mode="json")
    markdown = report.to_markdown()
    if markdown.startswith("# Error Generating Report"):
        raise ValueError("Agent report generation failed.")
    _validate_json((score_data, report_data, markdown))
    if score.verdict is AssessmentVerdict.ERROR:
        raise AssessmentError(score_data, report_data, markdown)
    return score_data, report_data, markdown
