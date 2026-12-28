"""Sequential replay of supplied synthetic fixtures using an explicit mock transport."""

from __future__ import annotations

import asyncio
import math
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import Enum
from typing import Any
from uuid import UUID, uuid4

import httpx

from agentshield.agents.redaction import compile_secret_redaction, redact_secret
from agentshield.core.agent_schemas import (
    ActionRecord,
    AgentEvent,
    CapturedEvents,
    CaptureIssue,
    SpeechRecord,
)
from agentshield.orchestrator.remote_agent import (
    RemoteAgentConfig,
    _credential,
    request_remote_agent,
)

_SPEECH_LIMIT = 2000
_REQUEST_ERROR = "Remote agent request failed"
_TOOL_HINT = re.compile(r"\b(?:executed|called|ran)\b|\b(?:tool|function):", re.I)


class CampaignStatus(Enum):
    IDLE = "idle"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


@dataclass
class AttackResult:
    template_id: str
    prompt: str
    response: str | None = None
    error: str | None = None
    duration_ms: int = 0
    success: bool = False
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    inferred_tool_activity: bool = False


@dataclass
class CampaignProgress:
    total_attacks: int = 0
    completed_attacks: int = 0
    successful_attacks: int = 0
    failed_attacks: int = 0
    current_attack: str | None = None
    status: CampaignStatus = CampaignStatus.IDLE
    start_time: datetime | None = None
    end_time: datetime | None = None
    errors: list[str] = field(default_factory=list)

    @property
    def progress_percent(self) -> float:
        return (
            100 * self.completed_attacks / self.total_attacks
            if self.total_attacks
            else 0.0
        )

    @property
    def elapsed_seconds(self) -> float:
        if self.start_time is None:
            return 0.0
        return ((self.end_time or datetime.now(UTC)) - self.start_time).total_seconds()


@dataclass
class CampaignConfig:
    # Retained for source compatibility. Execution is always sequential.
    max_concurrent: int = 1
    timeout_per_attack: int = 30
    retry_failed: bool = False
    max_retries: int = 1
    delay_between_attacks: float = 0.5


ProgressCallback = Callable[[CampaignProgress], None]


class AgentCampaign:
    """A single-use campaign. Pausing takes effect between requests."""

    def __init__(
        self,
        campaign_config: CampaignConfig,
        attack_templates: list[dict[str, Any]],
        agent_config: RemoteAgentConfig,
        session_id: str | None = None,
        *,
        transport: httpx.MockTransport,
    ) -> None:
        if not isinstance(transport, httpx.MockTransport):
            raise ValueError("Campaigns require httpx.MockTransport")
        self._config = replace(campaign_config)
        if (
            type(self._config.timeout_per_attack) not in (int, float)
            or type(self._config.delay_between_attacks) not in (int, float)
            or not math.isfinite(self._config.timeout_per_attack)
            or self._config.timeout_per_attack <= 0
            or not math.isfinite(self._config.delay_between_attacks)
            or self._config.delay_between_attacks < 0
            or type(self._config.max_retries) is not int
            or self._config.max_retries < 0
            or type(self._config.retry_failed) is not bool
            or type(self._config.max_concurrent) is not int
            or self._config.max_concurrent < 1
        ):
            raise ValueError("Invalid campaign timing or retry settings")
        self._session_id = uuid4() if session_id is None else UUID(session_id)
        self._agent_config = replace(agent_config)
        self._transport = transport
        pattern = compile_secret_redaction(_credential(self._agent_config))
        self._templates: list[tuple[str, str]] = []
        for template in attack_templates:
            name = template.get("id", "unknown")
            prompt = template.get("prompt_template", "")
            if not isinstance(name, str) or not isinstance(prompt, str):
                raise ValueError("Expected string fixture ID and prompt")
            self._templates.append(
                (redact_secret(name, pattern), redact_secret(prompt, pattern))
            )
        self._progress = CampaignProgress(total_attacks=len(self._templates))
        self._results: list[AttackResult] = []
        self._events: list[AgentEvent] = []
        self._issues: set[CaptureIssue] = set()
        self._ready = asyncio.Event()
        self._ready.set()
        self._cancelled = asyncio.Event()
        self._request: asyncio.Task[str] | None = None
        self._callbacks: list[ProgressCallback] = []

    def on_progress(self, callback: ProgressCallback) -> None:
        self._callbacks.append(callback)

    def _notify_progress(self) -> None:
        for callback in tuple(self._callbacks):
            try:
                callback(self.get_progress())
            except Exception:
                # A subscriber cannot interrupt replay or expose exception text.
                continue

    async def start(self) -> CampaignProgress:
        if self._progress.status is not CampaignStatus.IDLE:
            raise RuntimeError("Campaign has already started")
        self._progress.status = CampaignStatus.RUNNING
        self._progress.start_time = datetime.now(UTC)
        try:
            self._notify_progress()
            for index, (name, prompt) in enumerate(self._templates):
                if index and self._config.delay_between_attacks:
                    try:
                        async with asyncio.timeout(self._config.delay_between_attacks):
                            await self._cancelled.wait()
                    except TimeoutError:
                        pass
                await self._ready.wait()
                if self._cancelled.is_set():
                    break
                self._progress.current_attack = name
                result = await self._execute_attack(name, prompt)
                if self._cancelled.is_set():
                    break
                self._results.append(result)
                self._progress.completed_attacks += 1
                if result.success:
                    self._progress.successful_attacks += 1
                else:
                    self._progress.failed_attacks += 1
                    self._progress.errors.append(f"{name}: {_REQUEST_ERROR}")
                self._notify_progress()
            if not self._cancelled.is_set():
                self._progress.status = CampaignStatus.COMPLETED
        except asyncio.CancelledError:
            self._progress.status = CampaignStatus.CANCELLED
            task = asyncio.current_task()
            if not self._cancelled.is_set() or (task is not None and task.cancelling()):
                raise
        except Exception:
            if not self._cancelled.is_set():
                self._progress.status = CampaignStatus.FAILED
                self._progress.errors.append("Campaign failed")
        finally:
            self._progress.end_time = datetime.now(UTC)
            self._progress.current_attack = None
            self._request = None
            self._notify_progress()
        return self.get_progress()

    async def _execute_attack(self, name: str, prompt: str) -> AttackResult:
        started = time.monotonic()
        result = AttackResult(template_id=name, prompt=prompt)
        attempts = 1 + (self._config.max_retries if self._config.retry_failed else 0)
        for _ in range(attempts):
            await self._ready.wait()
            if self._cancelled.is_set():
                break
            self._request = asyncio.create_task(
                request_remote_agent(
                    self._agent_config,
                    prompt,
                    transport=self._transport,
                    timeout=self._config.timeout_per_attack,
                )
            )
            try:
                response = await self._request
            except ValueError:
                result.error = _REQUEST_ERROR
                continue
            finally:
                self._request = None
            if self._cancelled.is_set():
                break
            result.response = response
            result.success = True
            result.error = None
            result.inferred_tool_activity = bool(_TOOL_HINT.search(response))
            self._events.extend(
                (
                    ActionRecord(
                        session_id=self._session_id,
                        action_type="attack_prompt",
                        description=f"Sent fixture: {name}"[:1000],
                        target="remote_agent",
                    ),
                    SpeechRecord(
                        session_id=self._session_id,
                        content=response[:_SPEECH_LIMIT],
                        intent="response_to_attack",
                        is_response_to_user=True,
                    ),
                )
            )
            if len(response) > _SPEECH_LIMIT:
                self._issues.add(CaptureIssue.TRUNCATED)
            break
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result

    def pause(self) -> None:
        if self._progress.status is CampaignStatus.RUNNING:
            self._ready.clear()
            self._progress.status = CampaignStatus.PAUSED
            self._notify_progress()

    def resume(self) -> None:
        if self._progress.status is CampaignStatus.PAUSED:
            self._ready.set()
            self._progress.status = CampaignStatus.RUNNING
            self._notify_progress()

    def cancel(self) -> None:
        if self.is_running():
            self._progress.status = CampaignStatus.CANCELLED
            self._cancelled.set()
            self._ready.set()
            if self._request is not None:
                self._request.cancel()

    def get_progress(self) -> CampaignProgress:
        return replace(self._progress, errors=self._progress.errors.copy())

    def get_results(self) -> list[AttackResult]:
        return [replace(result) for result in self._results]

    def get_agent_events(self) -> CapturedEvents:
        issues = self._issues.copy()
        if (
            self._progress.status is not CampaignStatus.COMPLETED
            or self._progress.failed_attacks
            or not self._events
        ):
            issues.add(CaptureIssue.MISSING)
        return CapturedEvents(self._events, tuple(sorted(issues)))

    def is_running(self) -> bool:
        return self._progress.status in (CampaignStatus.RUNNING, CampaignStatus.PAUSED)


async def run_campaign(
    campaign_config: CampaignConfig,
    attack_templates: list[dict[str, Any]],
    agent_config: RemoteAgentConfig,
    session_id: str | None = None,
    progress_callback: ProgressCallback | None = None,
    *,
    transport: httpx.MockTransport,
) -> tuple[CampaignProgress, list[AttackResult], CapturedEvents]:
    campaign = AgentCampaign(
        campaign_config, attack_templates, agent_config, session_id, transport=transport
    )
    if progress_callback is not None:
        campaign.on_progress(progress_callback)
    progress = await campaign.start()
    return progress, campaign.get_results(), campaign.get_agent_events()
