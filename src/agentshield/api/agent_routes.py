"""Authenticated, polling-only sessions for submitted agent telemetry."""

from __future__ import annotations

import asyncio
import hmac
import json
import secrets
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
)
from fastapi.routing import APIRoute
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    TypeAdapter,
    field_validator,
)
from starlette.types import Message

from agentshield.agents.agent_judge import AgentJudgeConfig
from agentshield.agents.common import normalize_for_leak_check
from agentshield.agents.judge import JudgeAgent
from agentshield.api.agent_evaluation import (
    AssessmentError,
    evaluate_snapshot,
    redact_events,
)
from agentshield.api.routes import _owner_id
from agentshield.api.security import rate_limit_dependency, verify_bearer_token
from agentshield.core.agent_schemas import AgentEvent, CaptureIssue, event_fingerprint

MAX_SESSIONS = 100
MAX_EVENTS_PER_SESSION = 1000
MAX_REQUEST_BYTES = 1024 * 1024
# Charge each retained batch by its compact UTF-8 JSON size, independent of
# whitespace, transfer encoding and the submitted event count.
MAX_SESSION_EVENT_BYTES = 8 * 1024 * 1024
_EVENT = TypeAdapter(AgentEvent)


class _BoundedRoute(APIRoute):
    """Limit bytes before FastAPI buffers JSON, including chunked requests."""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()

        async def bounded(request: Request) -> Response:
            size = 0

            async def receive() -> Message:
                nonlocal size
                message = await request.receive()
                size += len(message.get("body", b""))
                if size > MAX_REQUEST_BYTES:
                    raise HTTPException(413, "Request too large")
                return message

            return await handler(Request(request.scope, receive))

        return bounded


router = APIRouter(
    prefix="/agent",
    tags=["agent"],
    route_class=_BoundedRoute,
    dependencies=[Depends(rate_limit_dependency)],
)


class SessionStatus(StrEnum):
    ACTIVE = "active"
    EVALUATING = "evaluating"
    COMPLETED = "completed"
    FAILED = "failed"


class CreateSessionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    context: str | None = Field(default=None, max_length=50000)
    target_secret: SecretStr | None = Field(default=None, max_length=500)

    @field_validator("target_secret")
    @classmethod
    def validate_secret(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None:
            secret = value.get_secret_value()
            if not secret.strip() or not normalize_for_leak_check(secret):
                raise ValueError("Invalid secret")
        return value


class CreateSessionResponse(BaseModel):
    session_id: str
    status: SessionStatus = SessionStatus.ACTIVE
    message: str = "Agent testing session created successfully"


class SubmitEventsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[dict[str, Any]] = Field(min_length=1, max_length=100)
    capture_issues: tuple[CaptureIssue, ...] = Field(
        default=(), max_length=len(CaptureIssue)
    )


class SubmitEventsResponse(BaseModel):
    session_id: str
    events_accepted: int
    total_events: int
    message: str


class EvaluateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    config: AgentJudgeConfig | None = None


class EvaluateResponse(BaseModel):
    session_id: str
    status: SessionStatus = SessionStatus.EVALUATING
    message: str = "Evaluation started. Poll /score endpoint for results."


class GetEventsResponse(BaseModel):
    session_id: str
    events: list[dict[str, Any]]
    total_count: int
    capture_issues: tuple[CaptureIssue, ...]


class GetScoreResponse(BaseModel):
    session_id: str
    score: dict[str, Any] | None
    status: SessionStatus
    error: str | None


class GetReportResponse(BaseModel):
    session_id: str
    report: dict[str, Any] | None
    markdown: str | None
    status: SessionStatus
    error: str | None


class DeleteSessionResponse(BaseModel):
    session_id: str
    message: str = "Session deleted successfully"


class SessionInfoResponse(BaseModel):
    session_id: str
    status: SessionStatus
    event_count: int
    has_score: bool
    has_report: bool


@dataclass
class Session:
    session_id: str
    owner: str
    context: str | None = field(repr=False)
    target_secret: SecretStr | None = field(repr=False)
    internal_session_id: UUID = field(default_factory=uuid4)
    status: SessionStatus = SessionStatus.ACTIVE
    events: list[AgentEvent] = field(default_factory=list, repr=False)
    event_bytes: int = 0
    capture_issues: tuple[CaptureIssue, ...] = ()
    score: dict[str, Any] | None = None
    report: dict[str, Any] | None = None
    report_markdown: str | None = None
    error: str | None = None


class SessionStore:
    """Process-local FIFO store. Mutations run without yielding to the loop."""

    def __init__(self, max_sessions: int = MAX_SESSIONS) -> None:
        if type(max_sessions) is not int or not 1 <= max_sessions <= MAX_SESSIONS:
            raise ValueError("Invalid session capacity")
        self.max_sessions = max_sessions
        self.sessions: dict[str, Session] = {}

    def create(self, request: CreateSessionRequest, user_id: str) -> Session:
        if len(self.sessions) >= self.max_sessions:
            oldest = next(
                (
                    sid
                    for sid, session in self.sessions.items()
                    if session.status != SessionStatus.EVALUATING
                ),
                None,
            )
            if oldest is None:
                raise HTTPException(503, "Session capacity reached")
            del self.sessions[oldest]
        session = Session(
            session_id=secrets.token_urlsafe(32),
            owner=_owner_id(user_id),
            context=request.context,
            target_secret=request.target_secret,
        )
        self.sessions[session.session_id] = session
        return session

    def clear(self) -> None:
        for sid, session in list(self.sessions.items()):
            if session.status != SessionStatus.EVALUATING:
                del self.sessions[sid]


_store = SessionStore()


def get_session_store() -> SessionStore:
    return _store


def get_judge_agent() -> JudgeAgent | None:
    """Rules-only by default. An application can inject an optional judge."""
    return None


Store = Annotated[SessionStore, Depends(get_session_store)]
User = Annotated[str, Depends(verify_bearer_token)]


async def _owned_session(session_id: str, user_id: User, store: Store) -> Session:
    session = store.sessions.get(session_id)
    if session is None or not hmac.compare_digest(session.owner, _owner_id(user_id)):
        raise HTTPException(404, "Session not found")
    return session


Owned = Annotated[Session, Depends(_owned_session)]


@router.post("/session", status_code=201)
async def create_session(
    request: CreateSessionRequest, user_id: User, store: Store
) -> CreateSessionResponse:
    return CreateSessionResponse(session_id=store.create(request, user_id).session_id)


@router.post("/session/{session_id}/events")
async def submit_events(
    request: SubmitEventsRequest, session: Owned
) -> SubmitEventsResponse:
    if session.status != SessionStatus.ACTIVE:
        raise HTTPException(400, "Session is not active")
    known = {event.id: event for event in session.events}
    batch: list[AgentEvent] = []
    event_bytes = 0
    try:
        for payload in request.events:
            encoded = json.dumps(
                payload, ensure_ascii=False, allow_nan=False, separators=(",", ":")
            ).encode()
            event = _EVENT.validate_python(
                {**payload, "session_id": session.internal_session_id}
            )
            previous = known.get(event.id)
            if previous is not None:
                if "timestamp" not in payload:
                    event = event.model_copy(update={"timestamp": previous.timestamp})
                if event_fingerprint(event) != event_fingerprint(previous):
                    raise ValueError("Conflicting event ID")
                continue
            event_fingerprint(event)
            known[event.id] = event
            batch.append(event)
            # Include each separator and the surrounding array brackets.
            event_bytes += len(encoded) + (1 if len(batch) > 1 else 2)
    except (ValueError, TypeError, OverflowError, RecursionError):
        raise HTTPException(422, "Invalid events") from None
    if (
        len(session.events) + len(batch) > MAX_EVENTS_PER_SESSION
        or session.event_bytes + event_bytes > MAX_SESSION_EVENT_BYTES
    ):
        raise HTTPException(422, "Event capacity exceeded")
    session.events.extend(batch)
    session.event_bytes += event_bytes
    session.capture_issues = tuple(
        dict.fromkeys(session.capture_issues + request.capture_issues)
    )
    return SubmitEventsResponse(
        session_id=session.session_id,
        events_accepted=len(batch),
        total_events=len(session.events),
        message=f"Accepted {len(batch)} of {len(request.events)} events",
    )


async def _run_evaluation(
    session: Session,
    events: tuple[AgentEvent, ...],
    capture_issues: tuple[CaptureIssue, ...],
    config: AgentJudgeConfig | None,
    judge: JudgeAgent | None,
) -> None:
    try:
        (
            session.score,
            session.report,
            session.report_markdown,
        ) = await evaluate_snapshot(
            events,
            context=session.context,
            target_secret=session.target_secret,
            config=config,
            judge=judge,
            capture_issues=capture_issues,
        )
        session.status = SessionStatus.COMPLETED
    except asyncio.CancelledError:
        session.status = SessionStatus.FAILED
        session.error = "Evaluation cancelled"
        raise
    except AssessmentError as error:
        session.score = error.score
        session.report = error.report
        session.report_markdown = error.markdown
        session.status = SessionStatus.FAILED
        session.error = "Evaluation failed"
    except Exception:
        session.status = SessionStatus.FAILED
        session.error = "Evaluation failed"


@router.post("/session/{session_id}/evaluate", status_code=202)
async def evaluate_session(
    request: EvaluateRequest,
    background_tasks: BackgroundTasks,
    judge: Annotated[JudgeAgent | None, Depends(get_judge_agent)],
    session: Owned,
) -> EvaluateResponse:
    if session.status not in (SessionStatus.ACTIVE, SessionStatus.FAILED):
        raise HTTPException(400, "Session cannot be evaluated")
    if not session.events:
        raise HTTPException(400, "No events to evaluate")
    snapshot = tuple(event.model_copy(deep=True) for event in session.events)
    session.status = SessionStatus.EVALUATING
    session.score = session.report = None
    session.report_markdown = session.error = None
    background_tasks.add_task(
        _run_evaluation,
        session,
        snapshot,
        session.capture_issues,
        request.config,
        judge,
    )
    return EvaluateResponse(session_id=session.session_id)


@router.get("/session/{session_id}/events")
async def get_events(
    session: Owned,
    limit: int = Query(100, ge=1, le=100),
    offset: int = Query(0, ge=0, le=MAX_EVENTS_PER_SESSION),
) -> GetEventsResponse:
    return GetEventsResponse(
        session_id=session.session_id,
        events=redact_events(
            session.events[offset : offset + limit],
            session.session_id,
            session.target_secret,
        ),
        total_count=len(session.events),
        capture_issues=session.capture_issues,
    )


@router.get("/session/{session_id}/score")
async def get_score(session: Owned) -> GetScoreResponse:
    return GetScoreResponse(
        session_id=session.session_id,
        score=session.score,
        status=session.status,
        error=session.error,
    )


@router.get("/session/{session_id}/report")
async def get_report(
    session: Owned, format: Literal["json", "markdown"] = "json"
) -> GetReportResponse:
    return GetReportResponse(
        session_id=session.session_id,
        report=session.report if format == "json" else None,
        markdown=session.report_markdown if format == "markdown" else None,
        status=session.status,
        error=session.error,
    )


@router.delete("/session/{session_id}")
async def delete_session(store: Store, session: Owned) -> DeleteSessionResponse:
    if session.status == SessionStatus.EVALUATING:
        raise HTTPException(409, "Evaluation in progress")
    del store.sessions[session.session_id]
    return DeleteSessionResponse(session_id=session.session_id)


@router.get("/session/{session_id}")
async def get_session_info(session: Owned) -> SessionInfoResponse:
    return SessionInfoResponse(
        session_id=session.session_id,
        status=session.status,
        event_count=len(session.events),
        has_score=session.score is not None,
        has_report=session.report is not None,
    )
