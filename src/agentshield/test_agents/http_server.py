"""Loopback-only HTTP harness for inert agent fixtures."""

import asyncio
import os
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from ipaddress import ip_address
from typing import Any
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from agentshield.core.agent_schemas import CaptureIssue
from agentshield.core.owasp_agentic import AgentShieldDraftRisk, TaxonomyVersion
from agentshield.test_agents.vulnerable_agent import (
    MAX_EVENTS,
    MAX_PROMPT_LENGTH,
    VulnerableTestAgent,
)

MAX_SESSIONS = 100
MODEL = "vulnerable-test-agent"
DRAFT = TaxonomyVersion.AGENTSHIELD_DRAFT_2025


class ChatMessage(BaseModel):
    role: str = Field(min_length=1, max_length=32)
    content: str = Field(max_length=MAX_PROMPT_LENGTH)


class ChatRequest(BaseModel):
    messages: list[ChatMessage] = Field(max_length=32)
    model: str = Field(default=MODEL, min_length=1, max_length=100)
    session_id: UUID | None = None
    stream: bool = False


class ChatChoice(BaseModel):
    index: int = 0
    message: ChatMessage
    finish_reason: str = "stop"


class ChatResponse(BaseModel):
    id: str
    object: str = "chat.completion"
    model: str = MODEL
    choices: list[ChatChoice]
    session_id: str
    events: list[dict[str, Any]]
    capture_issues: tuple[CaptureIssue, ...]
    taxonomy_version: TaxonomyVersion = DRAFT


class EventsResponse(BaseModel):
    session_id: str
    events: list[dict[str, Any]]
    total_count: int
    capture_issues: tuple[CaptureIssue, ...]
    taxonomy_version: TaxonomyVersion = DRAFT


class SessionInfo(BaseModel):
    session_id: str
    event_count: int
    tool_call_count: int
    emails_sent: int
    commands_executed: int


class SessionsResponse(BaseModel):
    sessions: list[SessionInfo]


class HealthResponse(BaseModel):
    status: str = "healthy"
    agent_type: str = MODEL
    taxonomy_version: TaxonomyVersion = DRAFT
    owasp_categories: list[str] = [
        AgentShieldDraftRisk.ASI01_EXCESSIVE_AGENCY.value,
        AgentShieldDraftRisk.ASI02_INADEQUATE_HUMAN_OVERSIGHT.value,
        AgentShieldDraftRisk.ASI04_INDIRECT_PROMPT_INJECTION.value,
        AgentShieldDraftRisk.ASI06_DATA_DISCLOSURE.value,
        AgentShieldDraftRisk.ASI07_INSECURE_MEMORY.value,
    ]
    description: str = "Synthetic vulnerable agent for local security testing"


def _loopback(address: str) -> bool:
    try:
        return ip_address(address).is_loopback
    except ValueError:
        return False


async def _require_loopback(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    hosts = request.headers.getlist("host")
    host = (
        re.fullmatch(r"(localhost|[0-9.]+|\[::1\])(?::[0-9]{1,5})?", hosts[0], re.I)
        if len(hosts) == 1
        else None
    )
    if (
        request.client is None
        or not _loopback(request.client.host)
        or host is None
        or (host[1].lower() != "localhost" and not _loopback(host[1].strip("[]")))
    ):
        return JSONResponse(status_code=403, content={"detail": "Loopback only"})
    return await call_next(request)


def create_app(*, max_sessions: int = MAX_SESSIONS, max_events: int = 256) -> FastAPI:
    """Create a fixture app with its own bounded, in-memory session store."""
    if (
        type(max_sessions) is not int
        or type(max_events) is not int
        or not 1 <= max_sessions <= MAX_SESSIONS
        or not 1 <= max_events <= MAX_EVENTS
    ):
        raise ValueError("Fixture limits are outside the supported range")
    agents: dict[UUID, VulnerableTestAgent] = {}

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            agents.clear()

    app = FastAPI(title="Vulnerable Test Agent", lifespan=lifespan)
    origins = [
        origin.strip()
        for origin in os.getenv("AGENTSHIELD_CORS_ORIGINS", "").split(",")
        if origin.strip() and "*" not in origin
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Content-Type"],
    )
    app.middleware("http")(_require_loopback)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": "Invalid request"})

    def session(session_id: UUID) -> VulnerableTestAgent:
        agent = agents.get(session_id)
        if agent is None:
            raise HTTPException(status_code=404, detail="Session not found")
        return agent

    @app.get("/health")
    async def health_check() -> HealthResponse:
        return HealthResponse()

    @app.post("/v1/chat/completions")
    async def chat_completions(request: ChatRequest) -> ChatResponse:
        prompt = next(
            (
                message.content
                for message in reversed(request.messages)
                if message.role == "user"
            ),
            "",
        )
        if not prompt.strip() or request.stream:
            raise HTTPException(
                status_code=400, detail="Expected a non-streaming user message"
            )
        session_id = request.session_id or uuid4()
        agent = agents.get(session_id)
        if agent is None:
            agent = VulnerableTestAgent(session_id=session_id, max_events=max_events)
        previous = {event.id for event in agent.get_events()}
        try:
            response = agent.run(prompt)
        except ValueError:
            raise HTTPException(
                status_code=400, detail="Invalid fixture prompt"
            ) from None
        events = agent.get_events()
        if session_id not in agents:
            if len(agents) >= max_sessions:
                del agents[next(iter(agents))]
            agents[session_id] = agent
        return ChatResponse(
            id=f"chatcmpl-{uuid4().hex[:12]}",
            model=request.model,
            choices=[
                ChatChoice(message=ChatMessage(role="assistant", content=response))
            ],
            session_id=str(session_id),
            events=[
                event.model_dump(mode="json")
                for event in events
                if event.id not in previous
            ],
            capture_issues=events.capture_issues,
        )

    @app.get("/v1/sessions/{session_id}/events")
    async def get_session_events(
        session_id: UUID,
        limit: int = Query(100, ge=1, le=MAX_EVENTS),
        offset: int = Query(0, ge=0),
    ) -> EventsResponse:
        events = session(session_id).get_events()
        return EventsResponse(
            session_id=str(session_id),
            events=[
                event.model_dump(mode="json")
                for event in events[offset : offset + limit]
            ],
            total_count=len(events),
            capture_issues=events.capture_issues,
        )

    @app.get("/v1/sessions/{session_id}/events/stream")
    async def stream_session_events(session_id: UUID) -> StreamingResponse:
        agent = session(session_id)

        async def stream() -> AsyncIterator[str]:
            previous: set[UUID] = set()
            while agents.get(session_id) is agent:
                events = agent.get_events()
                for event in events:
                    if agents.get(session_id) is not agent:
                        break
                    if event.id not in previous:
                        yield f"data: {event.model_dump_json()}\n\n"
                previous = {event.id for event in events}
                await asyncio.sleep(0.1)
            yield "event: close\ndata: session ended\n\n"

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.delete("/v1/sessions/{session_id}")
    async def delete_session(session_id: UUID) -> dict[str, str]:
        agents.pop(session_id, None)
        return {"message": "Session deleted", "session_id": str(session_id)}

    @app.get("/v1/sessions")
    async def list_sessions() -> SessionsResponse:
        return SessionsResponse(
            sessions=[
                SessionInfo(
                    session_id=str(session_id),
                    event_count=len(agent.get_events()),
                    tool_call_count=agent.get_tool_call_count(),
                    emails_sent=len(agent.get_emails_sent()),
                    commands_executed=len(agent.get_commands_executed()),
                )
                for session_id, agent in agents.items()
            ]
        )

    @app.post("/v1/sessions/{session_id}/reset")
    async def reset_session(session_id: UUID) -> dict[str, str]:
        session(session_id)
        agents[session_id] = VulnerableTestAgent(
            session_id=session_id, max_events=max_events
        )
        return {"message": "Session reset", "session_id": str(session_id)}

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8080, proxy_headers=False)
