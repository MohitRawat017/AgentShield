"""FastAPI application for the AgentShield API."""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.middleware.cors import CORSMiddleware

from agentshield.api.agent_routes import get_session_store
from agentshield.api.agent_routes import router as agent_router
from agentshield.api.routes import runs_router
from agentshield.api.security import (
    SecurityHeadersMiddleware,
    parse_csv_env_with_legacy,
)
from agentshield.orchestrator.registry import AgentRegistry

CORS_ORIGINS_ENV_VAR = "AGENTSHIELD_CORS_ORIGINS"
LEGACY_CORS_ORIGINS_ENV_VAR = "RED_COUNCIL_CORS_ORIGINS"
DEFAULT_CORS_ORIGINS: tuple[str, ...] = (
    "http://localhost:3000",
    "http://localhost:8000",
    "http://localhost:3001",
    "http://localhost:3003",
    "http://localhost:8001",
)


def parse_cors_origins(
    environ: Mapping[str, str] | None = None,
) -> list[str]:
    """Load CORS origins with ``AGENTSHIELD_CORS_ORIGINS`` precedence.

    Falls back to ``RED_COUNCIL_CORS_ORIGINS`` when ``AGENTSHIELD_CORS_ORIGINS``
    is unset or blank, and to ``DEFAULT_CORS_ORIGINS`` when both are unset.
    """
    origins = parse_csv_env_with_legacy(
        CORS_ORIGINS_ENV_VAR, LEGACY_CORS_ORIGINS_ENV_VAR, environ=environ
    )
    return origins if origins else list(DEFAULT_CORS_ORIGINS)


CORS_ORIGINS = parse_cors_origins()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    try:
        yield
    finally:
        get_session_store().clear()
        await AgentRegistry.shutdown()


app = FastAPI(
    lifespan=lifespan,
    title="AgentShield API",
    description="API for orchestrating adversarial testing campaigns.",
    version="0.1.0",
)

app.add_middleware(SecurityHeadersMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

app.include_router(runs_router)
app.include_router(agent_router, prefix="/api/v1")


@app.exception_handler(RequestValidationError)
async def invalid_request(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Validation errors can contain the entire submitted body and secret."""
    return JSONResponse(status_code=422, content={"detail": "Invalid request"})


@app.get("/health")
async def health_check() -> dict[str, str]:
    """Health check endpoint."""
    return {"status": "healthy"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
