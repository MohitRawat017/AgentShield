"""FastAPI application for the AgentShield API."""

from __future__ import annotations

import os

from fastapi import FastAPI
from starlette.middleware.cors import CORSMiddleware

from agentshield.api.routes import runs_router
from agentshield.api.security import SecurityHeadersMiddleware

# CORS configuration from environment
# Format: comma-separated list of origins, e.g., "http://localhost:3000,https://app.example.com"
# If not set, defaults to common localhost ports for development
_CORS_ORIGINS_RAW = os.getenv("RED_COUNCIL_CORS_ORIGINS", "")
if _CORS_ORIGINS_RAW.strip():
    CORS_ORIGINS = [origin.strip() for origin in _CORS_ORIGINS_RAW.split(",")]
else:
    # Default development origins
    CORS_ORIGINS = [
        "http://localhost:3000",
        "http://localhost:8000",
        "http://localhost:3001",
        "http://localhost:3003",
        "http://localhost:8001",
    ]

app = FastAPI(
    title="AgentShield API",
    description="API for orchestrating adversarial testing campaigns.",
    version="0.1.0",
)

# Security headers middleware (runs first, wraps response)
app.add_middleware(SecurityHeadersMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

# Runs router at root (source parity; NOT under /api/v1).
app.include_router(runs_router)
# agent_routes is deferred to Phase 8 (AgentJudge/AgentReportGenerator not migrated).


@app.get("/health")
async def health_check() -> dict[str, str]:
    """Health check endpoint."""
    return {"status": "healthy"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
