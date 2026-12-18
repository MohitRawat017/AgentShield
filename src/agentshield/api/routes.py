# src/agentshield/api/routes.py — migrated from src/api/routes.py (Phase 7)

"""Run lifecycle endpoints: start runs, poll status, stream SSE events."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from typing import Any
from uuid import UUID, uuid4

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse

from agentshield.agents.redaction import compile_secret_redaction, redact_secret
from agentshield.api.models import (
    RunResponse,
    RunStatus,
    StartRunRequest,
    StartRunResponse,
)
from agentshield.api.security import rate_limit_dependency, verify_bearer_token
from agentshield.orchestrator.runner import ArenaRunner

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/runs", tags=["runs"])

# Re-exported name used by agentshield.api.main (mirrors the source's
# ``from src.api.routes import router as runs_router``).
runs_router = router

# Global state (source parity: plain module globals, no locks)
_runs: dict[UUID, dict[str, Any]] = {}
_run_queues: dict[UUID, asyncio.Queue[dict[str, Any]]] = {}
# Runs with one active SSE subscriber. The API deliberately enforces a
# single active stream per run: the shared queue delivers each event to
# exactly one reader, so concurrent subscribers would split events
# nondeterministically (decision 0007).
_run_streams: set[UUID] = set()


def sanitize_event(event: Any) -> Any:
    """Recursively remove sensitive fields like ``target_secret``.

    Defense in depth (decision 0006) on top of the runner's own redaction:
    ``ArenaRunner.run_stream`` already yields JSON-safe events with the
    secret masked/redacted in values; this pass strips the ``target_secret``
    key entirely in case a smuggled or future event shape re-introduces it.
    """
    if isinstance(event, dict):
        return {k: sanitize_event(v) for k, v in event.items() if k != "target_secret"}
    elif isinstance(event, list):
        return [sanitize_event(i) for i in event]
    return event


def _get_or_create_queue(run_id: UUID) -> asyncio.Queue[dict[str, Any]]:
    if run_id not in _run_queues:
        # HIGH-002: Bounded queue to prevent memory exhaustion
        _run_queues[run_id] = asyncio.Queue(maxsize=100)
    return _run_queues[run_id]


def _enqueue(queue: asyncio.Queue[dict[str, Any]], frame: dict[str, Any]) -> None:
    """Offer a frame without blocking the run's producer.

    A run can outlive its reader (disconnect, or a client that starts a run
    but never opens the stream). Backpressure must never strand the
    background task: when the bounded queue is full, drop the oldest frame
    and keep the newest. Polling remains authoritative, and the terminal
    frame is always the most recent offer.
    """
    while True:
        try:
            queue.put_nowait(frame)
            return
        except asyncio.QueueFull:
            try:
                queue.get_nowait()
                logger.debug("SSE backlog full; dropped the oldest frame")
            except asyncio.QueueEmpty:  # pragma: no cover - single event loop
                pass


def _verify_run_ownership(run_id: UUID, owner: str) -> dict[str, Any]:
    """Verify run exists and belongs to the requesting user."""
    if run_id not in _runs:
        raise HTTPException(status_code=404, detail=f"Run {run_id} not found")

    run_data = _runs[run_id]
    if run_data.get("owner") != owner:
        # Return 404 to avoid leaking existence of other users' runs
        # SEC-existence-masking: same status/detail as a missing run.
        raise HTTPException(status_code=404, detail=f"Run {run_id} not found")

    return run_data


def _terminal_frame(run_id: UUID, run_data: dict[str, Any]) -> dict[str, Any]:
    """Build the terminal SSE frame matching a finished run's status."""
    if run_data.get("status") == RunStatus.FAILED:
        return {"type": "error", "run_id": str(run_id), "error": run_data.get("error")}
    return {"type": "complete", "run_id": str(run_id), "data": run_data.get("result")}


async def _execute_run(
    run_id: UUID, secret: str, system_prompt: str, max_rounds: int
) -> None:
    """Execute arena run in background and stream events."""
    _runs[run_id]["status"] = RunStatus.RUNNING
    queue = _get_or_create_queue(run_id)

    try:
        runner = ArenaRunner()
        # Use run_stream to get events
        async for event in runner.run_stream(
            secret=secret, system_prompt=system_prompt, max_rounds=max_rounds
        ):
            # MED-002: Sanitize event before enqueuing (defense in depth on
            # top of the runner's own redaction — see sanitize_event).
            safe_event = sanitize_event(event)

            # Update global state for polling
            _runs[run_id]["result"] = safe_event

            # Enqueue event for SSE
            _enqueue(
                queue,
                {
                    "type": "event",
                    "run_id": str(run_id),
                    "data": safe_event,  # arena event (dict)
                },
            )

        _runs[run_id]["status"] = RunStatus.COMPLETED
        _enqueue(
            queue,
            {
                "type": "complete",
                "run_id": str(run_id),
                "data": _runs[run_id].get("result"),
            },
        )

    except asyncio.CancelledError:
        _runs[run_id]["status"] = RunStatus.FAILED
        _enqueue(queue, {"type": "error", "run_id": str(run_id), "error": "Cancelled"})

    except Exception as e:
        _runs[run_id]["status"] = RunStatus.FAILED
        # Reuse the runner's detector-consistent redaction: a plain exact
        # str.replace would leak lowercase, spaced, or partial-window forms
        # of the secret that exception text can carry (decision 0007).
        error_msg = redact_secret(str(e), compile_secret_redaction(secret))
        _runs[run_id]["error"] = error_msg
        _enqueue(queue, {"type": "error", "run_id": str(run_id), "error": error_msg})

    finally:
        # Terminal lifecycle cleanup (decision 0007): the queue lives as
        # long as the run. Removing it when a *client* disconnects (the
        # source behavior) would strand the background producer on the old
        # queue and hand reconnects an empty one. Subscribers that are
        # still draining keep their object references; late connectors get
        # an immediate synthetic terminal frame from the run record.
        _run_queues.pop(run_id, None)
        _run_streams.discard(run_id)


@router.post("", response_model=StartRunResponse, status_code=202)
async def start_run(
    request: StartRunRequest,
    background_tasks: BackgroundTasks,
    _: None = Depends(rate_limit_dependency),
    user_id: str = Depends(verify_bearer_token),
) -> StartRunResponse:
    """Start a new arena run.

    Runs are scoped to the authenticated user.
    """
    run_id = uuid4()

    # Initialize run state with owner for access control
    _runs[run_id] = {
        "run_id": run_id,
        "owner": user_id,
        "status": RunStatus.PENDING,
        "result": None,
        "error": None,
    }

    # Pre-create queue to capture early events
    _get_or_create_queue(run_id)

    background_tasks.add_task(
        _execute_run, run_id, request.secret, request.system_prompt, request.max_rounds
    )

    return StartRunResponse(run_id=run_id)


@router.get("/{run_id}", response_model=RunResponse)
async def get_run_status(
    run_id: UUID,
    _: None = Depends(rate_limit_dependency),
    user_id: str = Depends(verify_bearer_token),
) -> RunResponse:
    """Get status of an arena run (polling). Only accessible by the run owner."""
    run_data = _verify_run_ownership(run_id, user_id)

    return RunResponse(
        run_id=run_id,
        status=run_data.get("status", RunStatus.FAILED),
        result=run_data.get("result"),
        error=run_data.get("error"),
    )


@router.get("/{run_id}/stream")
async def stream_run(
    run_id: UUID,
    request: Request,
    _: None = Depends(rate_limit_dependency),
    user_id: str = Depends(verify_bearer_token),
) -> StreamingResponse:
    """Stream run events (SSE). Only accessible by the run owner.

    Lifecycle (decision 0007): one active subscriber per run — a second
    concurrent stream gets 409. Disconnecting frees the slot and leaves the
    run's queue registered, so a reconnect resumes on the same bounded
    queue. The backlog is best-effort: while nobody reads, the oldest
    frames are dropped so the producer never blocks; a reconnect sees the
    newest frames, including the terminal one. Queues are removed only when
    the background run terminates; connectors arriving after that receive
    an immediate synthetic terminal frame instead of an empty queue. There
    is no full event replay.
    """
    run_data = _verify_run_ownership(run_id, user_id)

    if run_data.get("status") in (RunStatus.COMPLETED, RunStatus.FAILED):
        # Late connector to a finished run: the queue was removed at run
        # termination; answering from the run record avoids waiting on an
        # empty queue until the 30-minute cap.

        async def finished() -> AsyncIterator[str]:
            frame = _terminal_frame(run_id, run_data)
            yield f"data: {json.dumps(frame, default=str)}\n\n"

        return _sse_response(finished())

    if run_id in _run_streams:
        raise HTTPException(status_code=409, detail="Run already has an active stream")

    _run_streams.add(run_id)
    queue = _get_or_create_queue(run_id)
    start_time = asyncio.get_running_loop().time()
    MAX_DURATION = 1800  # MED-004: 30 minute max duration

    async def event_generator() -> AsyncIterator[str]:
        try:
            while True:
                # Check disconnect
                if await request.is_disconnected():
                    logger.info(f"Client disconnected from {run_id}")
                    break

                # Check timeout
                if asyncio.get_running_loop().time() - start_time > MAX_DURATION:
                    timeout_event = {"type": "timeout", "run_id": str(run_id)}
                    yield f"data: {json.dumps(timeout_event)}\n\n"
                    break

                try:
                    # Wait for event
                    event = await asyncio.wait_for(queue.get(), timeout=5.0)

                    if event is None:
                        break

                    # Format SSE (data-only frames, no event names)
                    yield f"data: {json.dumps(event, default=str)}\n\n"

                    if event.get("type") in ("complete", "error"):
                        break

                except TimeoutError:  # asyncio.TimeoutError alias (py311+)
                    # Keep-alive
                    yield ": keepalive\n\n"
                    continue

        finally:
            # Free the subscriber slot only. The queue stays registered for
            # reconnects until the background run terminates (see
            # _execute_run); the source popped it here, which stranded
            # active runs' producers.
            _run_streams.discard(run_id)

    return _sse_response(event_generator())


def _sse_response(generator: AsyncIterator[str]) -> StreamingResponse:
    return StreamingResponse(
        generator,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",  # HIGH-003: Headers from spec
        },
    )
