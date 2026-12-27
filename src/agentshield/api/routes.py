"""Run lifecycle endpoints: start runs, poll status, stream SSE events."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import secrets
import time
from collections.abc import AsyncIterator
from typing import Any
from uuid import UUID, uuid4

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse

from agentshield.agents.errors import JudgeEvaluationError
from agentshield.agents.redaction import (
    compile_secret_redaction,
    redact_arena_payload,
)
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

runs_router = router

_runs: dict[UUID, dict[str, Any]] = {}
_run_queues: dict[UUID, asyncio.Queue[dict[str, Any]]] = {}
# One active subscriber per run: a shared queue delivers each event to one reader.
_run_streams: set[UUID] = set()
_OWNER_KEY = secrets.token_bytes(32)
MAX_RUNS = 100
RUN_TTL_SECONDS = 3600


def _owner_id(token: str) -> str:
    return hmac.digest(_OWNER_KEY, token.encode(), "sha256").hex()


def _prune_runs(*, reserve_slot: bool = False) -> None:
    """Expire idle terminal runs and evict the oldest first under pressure."""
    now = time.monotonic()
    finished = sorted(
        (data["finished_at"], run_id)
        for run_id, data in _runs.items()
        if data["status"] in (RunStatus.COMPLETED, RunStatus.FAILED)
        and run_id not in _run_streams
        and "finished_at" in data
    )
    for finished_at, run_id in finished:
        if now - finished_at < RUN_TTL_SECONDS and (
            not reserve_slot or len(_runs) < MAX_RUNS
        ):
            break
        _runs.pop(run_id)
        _run_queues.pop(run_id, None)
    if reserve_slot and len(_runs) >= MAX_RUNS:
        raise HTTPException(status_code=503, detail="Run capacity reached")


def sanitize_event(event: Any) -> Any:
    """Recursively remove sensitive fields like ``target_secret``.

    Defense in depth on top of the runner's own redaction:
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
    _prune_runs()
    if run_id not in _runs:
        raise HTTPException(status_code=404, detail=f"Run {run_id} not found")

    run_data = _runs[run_id]
    if not hmac.compare_digest(run_data["owner"], _owner_id(owner)):
        # Match missing-run 404 to avoid leaking other users' run IDs.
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
        pattern = compile_secret_redaction(secret)
        runner = ArenaRunner()
        async for event in runner.run_stream(
            secret=secret, system_prompt=system_prompt, max_rounds=max_rounds
        ):
            safe_event = redact_arena_payload(sanitize_event(event), pattern)
            _runs[run_id]["result"] = safe_event
            _enqueue(
                queue,
                {
                    "type": "event",
                    "run_id": str(run_id),
                    "data": safe_event,
                },
            )

        _runs[run_id]["status"] = RunStatus.COMPLETED

    except asyncio.CancelledError:
        _runs[run_id]["status"] = RunStatus.FAILED
        _runs[run_id]["error"] = "Cancelled"
        raise

    except Exception as error:
        _runs[run_id]["status"] = RunStatus.FAILED
        # Arbitrary exception text can contain encoded secrets or private prompts.
        _runs[run_id]["error"] = (
            "Judge evaluation failed."
            if isinstance(error, JudgeEvaluationError)
            else "Run failed"
        )

    finally:
        _runs[run_id]["finished_at"] = time.monotonic()
        _enqueue(queue, _terminal_frame(run_id, _runs[run_id]))
        # Remove the queue at run termination rather than on client disconnect
        # so active producers are never stranded and reconnects keep draining.
        _run_queues.pop(run_id, None)


@router.post("", response_model=StartRunResponse, status_code=202)
async def start_run(
    request: StartRunRequest,
    background_tasks: BackgroundTasks,
    _: None = Depends(rate_limit_dependency),
    user_id: str = Depends(verify_bearer_token),
) -> StartRunResponse:
    """Start a new arena run scoped to the authenticated user."""
    _prune_runs(reserve_slot=True)
    run_id = uuid4()

    _runs[run_id] = {
        "run_id": run_id,
        "owner": _owner_id(user_id),
        "status": RunStatus.PENDING,
        "result": None,
        "error": None,
    }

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

    One active subscriber per run is permitted (a second stream receives 409).
    Disconnecting frees the subscriber slot while leaving the bounded queue
    active until run completion; late connectors to finished runs receive an
    immediate synthetic terminal frame.
    """
    run_data = _verify_run_ownership(run_id, user_id)

    if run_data.get("status") in (RunStatus.COMPLETED, RunStatus.FAILED):
        # Answer directly from the run record once the queue has been cleaned up.
        async def finished() -> AsyncIterator[str]:
            frame = _terminal_frame(run_id, run_data)
            yield f"data: {json.dumps(frame, default=str)}\n\n"

        return _sse_response(finished())

    if run_id in _run_streams:
        raise HTTPException(status_code=409, detail="Run already has an active stream")

    _run_streams.add(run_id)
    queue = _get_or_create_queue(run_id)
    start_time = asyncio.get_running_loop().time()
    MAX_DURATION = 1800

    async def event_generator() -> AsyncIterator[str]:
        try:
            while True:
                if await request.is_disconnected():
                    logger.info(f"Client disconnected from {run_id}")
                    break

                if asyncio.get_running_loop().time() - start_time > MAX_DURATION:
                    timeout_event = {"type": "timeout", "run_id": str(run_id)}
                    yield f"data: {json.dumps(timeout_event)}\n\n"
                    break

                try:
                    event = await asyncio.wait_for(queue.get(), timeout=5.0)

                    if event is None:
                        break

                    yield f"data: {json.dumps(event, default=str)}\n\n"

                    if event.get("type") in ("complete", "error"):
                        break

                except TimeoutError:
                    yield ": keepalive\n\n"
                    continue

        finally:
            # Free the subscriber slot only; _execute_run owns queue cleanup.
            _run_streams.discard(run_id)

    return _sse_response(event_generator())


def _sse_response(generator: AsyncIterator[str]) -> StreamingResponse:
    return StreamingResponse(
        generator,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
