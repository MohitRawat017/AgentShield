import { ApiError, type createClient } from "../../api/client";
import {
  type ArenaSnapshot,
  runFrame,
  runResponse,
  type StartRunRequest,
  startRunRequest,
  startRunResponse,
} from "../../api/runs";
import { readSse } from "./sse";

export type ArenaUpdate = {
  runId: string;
  phase: "streaming" | "polling" | "completed" | "failed";
  snapshot: ArenaSnapshot | null;
};

const POLL_MS = 2_000;
const TIMEOUT_MS = 20_000;
// Consecutive failed polls tolerated. This lets the 429 backoff (2s doubling to
// 32s) outlast the server's 60 second rate limit.
const MAX_RETRIES = 5;

function pause(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve();
      return;
    }
    const done = () => {
      clearTimeout(timer);
      signal.removeEventListener("abort", done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal.addEventListener("abort", done, { once: true });
  });
}

// A controller that follows the caller's signal and also aborts after
// TIMEOUT_MS without a touch().
function watchdog(parent: AbortSignal) {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const abort = () => controller.abort(parent.reason);
  const touch = () => {
    clearTimeout(timer);
    timer = setTimeout(
      () => controller.abort(new ApiError("Request timed out")),
      TIMEOUT_MS,
    );
  };
  const stop = () => {
    clearTimeout(timer);
    parent.removeEventListener("abort", abort);
  };
  parent.addEventListener("abort", abort, { once: true });
  touch();
  return { controller, touch, stop };
}

// Rejects as soon as the signal aborts, even if the transport ignores it, so a
// late response is never applied.
function unlessAborted<T>(task: Promise<T>, signal: AbortSignal): Promise<T> {
  const aborted = new Promise<never>((_, reject) => {
    const abort = () => reject(signal.reason);
    if (signal.aborted) abort();
    else signal.addEventListener("abort", abort, { once: true });
  });
  return Promise.race([task, aborted]);
}

async function bounded<T>(
  parent: AbortSignal,
  send: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const { controller, stop } = watchdog(parent);
  try {
    return await unlessAborted(send(controller.signal), controller.signal);
  } finally {
    stop();
  }
}

// No status means a network failure or timeout. client.ts also reports a body
// cut off mid-read as a statusless "Invalid response", so that is retried too.
// 409 means the run is not ready yet.
function isTransient({ status }: ApiError): boolean {
  return (
    status === undefined || status === 409 || status === 429 || status >= 500
  );
}

export async function runArena(
  client: ReturnType<typeof createClient>,
  input: StartRunRequest,
  signal: AbortSignal,
  update: (s: ArenaUpdate) => void,
): Promise<void> {
  if (signal.aborted) return;
  const body = startRunRequest.parse(input);
  let runId: string;
  try {
    // Sent once only: a failed or timed out POST may still have started a run.
    const started = await bounded(signal, (requestSignal) =>
      client.json("/runs", startRunResponse, {
        method: "POST",
        body,
        signal: requestSignal,
      }),
    );
    runId = started.run_id;
  } catch (error) {
    if (signal.aborted) return;
    throw error;
  }

  const path = `/runs/${encodeURIComponent(runId)}`;
  let snapshot: ArenaSnapshot | null = null;
  let updating = false;
  const emit = (phase: ArenaUpdate["phase"]) => {
    if (signal.aborted) return;
    updating = true;
    update({ runId, phase, snapshot });
    updating = false;
  };

  emit("streaming");
  if (signal.aborted) return;

  const { controller, touch, stop } = watchdog(signal);
  try {
    const source = await unlessAborted(
      client.stream(`${path}/stream`, controller.signal),
      controller.signal,
    );
    const monitored = source.pipeThrough(
      new TransformStream<Uint8Array, Uint8Array>({
        transform(chunk, output) {
          touch();
          output.enqueue(chunk);
        },
      }),
      { signal: controller.signal },
    );

    for await (const data of readSse(monitored, controller.signal)) {
      if (signal.aborted) return;
      if (controller.signal.aborted) break;
      const raw: unknown = JSON.parse(data);
      const parsed = runFrame.safeParse(raw);
      if (!parsed.success || parsed.data.run_id !== runId) break;
      const frame = parsed.data;

      if (frame.type === "timeout") break;
      if (frame.type === "error") {
        emit("failed");
        return;
      }
      if (frame.type === "event") {
        snapshot = frame.data;
        emit("streaming");
      } else if (frame.type === "complete") {
        // A null result drops the partial snapshot, which could read as safe.
        snapshot = frame.data ?? null;
        emit("completed");
        return;
      }
    }
  } catch (error) {
    if (updating) throw error;
    if (signal.aborted) return;
    // Auth and other definitive statuses stop here. The rest can be polled.
    if (error instanceof ApiError && !isTransient(error)) throw error;
  } finally {
    stop();
    controller.abort();
  }

  emit("polling");
  let failures = 0;
  while (!signal.aborted) {
    let delay = POLL_MS;
    try {
      const run = await bounded(signal, (requestSignal) =>
        client.json(path, runResponse, { signal: requestSignal }),
      );
      if (signal.aborted) return;
      if (run.run_id !== runId) throw new Error("Run ID mismatch");
      failures = 0;
      // A completed run without a result drops the partial snapshot too.
      snapshot = run.result ?? (run.status === "completed" ? null : snapshot);
      if (run.status === "completed" || run.status === "failed") {
        emit(run.status);
        return;
      }
      emit("polling");
    } catch (error) {
      if (updating) throw error;
      if (signal.aborted) return;
      if (!(error instanceof ApiError)) throw error;
      if (!isTransient(error) || ++failures > MAX_RETRIES) throw error;
      if (error.status === 429) delay = POLL_MS * 2 ** (failures - 1);
    }
    await pause(delay, signal);
  }
}
