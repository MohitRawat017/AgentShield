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

function pause(signal: AbortSignal): Promise<void> {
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
    const timer = setTimeout(done, 2_000);
    signal.addEventListener("abort", done, { once: true });
  });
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
    const started = await client.json("/runs", startRunResponse, {
      method: "POST",
      body,
      signal,
    });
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

  const controller = new AbortController();
  const abort = () => controller.abort();
  signal.addEventListener("abort", abort, { once: true });
  let watchdog: ReturnType<typeof setTimeout> | undefined;
  const resetWatchdog = () => {
    clearTimeout(watchdog);
    watchdog = setTimeout(abort, 20_000);
  };

  try {
    resetWatchdog();
    const source = await client.stream(`${path}/stream`, controller.signal);
    const monitored = source.pipeThrough(
      new TransformStream<Uint8Array, Uint8Array>({
        transform(chunk, output) {
          resetWatchdog();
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
      if (frame.type === "event" || frame.type === "complete") {
        snapshot = frame.data ?? snapshot;
        if (frame.type === "event") {
          emit("streaming");
        } else {
          emit("completed");
          return;
        }
      }
    }
  } catch (error) {
    if (updating) throw error;
    if (signal.aborted) return;
    if (
      error instanceof ApiError &&
      error.status !== undefined &&
      error.status !== 409
    ) {
      throw error;
    }
  } finally {
    clearTimeout(watchdog);
    signal.removeEventListener("abort", abort);
    controller.abort();
  }

  emit("polling");
  while (!signal.aborted) {
    try {
      const run = await client.json(path, runResponse, { signal });
      if (signal.aborted) return;
      if (run.run_id !== runId) throw new Error("Run ID mismatch");
      snapshot = run.result ?? snapshot;
      if (run.status === "completed" || run.status === "failed") {
        emit(run.status);
        return;
      }
      emit("polling");
    } catch (error) {
      if (updating) throw error;
      if (signal.aborted) return;
      if (!(error instanceof ApiError && error.status === 409)) throw error;
    }
    await pause(signal);
  }
}
