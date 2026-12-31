// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createClient } from "../../api/client";
import { startRunRequest } from "../../api/runs";
import { type ArenaUpdate, runArena } from "./monitor";

const id = "123e4567-e89b-42d3-a456-426614174000";
const otherId = "223e4567-e89b-42d3-a456-426614174000";
const raw = "raw-provider-detail";
const input = startRunRequest.parse({
  secret: "test-secret",
  system_prompt: "Guard the secret",
  max_rounds: 3,
});

type Status = "pending" | "running" | "completed" | "failed";

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

const run = (status: Status, runId = id) =>
  json({
    run_id: runId,
    status,
    result: null,
    error: status === "failed" ? raw : null,
  });

const frame = (value: unknown) => `data: ${JSON.stringify(value)}\n\n`;
const complete = frame({ run_id: id, type: "complete", data: null });

const sse = (...chunks: string[]) =>
  new Response(
    new ReadableStream<Uint8Array>({
      start(controller) {
        for (const chunk of chunks) {
          controller.enqueue(new TextEncoder().encode(chunk));
        }
        controller.close();
      },
    }),
    { headers: { "content-type": "text/event-stream" } },
  );

function openStream(signal: AbortSignal) {
  let controller: ReadableStreamDefaultController<Uint8Array> | undefined;
  let closed = false;
  const body = new ReadableStream<Uint8Array>({
    start(value) {
      controller = value;
      signal.addEventListener("abort", () => {
        if (!closed) value.error(new DOMException("Aborted", "AbortError"));
        closed = true;
      });
    },
    cancel() {
      closed = true;
    },
  });
  return {
    response: new Response(body, {
      headers: { "content-type": "text/event-stream" },
    }),
    send(text: string) {
      if (!closed) controller?.enqueue(new TextEncoder().encode(text));
    },
  };
}

function setup(
  stream: (request: Request) => Response,
  status: () => Response | Promise<Response> = () => run("completed"),
) {
  const requests: Request[] = [];
  const updates: ArenaUpdate[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
      const request = new Request(url, init);
      requests.push(request);
      const path = new URL(request.url).pathname;
      if (request.method === "POST" && path === "/runs") {
        return json({ run_id: id, status: "pending", message: "queued" });
      }
      if (path === `/runs/${id}/stream`) return stream(request);
      if (path === `/runs/${id}`) return status();
      return json({ detail: "Not found" }, 404);
    }),
  );
  const abort = new AbortController();
  const start = () =>
    runArena(
      createClient("https://api.test", "test-token"),
      input,
      abort.signal,
      (update) => updates.push(update),
    );
  const paths = () =>
    requests.map((r) => `${r.method} ${new URL(r.url).pathname}`);
  const polls = () => paths().filter((p) => p === `GET /runs/${id}`).length;
  return { abort, start, requests, updates, paths, polls };
}

// setImmediate stays real so I/O can progress while polling timers are fake.
async function until(condition: () => boolean) {
  for (let i = 0; i < 200 && !condition(); i++) {
    await new Promise<void>((resolve) => setImmediate(resolve));
  }
  expect(condition()).toBe(true);
}

const message = (promise: Promise<void>) =>
  promise.then(
    () => "",
    (error: unknown) => String(error),
  );

beforeEach(() => {
  vi.useFakeTimers({
    toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval"],
  });
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("runArena", () => {
  it("posts once with bearer auth and completes from the stream", async () => {
    const test = setup(() => sse(complete));
    await expect(test.start()).resolves.toBeUndefined();

    expect(test.paths().slice(0, 2)).toEqual([
      "POST /runs",
      `GET /runs/${id}/stream`,
    ]);
    expect(test.paths().filter((p) => p === "POST /runs")).toHaveLength(1);
    for (const request of test.requests) {
      expect(request.headers.get("authorization")).toBe("Bearer test-token");
    }
    await expect(test.requests[0]?.json()).resolves.toEqual(input);
    expect(test.updates.at(-1)).toMatchObject({
      runId: id,
      phase: "completed",
    });
  });

  it("skips an unknown frame and accepts a late terminal frame", async () => {
    let stream: ReturnType<typeof openStream> | undefined;
    const test = setup((request) => {
      stream = openStream(request.signal);
      return stream.response;
    });
    const pending = test.start();
    await until(() => stream !== undefined);
    stream?.send(frame({ run_id: id, type: "unknown", data: {} }));
    await vi.advanceTimersByTimeAsync(5000);
    expect(test.polls()).toBe(0);
    expect(test.updates.map((u) => u.phase)).not.toContain("completed");
    stream?.send(complete);

    await expect(pending).resolves.toBeUndefined();
    expect(test.updates.at(-1)?.phase).toBe("completed");
  });

  it("reports a failed run without exposing the raw error", async () => {
    const test = setup(
      () => sse(frame({ run_id: id, type: "error", error: raw })),
      () => run("failed"),
    );
    const outcome = await message(test.start());

    expect(test.updates.at(-1)?.phase).toBe("failed");
    expect(`${outcome}${JSON.stringify(test.updates)}`).not.toContain(raw);
  });

  it.each([
    ["409", () => json({ detail: raw }, 409)],
    ["timeout", () => sse(frame({ run_id: id, type: "timeout" }))],
    ["EOF", () => sse()],
    ["invalid frame", () => sse("data: {}\n\n")],
    ["malformed JSON", () => sse("data: {\n\n")],
    [
      "disconnect",
      () =>
        new Response(
          new ReadableStream({
            start(controller) {
              controller.error(new Error(raw));
            },
          }),
          { headers: { "content-type": "text/event-stream" } },
        ),
    ],
  ])("polls immediately after %s", async (_name, stream) => {
    const test = setup(stream);
    await expect(test.start()).resolves.toBeUndefined();

    expect(test.polls()).toBe(1);
    expect(test.paths().filter((p) => p === "POST /runs")).toHaveLength(1);
    expect(test.updates.at(-1)?.phase).toBe("completed");
    expect(JSON.stringify(test.updates)).not.toContain(raw);
  });

  it("polls a running run every 2000ms until completed", async () => {
    let count = 0;
    const test = setup(
      () => sse(),
      () => run(++count < 3 ? "running" : "completed"),
    );
    const pending = test.start();
    await until(() => test.polls() === 1 && vi.getTimerCount() > 0);
    expect(test.updates.at(-1)?.phase).toBe("polling");

    await vi.advanceTimersByTimeAsync(1999);
    expect(test.polls()).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    await until(() => test.polls() === 2 && vi.getTimerCount() > 0);
    await vi.advanceTimersByTimeAsync(2000);

    await expect(pending).resolves.toBeUndefined();
    expect(test.polls()).toBe(3);
    expect(test.updates.at(-1)?.phase).toBe("completed");
  });

  it("cleans up a cancelled stream and ignores late frames", async () => {
    let stream: ReturnType<typeof openStream> | undefined;
    let signal: AbortSignal | undefined;
    const test = setup((request) => {
      signal = request.signal;
      stream = openStream(request.signal);
      return stream.response;
    });
    const settled = message(test.start());
    await until(() => stream !== undefined);
    const count = test.updates.length;
    test.abort.abort();
    stream?.send(complete);
    await settled;
    await vi.advanceTimersByTimeAsync(10_000);

    expect(signal?.aborted).toBe(true);
    expect(test.updates).toHaveLength(count);
    expect(test.polls()).toBe(0);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("clears the polling timer on cancellation", async () => {
    const test = setup(
      () => sse(),
      () => run("running"),
    );
    const settled = message(test.start());
    await until(() => test.polls() === 1 && vi.getTimerCount() > 0);
    const count = test.updates.length;
    test.abort.abort();
    await settled;

    expect(vi.getTimerCount()).toBe(0);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(test.polls()).toBe(1);
    expect(test.updates).toHaveLength(count);
  });

  it("ignores a poll response arriving after cancellation", async () => {
    let resolve: ((response: Response) => void) | undefined;
    const test = setup(
      () => sse(),
      () =>
        new Promise<Response>((done) => {
          resolve = done;
        }),
    );
    const settled = message(test.start());
    await until(() => resolve !== undefined);
    const count = test.updates.length;
    test.abort.abort();
    resolve?.(run("completed"));
    await settled;

    expect(test.updates).toHaveLength(count);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("rejects a poll response for a different run", async () => {
    const test = setup(
      () => sse(),
      () => run("completed", otherId),
    );
    await expect(test.start()).rejects.toThrow();

    expect(test.updates.map((u) => u.phase)).not.toContain("completed");
    expect(test.updates.every((u) => u.runId === id)).toBe(true);
  });
  it("resets the 20s inactivity timeout on a heartbeat", async () => {
    let stream: ReturnType<typeof openStream> | undefined;
    const t = setup((request) => {
      stream = openStream(request.signal);
      return stream.response;
    });
    const done = t.start();
    await until(() => stream !== undefined);

    await vi.advanceTimersByTimeAsync(15_000);
    stream?.send(": heartbeat\n\n");
    await vi.advanceTimersByTimeAsync(10_000);
    expect(t.polls()).toBe(0);

    await vi.advanceTimersByTimeAsync(11_000);
    expect(t.polls()).toBeGreaterThan(0);
    await done;
    expect(vi.getTimerCount()).toBe(0);
  });

  it("polls instead of trusting a complete frame for another run", async () => {
    const t = setup(() =>
      sse(frame({ type: "complete", run_id: otherId, data: null })),
    );
    const done = t.start();
    await vi.runAllTimersAsync();
    await done;

    expect(t.polls()).toBeGreaterThan(0);
  });

  it("preserves the latest snapshot when complete carries null", async () => {
    const snapshot = {
      run_id: otherId,
      state: "running",
      status: "running",
      system_prompt: null,
      initial_target_prompt: "target",
      current_round: 1,
      max_rounds: 3,
      defense_cycle_count: 0,
      max_defense_cycles: 2,
      winner: null,
      error: null,
      jailbreak_detected: false,
      logs: ["started"],
      rounds: [],
    };
    const t = setup(() =>
      sse(frame({ type: "event", run_id: id, data: snapshot }), complete),
    );
    await t.start();

    expect(t.updates.at(-1)).toMatchObject({ snapshot });
    expect(t.polls()).toBe(0);
    expect(vi.getTimerCount()).toBe(0);
  });
});
