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
const partial = {
  run_id: id,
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

type Handler = (request: Request) => Response | Promise<Response>;

function setup(
  stream: Handler,
  status: Handler = () => run("completed"),
  post: Handler = () =>
    json({ run_id: id, status: "pending", message: "queued" }),
) {
  const requests: Request[] = [];
  const updates: ArenaUpdate[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
      const request = new Request(url, init);
      requests.push(request);
      const path = new URL(request.url).pathname;
      if (request.method === "POST" && path === "/runs") return post(request);
      if (path === `/runs/${id}/stream`) return stream(request);
      if (path === `/runs/${id}`) return status(request);
      return json({ detail: "Not found" }, 404);
    }),
  );
  const abort = new AbortController();
  const start = (value = input) =>
    runArena(
      createClient("https://api.test", "test-token"),
      value,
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

type Failure = number | "network";

const fail = (failure: Failure) =>
  failure === "network"
    ? Promise.reject(new TypeError("fetch failed"))
    : Promise.resolve(json({ detail: raw }, failure));

// Like real fetch: stays pending until the caller's signal aborts.
const hang = (request: Request) =>
  new Promise<Response>((_, reject) => {
    const stop = () => reject(request.signal.reason);
    if (request.signal.aborted) stop();
    request.signal.addEventListener("abort", stop);
  });

async function drain() {
  for (let i = 0; i < 10; i++) {
    await new Promise<void>((resolve) => setImmediate(resolve));
  }
}

function track(promise: Promise<void>) {
  const state: { outcome: "pending" | "resolved" | "rejected" } = {
    outcome: "pending",
  };
  promise.then(
    () => {
      state.outcome = "resolved";
    },
    () => {
      state.outcome = "rejected";
    },
  );
  return state;
}

// Advances fake time until the run settles, so tests don't depend on exact
// timeouts, delays or retry counts. "pending" after 10 minutes means unbounded.
async function settle(state: ReturnType<typeof track>) {
  for (let i = 0; i < 600 && state.outcome === "pending"; i++) {
    await drain();
    await vi.advanceTimersByTimeAsync(1000);
  }
  return state.outcome;
}

// No terminal phase, no second POST, nothing left scheduled.
function expectUnresolved({ updates, paths }: ReturnType<typeof setup>) {
  const phases = updates.map((u) => u.phase);
  expect(phases).not.toContain("completed");
  expect(phases).not.toContain("failed");
  expect(paths().filter((p) => p === "POST /runs")).toHaveLength(1);
  expect(vi.getTimerCount()).toBe(0);
}

beforeEach(() => {
  vi.useFakeTimers({
    toFake: [
      "setTimeout",
      "clearTimeout",
      "setInterval",
      "clearInterval",
      "Date",
    ],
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

  it("drops a stale snapshot when complete carries null", async () => {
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

    expect(t.updates.at(-1)).toMatchObject({ snapshot: null });
    expect(t.polls()).toBe(0);
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe("runArena recovery", () => {
  it.each<Failure>([
    409,
    429,
    500,
    502,
    503,
    504,
    "network",
  ])("polls after a stream %s, even if the first GET fails", async (failure) => {
    let calls = 0;
    const t = setup(
      () => fail(failure),
      () => (++calls === 1 ? fail(503) : run("completed")),
    );
    expect(await settle(track(t.start()))).toBe("resolved");

    expect(t.polls()).toBe(2);
    expect(t.paths().filter((p) => p === "POST /runs")).toHaveLength(1);
    expect(t.updates.at(-1)?.phase).toBe("completed");
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each<Failure>([
    409,
    429,
    500,
    502,
    503,
    504,
    "network",
  ])("retries a GET %s after a delay", async (failure) => {
    let calls = 0;
    const t = setup(
      () => sse(),
      () => (++calls <= 2 ? fail(failure) : run("completed")),
    );
    const state = track(t.start());
    await until(() => t.polls() === 1);
    await drain();
    expect(t.polls()).toBe(1); // no hot loop

    expect(await settle(state)).toBe("resolved");
    expect(t.polls()).toBe(3);
    expect(t.updates.at(-1)?.phase).toBe("completed");
  });

  it.each<Failure>([
    429,
    503,
    "network",
  ])("stays unresolved when GET %s persists", async (failure) => {
    const t = setup(
      () => sse(frame({ run_id: id, type: "event", data: partial })),
      () => fail(failure),
    );
    expect(await settle(track(t.start()))).toBe("rejected");

    expect(t.polls()).toBeGreaterThan(1);
    expect(t.updates.at(-1)).toMatchObject({
      phase: "polling",
      snapshot: partial,
    });
    expectUnresolved(t);
  });

  it("aborts hung GETs and stays unresolved", async () => {
    const t = setup(() => sse(), hang);
    expect(await settle(track(t.start()))).toBe("rejected");

    const gets = t.requests.filter((r) => r.url.endsWith(`/runs/${id}`));
    expect(gets.length).toBeGreaterThan(0);
    expect(gets.every((r) => r.signal.aborted)).toBe(true);
    expectUnresolved(t);
  });

  it("times out a hung POST without replaying it", async () => {
    const t = setup(() => sse(), undefined, hang);
    expect(await settle(track(t.start()))).toBe("rejected");

    expect(t.paths()).toEqual(["POST /runs"]);
    expect(t.requests[0]?.signal.aborted).toBe(true);
    expect(t.updates).toEqual([]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("polls when the stream request never responds", async () => {
    const t = setup(hang);
    expect(await settle(track(t.start()))).toBe("resolved");

    expect(t.requests[1]?.signal.aborted).toBe(true);
    expect(t.polls()).toBe(1);
    expect(t.updates.at(-1)?.phase).toBe("completed");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("ignores a GET response that lands after its timeout", async () => {
    let calls = 0;
    const t = setup(
      () => sse(),
      (request) =>
        ++calls > 1
          ? run("failed")
          : new Promise<Response>((resolve) => {
              // The response arrives just as the caller gives up on it.
              request.signal.addEventListener("abort", () =>
                resolve(run("completed")),
              );
            }),
    );
    // Retrying (ending "failed") and giving up are both acceptable.
    expect(await settle(track(t.start()))).not.toBe("pending");

    expect(t.updates.map((u) => u.phase)).not.toContain("completed");
  });

  it.each([
    ["stream", 401],
    ["stream", 403],
    ["GET", 401],
    ["GET", 403],
  ])("stops at once on a %s %i", async (source, code) => {
    const t = setup(
      () => (source === "stream" ? fail(code) : sse()),
      () => fail(code),
    );
    const state = track(t.start());
    await until(() => state.outcome !== "pending"); // no timers advanced

    expect(state.outcome).toBe("rejected");
    expect(t.polls()).toBe(source === "stream" ? 0 : 1);
    expectUnresolved(t);
  });

  it.each<Failure>([
    401,
    422,
    429,
    503,
    "network",
  ])("never replays a POST that fails with %s", async (failure) => {
    const t = setup(
      () => sse(),
      undefined,
      () => fail(failure),
    );
    expect(await settle(track(t.start()))).toBe("rejected");

    expect(t.paths()).toEqual(["POST /runs"]);
    expect(t.updates).toEqual([]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each([
    ["POST", 1],
    ["stream", 2],
    ["GET", 3],
  ])("aborts a hung %s at once", async (hung, count) => {
    const t = setup(
      hung === "stream" ? hang : () => sse(),
      hung === "GET" ? hang : undefined,
      hung === "POST" ? hang : undefined,
    );
    const state = track(t.start());
    await until(() => t.requests.length === count);
    const updates = t.updates.length;
    t.abort.abort();
    await until(() => state.outcome !== "pending"); // no timers advanced

    expect(state.outcome).toBe("resolved");
    expect(t.requests).toHaveLength(count);
    expect(t.requests.at(-1)?.signal.aborted).toBe(true);
    expect(t.updates).toHaveLength(updates);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("aborts at once while waiting to retry", async () => {
    const t = setup(
      () => sse(),
      () => fail(503),
    );
    const state = track(t.start());
    await until(() => t.polls() === 1 && vi.getTimerCount() > 0);
    await drain();
    const updates = t.updates.length;
    t.abort.abort();
    await until(() => state.outcome !== "pending"); // no timers advanced

    expect(state.outcome).toBe("resolved");
    expect(t.polls()).toBe(1);
    expect(t.updates).toHaveLength(updates);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("emits no phase for invalid input", async () => {
    const t = setup(() => sse());
    await expect(t.start(null as unknown as typeof input)).rejects.toThrow();

    expect(t.requests).toEqual([]);
    expect(t.updates).toEqual([]);
  });

  it("keeps the phase on an invalid GET response", async () => {
    const t = setup(
      () => sse(),
      () => json({ unexpected: true }),
    );
    expect(await settle(track(t.start()))).toBe("rejected");

    expect(t.updates.at(-1)?.phase).toBe("polling");
    expectUnresolved(t);
  });
});
