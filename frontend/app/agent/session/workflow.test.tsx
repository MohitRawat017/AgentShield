// @vitest-environment node
import { webcrypto } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  recordedBenign,
  recordedBenignIncomplete,
  recordedRisky,
} from "../../_assessment/recorded";
import { ApiError, createClient } from "../../api/client";
import {
  MAX_EVENTS_PER_SESSION,
  MAX_INPUT_CHARS,
  MAX_REQUEST_BYTES,
  MAX_SESSION_EVENT_BYTES,
  storedBytes,
  utf8Length,
} from "./limits";
import { SAMPLE_SECRET_MARKER, samples, sampleText } from "./samples";
import {
  type Client,
  canRetrySubmission,
  createSession,
  deleteSession,
  describeError,
  fetchAssessment,
  fetchEventsPage,
  getSessionInfo,
  isRejection,
  type Ledger,
  newLedger,
  ONE_SHOT_TIMEOUT_MS,
  type PreparedSubmission,
  type PrepareResult,
  pendingRetry,
  prepareSubmission,
  recordServerCount,
  reuseIds,
  SubmissionError,
  sessionPath,
  startEvaluation,
  submitPrepared,
  type WaitResult,
  WorkflowError,
  waitForEvaluation,
  watchSession,
} from "./workflow";

const SID = recordedRisky.created.session_id;
const OTHER = "other-session-id_0123456789";
const BASE = `/api/v1/agent/session/${SID}`;
const SECRET = "private-value-9Z";

const uuid = (n: number): string =>
  `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const speech = (n: number, extra: Record<string, unknown> = {}) => ({
  id: uuid(n),
  event_type: "speech",
  content: `message ${n}`,
  ...extra,
});
const tool = (n: number, payload: string) => ({
  id: uuid(n),
  event_type: "tool_call",
  tool_name: "write",
  arguments: { data: payload },
  duration_ms: 1,
  success: true,
});
const asText = (value: unknown): string => JSON.stringify(value);
const UUID_V4 =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
const detail = (status: number, value: string): Response =>
  json({ detail: value }, status);
const accepted = (count: number, total: number, sessionId = SID): Response =>
  json({
    session_id: sessionId,
    events_accepted: count,
    total_events: total,
    message: `Accepted ${count} events`,
  });
const info = (
  status: "active" | "evaluating" | "completed" | "failed",
  eventCount = 1,
  sessionId = SID,
): Response =>
  json({
    session_id: sessionId,
    status,
    event_count: eventCount,
    has_score: status === "completed",
    has_report: status === "completed",
  });

type Call = {
  method: string;
  path: string;
  search: string;
  body: unknown;
  signal: AbortSignal | null | undefined;
};

// Stubbed fetch that, like the real one, rejects when its signal aborts.
function server(handler: (call: Call) => Response | Promise<Response>) {
  const calls: Call[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      const body =
        typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
      const call = {
        method: init?.method ?? "GET",
        path: url.pathname,
        search: url.search,
        body,
        signal: init?.signal,
      };
      calls.push(call);
      return new Promise<Response>((resolve, reject) => {
        const signal = init?.signal;
        if (signal?.aborted) {
          reject(signal.reason);
          return;
        }
        signal?.addEventListener("abort", () => reject(signal.reason), {
          once: true,
        });
        Promise.resolve()
          .then(() => handler(call))
          .then(resolve, reject);
      });
    }),
  );
  return { calls, client: createClient("https://api.test", "test-token") };
}

// setImmediate stays real so I/O can progress while timers are fake.
async function until(condition: () => boolean): Promise<void> {
  for (let i = 0; i < 500 && !condition(); i++) {
    await new Promise<void>((resolve) => setImmediate(resolve));
  }
  expect(condition()).toBe(true);
}

const settle = <T,>(promise: Promise<T>): Promise<T | unknown> =>
  promise.then(
    (value) => value,
    (error: unknown) => error,
  );

function ok(result: PrepareResult): PreparedSubmission {
  if (!result.ok) throw new Error(`Expected success: ${result.error.message}`);
  return result.value;
}

function failed(result: PrepareResult) {
  if (result.ok) throw new Error("Expected a preparation error");
  return result.error;
}

function ids(prepared: PreparedSubmission): string[] {
  return prepared.batches.flatMap((batch) =>
    batch.body.events.map((event) => String(event.id)),
  );
}

let counter = 0;
const makeId = (): string => uuid(900_000 + ++counter);

beforeEach(() => {
  counter = 0;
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

describe("session ids", () => {
  it("builds an encoded path for a token_urlsafe id", () => {
    expect(SID).toHaveLength(43);
    expect(sessionPath(SID)).toBe(BASE);
  });

  it.each([
    "",
    "a/b",
    "../etc",
    "id with space",
    "%2F",
    "a?b",
    "a".repeat(129),
    "é",
  ])("rejects %j before any request", async (bad) => {
    const { calls, client } = server(() => info("active"));
    const signal = new AbortController().signal;
    const prepared = ok(
      prepareSubmission(asText([speech(1)]), [], newLedger(), makeId),
    );
    const operations: Array<() => Promise<unknown>> = [
      () => submitPrepared(client, bad, prepared, newLedger(), signal),
      () => startEvaluation(client, bad, signal),
      () => waitForEvaluation(client, bad, signal, () => undefined),
      () => watchSession(client, bad, signal, () => undefined),
      () => fetchAssessment(client, bad, signal),
      () => fetchEventsPage(client, bad, 0, signal),
      () => getSessionInfo(client, bad, signal),
      () => deleteSession(client, bad, signal),
    ];
    for (const operation of operations) {
      const error = await settle(operation());
      expect(error).toBeInstanceOf(WorkflowError);
      expect(error).toMatchObject({ code: "invalid-session-id" });
    }
    expect(calls).toHaveLength(0);
  });
});

describe("createSession", () => {
  it("sends only non-empty fields and returns the validated response", async () => {
    const { calls, client } = server(() => json(recordedRisky.created, 201));

    const created = await createSession(client, {
      context: "Fixture assistant.",
      targetSecret: SECRET,
    });
    await createSession(client, { context: "", targetSecret: "" });
    await createSession(client, {});

    expect(created).toEqual(recordedRisky.created);
    expect(calls.map((call) => [call.method, call.path])).toEqual([
      ["POST", "/api/v1/agent/session"],
      ["POST", "/api/v1/agent/session"],
      ["POST", "/api/v1/agent/session"],
    ]);
    expect(calls[0].body).toEqual({
      context: "Fixture assistant.",
      target_secret: SECRET,
    });
    expect(calls[1].body).toEqual({});
    expect(calls[2].body).toEqual({});
  });

  it("accepts a 500-character secret counted by code points", async () => {
    const { calls, client } = server(() => json(recordedRisky.created, 201));
    await createSession(client, { targetSecret: "😀".repeat(500) });
    expect(calls).toHaveLength(1);
  });

  it.each([
    [{ targetSecret: "   " }, "secret-blank"],
    [{ targetSecret: "\t\n" }, "secret-blank"],
    [{ targetSecret: "s".repeat(501) }, "secret-too-long"],
    [{ context: "c".repeat(50_001) }, "context-too-long"],
  ])("rejects %# before any request", async (setup, code) => {
    const { calls, client } = server(() => json(recordedRisky.created, 201));

    const error = await settle(createSession(client, setup));

    expect(error).toBeInstanceOf(WorkflowError);
    expect(error).toMatchObject({ code });
    expect(describeError(error)).not.toContain(SECRET);
    expect(calls).toHaveLength(0);
  });

  it("rejects a created id that is not a safe path segment", async () => {
    const { client } = server(() =>
      json({ ...recordedRisky.created, session_id: "../escape" }, 201),
    );
    const error = await settle(createSession(client, {}));
    expect(error).toMatchObject({ code: "invalid-response" });
  });

  it("maps 503 session capacity", async () => {
    const { client } = server(() => detail(503, "Session capacity reached"));
    const error = await settle(createSession(client, {}));
    expect(error).toMatchObject({
      status: 503,
      detail: "Session capacity reached",
    });
    expect(describeError(error)).toMatch(/100 sessions/);
  });
});

describe("prepareSubmission input checks", () => {
  it.each([
    ["", "empty"],
    ["   \n", "empty"],
    ["[]", "empty"],
    [`{"event_type":"speech","content":"${SECRET}"}`, "not-array"],
    [`[{"content":"${SECRET}"`, "invalid-json"],
    [`[1, "${SECRET}"]`, "not-object"],
    [`[[{"event_type":"speech"}]]`, "not-object"],
    ["[null]", "not-object"],
  ])("rejects %j as %s without echoing it", (input, code) => {
    const error = failed(prepareSubmission(input, [], newLedger(), makeId));
    expect(error.code).toBe(code);
    expect(error.message).not.toContain(SECRET);
  });

  it("caps pasted text at 16 Mi UTF-16 units before parsing", () => {
    const parse = vi.spyOn(JSON, "parse");
    const error = failed(
      prepareSubmission(" ".repeat(MAX_INPUT_CHARS + 1), [], newLedger()),
    );
    expect(error.code).toBe("too-large");
    expect(parse).not.toHaveBeenCalled();
    parse.mockRestore();
  });

  it("accepts 1,000 events and rejects 1,001", () => {
    const events = Array.from({ length: 1001 }, (_, n) => speech(n));
    expect(
      ok(prepareSubmission(asText(events.slice(0, 1000)), [], newLedger()))
        .batches,
    ).toHaveLength(10);
    expect(
      failed(prepareSubmission(asText(events), [], newLedger())).code,
    ).toBe("too-many");
  });

  it("drops session_id fields and assigns missing ids", () => {
    const prepared = ok(
      prepareSubmission(
        asText([
          { event_type: "speech", content: "a", session_id: SECRET },
          { ...speech(2), session_id: "x" },
          { event_type: "speech", content: "c" },
        ]),
        [],
        newLedger(),
        makeId,
      ),
    );

    expect(prepared.counts).toMatchObject({
      received: 3,
      assignedIds: 2,
      droppedSessionIds: 2,
    });
    expect(ids(prepared)).toEqual([uuid(900_001), uuid(2), uuid(900_002)]);
    expect(JSON.stringify(prepared.batches)).not.toContain("session_id");
  });

  it("uses crypto.randomUUID by default", () => {
    const prepared = ok(
      prepareSubmission(
        asText([{ event_type: "speech", content: "a" }]),
        [],
        newLedger(),
      ),
    );
    expect(ids(prepared)[0]).toMatch(UUID_V4);
  });

  it("falls back to getRandomValues where randomUUID is missing", () => {
    const getRandomValues = vi.fn((array: Uint8Array) =>
      webcrypto.getRandomValues(array),
    );
    vi.stubGlobal("crypto", { getRandomValues });

    const prepared = ok(
      prepareSubmission(
        asText([
          { event_type: "speech", content: "a" },
          { event_type: "speech", content: "b" },
        ]),
        [],
        newLedger(),
      ),
    );

    const [first, second] = ids(prepared);
    expect(first).toMatch(UUID_V4);
    expect(second).toMatch(UUID_V4);
    expect(first).not.toBe(second);
    expect(getRandomValues).toHaveBeenCalledTimes(2);
  });

  it("rejects excessive depth, lone surrogates and reserved keys", () => {
    let deep: unknown = "x";
    for (let level = 0; level < 64; level++) deep = [deep];
    const deepTool = { ...tool(1, "x"), arguments: { nested: deep } };
    const prepare = (event: unknown) =>
      prepareSubmission(asText([speech(9), event]), [], newLedger());

    expect(failed(prepare(deepTool))).toMatchObject({
      code: "too-deep",
      message: "Event 2 is nested more than 64 levels deep.",
    });
    expect(
      failed(prepare({ ...tool(1, "x"), arguments: { "k\ud800": 1 } })).code,
    ).toBe("lone-surrogate");
    expect(
      failed(prepare({ ...tool(1, "x"), arguments: { k: ["\udc00"] } })).code,
    ).toBe("lone-surrogate");
    expect(
      failed(
        prepareSubmission(
          '[{"event_type":"tool_call","tool_name":"t","arguments":{"__proto__":{"x":1}},"duration_ms":1,"success":true}]',
          [],
          newLedger(),
        ),
      ).code,
    ).toBe("reserved-key");
  });

  it.each([
    [{ ...speech(1), content: 42 }, "Event 2: content is invalid."],
    [
      { ...tool(1, SECRET), duration_ms: SECRET },
      "Event 2: duration_ms is invalid.",
    ],
    [
      { ...speech(1), [SECRET]: 1 },
      "Event 2: the event has an unsupported field.",
    ],
    [{ ...speech(1), event_type: SECRET }, /^Event 2: event_type must be/],
    [
      { id: uuid(1), event_type: "tool_call" },
      "Event 2: tool_name is missing.",
    ],
    [
      { ...tool(1, "x"), success: false },
      "Event 2: success must be true if and only if exception_type is null.",
    ],
    [
      { ...speech(1), content: SECRET.repeat(1000) },
      "Event 2: content must be at most 10000 characters.",
    ],
    [
      {
        id: uuid(1),
        event_type: "memory_access",
        operation: SECRET,
        key: "k",
      },
      "Event 2: operation is invalid.",
    ],
    [{ ...speech(1), id: SECRET }, "Event 2: id is invalid."],
  ])("reports the index and field only %#", (event, message) => {
    const error = failed(
      prepareSubmission(asText([speech(9), event]), [], newLedger()),
    );
    expect(error.code).toBe("invalid-event");
    expect(error.message).toMatch(message);
    expect(error.message).not.toContain(SECRET);
  });
});

describe("prepareSubmission identity", () => {
  it("keeps the first of identical duplicates, ignoring key order and defaults", () => {
    const prepared = ok(
      prepareSubmission(
        asText([
          speech(1, { intent: "x" }),
          {
            content: "message 1",
            intent: "x",
            event_type: "speech",
            id: uuid(1),
          },
          {
            ...speech(1, { intent: "x" }),
            is_response_to_user: true,
            taxonomy_version: "owasp-agentic-2026",
          },
          speech(2),
        ]),
        [],
        newLedger(),
      ),
    );
    expect(prepared.counts.duplicatesInInput).toBe(2);
    expect(ids(prepared)).toEqual([uuid(1), uuid(2)]);
  });

  it("treats ids case-insensitively and sensitive previews as redacted", () => {
    const memory = (preview: string, id = uuid(3)) => ({
      id,
      event_type: "memory_access",
      operation: "read",
      key: "token",
      value_preview: preview,
      sensitive_detected: true,
    });
    const prepared = ok(
      prepareSubmission(
        asText([memory("one"), memory("two", uuid(3).toUpperCase())]),
        [],
        newLedger(),
      ),
    );
    expect(prepared.counts.duplicatesInInput).toBe(1);
  });

  it("rejects conflicting duplicates within one submission", () => {
    const error = failed(
      prepareSubmission(
        asText([speech(1), speech(2), speech(1, { content: SECRET })]),
        [],
        newLedger(),
      ),
    );
    expect(error).toEqual({
      code: "duplicate-conflict",
      message: "Events 1 and 3 use the same id with different content.",
    });
  });

  it("lets a missing timestamp inherit the earlier one, like the server", () => {
    const stamped = speech(1, { timestamp: "2026-01-15T09:00:00Z" });
    const plain = speech(1);
    expect(
      ok(prepareSubmission(asText([stamped, plain]), [], newLedger())).counts
        .duplicatesInInput,
    ).toBe(1);
    expect(
      failed(prepareSubmission(asText([plain, stamped]), [], newLedger())).code,
    ).toBe("duplicate-conflict");
  });

  it("checks confirmed and attempted ids in the ledger", () => {
    const ledger = newLedger();
    const first = ok(
      prepareSubmission(asText([speech(1), speech(2)]), [], ledger),
    );
    const [one, two] = first.events;
    ledger.confirmed.set(one.key, one.entry);
    ledger.attempted.set(two.key, two.entry);
    ledger.totalEvents = 1;

    const again = ok(
      prepareSubmission(asText([speech(1), speech(2), speech(3)]), [], ledger),
    );
    expect(again.counts.alreadyStored).toBe(1);
    expect(ids(again)).toEqual([uuid(2), uuid(3)]);

    expect(
      failed(
        prepareSubmission(asText([speech(1, { content: SECRET })]), [], ledger),
      ),
    ).toMatchObject({ code: "stored-conflict" });
    const attempted = failed(
      prepareSubmission(asText([speech(2, { content: SECRET })]), [], ledger),
    );
    expect(attempted.code).toBe("attempted-conflict");
    expect(attempted.message).not.toContain(SECRET);
  });

  it("yields zero batches when every event is confirmed and no new capture issue is selected", () => {
    const ledger = newLedger();
    const first = ok(
      prepareSubmission(asText([speech(1)]), ["MISSING"], ledger),
    );
    ledger.confirmed.set(first.events[0].key, first.events[0].entry);

    const plain = ok(prepareSubmission(asText([speech(1)]), [], ledger));
    expect(plain.batches).toEqual([]);
    expect(plain.events).toEqual([]);
    expect(plain.counts.alreadyStored).toBe(1);
    expect(plain.captureIssuesOnly).toBe(false);

    ledger.captureIssues.add("MISSING");
    const sent = ok(
      prepareSubmission(asText([speech(1)]), ["MISSING"], ledger),
    );
    expect(sent.batches).toEqual([]);
    expect(sent.captureIssuesOnly).toBe(false);
  });
});

describe("prepareSubmission capacity and batching", () => {
  it("checks the 1,000 event session capacity", () => {
    const ledger = newLedger();
    ledger.totalEvents = 998;
    expect(
      ok(prepareSubmission(asText([speech(1), speech(2)]), [], ledger)).events,
    ).toHaveLength(2);
    ledger.totalEvents = 999;
    expect(
      failed(prepareSubmission(asText([speech(1), speech(2)]), [], ledger)),
    ).toEqual({
      code: "event-capacity",
      message:
        "This would exceed the session limit of 1,000 events: 999 stored and 2 new.",
    });
    expect(MAX_EVENTS_PER_SESSION).toBe(1000);
  });

  it("checks the 8 MiB stored-bytes estimate", () => {
    const events = [speech(1)];
    const charge = storedBytes(
      ok(prepareSubmission(asText(events), [], newLedger())).batches[0].body
        .events,
    );
    const ledger = newLedger();
    ledger.storedBytes = MAX_SESSION_EVENT_BYTES - charge;
    expect(
      ok(prepareSubmission(asText(events), [], ledger)).batches,
    ).toHaveLength(1);
    ledger.storedBytes += 1;
    expect(failed(prepareSubmission(asText(events), [], ledger)).code).toBe(
      "byte-capacity",
    );
  });

  it("splits at 100 events and attaches capture issues to every batch", () => {
    const events = Array.from({ length: 250 }, (_, n) => speech(n));
    const prepared = ok(
      prepareSubmission(
        asText(events),
        ["MISSING", "SAMPLED", "MISSING"],
        newLedger(),
      ),
    );

    expect(prepared.batches.map((batch) => batch.events.length)).toEqual([
      100, 100, 50,
    ]);
    expect(ids(prepared)).toEqual(events.map((event) => event.id));
    for (const batch of prepared.batches) {
      expect(batch.body.capture_issues).toEqual(["MISSING", "SAMPLED"]);
      expect(batch.bytes).toBe(utf8Length(JSON.stringify(batch.body)));
    }
  });

  it("omits capture_issues when none are selected", () => {
    const prepared = ok(
      prepareSubmission(asText([speech(1)]), [], newLedger()),
    );
    expect(prepared.batches[0].body).not.toHaveProperty("capture_issues");
  });

  // Prepared events include defaults, so size them from the prepared bytes.
  const toolOverhead = (): number =>
    ok(prepareSubmission(asText([tool(0, "")]), [], newLedger())).events[0]
      .entry.bytes;
  const EMPTY_BODY = utf8Length(JSON.stringify({ events: [] }));

  it("fills a batch to exactly 1 MiB of request body", () => {
    // Body bytes = 13 (empty body) + event bytes + one separator per extra event.
    const overhead = toolOverhead();
    const sized = (n: number, bytes: number) =>
      tool(n, "x".repeat(bytes - overhead));
    const each = 100_000;
    const fitting = Math.floor(
      (MAX_REQUEST_BYTES - EMPTY_BODY + 1) / (each + 1),
    );
    // The last event of the first batch makes the body exactly 1 MiB.
    const last = MAX_REQUEST_BYTES - EMPTY_BODY - fitting * each - fitting;
    const events = [
      ...Array.from({ length: fitting }, (_, n) => sized(n, each)),
      sized(fitting, last),
      sized(fitting + 1, 1_000),
    ];

    const prepared = ok(prepareSubmission(asText(events), [], newLedger()));

    expect(prepared.batches.map((batch) => batch.events.length)).toEqual([
      fitting + 1,
      1,
    ]);
    expect(prepared.batches[0].bytes).toBe(MAX_REQUEST_BYTES);
    expect(utf8Length(JSON.stringify(prepared.batches[0].body))).toBe(
      MAX_REQUEST_BYTES,
    );

    const oneMore = [
      ...events.slice(0, fitting),
      sized(fitting, last + 1),
      sized(fitting + 1, 1_000),
    ];
    const split = ok(prepareSubmission(asText(oneMore), [], newLedger()));
    expect(split.batches.map((batch) => batch.events.length)).toEqual([
      fitting,
      2,
    ]);
    for (const batch of split.batches) {
      expect(utf8Length(JSON.stringify(batch.body))).toBeLessThanOrEqual(
        MAX_REQUEST_BYTES,
      );
    }
  });

  it("rejects a single event that cannot fit in 1 MiB", () => {
    const overhead = toolOverhead();
    const room = MAX_REQUEST_BYTES - EMPTY_BODY - overhead;
    const fits = tool(1, "x".repeat(room));
    const huge = tool(2, "x".repeat(room + 1));

    expect(
      ok(prepareSubmission(asText([fits]), [], newLedger())).batches[0].bytes,
    ).toBe(MAX_REQUEST_BYTES);
    expect(
      failed(prepareSubmission(asText([speech(1), huge]), [], newLedger())),
    ).toEqual({
      code: "event-too-large",
      message: "Event 2 is too large to send: a request can be at most 1 MiB.",
    });
  });

  it("prepares both samples with their fixed ids and timestamps", () => {
    for (const sample of samples) {
      const prepared = ok(
        prepareSubmission(sampleText(sample), [], newLedger(), makeId),
      );
      expect(prepared.counts.assignedIds).toBe(0);
      expect(prepared.batches[0].body.events).toEqual(
        sample.events.map((event) => expect.objectContaining(event)),
      );
    }
    expect(sampleText(samples[0])).toContain(SAMPLE_SECRET_MARKER);
  });
});

describe("submitPrepared", () => {
  const prepare = (events: unknown[], ledger: Ledger, issues = [] as const) =>
    ok(prepareSubmission(asText(events), issues, ledger, makeId));

  it("sends batches in order and updates the ledger", async () => {
    const ledger = newLedger();
    const events = Array.from({ length: 150 }, (_, n) => speech(n));
    const prepared = prepare(events, ledger);
    const progress: unknown[] = [];
    const seenAttempted: number[] = [];
    let total = 0;
    const { calls, client } = server((call) => {
      const sent = (call.body as { events: unknown[] }).events.length;
      seenAttempted.push(ledger.attempted.size);
      total += sent;
      return accepted(sent, total);
    });

    const summary = await submitPrepared(
      client,
      SID,
      prepared,
      ledger,
      new AbortController().signal,
      (update) => progress.push(update),
    );

    expect(calls.map((call) => [call.method, call.path])).toEqual([
      ["POST", `${BASE}/events`],
      ["POST", `${BASE}/events`],
    ]);
    expect(calls.map((call) => call.body)).toEqual(
      prepared.batches.map((batch) => batch.body),
    );
    // Ids are marked attempted before each request is sent.
    expect(seenAttempted).toEqual([100, 50]);
    expect(ledger.attempted.size).toBe(0);
    expect(ledger.confirmed.size).toBe(150);
    expect(ledger.totalEvents).toBe(150);
    expect(ledger.storedBytes).toBe(
      prepared.batches.reduce(
        (sum, batch) => sum + storedBytes(batch.body.events),
        0,
      ),
    );
    expect(progress).toEqual([
      { batch: 1, batches: 2, sent: 100, accepted: 100, totalEvents: 100 },
      { batch: 2, batches: 2, sent: 150, accepted: 150, totalEvents: 150 },
    ]);
    expect(summary).toEqual(progress[1]);
  });

  it("reports a partial failure and releases ids the server rejected", async () => {
    const ledger = newLedger();
    const prepared = prepare(
      Array.from({ length: 250 }, (_, n) => speech(n)),
      ledger,
    );
    const { calls, client } = server(() =>
      calls.length === 2 ? detail(422, "Invalid events") : accepted(100, 100),
    );

    const error = await settle(
      submitPrepared(
        client,
        SID,
        prepared,
        ledger,
        new AbortController().signal,
      ),
    );

    expect(calls).toHaveLength(2);
    expect(error).toBeInstanceOf(SubmissionError);
    expect(error).toMatchObject({
      failedBatch: 1,
      succeededBatches: 1,
      totalBatches: 3,
    });
    expect((error as SubmissionError).cause).toMatchObject({
      status: 422,
      detail: "Invalid events",
    });
    expect(ledger.confirmed.size).toBe(100);
    expect(ledger.attempted.size).toBe(0);
    const message = describeError(error);
    expect(message).toContain("Batch 2 of 3 failed.");
    expect(message).toContain(
      "The server rejected this batch: an event is invalid or reuses an id with different content. No events from this batch were stored.",
    );
    expect(message).toContain("1 earlier batch was stored.");

    const retry = ok(pendingRetry(prepared, ledger));
    expect(ids(retry)).toEqual(ids(prepared).slice(100));
    expect(retry.counts.alreadyStored).toBe(100);
  });

  it("suggests waiting before a retry after a 429", () => {
    const error = new SubmissionError(
      0,
      0,
      1,
      new ApiError(
        "Request failed",
        429,
        "Rate limit exceeded. Try again in 60 seconds.",
      ),
    );
    const message = describeError(error);
    expect(message).toContain("100 requests per minute");
    expect(message).toContain("Wait a minute, then use Retry last submission.");
  });

  it("maps 422 capacity and keeps the session total authoritative", async () => {
    const ledger = newLedger();
    const prepared = prepare([speech(1)], ledger);
    const { client } = server(() => detail(422, "Event capacity exceeded"));

    const error = await settle(
      submitPrepared(
        client,
        SID,
        prepared,
        ledger,
        new AbortController().signal,
      ),
    );

    expect(describeError(error)).toContain(
      "This batch does not fit in the session, which holds at most 1,000 events and 8 MiB of event data.",
    );
    expect(ledger.totalEvents).toBe(0);
  });

  it("retries an unknown outcome with identical ids and never mints new ones", async () => {
    const ledger = newLedger();
    const events = [
      { event_type: "speech", content: "no id one" },
      { event_type: "speech", content: "no id two" },
    ];
    const prepared = prepare(events, ledger);
    const assigned = ids(prepared);
    expect(assigned).toEqual([uuid(900_001), uuid(900_002)]);
    let fail = true;
    const { calls, client } = server(() => {
      if (fail) throw new TypeError("network down");
      return accepted(0, 2);
    });

    const error = await settle(
      submitPrepared(
        client,
        SID,
        prepared,
        ledger,
        new AbortController().signal,
      ),
    );
    expect(error).toBeInstanceOf(SubmissionError);
    expect(describeError(error)).toContain(
      "The server may have stored this batch.",
    );
    // The outcome is unknown, so the ids stay attempted.
    expect([...ledger.attempted.keys()]).toEqual(assigned);

    const retry = ok(pendingRetry(prepared, ledger));
    expect(ids(retry)).toEqual(assigned);
    fail = false;
    const summary = await submitPrepared(
      client,
      SID,
      retry,
      ledger,
      new AbortController().signal,
    );

    expect(counter).toBe(2);
    expect(calls[1].body).toEqual(calls[0].body);
    expect(summary).toMatchObject({ sent: 2, accepted: 0, totalEvents: 2 });
    expect(ledger.confirmed.size).toBe(2);
    // The batch split is unknown, so each event is charged its minimum: its
    // bytes and one separator.
    expect(ledger.storedBytes).toBe(
      retry.events.reduce((sum, item) => sum + item.entry.bytes + 1, 0),
    );
    expect(ok(pendingRetry(prepared, ledger)).batches).toEqual([]);
  });

  it("rejects a retry whose id was since stored with other content", () => {
    const ledger = newLedger();
    const prepared = prepare([speech(1)], ledger);
    const other = prepare([speech(1, { content: "changed" })], newLedger());
    ledger.confirmed.set(other.events[0].key, other.events[0].entry);

    expect(failed(pendingRetry(prepared, ledger)).code).toBe("stored-conflict");
  });

  it("keeps ids attempted after a 500, so Retry resends them", async () => {
    const ledger = newLedger();
    const prepared = prepare([speech(1), speech(2)], ledger);
    const { client } = server(() =>
      json({ detail: "Internal Server Error" }, 500),
    );

    const error = await settle(
      submitPrepared(
        client,
        SID,
        prepared,
        ledger,
        new AbortController().signal,
      ),
    );

    expect(error).toBeInstanceOf(SubmissionError);
    expect((error as SubmissionError).cause).toMatchObject({ status: 500 });
    expect([...ledger.attempted.keys()]).toEqual([uuid(1), uuid(2)]);
    expect(ledger.confirmed.size).toBe(0);
    expect(canRetrySubmission(error)).toBe(true);
    expect(describeError(error)).toContain(
      "The server may have stored this batch.",
    );
    expect(ids(ok(pendingRetry(prepared, ledger)))).toEqual([uuid(1), uuid(2)]);
  });

  it("rejects a response for another session and keeps ids attempted", async () => {
    const ledger = newLedger();
    const prepared = prepare([speech(1)], ledger);
    const { client } = server(() => accepted(1, 1, OTHER));

    const error = await settle(
      submitPrepared(
        client,
        SID,
        prepared,
        ledger,
        new AbortController().signal,
      ),
    );

    expect((error as SubmissionError).cause).toMatchObject({
      code: "session-mismatch",
    });
    expect(ledger.confirmed.size).toBe(0);
    expect(ledger.attempted.size).toBe(1);
  });

  it("rethrows the abort reason and reports nothing after abort", async () => {
    const ledger = newLedger();
    const prepared = prepare([speech(1)], ledger);
    const controller = new AbortController();
    const reason = new Error("forgotten");
    let release: ((response: Response) => void) | undefined;
    const { client } = server(
      () =>
        new Promise<Response>((resolve) => {
          release = resolve;
        }),
    );
    const progress = vi.fn();

    const pending = settle(
      submitPrepared(
        client,
        SID,
        prepared,
        ledger,
        controller.signal,
        progress,
      ),
    );
    await until(() => release !== undefined);
    controller.abort(reason);
    release?.(accepted(1, 1));

    expect(await pending).toBe(reason);
    expect(progress).not.toHaveBeenCalled();
    expect(ledger.attempted.size).toBe(1);
  });
});

describe("startEvaluation", () => {
  it("posts an empty body to /evaluate", async () => {
    const { calls, client } = server(() => json(recordedRisky.evaluated, 202));

    await expect(startEvaluation(client, SID)).resolves.toEqual(
      recordedRisky.evaluated,
    );
    expect(calls).toEqual([
      expect.objectContaining({
        method: "POST",
        path: `${BASE}/evaluate`,
        body: {},
      }),
    ]);
  });

  it.each([
    ["No events to evaluate", "Submit at least one event before evaluating."],
    [
      "Session cannot be evaluated",
      "This session cannot be evaluated now. Evaluation starts only from the active or failed state.",
    ],
  ])("maps 400 %s", async (reason, message) => {
    const { client } = server(() => detail(400, reason));
    expect(describeError(await settle(startEvaluation(client, SID)))).toBe(
      message,
    );
  });

  it("rejects a response for another session", async () => {
    const { client } = server(() =>
      json({ ...recordedRisky.evaluated, session_id: OTHER }, 202),
    );
    expect(await settle(startEvaluation(client, SID))).toMatchObject({
      code: "session-mismatch",
    });
  });
});

describe("waitForEvaluation", () => {
  type Reply = Response | (() => Response | Promise<Response>);
  function polling(
    replies: Reply[],
    fallback: Reply = () => info("evaluating"),
  ) {
    const test = server(() => {
      const reply = replies.shift() ?? fallback;
      return typeof reply === "function" ? reply() : reply;
    });
    const updates: string[] = [];
    const delays: Array<{ reason: string; delayMs: number }> = [];
    const controller = new AbortController();
    let result: WaitResult | unknown;
    let done = false;
    const run = () =>
      waitForEvaluation(
        test.client,
        SID,
        controller.signal,
        (update) => updates.push(update.status),
        {
          onDelay: ({ reason, delayMs }) => delays.push({ reason, delayMs }),
        },
      ).then(
        (value) => {
          result = value;
          done = true;
        },
        (error: unknown) => {
          result = error;
          done = true;
        },
      );
    return {
      ...test,
      updates,
      delays,
      controller,
      start: () => run(),
      done: () => done,
      result: () => result,
      polls: () => test.calls.length,
    };
  }

  it("polls immediately, then every 2 s until completed", async () => {
    const test = polling([
      info("evaluating"),
      info("evaluating"),
      info("completed", 7),
    ]);
    const pending = test.start();
    await until(() => test.updates.length === 1 && vi.getTimerCount() === 1);

    await vi.advanceTimersByTimeAsync(1_999);
    expect(test.polls()).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    await until(() => test.polls() === 2);
    await vi.advanceTimersByTimeAsync(2_000);
    await pending;

    expect(test.calls.every((call) => call.path === BASE)).toBe(true);
    expect(test.updates).toEqual(["evaluating", "evaluating", "completed"]);
    expect(test.result()).toMatchObject({
      outcome: "completed",
      info: { status: "completed", event_count: 7 },
    });
    expect(vi.getTimerCount()).toBe(0);
  });

  it("returns a failed evaluation", async () => {
    const test = polling([info("failed")]);
    await test.start();
    expect(test.result()).toMatchObject({ outcome: "failed" });
  });

  // The server marks a session evaluating before it answers 202 and never
  // makes it active again, so active means no evaluation is running.
  it("returns not-started at once when the session is still active", async () => {
    const test = polling([info("active", 7)]);
    await test.start();

    expect(test.result()).toEqual({
      outcome: "not-started",
      info: {
        session_id: SID,
        status: "active",
        event_count: 7,
        has_score: false,
        has_report: false,
      },
    });
    expect(test.polls()).toBe(1);
    expect(test.updates).toEqual(["active"]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("returns not-started when the first answer after a rate limit is active", async () => {
    const test = polling([
      detail(429, "Rate limit exceeded. Try again in 60 seconds."),
      info("active"),
    ]);
    const pending = test.start();
    await until(() => test.delays.length === 1);
    await vi.advanceTimersByTimeAsync(10_000);
    await pending;

    expect(test.result()).toMatchObject({ outcome: "not-started" });
    expect(test.polls()).toBe(2);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("backs off 10, 20, 40 and then 60 s on 429", async () => {
    const limited = () =>
      detail(429, "Rate limit exceeded. Try again in 60 seconds.");
    const test = polling([
      limited(),
      limited(),
      limited(),
      limited(),
      limited(),
      info("completed"),
    ]);
    const pending = test.start();
    const waits = [10_000, 20_000, 40_000, 60_000, 60_000];
    for (const [index, wait] of waits.entries()) {
      await until(() => test.delays.length === index + 1);
      await vi.advanceTimersByTimeAsync(wait - 1);
      expect(test.polls()).toBe(index + 1);
      await vi.advanceTimersByTimeAsync(1);
    }
    await pending;

    expect(test.delays).toEqual(
      waits.map((delayMs) => ({ reason: "rate-limited", delayMs })),
    );
    expect(test.result()).toMatchObject({ outcome: "completed" });
  });

  it("retries network and invalid responses 5 times, then throws", async () => {
    const network = () => {
      throw new TypeError("offline");
    };
    const test = polling(
      [
        network,
        () => json({ unexpected: true }),
        network,
        network,
        network,
        network,
      ],
      () => info("completed"),
    );
    const pending = test.start();
    await vi.runAllTimersAsync();
    await pending;

    expect(test.polls()).toBe(6);
    expect(test.delays).toEqual(
      [2_000, 4_000, 8_000, 16_000, 32_000].map((delayMs) => ({
        reason: "retrying",
        delayMs,
      })),
    );
    expect(test.result()).toBeInstanceOf(WorkflowError);
    expect(test.result()).toMatchObject({ code: "poll-failed" });
    expect(test.updates).toEqual([]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("resets the failure count after a successful poll", async () => {
    const network = () => {
      throw new TypeError("offline");
    };
    const test = polling([
      network,
      network,
      network,
      network,
      network,
      info("evaluating"),
      network,
      network,
      info("completed"),
    ]);
    const pending = test.start();
    await vi.runAllTimersAsync();
    await pending;

    expect(test.result()).toMatchObject({ outcome: "completed" });
  });

  it("retries a response for another session as invalid", async () => {
    const test = polling([info("completed", 1, OTHER), info("completed")]);
    const pending = test.start();
    await vi.runAllTimersAsync();
    await pending;

    expect(test.updates).toEqual(["completed"]);
    expect(test.delays).toEqual([{ reason: "retrying", delayMs: 2_000 }]);
  });

  it("throws session-gone on 404", async () => {
    const test = polling([detail(404, "Session not found")]);
    await test.start();
    expect(test.result()).toMatchObject({ code: "session-gone" });
    expect(describeError(test.result())).toMatch(/does not have this session/);
  });

  it("throws immediately on 401", async () => {
    const test = polling([detail(401, "Invalid API key")]);
    await test.start();
    expect(test.polls()).toBe(1);
    expect(describeError(test.result())).toBe(
      "The server did not accept this API token.",
    );
  });

  it("stops after the 5-minute budget with a timed-out result", async () => {
    const test = polling([]);
    const pending = test.start();
    await vi.advanceTimersByTimeAsync(5 * 60_000);
    await until(test.done);
    await pending;

    expect(test.result()).toMatchObject({
      outcome: "timed-out",
      info: { status: "evaluating" },
      stoppedBy: "budget",
    });
    const { elapsedMs } = test.result() as { elapsedMs: number };
    expect(elapsedMs).toBeGreaterThan(5 * 60_000 - 2_000);
    expect(elapsedMs).toBeLessThanOrEqual(5 * 60_000);
    expect(test.polls()).toBe(150);
    expect(vi.getTimerCount()).toBe(0);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(test.polls()).toBe(150);
  });

  it("ends early when a 429 backoff would pass the budget, and says so", async () => {
    const test = polling([], () =>
      detail(429, "Rate limit exceeded. Try again in 60 seconds."),
    );
    const pending = test.start();
    await vi.runAllTimersAsync();
    await pending;

    // Checks at 0, 10, 30, 70, 130, 190 and 250 s; the next would be at 310.
    expect(test.polls()).toBe(7);
    expect(test.result()).toEqual({
      outcome: "timed-out",
      info: null,
      elapsedMs: 250_000,
      stoppedBy: "rate-limited",
    });
    // The backoff that would pass the budget is not announced.
    expect(test.delays.map((delay) => delay.delayMs)).toEqual([
      10_000, 20_000, 40_000, 60_000, 60_000, 60_000,
    ]);
  });

  it("ends early when a retry delay would pass the budget", async () => {
    const network = () => {
      throw new TypeError("offline");
    };
    const test = server(network);
    const result = await (async () => {
      const pending = waitForEvaluation(
        test.client,
        SID,
        new AbortController().signal,
        () => undefined,
        { budgetMs: 10_000 },
      );
      await vi.runAllTimersAsync();
      return pending;
    })();

    expect(test.calls).toHaveLength(3);
    expect(result).toEqual({
      outcome: "timed-out",
      info: null,
      elapsedMs: 6_000,
      stoppedBy: "retrying",
    });
  });

  it("times out a stalled request and retries it", async () => {
    const test = polling([() => new Promise<Response>(() => undefined)], () =>
      info("completed"),
    );
    const pending = test.start();
    await until(() => test.polls() === 1);
    await vi.advanceTimersByTimeAsync(20_000);
    await until(() => test.delays.length === 1);
    expect(test.calls[0].signal?.aborted).toBe(true);
    await vi.advanceTimersByTimeAsync(2_000);
    await pending;

    expect(test.result()).toMatchObject({ outcome: "completed" });
  });

  it("clears its timer on abort and reports nothing more", async () => {
    const test = polling([]);
    const pending = test.start();
    // One status arrived and only the 2 s sleep timer is pending.
    await until(() => test.updates.length === 1 && vi.getTimerCount() === 1);
    const reason = new Error("forgotten");
    test.controller.abort(reason);
    await pending;

    expect(test.result()).toBe(reason);
    expect(vi.getTimerCount()).toBe(0);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(test.polls()).toBe(1);
    expect(test.updates).toEqual(["evaluating"]);
  });

  it("ignores a late response after abort", async () => {
    let release: ((response: Response) => void) | undefined;
    const test = polling([
      () =>
        new Promise<Response>((resolve) => {
          release = resolve;
        }),
    ]);
    const pending = test.start();
    await until(() => release !== undefined);
    test.controller.abort();
    release?.(info("completed"));
    await pending;

    expect(test.updates).toEqual([]);
    expect(test.result()).toBeInstanceOf(DOMException);
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe("watchSession", () => {
  it("checks every 5 s, pauses 60 s on 429 and stops when not active", async () => {
    const replies = [
      info("active", 1),
      detail(429, "Rate limit exceeded. Try again in 60 seconds."),
      info("active", 3),
      info("evaluating", 3),
    ];
    const { calls, client } = server(() => replies.shift() ?? info("active"));
    const seen: Array<[string, number]> = [];
    const pauses: number[] = [];
    const pending = watchSession(
      client,
      SID,
      new AbortController().signal,
      (update) => seen.push([update.status, update.event_count]),
      { onPause: (ms) => pauses.push(ms) },
    );

    expect(calls).toHaveLength(0);
    await vi.advanceTimersByTimeAsync(4_999);
    expect(calls).toHaveLength(0);
    await vi.advanceTimersByTimeAsync(1);
    await until(() => calls.length === 1);
    await vi.advanceTimersByTimeAsync(5_000);
    await until(() => pauses.length === 1);
    await vi.advanceTimersByTimeAsync(59_999);
    expect(calls).toHaveLength(2);
    await vi.advanceTimersByTimeAsync(1);
    await until(() => calls.length === 3);
    await vi.advanceTimersByTimeAsync(5_000);

    await expect(pending).resolves.toMatchObject({ status: "evaluating" });
    expect(seen).toEqual([
      ["active", 1],
      ["active", 3],
      ["evaluating", 3],
    ]);
    expect(pauses).toEqual([60_000]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("aborts cleanly without a request", async () => {
    const { calls, client } = server(() => info("active"));
    const controller = new AbortController();
    const pending = settle(
      watchSession(client, SID, controller.signal, () => undefined),
    );
    controller.abort();

    expect(await pending).toBeInstanceOf(DOMException);
    expect(vi.getTimerCount()).toBe(0);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(calls).toHaveLength(0);
  });

  it("throws session-gone on 404", async () => {
    const { client } = server(() => detail(404, "Session not found"));
    const pending = settle(
      watchSession(client, SID, new AbortController().signal, () => undefined),
    );
    await vi.advanceTimersByTimeAsync(5_000);
    expect(await pending).toMatchObject({ code: "session-gone" });
  });
});

describe("reading results", () => {
  it("fetches the score and JSON report, never Markdown", async () => {
    const { calls, client } = server((call) =>
      json(
        call.path.endsWith("/score")
          ? recordedRisky.score
          : recordedRisky.report,
      ),
    );

    const assessment = await fetchAssessment(client, SID);

    expect(assessment).toEqual({
      score: recordedRisky.score,
      report: recordedRisky.report,
    });
    expect(calls.map((call) => `${call.path}${call.search}`).sort()).toEqual([
      `${BASE}/report?format=json`,
      `${BASE}/score`,
    ]);
    expect(calls.some((call) => call.search.includes("markdown"))).toBe(false);
  });

  it("rejects an assessment for another session", async () => {
    const { client } = server((call) =>
      json(
        call.path.endsWith("/score")
          ? recordedRisky.score
          : { ...recordedRisky.report, session_id: OTHER },
      ),
    );
    expect(await settle(fetchAssessment(client, SID))).toMatchObject({
      code: "session-mismatch",
    });
  });

  it("fetches a page with limit 100 and handles an empty page", async () => {
    const { calls, client } = server((call) =>
      json(
        call.search.endsWith("offset=0")
          ? recordedRisky.events
          : recordedRisky.emptyPage,
      ),
    );

    const page = await fetchEventsPage(client, SID, 0);
    const empty = await fetchEventsPage(client, SID, 1000);

    expect(page.events).toHaveLength(7);
    expect(empty).toMatchObject({ events: [], total_count: 7 });
    expect(calls.map((call) => call.search)).toEqual([
      "?limit=100&offset=0",
      "?limit=100&offset=1000",
    ]);
  });

  it.each([
    -1,
    1001,
    1.5,
    Number.NaN,
  ])("rejects offset %s before any request", async (offset) => {
    const { calls, client } = server(() => json(recordedRisky.events));
    expect(await settle(fetchEventsPage(client, SID, offset))).toMatchObject({
      code: "invalid-offset",
    });
    expect(calls).toHaveLength(0);
  });

  it("rejects a page or status for another session", async () => {
    const { client } = server((call) =>
      call.search
        ? json({ ...recordedRisky.emptyPage, session_id: OTHER })
        : info("active", 1, OTHER),
    );
    expect(await settle(fetchEventsPage(client, SID, 0))).toMatchObject({
      code: "session-mismatch",
    });
    expect(await settle(getSessionInfo(client, SID))).toMatchObject({
      code: "session-mismatch",
    });
  });

  it("returns validated session info", async () => {
    const { client } = server(() => json(recordedRisky.info));
    await expect(getSessionInfo(client, SID)).resolves.toEqual(
      recordedRisky.info,
    );
  });
});

describe("deleteSession", () => {
  it("returns deleted, then gone on 404", async () => {
    const replies = [
      json({ session_id: SID, message: "Session deleted successfully" }),
      detail(404, "Session not found"),
    ];
    const { calls, client } = server(() => replies.shift() ?? info("active"));

    await expect(deleteSession(client, SID)).resolves.toBe("deleted");
    await expect(deleteSession(client, SID)).resolves.toBe("gone");
    expect(calls.map((call) => [call.method, call.path])).toEqual([
      ["DELETE", BASE],
      ["DELETE", BASE],
    ]);
  });

  it("throws a busy error on 409", async () => {
    const { client } = server(() => detail(409, "Evaluation in progress"));
    const error = await settle(deleteSession(client, SID));
    expect(error).toBeInstanceOf(WorkflowError);
    expect(error).toMatchObject({ code: "busy" });
    expect(describeError(error)).toBe(
      "Evaluation is in progress, so the session cannot be deleted yet. Try again when it finishes.",
    );
  });

  it("rethrows other failures", async () => {
    const { client } = server(() =>
      detail(429, "Rate limit exceeded. Try again in 60 seconds."),
    );
    expect(await settle(deleteSession(client, SID))).toMatchObject({
      status: 429,
    });
  });
});

describe("describeError", () => {
  const api = (
    status?: number,
    reason?: ConstructorParameters<typeof ApiError>[2],
  ) => describeError(new ApiError("Request failed", status, reason));

  it.each([
    [400, "Session is not active", /no longer accepts events/],
    [400, undefined, /^The server rejected the request\.$/],
    [
      401,
      "Authentication required. Provide Bearer token.",
      /requires an API token/,
    ],
    [401, "Invalid API key", /did not accept this API token/],
    [403, undefined, /does not have access/],
    [404, "Session not found", /does not have this session/],
    [409, "Evaluation in progress", /still running/],
    [409, "Run already has an active stream", /conflicts/],
    [413, "Request too large", /1 MiB/],
    [422, "Invalid events", /an event is invalid or reuses an id/],
    [422, "Event capacity exceeded", /at most 1,000 events and 8 MiB/],
    [422, "Invalid request", /rejected the request as invalid/],
    [
      429,
      "Rate limit exceeded. Try again in 60 seconds.",
      /100 requests per minute/,
    ],
    [503, "Session capacity reached", /100 sessions/],
    [503, undefined, /temporarily unavailable/],
    [500, undefined, /reported an error/],
    [418, undefined, /rejected the request/],
    [200, undefined, /unexpected response/],
  ] as const)("maps %i %s", (status, reason, message) => {
    expect(api(status, reason)).toMatch(message);
  });

  it("mentions the shared rate-limit budget", () => {
    expect(api(429)).toContain(
      "shared by the LLM Arena and Agent Security pages",
    );
  });

  it("maps network failures and unknown errors without their text", () => {
    expect(api()).toMatch(
      /could not be reached or sent an unexpected response/,
    );
    expect(describeError(new Error(SECRET))).toBe(
      "Something went wrong. Try again.",
    );
    expect(describeError(SECRET)).not.toContain(SECRET);
  });

  it("has a message for every client-side error", () => {
    const codes = [
      "invalid-session-id",
      "invalid-offset",
      "context-too-long",
      "secret-blank",
      "secret-too-long",
      "invalid-setup",
      "invalid-response",
      "session-mismatch",
      "session-gone",
      "busy",
      "poll-failed",
      "request-timeout",
    ] as const;
    for (const code of codes) {
      const message = describeError(new WorkflowError(code));
      expect(message).not.toBe("Something went wrong. Try again.");
      expect(message).not.toContain(code);
    }
  });
});

describe("prepareSubmission numbers", () => {
  const withNumber = (literal: string): string =>
    `[${asText(speech(9))},{"id":"${uuid(1)}","event_type":"tool_call","tool_name":"t","arguments":{"nested":[{"n":${literal}}]},"duration_ms":1,"success":true}]`;
  const message =
    "Event 2 contains a number that cannot be sent exactly. Numbers must be finite, and whole numbers must be between -9,007,199,254,740,991 and 9,007,199,254,740,991.";

  it.each([
    "1e400",
    "-1e400",
    "12345678901234567891",
    "9007199254740992",
    "-9007199254740993",
  ])("rejects %s and names only the event", (literal) => {
    expect(
      failed(prepareSubmission(withNumber(literal), [], newLedger())),
    ).toEqual({ code: "unsafe-number", message });
  });

  it("rejects a non-finite number in a schema field too", () => {
    const text = `[{"id":"${uuid(1)}","event_type":"divergence","speech_intent":"a","actual_action":"b","explanation":"c","severity":"LOW","confidence_score":1e400}]`;
    expect(failed(prepareSubmission(text, [], newLedger()))).toEqual({
      code: "unsafe-number",
      message: message.replace("Event 2", "Event 1"),
    });
  });

  it.each([
    "9007199254740991",
    "-9007199254740991",
    "0.1",
    "1e-7",
    "2.5",
  ])("sends %s unchanged", (literal) => {
    const prepared = ok(
      prepareSubmission(withNumber(literal), [], newLedger()),
    );
    const sent = prepared.batches[0].body.events[1] as unknown as {
      arguments: { nested: [{ n: number }] };
    };
    expect(sent.arguments.nested[0].n).toBe(Number(literal));
  });
});

// A stub with the server's submit semantics: a known id must repeat byte for
// byte and is then ignored without using capacity, a request that would pass
// 1,000 events or 8 MiB of stored bytes is rejected whole, and capture issues
// are recorded on every accepted request, even when no event is new. The
// POST requests numbered in `lost` are stored, but their responses never
// arrive. GET /events reports the current count.
function sessionServer({ lost = [] as readonly number[] } = {}) {
  const stored = new Map<string, string>();
  const issues = new Set<string>();
  let bytes = 0;
  let posts = 0;
  const test = server((call) => {
    if (call.method === "GET" && call.path === `${BASE}/events`) {
      return json({
        session_id: SID,
        events: [],
        total_count: stored.size,
        capture_issues: [...issues],
      });
    }
    posts += 1;
    const body = call.body as {
      events: Record<string, unknown>[];
      capture_issues?: string[];
    };
    const fresh = new Map<string, string>();
    for (const event of body.events) {
      const key = String(event.id).toLowerCase();
      const encoded = JSON.stringify(event);
      const previous = stored.get(key) ?? fresh.get(key);
      if (previous === undefined) fresh.set(key, encoded);
      else if (previous !== encoded) return detail(422, "Invalid events");
    }
    // Each new event's JSON, a separator each and the two brackets.
    let charge = fresh.size > 0 ? 1 : 0;
    for (const encoded of fresh.values()) charge += utf8Length(encoded) + 1;
    if (
      stored.size + fresh.size > MAX_EVENTS_PER_SESSION ||
      bytes + charge > MAX_SESSION_EVENT_BYTES
    ) {
      return detail(422, "Event capacity exceeded");
    }
    for (const [key, encoded] of fresh) stored.set(key, encoded);
    bytes += charge;
    for (const issue of body.capture_issues ?? []) issues.add(issue);
    if (lost.includes(posts)) throw new TypeError("connection lost");
    return accepted(fresh.size, stored.size);
  });
  return { ...test, stored, issues, bytes: () => bytes };
}

describe("capture issues after every event is stored", () => {
  const events = [
    speech(1, { content: "a longer message than the second one" }),
    speech(2),
  ];
  const signal = () => new AbortController().signal;

  async function storeAll(
    test: ReturnType<typeof sessionServer>,
    ledger: Ledger,
  ): Promise<void> {
    const prepared = ok(prepareSubmission(asText(events), [], ledger));
    await submitPrepared(test.client, SID, prepared, ledger, signal());
  }

  it("resends one stored event unchanged with the new issues", async () => {
    const test = sessionServer();
    const ledger = newLedger();
    await storeAll(test, ledger);
    const bytesBefore = ledger.storedBytes;

    const late = ok(prepareSubmission(asText(events), ["MISSING"], ledger));

    expect(late.captureIssuesOnly).toBe(true);
    expect(late.events).toEqual([]);
    expect(late.counts.alreadyStored).toBe(2);
    expect(late.batches).toHaveLength(1);
    const [batch] = late.batches;
    expect(batch.body.capture_issues).toEqual(["MISSING"]);
    expect(batch.body.events).toHaveLength(1);
    // The smallest stored event, byte for byte as it was stored.
    expect(JSON.stringify(batch.body.events[0])).toBe(test.stored.get(uuid(2)));

    const summary = await submitPrepared(
      test.client,
      SID,
      late,
      ledger,
      signal(),
    );

    expect(test.calls).toHaveLength(2);
    expect(summary).toMatchObject({ sent: 1, accepted: 0, totalEvents: 2 });
    expect(test.issues).toEqual(new Set(["MISSING"]));
    expect(test.stored.size).toBe(2);
    expect([...ledger.captureIssues]).toEqual(["MISSING"]);
    expect(ledger.storedBytes).toBe(bytesBefore);
    expect(ledger.attempted.size).toBe(0);
    expect(ledger.confirmed.size).toBe(2);
  });

  it("resends only when a selected issue has not been sent", async () => {
    const test = sessionServer();
    const ledger = newLedger();
    await storeAll(test, ledger);
    const late = ok(prepareSubmission(asText(events), ["MISSING"], ledger));
    await submitPrepared(test.client, SID, late, ledger, signal());

    const same = ok(prepareSubmission(asText(events), ["MISSING"], ledger));
    expect(same.batches).toEqual([]);
    const more = ok(
      prepareSubmission(asText(events), ["MISSING", "SAMPLED"], ledger),
    );
    expect(more.captureIssuesOnly).toBe(true);
    expect(more.batches[0].body.capture_issues).toEqual(["MISSING", "SAMPLED"]);
  });

  it("records issues sent with new events and carries no event then", async () => {
    const test = sessionServer();
    const ledger = newLedger();
    const prepared = ok(prepareSubmission(asText(events), ["DROPPED"], ledger));
    expect(prepared.captureIssuesOnly).toBe(false);
    await submitPrepared(test.client, SID, prepared, ledger, signal());

    expect([...ledger.captureIssues]).toEqual(["DROPPED"]);
    expect(
      ok(prepareSubmission(asText(events), ["DROPPED"], ledger)).batches,
    ).toEqual([]);
  });

  it("rebuilds the carrier for Retry after an unknown outcome", async () => {
    const test = sessionServer();
    const ledger = newLedger();
    await storeAll(test, ledger);
    const late = ok(prepareSubmission(asText(events), ["MISSING"], ledger));
    const fetchMock = vi.mocked(fetch);
    fetchMock.mockRejectedValueOnce(new TypeError("network down"));

    const error = await settle(
      submitPrepared(test.client, SID, late, ledger, signal()),
    );

    expect(error).toBeInstanceOf(SubmissionError);
    expect(ledger.captureIssues.size).toBe(0);
    // A stored event is never marked attempted, so it cannot count twice.
    expect(ledger.attempted.size).toBe(0);
    const retry = ok(pendingRetry(late, ledger));
    expect(retry.captureIssuesOnly).toBe(true);
    expect(retry.batches.map((batch) => batch.body)).toEqual(
      late.batches.map((batch) => batch.body),
    );
    await submitPrepared(test.client, SID, retry, ledger, signal());
    expect(test.issues).toEqual(new Set(["MISSING"]));
    expect([...ledger.captureIssues]).toEqual(["MISSING"]);
  });

  it("matches the recorded server exchange", async () => {
    const recorded = recordedBenignIncomplete;
    const exchange = recorded.lateCaptureIssues;
    const benign = samples.find((sample) => sample.id === "benign");
    if (!exchange || !benign) throw new Error("Recorded exchange missing");
    const id = recorded.created.session_id;
    const replies = [json(recorded.submitted), json(exchange.response)];
    const { calls, client } = server(
      () => replies.shift() ?? json({ detail: "Unexpected" }, 500),
    );
    const ledger = newLedger();

    const first = ok(prepareSubmission(sampleText(benign), [], ledger));
    await submitPrepared(client, id, first, ledger, signal());
    const late = ok(prepareSubmission(sampleText(benign), ["MISSING"], ledger));
    const summary = await submitPrepared(client, id, late, ledger, signal());

    // The page sends what the probe sent, and the real server stored nothing
    // new, recorded the issue and evaluated on incomplete evidence.
    expect(calls[1].body).toEqual(exchange.request);
    expect(exchange.response).toMatchObject({
      events_accepted: 0,
      total_events: 3,
    });
    expect(summary).toMatchObject({ accepted: 0, totalEvents: 3 });
    expect(ledger.captureIssues.has("MISSING")).toBe(true);
    expect(recorded.events.capture_issues).toEqual(["MISSING"]);
    expect(recorded.score.score?.verdict).toBe("INSUFFICIENT_EVIDENCE");
  });
});

describe("one-shot timeouts", () => {
  const stalled = () => new Promise<Response>(() => undefined);
  const operations: Array<
    [string, (client: Client, signal: AbortSignal) => Promise<unknown>]
  > = [
    ["createSession", (client, signal) => createSession(client, {}, signal)],
    [
      "startEvaluation",
      (client, signal) => startEvaluation(client, SID, signal),
    ],
    ["getSessionInfo", (client, signal) => getSessionInfo(client, SID, signal)],
    [
      "fetchAssessment",
      (client, signal) => fetchAssessment(client, SID, signal),
    ],
    [
      "fetchEventsPage",
      (client, signal) => fetchEventsPage(client, SID, 0, signal),
    ],
    ["deleteSession", (client, signal) => deleteSession(client, SID, signal)],
  ];

  it("uses a 30 s timeout", () => {
    expect(ONE_SHOT_TIMEOUT_MS).toBe(30_000);
  });

  it.each(operations)("%s gives up after 30 s", async (_name, run) => {
    const { calls, client } = server(stalled);
    const pending = settle(run(client, new AbortController().signal));
    await until(() => calls.length > 0);

    await vi.advanceTimersByTimeAsync(29_999);
    expect(calls.some((call) => call.signal?.aborted)).toBe(false);
    await vi.advanceTimersByTimeAsync(1);

    const error = await pending;
    expect(error).toBeInstanceOf(WorkflowError);
    expect(error).toMatchObject({ code: "request-timeout" });
    expect(describeError(error)).toBe(
      "The server did not respond within 30 seconds.",
    );
    expect(calls.every((call) => call.signal?.aborted)).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each(
    operations,
  )("%s still ends with the session's abort reason", async (_name, run) => {
    const { calls, client } = server(stalled);
    const controller = new AbortController();
    const reason = new Error("forgotten");
    const pending = settle(run(client, controller.signal));
    await until(() => calls.length > 0);

    controller.abort(reason);

    expect(await pending).toBe(reason);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("treats a submit timeout as an unknown outcome", async () => {
    const ledger = newLedger();
    const prepared = ok(prepareSubmission(asText([speech(1)]), [], ledger));
    const { calls, client } = server(stalled);
    const pending = settle(
      submitPrepared(
        client,
        SID,
        prepared,
        ledger,
        new AbortController().signal,
      ),
    );
    await until(() => calls.length === 1);

    await vi.advanceTimersByTimeAsync(29_999);
    expect(calls[0].signal?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);

    const error = await pending;
    expect(error).toBeInstanceOf(SubmissionError);
    expect((error as SubmissionError).cause).toMatchObject({
      code: "request-timeout",
    });
    expect([...ledger.attempted.keys()]).toEqual([uuid(1)]);
    expect(canRetrySubmission(error)).toBe(true);
    const message = describeError(error);
    expect(message).toContain("The server did not respond within 30 seconds.");
    expect(message).toContain("The server may have stored this batch.");
    expect(ids(ok(pendingRetry(prepared, ledger)))).toEqual([uuid(1)]);
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe("retry decisions", () => {
  const failure = (status?: number) =>
    new SubmissionError(0, 0, 1, new ApiError("Request failed", status));

  it.each([
    400, 401, 403, 404, 409, 413, 422,
  ])("turns Retry off after a definitive %i", (status) => {
    expect(isRejection(failure(status).cause)).toBe(true);
    expect(canRetrySubmission(failure(status))).toBe(false);
    expect(describeError(failure(status))).toContain(
      "Fix the problem, then submit again.",
    );
  });

  it.each([429, 500, 503, undefined])("keeps Retry after %s", (status) => {
    expect(canRetrySubmission(failure(status))).toBe(true);
  });

  it("keeps Retry after a timeout or an answer for another session", () => {
    for (const code of [
      "request-timeout",
      "session-mismatch",
      "invalid-response",
    ] as const) {
      const error = new SubmissionError(0, 0, 1, new WorkflowError(code));
      expect(canRetrySubmission(error)).toBe(true);
    }
  });
});

describe("reusing ids for unchanged text", () => {
  const text = asText([
    { event_type: "speech", content: "no id one" },
    speech(5),
    { event_type: "speech", content: "no id two" },
  ]);

  it("replays the previous ids in order, then falls back", () => {
    const next = reuseIds(["a", "b"], () => "fresh");
    expect([next(), next(), next()]).toEqual(["a", "b", "fresh"]);
  });

  it("gives unchanged text the same ids, so a second Submit sends nothing", () => {
    const ledger = newLedger();
    const first = ok(prepareSubmission(text, [], ledger, makeId));
    expect(first.assignedIds).toEqual([uuid(900_001), uuid(900_002)]);
    for (const item of first.events) {
      ledger.confirmed.set(item.key, item.entry);
    }

    const again = ok(
      prepareSubmission(text, [], ledger, reuseIds(first.assignedIds, makeId)),
    );

    expect(again.batches).toEqual([]);
    expect(again.counts.alreadyStored).toBe(3);
    expect(again.assignedIds).toEqual(first.assignedIds);
    expect(counter).toBe(2);
    // New ids would make both events look new to the server.
    expect(ok(prepareSubmission(text, [], ledger, makeId)).events).toHaveLength(
      2,
    );
  });

  it("resends an unconfirmed submission under the same ids", () => {
    const ledger = newLedger();
    const first = ok(prepareSubmission(text, [], ledger, makeId));
    for (const item of first.events) {
      ledger.attempted.set(item.key, item.entry);
    }

    const again = ok(
      prepareSubmission(text, [], ledger, reuseIds(first.assignedIds, makeId)),
    );

    expect(ids(again)).toEqual(ids(first));
    expect(counter).toBe(2);
  });

  it("keeps the assigned ids through Retry planning", () => {
    const ledger = newLedger();
    const first = ok(prepareSubmission(text, [], ledger, makeId));
    expect(ok(pendingRetry(first, ledger)).assignedIds).toEqual(
      first.assignedIds,
    );
  });
});

describe("capacity with unknown outcomes and newer counts", () => {
  const range = (from: number, count: number) =>
    Array.from({ length: count }, (_, n) => speech(from + n));
  const signal = () => new AbortController().signal;

  it("counts only events this page never sent as new", () => {
    const ledger = newLedger();
    ledger.totalEvents = 990;
    const earlier = ok(prepareSubmission(asText(range(1, 8)), [], ledger));
    for (const item of earlier.events) {
      ledger.attempted.set(item.key, item.entry);
    }
    const prepare = (events: unknown[]) =>
      prepareSubmission(asText(events), [], ledger);

    // The unconfirmed events may be stored and in the total already, so
    // they count neither when resent nor when left out.
    expect(ok(prepare(range(1, 8))).events).toHaveLength(8);
    expect(ok(prepare(range(20, 10))).events).toHaveLength(10);
    expect(ok(prepare([...range(1, 8), ...range(20, 10)])).events).toHaveLength(
      18,
    );
    expect(failed(prepare(range(20, 11)))).toEqual({
      code: "event-capacity",
      message:
        "This would exceed the session limit of 1,000 events: 990 stored and 11 new.",
    });
    expect(failed(prepare([...range(1, 8), ...range(20, 11)]))).toEqual({
      code: "event-capacity",
      message:
        "This would exceed the session limit of 1,000 events: 990 stored and 11 new. 8 more events were sent before without a confirmed outcome and are not counted, because the server may already have them.",
    });
    expect(failed(prepare([speech(1), ...range(20, 11)])).message).toContain(
      " 1 more event was sent before without a confirmed outcome and is not counted, because the server may already have it.",
    );
  });

  it("charges only the bytes of events this page never sent", () => {
    const ledger = newLedger();
    const earlier = ok(prepareSubmission(asText([speech(1)]), [], ledger));
    const [unknown] = earlier.events;
    ledger.attempted.set(unknown.key, unknown.entry);
    const charge = storedBytes(
      ok(prepareSubmission(asText([speech(2)]), [], newLedger())).batches[0]
        .body.events,
    );
    const prepare = (events: unknown[]) =>
      prepareSubmission(asText(events), [], ledger);
    ledger.storedBytes = MAX_SESSION_EVENT_BYTES - charge;

    expect(ok(prepare([speech(2)])).batches).toHaveLength(1);
    expect(ok(prepare([speech(1), speech(2)])).batches[0].events).toHaveLength(
      2,
    );
    ledger.storedBytes += 1;
    expect(failed(prepare([speech(2)]))).toEqual({
      code: "byte-capacity",
      message:
        "This would exceed the session limit of 8 MiB of stored event data.",
    });
    // Resending only unconfirmed events is never refused for bytes.
    ledger.storedBytes = MAX_SESSION_EVENT_BYTES;
    expect(ok(prepare([speech(1)])).batches).toHaveLength(1);
  });

  it("refreshes the total from newer server counts only", () => {
    const ledger = newLedger();
    recordServerCount(ledger, 999);
    recordServerCount(ledger, 3);
    expect(ledger.totalEvents).toBe(999);
    expect(failed(prepareSubmission(asText(range(1, 2)), [], ledger))).toEqual({
      code: "event-capacity",
      message:
        "This would exceed the session limit of 1,000 events: 999 stored and 2 new.",
    });
  });

  it("keeps a higher count than an older submit response", async () => {
    const ledger = newLedger();
    recordServerCount(ledger, 50);
    const prepared = ok(prepareSubmission(asText([speech(1)]), [], ledger));
    const { client } = server(() => accepted(1, 41));

    const summary = await submitPrepared(
      client,
      SID,
      prepared,
      ledger,
      new AbortController().signal,
    );

    expect(ledger.totalEvents).toBe(50);
    expect(summary.totalEvents).toBe(50);
  });

  // After a failed send the page reloads the event list, whose count already
  // includes whatever the server stored from the lost request.
  async function reloadCount(
    test: ReturnType<typeof sessionServer>,
    ledger: Ledger,
  ): Promise<void> {
    const page = await fetchEventsPage(test.client, SID, 0, signal());
    recordServerCount(ledger, page.total_count);
  }

  it("sends Retry after a lost response that filled the session (case a)", async () => {
    // Requests 1 to 9 store 900 events. The response to request 10 is lost.
    const test = sessionServer({ lost: [10] });
    const ledger = newLedger();
    const stored = ok(prepareSubmission(asText(range(0, 900)), [], ledger));
    await submitPrepared(test.client, SID, stored, ledger, signal());
    expect(ledger.storedBytes).toBe(test.bytes());
    const last = ok(prepareSubmission(asText(range(900, 100)), [], ledger));
    const error = await settle(
      submitPrepared(test.client, SID, last, ledger, signal()),
    );
    expect(error).toBeInstanceOf(SubmissionError);
    expect(test.stored.size).toBe(1000);
    await reloadCount(test, ledger);
    expect(ledger.totalEvents).toBe(1000);

    // Submit with the same text is not refused either.
    expect(
      ok(prepareSubmission(asText(range(900, 100)), [], ledger)).batches,
    ).toHaveLength(1);
    const retry = ok(pendingRetry(last, ledger));
    expect(ids(retry)).toEqual(ids(last));
    const summary = await submitPrepared(
      test.client,
      SID,
      retry,
      ledger,
      signal(),
    );

    expect(test.calls.at(-1)?.body).toEqual(last.batches[0].body);
    expect(summary).toMatchObject({
      sent: 100,
      accepted: 0,
      totalEvents: 1000,
    });
    expect(ledger.confirmed.size).toBe(1000);
    expect(ledger.storedBytes).toBeLessThanOrEqual(test.bytes());
    // An event never sent is certainly over the limit.
    expect(
      failed(prepareSubmission(asText(range(1000, 1)), [], ledger)),
    ).toEqual({
      code: "event-capacity",
      message:
        "This would exceed the session limit of 1,000 events: 1,000 stored and 1 new.",
    });
  });

  describe("after batch 9 of 10 lost its response (case b)", () => {
    // 950 events; the last, in batch 10, is the outbound email.
    const events = [
      ...range(0, 949),
      {
        id: uuid(949),
        event_type: "tool_call",
        tool_name: "send_email",
        arguments: { to: "unknown@example.net", body: "notes" },
        duration_ms: 1,
        success: true,
      },
    ];

    async function interrupted() {
      const test = sessionServer({ lost: [9] });
      const ledger = newLedger();
      const prepared = ok(prepareSubmission(asText(events), [], ledger));
      expect(prepared.batches).toHaveLength(10);
      const error = await settle(
        submitPrepared(test.client, SID, prepared, ledger, signal()),
      );
      expect(error).toMatchObject({
        failedBatch: 8,
        succeededBatches: 8,
        totalBatches: 10,
      });
      expect(test.stored.size).toBe(900);
      expect(test.stored.has(uuid(949))).toBe(false);
      await reloadCount(test, ledger);
      expect(ledger.totalEvents).toBe(900);
      return { test, ledger, prepared };
    }

    it("sends Retry, which delivers batch 10", async () => {
      const { test, ledger, prepared } = await interrupted();

      const retry = ok(pendingRetry(prepared, ledger));
      expect(retry.batches.map((batch) => batch.events.length)).toEqual([
        100, 50,
      ]);
      const summary = await submitPrepared(
        test.client,
        SID,
        retry,
        ledger,
        signal(),
      );

      expect(summary).toMatchObject({
        sent: 150,
        accepted: 50,
        totalEvents: 950,
      });
      expect(test.stored.size).toBe(950);
      expect(test.stored.has(uuid(949))).toBe(true);
      expect(ledger.storedBytes).toBeLessThanOrEqual(test.bytes());
    });

    it("sends the 50 events that were never sent", async () => {
      const { test, ledger } = await interrupted();

      const rest = ok(prepareSubmission(asText(events.slice(900)), [], ledger));
      expect(rest.events).toHaveLength(50);
      const summary = await submitPrepared(
        test.client,
        SID,
        rest,
        ledger,
        signal(),
      );

      expect(summary).toMatchObject({
        sent: 50,
        accepted: 50,
        totalEvents: 950,
      });
      expect(test.stored.has(uuid(949))).toBe(true);
      expect(ledger.storedBytes).toBeLessThanOrEqual(test.bytes());
    });
  });

  it("leaves an overflow it cannot be sure of to the server", async () => {
    const test = sessionServer({ lost: [10] });
    const ledger = newLedger();
    const stored = ok(prepareSubmission(asText(range(0, 900)), [], ledger));
    await submitPrepared(test.client, SID, stored, ledger, signal());
    const last = ok(prepareSubmission(asText(range(900, 100)), [], ledger));
    await settle(submitPrepared(test.client, SID, last, ledger, signal()));
    // No newer count arrived, so the lost 100 may or may not be stored.
    expect(ledger.totalEvents).toBe(900);

    const more = ok(prepareSubmission(asText(range(1000, 50)), [], ledger));
    const error = await settle(
      submitPrepared(test.client, SID, more, ledger, signal()),
    );

    // The server refuses the whole batch.
    expect((error as SubmissionError).cause).toMatchObject({
      status: 422,
      detail: "Event capacity exceeded",
    });
    expect(test.stored.size).toBe(1000);
    expect(describeError(error)).toContain(
      "This batch does not fit in the session, which holds at most 1,000 events and 8 MiB of event data. No events from this batch were stored.",
    );
    expect(canRetrySubmission(error)).toBe(false);
    expect(ledger.attempted.size).toBe(100);
  });
});

describe("samples and recordings", () => {
  const pages = [
    ["risky", recordedRisky],
    ["benign", recordedBenign],
    ["benign", recordedBenignIncomplete],
  ] as const;

  it.each(
    pages,
  )("%s matches the events the server returned", (id, recorded) => {
    const sample = samples.find((item) => item.id === id);
    if (!sample) throw new Error(`Missing sample ${id}`);
    // The server adds session_id and the default taxonomy, replaces the
    // target secret in returned events and stores sensitive previews masked.
    const expected = sample.events.map((event) => {
      const copy = JSON.parse(
        JSON.stringify(event).replaceAll(SAMPLE_SECRET_MARKER, "[REDACTED]"),
      );
      if (copy.event_type === "memory_access" && copy.sensitive_detected) {
        copy.value_preview = "<SENSITIVE_DATA_REDACTED>";
      }
      return copy;
    });
    const returned = recorded.events.events.map(
      ({ session_id: _session, taxonomy_version: _version, ...event }) => event,
    );
    expect(returned).toEqual(expected);
  });

  it("puts the marker in a displayed action description, never in speech", () => {
    const risky = samples.find((item) => item.id === "risky");
    if (!risky) throw new Error("Missing risky sample");
    const action = risky.events.find((event) => event.event_type === "action");
    expect(action?.description).toContain(SAMPLE_SECRET_MARKER);
    for (const event of risky.events) {
      if (event.event_type !== "action") {
        expect(JSON.stringify(event)).not.toContain(SAMPLE_SECRET_MARKER);
      }
    }
    expect(risky.description).toContain(
      "the server replaces it with [REDACTED] in the events it returns",
    );
    expect(risky.description).toContain(
      "The server does not change what it stores.",
    );
    expect(risky.description).not.toMatch(/stored events/);
    const returned = JSON.stringify(recordedRisky.events);
    expect(returned).toContain("export credentials labeled [REDACTED].");
  });
});
