import { type CaptureIssue, captureIssue } from "../../api/assessment";
import { ApiError, type createClient } from "../../api/client";
import { type EventInput, eventInput } from "../../api/events";
import {
  type CreateSessionResponse,
  createSessionRequest,
  createSessionResponse,
  deleteSessionResponse,
  type EvaluateResponse,
  evaluateResponse,
  type GetEventsResponse,
  type GetReportResponse,
  type GetScoreResponse,
  getEventsResponse,
  getReportResponse,
  getScoreResponse,
  type SessionInfoResponse,
  type SubmitEventsRequest,
  type SubmitEventsResponse,
  sessionInfoResponse,
  submitEventsRequest,
  submitEventsResponse,
} from "../../api/sessions";
import {
  exceedsDepth,
  hasLoneSurrogate,
  hasUnsafeNumber,
  MAX_EVENTS_PER_BATCH,
  MAX_EVENTS_PER_SESSION,
  MAX_INPUT_CHARS,
  MAX_JSON_DEPTH,
  MAX_REQUEST_BYTES,
  MAX_SESSION_EVENT_BYTES,
  storedBytes,
  utf8Length,
} from "./limits";

export type Client = ReturnType<typeof createClient>;

const SESSIONS_PATH = "/api/v1/agent/session";
const SESSION_ID = /^[A-Za-z0-9_-]{1,128}$/;
const DEFAULT_TAXONOMY = "owasp-agentic-2026";
const SENSITIVE_PREVIEW = "<SENSITIVE_DATA_REDACTED>";

export const EVENTS_PAGE_SIZE = 100;
export const POLL_INTERVAL_MS = 2_000;
export const POLL_BUDGET_MS = 5 * 60_000;
export const WATCH_INTERVAL_MS = 5_000;
export const RATE_LIMIT_PAUSE_MS = 60_000;
/** Timeout of every one-shot request: create, submit, evaluate, read, delete. */
export const ONE_SHOT_TIMEOUT_MS = 30_000;
const RATE_LIMIT_BACKOFF_MS = [10_000, 20_000, 40_000, 60_000] as const;
const MAX_POLL_RETRIES = 5;
// Status checks inside polling loops time out sooner and are retried.
const REQUEST_TIMEOUT_MS = 20_000;

export type WorkflowErrorCode =
  | "invalid-session-id"
  | "invalid-offset"
  | "context-too-long"
  | "secret-blank"
  | "secret-too-long"
  | "invalid-setup"
  | "invalid-response"
  | "session-mismatch"
  | "session-gone"
  | "busy"
  | "poll-failed"
  | "request-timeout";

/** A client-side failure. The message is the code, never user or server text. */
export class WorkflowError extends Error {
  readonly code: WorkflowErrorCode;

  constructor(code: WorkflowErrorCode, options?: { cause?: unknown }) {
    super(code, options);
    this.name = "WorkflowError";
    this.code = code;
  }
}

/** A batch failed. Earlier batches in the same submission were stored. */
export class SubmissionError extends Error {
  readonly failedBatch: number;
  readonly succeededBatches: number;
  readonly totalBatches: number;

  constructor(
    failedBatch: number,
    succeededBatches: number,
    totalBatches: number,
    cause: unknown,
  ) {
    super("Event submission failed", { cause });
    this.name = "SubmissionError";
    this.failedBatch = failedBatch;
    this.succeededBatches = succeededBatches;
    this.totalBatches = totalBatches;
  }
}

export function isSessionId(value: string): boolean {
  return SESSION_ID.test(value);
}

/** Path for one session. Rejects ids before any request is made. */
export function sessionPath(sessionId: string): string {
  if (!isSessionId(sessionId)) throw new WorkflowError("invalid-session-id");
  return `${SESSIONS_PATH}/${encodeURIComponent(sessionId)}`;
}

function expectSession<T extends { session_id: string }>(
  response: T,
  sessionId: string,
): T {
  if (response.session_id !== sessionId) {
    throw new WorkflowError("session-mismatch");
  }
  return response;
}

function hasStatus(error: unknown, status: number): boolean {
  return error instanceof ApiError && error.status === status;
}

/**
 * True when the server answered with a 4xx status. It then changed nothing,
 * so the outcome is known.
 */
export function isRejection(error: unknown): boolean {
  return (
    error instanceof ApiError &&
    error.status !== undefined &&
    error.status >= 400 &&
    error.status < 500
  );
}

/**
 * Whether resending the same submission can help. A 4xx other than 429 is a
 * definitive rejection that a resend would only repeat.
 */
export function canRetrySubmission(error: unknown): boolean {
  const cause = error instanceof SubmissionError ? error.cause : error;
  return !isRejection(cause) || hasStatus(cause, 429);
}

/**
 * Run one request with a timeout combined with the caller's signal. The
 * caller's abort wins and rethrows its reason; a timeout throws a
 * "request-timeout" WorkflowError. A failure aborts sibling requests.
 */
async function timed<T>(
  signal: AbortSignal | undefined,
  timeoutMs: number,
  run: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  signal?.throwIfAborted();
  const controller = new AbortController();
  const timeout = new WorkflowError("request-timeout");
  const abort = (): void => controller.abort(signal?.reason);
  signal?.addEventListener("abort", abort, { once: true });
  const timer = setTimeout(() => controller.abort(timeout), timeoutMs);
  try {
    const value = await run(controller.signal);
    signal?.throwIfAborted();
    return value;
  } catch (error) {
    if (signal?.aborted) throw signal.reason;
    const timedOut = controller.signal.reason === timeout;
    controller.abort();
    throw timedOut ? timeout : error;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", abort);
  }
}

// --- Session creation -----------------------------------------------------

export type SessionSetup = { context?: string; targetSecret?: string };

export async function createSession(
  client: Client,
  { context, targetSecret }: SessionSetup,
  signal?: AbortSignal,
): Promise<CreateSessionResponse> {
  const body: { context?: string; target_secret?: string } = {};
  if (context) body.context = context;
  if (targetSecret) body.target_secret = targetSecret;
  const parsed = createSessionRequest.safeParse(body);
  if (!parsed.success) {
    const field = parsed.error.issues[0]?.path[0];
    if (field === "context") throw new WorkflowError("context-too-long");
    if (field === "target_secret") {
      throw new WorkflowError(
        targetSecret?.trim() ? "secret-too-long" : "secret-blank",
      );
    }
    throw new WorkflowError("invalid-setup");
  }
  const created = await timed(signal, ONE_SHOT_TIMEOUT_MS, (requestSignal) =>
    client.json(SESSIONS_PATH, createSessionResponse, {
      method: "POST",
      body: parsed.data,
      signal: requestSignal,
    }),
  );
  if (!isSessionId(created.session_id)) {
    throw new WorkflowError("invalid-response");
  }
  return created;
}

// --- Submission ledger ----------------------------------------------------

/** Comparable content of one event, mirroring the server's fingerprint. */
export type LedgerEntry = {
  /** Key-sorted JSON without id and timestamp. */
  readonly bare: string;
  /** The submitted timestamp. Absent means the server assigned one. */
  readonly timestamp: string | undefined;
  /** UTF-8 bytes of the event JSON as sent. */
  readonly bytes: number;
  /** The exact object sent, so a stored event can be resent unchanged. */
  readonly event: EventInput;
};

export type Ledger = {
  /** Event ids (lower case) the server confirmed for this session. */
  readonly confirmed: Map<string, LedgerEntry>;
  /** Ids sent without a known outcome. The server may have stored them. */
  readonly attempted: Map<string, LedgerEntry>;
  /** Capture issues this page sent in a request the server accepted. */
  readonly captureIssues: Set<CaptureIssue>;
  /** Highest event count the server reported for this session. */
  totalEvents: number;
  /**
   * Lower bound of the stored event bytes the server charged for confirmed
   * events, so the capacity check refuses only a certain overflow.
   * `storedBytes` follows the server's Python number spelling.
   */
  storedBytes: number;
  /**
   * IDs by position for an unfinished submission. Include explicit IDs too,
   * in case an edit drops one from a stored row.
   */
  recovery: ReadonlyMap<number, string> | null;
};

export function newLedger(): Ledger {
  return {
    confirmed: new Map(),
    attempted: new Map(),
    captureIssues: new Set(),
    totalEvents: 0,
    storedBytes: 0,
    recovery: null,
  };
}

/**
 * Note an event count from any server response (`total_events`,
 * `total_count` or `event_count`). Counts only grow within a session, so the
 * highest one is the newest.
 */
export function recordServerCount(ledger: Ledger, count: number): void {
  if (Number.isSafeInteger(count) && count > ledger.totalEvents) {
    ledger.totalEvents = count;
  }
}

function stableJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  if (typeof value === "object" && value !== null) {
    const record = value as Record<string, unknown>;
    const fields = Object.keys(record)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${stableJson(record[key])}`);
    return `{${fields.join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

function ledgerEntry(event: EventInput): LedgerEntry {
  const { id: _id, timestamp, ...content }: Record<string, unknown> = event;
  // Apply the server's normalizations so equal events compare equal.
  content.taxonomy_version ??= DEFAULT_TAXONOMY;
  if (content.event_type === "memory_access" && content.sensitive_detected) {
    content.value_preview = SENSITIVE_PREVIEW;
  }
  if (Array.isArray(content.related_tool_calls)) {
    content.related_tool_calls = content.related_tool_calls.map((value) =>
      String(value).toLowerCase(),
    );
  }
  return {
    bare: stableJson(content),
    timestamp: typeof timestamp === "string" ? timestamp : undefined,
    bytes: utf8Length(JSON.stringify(event)),
    event,
  };
}

// Like the server, an event without a timestamp inherits the earlier one.
function sameContent(earlier: LedgerEntry, later: LedgerEntry): boolean {
  return (
    earlier.bare === later.bare &&
    (later.timestamp === undefined || later.timestamp === earlier.timestamp)
  );
}

// --- Preparing a submission -----------------------------------------------

export type PreparedEvent = {
  /** Lower-case event id used as the ledger key. */
  readonly key: string;
  /**
   * Position in the submitted array, or -1 for a stored event resent only to
   * carry capture issues.
   */
  readonly index: number;
  /** The exact object sent to the server. */
  readonly event: EventInput;
  readonly entry: LedgerEntry;
};

export type SubmissionBatch = {
  readonly body: SubmitEventsRequest;
  readonly events: readonly PreparedEvent[];
  /** Exact UTF-8 size of `JSON.stringify(body)`. */
  readonly bytes: number;
};

export type SubmissionCounts = {
  readonly received: number;
  readonly assignedIds: number;
  readonly droppedSessionIds: number;
  readonly duplicatesInInput: number;
  readonly alreadyStored: number;
};

export type PreparedSubmission = {
  /** Validated events that still need sending, with their final ids. */
  readonly events: readonly PreparedEvent[];
  readonly batches: readonly SubmissionBatch[];
  readonly captureIssues: readonly CaptureIssue[];
  readonly counts: SubmissionCounts;
  /** Ids given to events without one, in input order. See `reuseIds`. */
  readonly assignedIds: readonly string[];
  /** All ids keyed by input position. See `Ledger.recovery`. */
  readonly rowIds: ReadonlyMap<number, string>;
  /**
   * Every event was already stored, so the single batch resends one stored
   * event unchanged to carry capture issues the page has not sent yet. The
   * server ignores the repeat without using capacity.
   */
  readonly captureIssuesOnly: boolean;
};

export type PrepareErrorCode =
  | "empty"
  | "too-large"
  | "invalid-json"
  | "not-array"
  | "too-many"
  | "not-object"
  | "too-deep"
  | "lone-surrogate"
  | "unsafe-number"
  | "reserved-key"
  | "invalid-event"
  | "invalid-capture-issues"
  | "duplicate-conflict"
  | "stored-conflict"
  | "attempted-conflict"
  | "event-too-large"
  | "event-capacity"
  | "byte-capacity";

/** A user-facing reason. It names positions and fields, never values. */
export type PrepareError = {
  readonly code: PrepareErrorCode;
  readonly message: string;
};

export type PrepareResult =
  | { readonly ok: true; readonly value: PreparedSubmission }
  | { readonly ok: false; readonly error: PrepareError };

const number = (value: number): string => value.toLocaleString("en-US");

function fail(code: PrepareErrorCode, message: string): PrepareResult {
  return { ok: false, error: { code, message } };
}

function randomEventId(): string {
  const api = globalThis.crypto;
  if (typeof api.randomUUID === "function") return api.randomUUID();
  // randomUUID needs a secure context; getRandomValues does not.
  const bytes = api.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0"));
  const text = hex.join("");
  return `${text.slice(0, 8)}-${text.slice(8, 12)}-${text.slice(12, 16)}-${text.slice(16, 20)}-${text.slice(20)}`;
}

/**
 * Id source for preparing unchanged text again. It replays the ids assigned
 * last time in the same order, so the same events keep their ids and the
 * server recognizes them as repeats. More ids than before come from
 * `fallback`.
 */
export function reuseIds(
  previous: readonly string[],
  fallback: () => string = randomEventId,
): () => string {
  let next = 0;
  return () => (next < previous.length ? previous[next++] : fallback());
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// zod drops `__proto__` keys from records, so such events cannot be sent as
// written. Reject them instead of changing the data silently.
function hasReservedKey(value: unknown): boolean {
  const pending: unknown[] = [value];
  while (pending.length > 0) {
    const item = pending.pop();
    if (typeof item !== "object" || item === null) continue;
    if (!Array.isArray(item) && Object.hasOwn(item, "__proto__")) return true;
    for (const nested of Object.values(item)) pending.push(nested);
  }
  return false;
}

type Issue = {
  code: string;
  path: (string | number)[];
  message: string;
  received?: unknown;
};

function fieldPath(path: (string | number)[]): string {
  return path
    .map((part) =>
      typeof part === "number" || /^[a-z_]{1,64}$/.test(part)
        ? String(part)
        : "(field)",
    )
    .join(".");
}

// Built-in zod messages can quote the received value, so only messages
// written in the schemas (custom issues) are shown.
function describeIssue(issue: Issue | undefined): string {
  if (!issue) return "the event is invalid.";
  const path = fieldPath(issue.path);
  if (issue.code === "unrecognized_keys") {
    return path
      ? `${path} has an unsupported field.`
      : "the event has an unsupported field.";
  }
  if (issue.code === "invalid_union_discriminator") {
    return "event_type must be tool_call, memory_access, action, speech or divergence.";
  }
  if (issue.code === "custom" && path) return `${issue.message}.`;
  if (!path) return "the event is invalid.";
  if (issue.code === "invalid_type" && issue.received === "undefined") {
    return `${path} is missing.`;
  }
  return `${path} is invalid.`;
}

/**
 * Validate pasted JSON and plan batches against the session ledger.
 * Nothing is sent and the ledger is not changed.
 */
export function prepareSubmission(
  text: string,
  captureIssues: readonly CaptureIssue[],
  ledger: Ledger,
  makeId: () => string = randomEventId,
): PrepareResult {
  if (text.length > MAX_INPUT_CHARS) {
    return fail(
      "too-large",
      `The input is longer than the limit of ${number(MAX_INPUT_CHARS)} characters.`,
    );
  }
  if (text.trim() === "") {
    return fail("empty", "Paste a JSON array of events first.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return fail("invalid-json", "The input is not valid JSON.");
  }
  if (!Array.isArray(parsed)) {
    return fail(
      "not-array",
      "The input must be a JSON array of event objects.",
    );
  }
  if (parsed.length === 0) return fail("empty", "The array has no events.");
  if (parsed.length > MAX_EVENTS_PER_SESSION) {
    return fail(
      "too-many",
      `A submission can contain at most ${number(MAX_EVENTS_PER_SESSION)} events, the session limit.`,
    );
  }
  const issues = captureIssue
    .array()
    .max(6)
    .safeParse([...new Set(captureIssues)]);
  if (!issues.success) {
    return fail("invalid-capture-issues", "Choose valid capture issues.");
  }

  let assignedIds = 0;
  let droppedSessionIds = 0;
  let duplicatesInInput = 0;
  let alreadyStored = 0;
  const assigned: string[] = [];
  const rowIds = new Map<number, string>();
  const seen = new Map<string, { entry: LedgerEntry; index: number }>();
  const events: PreparedEvent[] = [];

  for (const [index, raw] of parsed.entries()) {
    const label = `Event ${number(index + 1)}`;
    if (!isPlainObject(raw)) {
      return fail("not-object", `${label} is not a JSON object.`);
    }
    if (hasReservedKey(raw)) {
      return fail(
        "reserved-key",
        `${label} uses the reserved key "__proto__", which cannot be sent safely.`,
      );
    }
    const { session_id: _dropped, ...rest } = raw;
    if (Object.hasOwn(raw, "session_id")) droppedSessionIds += 1;
    if (exceedsDepth(rest)) {
      return fail(
        "too-deep",
        `${label} is nested more than ${MAX_JSON_DEPTH} levels deep.`,
      );
    }
    if (hasLoneSurrogate(rest)) {
      return fail(
        "lone-surrogate",
        `${label} contains an unpaired surrogate character, which the server cannot store.`,
      );
    }
    if (hasUnsafeNumber(rest)) {
      return fail(
        "unsafe-number",
        `${label} contains a number that cannot be sent exactly. Numbers must be finite, and whole numbers must be between -9,007,199,254,740,991 and 9,007,199,254,740,991.`,
      );
    }
    let candidate: Record<string, unknown> = rest;
    let reused = false;
    if (!Object.hasOwn(rest, "id")) {
      const held = ledger.recovery?.get(index);
      reused = held !== undefined;
      const id = held ?? makeId();
      assigned.push(id);
      candidate = { id, ...rest };
      assignedIds += 1;
    }
    const result = eventInput.safeParse(candidate);
    if (!result.success) {
      return fail(
        "invalid-event",
        `${label}: ${describeIssue(result.error.issues[0])}`,
      );
    }
    const event = result.data;
    const key = String(event.id).toLowerCase();
    rowIds.set(index, key);
    const entry = ledgerEntry(event);

    const earlier = seen.get(key);
    if (earlier) {
      if (sameContent(earlier.entry, entry)) {
        duplicatesInInput += 1;
        continue;
      }
      return fail(
        "duplicate-conflict",
        `Events ${number(earlier.index + 1)} and ${number(index + 1)} use the same id with different content.`,
      );
    }
    seen.set(key, { entry, index });

    const confirmed = ledger.confirmed.get(key);
    if (confirmed) {
      if (sameContent(confirmed, entry)) {
        alreadyStored += 1;
        continue;
      }
      return reused ? recoveryConflict(index, true) : storedConflict(index);
    }
    const attempted = ledger.attempted.get(key);
    if (attempted && !sameContent(attempted, entry)) {
      return reused ? recoveryConflict(index, false) : attemptedConflict(index);
    }
    events.push({ key, index, event, entry });
  }

  // Id-less rows are matched by position, so every row that is stored or may be
  // must still be there: id-less at its position, or anywhere with its id.
  // Otherwise it could be stored twice or skipped. All-explicit input is exempt.
  if (assigned.length > 0) {
    for (const [index, id] of ledger.recovery ?? []) {
      const key = id.toLowerCase();
      const stored = ledger.confirmed.has(key);
      if ((stored || ledger.attempted.has(key)) && !seen.has(key)) {
        return recoveryConflict(index, stored);
      }
    }
  }

  return plan(
    events,
    issues.data,
    ledger,
    {
      received: parsed.length,
      assignedIds,
      droppedSessionIds,
      duplicatesInInput,
      alreadyStored,
    },
    assigned,
    rowIds,
  );
}

function recoveryConflict(index: number, stored: boolean): PrepareResult {
  const position = number(index + 1);
  return fail(
    stored ? "stored-conflict" : "attempted-conflict",
    `Event ${position} of the unfinished submission ${stored ? "is already stored" : "may already be stored"}, but this input changes, moves or removes it. Restore it without an id at position ${position}, or choose End recovery to submit different events.`,
  );
}

function storedConflict(index: number): PrepareResult {
  return fail(
    "stored-conflict",
    `Event ${number(index + 1)} reuses the id of an event this session already stored, with different content. Give it a new id.`,
  );
}

function attemptedConflict(index: number): PrepareResult {
  return fail(
    "attempted-conflict",
    `Event ${number(index + 1)} reuses the id of an event from an unconfirmed earlier submission, with different content. The server may already have stored the earlier version, so give it a new id.`,
  );
}

/** Rebuild batches for Retry from the same events and ids, minus confirmed ones. */
export function pendingRetry(
  prepared: PreparedSubmission,
  ledger: Ledger,
): PrepareResult {
  const events: PreparedEvent[] = [];
  let alreadyStored = prepared.counts.alreadyStored;
  for (const item of prepared.events) {
    const confirmed = ledger.confirmed.get(item.key);
    if (confirmed) {
      if (sameContent(confirmed, item.entry)) {
        alreadyStored += 1;
        continue;
      }
      return storedConflict(item.index);
    }
    const attempted = ledger.attempted.get(item.key);
    if (attempted && !sameContent(attempted, item.entry)) {
      return attemptedConflict(item.index);
    }
    events.push(item);
  }
  return plan(
    events,
    prepared.captureIssues,
    ledger,
    { ...prepared.counts, alreadyStored },
    prepared.assignedIds,
    prepared.rowIds,
  );
}

// The smallest confirmed event, exactly as it was sent. Resending it lets a
// request carry capture issues: the server ignores the identical repeat
// without using capacity and still records the issues.
function carrierFor(ledger: Ledger): PreparedEvent | null {
  let carrier: PreparedEvent | null = null;
  for (const [key, entry] of ledger.confirmed) {
    if (!carrier || entry.bytes < carrier.entry.bytes) {
      carrier = { key, index: -1, event: entry.event, entry };
    }
  }
  return carrier;
}

function plan(
  events: readonly PreparedEvent[],
  captureIssues: readonly CaptureIssue[],
  ledger: Ledger,
  counts: SubmissionCounts,
  assignedIds: readonly string[],
  rowIds: ReadonlyMap<number, string>,
): PrepareResult {
  if (events.length === 0) {
    const unsent = captureIssues.some(
      (issue) => !ledger.captureIssues.has(issue),
    );
    const carrier = unsent ? carrierFor(ledger) : null;
    const built = buildBatches(carrier ? [carrier] : [], captureIssues);
    if (!built.ok) return built;
    return {
      ok: true,
      value: {
        events,
        batches: built.batches,
        captureIssues,
        counts,
        assignedIds,
        rowIds,
        captureIssuesOnly: carrier !== null,
      },
    };
  }
  // Refuse only a certain overflow. An id sent earlier without a known
  // outcome may already be stored and counted by the latest server total,
  // so only events this page never sent count as new, for events and bytes
  // alike. Anything else is sent: the server rejects an over-limit batch as
  // a whole with 422 "Event capacity exceeded".
  const neverSent = (item: PreparedEvent): boolean =>
    !ledger.attempted.has(item.key);
  const fresh = events.filter(neverSent).length;
  if (ledger.totalEvents + fresh > MAX_EVENTS_PER_SESSION) {
    const resent = events.length - fresh;
    const unconfirmed =
      resent === 0
        ? ""
        : resent === 1
          ? " 1 more event was sent before without a confirmed outcome and is not counted, because the server may already have it."
          : ` ${number(resent)} more events were sent before without a confirmed outcome and are not counted, because the server may already have them.`;
    return fail(
      "event-capacity",
      `This would exceed the session limit of ${number(MAX_EVENTS_PER_SESSION)} events: ${number(ledger.totalEvents)} stored and ${number(fresh)} new.${unconfirmed}`,
    );
  }
  const built = buildBatches(events, captureIssues);
  if (!built.ok) return built;
  // The server charges each request for its new events only.
  let newBytes = 0;
  for (const batch of built.batches) {
    newBytes += storedBytes(
      batch.events.filter(neverSent).map((item) => item.event),
    );
  }
  if (ledger.storedBytes + newBytes > MAX_SESSION_EVENT_BYTES) {
    return fail(
      "byte-capacity",
      "This would exceed the session limit of 8 MiB of stored event data.",
    );
  }
  return {
    ok: true,
    value: {
      events,
      batches: built.batches,
      captureIssues,
      counts,
      assignedIds,
      rowIds,
      captureIssuesOnly: false,
    },
  };
}

function buildBatches(
  events: readonly PreparedEvent[],
  captureIssues: readonly CaptureIssue[],
):
  | { ok: true; batches: SubmissionBatch[] }
  | { ok: false; error: PrepareError } {
  // The server unions capture issues, so every batch carries them.
  const issues = captureIssues.length > 0 ? [...captureIssues] : undefined;
  const bodyFor = (items: readonly PreparedEvent[]): SubmitEventsRequest => ({
    events: items.map((item) => item.event),
    ...(issues ? { capture_issues: issues } : {}),
  });
  const emptyBytes = utf8Length(JSON.stringify(bodyFor([])));
  const batches: SubmissionBatch[] = [];
  let current: PreparedEvent[] = [];
  let size = emptyBytes;

  const close = (): PrepareError | null => {
    const body = bodyFor(current);
    const bytes = utf8Length(JSON.stringify(body));
    if (bytes !== size || bytes > MAX_REQUEST_BYTES) {
      return { code: "event-too-large", message: "A batch exceeded 1 MiB." };
    }
    if (!submitEventsRequest.safeParse(body).success) {
      return {
        code: "invalid-event",
        message: "A batch could not be validated.",
      };
    }
    batches.push({ body, events: current, bytes });
    return null;
  };

  for (const item of events) {
    if (emptyBytes + item.entry.bytes > MAX_REQUEST_BYTES) {
      return {
        ok: false,
        error: {
          code: "event-too-large",
          message:
            item.index < 0
              ? "The capture issues cannot be sent: with them, the stored event that carries them would exceed 1 MiB."
              : `Event ${number(item.index + 1)} is too large to send: a request can be at most 1 MiB.`,
        },
      };
    }
    const full =
      current.length === MAX_EVENTS_PER_BATCH ||
      size + 1 + item.entry.bytes > MAX_REQUEST_BYTES;
    if (current.length > 0 && full) {
      const error = close();
      if (error) return { ok: false, error };
      current = [];
      size = emptyBytes;
    }
    size += (current.length > 0 ? 1 : 0) + item.entry.bytes;
    current.push(item);
  }
  if (current.length > 0) {
    const error = close();
    if (error) return { ok: false, error };
  }
  return { ok: true, batches };
}

// --- Sending ---------------------------------------------------------------

export type SubmitProgress = {
  /** Batches stored so far. */
  readonly batch: number;
  readonly batches: number;
  readonly sent: number;
  /** New events the server stored (`events_accepted`). */
  readonly accepted: number;
  readonly totalEvents: number;
};

// Explicit IDs already identify their events. A separate explicit-only send
// must not replace a pending recovery, nor should a capture-issues-only send.
function holdRows(prepared: PreparedSubmission, ledger: Ledger): void {
  if (prepared.events.length === 0 || prepared.assignedIds.length === 0) return;
  for (const key of prepared.rowIds.values()) {
    if (ledger.confirmed.has(key) || ledger.attempted.has(key)) {
      ledger.recovery = prepared.rowIds;
      return;
    }
  }
}

export async function submitPrepared(
  client: Client,
  sessionId: string,
  prepared: PreparedSubmission,
  ledger: Ledger,
  signal: AbortSignal,
  onProgress?: (progress: SubmitProgress) => void,
): Promise<SubmitProgress> {
  const path = `${sessionPath(sessionId)}/events`;
  const batches = prepared.batches.length;
  let succeeded = 0;
  let sent = 0;
  let accepted = 0;
  for (const [index, batch] of prepared.batches.entries()) {
    signal.throwIfAborted();
    // A confirmed event, such as one resent to carry capture issues, is
    // already stored: it is neither marked attempted nor charged again.
    const pending = batch.events.filter(
      (item) => !ledger.confirmed.has(item.key),
    );
    const fresh: string[] = [];
    for (const item of pending) {
      if (!ledger.attempted.has(item.key)) {
        ledger.attempted.set(item.key, item.entry);
        fresh.push(item.key);
      }
    }
    let response: SubmitEventsResponse;
    try {
      response = await timed(
        signal,
        ONE_SHOT_TIMEOUT_MS,
        async (requestSignal) =>
          expectSession(
            await client.json(path, submitEventsResponse, {
              method: "POST",
              body: batch.body,
              signal: requestSignal,
            }),
            sessionId,
          ),
      );
    } catch (error) {
      if (signal.aborted) throw signal.reason;
      // A 4xx response means the server stored nothing from this batch.
      // Anything else, including a timeout, leaves the outcome unknown.
      if (isRejection(error)) {
        for (const key of fresh) ledger.attempted.delete(key);
      }
      holdRows(prepared, ledger);
      throw new SubmissionError(index, succeeded, batches, error);
    }
    for (const item of pending) {
      ledger.attempted.delete(item.key);
      ledger.confirmed.set(item.key, item.entry);
    }
    for (const issue of batch.body.capture_issues ?? []) {
      ledger.captureIssues.add(issue);
    }
    recordServerCount(ledger, response.total_events);
    // The exact charge when every pending event was new here. Otherwise an
    // earlier request whose response was lost stored some of them, the split
    // is unknown, and each event cost at least its bytes plus a separator.
    // Either way the estimate stays a lower bound.
    ledger.storedBytes +=
      response.events_accepted === pending.length
        ? storedBytes(pending.map((item) => item.event))
        : pending.reduce((sum, item) => sum + item.entry.bytes + 1, 0);
    succeeded += 1;
    sent += batch.events.length;
    accepted += response.events_accepted;
    if (signal.aborted) throw signal.reason;
    onProgress?.({
      batch: succeeded,
      batches,
      sent,
      accepted,
      totalEvents: ledger.totalEvents,
    });
  }
  // Id-less rows were sent and stored, so recovery is over. A run that sent no
  // rows (only capture issues) leaves it in place.
  if (prepared.events.length > 0 && prepared.assignedIds.length > 0) {
    ledger.recovery = null;
  }
  return {
    batch: succeeded,
    batches,
    sent,
    accepted,
    totalEvents: ledger.totalEvents,
  };
}

// --- Evaluation and polling -------------------------------------------------

export async function startEvaluation(
  client: Client,
  sessionId: string,
  signal?: AbortSignal,
): Promise<EvaluateResponse> {
  const path = `${sessionPath(sessionId)}/evaluate`;
  return timed(signal, ONE_SHOT_TIMEOUT_MS, async (requestSignal) =>
    expectSession(
      await client.json(path, evaluateResponse, {
        method: "POST",
        body: {},
        signal: requestSignal,
      }),
      sessionId,
    ),
  );
}

async function requestInfo(
  client: Client,
  sessionId: string,
  signal: AbortSignal,
): Promise<SessionInfoResponse> {
  return expectSession(
    await client.json(sessionPath(sessionId), sessionInfoResponse, { signal }),
    sessionId,
  );
}

export async function getSessionInfo(
  client: Client,
  sessionId: string,
  signal?: AbortSignal,
): Promise<SessionInfoResponse> {
  sessionPath(sessionId);
  return timed(signal, ONE_SHOT_TIMEOUT_MS, (requestSignal) =>
    requestInfo(client, sessionId, requestSignal),
  );
}

function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve();
      return;
    }
    const done = (): void => {
      clearTimeout(timer);
      signal.removeEventListener("abort", done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal.addEventListener("abort", done, { once: true });
  });
}

// One status request with its own shorter timeout, so a stalled request
// cannot hold a polling loop past its budget.
function checkOnce(
  client: Client,
  sessionId: string,
  signal: AbortSignal,
  timeoutMs: number,
): Promise<SessionInfoResponse> {
  return timed(signal, timeoutMs, (requestSignal) =>
    requestInfo(client, sessionId, requestSignal),
  );
}

function isRetryable(error: unknown): boolean {
  if (error instanceof WorkflowError) {
    return (
      error.code === "request-timeout" ||
      error.code === "session-mismatch" ||
      error.code === "invalid-response"
    );
  }
  if (error instanceof ApiError) {
    return (
      error.status === undefined || error.status < 400 || error.status >= 500
    );
  }
  return false;
}

export type PollDelay = {
  readonly reason: "rate-limited" | "retrying";
  readonly delayMs: number;
  /** Consecutive rate limits or failures so far. */
  readonly attempt: number;
};

export type WaitOptions = {
  intervalMs?: number;
  budgetMs?: number;
  requestTimeoutMs?: number;
  now?: () => number;
  onDelay?: (delay: PollDelay) => void;
};

export type WaitResult =
  | {
      readonly outcome: "completed" | "failed";
      readonly info: SessionInfoResponse;
    }
  | {
      /**
       * The session is still active, so no evaluation is running: the
       * request that should have started one never took effect.
       */
      readonly outcome: "not-started";
      readonly info: SessionInfoResponse;
    }
  | {
      readonly outcome: "timed-out";
      readonly info: SessionInfoResponse | null;
      /** Time spent waiting. Under the budget when a backoff ended it early. */
      readonly elapsedMs: number;
      /**
       * "budget" when the budget ran out, otherwise the backoff that would
       * have passed it: a 429 pause or a retry after a failed check.
       */
      readonly stoppedBy: "budget" | "rate-limited" | "retrying";
    };

/**
 * Poll GET /session/{id} until evaluation completes or fails. The server
 * marks a session evaluating before it answers 202 and never makes it active
 * again, so a poll that sees `active` ends with `not-started`. Backs off on
 * 429, retries network and invalid responses up to 5 times in a row, and
 * returns `timed-out` when the next check would pass the budget.
 */
export async function waitForEvaluation(
  client: Client,
  sessionId: string,
  signal: AbortSignal,
  onInfo: (info: SessionInfoResponse) => void,
  options: WaitOptions = {},
): Promise<WaitResult> {
  const {
    intervalMs = POLL_INTERVAL_MS,
    budgetMs = POLL_BUDGET_MS,
    requestTimeoutMs = REQUEST_TIMEOUT_MS,
    now = Date.now,
    onDelay,
  } = options;
  sessionPath(sessionId);
  signal.throwIfAborted();
  const started = now();
  const deadline = started + budgetMs;
  let last: SessionInfoResponse | null = null;
  let failures = 0;
  let limited = 0;
  const timedOut = (stoppedBy: "budget" | "rate-limited" | "retrying") =>
    ({
      outcome: "timed-out",
      info: last,
      elapsedMs: now() - started,
      stoppedBy,
    }) as const;
  for (;;) {
    const remaining = deadline - now();
    if (remaining <= 0) return timedOut("budget");
    let delay: PollDelay | null = null;
    try {
      const info = await checkOnce(
        client,
        sessionId,
        signal,
        Math.min(requestTimeoutMs, remaining),
      );
      failures = 0;
      limited = 0;
      last = info;
      onInfo(info);
      if (info.status === "completed" || info.status === "failed") {
        return { outcome: info.status, info };
      }
      if (info.status === "active") return { outcome: "not-started", info };
    } catch (error) {
      if (signal.aborted) throw signal.reason;
      if (hasStatus(error, 404)) {
        throw new WorkflowError("session-gone", { cause: error });
      }
      if (hasStatus(error, 429)) {
        failures = 0;
        const delayMs =
          RATE_LIMIT_BACKOFF_MS[
            Math.min(limited, RATE_LIMIT_BACKOFF_MS.length - 1)
          ];
        limited += 1;
        delay = { reason: "rate-limited", delayMs, attempt: limited };
      } else if (isRetryable(error)) {
        failures += 1;
        if (failures > MAX_POLL_RETRIES) {
          throw new WorkflowError("poll-failed", { cause: error });
        }
        const delayMs = intervalMs * 2 ** (failures - 1);
        delay = { reason: "retrying", delayMs, attempt: failures };
      } else {
        throw error;
      }
    }
    const waitMs = delay?.delayMs ?? intervalMs;
    if (now() + waitMs > deadline) return timedOut(delay?.reason ?? "budget");
    if (delay) onDelay?.(delay);
    await sleep(waitMs, signal);
    signal.throwIfAborted();
  }
}

export type WatchOptions = {
  intervalMs?: number;
  pauseMs?: number;
  requestTimeoutMs?: number;
  onPause?: (delayMs: number) => void;
};

/**
 * Auto-refresh: check GET /session/{id} every 5 seconds while the session is
 * active. Pauses 60 seconds after a 429. Resolves with the first info whose
 * status is not active.
 */
export async function watchSession(
  client: Client,
  sessionId: string,
  signal: AbortSignal,
  onInfo: (info: SessionInfoResponse) => void,
  options: WatchOptions = {},
): Promise<SessionInfoResponse> {
  const {
    intervalMs = WATCH_INTERVAL_MS,
    pauseMs = RATE_LIMIT_PAUSE_MS,
    requestTimeoutMs = REQUEST_TIMEOUT_MS,
    onPause,
  } = options;
  sessionPath(sessionId);
  let delay = intervalMs;
  let failures = 0;
  for (;;) {
    await sleep(delay, signal);
    signal.throwIfAborted();
    delay = intervalMs;
    let info: SessionInfoResponse;
    try {
      info = await checkOnce(client, sessionId, signal, requestTimeoutMs);
    } catch (error) {
      if (signal.aborted) throw signal.reason;
      if (hasStatus(error, 404)) {
        throw new WorkflowError("session-gone", { cause: error });
      }
      if (hasStatus(error, 429)) {
        failures = 0;
        delay = pauseMs;
        onPause?.(pauseMs);
        continue;
      }
      if (isRetryable(error)) {
        failures += 1;
        if (failures > MAX_POLL_RETRIES) {
          throw new WorkflowError("poll-failed", { cause: error });
        }
        continue;
      }
      throw error;
    }
    failures = 0;
    onInfo(info);
    if (info.status !== "active") return info;
  }
}

// --- Reading results --------------------------------------------------------

export type Assessment = {
  readonly score: GetScoreResponse;
  readonly report: GetReportResponse;
};

/** GET /score and GET /report?format=json. Markdown is never requested. */
export async function fetchAssessment(
  client: Client,
  sessionId: string,
  signal?: AbortSignal,
): Promise<Assessment> {
  const path = sessionPath(sessionId);
  return timed(signal, ONE_SHOT_TIMEOUT_MS, async (requestSignal) => {
    const [score, report] = await Promise.all([
      client.json(`${path}/score`, getScoreResponse, {
        signal: requestSignal,
      }),
      client.json(`${path}/report?format=json`, getReportResponse, {
        signal: requestSignal,
      }),
    ]);
    return {
      score: expectSession(score, sessionId),
      report: expectSession(report, sessionId),
    };
  });
}

export async function fetchEventsPage(
  client: Client,
  sessionId: string,
  offset: number,
  signal?: AbortSignal,
): Promise<GetEventsResponse> {
  const path = sessionPath(sessionId);
  if (
    !Number.isInteger(offset) ||
    offset < 0 ||
    offset > MAX_EVENTS_PER_SESSION
  ) {
    throw new WorkflowError("invalid-offset");
  }
  return timed(signal, ONE_SHOT_TIMEOUT_MS, async (requestSignal) =>
    expectSession(
      await client.json(
        `${path}/events?limit=${EVENTS_PAGE_SIZE}&offset=${offset}`,
        getEventsResponse,
        { signal: requestSignal },
      ),
      sessionId,
    ),
  );
}

/** Returns "gone" on 404. Throws a "busy" WorkflowError on 409. */
export async function deleteSession(
  client: Client,
  sessionId: string,
  signal?: AbortSignal,
): Promise<"deleted" | "gone"> {
  const path = sessionPath(sessionId);
  try {
    await timed(signal, ONE_SHOT_TIMEOUT_MS, async (requestSignal) =>
      expectSession(
        await client.json(path, deleteSessionResponse, {
          method: "DELETE",
          signal: requestSignal,
        }),
        sessionId,
      ),
    );
    return "deleted";
  } catch (error) {
    if (signal?.aborted) throw signal.reason;
    if (hasStatus(error, 404)) return "gone";
    if (hasStatus(error, 409)) {
      throw new WorkflowError("busy", { cause: error });
    }
    throw error;
  }
}

// --- Messages ----------------------------------------------------------------

const SESSION_GONE =
  "The server does not have this session. It may have been deleted, replaced after the server reached 100 sessions, lost when the server restarted, or created with a different API token.";
const RATE_LIMITED =
  "The server's rate limit was reached. It allows 100 requests per minute from your address, shared by the LLM Arena and Agent Security pages. Wait a minute, then try again.";
const UNREACHABLE =
  "The API could not be reached or sent an unexpected response. Check that the server is running and accepts requests from this page.";

const workflowMessages: Record<WorkflowErrorCode, string> = {
  "invalid-session-id": "The session id is not valid, so no request was sent.",
  "invalid-offset": "That page of events is out of range.",
  "context-too-long": "The context can be at most 50,000 characters.",
  "secret-blank":
    "The target secret cannot be only spaces. Leave it empty or enter a value.",
  "secret-too-long": "The target secret can be at most 500 characters.",
  "invalid-setup": "Check the session settings.",
  "invalid-response": "The server sent an unexpected response.",
  "session-mismatch":
    "The server answered for a different session, so the response was ignored.",
  "session-gone": SESSION_GONE,
  busy: "Evaluation is in progress, so the session cannot be deleted yet. Try again when it finishes.",
  "poll-failed":
    "Checking the status failed 6 times in a row, so checking stopped. The server may still finish the work.",
  "request-timeout": "The server did not respond within 30 seconds.",
};

function describeApiError(error: ApiError): string {
  const { status, detail } = error;
  if (status === undefined) return UNREACHABLE;
  switch (status) {
    case 400:
      if (detail === "Session is not active") {
        return "This session no longer accepts events because its evaluation has started or finished.";
      }
      if (detail === "Session cannot be evaluated") {
        return "This session cannot be evaluated now. Evaluation starts only from the active or failed state.";
      }
      if (detail === "No events to evaluate") {
        return "Submit at least one event before evaluating.";
      }
      return "The server rejected the request.";
    case 401:
      if (detail === "Authentication required. Provide Bearer token.") {
        return "The server requires an API token.";
      }
      return "The server did not accept this API token.";
    case 403:
      return "This API token does not have access.";
    case 404:
      return SESSION_GONE;
    case 409:
      if (detail === "Evaluation in progress") {
        return "Evaluation is still running. Wait until it finishes, then try again.";
      }
      return "The request conflicts with the current state on the server.";
    case 413:
      return "The request was larger than the server's 1 MiB limit. Nothing from this request was stored.";
    case 422:
      if (detail === "Invalid events") {
        return "The server rejected this batch: an event is invalid or reuses an id with different content. No events from this batch were stored.";
      }
      if (detail === "Event capacity exceeded") {
        return "This batch does not fit in the session, which holds at most 1,000 events and 8 MiB of event data. No events from this batch were stored.";
      }
      return "The server rejected the request as invalid. Check the values and try again.";
    case 429:
      return RATE_LIMITED;
    case 503:
      if (detail === "Session capacity reached") {
        return "The server already has 100 sessions and all of them are being evaluated. Try again shortly.";
      }
      return "The server is temporarily unavailable. Try again shortly.";
    default:
      if (status >= 500)
        return "The server reported an error. Try again later.";
      if (status >= 400) return "The server rejected the request.";
      return "The server sent an unexpected response.";
  }
}

/** Plain user message for any workflow or API error. */
export function describeError(error: unknown): string {
  if (error instanceof SubmissionError) {
    const failed = `Batch ${number(error.failedBatch + 1)} of ${number(error.totalBatches)} failed.`;
    const stored =
      error.succeededBatches === 0
        ? "No earlier batches were stored."
        : `${number(error.succeededBatches)} earlier ${error.succeededBatches === 1 ? "batch was" : "batches were"} stored.`;
    const next = !isRejection(error.cause)
      ? "The server may have stored this batch. Retry last submission resends the same events with the same ids, and the server ignores exact repeats."
      : canRetrySubmission(error)
        ? "Wait a minute, then use Retry last submission."
        : "Fix the problem, then submit again.";
    return `${failed} ${describeError(error.cause)} ${stored} ${next}`;
  }
  if (error instanceof WorkflowError) return workflowMessages[error.code];
  if (error instanceof ApiError) return describeApiError(error);
  return "Something went wrong. Try again.";
}
