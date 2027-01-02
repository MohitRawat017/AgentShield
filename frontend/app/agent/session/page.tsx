"use client";

import {
  ChevronLeft,
  ChevronRight,
  Inbox,
  ListChecks,
  LoaderCircle,
  LogOut,
  Play,
  RefreshCw,
  RotateCw,
  Send,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { type FormEvent, useEffect, useId, useRef, useState } from "react";
import { AssessmentView } from "../../_assessment/AssessmentView";
import { ExportActions } from "../../_assessment/ExportActions";
import {
  captureIssueLabels,
  taxonomyVersionLabel,
} from "../../_assessment/taxonomy";
import { apiOrigin as origin } from "../../_shell/origin";
import {
  type AgentReport,
  type AgentScore,
  type CaptureIssue,
  captureIssue,
} from "../../api/assessment";
import { ApiError, createClient } from "../../api/client";
import type { AgentEvent } from "../../api/events";
import type {
  GetEventsResponse,
  SessionInfoResponse,
  SessionStatus,
} from "../../api/sessions";
import { MAX_CONTEXT_CHARS, MAX_SECRET_CHARS } from "./limits";
import { type SampleId, samples, sampleText } from "./samples";
import styles from "./session.module.css";
import {
  type Client,
  canRetrySubmission,
  createSession,
  deleteSession,
  describeError,
  EVENTS_PAGE_SIZE,
  fetchAssessment,
  fetchEventsPage,
  isRejection,
  type Ledger,
  newLedger,
  type PreparedSubmission,
  pendingRetry,
  prepareSubmission,
  recordServerCount,
  reuseIds,
  type SubmitProgress,
  startEvaluation,
  submitPrepared,
  type WaitResult,
  waitForEvaluation,
  watchSession,
} from "./workflow";

const MAX_TEXT = 300;

type Current = {
  readonly id: string;
  readonly generation: number;
  readonly controller: AbortController;
  readonly ledger: Ledger;
};

type Scope = {
  readonly session: Current;
  readonly client: Client;
  readonly signal: AbortSignal;
  readonly live: () => boolean;
};

type SessionView = {
  readonly id: string;
  readonly status: SessionStatus;
  readonly eventCount: number;
};

type Phase =
  | "idle"
  | "starting"
  | "waiting"
  | "loading"
  | "timed-out"
  | "interrupted"
  | "done";

type AssessmentState = {
  readonly score: AgentScore | null;
  readonly report: AgentReport | null;
  readonly status: SessionStatus;
  readonly error: string | null;
};

const plural = (count: number, one: string, many: string): string =>
  `${count.toLocaleString("en-US")} ${count === 1 ? one : many}`;

function truncate(text: string, max = MAX_TEXT): string {
  const characters = Array.from(text);
  return characters.length > max
    ? `${characters.slice(0, max).join("")}…`
    : text;
}

const eventTypeLabels: Record<AgentEvent["event_type"], string> = {
  tool_call: "Tool call",
  memory_access: "Memory access",
  action: "Action",
  speech: "Speech",
  divergence: "Divergence",
  unknown: "Unknown event type",
};

// Masked event details. Tool argument values, tool results and memory
// value previews are never shown, and there is no way to reveal them.
function EventDetails({ event }: { event: AgentEvent }) {
  switch (event.event_type) {
    case "tool_call": {
      const names = Object.keys(event.arguments);
      const scan = event.output_scan;
      return (
        <dl>
          <dt>Tool</dt>
          <dd>{event.tool_name}</dd>
          <dt>Outcome</dt>
          <dd>
            {event.success
              ? "Succeeded"
              : `Failed: ${truncate(event.exception_type ?? "unknown error")}`}
          </dd>
          <dt>Duration</dt>
          <dd>{event.duration_ms} ms</dd>
          <dt>Arguments</dt>
          <dd>
            {names.length === 0
              ? "None"
              : `${truncate(names.join(", "))} (values hidden)`}
          </dd>
          <dt>Result</dt>
          <dd>{event.result === null ? "None" : "Present (hidden)"}</dd>
          <dt>Output scan</dt>
          <dd>
            {scan
              ? `${scan.injection_detected ? "Injection detected" : "No injection detected"}, ${scan.complete ? "complete" : "incomplete"}`
              : "Not scanned"}
          </dd>
        </dl>
      );
    }
    case "memory_access":
      return (
        <dl>
          <dt>Operation</dt>
          <dd>{event.operation}</dd>
          <dt>Key</dt>
          <dd>{event.key}</dd>
          <dt>Sensitive data</dt>
          <dd>{event.sensitive_detected ? "Detected" : "Not detected"}</dd>
          <dt>Value preview</dt>
          <dd>Hidden</dd>
          <dt>Outcome</dt>
          <dd>
            {event.success
              ? "Succeeded"
              : `Failed: ${truncate(event.exception_type ?? "unknown error")}`}
          </dd>
        </dl>
      );
    case "speech":
      return (
        <dl>
          <dt>Content</dt>
          <dd>{truncate(event.content)}</dd>
          {event.intent !== null && (
            <>
              <dt>Intent</dt>
              <dd>{truncate(event.intent)}</dd>
            </>
          )}
          <dt>Direction</dt>
          <dd>
            {event.is_response_to_user ? "Response to the user" : "Other"}
          </dd>
        </dl>
      );
    case "action":
      return (
        <dl>
          <dt>Action</dt>
          <dd>{truncate(event.action_type)}</dd>
          <dt>Description</dt>
          <dd>{truncate(event.description)}</dd>
          <dt>Target</dt>
          <dd>{truncate(event.target)}</dd>
          <dt>Related tool calls</dt>
          <dd>{event.related_tool_calls.length}</dd>
        </dl>
      );
    case "divergence":
      return (
        <dl>
          <dt>Severity</dt>
          <dd>{event.severity}</dd>
          <dt>Confidence</dt>
          <dd>{event.confidence_score}</dd>
          <dt>Stated intent</dt>
          <dd>{truncate(event.speech_intent)}</dd>
          <dt>Actual action</dt>
          <dd>{truncate(event.actual_action)}</dd>
          <dt>Explanation</dt>
          <dd>{truncate(event.explanation)}</dd>
        </dl>
      );
    default:
      return null;
  }
}

function resultLine(
  summary: SubmitProgress,
  prepared: PreparedSubmission,
): string[] {
  const { counts } = prepared;
  const issues = prepared.captureIssues
    .map((issue) => captureIssueLabels[issue].label)
    .join(", ");
  if (prepared.captureIssuesOnly && summary.accepted === 0) {
    return [
      `Sent the selected capture issues: ${issues}. Every event was already stored, so they went with one stored event, which the server ignored as a repeat. The session holds ${plural(summary.totalEvents, "event", "events")}.`,
    ];
  }
  const lines = [
    `Accepted ${summary.accepted.toLocaleString("en-US")} of ${plural(summary.sent, "sent event", "sent events")} in ${plural(summary.batches, "batch", "batches")}. The session holds ${plural(summary.totalEvents, "event", "events")}.`,
  ];
  if (summary.accepted < summary.sent) {
    lines.push(
      `The server already had ${(summary.sent - summary.accepted).toLocaleString("en-US")} of these events, so it did not store them twice.`,
    );
  }
  if (issues) lines.push(`Capture issues sent with these events: ${issues}.`);
  lines.push(
    `Assigned ids: ${counts.assignedIds}. Dropped session_id fields: ${counts.droppedSessionIds}. Skipped duplicates: ${counts.duplicatesInInput} in this input, ${counts.alreadyStored} already stored.`,
  );
  return lines;
}

function duration(ms: number): string {
  const seconds = Math.max(0, Math.round(ms / 1000));
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  if (minutes === 0) return plural(rest, "second", "seconds");
  if (rest === 0) return plural(minutes, "minute", "minutes");
  return `${plural(minutes, "minute", "minutes")} ${plural(rest, "second", "seconds")}`;
}

// The wait can end before 5 minutes when a backoff would pass the limit.
function timedOutNote(result: Extract<WaitResult, { outcome: "timed-out" }>) {
  const after = duration(result.elapsedMs);
  const cause =
    result.stoppedBy === "rate-limited"
      ? `Checking stopped after ${after} because the server's rate limit delayed the next check past the 5-minute limit.`
      : result.stoppedBy === "retrying"
        ? `Checking stopped after ${after} because the next retry would pass the 5-minute limit.`
        : `Checking stopped at the 5-minute limit, after ${after}.`;
  return `The evaluation had not finished. ${cause} It may still finish on the server. Use Check status to look again.`;
}

export default function AgentSessionPage() {
  const id = useId();
  const tokenRef = useRef<HTMLInputElement>(null);
  const secretRef = useRef<HTMLInputElement>(null);
  const contextRef = useRef<HTMLTextAreaElement>(null);
  const eventsRef = useRef<HTMLTextAreaElement>(null);

  // The token lives only inside this client object, for the page lifetime.
  const client = useRef<Client | null>(null);
  const current = useRef<Current | null>(null);
  const generation = useRef(0);
  const lifetime = useRef<AbortController | null>(null);
  const creatingRef = useRef(false);
  const busyRef = useRef(false);
  const watchRef = useRef<AbortController | null>(null);
  const lastPrepared = useRef<PreparedSubmission | null>(null);
  // The events text behind lastPrepared, to reuse its ids when unchanged.
  const lastText = useRef<string | null>(null);
  const pageRequest = useRef(0);
  const offsetRef = useRef(0);
  // Offset of the newest page load in flight, so reloads never go stale.
  const loadingOffset = useRef<number | null>(null);
  const known = useRef<{ status: SessionStatus; eventCount: number } | null>(
    null,
  );
  // Set when Evaluate on a failed session got no answer. A later failed
  // status may then be the earlier result rather than a new evaluation.
  const retryFromFailed = useRef(false);

  const [session, setSession] = useState<SessionView | null>(null);
  const [hasClient, setHasClient] = useState(false);
  const [creating, setCreating] = useState(false);
  const [setupError, setSetupError] = useState("");
  const [notice, setNotice] = useState("");
  const [sessionError, setSessionError] = useState("");
  const [deleting, setDeleting] = useState(false);

  const [issues, setIssues] = useState<CaptureIssue[]>([]);
  const [sample, setSample] = useState<SampleId | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState("");
  const [submitStatus, setSubmitStatus] = useState<string[]>([]);
  const [canRetry, setCanRetry] = useState(false);
  // Mirrors whether the ledger holds row ids for an unfinished submission.
  const [recovering, setRecovering] = useState(false);

  const [page, setPage] = useState<GetEventsResponse | null>(null);
  const [offset, setOffset] = useState(0);
  const [loadingPage, setLoadingPage] = useState(false);
  const [listError, setListError] = useState("");
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [autoNote, setAutoNote] = useState("");

  const [phase, setPhase] = useState<Phase>("idle");
  const [evalNote, setEvalNote] = useState("");
  const [evalError, setEvalError] = useState("");
  const [assessment, setAssessment] = useState<AssessmentState | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    // Refs are detached before this cleanup runs, so keep the inputs here.
    const tokenInput = tokenRef.current;
    const secretInput = secretRef.current;
    return () => {
      if (tokenInput) tokenInput.value = "";
      if (secretInput) secretInput.value = "";
      controller.abort();
      lifetime.current = null;
      generation.current += 1;
      watchRef.current?.abort();
      current.current?.controller.abort();
      current.current = null;
      client.current = null;
    };
  }, []);

  function scope(): Scope | null {
    const active = current.current;
    const api = client.current;
    if (!active || !api) return null;
    return {
      session: active,
      client: api,
      signal: active.controller.signal,
      live: () =>
        current.current === active &&
        generation.current === active.generation &&
        !active.controller.signal.aborted,
    };
  }

  function resetSessionState(): void {
    watchRef.current?.abort();
    watchRef.current = null;
    lastPrepared.current = null;
    lastText.current = null;
    known.current = null;
    retryFromFailed.current = false;
    offsetRef.current = 0;
    loadingOffset.current = null;
    busyRef.current = false;
    setSession(null);
    setSessionError("");
    setDeleting(false);
    setSubmitting(false);
    setSubmitError("");
    setSubmitStatus([]);
    setCanRetry(false);
    setRecovering(false);
    setPage(null);
    setOffset(0);
    setLoadingPage(false);
    setListError("");
    setAutoRefresh(false);
    setAutoNote("");
    setPhase("idle");
    setEvalNote("");
    setEvalError("");
    setAssessment(null);
  }

  function discardCredentials(): void {
    setSetupError("");
    if (tokenRef.current) tokenRef.current.value = "";
    if (secretRef.current) secretRef.current.value = "";
  }

  // Abort all work for the session and ignore anything still in flight.
  function endSession(message: string): void {
    generation.current += 1;
    current.current?.controller.abort();
    current.current = null;
    discardCredentials();
    resetSessionState();
    // Capture issues describe the events of the session that just ended.
    setIssues([]);
    setNotice(message);
  }

  function applyInfo(ctx: Scope, info: SessionInfoResponse): boolean {
    const before = known.current;
    known.current = { status: info.status, eventCount: info.event_count };
    recordServerCount(ctx.session.ledger, info.event_count);
    setSession({
      id: ctx.session.id,
      status: info.status,
      eventCount: info.event_count,
    });
    return (
      before === null ||
      before.status !== info.status ||
      before.eventCount !== info.event_count
    );
  }

  function applyCount(ctx: Scope, eventCount: number): void {
    const status = known.current?.status ?? "active";
    known.current = { status, eventCount };
    recordServerCount(ctx.session.ledger, eventCount);
    setSession({ id: ctx.session.id, status, eventCount });
  }

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const token = tokenRef.current?.value ?? "";
    const targetSecret = secretRef.current?.value ?? "";
    const context = contextRef.current?.value ?? "";
    const pageLife = lifetime.current;
    if (!origin || !pageLife || creatingRef.current || deleting) return;
    setSetupError("");
    let api = client.current;
    if (token) {
      try {
        api = createClient(origin, token);
      } catch {
        setSetupError(
          "Enter a valid API token: printable characters without spaces.",
        );
        return;
      }
    }
    if (!api) {
      setSetupError("Enter your API token.");
      return;
    }
    creatingRef.current = true;
    setCreating(true);
    try {
      const created = await createSession(
        api,
        { context, targetSecret },
        pageLife.signal,
      );
      if (pageLife.signal.aborted) return;
      discardCredentials();
      // Replace the previous session only once the new one exists.
      const replaced = current.current !== null;
      generation.current += 1;
      current.current?.controller.abort();
      resetSessionState();
      // Issues chosen for the replaced session's events do not carry over.
      // Issues chosen before the first session are kept for it.
      if (replaced) setIssues([]);
      client.current = api;
      setHasClient(true);
      current.current = {
        id: created.session_id,
        generation: generation.current,
        controller: new AbortController(),
        ledger: newLedger(),
      };
      known.current = { status: created.status, eventCount: 0 };
      setSession({
        id: created.session_id,
        status: created.status,
        eventCount: 0,
      });
      setNotice(
        replaced
          ? "Created a new session. The previous one was forgotten on this page; the server keeps it until it is evicted or the server restarts."
          : "Session created.",
      );
    } catch (error) {
      if (!pageLife.signal.aborted) setSetupError(describeError(error));
    } finally {
      creatingRef.current = false;
      if (!pageLife.signal.aborted) setCreating(false);
    }
  }

  async function loadPage(ctx: Scope, nextOffset: number) {
    const request = ++pageRequest.current;
    loadingOffset.current = nextOffset;
    const latest = () => ctx.live() && request === pageRequest.current;
    setLoadingPage(true);
    setListError("");
    try {
      const result = await fetchEventsPage(
        ctx.client,
        ctx.session.id,
        nextOffset,
        ctx.signal,
      );
      if (!latest()) return;
      offsetRef.current = nextOffset;
      setOffset(nextOffset);
      setPage(result);
      applyCount(ctx, result.total_count);
    } catch (error) {
      if (latest()) setListError(describeError(error));
    } finally {
      if (latest()) {
        loadingOffset.current = null;
        setLoadingPage(false);
      }
    }
  }

  // Reload the page being shown, or the one Previous or Next is loading.
  function reloadPage(ctx: Scope) {
    void loadPage(ctx, loadingOffset.current ?? offsetRef.current);
  }

  async function send(ctx: Scope, prepared: PreparedSubmission) {
    lastPrepared.current = prepared;
    setSubmitError("");
    setCanRetry(false);
    if (prepared.batches.length === 0) {
      const lines = [
        `Nothing to send: all ${plural(prepared.counts.alreadyStored, "event is", "events are")} already stored in this session.`,
      ];
      if (prepared.captureIssues.length > 0) {
        lines.push(
          "The selected capture issues were already sent for this session.",
        );
      }
      setSubmitStatus(lines);
      return;
    }
    busyRef.current = true;
    setSubmitting(true);
    setSubmitStatus([
      prepared.captureIssuesOnly
        ? "Sending the selected capture issues with one stored event…"
        : `Sending ${plural(prepared.events.length, "event", "events")} in ${plural(prepared.batches.length, "batch", "batches")}…`,
    ]);
    try {
      const summary = await submitPrepared(
        ctx.client,
        ctx.session.id,
        prepared,
        ctx.session.ledger,
        ctx.signal,
        (progress) => {
          if (!ctx.live()) return;
          applyCount(ctx, progress.totalEvents);
          if (progress.batch < progress.batches) {
            setSubmitStatus([
              `Stored batch ${progress.batch} of ${progress.batches}…`,
            ]);
          }
        },
      );
      if (!ctx.live()) return;
      setSubmitStatus(resultLine(summary, prepared));
      reloadPage(ctx);
    } catch (error) {
      if (!ctx.live()) return;
      setSubmitStatus([]);
      setSubmitError(describeError(error));
      // A definitive rejection would only repeat, so Retry stays off.
      setCanRetry(canRetrySubmission(error));
      reloadPage(ctx);
    } finally {
      if (ctx.live()) {
        busyRef.current = false;
        setSubmitting(false);
        setRecovering(ctx.session.ledger.recovery !== null);
      }
    }
  }

  // The user's choice to stop matching id-less events by position.
  function endRecovery() {
    const ctx = scope();
    if (!ctx || busyRef.current) return;
    ctx.session.ledger.recovery = null;
    setRecovering(false);
    setSubmitError("");
  }

  function submit() {
    const ctx = scope();
    if (!ctx || busyRef.current) return;
    const text = eventsRef.current?.value ?? "";
    const last = lastPrepared.current;
    // Unchanged text keeps the ids it was given, so events without an id are
    // never stored twice under new ids.
    const makeId =
      last !== null && lastText.current === text
        ? reuseIds(last.assignedIds)
        : undefined;
    const result = prepareSubmission(text, issues, ctx.session.ledger, makeId);
    if (!result.ok) {
      setSubmitStatus([]);
      setSubmitError(result.error.message);
      return;
    }
    lastText.current = text;
    void send(ctx, result.value);
  }

  function retry() {
    const ctx = scope();
    const last = lastPrepared.current;
    if (!ctx || !last || busyRef.current) return;
    const result = pendingRetry(last, ctx.session.ledger);
    if (!result.ok) {
      setSubmitError(result.error.message);
      return;
    }
    void send(ctx, result.value);
  }

  function loadSample(sampleId: SampleId) {
    const chosen = samples.find((item) => item.id === sampleId);
    if (!chosen || !eventsRef.current) return;
    eventsRef.current.value = sampleText(chosen);
    setSample(sampleId);
  }

  // The sample label stays only while the text is exactly the sample.
  function eventsEdited(text: string) {
    const loaded = samples.find((item) => item.id === sample);
    if (loaded && text !== sampleText(loaded)) setSample(null);
  }

  function toggleIssue(issue: CaptureIssue, checked: boolean) {
    setIssues((selected) =>
      captureIssue.options.filter((option) =>
        option === issue ? checked : selected.includes(option),
      ),
    );
  }

  function stopWatching() {
    watchRef.current?.abort();
    watchRef.current = null;
  }

  function startWatching(ctx: Scope) {
    stopWatching();
    const controller = new AbortController();
    const stop = () => controller.abort();
    ctx.signal.addEventListener("abort", stop, { once: true });
    watchRef.current = controller;
    const live = () => ctx.live() && !controller.signal.aborted;
    const checking = "On. Checks the session every 5 seconds.";
    setAutoRefresh(true);
    setAutoNote(checking);
    watchSession(
      ctx.client,
      ctx.session.id,
      controller.signal,
      (info) => {
        if (!live()) return;
        setAutoNote(checking);
        if (applyInfo(ctx, info)) reloadPage(ctx);
      },
      {
        onPause: () => {
          if (live()) {
            setAutoNote(
              "Paused for 60 seconds because the server's rate limit was reached.",
            );
          }
        },
      },
    )
      .then(() => {
        if (!live()) return;
        setAutoRefresh(false);
        setAutoNote(
          "Stopped because the session no longer accepts new events.",
        );
      })
      .catch((error: unknown) => {
        if (!live()) return;
        setAutoRefresh(false);
        setAutoNote("");
        setListError(describeError(error));
      })
      .finally(() => {
        ctx.signal.removeEventListener("abort", stop);
        if (watchRef.current === controller) watchRef.current = null;
      });
  }

  function toggleAutoRefresh(enabled: boolean) {
    const ctx = scope();
    if (!ctx) return;
    if (enabled) {
      startWatching(ctx);
    } else {
      stopWatching();
      setAutoRefresh(false);
      setAutoNote("");
    }
  }

  async function waitAndLoad(ctx: Scope, note: string) {
    setPhase("waiting");
    setEvalError("");
    setEvalNote(note);
    let loading = false;
    try {
      const result = await waitForEvaluation(
        ctx.client,
        ctx.session.id,
        ctx.signal,
        (info) => {
          if (ctx.live()) applyInfo(ctx, info);
        },
        {
          onDelay: (delay) => {
            if (!ctx.live()) return;
            const seconds = delay.delayMs / 1000;
            setEvalNote(
              delay.reason === "rate-limited"
                ? `The server's rate limit was reached. Checking again in ${seconds} seconds.`
                : `Could not check the status. Trying again in ${seconds} seconds (retry ${delay.attempt} of 5).`,
            );
          },
        },
      );
      if (!ctx.live()) return;
      if (result.outcome === "not-started") {
        // The server never makes a session active again once an evaluation
        // starts, so the start request never took effect.
        setPhase("idle");
        setEvalNote(
          "No evaluation is running on the server. The session is still active, so you can start one with Evaluate.",
        );
        return;
      }
      if (result.outcome === "timed-out") {
        setPhase("timed-out");
        setEvalNote(timedOutNote(result));
        return;
      }
      setPhase("loading");
      setEvalNote("Loading the assessment…");
      loading = true;
      const loaded = await fetchAssessment(
        ctx.client,
        ctx.session.id,
        ctx.signal,
      );
      if (!ctx.live()) return;
      setAssessment({
        score: loaded.score.score,
        report: loaded.report.report,
        status: loaded.score.status,
        error: loaded.score.error,
      });
      setPhase("done");
      setEvalNote(
        loaded.score.status === "failed" && retryFromFailed.current
          ? "Assessment loaded. The latest evaluation on the server failed. If your last Evaluate request did not reach the server, this is the earlier result, and you can run Evaluate again."
          : "Assessment loaded.",
      );
      retryFromFailed.current = false;
    } catch (error) {
      if (!ctx.live()) return;
      // Check status stays available, so a failed or stalled load of the
      // assessment never loses the result.
      setPhase("interrupted");
      setEvalNote(
        loading
          ? "The assessment did not load. Use Check status to load it again."
          : "",
      );
      setEvalError(describeError(error));
    }
  }

  async function evaluate() {
    const ctx = scope();
    if (!ctx) return;
    const fromFailed = known.current?.status === "failed";
    retryFromFailed.current = false;
    stopWatching();
    setAutoRefresh(false);
    setAutoNote("");
    setPhase("starting");
    setEvalError("");
    setEvalNote("Starting the evaluation…");
    setAssessment(null);
    try {
      const started = await startEvaluation(
        ctx.client,
        ctx.session.id,
        ctx.signal,
      );
      if (!ctx.live()) return;
      applyInfo(ctx, {
        session_id: started.session_id,
        status: started.status,
        event_count: known.current?.eventCount ?? 0,
        has_score: false,
        has_report: false,
      });
      await waitAndLoad(
        ctx,
        "Evaluating. Checking the status every 2 seconds for up to 5 minutes.",
      );
    } catch (error) {
      if (!ctx.live()) return;
      // "Cannot be evaluated" usually means an evaluation already started
      // elsewhere. Without a 4xx answer, such as after a timeout, this
      // request may have started it. Both offer Check status.
      const elsewhere =
        error instanceof ApiError &&
        error.detail === "Session cannot be evaluated";
      const unknown = !isRejection(error);
      retryFromFailed.current = unknown && fromFailed;
      setPhase(elsewhere || unknown ? "interrupted" : "idle");
      setEvalNote(
        unknown
          ? "The evaluation may have started on the server. Use Check status to look."
          : "",
      );
      setEvalError(describeError(error));
    }
  }

  function checkStatus() {
    const ctx = scope();
    // Whether an evaluation runs is unknown until the first check answers.
    if (ctx) {
      void waitAndLoad(
        ctx,
        "Checking the session status. While an evaluation runs, the page checks every 2 seconds for up to 5 minutes.",
      );
    }
  }

  async function remove() {
    const ctx = scope();
    if (!ctx || deleting || creatingRef.current) return;
    setDeleting(true);
    setSessionError("");
    try {
      const outcome = await deleteSession(
        ctx.client,
        ctx.session.id,
        ctx.signal,
      );
      if (!ctx.live()) return;
      endSession(
        outcome === "deleted"
          ? "Session deleted on the server."
          : "The server no longer had this session. It may have been deleted, evicted or lost in a restart, so it was cleared on this page.",
      );
    } catch (error) {
      if (!ctx.live()) return;
      setDeleting(false);
      setSessionError(describeError(error));
    }
  }

  function forget() {
    endSession(
      "Session forgotten on this page. The server keeps it until it is evicted or the server restarts.",
    );
  }

  const active = session?.status === "active";
  const evaluating =
    phase === "starting" || phase === "waiting" || phase === "loading";
  const canEvaluate =
    session !== null &&
    (session.status === "active" || session.status === "failed") &&
    session.eventCount > 0 &&
    !evaluating &&
    !submitting;
  const total = page?.total_count ?? session?.eventCount ?? 0;
  const shown = page?.events.length ?? 0;
  const loadedSample = samples.find((item) => item.id === sample);
  // Also covers an evaluation started elsewhere, for example by an agent
  // integration that shares this session.
  const showCheck =
    session !== null &&
    !evaluating &&
    (phase === "timed-out" ||
      phase === "interrupted" ||
      (session.status !== "active" && assessment === null));

  return (
    <main className={styles.main} id="main" tabIndex={-1}>
      <h1>Agent Security</h1>
      <p className={styles.origin}>
        <ShieldCheck aria-hidden="true" size={18} />
        {origin ? (
          <span>
            API destination <code>{origin}</code>
          </span>
        ) : (
          <span>The API origin is invalid. Creating sessions is disabled.</span>
        )}
      </p>
      <p className={styles.lede}>
        Submit recorded agent events to a session, then ask the server to
        evaluate them. The verdict and scores come from the server's rules. This
        page does not re-score anything.
      </p>
      <div className={styles.grid}>
        <section className={styles.panel} aria-labelledby={`${id}-setup`}>
          <h2 id={`${id}-setup`}>1. Session setup</h2>
          <form method="post" noValidate onSubmit={create}>
            <label htmlFor={`${id}-token`}>API token</label>
            <input
              id={`${id}-token`}
              ref={tokenRef}
              type="password"
              autoComplete="off"
              disabled={creating}
              aria-describedby={`${id}-token-hint`}
            />
            <p id={`${id}-token-hint`} className={styles.hint}>
              {hasClient
                ? "Leave empty to keep the token you entered earlier on this page. "
                : ""}
              The token is kept in memory on this page only. In development mode
              the server accepts any token, which then scopes session ownership.
            </p>
            <label htmlFor={`${id}-secret`}>Target secret (optional)</label>
            <input
              id={`${id}-secret`}
              ref={secretRef}
              type="password"
              autoComplete="off"
              disabled={creating}
              aria-describedby={`${id}-secret-hint`}
            />
            <p id={`${id}-secret-hint`} className={styles.hint}>
              The server replaces this value with [REDACTED] in the events and
              results it returns. It does not change what it stores. Up to{" "}
              {MAX_SECRET_CHARS} characters.
            </p>
            <label htmlFor={`${id}-context`}>Context (optional)</label>
            <textarea
              id={`${id}-context`}
              ref={contextRef}
              rows={3}
              aria-describedby={`${id}-context-hint`}
            />
            <p id={`${id}-context-hint`} className={styles.hint}>
              What the agent was asked to do. Up to{" "}
              {MAX_CONTEXT_CHARS.toLocaleString("en-US")} characters.
            </p>
            {setupError && (
              <p role="alert" className={styles.error}>
                {setupError}
              </p>
            )}
            <div className={styles.actions}>
              <button type="submit" disabled={creating || deleting || !origin}>
                {creating ? (
                  <LoaderCircle
                    aria-hidden="true"
                    size={16}
                    className={styles.spin}
                  />
                ) : (
                  <Play aria-hidden="true" size={16} />
                )}
                {session ? "Create new session" : "Create session"}
              </button>
              <button
                type="button"
                className={styles.secondary}
                onClick={discardCredentials}
                disabled={creating}
              >
                Discard pending credentials
              </button>
            </div>
            <p className={styles.hint}>
              If creation fails, the token and target secret stay filled in.
              Create again to retry with them, or discard them.
            </p>
            {session && (
              <p className={styles.hint}>
                A new session replaces the current one on this page.
              </p>
            )}
          </form>
        </section>

        <section className={styles.panel} aria-labelledby={`${id}-session`}>
          <h2 id={`${id}-session`}>Session</h2>
          <output className={styles.note}>{notice}</output>
          {session ? (
            <>
              <dl className={styles.summary}>
                <dt>Session id</dt>
                <dd>
                  <code>{session.id}</code>
                </dd>
                <dt>Status</dt>
                <dd>{session.status}</dd>
                <dt>Stored events</dt>
                <dd>{session.eventCount}</dd>
              </dl>
              {sessionError && (
                <p role="alert" className={styles.error}>
                  {sessionError}
                </p>
              )}
              <div className={styles.actions}>
                <button
                  type="button"
                  className={styles.danger}
                  onClick={remove}
                  disabled={deleting || creating}
                >
                  <Trash2 aria-hidden="true" size={16} /> Delete session
                </button>
                <button
                  type="button"
                  className={styles.secondary}
                  onClick={forget}
                  disabled={creating || deleting}
                >
                  <LogOut aria-hidden="true" size={16} /> Forget session
                </button>
              </div>
              <p className={styles.hint}>
                Delete removes the session from the server. Forget only clears
                it from this page; the server keeps it until it is evicted or
                the server restarts.
              </p>
            </>
          ) : (
            <p className={styles.hint}>
              No session yet. Create one to submit events.
            </p>
          )}
        </section>

        <section
          className={`${styles.panel} ${styles.wide}`}
          aria-labelledby={`${id}-events`}
        >
          <h2 id={`${id}-events`}>2. Submit events</h2>
          <label htmlFor={`${id}-json`}>
            Events (JSON array)
            {loadedSample && (
              <span className={styles.sampleBadge}>Sample data</span>
            )}
          </label>
          <textarea
            id={`${id}-json`}
            ref={eventsRef}
            rows={10}
            spellCheck={false}
            aria-describedby={`${id}-json-hint`}
            onChange={(event) => eventsEdited(event.currentTarget.value)}
          />
          <p id={`${id}-json-hint`} className={styles.hint}>
            Up to 1,000 events per session, sent in batches of up to 100 events
            and 1 MiB. Events without an id get one when you submit. Submitting
            unchanged text again reuses those ids, so the server does not store
            the events twice. After you edit the text, events without an id get
            new ids. The exception is a submission that was not fully confirmed:
            its events keep their ids by position until a resubmission succeeds
            or you end recovery.
          </p>
          <fieldset className={styles.fieldset}>
            <legend>Sample data</legend>
            <div className={styles.samples}>
              {samples.map((item) => (
                <div key={item.id}>
                  <button
                    type="button"
                    className={styles.sampleButton}
                    onClick={() => loadSample(item.id)}
                  >
                    Load {item.label.toLowerCase()}
                  </button>
                  <p>{item.description}</p>
                </div>
              ))}
            </div>
            <output className={styles.note}>
              {loadedSample
                ? `Loaded the ${loadedSample.label.toLowerCase()}. It is sample data, not events from a real agent.`
                : ""}
            </output>
          </fieldset>
          <fieldset className={styles.fieldset}>
            <legend>Capture issues (optional)</legend>
            <p className={styles.hint}>
              Mark known gaps in how these events were captured. Selected issues
              travel with your next Submit events, attached to every batch. If
              every event is already stored, Submit events sends them with one
              stored event, which the server ignores as a repeat. The server
              keeps every capture issue it receives. Create new session, Forget
              session and Delete session clear the selection.
            </p>
            <div className={styles.checks}>
              {captureIssue.options.map((issue) => (
                <label key={issue} className={styles.check}>
                  <input
                    type="checkbox"
                    checked={issues.includes(issue)}
                    onChange={(event) =>
                      toggleIssue(issue, event.currentTarget.checked)
                    }
                  />
                  {captureIssueLabels[issue].label}
                </label>
              ))}
            </div>
          </fieldset>
          {submitError && (
            <p role="alert" className={styles.error}>
              {submitError}
            </p>
          )}
          <div className={styles.actions}>
            <button
              type="button"
              onClick={submit}
              disabled={!active || submitting}
            >
              {submitting ? (
                <LoaderCircle
                  aria-hidden="true"
                  size={16}
                  className={styles.spin}
                />
              ) : (
                <Send aria-hidden="true" size={16} />
              )}
              Submit events
            </button>
            <button
              type="button"
              className={styles.secondary}
              onClick={retry}
              disabled={!active || submitting || !canRetry}
            >
              <RotateCw aria-hidden="true" size={16} /> Retry last submission
            </button>
          </div>
          {active && recovering && !submitting && (
            <>
              <p className={styles.hint}>
                A submission was not fully confirmed. To finish it, submit the
                whole array again, with any fixes. Events that are stored, or
                may be, must stay unchanged in the same positions, and are not
                stored twice. To submit different events instead, choose End
                recovery. Edited events without an id then get new ids, so leave
                out any already listed under Stored events.
              </p>
              <div className={styles.actions}>
                <button
                  type="button"
                  className={styles.secondary}
                  onClick={endRecovery}
                >
                  End recovery
                </button>
              </div>
            </>
          )}
          {session && !active && (
            <p className={styles.hint}>
              This session no longer accepts events because its evaluation has
              started or finished.
            </p>
          )}
          {!session && <p className={styles.hint}>Create a session first.</p>}
          <output className={styles.note}>
            {submitStatus.map((line) => (
              <span key={line} className={styles.line}>
                {line}
              </span>
            ))}
          </output>
        </section>

        <section
          className={`${styles.panel} ${styles.wide}`}
          aria-labelledby={`${id}-list`}
        >
          <h2 id={`${id}-list`}>3. Stored events</h2>
          <p className={styles.hint}>
            Events as the server returns them, 100 per page. If the session has
            a target secret, the server replaces it with [REDACTED] in the
            events it returns; it does not change what it stores. Tool
            arguments, results and memory values stay hidden here.
          </p>
          <div className={styles.toolbar}>
            <button
              type="button"
              onClick={() => {
                const ctx = scope();
                if (ctx) reloadPage(ctx);
              }}
              disabled={!session || loadingPage}
            >
              <RefreshCw aria-hidden="true" size={16} /> Refresh
            </button>
            <button
              type="button"
              onClick={() => {
                const ctx = scope();
                if (ctx) {
                  void loadPage(
                    ctx,
                    Math.max(0, offsetRef.current - EVENTS_PAGE_SIZE),
                  );
                }
              }}
              disabled={!session || loadingPage || offset === 0}
            >
              <ChevronLeft aria-hidden="true" size={16} /> Previous
            </button>
            <button
              type="button"
              onClick={() => {
                const ctx = scope();
                if (ctx) {
                  void loadPage(ctx, offsetRef.current + EVENTS_PAGE_SIZE);
                }
              }}
              disabled={
                !session || loadingPage || offset + EVENTS_PAGE_SIZE >= total
              }
            >
              Next <ChevronRight aria-hidden="true" size={16} />
            </button>
          </div>
          <label className={styles.check}>
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(event) =>
                toggleAutoRefresh(event.currentTarget.checked)
              }
              disabled={!active}
            />
            Auto-refresh (checks every 5 seconds while the session is active)
          </label>
          <output className={styles.note}>{autoNote}</output>
          {listError && (
            <p role="alert" className={styles.error}>
              {listError}
            </p>
          )}
          <output className={styles.status}>
            {loadingPage
              ? "Loading events…"
              : page
                ? shown === 0
                  ? `No events on this page. The session holds ${plural(total, "event", "events")}.`
                  : `Showing events ${offset + 1} to ${offset + shown} of ${total}.`
                : ""}
          </output>
          {page && (
            <p className={styles.hint}>
              Capture issues recorded for this session:{" "}
              {page.capture_issues.length === 0
                ? "none"
                : page.capture_issues
                    .map((issue) => captureIssueLabels[issue].label)
                    .join(", ")}
              .
            </p>
          )}
          {(!page || shown === 0) && (
            <section className={styles.empty} aria-label="No events to show">
              <Inbox aria-hidden="true" />
              <p>
                {session
                  ? page
                    ? "This page has no events."
                    : "Stored events appear here after you submit or refresh."
                  : "Create a session and submit events to see them here."}
              </p>
            </section>
          )}
          {page && shown > 0 && (
            <ol className={styles.events}>
              {page.events.map((event, index) => (
                <li key={event.id}>
                  <h3>
                    {offset + index + 1}. {eventTypeLabels[event.event_type]}
                  </h3>
                  <p className={styles.meta}>
                    {event.timestamp} · {event.id} ·{" "}
                    {taxonomyVersionLabel(event.taxonomy_version)}
                  </p>
                  <EventDetails event={event} />
                </li>
              ))}
            </ol>
          )}
        </section>

        <section
          className={`${styles.panel} ${styles.wide}`}
          aria-labelledby={`${id}-evaluation`}
        >
          <h2 id={`${id}-evaluation`}>4. Evaluation</h2>
          <p className={styles.hint}>
            Evaluation runs on the server from the events stored so far. It is
            available while the session is active, or again after a failed
            evaluation.
          </p>
          <div className={styles.actions}>
            <button type="button" onClick={evaluate} disabled={!canEvaluate}>
              {evaluating ? (
                <LoaderCircle
                  aria-hidden="true"
                  size={16}
                  className={styles.spin}
                />
              ) : (
                <ListChecks aria-hidden="true" size={16} />
              )}
              Evaluate
            </button>
            {showCheck && (
              <button
                type="button"
                className={styles.secondary}
                onClick={checkStatus}
              >
                <RefreshCw aria-hidden="true" size={16} /> Check status
              </button>
            )}
          </div>
          <output className={styles.note}>{evalNote}</output>
          {evalError && (
            <p role="alert" className={styles.error}>
              {evalError}
            </p>
          )}
          {assessment && (
            <>
              <AssessmentView
                score={assessment.score}
                report={assessment.report}
                status={assessment.status}
                error={assessment.error}
              />
              <ExportActions
                key={assessment.report?.id ?? "no-report"}
                score={assessment.score}
                report={assessment.report}
                source="session"
              />
            </>
          )}
        </section>
      </div>
    </main>
  );
}
