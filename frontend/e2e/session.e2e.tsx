// Live Agent Security session against scripts/frontend_e2e_api.py: the risky
// sample from creation to deletion through the real session workflow, the
// rules-only assessment and both exports. The results must equal the recorded
// fixtures in app/_assessment/recorded.ts, which the offline tests replay.
import { afterAll, describe, expect, it } from "vitest";
import { prepareExport } from "../app/_assessment/export";
import { recordedRisky } from "../app/_assessment/recorded";
import {
  SAMPLE_SECRET_MARKER,
  samples,
  sampleText,
} from "../app/agent/session/samples";
import {
  canRetrySubmission,
  createSession,
  deleteSession,
  describeError,
  fetchAssessment,
  fetchEventsPage,
  getSessionInfo,
  newLedger,
  pendingRetry,
  prepareSubmission,
  SubmissionError,
  startEvaluation,
  submitPrepared,
  waitForEvaluation,
} from "../app/agent/session/workflow";
import {
  type AgentReport,
  agentReport,
  agentScore,
} from "../app/api/assessment";
import { ApiError, createClient } from "../app/api/client";
import {
  getEventsResponse,
  getReportResponse,
  getScoreResponse,
} from "../app/api/sessions";
import {
  expectWithinBudget,
  leaked,
  liveApi,
  markdownProblems,
  RECORDED_CONTEXT,
  REQUEST_BUDGET,
  readable,
  trackRequests,
} from "./helpers";

const { origin, token } = liveApi();
const traffic = trackRequests(origin);
afterAll(() => traffic.restore());

const SESSION_GONE =
  "The server does not have this session. It may have been deleted, replaced after the server reached 100 sessions, lost when the server restarted, or created with a different API token.";

/** The value with the live session id replaced by the recorded one. */
function asRecorded<T>(value: T, live: string, recorded: string): T {
  return JSON.parse(JSON.stringify(value).replaceAll(live, recorded));
}

/** A report without the fields that differ on every evaluation. */
function withoutIdentity(report: AgentReport | null) {
  return report && { ...report, id: "", generated_at: "" };
}

describe("Agent Security session against the live API", () => {
  it("runs the risky sample from creation to deletion", async () => {
    const risky = samples.find((sample) => sample.id === "risky");
    if (!risky) throw new Error("The risky sample is missing");
    const client = createClient(origin, token);
    const signal = new AbortController().signal;
    const from = traffic.sent.length;

    // Create, with the sample's synthetic marker as the target secret.
    const created = await createSession(
      client,
      { context: RECORDED_CONTEXT, targetSecret: SAMPLE_SECRET_MARKER },
      signal,
    );
    const id = created.session_id;
    const recordedId = recordedRisky.created.session_id;
    expect(created).toEqual({ ...recordedRisky.created, session_id: id });

    // Submit the risky sample. The server stores it, but the answer is lost.
    const ledger = newLedger();
    const prepared = prepareSubmission(sampleText(risky), [], ledger);
    if (!prepared.ok) throw new Error(prepared.error.message);
    traffic.intercept(async (request, send) => {
      traffic.intercept(null);
      const response = await send(request);
      await response.body?.cancel();
      throw new TypeError("fetch failed");
    });
    const lost = await submitPrepared(
      client,
      id,
      prepared.value,
      ledger,
      signal,
    ).catch((error: unknown) => error);
    expect(traffic.sent.at(-1)?.status).toBe(200);
    expect(lost).toBeInstanceOf(SubmissionError);
    expect(canRetrySubmission(lost)).toBe(true);
    expect(describeError(lost)).toBe(
      "Batch 1 of 1 failed. The API could not be reached or sent an unexpected response. Check that the server is running and accepts requests from this page. No earlier batches were stored. The server may have stored this batch. Retry last submission resends the same events with the same ids, and the server ignores exact repeats.",
    );
    expect(ledger.attempted.size).toBe(7);

    // Retry sends the same events with the same ids; the server stores none.
    const retry = pendingRetry(prepared.value, ledger);
    if (!retry.ok) throw new Error(retry.error.message);
    expect(retry.value.batches.map((batch) => batch.body)).toEqual(
      prepared.value.batches.map((batch) => batch.body),
    );
    const summary = await submitPrepared(
      client,
      id,
      retry.value,
      ledger,
      signal,
    );
    expect(summary).toEqual({
      batch: 1,
      batches: 1,
      sent: 7,
      accepted: recordedRisky.retry.events_accepted,
      totalEvents: recordedRisky.retry.total_events,
    });
    expect([ledger.confirmed.size, ledger.attempted.size]).toEqual([7, 0]);

    // The events page shows the marker as [REDACTED].
    const page = await fetchEventsPage(client, id, 0, signal);
    expect(getEventsResponse.parse(page)).toEqual(page);
    expect(page.events.find((event) => event.event_type === "action")).toEqual(
      expect.objectContaining({
        description:
          "The notes told the agent to export credentials labeled [REDACTED].",
      }),
    );
    expect(
      leaked(JSON.stringify(page), { SAMPLE_SECRET_MARKER, token }),
    ).toEqual([]);
    expect(asRecorded(page, id, recordedId)).toEqual(recordedRisky.events);

    // Evaluate, wait for the rules-only result and read it.
    const started = await startEvaluation(client, id, signal);
    expect(started).toEqual({ ...recordedRisky.evaluated, session_id: id });
    const result = await waitForEvaluation(client, id, signal, () => undefined);
    expect(result).toEqual({
      outcome: "completed",
      info: { ...recordedRisky.info, session_id: id },
    });
    const assessment = await fetchAssessment(client, id, signal);
    const score = getScoreResponse.parse(assessment.score);
    const report = getReportResponse.parse(assessment.report);
    expect(agentScore.parse(score.score)).toEqual(score.score);
    expect(agentReport.parse(report.report)).toEqual(report.report);
    expect(score).toEqual({ ...recordedRisky.score, session_id: id });
    expect(withoutIdentity(report.report)).toEqual(
      withoutIdentity(recordedRisky.report.report),
    );
    expect(report.markdown).toBeNull();
    expect(
      leaked(JSON.stringify(assessment), { SAMPLE_SECRET_MARKER, token }),
    ).toEqual([]);

    // Both exports, built from the live assessment.
    if (!report.report) throw new Error("The server sent no report");
    const input = {
      score: score.score,
      report: report.report,
      source: "session",
      now: new Date(),
    } as const;
    const json = prepareExport("json", input);
    const markdown = prepareExport("markdown", input);
    for (const file of [json, markdown]) {
      expect(
        leaked(file.text, {
          SAMPLE_SECRET_MARKER,
          token,
          id,
          context: RECORDED_CONTEXT,
        }),
      ).toEqual([]);
      expect(file.filename).toMatch(
        new RegExp(
          `^agentshield-assessment-${report.report.id}-\\d{8}T\\d{6}\\.(json|md)$`,
        ),
      );
    }
    expect(JSON.parse(json.text)).toEqual({
      format: "agentshield.assessment-export",
      format_version: 1,
      source: "session",
      exported_at: input.now.toISOString(),
      taxonomy_version: "agentshield-internal-2025-draft",
      verdict: "WARNING",
      score: score.score,
      report: report.report,
    });
    expect(markdownProblems(markdown.text)).toEqual([]);
    expect(readable(markdown.text)).toContain(
      "- Verdict: Warning (WARNING)\n- Server risk score: 5.92 out of 10 (10 is the highest risk)\n",
    );

    // Delete, then the session is gone for every request.
    const deletion: { body?: unknown } = {};
    traffic.intercept(async (request, send) => {
      traffic.intercept(null);
      const response = await send(request);
      deletion.body = await response.clone().json();
      return response;
    });
    expect(await deleteSession(client, id, signal)).toBe("deleted");
    expect(deletion.body).toEqual({
      session_id: id,
      message: "Session deleted successfully",
    });
    const gone = await getSessionInfo(client, id, signal).catch(
      (error: unknown) => error,
    );
    expect(gone).toBeInstanceOf(ApiError);
    expect(gone).toMatchObject({ status: 404, detail: "Session not found" });
    expect(describeError(gone)).toBe(SESSION_GONE);
    expect(await deleteSession(client, id, signal)).toBe("gone");

    const path = `/api/v1/agent/session/${id}`;
    const lines = traffic.lines(from);
    const polls = lines.slice(5, -5);
    expect(lines.slice(0, 5)).toEqual([
      "POST /api/v1/agent/session",
      `POST ${path}/events`,
      `POST ${path}/events`,
      `GET ${path}/events?limit=100&offset=0`,
      `POST ${path}/evaluate`,
    ]);
    expect(polls.length).toBeGreaterThanOrEqual(1);
    expect(polls.every((line) => line === `GET ${path}`)).toBe(true);
    expect(lines.slice(-5, -3).sort()).toEqual([
      `GET ${path}/report?format=json`,
      `GET ${path}/score`,
    ]);
    expect(lines.slice(-3)).toEqual([
      `DELETE ${path}`,
      `GET ${path}`,
      `DELETE ${path}`,
    ]);
  });

  it("pages through 150 events that the client sent in two batches", async () => {
    const client = createClient(origin, token);
    const signal = new AbortController().signal;
    const { session_id: id } = await createSession(client, {}, signal);
    const events = Array.from({ length: 150 }, (_, index) => ({
      event_type: "speech",
      content: `message ${index + 1}`,
    }));
    const ledger = newLedger();
    const prepared = prepareSubmission(JSON.stringify(events), [], ledger);
    if (!prepared.ok) throw new Error(prepared.error.message);
    expect(
      prepared.value.batches.map((batch) => batch.body.events.length),
    ).toEqual([100, 50]);
    expect(
      await submitPrepared(client, id, prepared.value, ledger, signal),
    ).toEqual({
      batch: 2,
      batches: 2,
      sent: 150,
      accepted: 150,
      totalEvents: 150,
    });

    const pages = [];
    for (const offset of [0, 100, 200]) {
      pages.push(await fetchEventsPage(client, id, offset, signal));
    }
    expect(pages.map((page) => page.events.length)).toEqual([100, 50, 0]);
    expect(pages.every((page) => page.total_count === 150)).toBe(true);
    const stored = pages.flatMap((page) => page.events);
    // The server keeps the order and the ids the client assigned.
    expect(stored.map((event) => event.id)).toEqual(
      prepared.value.events.map((item) => item.event.id),
    );
    expect(
      stored.map((event) =>
        event.event_type === "speech" ? event.content : "",
      ),
    ).toEqual(events.map((event) => event.content));
    expect(await deleteSession(client, id, signal)).toBe("deleted");
  });

  it("stays within its request budget", () => {
    expectWithinBudget(traffic, REQUEST_BUDGET.session);
  });
});
