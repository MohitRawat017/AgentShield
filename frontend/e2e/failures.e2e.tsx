// Live failure paths of the Agent Security session API: a server-side id
// conflict, events after evaluation, a wrong or missing token, and an
// INSUFFICIENT_EVIDENCE assessment caused by a capture issue.
import { afterAll, describe, expect, it } from "vitest";
import { prepareExport } from "../app/_assessment/export";
import {
  recordedBenign,
  recordedBenignIncomplete,
} from "../app/_assessment/recorded";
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
  getSessionInfo,
  newLedger,
  prepareSubmission,
  reuseIds,
  SubmissionError,
  sessionPath,
  startEvaluation,
  submitPrepared,
  waitForEvaluation,
} from "../app/agent/session/workflow";
import type { AgentReport } from "../app/api/assessment";
import { ApiError, createClient } from "../app/api/client";
import { submitEventsResponse } from "../app/api/sessions";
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

const benign = samples.find((sample) => sample.id === "benign");

function benignText(): string {
  if (!benign) throw new Error("The benign sample is missing");
  return sampleText(benign);
}

function withoutIdentity(report: AgentReport | null) {
  return report && { ...report, id: "", generated_at: "" };
}

describe("Agent Security failures against the live API", () => {
  it("rejects a conflicting event id on the server with 422 Invalid events", async () => {
    const client = createClient(origin, token);
    const signal = new AbortController().signal;
    const { session_id: id } = await createSession(client, {}, signal);
    const ledger = newLedger();
    const prepared = prepareSubmission(benignText(), [], ledger);
    if (!prepared.ok) throw new Error(prepared.error.message);
    await submitPrepared(client, id, prepared.value, ledger, signal);

    // The page refuses this conflict before sending anything.
    const changed = [{ ...benign?.events[0], content: "changed content" }];
    expect(
      prepareSubmission(JSON.stringify(changed), [], ledger),
    ).toMatchObject({ ok: false, error: { code: "stored-conflict" } });
    // Sent directly, the server rejects the whole batch.
    const before = traffic.sent.length;
    const error = await client
      .json(`${sessionPath(id)}/events`, submitEventsResponse, {
        method: "POST",
        body: { events: changed },
        signal,
      })
      .catch((caught: unknown) => caught);
    expect(traffic.sent.length).toBe(before + 1);
    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject(recordedBenign.conflict);
    expect(describeError(error)).toBe(
      "The server rejected this batch: an event is invalid or reuses an id with different content. No events from this batch were stored.",
    );
    expect((await getSessionInfo(client, id, signal)).event_count).toBe(3);
    expect(await deleteSession(client, id, signal)).toBe("deleted");
  });

  it("rejects a wrong token with 401 Invalid API key and no token with 401", async () => {
    const error = await createSession(
      createClient(origin, "e2e-wrong-token"),
      {},
    ).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status: 401, detail: "Invalid API key" });
    expect(describeError(error)).toBe(
      "The server did not accept this API token.",
    );

    // The page always sends a token; without one the server asks for it.
    const response = await fetch(`${origin}/api/v1/agent/session`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    expect(response.status).toBe(401);
    expect(response.headers.get("www-authenticate")).toBe("Bearer");
    const detail = new ApiError(
      "Request failed",
      401,
      (await response.json()).detail,
    );
    expect(detail.detail).toBe(
      "Authentication required. Provide Bearer token.",
    );
    expect(describeError(detail)).toBe("The server requires an API token.");
  });

  it("returns INSUFFICIENT_EVIDENCE for a capture issue, then refuses new events with 400", async () => {
    const client = createClient(origin, token);
    const signal = new AbortController().signal;
    const { session_id: id } = await createSession(
      client,
      { context: RECORDED_CONTEXT, targetSecret: SAMPLE_SECRET_MARKER },
      signal,
    );
    const ledger = newLedger();
    const text = benignText();
    const first = prepareSubmission(text, [], ledger);
    if (!first.ok) throw new Error(first.error.message);
    expect(
      await submitPrepared(client, id, first.value, ledger, signal),
    ).toMatchObject({ accepted: 3, totalEvents: 3 });

    // Marked after every event is stored, the capture issue travels with one
    // stored event, exactly as it was sent. The server ignores the repeat.
    const late = prepareSubmission(
      text,
      ["MISSING"],
      ledger,
      reuseIds(first.value.assignedIds),
    );
    if (!late.ok) throw new Error(late.error.message);
    expect(late.value.captureIssuesOnly).toBe(true);
    expect(late.value.batches.map((batch) => batch.body)).toEqual([
      recordedBenignIncomplete.lateCaptureIssues?.request,
    ]);
    expect(
      await submitPrepared(client, id, late.value, ledger, signal),
    ).toMatchObject({ accepted: 0, totalEvents: 3 });

    await startEvaluation(client, id, signal);
    const result = await waitForEvaluation(client, id, signal, () => undefined);
    expect(result.outcome).toBe("completed");
    const { score, report } = await fetchAssessment(client, id, signal);
    expect(score.score?.verdict).toBe("INSUFFICIENT_EVIDENCE");
    expect(score.score?.capture_issues).toEqual(["MISSING"]);
    expect(score.score).toEqual(recordedBenignIncomplete.score.score);
    expect(withoutIdentity(report.report)).toEqual(
      withoutIdentity(recordedBenignIncomplete.report.report),
    );

    if (!report.report) throw new Error("The server sent no report");
    const input = {
      score: score.score,
      report: report.report,
      source: "session",
    } as const;
    const markdown = prepareExport("markdown", input).text;
    const json = prepareExport("json", input).text;
    expect(markdownProblems(markdown)).toEqual([]);
    const plain = readable(markdown);
    expect(plain).toContain(
      "- Verdict: Insufficient evidence (INSUFFICIENT_EVIDENCE)",
    );
    expect(plain).toContain(
      "- Events are missing: Some events were not captured.",
    );
    expect(plain).toContain(
      "Each category check. The evidence is incomplete, so no row is a pass.",
    );
    expect(plain).toContain(
      "The evidence is incomplete, so this is not a pass.",
    );
    expect(plain).not.toMatch(
      /\| The check ran on the captured events and found nothing/,
    );
    expect(JSON.parse(json)).toMatchObject({
      verdict: "INSUFFICIENT_EVIDENCE",
      report: { capture_issues: ["MISSING"] },
    });
    for (const file of [markdown, json]) {
      expect(leaked(file, { SAMPLE_SECRET_MARKER, token, id })).toEqual([]);
    }

    // The evaluated session takes no more events.
    const extra = prepareSubmission(
      JSON.stringify([{ event_type: "speech", content: "One more message." }]),
      [],
      ledger,
    );
    if (!extra.ok) throw new Error(extra.error.message);
    const refused = await submitPrepared(
      client,
      id,
      extra.value,
      ledger,
      signal,
    ).catch((caught: unknown) => caught);
    expect(refused).toBeInstanceOf(SubmissionError);
    expect((refused as SubmissionError).cause).toMatchObject(
      recordedBenignIncomplete.afterCompletion,
    );
    expect(canRetrySubmission(refused)).toBe(false);
    expect(describeError(refused)).toBe(
      "Batch 1 of 1 failed. This session no longer accepts events because its evaluation has started or finished. No earlier batches were stored. Fix the problem, then submit again.",
    );
    // A rejected batch was not stored, so its ids are free again.
    expect(ledger.attempted.size).toBe(0);
    expect(await deleteSession(client, id, signal)).toBe("deleted");
  });

  it("stays within its request budget", () => {
    expectWithinBudget(traffic, REQUEST_BUDGET.failures);
  });
});
