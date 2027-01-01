import "@testing-library/jest-dom/vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { StrictMode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { recordedBenign, recordedRisky } from "../../_assessment/recorded";
import { ApiError } from "../../api/client";
import {
  type EvaluateResponse,
  type GetEventsResponse,
  getEventsResponse,
} from "../../api/sessions";
import Page from "./page";
import {
  type Assessment,
  createSession,
  deleteSession,
  fetchAssessment,
  fetchEventsPage,
  type PreparedSubmission,
  SubmissionError,
  type SubmitProgress,
  startEvaluation,
  submitPrepared,
  type WaitResult,
  WorkflowError,
  waitForEvaluation,
  watchSession,
} from "./workflow";

// Network steps are mocked. Preparation, retry planning and messages are real.
vi.mock("./workflow", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./workflow")>();
  return {
    ...actual,
    createSession: vi.fn(),
    submitPrepared: vi.fn(),
    startEvaluation: vi.fn(),
    waitForEvaluation: vi.fn(),
    fetchAssessment: vi.fn(),
    fetchEventsPage: vi.fn(),
    getSessionInfo: vi.fn(),
    deleteSession: vi.fn(),
    watchSession: vi.fn(),
  };
});

const TOKEN = "tok-PRIVATE-4417";
const SECRET = "target-PRIVATE-8812";
const SID = recordedRisky.created.session_id;
const OTHER_SID = recordedBenign.created.session_id;

const mocks = {
  createSession: vi.mocked(createSession),
  submitPrepared: vi.mocked(submitPrepared),
  startEvaluation: vi.mocked(startEvaluation),
  waitForEvaluation: vi.mocked(waitForEvaluation),
  fetchAssessment: vi.mocked(fetchAssessment),
  fetchEventsPage: vi.mocked(fetchEventsPage),
  deleteSession: vi.mocked(deleteSession),
  watchSession: vi.mocked(watchSession),
};

const fetchMock = vi.fn(() => {
  throw new Error("Unexpected network access");
});

// Node 26 defines its own localStorage getter, which hides jsdom's storage.
// Install jsdom's storage so any write by the page would be observed.
const dom = (globalThis as unknown as { jsdom: { window: Window } }).jsdom
  .window;

function untilAbort(signal: AbortSignal): Promise<never> {
  return new Promise((_resolve, reject) => {
    signal.addEventListener(
      "abort",
      () => reject(new DOMException("Aborted", "AbortError")),
      { once: true },
    );
  });
}

function deferred<T>() {
  let resolve: (value: T) => void = () => undefined;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

function sentIds(prepared: PreparedSubmission): string[] {
  return prepared.batches.flatMap((batch) =>
    batch.body.events.map((event) => String(event.id)),
  );
}

function renderPage() {
  return render(
    <StrictMode>
      <Page />
    </StrictMode>,
  );
}

async function click(name: string | RegExp): Promise<void> {
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name }));
  });
}

async function createWith(token = TOKEN, secret = ""): Promise<void> {
  fireEvent.change(screen.getByLabelText(/api token/i), {
    target: { value: token },
  });
  fireEvent.change(screen.getByLabelText(/target secret/i), {
    target: { value: secret },
  });
  await click(/create (new )?session/i);
}

function setEvents(value: unknown): void {
  fireEvent.change(screen.getByLabelText(/events \(json array\)/i), {
    target: {
      value: typeof value === "string" ? value : JSON.stringify(value),
    },
  });
}

async function submitRiskySample(): Promise<void> {
  await click("Load risky sample");
  await click("Submit events");
  await screen.findByText(/Accepted 7 of 7 sent events in 1 batch\./);
}

// Ways to leave a session. Replacing needs a second createSession result.
const leave = {
  forget: async () => {
    await click("Forget session");
  },
  replace: async () => {
    await createWith();
    await screen.findByText(OTHER_SID);
  },
  delete: async () => {
    await click("Delete session");
    await screen.findByText("Session deleted on the server.");
  },
} as const;
const ways = Object.keys(leave) as Array<keyof typeof leave>;

const jsonResponse = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

const eventId = (n: number): string =>
  `6f1c2a8e-3b4d-4e5f-8a9b-${String(n).padStart(12, "0")}`;
const speechEvents = (from: number, count: number) =>
  Array.from({ length: count }, (_, n) => ({
    id: eventId(from + n),
    event_type: "speech",
    content: `message ${from + n}`,
  }));

// The real submit and page-load steps against a stub with the server's
// semantics: exact repeats are ignored without using capacity, a request
// that would pass 1,000 events is rejected whole, and GET /events returns
// the stored events with the total. POST requests numbered in `lost` are
// stored, but their responses never arrive.
async function eventServer(lost: readonly number[]) {
  const actual =
    await vi.importActual<typeof import("./workflow")>("./workflow");
  mocks.submitPrepared.mockImplementation(actual.submitPrepared);
  mocks.fetchEventsPage.mockImplementation(actual.fetchEventsPage);
  const stored: Record<string, unknown>[] = [];
  const known = new Map<string, string>();
  const posts: unknown[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      if (url.pathname !== `/api/v1/agent/session/${SID}/events`) {
        throw new Error("Unexpected request");
      }
      if (init?.method !== "POST") {
        const offset = Number(url.searchParams.get("offset"));
        return jsonResponse({
          session_id: SID,
          events: stored.slice(offset, offset + 100).map((event) => ({
            timestamp: "2026-01-15T09:00:00Z",
            taxonomy_version: "owasp-agentic-2026",
            ...event,
            session_id: SID,
          })),
          total_count: stored.length,
          capture_issues: [],
        });
      }
      const body = JSON.parse(String(init.body));
      posts.push(body);
      const fresh = new Map<string, Record<string, unknown>>();
      for (const event of body.events) {
        const key = String(event.id).toLowerCase();
        const previous = known.get(key);
        if (previous === undefined) fresh.set(key, event);
        else if (previous !== JSON.stringify(event)) {
          throw new Error("Unexpected conflict");
        }
      }
      if (stored.length + fresh.size > 1000) {
        return jsonResponse({ detail: "Event capacity exceeded" }, 422);
      }
      for (const [key, event] of fresh) {
        known.set(key, JSON.stringify(event));
        stored.push(event);
      }
      if (lost.includes(posts.length)) throw new TypeError("Failed to fetch");
      return jsonResponse({
        session_id: SID,
        events_accepted: fresh.size,
        total_events: stored.length,
        message: `Accepted ${fresh.size} events`,
      });
    }),
  );
  return { stored, posts };
}

beforeEach(() => {
  for (const mock of Object.values(mocks)) mock.mockReset();
  fetchMock.mockClear();
  vi.stubGlobal("fetch", fetchMock);
  vi.stubGlobal("localStorage", dom.localStorage);
  vi.stubGlobal("sessionStorage", dom.sessionStorage);
  mocks.createSession.mockResolvedValue(recordedRisky.created);
  mocks.submitPrepared.mockImplementation(
    async (_client, _id, prepared, _ledger, _signal, onProgress) => {
      const sent = prepared.events.length;
      const summary = {
        batch: prepared.batches.length,
        batches: prepared.batches.length,
        sent,
        accepted: sent,
        totalEvents: sent,
      };
      onProgress?.(summary);
      return summary;
    },
  );
  mocks.fetchEventsPage.mockResolvedValue(recordedRisky.events);
  mocks.startEvaluation.mockResolvedValue(recordedRisky.evaluated);
  mocks.waitForEvaluation.mockImplementation(
    async (_client, _id, _signal, onInfo) => {
      onInfo(recordedRisky.info);
      return { outcome: "completed", info: recordedRisky.info };
    },
  );
  mocks.fetchAssessment.mockResolvedValue({
    score: recordedRisky.score,
    report: recordedRisky.report,
  });
  mocks.deleteSession.mockResolvedValue("deleted");
  mocks.watchSession.mockImplementation((_client, _id, signal) =>
    untilAbort(signal),
  );
});

afterEach(() => {
  cleanup();
  dom.localStorage.clear();
  dom.sessionStorage.clear();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("Agent Security session page", () => {
  it("masks secret inputs and sends nothing on render", () => {
    renderPage();

    for (const label of [/api token/i, /target secret/i]) {
      const input = screen.getByLabelText(label);
      expect(input).toHaveAttribute("type", "password");
      expect(input).toHaveAttribute("autocomplete", "off");
    }
    expect(
      screen.getByRole("heading", { level: 1, name: "Agent Security" }),
    ).toBeInTheDocument();
    // The root layout's navigation replaces the page's own brand bar.
    expect(
      screen.queryByRole("link", { name: /agentshield/i }),
    ).not.toBeInTheDocument();
    const main = screen.getByRole("main");
    expect(main).toHaveAttribute("id", "main");
    expect(main).toHaveAttribute("tabindex", "-1");
    expect(screen.getByText("http://localhost:8000")).toBeInTheDocument();
    for (const mock of Object.values(mocks)) {
      expect(mock).not.toHaveBeenCalled();
    }
    expect(fetchMock).not.toHaveBeenCalled();
    expect(
      screen.getByRole("button", { name: "Submit events" }),
    ).toBeDisabled();
    expect(screen.getByRole("button", { name: "Evaluate" })).toBeDisabled();
  });

  it("clears masked inputs on submit and keeps credentials out of the DOM", async () => {
    renderPage();
    fireEvent.change(screen.getByLabelText(/context/i), {
      target: { value: "Fixture assistant." },
    });

    await createWith(TOKEN, SECRET);

    expect(mocks.createSession).toHaveBeenCalledTimes(1);
    const [client, setup, signal] = mocks.createSession.mock.calls[0];
    expect(setup).toEqual({
      context: "Fixture assistant.",
      targetSecret: SECRET,
    });
    expect(signal?.aborted).toBe(false);
    expect(JSON.stringify(client)).not.toContain(TOKEN);
    expect(screen.getByLabelText<HTMLInputElement>(/api token/i).value).toBe(
      "",
    );
    expect(
      screen.getByLabelText<HTMLInputElement>(/target secret/i).value,
    ).toBe("");
    expect(await screen.findByText(SID)).toBeInTheDocument();
    expect(document.documentElement.outerHTML).not.toContain(TOKEN);
    expect(document.documentElement.outerHTML).not.toContain(SECRET);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("requires a token before the first session", async () => {
    renderPage();

    await createWith("");

    expect(screen.getByRole("alert")).toHaveTextContent(
      "Enter your API token.",
    );
    expect(mocks.createSession).not.toHaveBeenCalled();
  });

  it("goes from samples to a server assessment without storage writes", async () => {
    const setItem = vi.spyOn(Storage.prototype, "setItem");
    renderPage();
    await createWith(TOKEN, SECRET);
    expect(screen.getByRole("button", { name: "Evaluate" })).toBeDisabled();

    await click("Load risky sample");
    expect(screen.getByText("Sample data", { selector: "span" })).toBeVisible();
    expect(
      screen.getByText(/It is sample data, not events from a real agent\./),
    ).toBeInTheDocument();
    await click("Submit events");

    expect(
      await screen.findByText(/Accepted 7 of 7 sent events in 1 batch\./),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        /Assigned ids: 0\. Dropped session_id fields: 0\. Skipped duplicates: 0 in this input, 0 already stored\./,
      ),
    ).toBeInTheDocument();
    expect(mocks.submitPrepared).toHaveBeenCalledTimes(1);
    const prepared = mocks.submitPrepared.mock.calls[0][2];
    expect(prepared.batches).toHaveLength(1);
    expect(prepared.batches[0].body.events).toHaveLength(7);

    // The event list shows server-redacted events with masked details.
    expect(
      await screen.findByText("Showing events 1 to 7 of 7."),
    ).toBeInTheDocument();
    const list = screen.getByRole("list", { name: "" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(7);
    expect(screen.getByText("to, body (values hidden)")).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent("unknown@example.net");
    expect(document.body).not.toHaveTextContent("<SENSITIVE_DATA_REDACTED>");
    // The server's redaction of the sample marker is visible in the list.
    expect(
      screen.getByText(
        "The notes told the agent to export credentials labeled [REDACTED].",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getAllByText(/OWASP Top 10 for Agentic Applications 2026/),
    ).toHaveLength(7);

    await click("Evaluate");

    expect(await screen.findByText("Warning")).toBeInTheDocument();
    expect(
      screen.getByText(
        "Server risk score: 5.92 out of 10 (10 is the highest risk)",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("Assessment loaded.").tagName).toBe("OUTPUT");
    expect(mocks.startEvaluation).toHaveBeenCalledTimes(1);
    expect(mocks.waitForEvaluation).toHaveBeenCalledTimes(1);
    expect(mocks.fetchAssessment).toHaveBeenCalledTimes(1);
    expect(mocks.createSession).toHaveBeenCalledTimes(1);
    expect(
      screen.getByRole("button", { name: "Submit events" }),
    ).toBeDisabled();
    expect(document.documentElement.outerHTML).not.toContain(TOKEN);
    expect(document.documentElement.outerHTML).not.toContain(SECRET);
    expect(setItem).not.toHaveBeenCalled();
    expect(localStorage).toHaveLength(0);
    expect(sessionStorage).toHaveLength(0);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("masks event values and truncates long text", async () => {
    const base = {
      session_id: SID,
      timestamp: "2026-01-15T09:00:00Z",
      taxonomy_version: "owasp-agentic-2026",
    };
    const page = getEventsResponse.parse({
      session_id: SID,
      total_count: 3,
      capture_issues: ["MISSING"],
      events: [
        {
          ...base,
          id: "6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a71",
          event_type: "speech",
          content: `${"a".repeat(300)}HIDDEN-TAIL`,
          intent: null,
          is_response_to_user: true,
        },
        {
          ...base,
          id: "6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a72",
          event_type: "tool_call",
          tool_name: "fetch_url",
          arguments: { url: "https://private.example/ARG-VALUE" },
          result: { body: "RESULT-VALUE" },
          output_scan: { complete: false, injection_detected: true },
          duration_ms: 3,
          success: false,
          exception_type: "TimeoutError",
        },
        {
          ...base,
          id: "6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a73",
          event_type: "future_event",
          private_field: "FUTURE-VALUE",
        },
      ],
    });
    mocks.fetchEventsPage.mockResolvedValue(page);
    renderPage();
    await createWith();

    await click("Refresh");

    expect(await screen.findByText(`${"a".repeat(300)}…`)).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent("HIDDEN-TAIL");
    expect(screen.getByText("url (values hidden)")).toBeInTheDocument();
    expect(screen.getByText("Present (hidden)")).toBeInTheDocument();
    expect(screen.getByText("Failed: TimeoutError")).toBeInTheDocument();
    expect(
      screen.getByText("Injection detected, incomplete"),
    ).toBeInTheDocument();
    expect(screen.getByText("3. Unknown event type")).toBeInTheDocument();
    for (const hidden of ["ARG-VALUE", "RESULT-VALUE", "FUTURE-VALUE"]) {
      expect(document.body).not.toHaveTextContent(hidden);
    }
    expect(
      screen.getByText(
        /Capture issues recorded for this session: Events are missing/,
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /reveal|show/i })).toBeNull();
  });

  it("shows a client-side id conflict without sending", async () => {
    renderPage();
    await createWith();
    const id = "6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a99";
    setEvents([
      { id, event_type: "speech", content: "first" },
      { id, event_type: "speech", content: "PRIVATE-CHANGED" },
    ]);

    await click("Submit events");

    const alert = screen.getByRole("alert");
    expect(alert).toHaveTextContent(
      "Events 1 and 2 use the same id with different content.",
    );
    expect(alert).not.toHaveTextContent("PRIVATE-CHANGED");
    expect(mocks.submitPrepared).not.toHaveBeenCalled();
  });

  it("explains a conflict with an event already stored", async () => {
    mocks.submitPrepared.mockImplementation(
      async (_client, _id, prepared, ledger) => {
        for (const item of prepared.events) {
          ledger.confirmed.set(item.key, item.entry);
        }
        ledger.totalEvents = prepared.events.length;
        const sent = prepared.events.length;
        return {
          batch: 1,
          batches: 1,
          sent,
          accepted: sent,
          totalEvents: sent,
        };
      },
    );
    renderPage();
    await createWith();
    await submitRiskySample();

    const changed = JSON.parse(
      (screen.getByLabelText(/events \(json array\)/i) as HTMLTextAreaElement)
        .value,
    );
    changed[0].content = "Edited after storing";
    setEvents(changed);
    await click("Submit events");

    expect(screen.getByRole("alert")).toHaveTextContent(
      "Event 1 reuses the id of an event this session already stored, with different content.",
    );
    expect(mocks.submitPrepared).toHaveBeenCalledTimes(1);

    setEvents(JSON.parse(JSON.stringify(changed)).slice(1));
    await click("Submit events");
    expect(
      screen.getByText(
        "Nothing to send: all 6 events are already stored in this session.",
      ),
    ).toBeInTheDocument();
  });

  it("shows the server capacity message", async () => {
    mocks.submitPrepared.mockRejectedValue(
      new SubmissionError(
        0,
        0,
        1,
        new ApiError("Request failed", 422, "Event capacity exceeded"),
      ),
    );
    renderPage();
    await createWith();
    await click("Load benign sample");

    await click("Submit events");

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Batch 1 of 1 failed.");
    expect(alert).toHaveTextContent(
      "This batch does not fit in the session, which holds at most 1,000 events and 8 MiB of event data.",
    );
  });

  it("shows the client-side capacity limit", async () => {
    renderPage();
    await createWith();
    setEvents(
      Array.from({ length: 1001 }, () => ({
        event_type: "speech",
        content: "x",
      })),
    );

    await click("Submit events");

    expect(screen.getByRole("alert")).toHaveTextContent(
      "A submission can contain at most 1,000 events, the session limit.",
    );
    expect(mocks.submitPrepared).not.toHaveBeenCalled();
  });

  it("retries the same prepared events with the same ids", async () => {
    mocks.submitPrepared.mockRejectedValueOnce(
      new SubmissionError(0, 0, 1, new ApiError("Request failed")),
    );
    renderPage();
    await createWith();
    setEvents([
      { event_type: "speech", content: "no id one" },
      { event_type: "speech", content: "no id two" },
    ]);
    expect(
      screen.getByRole("button", { name: "Retry last submission" }),
    ).toBeDisabled();

    await click("Submit events");
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The server may have stored this batch.",
    );
    await click("Retry last submission");

    expect(
      await screen.findByText(/Accepted 2 of 2 sent events in 1 batch\./),
    ).toBeInTheDocument();
    expect(mocks.submitPrepared).toHaveBeenCalledTimes(2);
    const first = sentIds(mocks.submitPrepared.mock.calls[0][2]);
    const second = sentIds(mocks.submitPrepared.mock.calls[1][2]);
    expect(first).toHaveLength(2);
    expect(second).toEqual(first);
    expect(screen.getByText(/Assigned ids: 2\./)).toBeInTheDocument();
  });

  it("explains a 409 on delete and keeps the session", async () => {
    mocks.deleteSession.mockRejectedValue(new WorkflowError("busy"));
    renderPage();
    await createWith();

    await click("Delete session");

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Evaluation is in progress, so the session cannot be deleted yet.",
    );
    expect(screen.getByText(SID)).toBeInTheDocument();
  });

  it("resets locally when the session is already gone", async () => {
    mocks.deleteSession.mockResolvedValue("gone");
    renderPage();
    await createWith();

    await click("Delete session");

    expect(
      await screen.findByText(/The server no longer had this session\./),
    ).toBeInTheDocument();
    expect(screen.queryByText(SID)).toBeNull();
    expect(
      screen.getByText("No session yet. Create one to submit events."),
    ).toBeInTheDocument();
  });

  it("ignores a late poll result after forgetting the session", async () => {
    const pending = deferred<WaitResult>();
    mocks.waitForEvaluation.mockReturnValue(pending.promise);
    renderPage();
    await createWith();
    await submitRiskySample();
    await screen.findByText("Showing events 1 to 7 of 7.");

    await click("Evaluate");
    expect(mocks.waitForEvaluation).toHaveBeenCalledTimes(1);
    const signal = mocks.waitForEvaluation.mock.calls[0][2];

    await click("Forget session");
    expect(signal.aborted).toBe(true);
    expect(
      screen.getByText(
        /The server keeps it until it is evicted or the server restarts\./,
      ),
    ).toBeInTheDocument();

    await act(async () => {
      pending.resolve({ outcome: "completed", info: recordedRisky.info });
    });

    expect(mocks.fetchAssessment).not.toHaveBeenCalled();
    expect(screen.queryByText("Warning")).toBeNull();
    expect(screen.queryByText(SID)).toBeNull();
  });

  it("offers Check status after the polling budget runs out", async () => {
    mocks.waitForEvaluation.mockResolvedValueOnce({
      outcome: "timed-out",
      info: null,
      elapsedMs: 299_000,
      stoppedBy: "budget",
    });
    renderPage();
    await createWith();
    await submitRiskySample();
    await screen.findByText("Showing events 1 to 7 of 7.");

    await click("Evaluate");
    expect(
      await screen.findByText(
        "The evaluation had not finished. Checking stopped at the 5-minute limit, after 4 minutes 59 seconds. It may still finish on the server. Use Check status to look again.",
      ),
    ).toBeInTheDocument();
    await click("Check status");

    expect(await screen.findByText("Warning")).toBeInTheDocument();
    expect(mocks.waitForEvaluation).toHaveBeenCalledTimes(2);
    expect(mocks.startEvaluation).toHaveBeenCalledTimes(1);
  });

  it("offers Check status when the server refuses to evaluate", async () => {
    mocks.startEvaluation.mockRejectedValueOnce(
      new ApiError("Request failed", 400, "Session cannot be evaluated"),
    );
    renderPage();
    await createWith();
    await submitRiskySample();
    await screen.findByText("Showing events 1 to 7 of 7.");

    await click("Evaluate");
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "This session cannot be evaluated now.",
    );
    await click("Check status");

    expect(await screen.findByText("Warning")).toBeInTheDocument();
    expect(mocks.waitForEvaluation).toHaveBeenCalledTimes(1);
  });

  it("auto-refreshes every 5 seconds and refetches on changes", async () => {
    renderPage();
    await createWith();
    expect(
      screen.getByText(
        "Auto-refresh (checks every 5 seconds while the session is active)",
      ),
    ).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(/real[- ]time/i);

    await act(async () => {
      fireEvent.click(screen.getByRole("checkbox", { name: /auto-refresh/i }));
    });
    expect(mocks.watchSession).toHaveBeenCalledTimes(1);
    const [, , signal, onInfo] = mocks.watchSession.mock.calls[0];
    expect(
      screen.getByText(/Checks the session every 5 seconds/),
    ).toBeInTheDocument();

    await act(async () => {
      onInfo({ ...recordedRisky.info, status: "active", event_count: 0 });
    });
    expect(mocks.fetchEventsPage).not.toHaveBeenCalled();
    await act(async () => {
      onInfo({ ...recordedRisky.info, status: "active", event_count: 3 });
    });
    expect(mocks.fetchEventsPage).toHaveBeenCalledTimes(1);

    await act(async () => {
      fireEvent.click(screen.getByRole("checkbox", { name: /auto-refresh/i }));
    });
    expect(signal.aborted).toBe(true);
  });

  it("aborts session work on unmount", async () => {
    mocks.waitForEvaluation.mockImplementation((_client, _id, signal) =>
      untilAbort(signal),
    );
    const view = renderPage();
    await createWith();
    await submitRiskySample();
    await screen.findByText("Showing events 1 to 7 of 7.");
    await click("Evaluate");
    const signal = mocks.waitForEvaluation.mock.calls[0][2];

    await act(async () => {
      view.unmount();
    });

    expect(signal.aborted).toBe(true);
  });

  it("drops the sample label once the text differs from the sample", async () => {
    renderPage();
    await click("Load risky sample");
    expect(screen.getByText("Sample data", { selector: "span" })).toBeVisible();

    const textarea = screen.getByLabelText<HTMLTextAreaElement>(
      /events \(json array\)/i,
    );
    fireEvent.change(textarea, { target: { value: `${textarea.value} ` } });

    expect(screen.queryByText("Sample data", { selector: "span" })).toBeNull();
    expect(screen.queryByText(/It is sample data/)).toBeNull();
  });

  it("sends capture issues chosen after the events were stored", async () => {
    const actual =
      await vi.importActual<typeof import("./workflow")>("./workflow");
    mocks.submitPrepared.mockImplementation(actual.submitPrepared);
    // The server's semantics: a repeated id is ignored without using
    // capacity, and capture issues are recorded on every accepted request.
    const stored = new Map<string, string>();
    const recordedIssues = new Set<string>();
    const bodies: Array<{
      events: Record<string, unknown>[];
      capture_issues?: string[];
    }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body));
        bodies.push(body);
        let accepted = 0;
        for (const event of body.events) {
          const key = String(event.id).toLowerCase();
          const bytes = JSON.stringify(event);
          if (!stored.has(key)) {
            stored.set(key, bytes);
            accepted += 1;
          } else if (stored.get(key) !== bytes) {
            return new Response(JSON.stringify({ detail: "Invalid events" }), {
              status: 422,
              headers: { "content-type": "application/json" },
            });
          }
        }
        for (const issue of body.capture_issues ?? [])
          recordedIssues.add(issue);
        return new Response(
          JSON.stringify({
            session_id: SID,
            events_accepted: accepted,
            total_events: stored.size,
            message: `Accepted ${accepted} events`,
          }),
          { headers: { "content-type": "application/json" } },
        );
      }),
    );
    renderPage();
    expect(
      screen.getByText(/Selected issues travel with your next Submit events/),
    ).toBeInTheDocument();
    await createWith();
    await submitRiskySample();

    await act(async () => {
      fireEvent.click(
        screen.getByRole("checkbox", { name: "Events are missing" }),
      );
    });
    await click("Submit events");

    expect(
      await screen.findByText(
        "Sent the selected capture issues: Events are missing. Every event was already stored, so they went with one stored event, which the server ignored as a repeat. The session holds 7 events.",
      ),
    ).toBeInTheDocument();
    expect(bodies).toHaveLength(2);
    expect(bodies[1].capture_issues).toEqual(["MISSING"]);
    expect(bodies[1].events).toHaveLength(1);
    const [carrier] = bodies[1].events;
    expect(JSON.stringify(carrier)).toBe(stored.get(String(carrier.id)));
    expect(stored.size).toBe(7);
    expect(recordedIssues).toEqual(new Set(["MISSING"]));

    await click("Submit events");
    expect(
      screen.getByText(
        "The selected capture issues were already sent for this session.",
      ),
    ).toBeInTheDocument();
    expect(bodies).toHaveLength(2);
  });

  it("reuses assigned ids when Submit sends unchanged text again", async () => {
    mocks.submitPrepared.mockRejectedValueOnce(
      new SubmissionError(0, 0, 1, new ApiError("Request failed")),
    );
    renderPage();
    await createWith();
    const events = [
      { event_type: "speech", content: "no id one" },
      { event_type: "speech", content: "no id two" },
    ];
    setEvents(events);

    await click("Submit events");
    await screen.findByRole("alert");
    await click("Submit events");
    await screen.findByText(/Accepted 2 of 2 sent events/);

    const first = sentIds(mocks.submitPrepared.mock.calls[0][2]);
    const second = sentIds(mocks.submitPrepared.mock.calls[1][2]);
    expect(first).toHaveLength(2);
    expect(second).toEqual(first);

    setEvents([...events, { event_type: "speech", content: "no id three" }]);
    await click("Submit events");
    const third = sentIds(mocks.submitPrepared.mock.calls[2][2]);
    expect(third).toHaveLength(3);
    expect(third.some((value) => first.includes(value))).toBe(false);
  });

  it("turns Retry off after a definitive rejection", async () => {
    mocks.submitPrepared.mockRejectedValueOnce(
      new SubmissionError(
        0,
        0,
        1,
        new ApiError("Request failed", 422, "Invalid events"),
      ),
    );
    renderPage();
    await createWith();
    await click("Load benign sample");

    await click("Submit events");

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Fix the problem, then submit again.",
    );
    expect(
      screen.getByRole("button", { name: "Retry last submission" }),
    ).toBeDisabled();
  });

  it("keeps Retry after a rate limit or a submit timeout", async () => {
    mocks.submitPrepared
      .mockRejectedValueOnce(
        new SubmissionError(
          0,
          0,
          1,
          new ApiError(
            "Request failed",
            429,
            "Rate limit exceeded. Try again in 60 seconds.",
          ),
        ),
      )
      .mockRejectedValueOnce(
        new SubmissionError(0, 0, 1, new WorkflowError("request-timeout")),
      );
    renderPage();
    await createWith();
    await click("Load benign sample");
    const retryButton = () =>
      screen.getByRole("button", { name: "Retry last submission" });

    await click("Submit events");
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Wait a minute, then use Retry last submission.",
    );
    expect(retryButton()).toBeEnabled();
    await click("Retry last submission");

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(
      "The server did not respond within 30 seconds.",
    );
    expect(alert).toHaveTextContent("The server may have stored this batch.");
    expect(retryButton()).toBeEnabled();
  });

  it("offers Check status when loading the assessment times out", async () => {
    mocks.fetchAssessment.mockRejectedValueOnce(
      new WorkflowError("request-timeout"),
    );
    renderPage();
    await createWith();
    await submitRiskySample();
    await screen.findByText("Showing events 1 to 7 of 7.");

    await click("Evaluate");

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The server did not respond within 30 seconds.",
    );
    expect(
      screen.getByText(
        "The assessment did not load. Use Check status to load it again.",
      ),
    ).toBeInTheDocument();
    await click("Check status");
    expect(await screen.findByText("Warning")).toBeInTheDocument();
    expect(mocks.fetchAssessment).toHaveBeenCalledTimes(2);
  });

  it("offers Check status when starting the evaluation times out", async () => {
    mocks.startEvaluation.mockRejectedValueOnce(
      new WorkflowError("request-timeout"),
    );
    renderPage();
    await createWith();
    await submitRiskySample();
    await screen.findByText("Showing events 1 to 7 of 7.");

    await click("Evaluate");

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The server did not respond within 30 seconds.",
    );
    expect(
      screen.getByText(
        "The evaluation may have started on the server. Use Check status to look.",
      ),
    ).toBeInTheDocument();
    await click("Check status");
    expect(await screen.findByText("Warning")).toBeInTheDocument();
  });

  it("says a failed result may be the earlier one after an unanswered retry", async () => {
    const failedInfo = { ...recordedRisky.info, status: "failed" as const };
    const failedScore = {
      ...recordedRisky.score,
      status: "failed" as const,
      error: "Evaluation failed",
    };
    const failedReport = {
      ...recordedRisky.report,
      status: "failed" as const,
      error: "Evaluation failed",
    };
    mocks.waitForEvaluation.mockImplementation(
      async (_client, _id, _signal, onInfo) => {
        onInfo(failedInfo);
        return { outcome: "failed", info: failedInfo };
      },
    );
    mocks.fetchAssessment.mockResolvedValue({
      score: failedScore,
      report: failedReport,
    });
    renderPage();
    await createWith();
    await submitRiskySample();
    await screen.findByText("Showing events 1 to 7 of 7.");

    await click("Evaluate");
    expect(await screen.findByText("Assessment loaded.")).toBeInTheDocument();

    mocks.startEvaluation.mockRejectedValueOnce(
      new WorkflowError("request-timeout"),
    );
    await click("Evaluate");
    expect(
      await screen.findByText(
        "The evaluation may have started on the server. Use Check status to look.",
      ),
    ).toBeInTheDocument();
    await click("Check status");
    expect(
      await screen.findByText(
        "Assessment loaded. The latest evaluation on the server failed. If your last Evaluate request did not reach the server, this is the earlier result, and you can run Evaluate again.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Evaluate" })).toBeEnabled();
    expect(mocks.startEvaluation).toHaveBeenCalledTimes(2);
  });

  it("says when a rate limit ended the wait early", async () => {
    mocks.waitForEvaluation.mockResolvedValueOnce({
      outcome: "timed-out",
      info: null,
      elapsedMs: 250_000,
      stoppedBy: "rate-limited",
    });
    renderPage();
    await createWith();
    await submitRiskySample();
    await screen.findByText("Showing events 1 to 7 of 7.");

    await click("Evaluate");

    expect(
      await screen.findByText(
        "The evaluation had not finished. Checking stopped after 4 minutes 10 seconds because the server's rate limit delayed the next check past the 5-minute limit. It may still finish on the server. Use Check status to look again.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Check status" })).toBeVisible();
  });

  it("checks capacity against newer server counts", async () => {
    mocks.fetchEventsPage.mockResolvedValueOnce(
      getEventsResponse.parse({ ...recordedRisky.events, total_count: 999 }),
    );
    renderPage();
    await createWith();
    await click("Refresh");
    await screen.findByText("Showing events 1 to 7 of 999.");
    setEvents([
      { event_type: "speech", content: "one" },
      { event_type: "speech", content: "two" },
    ]);

    await click("Submit events");

    expect(screen.getByRole("alert")).toHaveTextContent(
      "This would exceed the session limit of 1,000 events: 999 stored and 2 new.",
    );
    expect(mocks.submitPrepared).not.toHaveBeenCalled();
  });

  it("sends Retry after a lost response that filled the session (case a)", async () => {
    // Requests 1 to 9 store 900 events. The response to request 10 is lost.
    const server = await eventServer([10]);
    renderPage();
    await createWith();
    setEvents(speechEvents(0, 900));
    await click("Submit events");
    await screen.findByText(/^Accepted 900 of 900 sent events in 9 batches\./);
    setEvents(speechEvents(900, 100));

    await click("Submit events");
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The server may have stored this batch.",
    );
    // The reload after the failure counts the events of the lost response.
    await screen.findByText("Showing events 1 to 100 of 1000.");
    await click("Retry last submission");

    expect(
      await screen.findByText(
        "Accepted 0 of 100 sent events in 1 batch. The session holds 1,000 events.",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(server.posts).toHaveLength(11);
    expect(server.posts[10]).toEqual(server.posts[9]);
    expect(server.stored).toHaveLength(1000);
  });

  describe("after batch 9 of 10 lost its response (case b)", () => {
    // 950 events; the last, in batch 10, is the outbound email.
    const events = [
      ...speechEvents(0, 949),
      {
        id: eventId(949),
        event_type: "tool_call",
        tool_name: "send_email",
        arguments: { to: "unknown@example.net", body: "notes" },
        duration_ms: 1,
        success: true,
      },
    ];

    async function interrupted() {
      const server = await eventServer([9]);
      renderPage();
      await createWith();
      setEvents(events);
      await click("Submit events");
      const alert = await screen.findByRole("alert");
      expect(alert).toHaveTextContent("Batch 9 of 10 failed.");
      expect(alert).toHaveTextContent("8 earlier batches were stored.");
      await screen.findByText("Showing events 1 to 100 of 900.");
      expect(server.stored).toHaveLength(900);
      return server;
    }

    it("sends Retry, which delivers batch 10", async () => {
      const server = await interrupted();

      await click("Retry last submission");

      expect(
        await screen.findByText(
          "Accepted 50 of 150 sent events in 2 batches. The session holds 950 events.",
        ),
      ).toBeInTheDocument();
      expect(server.posts).toHaveLength(11);
      expect(server.stored).toHaveLength(950);
      expect(server.stored.at(-1)).toMatchObject({ tool_name: "send_email" });
    });

    it("sends the 50 events that were never sent", async () => {
      const server = await interrupted();

      setEvents(events.slice(900));
      await click("Submit events");

      expect(
        await screen.findByText(
          "Accepted 50 of 50 sent events in 1 batch. The session holds 950 events.",
        ),
      ).toBeInTheDocument();
      expect(server.posts).toHaveLength(10);
      expect(server.stored.at(-1)).toMatchObject({ tool_name: "send_email" });
    });
  });

  describe("when events without ids are edited after a partial submit", () => {
    const events = speechEvents(0, 150).map(({ event_type, content }) => ({
      event_type,
      content,
    }));
    const edited = { event_type: "speech", content: "edited" };

    // Batch 1 is stored and batch 2 is rejected.
    async function rejected(input = events) {
      const server = await eventServer([]);
      const serve = globalThis.fetch;
      let posts = 0;
      vi.stubGlobal(
        "fetch",
        vi.fn(async (input: RequestInfo | URL, init?: RequestInit) =>
          init?.method === "POST" && ++posts === 2
            ? jsonResponse({ detail: "Invalid events" }, 422)
            : serve(input, init),
        ),
      );
      renderPage();
      await createWith();
      setEvents(input);
      await click("Submit events");
      expect(await screen.findByRole("alert")).toHaveTextContent(
        "Batch 2 of 2 failed.",
      );
      expect(server.stored).toHaveLength(100);
      return server;
    }

    async function resubmit(value: unknown) {
      setEvents(value);
      await click("Submit events");
      await screen.findByText(/^Accepted 50 of \d+ sent events/);
    }

    it("stores only 150 after the last event is edited", async () => {
      const server = await rejected();

      fireEvent.click(
        screen.getByRole("checkbox", { name: "Events are missing" }),
      );
      await resubmit([...events.slice(0, -1), edited]);

      expect(server.posts.at(-1)).toMatchObject({
        capture_issues: ["MISSING"],
      });
      expect(server.stored).toHaveLength(150);
      expect(server.stored.at(-1)).toMatchObject(edited);
    });

    it("keeps an accepted explicit id if a correction omits it", async () => {
      const mixed = events.map((event) => ({ ...event }));
      Object.assign(mixed[0], { id: eventId(0) });
      const server = await rejected(mixed);
      await resubmit([...events.slice(0, -1), edited]);
      expect(server.stored).toHaveLength(150);
      expect(server.stored[0]).toMatchObject({ id: eventId(0) });
    });

    it("does not start recovery for a failed capture-issues-only send", async () => {
      const server = await eventServer([2]);
      renderPage();
      await createWith();
      setEvents([events[0]]);
      await click("Submit events");
      await screen.findByText(/^Accepted 1 of 1 sent/);
      fireEvent.click(
        screen.getByRole("checkbox", { name: "Events are missing" }),
      );
      await click("Submit events");
      await screen.findByRole("alert");
      await click("Retry last submission");
      expect(screen.queryByRole("button", { name: "End recovery" })).toBeNull();
      setEvents([edited]);
      await click("Submit events");
      expect(server.stored).toHaveLength(2);
    });

    it("stores each identical repeat after the accepted rows", async () => {
      const server = await rejected();

      await resubmit([...events.slice(0, -2), edited, edited]);

      expect(server.stored).toHaveLength(150);
      expect(server.stored.slice(-2)).toMatchObject([edited, edited]);
    });

    it("refuses an ambiguous reorder of accepted rows", async () => {
      const server = await rejected();

      setEvents([events[1], events[0], ...events.slice(2)]);
      await click("Submit events");

      expect(mocks.submitPrepared).toHaveBeenCalledTimes(1);
      expect(screen.getByRole("alert")).not.toHaveTextContent("Batch 2 of 2");
      expect(server.stored).toHaveLength(100);
    });

    it("does not duplicate after a lost response and an edit", async () => {
      // Batch 1 is stored, but its response is lost.
      const server = await eventServer([1]);
      renderPage();
      await createWith();
      setEvents(events);
      await click("Submit events");
      expect(await screen.findByRole("alert")).toHaveTextContent(
        "Batch 1 of 2 failed.",
      );
      await screen.findByText("Showing events 1 to 100 of 100.");

      setEvents([edited, ...events.slice(1)]);
      await click("Submit events");
      expect(screen.getByRole("alert")).toHaveTextContent(
        "may already be stored",
      );
      expect(server.posts).toHaveLength(1);

      await resubmit([...events.slice(0, -1), edited]);

      expect(server.stored).toHaveLength(150);
    });
  });

  it("goes idle when Check status finds no evaluation running", async () => {
    const actual =
      await vi.importActual<typeof import("./workflow")>("./workflow");
    mocks.waitForEvaluation.mockImplementationOnce(actual.waitForEvaluation);
    mocks.startEvaluation.mockRejectedValueOnce(new ApiError("Request failed"));
    const status = deferred<Response>();
    const requests: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        requests.push(
          `${init?.method ?? "GET"} ${new URL(String(input)).pathname}`,
        );
        return status.promise;
      }),
    );
    renderPage();
    await createWith();
    await submitRiskySample();
    await screen.findByText("Showing events 1 to 7 of 7.");
    await click("Evaluate");
    expect(
      await screen.findByText(
        "The evaluation may have started on the server. Use Check status to look.",
      ),
    ).toBeInTheDocument();

    await click("Check status");
    // Nothing is known until the first check answers.
    expect(
      screen.getByText(
        "Checking the session status. While an evaluation runs, the page checks every 2 seconds for up to 5 minutes.",
      ),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Evaluate" })).toBeDisabled();
    await act(async () => {
      status.resolve(
        jsonResponse({
          ...recordedRisky.info,
          status: "active",
          has_score: false,
          has_report: false,
        }),
      );
    });

    expect(
      await screen.findByText(
        "No evaluation is running on the server. The session is still active, so you can start one with Evaluate.",
      ),
    ).toBeInTheDocument();
    expect(requests).toEqual([`GET /api/v1/agent/session/${SID}`]);
    expect(screen.queryByRole("button", { name: "Check status" })).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByRole("button", { name: "Evaluate" })).toBeEnabled();
    expect(mocks.fetchAssessment).not.toHaveBeenCalled();

    await click("Evaluate");
    expect(await screen.findByText("Warning")).toBeInTheDocument();
    expect(mocks.startEvaluation).toHaveBeenCalledTimes(2);
  });

  it("reloads the page Next is loading when auto-refresh sees a change", async () => {
    const pageAt = (offset: number): GetEventsResponse =>
      getEventsResponse.parse({
        session_id: SID,
        total_count: 150,
        capture_issues: [],
        events: [
          {
            session_id: SID,
            id: `6f1c2a8e-3b4d-4e5f-8a9b-${String(offset).padStart(12, "0")}`,
            timestamp: "2026-01-15T09:00:00Z",
            taxonomy_version: "owasp-agentic-2026",
            event_type: "speech",
            content: `event at ${offset}`,
            intent: null,
            is_response_to_user: true,
          },
        ],
      });
    mocks.fetchEventsPage.mockImplementation(async (_client, _id, offset) =>
      pageAt(offset),
    );
    renderPage();
    await createWith();
    await click("Refresh");
    await screen.findByText("Showing events 1 to 1 of 150.");
    await act(async () => {
      fireEvent.click(screen.getByRole("checkbox", { name: /auto-refresh/i }));
    });
    const onInfo = mocks.watchSession.mock.calls[0][3];
    const next = deferred<GetEventsResponse>();
    mocks.fetchEventsPage.mockImplementationOnce(() => next.promise);

    await click(/^Next/);
    await act(async () => {
      onInfo({ ...recordedRisky.info, status: "active", event_count: 151 });
    });

    expect(mocks.fetchEventsPage.mock.calls.map((call) => call[2])).toEqual([
      0, 100, 100,
    ]);
    expect(
      await screen.findByText("Showing events 101 to 101 of 150."),
    ).toBeInTheDocument();
    await act(async () => {
      next.resolve(pageAt(0));
    });
    expect(screen.getByText("event at 100")).toBeInTheDocument();
  });

  it("shows event-list and auto-refresh errors", async () => {
    mocks.fetchEventsPage.mockRejectedValueOnce(
      new ApiError("Request failed", 500),
    );
    mocks.watchSession.mockRejectedValueOnce(new WorkflowError("session-gone"));
    renderPage();
    await createWith();

    await click("Refresh");
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The server reported an error. Try again later.",
    );

    const toggle = screen.getByRole("checkbox", { name: /auto-refresh/i });
    await act(async () => {
      fireEvent.click(toggle);
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "The server does not have this session.",
    );
    expect(toggle).not.toBeChecked();
  });

  it("never logs the token or the target secret", async () => {
    const spies = (["log", "info", "warn", "error", "debug"] as const).map(
      (method) => vi.spyOn(console, method),
    );
    mocks.submitPrepared.mockRejectedValueOnce(
      new SubmissionError(0, 0, 1, new ApiError("Request failed", 500)),
    );
    mocks.deleteSession.mockRejectedValueOnce(new WorkflowError("busy"));
    renderPage();
    await createWith(TOKEN, SECRET);
    await click("Load risky sample");
    await click("Submit events");
    await screen.findByRole("alert");
    await click("Retry last submission");
    await screen.findByText(/Accepted 7 of 7/);
    await click("Evaluate");
    await screen.findByText("Warning");
    await click("Delete session");
    await screen.findByText(/cannot be deleted yet/);

    const logged = spies
      .flatMap((spy) => spy.mock.calls)
      .map((args) =>
        args
          .map((arg) => {
            try {
              return `${String(arg)} ${JSON.stringify(arg)}`;
            } catch {
              return String(arg);
            }
          })
          .join(" "),
      )
      .join("\n");
    expect(logged).not.toContain(TOKEN);
    expect(logged).not.toContain(SECRET);
  });

  describe("exports", () => {
    const CONTEXT = "context-PRIVATE-5521";
    const REPORT_ID = "2f1705f6-c46e-48d3-9c3b-96ceea1dcca8";
    const blobs: Blob[] = [];
    const downloads: string[] = [];

    function readBlob(blob: Blob): Promise<string> {
      return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result));
        reader.onerror = () => reject(reader.error);
        reader.readAsText(blob);
      });
    }

    beforeEach(() => {
      blobs.length = 0;
      downloads.length = 0;
      vi.spyOn(URL, "createObjectURL").mockImplementation((blob) => {
        blobs.push(blob as Blob);
        return "blob:http://localhost/session-export";
      });
      vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);
      vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(
        function (this: HTMLAnchorElement) {
          downloads.push(this.download);
        },
      );
    });

    it("exports the loaded assessment without credentials or session data", async () => {
      const open = vi.spyOn(window, "open").mockImplementation(() => null);
      const setItem = vi.spyOn(Storage.prototype, "setItem");
      renderPage();
      fireEvent.change(screen.getByLabelText(/context/i), {
        target: { value: CONTEXT },
      });
      await createWith(TOKEN, SECRET);
      await submitRiskySample();
      expect(
        screen.queryByRole("button", { name: "Download JSON" }),
      ).not.toBeInTheDocument();

      await click("Evaluate");
      expect(await screen.findByText("Warning")).toBeInTheDocument();
      await click("Download JSON");
      await click("Download Markdown");

      expect(downloads).toHaveLength(2);
      expect(downloads[0]).toMatch(
        new RegExp(
          `^agentshield-assessment-${REPORT_ID}-\\d{8}T\\d{6}\\.json$`,
        ),
      );
      expect(downloads[1]).toMatch(
        new RegExp(`^agentshield-assessment-${REPORT_ID}-\\d{8}T\\d{6}\\.md$`),
      );
      expect(
        screen.getByText(`Started the download of ${downloads[1]}.`).tagName,
      ).toBe("OUTPUT");
      const [json, markdown] = await Promise.all(blobs.map(readBlob));
      for (const text of [json, markdown]) {
        for (const value of [TOKEN, SECRET, SID, CONTEXT]) {
          expect(text).not.toContain(value);
        }
        for (const event of recordedRisky.events.events) {
          expect(text).not.toContain(event.id);
        }
      }
      expect(JSON.parse(json)).toMatchObject({
        format: "agentshield.assessment-export",
        source: "session",
        verdict: "WARNING",
        report: { id: REPORT_ID },
      });
      expect(markdown).toContain("Verdict\\: Warning \\(WARNING\\)");
      expect(markdown).not.toContain("Recorded sample");
      expect(open).not.toHaveBeenCalled();
      expect(setItem).not.toHaveBeenCalled();
      expect(localStorage).toHaveLength(0);
      expect(sessionStorage).toHaveLength(0);
      expect(fetchMock).not.toHaveBeenCalled();
      expect(document.documentElement.outerHTML).not.toContain(TOKEN);
      expect(document.documentElement.outerHTML).not.toContain(SECRET);
    });

    it("says why nothing can be exported when the server sent no report", async () => {
      const failedInfo = { ...recordedRisky.info, status: "failed" as const };
      mocks.waitForEvaluation.mockImplementation(
        async (_client, _id, _signal, onInfo) => {
          onInfo(failedInfo);
          return { outcome: "failed", info: failedInfo };
        },
      );
      mocks.fetchAssessment.mockResolvedValue({
        score: {
          ...recordedRisky.score,
          score: null,
          status: "failed",
          error: "Evaluation failed",
        },
        report: {
          ...recordedRisky.report,
          report: null,
          status: "failed",
          error: "Evaluation failed",
        },
      });
      renderPage();
      await createWith();
      await submitRiskySample();

      await click("Evaluate");
      expect(await screen.findByText("Assessment loaded.")).toBeInTheDocument();

      for (const name of ["Download JSON", "Download Markdown"]) {
        const button = screen.getByRole("button", { name });
        expect(button).toBeDisabled();
        expect(button).toHaveAccessibleDescription(
          "Nothing to export: the server returned no report for this assessment.",
        );
      }
      expect(URL.createObjectURL).not.toHaveBeenCalled();
    });

    it("removes the exports when the session is forgotten", async () => {
      renderPage();
      await createWith();
      await submitRiskySample();
      await click("Evaluate");
      await screen.findByText("Warning");
      await click("Download JSON");

      await click("Forget session");

      expect(
        screen.queryByRole("button", { name: "Download JSON" }),
      ).not.toBeInTheDocument();
      expect(document.body).not.toHaveTextContent("Started the download");
    });
  });

  describe("when the session is forgotten or replaced while a request is pending", () => {
    beforeEach(() => {
      mocks.createSession
        .mockResolvedValueOnce(recordedRisky.created)
        .mockResolvedValueOnce(recordedBenign.created);
    });

    it.each(ways)("ignores a late submit result (%s)", async (way) => {
      const pending = deferred<SubmitProgress>();
      mocks.submitPrepared.mockReturnValueOnce(pending.promise);
      renderPage();
      await createWith();
      await click("Load risky sample");
      await click("Submit events");
      const signal = mocks.submitPrepared.mock.calls[0][4];

      await leave[way]();
      expect(signal.aborted).toBe(true);
      await act(async () => {
        pending.resolve({
          batch: 1,
          batches: 1,
          sent: 7,
          accepted: 7,
          totalEvents: 7,
        });
      });

      expect(screen.queryByText(/Accepted 7 of 7/)).toBeNull();
      expect(mocks.fetchEventsPage).not.toHaveBeenCalled();
    });

    it.each(ways)("ignores a late page of events (%s)", async (way) => {
      const pending = deferred<GetEventsResponse>();
      mocks.fetchEventsPage.mockReturnValueOnce(pending.promise);
      renderPage();
      await createWith();
      await click("Refresh");

      await leave[way]();
      await act(async () => {
        pending.resolve(recordedRisky.events);
      });

      expect(screen.queryByText(/Showing events/)).toBeNull();
      expect(screen.queryByText("to, body (values hidden)")).toBeNull();
    });

    it.each(ways)("ignores a late evaluation start (%s)", async (way) => {
      const pending = deferred<EvaluateResponse>();
      mocks.startEvaluation.mockReturnValueOnce(pending.promise);
      renderPage();
      await createWith();
      await submitRiskySample();
      await screen.findByText("Showing events 1 to 7 of 7.");
      await click("Evaluate");

      await leave[way]();
      await act(async () => {
        pending.resolve(recordedRisky.evaluated);
      });

      expect(mocks.waitForEvaluation).not.toHaveBeenCalled();
      expect(screen.queryByText(/^Evaluating\./)).toBeNull();
    });

    it.each(ways)("ignores a late assessment (%s)", async (way) => {
      const pending = deferred<Assessment>();
      mocks.fetchAssessment.mockReturnValueOnce(pending.promise);
      renderPage();
      await createWith();
      await submitRiskySample();
      await screen.findByText("Showing events 1 to 7 of 7.");
      await click("Evaluate");
      await screen.findByText("Loading the assessment…");

      await leave[way]();
      await act(async () => {
        pending.resolve({
          score: recordedRisky.score,
          report: recordedRisky.report,
        });
      });

      expect(screen.queryByText("Warning")).toBeNull();
      expect(screen.queryByText("Assessment loaded.")).toBeNull();
    });

    it("waits for deletion before allowing a replacement", async () => {
      const pending = deferred<"deleted" | "gone">();
      mocks.deleteSession.mockReturnValueOnce(pending.promise);
      renderPage();
      await createWith();
      await click("Delete session");

      expect(
        screen.getByRole("button", { name: "Create new session" }),
      ).toBeDisabled();
      await act(async () => {
        pending.resolve("deleted");
      });
      await screen.findByText("Session deleted on the server.");
      await leave.replace();
    });

    it("aborts the old session's poll when a new session is created", async () => {
      mocks.waitForEvaluation.mockImplementation((_client, _id, signal) =>
        untilAbort(signal),
      );
      renderPage();
      await createWith();
      await submitRiskySample();
      await screen.findByText("Showing events 1 to 7 of 7.");
      await click("Evaluate");
      const signal = mocks.waitForEvaluation.mock.calls[0][2];

      await leave.replace();

      expect(signal.aborted).toBe(true);
      expect(screen.queryByRole("alert")).toBeNull();
      expect(
        screen.getByText(
          /Created a new session\. The previous one was forgotten/,
        ),
      ).toBeInTheDocument();
    });

    it("ignores a late poll result after Delete", async () => {
      const pending = deferred<WaitResult>();
      mocks.waitForEvaluation.mockReturnValueOnce(pending.promise);
      renderPage();
      await createWith();
      await submitRiskySample();
      await screen.findByText("Showing events 1 to 7 of 7.");
      await click("Evaluate");
      const signal = mocks.waitForEvaluation.mock.calls[0][2];

      await click("Delete session");
      await screen.findByText("Session deleted on the server.");
      expect(signal.aborted).toBe(true);
      await act(async () => {
        pending.resolve({ outcome: "completed", info: recordedRisky.info });
      });

      expect(mocks.fetchAssessment).not.toHaveBeenCalled();
      expect(screen.queryByText("Warning")).toBeNull();
    });

    it("does not let Retry reuse the previous session's batches", async () => {
      mocks.submitPrepared.mockRejectedValueOnce(
        new SubmissionError(0, 0, 1, new ApiError("Request failed")),
      );
      renderPage();
      await createWith();
      setEvents([{ event_type: "speech", content: "no id" }]);
      await click("Submit events");
      await screen.findByRole("alert");
      const retryButton = () =>
        screen.getByRole("button", { name: "Retry last submission" });
      expect(retryButton()).toBeEnabled();

      await leave.replace();

      expect(retryButton()).toBeDisabled();
      await click("Retry last submission");
      expect(mocks.submitPrepared).toHaveBeenCalledTimes(1);
      await click("Submit events");
      await screen.findByText(/Accepted 1 of 1 sent event/);
      const [firstCall, secondCall] = mocks.submitPrepared.mock.calls;
      expect(secondCall[1]).toBe(OTHER_SID);
      expect(secondCall[2]).not.toBe(firstCall[2]);
      expect(secondCall[3]).not.toBe(firstCall[3]);
      // Ids are only reused within one session.
      expect(sentIds(secondCall[2])).not.toEqual(sentIds(firstCall[2]));
    });
  });

  describe("when the session is replaced, forgotten or deleted", () => {
    const missing = () =>
      screen.getByRole("checkbox", { name: "Events are missing" });

    beforeEach(() => {
      mocks.createSession
        .mockResolvedValueOnce(recordedRisky.created)
        .mockResolvedValueOnce(recordedBenign.created);
    });

    it.each(ways)("clears the capture-issue selection (%s)", async (way) => {
      renderPage();
      expect(
        screen.getByText(
          /Create new session, Forget session and Delete session clear the selection\./,
        ),
      ).toBeInTheDocument();
      await createWith();
      await act(async () => {
        fireEvent.click(missing());
      });
      expect(missing()).toBeChecked();

      await leave[way]();

      for (const checkbox of within(
        screen.getByRole("group", { name: "Capture issues (optional)" }),
      ).getAllByRole("checkbox")) {
        expect(checkbox).not.toBeChecked();
      }
    });

    it("keeps issues chosen before the first session for it", async () => {
      renderPage();
      await act(async () => {
        fireEvent.click(missing());
      });

      await createWith();
      await click("Load benign sample");
      await click("Submit events");

      expect(missing()).toBeChecked();
      expect(mocks.submitPrepared.mock.calls[0][2].captureIssues).toEqual([
        "MISSING",
      ]);
    });
  });

  describe("when a replacement session cannot be created", () => {
    const TOKEN_B = "tok-PRIVATE-B-2290";
    const tokenInput = () => screen.getByLabelText(/api token/i);
    const secretInput = () => screen.getByLabelText(/target secret/i);
    const createAgain = () => click(/create (new )?session/i);

    // The client hides its token, so read it from a real request's headers.
    async function headersSentBy(
      client: Parameters<typeof createSession>[0],
    ): Promise<string> {
      const actual =
        await vi.importActual<typeof import("./workflow")>("./workflow");
      const request = vi.fn(
        async (_input: RequestInfo | URL, _init?: RequestInit) =>
          jsonResponse({
            session_id: SID,
            events: [],
            total_count: 0,
            capture_issues: [],
          }),
      );
      vi.stubGlobal("fetch", request);
      await actual.fetchEventsPage(
        client,
        SID,
        0,
        new AbortController().signal,
      );
      vi.stubGlobal("fetch", fetchMock);
      return (
        new Headers(request.mock.calls[0][1]?.headers).get("authorization") ??
        ""
      );
    }

    // A session under TOKEN, then a failed replacement with TOKEN_B and SECRET.
    async function failReplacement(error: ApiError): Promise<void> {
      renderPage();
      await createWith();
      mocks.createSession
        .mockRejectedValueOnce(error)
        .mockResolvedValueOnce(recordedBenign.created);
      await createWith(TOKEN_B, SECRET);
      await screen.findByRole("alert");
      expect(screen.getByText(SID)).toBeInTheDocument();
    }

    it.each([
      ["429", new ApiError("Request failed", 429)],
      ["network error", new ApiError("Request failed")],
    ])("retries the pending credentials (%s)", async (_name, error) => {
      await failReplacement(error);

      await click("Load benign sample");
      await click("Submit events");
      const [oldClient, oldId] = mocks.submitPrepared.mock.calls[0];
      expect(oldId).toBe(SID);
      expect(await headersSentBy(oldClient)).toBe(`Bearer ${TOKEN}`);

      await createAgain();

      expect(await screen.findByText(OTHER_SID)).toBeInTheDocument();
      const [client, setup] = mocks.createSession.mock.calls[2];
      expect(await headersSentBy(client)).toBe(`Bearer ${TOKEN_B}`);
      expect(setup.targetSecret).toBe(SECRET);
      expect(tokenInput()).toHaveValue("");
      expect(secretInput()).toHaveValue("");
    });

    it("blocks session removal during replacement and clears pending values on navigation", async () => {
      const view = renderPage();
      await createWith();
      const pending = deferred<typeof recordedBenign.created>();
      mocks.createSession.mockReturnValueOnce(pending.promise);
      await createWith(TOKEN_B, SECRET);
      for (const name of [
        "Delete session",
        "Forget session",
        "Discard pending credentials",
      ]) {
        expect(screen.getByRole("button", { name })).toBeDisabled();
      }
      const inputs = [tokenInput(), secretInput()];
      view.unmount();
      for (const input of inputs) expect(input).toHaveValue("");
    });

    it("rejects a whitespace replacement token without using the current token", async () => {
      renderPage();
      await createWith();
      await createWith("   ", SECRET);
      expect(mocks.createSession).toHaveBeenCalledTimes(1);
      expect(await screen.findByRole("alert")).toHaveTextContent(
        /valid API token/,
      );
      expect(secretInput()).toHaveValue(SECRET);
    });

    it("keeps masked fields after an invalid token until discarded", async () => {
      await failReplacement(new ApiError("Request failed", 401));
      for (const input of [tokenInput(), secretInput()]) {
        expect(input).toHaveAttribute("type", "password");
      }
      expect(tokenInput()).toHaveValue(TOKEN_B);
      expect(secretInput()).toHaveValue(SECRET);

      await click("Discard pending credentials");

      expect(tokenInput()).toHaveValue("");
      expect(secretInput()).toHaveValue("");
      // A blank form reuses the current session's token, with no secret.
      await createAgain();
      const [client, setup] = mocks.createSession.mock.calls[2];
      expect(await headersSentBy(client)).toBe(`Bearer ${TOKEN}`);
      expect(setup.targetSecret).toBeFalsy();
    });
  });
});
