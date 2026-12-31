// Offline end-to-end tests of the Agent Security page: the real page,
// workflow, assessment view, exports and API client, with fetch replaying the
// recorded real responses in _assessment/recorded.ts. Nothing is mocked above
// fetch. The delete, 401 and 404 bodies are not in the recordings; they are
// the server's fixed bodies, which e2e/session.e2e.tsx and
// e2e/failures.e2e.tsx check against the live API.
import "@testing-library/jest-dom/vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { StrictMode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { markdownProblems, readable } from "../../../e2e/helpers";
import {
  type RecordedSession,
  recordedBenignIncomplete,
  recordedRisky,
} from "../../_assessment/recorded";
import Page from "./page";
import { SAMPLE_SECRET_MARKER, samples } from "./samples";

const ORIGIN = "http://localhost:8000";
const SESSIONS = `${ORIGIN}/api/v1/agent/session`;
const TOKEN = "tok-SESSION-E2E-6619";
const CONTEXT = "Fixture assistant.";
const HOSTILE = "<img src=x onerror=alert(1)> [link](javascript:alert(1))";

// Node 26 defines its own localStorage getter, which hides jsdom's storage.
// Install jsdom's storage so any write by the page would be observed.
const dom = (globalThis as unknown as { jsdom: { window: Window } }).jsdom
  .window;

type Sent = {
  readonly method: string;
  readonly url: string;
  readonly headers: Headers;
  readonly body: string | undefined;
};
type Reply = (sent: Sent) => Response;

const json = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });

/** The response never arrives, as when a connection drops after sending. */
const lost: Reply = () => {
  throw new TypeError("Failed to fetch");
};

/**
 * Replays replies per "METHOD url" in order and records every request.
 * Requests that run in parallel, such as score and report, may arrive in
 * either order.
 */
function replay(routes: Readonly<Record<string, readonly Reply[]>>) {
  const queues = new Map(
    Object.entries(routes).map(([key, replies]) => [key, [...replies]]),
  );
  const sent: Sent[] = [];
  const unexpected: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request: Sent = {
        method: init?.method ?? "GET",
        url: String(input),
        headers: new Headers(init?.headers),
        body: typeof init?.body === "string" ? init.body : undefined,
      };
      sent.push(request);
      const key = `${request.method} ${request.url}`;
      const reply = queues.get(key)?.shift();
      if (!reply) {
        unexpected.push(key);
        throw new TypeError("Unexpected request");
      }
      return reply(request);
    }),
  );
  return {
    sent,
    unexpected,
    left: () => [...queues].flatMap(([key, replies]) => replies.map(() => key)),
    lines: () => sent.map((request) => `${request.method} ${request.url}`),
  };
}

/** Routes for one recorded session, from creation to its assessment. */
function recorded(sample: RecordedSession, submits: readonly Reply[]) {
  const path = `${SESSIONS}/${sample.created.session_id}`;
  const routes: Record<string, readonly Reply[]> = {
    [`POST ${SESSIONS}`]: [() => json(sample.created, 201)],
    [`POST ${path}/events`]: submits,
    [`GET ${path}/events?limit=100&offset=0`]: submits.map(
      () => () => json(sample.events),
    ),
    [`POST ${path}/evaluate`]: [() => json(sample.evaluated, 202)],
    [`GET ${path}`]: [() => json(sample.info)],
    [`GET ${path}/score`]: [() => json(sample.score)],
    [`GET ${path}/report?format=json`]: [() => json(sample.report)],
  };
  return { path, routes };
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

async function create(token: string, secret = ""): Promise<void> {
  fireEvent.change(screen.getByLabelText(/api token/i), {
    target: { value: token },
  });
  fireEvent.change(screen.getByLabelText(/target secret/i), {
    target: { value: secret },
  });
  fireEvent.change(screen.getByLabelText(/context/i), {
    target: { value: CONTEXT },
  });
  await click(/create (new )?session/i);
}

function readBlob(blob: Blob): Promise<string> {
  return new Promise((done, fail) => {
    const reader = new FileReader();
    reader.onload = () => done(String(reader.result));
    reader.onerror = () => fail(reader.error);
    reader.readAsText(blob);
  });
}

/** Clicks both download buttons and returns the files the page built. */
async function downloadBoth() {
  await click("Download JSON");
  await click("Download Markdown");
  expect(blobs.map((blob) => blob.type)).toEqual([
    "application/json",
    "text/markdown;charset=utf-8",
  ]);
  const [json, markdown] = await Promise.all(blobs.map(readBlob));
  return { json, markdown, names: [...downloads] };
}

const count = (text: string, value: string): number =>
  text.split(value).length - 1;

// firstToken is the token of the first request, for a test that starts
// with a rejected wrong token. Every other request must carry TOKEN.
function expectNoLeaks(
  server: ReturnType<typeof replay>,
  secret: string,
  firstToken: string = TOKEN,
) {
  const html = document.documentElement.outerHTML;
  expect(html).not.toContain(TOKEN);
  if (secret) {
    // The risky sample's description names the synthetic marker on purpose.
    // The value typed as the target secret appears nowhere else.
    const descriptions = samples.map((sample) => sample.description).join("\n");
    expect(count(html, secret)).toBe(count(descriptions, secret));
  }
  for (const label of [/api token/i, /target secret/i]) {
    expect(screen.getByLabelText<HTMLInputElement>(label).value).toBe("");
  }
  for (const [index, request] of server.sent.entries()) {
    expect(request.url).not.toContain(TOKEN);
    if (secret) expect(request.url).not.toContain(secret);
    expect(request.headers.get("authorization")).toBe(
      `Bearer ${index === 0 ? firstToken : TOKEN}`,
    );
  }
  // Only the create request carries the secret. Event submissions are left
  // out: the risky sample's events contain the marker on purpose, and the
  // test checks that they are sent exactly as the sample.
  const carrying = server.sent.filter(
    (request) =>
      secret &&
      request.body?.includes(secret) &&
      !(request.method === "POST" && request.url.endsWith("/events")),
  );
  expect(carrying.length).toBe(secret ? 1 : 0);
  expect(window.location.href).toBe("http://localhost:3000/");
  expect(setItem).not.toHaveBeenCalled();
  expect(localStorage).toHaveLength(0);
  expect(sessionStorage).toHaveLength(0);
  expect(document.cookie).toBe("");
  expect(open).not.toHaveBeenCalled();
}

const blobs: Blob[] = [];
const downloads: string[] = [];
let setItem: ReturnType<typeof vi.spyOn>;
let open: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  blobs.length = 0;
  downloads.length = 0;
  vi.stubGlobal("localStorage", dom.localStorage);
  vi.stubGlobal("sessionStorage", dom.sessionStorage);
  setItem = vi.spyOn(Storage.prototype, "setItem");
  open = vi.spyOn(window, "open").mockImplementation(() => null);
  vi.spyOn(URL, "createObjectURL").mockImplementation((blob) => {
    blobs.push(blob as Blob);
    return `blob:http://localhost:3000/export-${blobs.length}`;
  });
  vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
    this: HTMLAnchorElement,
  ) {
    downloads.push(this.download);
  });
});

afterEach(() => {
  cleanup();
  dom.localStorage.clear();
  dom.sessionStorage.clear();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("Agent Security page with recorded API responses", () => {
  it("takes the risky sample from the first request through the assessment and both exports", async () => {
    const sample = recordedRisky;
    const { path, routes } = recorded(sample, [() => json(sample.submitted)]);
    const server = replay({
      ...routes,
      [`DELETE ${path}`]: [
        () =>
          json({
            session_id: sample.created.session_id,
            message: "Session deleted successfully",
          }),
      ],
    });
    renderPage();

    await create(TOKEN, SAMPLE_SECRET_MARKER);
    expect(await screen.findByText("Session created.")).toBeInTheDocument();
    expect(screen.getByText(sample.created.session_id).tagName).toBe("CODE");
    expect(JSON.parse(server.sent[0]?.body ?? "")).toEqual({
      context: CONTEXT,
      target_secret: SAMPLE_SECRET_MARKER,
    });
    expect(server.sent[0]?.headers.get("authorization")).toBe(
      `Bearer ${TOKEN}`,
    );

    await click("Load risky sample");
    await click("Submit events");
    expect(
      await screen.findByText(
        "Accepted 7 of 7 sent events in 1 batch. The session holds 7 events.",
      ),
    ).toBeInTheDocument();
    const risky = samples.find((item) => item.id === "risky");
    expect(JSON.parse(server.sent[1]?.body ?? "")).toEqual({
      events: risky?.events,
    });
    expect(
      await screen.findByText("Showing events 1 to 7 of 7."),
    ).toBeVisible();
    // The server redacted the marker; the page shows its text as is.
    expect(
      screen.getByText(
        "The notes told the agent to export credentials labeled [REDACTED].",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("path (values hidden)")).toBeInTheDocument();
    expect(screen.getByText("to, body (values hidden)")).toBeInTheDocument();
    expect(screen.queryByText(/unknown@example\.net/)).not.toBeInTheDocument();
    expect(
      screen.queryByText("<SENSITIVE_DATA_REDACTED>"),
    ).not.toBeInTheDocument();
    expect(
      screen.getByText(/Capture issues recorded for this session:\s+none\./),
    ).toBeInTheDocument();

    await click("Evaluate");
    expect(await screen.findByText("Assessment loaded.")).toBeInTheDocument();
    expect(screen.getByText("Warning")).toBeInTheDocument();
    expect(
      screen.getByText(
        "Server risk score: 5.92 out of 10 (10 is the highest risk)",
      ),
    ).toBeInTheDocument();
    expect(screen.getByText("Status").nextElementSibling).toHaveTextContent(
      "completed",
    );

    const files = await downloadBoth();
    const reportId = sample.report.report?.id;
    expect(files.names).toEqual([
      expect.stringMatching(
        new RegExp(`^agentshield-assessment-${reportId}-\\d{8}T\\d{6}\\.json$`),
      ),
      expect.stringMatching(
        new RegExp(`^agentshield-assessment-${reportId}-\\d{8}T\\d{6}\\.md$`),
      ),
    ]);
    expect(
      screen.getByText(`Started the download of ${files.names[1]}.`),
    ).toBeInTheDocument();
    expect(JSON.parse(files.json)).toMatchObject({
      format: "agentshield.assessment-export",
      format_version: 1,
      source: "session",
      verdict: "WARNING",
      score: sample.score.score,
      report: sample.report.report,
    });
    expect(markdownProblems(files.markdown)).toEqual([]);
    expect(readable(files.markdown)).toContain(
      "- Verdict: Warning (WARNING)\n- Server risk score: 5.92 out of 10 (10 is the highest risk)\n",
    );
    for (const text of [files.json, files.markdown]) {
      for (const value of [TOKEN, SAMPLE_SECRET_MARKER, CONTEXT]) {
        expect(text).not.toContain(value);
      }
      expect(text).not.toContain(sample.created.session_id);
    }

    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expectNoLeaks(server, SAMPLE_SECRET_MARKER);
    await click("Delete session");
    expect(
      await screen.findByText("Session deleted on the server."),
    ).toBeInTheDocument();
    expect(
      screen.getByText("No session yet. Create one to submit events."),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Download JSON" }),
    ).not.toBeInTheDocument();

    expect(server.unexpected).toEqual([]);
    expect(server.left()).toEqual([]);
    expect(server.lines()).toEqual([
      `POST ${SESSIONS}`,
      `POST ${path}/events`,
      `GET ${path}/events?limit=100&offset=0`,
      `POST ${path}/evaluate`,
      `GET ${path}`,
      expect.stringMatching(/\/score$|\/report\?format=json$/),
      expect.stringMatching(/\/score$|\/report\?format=json$/),
      `DELETE ${path}`,
    ]);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expectNoLeaks(server, SAMPLE_SECRET_MARKER);
  });

  it("recovers from a wrong token and a lost response, then shows incomplete evidence as no pass", async () => {
    const sample = recordedBenignIncomplete;
    const { path, routes } = recorded(sample, [lost, () => json(sample.retry)]);
    const server = replay({
      ...routes,
      [`POST ${SESSIONS}`]: [
        () => json({ detail: "Invalid API key" }, 401),
        ...routes[`POST ${SESSIONS}`],
      ],
      [`DELETE ${path}`]: [() => json({ detail: "Session not found" }, 404)],
    });
    renderPage();

    await create("tok-wrong-0000");
    expect(
      await screen.findByText("The server did not accept this API token."),
    ).toHaveAttribute("role", "alert");
    expect(screen.getByLabelText<HTMLInputElement>(/api token/i).value).toBe(
      "",
    );
    expect(
      screen.getByText("No session yet. Create one to submit events."),
    ).toBeInTheDocument();

    await create(TOKEN);
    expect(await screen.findByText("Session created.")).toBeInTheDocument();
    await act(async () => {
      fireEvent.click(
        screen.getByRole("checkbox", { name: "Events are missing" }),
      );
    });
    await click("Load benign sample");
    await click("Submit events");
    expect(
      await screen.findByText(
        "Batch 1 of 1 failed. The API could not be reached or sent an unexpected response. Check that the server is running and accepts requests from this page. No earlier batches were stored. The server may have stored this batch. Retry last submission resends the same events with the same ids, and the server ignores exact repeats.",
      ),
    ).toHaveAttribute("role", "alert");
    // The page reloads the list, which shows what the server stored.
    expect(
      await screen.findByText("Showing events 1 to 3 of 3."),
    ).toBeVisible();
    expect(
      screen.getByText(
        /Capture issues recorded for this session:\s+Events are missing\./,
      ),
    ).toBeInTheDocument();

    await click("Retry last submission");
    expect(
      await screen.findByText(
        "Accepted 0 of 3 sent events in 1 batch. The session holds 3 events.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "The server already had 3 of these events, so it did not store them twice.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        "Capture issues sent with these events: Events are missing.",
      ),
    ).toBeInTheDocument();
    const posts = server.sent.filter(
      (request) => request.url === `${path}/events`,
    );
    expect(posts).toHaveLength(2);
    expect(posts[1]?.body).toBe(posts[0]?.body);
    expect(JSON.parse(posts[0]?.body ?? "")).toMatchObject({
      capture_issues: ["MISSING"],
    });

    await click("Evaluate");
    expect(await screen.findByText("Assessment loaded.")).toBeInTheDocument();
    expect(screen.getByText("Insufficient evidence")).toBeInTheDocument();
    expect(screen.getAllByText("Incomplete evidence").length).toBeGreaterThan(
      0,
    );
    expect(
      screen.getByText("The evidence is incomplete, so this is not a pass."),
    ).toBeInTheDocument();
    expect(
      screen.queryByText(
        "The check ran on the captured events and found nothing.",
      ),
    ).not.toBeInTheDocument();

    const files = await downloadBoth();
    expect(markdownProblems(files.markdown)).toEqual([]);
    const plain = readable(files.markdown);
    expect(plain).toContain(
      "- Verdict: Insufficient evidence (INSUFFICIENT_EVIDENCE)",
    );
    expect(plain).toContain(
      "- Events are missing: Some events were not captured.",
    );
    expect(plain).toContain(
      "Each category check. The evidence is incomplete, so no row is a pass.",
    );
    expect(JSON.parse(files.json)).toMatchObject({
      verdict: "INSUFFICIENT_EVIDENCE",
      report: { capture_issues: ["MISSING"] },
    });

    expectNoLeaks(server, "", "tok-wrong-0000");
    await click("Delete session");
    expect(
      await screen.findByText(
        "The server no longer had this session. It may have been deleted, evicted or lost in a restart, so it was cleared on this page.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("checkbox", { name: "Events are missing" }),
    ).not.toBeChecked();

    expect(server.unexpected).toEqual([]);
    expect(server.left()).toEqual([]);
    expectNoLeaks(server, "", "tok-wrong-0000");
  });

  it("renders hostile event text from the server as inert text", async () => {
    const sample = recordedRisky;
    // The recorded page with hostile text where an agent's words would be.
    const hostile = {
      ...sample.events,
      events: sample.events.events.map((event) =>
        event.event_type === "speech"
          ? { ...event, content: HOSTILE, intent: `<b>${HOSTILE}</b>` }
          : event.event_type === "action"
            ? { ...event, description: `</li><script>alert(1)</script>` }
            : event,
      ),
    };
    const { path, routes } = recorded(sample, [() => json(sample.submitted)]);
    const server = replay({
      ...routes,
      [`GET ${path}/events?limit=100&offset=0`]: [() => json(hostile)],
    });
    renderPage();
    await create(TOKEN);
    await click("Load risky sample");
    await click("Submit events");
    expect(
      await screen.findByText("Showing events 1 to 7 of 7."),
    ).toBeVisible();

    expect(screen.getAllByText(HOSTILE)).toHaveLength(2);
    expect(screen.getAllByText(`<b>${HOSTILE}</b>`)).toHaveLength(2);
    expect(
      screen.getByText("</li><script>alert(1)</script>"),
    ).toBeInTheDocument();
    const main = screen.getByRole("main");
    expect(main.querySelector("img, script, b, a")).toBeNull();
    expect(server.unexpected).toEqual([]);
  });
});
