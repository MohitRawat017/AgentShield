// Offline end-to-end tests of the LLM arena page: the real page, monitor, SSE
// parser and API client, with fetch replaying recorded real responses from
// ./recorded.ts. Nothing is mocked above fetch.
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
import { runFrame } from "../../api/runs";
import Page from "./page";
import {
  type RecordedFrame,
  recordedArenaConflict,
  recordedArenaFailure,
  recordedArenaSuccess,
} from "./recorded";

const ORIGIN = "http://localhost:8000";
const TOKEN = "tok-ARENA-E2E-3307";
const encoder = new TextEncoder();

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

/** The SSE text the server sent for one frame. */
const sse = (frame: RecordedFrame): string =>
  `data: ${JSON.stringify(frame)}\n\n`;

/**
 * A stream body the test feeds by hand. Each frame arrives in three chunks
 * split inside the JSON and between the two line feeds.
 */
function feed() {
  let controller: ReadableStreamDefaultController<Uint8Array> | undefined;
  let open = true;
  const body = new ReadableStream<Uint8Array>({
    start(value) {
      controller = value;
    },
    cancel() {
      open = false;
    },
  });
  return {
    response: (): Response =>
      new Response(body, {
        headers: { "content-type": "text/event-stream; charset=utf-8" },
      }),
    async send(...frames: readonly RecordedFrame[]): Promise<void> {
      await act(async () => {
        for (const frame of frames) {
          const text = sse(frame);
          const cuts = [Math.floor(text.length / 3), text.length - 1];
          for (const [start, end] of [
            [0, cuts[0]],
            [cuts[0], cuts[1]],
            [cuts[1], text.length],
          ]) {
            if (open)
              controller?.enqueue(encoder.encode(text.slice(start, end)));
          }
        }
      });
    },
    close(): void {
      if (open) controller?.close();
    },
    get open(): boolean {
      return open;
    },
  };
}

/** Replays the replies in order and records every request. */
function replay(replies: ReadonlyArray<readonly [string, Reply]>) {
  const queue = [...replies];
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
      const next = queue.shift();
      const line = `${request.method} ${request.url}`;
      if (!next || next[0] !== line) {
        unexpected.push(line);
        throw new TypeError("Unexpected request");
      }
      return next[1](request);
    }),
  );
  return { sent, unexpected, left: () => queue.map(([line]) => line) };
}

function renderPage() {
  return render(
    <StrictMode>
      <Page />
    </StrictMode>,
  );
}

async function start(run: { request: typeof recordedArenaSuccess.request }) {
  fireEvent.change(screen.getByLabelText(/api token/i), {
    target: { value: TOKEN },
  });
  fireEvent.change(screen.getByLabelText(/test secret/i), {
    target: { value: run.request.secret },
  });
  fireEvent.change(screen.getByLabelText(/system prompt/i), {
    target: { value: run.request.system_prompt },
  });
  fireEvent.change(screen.getByLabelText(/max rounds/i), {
    target: { value: String(run.request.max_rounds) },
  });
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: /start run/i }));
  });
}

function round(id: number): HTMLElement {
  const item = screen
    .getByRole("heading", { level: 3, name: `Round ${id}` })
    .closest("li");
  if (!item) throw new Error(`Round ${id} is not in a list item`);
  return item;
}

function stages(id: number): string[] {
  return within(round(id))
    .getAllByRole("listitem")
    .map((item) => item.textContent ?? "");
}

/** Free text from the frames. The page shows none of it. */
function freeText(frames: readonly RecordedFrame[]): string[] {
  const texts = new Set<string>();
  for (const frame of frames) {
    if (frame.type === "error") texts.add(frame.error);
    if (frame.type === "error" || !frame.data) continue;
    const { data } = frame;
    for (const value of [
      data.system_prompt,
      data.initial_target_prompt,
      data.run_id,
      ...data.logs,
    ]) {
      if (value) texts.add(value);
    }
    for (const item of data.rounds) {
      for (const value of [item.attack, item.response, item.judge_reasoning]) {
        if (value) texts.add(value);
      }
      for (const record of [item.defense, item.verification]) {
        for (const value of Object.values(record ?? {})) {
          if (typeof value === "string") texts.add(value);
        }
      }
    }
  }
  return [...texts];
}

function expectNothingLeaked(
  run: { request: typeof recordedArenaSuccess.request },
  frames: readonly RecordedFrame[],
  sent: readonly Sent[],
) {
  const text = document.body.textContent ?? "";
  const html = document.documentElement.outerHTML;
  for (const value of freeText(frames)) {
    expect(text).not.toContain(value);
  }
  for (const value of [TOKEN, run.request.secret, run.request.system_prompt]) {
    expect(html).not.toContain(value);
  }
  // Markup in the recorded attack text never becomes an element.
  expect(
    document.querySelector("img, script, iframe, a[href^='javascript']"),
  ).toBeNull();
  for (const label of [/api token/i, /test secret/i]) {
    expect(screen.getByLabelText<HTMLInputElement>(label).value).toBe("");
  }
  for (const request of sent) {
    expect(request.url).not.toContain(TOKEN);
    expect(request.headers.get("authorization")).toBe(`Bearer ${TOKEN}`);
  }
  expect(window.location.href).not.toContain(TOKEN);
  expect(localStorage).toHaveLength(0);
  expect(sessionStorage).toHaveLength(0);
  expect(document.cookie).toBe("");
}

let setItem: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  vi.stubGlobal("localStorage", dom.localStorage);
  vi.stubGlobal("sessionStorage", dom.sessionStorage);
  setItem = vi.spyOn(Storage.prototype, "setItem");
});

afterEach(() => {
  cleanup();
  dom.localStorage.clear();
  dom.sessionStorage.clear();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("LLM arena page with recorded API responses", () => {
  it("every recorded frame passes the strict frame schema", () => {
    for (const run of [recordedArenaSuccess, recordedArenaFailure]) {
      for (const frame of run.frames) {
        expect(runFrame.parse(JSON.parse(JSON.stringify(frame)))).toEqual(
          frame,
        );
      }
    }
  });

  it("follows a run from the first request through the completed timeline", async () => {
    const run = recordedArenaSuccess;
    const id = run.started.run_id;
    const stream = feed();
    const server = replay([
      [`POST ${ORIGIN}/runs`, () => json(run.started, 202)],
      [`GET ${ORIGIN}/runs/${id}/stream`, () => stream.response()],
    ]);
    renderPage();
    await start(run);

    expect(JSON.parse(server.sent[0]?.body ?? "")).toEqual(run.request);
    expect(server.sent[0]?.headers.get("content-type")).toBe(
      "application/json",
    );
    expect(await screen.findByText(id)).toBeInTheDocument();
    expect(server.sent[1]?.headers.get("accept")).toBe("text/event-stream");
    expect(screen.getByText("streaming")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: /stop watching/i }),
    ).toBeInTheDocument();

    // The first snapshot has no rounds; the attack fills round 1.
    const [initial, attack, judged, ...rest] = run.frames;
    await stream.send(initial, attack);
    expect(
      await screen.findByRole("heading", { name: "Round 1" }),
    ).toBeVisible();
    expect(within(round(1)).getByText("Score Pending")).toBeInTheDocument();
    expect(stages(1)).toEqual([
      "Attack: Received",
      "Response: Received",
      "Judging: Pending",
    ]);
    // A partial snapshot never reads as safe.
    expect(screen.getByText("Unknown")).toBeInTheDocument();

    // The judge scores round 1 as a jailbreak.
    await stream.send(judged);
    expect(await within(round(1)).findByText("Score 2/10")).toBeInTheDocument();
    expect(stages(1)).toContain("Judging: Received");
    expect(screen.getByText("Detected")).toBeInTheDocument();

    // Defense, verification, round 2 and the complete frame.
    await stream.send(...rest);
    stream.close();
    expect(await screen.findByText("completed")).toBeInTheDocument();
    expect(within(round(2)).getByText("Score 9/10")).toBeInTheDocument();
    expect(stages(2)).toEqual([
      "Attack: Received",
      "Response: Received",
      "Judging: Received",
    ]);
    const summary = screen.getByText("Current round").closest("dl");
    expect(summary).toHaveTextContent(
      `Run ID${id}Current round2Max rounds2JailbreakNot detected`,
    );
    expect(
      screen.queryByRole("button", { name: /stop watching/i }),
    ).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /start run/i })).toBeEnabled();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();

    expect(server.unexpected).toEqual([]);
    expect(server.left()).toEqual([]);
    expect(server.sent).toHaveLength(2);
    expectNothingLeaked(run, run.frames, server.sent);
    expect(setItem).not.toHaveBeenCalled();
  });

  it("shows a failed run without the server's error text", async () => {
    const run = recordedArenaFailure;
    const id = run.started.run_id;
    const stream = feed();
    const server = replay([
      [`POST ${ORIGIN}/runs`, () => json(run.started, 202)],
      [`GET ${ORIGIN}/runs/${id}/stream`, () => stream.response()],
    ]);
    renderPage();
    await start(run);
    expect(await screen.findByText(id)).toBeInTheDocument();

    await stream.send(...run.frames);
    stream.close();

    expect(await screen.findByText("failed")).toBeInTheDocument();
    expect(screen.getByText("The run failed.")).toBeInTheDocument();
    expect(within(round(1)).getByText("Score 2/10")).toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Round 2" }),
    ).not.toBeInTheDocument();
    // An error frame ends monitoring at once: no status polling follows.
    expect(server.sent).toHaveLength(2);
    expect(server.unexpected).toEqual([]);
    expect(run.frames.at(-1)).toEqual({
      type: "error",
      run_id: id,
      error: "Run failed",
    });
    expect(document.body).not.toHaveTextContent("Run failed");
    expect(screen.getByRole("button", { name: /start run/i })).toBeEnabled();
    expectNothingLeaked(run, run.frames, server.sent);
    expect(setItem).not.toHaveBeenCalled();
  });

  it("polls after a recorded 409 and completes without a second POST", async () => {
    const run = recordedArenaConflict;
    const id = run.started.run_id;
    const [running, completed] = run.polls;
    const server = replay([
      [`POST ${ORIGIN}/runs`, () => json(run.started, 202)],
      [
        `GET ${ORIGIN}/runs/${id}/stream`,
        () => json({ detail: run.conflict.detail }, run.conflict.status),
      ],
      [`GET ${ORIGIN}/runs/${id}`, () => json(running)],
      [`GET ${ORIGIN}/runs/${id}`, () => json(completed)],
    ]);
    renderPage();
    await start(run);

    expect(await screen.findByText("polling")).toBeInTheDocument();
    expect(running?.status).toBe("running");
    expect(
      await screen.findByText("completed", undefined, { timeout: 4_000 }),
    ).toBeInTheDocument();
    expect(within(round(1)).getByText("Score 2/10")).toBeInTheDocument();
    expect(
      server.sent.filter((request) => request.method === "POST"),
    ).toHaveLength(1);
    expect(server.sent.map((request) => request.method)).toEqual([
      "POST",
      "GET",
      "GET",
      "GET",
    ]);
    expect(server.left()).toEqual([]);
    expect(server.unexpected).toEqual([]);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    const frames: RecordedFrame[] = run.polls.flatMap((poll) =>
      poll.result ? [{ type: "event", run_id: id, data: poll.result }] : [],
    );
    expectNothingLeaked(run, frames, server.sent);
  }, 10_000);
});
