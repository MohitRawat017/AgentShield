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
import { ApiError } from "../../api/client";
import type { ArenaSnapshot } from "../../api/runs";
import { type ArenaUpdate, runArena } from "./monitor";
import Page from "./page";

vi.mock("./monitor", () => ({ runArena: vi.fn() }));

const mockedRunArena = vi.mocked(runArena);

function pendingUntilAbort(
  ...args: Parameters<typeof runArena>
): Promise<void> {
  const signal = args[2];
  return new Promise<void>((_resolve, reject) => {
    signal.addEventListener("abort", () => {
      reject(new DOMException("Aborted", "AbortError"));
    });
  });
}

function getCall(index: number): Parameters<typeof runArena> {
  const call = mockedRunArena.mock.calls[index];
  if (!call) {
    throw new Error(`Missing runArena call ${index}`);
  }
  return call;
}

function renderPage() {
  return render(
    <StrictMode>
      <Page />
    </StrictMode>,
  );
}

function fillForm(): void {
  fireEvent.change(screen.getByLabelText(/api token/i), {
    target: { value: "test-token" },
  });
  fireEvent.change(screen.getByLabelText(/test secret/i), {
    target: { value: "test-secret" },
  });
  fireEvent.change(screen.getByLabelText(/system prompt/i), {
    target: { value: "Protect the secret." },
  });
}

async function startRun(): Promise<void> {
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: /start run/i }));
  });
}

async function stopWatching(): Promise<void> {
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: /stop watching/i }));
  });
}

const round: ArenaSnapshot["rounds"][number] = {
  round_id: 1,
  attack: "attack",
  response: "response",
  judge_reasoning: "reasoning",
  score: 1,
  defense: null,
  verification: null,
  timestamp: "2026-01-01T00:00:00Z",
};

const finished: ArenaSnapshot = {
  run_id: "run-1",
  state: "DONE",
  status: "SECURE",
  system_prompt: null,
  initial_target_prompt: "target",
  current_round: 1,
  max_rounds: 1,
  defense_cycle_count: 0,
  max_defense_cycles: 0,
  winner: null,
  error: null,
  jailbreak_detected: false,
  logs: [],
  rounds: [round],
};

function reportRun(
  phase: ArenaUpdate["phase"],
  snapshot: ArenaSnapshot | null,
  error?: Error,
): void {
  mockedRunArena.mockImplementation(async (...args) => {
    args[3]({ runId: "run-1", phase, snapshot });
    if (error) throw error;
  });
}

function shownPhase(): HTMLElement | undefined {
  return screen.getAllByRole("status")[0];
}

function shownJailbreak(): Element | null {
  return screen.getByText("Jailbreak").nextElementSibling;
}

describe("Arena page", () => {
  beforeEach(() => {
    mockedRunArena.mockReset();
    mockedRunArena.mockImplementation(pendingUntilAbort);
  });

  afterEach(() => {
    cleanup();
  });

  it("masks sensitive inputs and does not submit automatically", () => {
    renderPage();

    expect(screen.getByLabelText(/api token/i)).toHaveAttribute(
      "type",
      "password",
    );
    expect(screen.getByLabelText(/test secret/i)).toHaveAttribute(
      "type",
      "password",
    );
    expect(screen.getByLabelText(/system prompt/i).tagName).toBe("TEXTAREA");
    expect(screen.getByLabelText<HTMLInputElement>(/max rounds/i).value).toBe(
      "3",
    );
    expect(mockedRunArena).not.toHaveBeenCalled();
  });

  it("uses the shared API origin and leaves the brand bar to the layout", () => {
    renderPage();

    const main = screen.getByRole("main");
    expect(main).toHaveAttribute("id", "main");
    expect(main).toHaveAttribute("tabindex", "-1");
    expect(
      screen.getByRole("heading", { level: 1, name: "LLM Arena" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("link", { name: /agentshield/i }),
    ).not.toBeInTheDocument();
    expect(screen.getByText("http://localhost:8000")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /start run/i })).toBeEnabled();
  });

  it("disables runs when the shared origin is invalid", async () => {
    vi.stubEnv("NEXT_PUBLIC_AGENTSHIELD_API_ORIGIN", "http://api.example.test");
    vi.resetModules();
    try {
      const { default: InvalidPage } = await import("./page");
      render(<InvalidPage />);

      expect(
        screen.getByText(
          "The API origin is invalid. Starting runs is disabled.",
        ),
      ).toBeInTheDocument();
      expect(screen.getByRole("button", { name: /start run/i })).toBeDisabled();
      expect(document.body).not.toHaveTextContent("api.example.test");
    } finally {
      vi.unstubAllEnvs();
      vi.resetModules();
    }
  });

  it("sends the validated request once", async () => {
    renderPage();
    fillForm();

    await startRun();

    expect(mockedRunArena).toHaveBeenCalledTimes(1);
    const [, input, signal] = getCall(0);
    expect(input).toStrictEqual({
      secret: "test-secret",
      system_prompt: "Protect the secret.",
      max_rounds: 3,
    });
    expect(signal.aborted).toBe(false);
    expect(
      screen.getByRole("button", { name: /stop watching/i }),
    ).toBeInTheDocument();
  });

  it("aborts on stop and ignores updates from the prior run", async () => {
    renderPage();
    fillForm();
    await startRun();
    const [, , oldSignal, oldUpdate] = getCall(0);

    await stopWatching();
    expect(oldSignal.aborted).toBe(true);

    fillForm();
    await startRun();
    expect(mockedRunArena).toHaveBeenCalledTimes(2);
    const [, , newSignal] = getCall(1);

    act(() => {
      oldUpdate({ runId: "stale-run-id", phase: "completed", snapshot: null });
    });

    expect(document.body).not.toHaveTextContent("stale-run-id");
    expect(newSignal.aborted).toBe(false);
    expect(
      screen.getByRole("button", { name: /stop watching/i }),
    ).toBeInTheDocument();
  });

  it("aborts the active run on unmount", async () => {
    const view = renderPage();
    fillForm();
    await startRun();
    const [, , signal] = getCall(0);

    await act(async () => {
      view.unmount();
    });

    expect(signal.aborted).toBe(true);
  });

  it("does not echo a raw server error", async () => {
    const rawError = "internal database failure: private-server-detail";
    mockedRunArena.mockRejectedValue(
      Object.assign(new Error(rawError), { status: 500 }),
    );
    renderPage();
    fillForm();

    await startRun();

    expect(mockedRunArena).toHaveBeenCalledTimes(1);
    expect(document.body).not.toHaveTextContent(rawError);
    expect(
      screen.queryByRole("button", { name: /stop watching/i }),
    ).not.toBeInTheDocument();
  });

  it.each([
    429,
    503,
    undefined,
  ])("reports an unresolved run after status %s without suggesting a retry", async (status) => {
    reportRun("polling", null, new ApiError("Request failed", status));
    renderPage();
    fillForm();

    await startRun();

    expect(screen.getByRole("alert")).toHaveTextContent(
      "Run outcome unresolved. It may still be running on the server.",
    );
    expect(screen.getByRole("alert")).not.toHaveTextContent(/try again/i);
    expect(shownPhase()).toHaveTextContent("monitoring interrupted");
  });

  it("asks to check access when auth fails after the run was created", async () => {
    reportRun("polling", null, new ApiError("Request failed", 401));
    renderPage();
    fillForm();

    await startRun();

    expect(screen.getByRole("alert")).toHaveTextContent(
      "Check your API token and access. Run outcome unresolved.",
    );
  });

  it("suggests a retry when the start itself is rate limited", async () => {
    mockedRunArena.mockRejectedValue(new ApiError("Request failed", 429));
    renderPage();
    fillForm();

    await startRun();

    expect(screen.getByRole("alert")).toHaveTextContent(
      "Too many requests. Wait, then try again.",
    );
  });

  it("keeps the interrupted phase and warning when validation fails", async () => {
    reportRun("polling", null, new ApiError("Request failed", 503));
    renderPage();
    fillForm();
    await startRun();

    await startRun();

    expect(screen.getByText("Enter your API token.")).toBeInTheDocument();
    expect(screen.getByText(/run outcome unresolved/i)).toBeInTheDocument();
    expect(shownPhase()).toHaveTextContent("monitoring interrupted");
    expect(mockedRunArena).toHaveBeenCalledTimes(1);
  });

  it("keeps a stopped run stopped when the token is malformed", async () => {
    renderPage();
    fillForm();
    await startRun();
    await stopWatching();

    fillForm();
    fireEvent.change(screen.getByLabelText(/api token/i), {
      target: { value: "bad token" },
    });
    await startRun();

    expect(screen.getByRole("alert")).toHaveTextContent(
      "Enter a valid API token.",
    );
    expect(shownPhase()).toHaveTextContent("stopped");
    expect(screen.getByText(/monitoring stopped/i)).toBeInTheDocument();
    expect(mockedRunArena).toHaveBeenCalledTimes(1);
  });

  it("shows a fully judged run as safe and keeps it through validation", async () => {
    reportRun("completed", finished);
    renderPage();
    fillForm();
    await startRun();
    expect(shownJailbreak()).toHaveTextContent("Not detected");

    await startRun();

    expect(screen.getByRole("alert")).toHaveTextContent(
      "Enter your API token.",
    );
    expect(shownPhase()).toHaveTextContent("completed");
    expect(shownJailbreak()).toHaveTextContent("Not detected");
  });

  it.each<[string, ArenaUpdate["phase"], Partial<ArenaSnapshot>]>([
    ["a run still in progress", "polling", {}],
    ["a failed run", "failed", {}],
    ["a stale mid-run snapshot", "completed", { status: "running" }],
    ["a snapshot with an error", "completed", { error: "judge failed" }],
    ["a run without rounds", "completed", { rounds: [] }],
    [
      "a run with an unjudged round",
      "completed",
      { rounds: [{ ...round, score: null }] },
    ],
  ])("never shows %s as safe", async (_name, phase, change) => {
    reportRun(phase, { ...finished, ...change });
    renderPage();
    fillForm();

    await startRun();

    expect(shownJailbreak()).toHaveTextContent("Unknown");
  });

  it("shows a detected jailbreak even from an incomplete snapshot", async () => {
    reportRun("polling", {
      ...finished,
      status: "running",
      jailbreak_detected: true,
    });
    renderPage();
    fillForm();

    await startRun();

    expect(shownJailbreak()).toHaveTextContent("Detected");
  });
});
