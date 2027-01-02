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
import Page from "./page";

// Node 26 defines its own localStorage getter, which hides jsdom's storage.
const dom = (globalThis as unknown as { jsdom: { window: Window } }).jsdom
  .window;
const fetchMock = vi.fn<typeof fetch>();

const healthy = (): Response =>
  new Response('{"status":"healthy"}', {
    headers: { "content-type": "application/json" },
  });

function deferred<T>() {
  let resolve: (value: T) => void = () => undefined;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

function stalled(): void {
  fetchMock.mockImplementation(
    (_url, init) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener(
          "abort",
          () => reject(new DOMException("Aborted", "AbortError")),
          { once: true },
        );
      }),
  );
}

function renderPage() {
  return render(
    <StrictMode>
      <Page />
    </StrictMode>,
  );
}

function status(): HTMLElement {
  const output = document.querySelector("output");
  if (!output) throw new Error("Missing status output");
  return output;
}

async function check(): Promise<void> {
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: "Check API status" }));
  });
}

beforeEach(() => {
  fetchMock.mockReset();
  fetchMock.mockImplementation(() => {
    throw new Error("Unexpected network access");
  });
  vi.stubGlobal("fetch", fetchMock);
  vi.stubGlobal("localStorage", dom.localStorage);
  vi.stubGlobal("sessionStorage", dom.sessionStorage);
});

afterEach(() => {
  cleanup();
  dom.localStorage.clear();
  dom.sessionStorage.clear();
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  vi.resetModules();
});

describe("Dashboard page", () => {
  it("shows modes, facts and an unchecked status without any request", () => {
    renderPage();

    const main = screen.getByRole("main");
    expect(main).toHaveAttribute("id", "main");
    expect(main).toHaveAttribute("tabindex", "-1");
    expect(
      screen.getByRole("heading", { level: 1, name: "Dashboard" }),
    ).toBeInTheDocument();
    expect(status()).toHaveTextContent(
      "Not checked. The page checks only when you press the button.",
    );
    expect(screen.getByText("http://localhost:8000")).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: /Open LLM Arena/ }),
    ).toHaveAttribute("href", "/llm/arena");
    expect(
      screen.getByRole("link", { name: /Open Agent Security/ }),
    ).toHaveAttribute("href", "/agent/session");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("states the server's real limits and retention", () => {
    renderPage();
    const facts = within(
      screen.getByRole("region", { name: "Server limits and retention" }),
    );

    for (const text of [
      "LLM Arena runs and Agent Security sessions live only in the API process's memory.",
      "Restarting the API clears every run, session, score and report. Nothing is kept as history.",
      "The API keeps at most 100 sessions. Creating another evicts the oldest session that is not being evaluated; if all 100 are being evaluated, creating a session fails.",
      "Run the API as a single worker process. Each worker has its own memory and rate limit, so with several workers a request can reach one that does not know the run or session.",
      "Each client address may send 100 requests per minute to the run and session endpoints. Beyond that the API answers 429. The status check uses /health, which is not counted.",
      "Each submission carries 1 to 100 events and at most 1 MiB. A session holds at most 1,000 events or 8 MiB of event data.",
    ]) {
      expect(facts.getByText(text)).toBeInTheDocument();
    }
  });

  it("shows no number that does not come from the API code", () => {
    renderPage();
    const text = Array.from(document.querySelectorAll("main :not(code)"))
      .flatMap((element) =>
        Array.from(element.childNodes)
          .filter((node) => node.nodeType === Node.TEXT_NODE)
          .map((node) => node.textContent ?? ""),
      )
      .join(" ");

    const numbers = new Set(text.match(/\d[\d,.]*\d|\d/g));
    expect([...numbers].sort()).toEqual(
      ["1", "1,000", "100", "429", "5", "8"].sort(),
    );
  });

  it("checks /health once when asked and shows the time", async () => {
    const response = deferred<Response>();
    fetchMock.mockImplementation(() => response.promise);
    renderPage();

    await check();

    expect(status()).toHaveTextContent("Checking…");
    expect(
      screen.getByRole("button", { name: "Check API status" }),
    ).toBeDisabled();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toBe("http://localhost:8000/health");
    expect(new Headers(init?.headers).get("authorization")).toBeNull();

    await act(async () => {
      response.resolve(healthy());
    });

    expect(status()).toHaveTextContent(/^Healthy\. The API answered at .+\.$/);
    const time = within(status()).getByText(/\d{2}:\d{2}:\d{2}/);
    expect(time.tagName).toBe("TIME");
    expect(Number.isNaN(Date.parse(time.getAttribute("datetime") ?? ""))).toBe(
      false,
    );
    expect(
      screen.getByRole("button", { name: "Check API status" }),
    ).toBeEnabled();
  });

  it("never checks again on its own", async () => {
    vi.useFakeTimers({
      toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval"],
    });
    fetchMock.mockImplementation(async () => healthy());
    renderPage();

    await check();
    expect(status()).toHaveTextContent(/^Healthy\./);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10 * 60_000);
    });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("reports an unreachable API", async () => {
    fetchMock.mockRejectedValue(new TypeError("Failed to fetch"));
    renderPage();

    await check();

    expect(status()).toHaveTextContent(
      /^Unreachable\. No response arrived \(checked at .+\)\. The API may be stopped, the address may be wrong, or the API may not allow this frontend's origin in AGENTSHIELD_CORS_ORIGINS\.$/,
    );
    expect(document.body).not.toHaveTextContent("Failed to fetch");
  });

  it("reports a check that timed out", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    stalled();
    renderPage();

    await check();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000);
    });

    expect(status()).toHaveTextContent(
      /^Unreachable\. The API did not answer within 5 seconds \(checked at .+\)\./,
    );
  });

  it.each([
    [
      "an HTTP error",
      () =>
        new Response('{"detail":"private"}', {
          status: 503,
          headers: { "content-type": "application/json" },
        }),
      " with HTTP 503",
    ],
    [
      "a different body",
      () =>
        new Response('{"status":"degraded"}', {
          headers: { "content-type": "application/json" },
        }),
      " with HTTP 200",
    ],
    [
      "HTML",
      () =>
        new Response("<p>private</p>", {
          headers: { "content-type": "text/html" },
        }),
      " with HTTP 200",
    ],
  ])("reports an unexpected response for %s", async (_name, make, suffix) => {
    fetchMock.mockImplementation(async () => make());
    renderPage();

    await check();

    expect(status()).toHaveTextContent(
      `Unexpected response. The API destination answered${suffix}, but not with the expected health response (checked at`,
    );
    expect(document.body).not.toHaveTextContent("private");
    expect(document.body).not.toHaveTextContent("degraded");
  });

  it("aborts a running check on unmount", async () => {
    stalled();
    const view = renderPage();
    await check();
    const signal = fetchMock.mock.calls[0]?.[1]?.signal;

    await act(async () => {
      view.unmount();
    });

    expect(signal?.aborted).toBe(true);
  });

  it("stores nothing", async () => {
    const setItem = vi.spyOn(Storage.prototype, "setItem");
    fetchMock.mockImplementation(async () => healthy());
    renderPage();

    await check();

    expect(setItem).not.toHaveBeenCalled();
    expect(localStorage).toHaveLength(0);
    expect(sessionStorage).toHaveLength(0);
    expect(document.cookie).toBe("");
  });

  it("disables the check when the configured origin is invalid", async () => {
    vi.stubEnv("NEXT_PUBLIC_AGENTSHIELD_API_ORIGIN", "http://api.example.test");
    vi.resetModules();
    const { default: InvalidPage } = await import("./page");
    render(<InvalidPage />);

    expect(
      screen.getByRole("button", { name: "Check API status" }),
    ).toBeDisabled();
    expect(
      screen.getByText(
        "The API origin is invalid, so the status cannot be checked. See Settings.",
      ),
    ).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent("api.example.test");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
