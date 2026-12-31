// @vitest-environment node
import { inspect } from "node:util";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "./client";
import {
  checkHealth,
  HEALTH_TIMEOUT_MS,
  type HealthFailure,
  HealthCheckError,
} from "./health";

const origin = "http://localhost:8000";
const secret = "private-server-detail";
const fetchMock = vi.fn<typeof fetch>();

const response = (
  body: string,
  { status = 200, type = "application/json" } = {},
): Response =>
  new Response(body, { status, headers: { "content-type": type } });

const failure = async (operation: Promise<unknown>): Promise<unknown> =>
  operation.then(
    () => {
      throw new Error("Expected rejection");
    },
    (error: unknown) => error,
  );

function expectFailure(
  error: unknown,
  reason: HealthFailure,
  status?: number,
): void {
  expect(error).toBeInstanceOf(HealthCheckError);
  expect(error).toBeInstanceOf(ApiError);
  expect(error).toMatchObject({ reason, status });
  expect(inspect(error, { depth: null, showHidden: true })).not.toContain(
    secret,
  );
}

// A fetch that settles only when its signal aborts.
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

function requestSignal(): AbortSignal {
  const signal = fetchMock.mock.calls[0]?.[1]?.signal;
  if (!signal) throw new Error("fetch was not called with a signal");
  return signal;
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("checkHealth", () => {
  it("sends one tokenless GET with the client's fetch options", async () => {
    fetchMock.mockResolvedValue(
      response('{"status":"healthy"}', {
        type: "application/json; charset=utf-8",
      }),
    );

    await expect(checkHealth(origin)).resolves.toEqual({ status: "healthy" });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toBe("http://localhost:8000/health");
    expect(init).toMatchObject({
      method: "GET",
      redirect: "error",
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
    });
    const headers = new Headers(init?.headers);
    expect(headers.get("authorization")).toBeNull();
    expect(headers.get("accept")).toBe("application/json");
    expect(init?.body).toBeUndefined();
    expect(init?.signal).toBeInstanceOf(AbortSignal);
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each([
    ["text/html", `<p>${secret}</p>`],
    ["text/plain", '{"status":"healthy"}'],
    ["", '{"status":"healthy"}'],
  ])("rejects the content type %j", async (type, body) => {
    fetchMock.mockResolvedValue(response(body, { type }));

    expectFailure(await failure(checkHealth(origin)), "content-type", 200);
  });

  it.each([
    ["a different status", '{"status":"ok"}'],
    ["an extra field", `{"status":"healthy","detail":"${secret}"}`],
    ["an array", '["healthy"]'],
    ["invalid JSON", `{"status": ${secret}`],
    ["an empty body", ""],
  ])("rejects a body with %s", async (_name, body) => {
    fetchMock.mockResolvedValue(response(body));

    expectFailure(await failure(checkHealth(origin)), "body", 200);
  });

  it.each([404, 429, 500, 503])("rejects HTTP %i", async (status) => {
    fetchMock.mockResolvedValue(response(`{"detail":"${secret}"}`, { status }));

    expectFailure(await failure(checkHealth(origin)), "status", status);
  });

  it("rejects a response that followed a redirect", async () => {
    const redirected = response('{"status":"healthy"}');
    Object.defineProperty(redirected, "redirected", { value: true });
    fetchMock.mockResolvedValue(redirected);

    expectFailure(await failure(checkHealth(origin)), "redirect", 200);
  });

  it("reports a refused redirect or network error as no response", async () => {
    // fetch rejects with a TypeError when redirect: "error" meets a redirect.
    fetchMock.mockRejectedValue(new TypeError(`fetch failed: ${secret}`));

    expectFailure(await failure(checkHealth(origin)), "network");
  });

  it("gives up after 5 seconds", async () => {
    stalled();
    const pending = failure(checkHealth(origin));
    // fetch is called synchronously, before checkHealth first awaits.
    expect(fetchMock).toHaveBeenCalledTimes(1);

    expect(HEALTH_TIMEOUT_MS).toBe(5_000);
    await vi.advanceTimersByTimeAsync(4_999);
    expect(requestSignal().aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);

    expectFailure(await pending, "timeout");
    expect(requestSignal().aborted).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("times out while the body is still arriving", async () => {
    fetchMock.mockImplementation(async (_url, init) => {
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          init?.signal?.addEventListener("abort", () =>
            controller.error(new DOMException("Aborted", "AbortError")),
          );
        },
      });
      return new Response(body, {
        headers: { "content-type": "application/json" },
      });
    });
    const pending = failure(checkHealth(origin));

    await vi.advanceTimersByTimeAsync(HEALTH_TIMEOUT_MS);

    expectFailure(await pending, "timeout");
  });

  it("stops when the caller aborts", async () => {
    stalled();
    const controller = new AbortController();
    const pending = failure(checkHealth(origin, controller.signal));
    // fetch is called synchronously, before checkHealth first awaits.
    expect(fetchMock).toHaveBeenCalledTimes(1);

    controller.abort();

    expectFailure(await pending, "aborted");
    expect(requestSignal().aborted).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("discards a healthy answer that arrives after the caller aborted", async () => {
    const controller = new AbortController();
    fetchMock.mockImplementation(async () => {
      controller.abort();
      return response('{"status":"healthy"}');
    });

    expectFailure(
      await failure(checkHealth(origin, controller.signal)),
      "aborted",
    );
  });

  it("does not send anything when the signal is already aborted", async () => {
    const controller = new AbortController();
    controller.abort();

    expectFailure(
      await failure(checkHealth(origin, controller.signal)),
      "aborted",
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    "http://api.example.test",
    "https://user:password@api.example.test",
    "https://api.example.test/path",
    "javascript:alert(1)",
    "",
  ])("refuses the origin %j before any request", async (bad) => {
    expectFailure(await failure(checkHealth(bad)), "invalid-origin");
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
