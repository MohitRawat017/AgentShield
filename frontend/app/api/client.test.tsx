// @vitest-environment node
import { inspect } from "node:util";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { ApiError, createClient } from "./client";

const origin = "https://api.example.test";
const token = "test-token";
const secret = "private-provider-detail";
const schema = z.object({ id: z.string() });
const fetchMock = vi.fn<typeof fetch>();

const response = (
  body: string,
  status = 200,
  type = "application/json",
): Response =>
  new Response(body, { status, headers: { "content-type": type } });

const failure = async (operation: Promise<unknown>): Promise<unknown> =>
  operation.then(
    () => {
      throw new Error("Expected rejection");
    },
    (error: unknown) => error,
  );

const expectNoLeak = (error: unknown): void => {
  expect(inspect(error, { depth: null, showHidden: true })).not.toContain(
    secret,
  );
};

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("createClient", () => {
  it("sends a secure request and returns transformed JSON", async () => {
    fetchMock.mockResolvedValue(response('{"id":"42"}'));
    const transformed = schema.transform(({ id }) => Number(id));

    const result: number = await createClient(origin, token).json(
      "/items?q=one",
      transformed,
      {
        method: "POST",
        body: { name: "item" },
      },
    );

    expect(result).toBe(42);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toBe(`${origin}/items?q=one`);
    expect(init).toMatchObject({
      method: "POST",
      cache: "no-store",
      redirect: "error",
      credentials: "omit",
    });
    const headers = new Headers(init?.headers);
    expect(headers.get("authorization")).toBe(`Bearer ${token}`);
    expect(headers.get("content-type")).toContain("application/json");
    expect(JSON.parse(String(init?.body))).toEqual({ name: "item" });
  });

  it.each([
    "json",
    "stream",
  ] as const)("propagates cancellation for %s", async (kind) => {
    const controller = new AbortController();
    let requestSignal: AbortSignal | null | undefined;
    fetchMock.mockImplementation((_url, init) => {
      requestSignal = init?.signal;
      return new Promise<Response>((_resolve, reject) => {
        requestSignal?.addEventListener(
          "abort",
          () => reject(requestSignal?.reason),
          { once: true },
        );
      });
    });
    const client = createClient(origin, token);
    const pending = failure(
      kind === "json"
        ? client.json("/items", schema, { signal: controller.signal })
        : client.stream("/events", controller.signal),
    );

    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(requestSignal).toBeDefined();
    controller.abort();

    expect(requestSignal?.aborted).toBe(true);
    await pending;
  });

  it.each([
    "http://external.example.test",
    "https://user:password@api.example.test",
  ])("blocks invalid origin %s before network access", async (invalidOrigin) => {
    await expect(async () =>
      createClient(invalidOrigin, token).json("/items", schema),
    ).rejects.toThrow();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    "https://evil.example.test/items",
    `${origin}/items`,
    "//evil.example.test/items",
    "\\\\evil.example.test\\items",
    "/\\evil.example.test/items",
    "/items\\other",
  ])("blocks unsafe path %s for JSON and streams", async (path) => {
    const client = createClient(origin, token);

    await expect(async () => client.json(path, schema)).rejects.toThrow();
    await expect(async () => client.stream(path)).rejects.toThrow();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("exposes status 409 without leaking the response", async () => {
    fetchMock.mockResolvedValue(
      response(JSON.stringify({ message: secret }), 409),
    );

    const error = await failure(
      createClient(origin, token).json("/items", schema),
    );

    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status: 409 });
    expectNoLeak(error);
  });

  it.each([
    "json",
    "stream",
  ] as const)("does not leak provider exceptions from %s", async (kind) => {
    fetchMock.mockRejectedValue(new Error(secret));
    const client = createClient(origin, token);

    const error = await failure(
      kind === "json"
        ? client.json("/items", schema)
        : client.stream("/events"),
    );

    expectNoLeak(error);
  });

  it.each([
    ["shape", JSON.stringify({ id: 42, detail: secret }), "application/json"],
    ["content type", JSON.stringify({ id: secret }), "text/plain"],
    ["JSON syntax", secret, "application/json"],
  ])("rejects malformed %s without leaking data", async (_name, body, type) => {
    fetchMock.mockResolvedValue(response(body, 200, type));

    const error = await failure(
      createClient(origin, token).json("/items", schema),
    );

    expectNoLeak(error);
  });

  it("returns a secure SSE response body", async () => {
    const event = "data: hello\n\n";
    fetchMock.mockResolvedValue(
      response(event, 200, "text/event-stream; charset=utf-8"),
    );

    const stream = await createClient(origin, token).stream("/events");

    expect(await new Response(stream).text()).toBe(event);
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toBe(`${origin}/events`);
    expect(init).toMatchObject({
      cache: "no-store",
      redirect: "error",
      credentials: "omit",
    });
    expect(new Headers(init?.headers).get("authorization")).toBe(
      `Bearer ${token}`,
    );
  });

  it("rejects a JSON response as a stream without leaking it", async () => {
    fetchMock.mockResolvedValue(response(JSON.stringify({ detail: secret })));

    const error = await failure(createClient(origin, token).stream("/events"));

    expectNoLeak(error);
  });
});

describe("server error details", () => {
  const detailOf = async (
    body: BodyInit,
    status = 422,
    type = "application/json",
  ): Promise<unknown> => {
    fetchMock.mockResolvedValue(
      new Response(body, { status, headers: { "content-type": type } }),
    );
    return failure(createClient(origin, token).json("/items", schema));
  };

  it.each([
    [422, "Invalid events"],
    [422, "Event capacity exceeded"],
    [409, "Evaluation in progress"],
    [429, "Rate limit exceeded. Try again in 60 seconds."],
    [401, "Invalid API key"],
  ])("captures allowlisted detail %i %s", async (status, detail) => {
    const error = await detailOf(JSON.stringify({ detail }), status);

    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status, detail, message: "Request failed" });
  });

  it("captures an allowlisted detail from a charset content type", async () => {
    const error = await detailOf(
      JSON.stringify({ detail: "Session not found" }),
      404,
      "application/json; charset=utf-8",
    );

    expect(error).toMatchObject({ status: 404, detail: "Session not found" });
  });

  it.each([
    ["unknown text", JSON.stringify({ detail: secret })],
    ["near miss", JSON.stringify({ detail: "invalid events" })],
    ["padded", JSON.stringify({ detail: " Invalid events" })],
    ["array detail", JSON.stringify({ detail: [{ msg: secret }] })],
    ["inherited detail", '{"__proto__":{"detail":"Invalid events"}}'],
    ["top-level string", JSON.stringify("Invalid events")],
    ["array body", JSON.stringify(["Invalid events"])],
    ["JSON syntax", `{"detail":"Invalid events" ${secret}`],
    ["empty body", ""],
  ])("ignores %s safely", async (_name, body) => {
    const error = await detailOf(body);

    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status: 422, detail: undefined });
    expectNoLeak(error);
  });

  it("ignores a non-JSON error body", async () => {
    const error = await detailOf("Invalid events", 422, "text/plain");

    expect(error).toMatchObject({ status: 422, detail: undefined });
  });

  it("ignores an invalid UTF-8 error body", async () => {
    const bytes = new TextEncoder().encode('{"detail":"Invalid events"}');
    const invalid = new Uint8Array([...bytes.slice(0, 11), 0xff, 0xfe]);

    const error = await detailOf(invalid);

    expect(error).toMatchObject({ status: 422, detail: undefined });
  });

  it("reads a body of exactly 4096 bytes", async () => {
    const prefix = '{"detail":"Invalid events","pad":"';
    const body = `${prefix}${"x".repeat(4096 - prefix.length - 2)}"}`;
    expect(new TextEncoder().encode(body).byteLength).toBe(4096);

    const error = await detailOf(body);

    expect(error).toMatchObject({ detail: "Invalid events" });
  });

  it("ignores an oversized body and cancels the rest", async () => {
    let pulls = 0;
    let cancelled = false;
    const chunk = new TextEncoder().encode(
      `{"detail":"Invalid events","pad":"${"x".repeat(1000)}`,
    );
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulls += 1;
        controller.enqueue(chunk);
      },
      cancel() {
        cancelled = true;
      },
    });

    const error = await detailOf(body);

    expect(error).toMatchObject({ status: 422, detail: undefined });
    expect(cancelled).toBe(true);
    expect(pulls).toBeLessThan(10);
  });

  it("rethrows the abort reason when aborted during the error read", async () => {
    const controller = new AbortController();
    const reason = new Error("stop reading");
    let started = false;
    const body = new ReadableStream<Uint8Array>({
      pull() {
        started = true;
        return new Promise<void>(() => undefined);
      },
    });
    fetchMock.mockResolvedValue(
      new Response(body, {
        status: 422,
        headers: { "content-type": "application/json" },
      }),
    );

    const pending = failure(
      createClient(origin, token).json("/items", schema, {
        signal: controller.signal,
      }),
    );
    await vi.waitFor(() => expect(started).toBe(true));
    controller.abort(reason);

    expect(await pending).toBe(reason);
  });

  it("keeps the status when the error body fails mid-read", async () => {
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.error(new Error(secret));
      },
    });

    const error = await detailOf(body, 503);

    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status: 503, detail: undefined });
    expectNoLeak(error);
  });

  it("keeps existing call sites working without a detail", () => {
    const error = new ApiError("Request failed", 500);

    expect(error.detail).toBeUndefined();
    expect(new ApiError("Request failed").status).toBeUndefined();
  });
});
