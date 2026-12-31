import { z } from "zod";

function parseOrigin(value: string): URL | null {
  if (/\p{Cc}/u.test(value) || !/^https?:\/\/[^/?#@\\\s]+\/?$/i.test(value)) {
    return null;
  }
  try {
    const url = new URL(value);
    const loopback =
      url.hostname === "localhost" ||
      url.hostname === "[::1]" ||
      /^127\.\d+\.\d+\.\d+$/.test(url.hostname);
    return url.protocol === "https:" || loopback ? url : null;
  } catch {
    return null;
  }
}

export const originSchema = z
  .string()
  .refine((value) => parseOrigin(value) !== null)
  .transform((value) => new URL(value).origin);
export type Origin = z.infer<typeof originSchema>;

export const tokenSchema = z.string().regex(/^[!-~]+$/);
export type Token = z.infer<typeof tokenSchema>;

export const apiPathSchema = z
  .string()
  .refine(
    (value) =>
      value.startsWith("/") &&
      !value.startsWith("//") &&
      !value.includes("\\") &&
      !/\p{Cc}/u.test(value),
  );
export type ApiPath = z.infer<typeof apiPathSchema>;

// Exact server `detail` strings that are safe to act on. Anything else in an
// error body is ignored so response text never reaches messages or the UI.
export const serverDetails = [
  "Invalid events",
  "Event capacity exceeded",
  "Session is not active",
  "Session cannot be evaluated",
  "No events to evaluate",
  "Evaluation in progress",
  "Session not found",
  "Request too large",
  "Session capacity reached",
  "Run capacity reached",
  "Run already has an active stream",
  "Invalid request",
  "Rate limit exceeded. Try again in 60 seconds.",
  "Authentication required. Provide Bearer token.",
  "Invalid API key",
] as const;
export type ServerDetail = (typeof serverDetails)[number];

const allowedDetails: ReadonlySet<string> = new Set(serverDetails);
const MAX_ERROR_BODY_BYTES = 4096;

export class ApiError extends Error {
  readonly status: number | undefined;
  readonly detail: ServerDetail | undefined;

  constructor(message: string, status?: number, detail?: ServerDetail) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

type RequestOptions = {
  method?: "GET" | "POST" | "DELETE";
  body?: unknown;
  signal?: AbortSignal;
};

function safeError(
  error: unknown,
  signal: AbortSignal | undefined,
  message: string,
): unknown {
  if (signal?.aborted) return signal.reason;
  return error instanceof ApiError ? error : new ApiError(message);
}

async function discard(response: Response): Promise<void> {
  await response.body?.cancel().catch(() => undefined);
}

function mediaTypeOf(response: Response): string | undefined {
  return response.headers
    .get("content-type")
    ?.split(";", 1)[0]
    ?.trim()
    .toLowerCase();
}

function isServerDetail(value: unknown): value is ServerDetail {
  return typeof value === "string" && allowedDetails.has(value);
}

// Reads at most MAX_ERROR_BODY_BYTES of a JSON error body and returns its
// `detail` only when it exactly matches the allowlist. The rest of the body
// is cancelled. Only an abort escapes, as the signal's reason.
async function readDetail(
  response: Response,
  signal: AbortSignal | undefined,
): Promise<ServerDetail | undefined> {
  if (mediaTypeOf(response) !== "application/json" || !response.body) {
    await discard(response);
    return undefined;
  }
  const reader = response.body.getReader();
  // Cancelling releases a pending read even if the source never settles.
  const cancel = (): void => {
    void reader.cancel(signal?.reason).catch(() => undefined);
  };
  signal?.addEventListener("abort", cancel, { once: true });
  const chunks: Uint8Array[] = [];
  let size = 0;
  let complete = false;
  try {
    while (size <= MAX_ERROR_BODY_BYTES) {
      signal?.throwIfAborted();
      const chunk = await reader.read();
      signal?.throwIfAborted();
      if (chunk.done) {
        complete = true;
        break;
      }
      chunks.push(chunk.value);
      size += chunk.value.byteLength;
    }
  } catch {
    if (signal?.aborted) throw signal.reason;
    return undefined;
  } finally {
    signal?.removeEventListener("abort", cancel);
    if (!complete) cancel();
    reader.releaseLock();
  }
  if (size > MAX_ERROR_BODY_BYTES) return undefined;
  try {
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const parsed: unknown = JSON.parse(text);
    if (
      typeof parsed === "object" &&
      parsed !== null &&
      !Array.isArray(parsed) &&
      Object.hasOwn(parsed, "detail")
    ) {
      const detail: unknown = (parsed as { detail: unknown }).detail;
      return isServerDetail(detail) ? detail : undefined;
    }
  } catch {
    // Malformed error bodies carry no usable reason.
  }
  return undefined;
}

export function createClient(origin: string, token: string) {
  const parsedOrigin = originSchema.safeParse(origin);
  const parsedToken = tokenSchema.safeParse(token);
  if (!parsedOrigin.success || !parsedToken.success) {
    throw new ApiError("Invalid client configuration");
  }
  const baseOrigin = parsedOrigin.data;
  const bearer = parsedToken.data;

  async function request(
    path: string,
    mediaType: "application/json" | "text/event-stream",
    { method = "GET", body, signal }: RequestOptions,
  ): Promise<Response> {
    signal?.throwIfAborted();
    try {
      const parsedPath = apiPathSchema.safeParse(path);
      if (!parsedPath.success) throw new ApiError("Invalid request path");
      const url = new URL(parsedPath.data, baseOrigin);
      if (url.origin !== baseOrigin) {
        throw new ApiError("Invalid request path");
      }

      const headers = new Headers({
        Accept: mediaType,
        Authorization: `Bearer ${bearer}`,
      });
      let serialized: string | undefined;
      if (body !== undefined) {
        if (method !== "POST") throw new ApiError("Invalid request body");
        serialized = JSON.stringify(body);
        if (serialized === undefined) {
          throw new ApiError("Invalid request body");
        }
        headers.set("Content-Type", "application/json");
      }

      const response = await fetch(url, {
        method,
        headers,
        body: serialized,
        signal,
        redirect: "error",
        cache: "no-store",
        credentials: "omit",
        referrerPolicy: "no-referrer",
      });
      if (!response.ok) {
        const detail = await readDetail(response, signal);
        throw new ApiError("Request failed", response.status, detail);
      }
      if (response.redirected) {
        await discard(response);
        throw new ApiError("Request failed", response.status);
      }
      const receivedType = mediaTypeOf(response);
      if (receivedType !== mediaType) {
        await discard(response);
        throw new ApiError("Unexpected response type", response.status);
      }
      signal?.throwIfAborted();
      return response;
    } catch (error) {
      throw safeError(error, signal, "Request failed");
    }
  }

  return {
    async json<S extends z.ZodTypeAny>(
      path: string,
      schema: S,
      options: RequestOptions = {},
    ): Promise<z.output<S>> {
      const response = await request(path, "application/json", options);
      try {
        const data: unknown = await response.json();
        const result: z.SafeParseReturnType<
          z.input<S>,
          z.output<S>
        > = await schema.safeParseAsync(data);
        options.signal?.throwIfAborted();
        if (!result.success) throw new ApiError("Invalid response");
        return result.data;
      } catch (error) {
        throw safeError(error, options.signal, "Invalid response");
      }
    },

    async stream(
      path: string,
      signal?: AbortSignal,
    ): Promise<ReadableStream<Uint8Array>> {
      const response = await request(path, "text/event-stream", { signal });
      if (!response.body) {
        throw new ApiError("Missing response body", response.status);
      }
      const reader = response.body.getReader();
      return new ReadableStream<Uint8Array>(
        {
          async pull(controller) {
            try {
              const chunk = await reader.read();
              signal?.throwIfAborted();
              if (chunk.done) controller.close();
              else controller.enqueue(chunk.value);
            } catch (error) {
              controller.error(safeError(error, signal, "Stream failed"));
            }
          },
          async cancel(reason) {
            await reader.cancel(reason).catch(() => undefined);
          },
        },
        { highWaterMark: 0 },
      );
    },
  };
}
