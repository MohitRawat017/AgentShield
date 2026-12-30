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

export class ApiError extends Error {
  readonly status: number | undefined;

  constructor(message: string, status?: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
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
      if (!response.ok || response.redirected) {
        await discard(response);
        throw new ApiError("Request failed", response.status);
      }
      const receivedType = response.headers
        .get("content-type")
        ?.split(";", 1)[0]
        ?.trim()
        .toLowerCase();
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
