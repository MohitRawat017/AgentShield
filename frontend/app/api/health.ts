import { z } from "zod";
import { ApiError, originSchema } from "./client";

/** How long a status check waits for the API before it gives up. */
export const HEALTH_TIMEOUT_MS = 5_000;

const JSON_TYPE = "application/json";

/** The only body GET /health returns (src/agentshield/api/main.py). */
export const healthResponse = z
  .object({ status: z.literal("healthy") })
  .strict();
export type HealthResponse = z.infer<typeof healthResponse>;

/**
 * Why a status check failed. "network" means no HTTP response arrived: the
 * API is down, the address is wrong, the browser blocked the response under
 * CORS, or the API answered with a redirect, which is never followed.
 */
export type HealthFailure =
  | "invalid-origin"
  | "network"
  | "timeout"
  | "aborted"
  | "status"
  | "redirect"
  | "content-type"
  | "body";

const messages: Readonly<Record<HealthFailure, string>> = {
  "invalid-origin": "Invalid API origin",
  network: "Health check failed",
  timeout: "Health check timed out",
  aborted: "Health check cancelled",
  status: "Unexpected response status",
  redirect: "Unexpected redirect",
  "content-type": "Unexpected response type",
  body: "Invalid response",
};

/** An ApiError that also says why the check failed. Never holds response text. */
export class HealthCheckError extends ApiError {
  readonly reason: HealthFailure;

  constructor(reason: HealthFailure, status?: number) {
    super(messages[reason], status);
    this.reason = reason;
  }
}

function mediaTypeOf(response: Response): string | undefined {
  return response.headers
    .get("content-type")
    ?.split(";", 1)[0]
    ?.trim()
    .toLowerCase();
}

async function discard(response: Response): Promise<void> {
  await response.body?.cancel().catch(() => undefined);
}

/**
 * GET /health once, without a token, using the same fetch options as
 * createClient. Gives up after 5 seconds or when `signal` aborts. Every
 * failure is a HealthCheckError, so no other error or response text escapes.
 */
export async function checkHealth(
  origin: string,
  signal?: AbortSignal,
): Promise<HealthResponse> {
  const parsed = originSchema.safeParse(origin);
  if (!parsed.success) throw new HealthCheckError("invalid-origin");
  if (signal?.aborted) throw new HealthCheckError("aborted");
  const controller = new AbortController();
  let timedOut = false;
  const cancel = (): void => controller.abort();
  signal?.addEventListener("abort", cancel, { once: true });
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, HEALTH_TIMEOUT_MS);
  try {
    const response = await fetch(new URL("/health", parsed.data), {
      method: "GET",
      headers: { Accept: JSON_TYPE },
      signal: controller.signal,
      redirect: "error",
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
    });
    if (response.redirected) {
      await discard(response);
      throw new HealthCheckError("redirect", response.status);
    }
    if (!response.ok) {
      await discard(response);
      throw new HealthCheckError("status", response.status);
    }
    if (mediaTypeOf(response) !== JSON_TYPE) {
      await discard(response);
      throw new HealthCheckError("content-type", response.status);
    }
    let body: unknown;
    try {
      body = await response.json();
    } catch {
      throw new HealthCheckError("body", response.status);
    }
    const result = healthResponse.safeParse(body);
    if (!result.success) throw new HealthCheckError("body", response.status);
    // A result that arrives after a timeout or cancellation is discarded.
    controller.signal.throwIfAborted();
    return result.data;
  } catch (error) {
    if (signal?.aborted) throw new HealthCheckError("aborted");
    if (timedOut) throw new HealthCheckError("timeout");
    if (error instanceof HealthCheckError) throw error;
    throw new HealthCheckError("network");
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", cancel);
  }
}
