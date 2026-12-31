import { originSchema } from "../api/client";

/** Used when NEXT_PUBLIC_AGENTSHIELD_API_ORIGIN is not set at build time. */
export const DEFAULT_API_ORIGIN = "http://localhost:8000";

// Next.js inlines NEXT_PUBLIC_ variables at build time, so the value is read
// once with this exact expression and never changes at runtime.
const parsed = originSchema.safeParse(
  process.env.NEXT_PUBLIC_AGENTSHIELD_API_ORIGIN ?? DEFAULT_API_ORIGIN,
);

/** The API origin every page talks to, or null when the configured value is invalid. */
export const apiOrigin: string | null = parsed.success ? parsed.data : null;
