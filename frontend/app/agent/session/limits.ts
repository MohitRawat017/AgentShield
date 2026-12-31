// Limits of the agent session API (src/agentshield/api/agent_routes.py).
export const MAX_EVENTS_PER_BATCH = 100;
export const MAX_REQUEST_BYTES = 1_048_576;
export const MAX_EVENTS_PER_SESSION = 1_000;
export const MAX_SESSION_EVENT_BYTES = 8_388_608;
export const MAX_CONTEXT_CHARS = 50_000;
export const MAX_SECRET_CHARS = 500;

// Client-only guards. They keep parsing and validation bounded in the browser.
export const MAX_JSON_DEPTH = 64;
/** Pasted event text is capped at 16 Mi UTF-16 code units. */
export const MAX_INPUT_CHARS = 16 * 1024 * 1024;

/** UTF-8 byte length. A lone surrogate counts as U+FFFD (3 bytes). */
export function utf8Length(text: string): number {
  let bytes = 0;
  for (let index = 0; index < text.length; index += 1) {
    const unit = text.charCodeAt(index);
    if (unit < 0x80) bytes += 1;
    else if (unit < 0x800) bytes += 2;
    else if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = text.charCodeAt(index + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        index += 1;
      } else {
        bytes += 3;
      }
    } else bytes += 3;
  }
  return bytes;
}

const loneSurrogate = /\p{Cs}/u;

/** True when any object key or string value contains an unpaired surrogate. */
export function hasLoneSurrogate(value: unknown): boolean {
  const pending: unknown[] = [value];
  while (pending.length > 0) {
    const item = pending.pop();
    if (typeof item === "string") {
      if (loneSurrogate.test(item)) return true;
    } else if (Array.isArray(item)) {
      for (const nested of item) pending.push(nested);
    } else if (typeof item === "object" && item !== null) {
      for (const [key, nested] of Object.entries(item)) {
        if (loneSurrogate.test(key)) return true;
        pending.push(nested);
      }
    }
  }
  return false;
}

/**
 * True when any number in the value would change on the way to the server:
 * `JSON.parse` turns `1e400` into Infinity, which `JSON.stringify` sends as
 * `null`, and rounds integers beyond `Number.MAX_SAFE_INTEGER`.
 */
export function hasUnsafeNumber(value: unknown): boolean {
  const pending: unknown[] = [value];
  while (pending.length > 0) {
    const item = pending.pop();
    if (typeof item === "number") {
      if (
        !Number.isFinite(item) ||
        (Number.isInteger(item) && !Number.isSafeInteger(item))
      ) {
        return true;
      }
    } else if (typeof item === "object" && item !== null) {
      for (const nested of Object.values(item)) pending.push(nested);
    }
  }
  return false;
}

/**
 * True when arrays and objects nest more than `limit` levels.
 * `{}` and `[]` are one level and scalars are zero.
 */
export function exceedsDepth(value: unknown, limit = MAX_JSON_DEPTH): boolean {
  const pending: Array<[unknown, number]> = [[value, 0]];
  while (pending.length > 0) {
    const next = pending.pop();
    if (!next) break;
    const [item, parentDepth] = next;
    if (typeof item !== "object" || item === null) continue;
    const depth = parentDepth + 1;
    if (depth > limit) return true;
    for (const nested of Array.isArray(item) ? item : Object.values(item)) {
      pending.push([nested, depth]);
    }
  }
  return false;
}

/**
 * How many more bytes Python's float `repr` uses than `JSON.stringify` for a
 * number the client sends. They differ only for `0 < |x| < 1e-4`: Python
 * switches to exponent notation below 1e-4 and pads the exponent to two
 * digits (`1e-05`, `1e-07`), while JavaScript writes `0.00001` and `1e-7`.
 * Both use the shortest round-trip digits. Integers and larger values match
 * because the client rejects integers beyond `Number.MAX_SAFE_INTEGER`.
 */
function pythonFloatDelta(value: number): number {
  const magnitude = Math.abs(value);
  if (!(magnitude > 0 && magnitude < 1e-4)) return 0;
  const python = value.toExponential().replace(/e-(\d)$/, "e-0$1");
  return python.length - String(value).length;
}

function pythonNumberDelta(value: unknown): number {
  let delta = 0;
  const pending: unknown[] = [value];
  while (pending.length > 0) {
    const item = pending.pop();
    if (typeof item === "number") delta += pythonFloatDelta(item);
    else if (typeof item === "object" && item !== null) {
      for (const nested of Object.values(item)) pending.push(nested);
    }
  }
  return delta;
}

/**
 * Bytes the server charges for one batch of new events: each event's compact
 * JSON, one separator per event and the two array brackets, which is
 * `sum(bytes) + n + 1` (and 0 for an empty batch).
 *
 * The server re-serializes each received payload with Python
 * `json.dumps(ensure_ascii=False, separators=(",", ":"))`. That matches
 * `JSON.stringify` of the JSON the client sends except for small floats,
 * which `pythonFloatDelta` corrects, so the estimate equals the server's
 * charge. The server stays authoritative and its 422 "Event capacity
 * exceeded" response is still handled.
 */
export function storedBytes(events: readonly unknown[]): number {
  if (events.length === 0) return 0;
  let total = events.length + 1;
  for (const event of events) {
    total += utf8Length(JSON.stringify(event) ?? "null");
    total += pythonNumberDelta(event);
  }
  return total;
}
