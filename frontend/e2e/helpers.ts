import { expect, inject, vi } from "vitest";

/** The API allows 100 requests per minute per client address. */
export const RATE_LIMIT_PER_MINUTE = 100;

/**
 * Requests each live file may send to rate-limited routes, which are every
 * route except GET /health. CORS preflights never reach a route. All files
 * share one server and one address, and the sum stays below the limit even
 * if the whole suite runs within one minute.
 */
export const REQUEST_BUDGET = {
  arena: 30,
  session: 25,
  failures: 25,
  cors: 0,
} as const;

/** The context the recorded fixtures were created with. */
export const RECORDED_CONTEXT = "Fixture assistant.";

export function liveApi(): { origin: string; token: string } {
  return { origin: inject("apiOrigin"), token: inject("apiToken") };
}

export type SentRequest = {
  readonly method: string;
  /** Path and query. */
  readonly path: string;
  /** HTTP status, or null when no response arrived. */
  status: number | null;
};

export type Send = (request: Request) => Promise<Response>;
/** Sees each request first. `send` passes it on to the server. */
export type Interceptor = (request: Request, send: Send) => Promise<Response>;

function isRateLimited(entry: SentRequest): boolean {
  return entry.method !== "OPTIONS" && entry.path !== "/health";
}

/**
 * Replaces the global fetch with a wrapper that records every request, lets
 * a test intercept them and refuses any origin other than the API.
 */
export function trackRequests(origin: string) {
  const original = globalThis.fetch;
  const sent: SentRequest[] = [];
  let interceptor: Interceptor | null = null;

  const send: Send = async (request) => {
    const url = new URL(request.url);
    const entry: SentRequest = {
      method: request.method,
      path: `${url.pathname}${url.search}`,
      status: null,
    };
    sent.push(entry);
    const response = await original(request);
    entry.status = response.status;
    return response;
  };

  vi.stubGlobal(
    "fetch",
    async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = new Request(input, init);
      if (new URL(request.url).origin !== origin) {
        throw new Error(`Request outside the API origin: ${request.url}`);
      }
      return interceptor ? interceptor(request, send) : send(request);
    },
  );

  return {
    sent,
    send,
    intercept(next: Interceptor | null): void {
      interceptor = next;
    },
    /** Requests that count toward the API's rate limit. */
    limited(): number {
      return sent.filter(isRateLimited).length;
    },
    /** "METHOD path" for each request sent since `from`. */
    lines(from = 0): string[] {
      return sent.slice(from).map((entry) => `${entry.method} ${entry.path}`);
    },
    restore(): void {
      vi.unstubAllGlobals();
    },
  };
}

export type Traffic = ReturnType<typeof trackRequests>;

export function expectWithinBudget(traffic: Traffic, budget: number): void {
  const total = Object.values(REQUEST_BUDGET).reduce<number>(
    (sum, n) => sum + n,
    0,
  );
  console.info(
    `[e2e api] ${traffic.limited()} rate-limited requests of ${traffic.sent.length} (budget ${budget})`,
  );
  expect(total).toBeLessThan(RATE_LIMIT_PER_MINUTE);
  expect(traffic.limited()).toBeLessThanOrEqual(budget);
  expect(traffic.sent.filter((entry) => entry.status === 429)).toEqual([]);
}

/** Names of the values that occur in `text`, ignoring case. */
export function leaked(
  text: string,
  values: Readonly<Record<string, string>>,
): string[] {
  const lower = text.toLowerCase();
  return Object.entries(values)
    .filter(([, value]) => lower.includes(value.toLowerCase()))
    .map(([name]) => name);
}

// --- Markdown export invariants ------------------------------------------

const ASCII_PUNCTUATION = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
const WORD_JOINER = "\u2060";
// What GFM renderers turn into links once backslash escapes are resolved.
const AUTOLINK_TRIGGER = /:\/\/|www\.|[-.\w+]@/i;
const TABLE_SEPARATOR = "| --- | --- | --- | ---";
const SECTIONS = [
  "# AgentShield assessment",
  "## Server verdict",
  "## Taxonomy",
  "## Capture issues",
  "## Findings",
  "## Coverage",
  "## Tools and memory",
  "## Recommendations",
  "## Server summary",
  "## About this export",
];

/** Every ASCII punctuation character is part of a backslash escape. */
function allEscaped(text: string): boolean {
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (char === "\\") {
      if (!ASCII_PUNCTUATION.includes(text[index + 1] ?? "")) return false;
      index += 1;
    } else if (ASCII_PUNCTUATION.includes(char)) {
      return false;
    }
  }
  return true;
}

/** Splits a table row on its unescaped pipes. */
function cells(row: string): string[] {
  const parts: string[] = [];
  let current = "";
  for (let index = 0; index < row.length; index += 1) {
    const char = row[index];
    if (char === "\\") {
      current += row.slice(index, index + 2);
      index += 1;
    } else if (char === "|") {
      parts.push(current);
      current = "";
    } else {
      current += char;
    }
  }
  parts.push(current);
  return parts;
}

/** Text as a renderer shows it: escapes resolved, word joiners removed. */
export function readable(markdown: string): string {
  return markdown
    .replace(/\\([\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e])/g, "$1")
    .replaceAll(WORD_JOINER, "");
}

/**
 * Checks the invariants of a session Markdown export and returns what is
 * wrong, or an empty list. Fences close and are longer than any backtick run
 * inside; outside them every line is a fixed structure around fully escaped
 * text, with no autolink trigger; tables have four cells per row; the fixed
 * sections appear in order; no CR, other line separators, control or bidi
 * characters appear anywhere.
 */
export function markdownProblems(markdown: string): string[] {
  const problems: string[] = [];
  if (/[\r\u0085\u2028\u2029]/.test(markdown)) {
    problems.push("a line break other than LF");
  }
  if (/[^\P{Cc}\t\n]/u.test(markdown)) {
    problems.push("a control character");
  }
  if (/[\u202a-\u202e\u2066-\u2069]/.test(markdown)) {
    problems.push("a bidi control character");
  }
  if (!markdown.endsWith("\n") || markdown.endsWith("\n\n")) {
    problems.push("not exactly one final newline");
  }
  const sections: string[] = [];
  let tableRows = 0;
  let fence: { marker: string; body: string[] } | null = null;
  for (const [index, line] of markdown.split("\n").entries()) {
    const where = `line ${index + 1}`;
    if (fence) {
      const { marker, body } = fence;
      if (line === marker) {
        const runs = body.join("\n").match(/`+/g) ?? [];
        if (runs.some((run) => run.length >= marker.length)) {
          problems.push(`${where}: a backtick run as long as its fence`);
        }
        fence = null;
      } else {
        body.push(line);
      }
      continue;
    }
    if (/^`{3,}$/.test(line)) {
      fence = { marker: line, body: [] };
      continue;
    }
    if (line === "") continue;
    if (AUTOLINK_TRIGGER.test(readable(line))) {
      problems.push(`${where}: an autolink trigger`);
    }
    const heading = /^(#{1,3}) (.+)$/.exec(line);
    if (heading) {
      if (heading[1].length < 3) sections.push(line);
      if (!allEscaped(heading[2])) problems.push(`${where}: unescaped heading`);
    } else if (line.startsWith("- ")) {
      if (!allEscaped(line.slice(2))) problems.push(`${where}: unescaped item`);
    } else if (line.startsWith("| ")) {
      tableRows += 1;
      const parts = cells(line);
      if (parts.length !== 5 || parts[0] !== "") {
        problems.push(`${where}: a table row without exactly four cells`);
      } else if (
        line !== TABLE_SEPARATOR &&
        !parts.slice(1).every((cell) => allEscaped(cell.trim()))
      ) {
        problems.push(`${where}: unescaped cell`);
      }
    } else if (!allEscaped(line)) {
      problems.push(`${where}: unescaped paragraph`);
    }
  }
  if (fence) problems.push("an unclosed fence");
  if (tableRows !== 12) {
    problems.push(
      `${tableRows} table rows instead of a header, a separator and 10 checks`,
    );
  }
  const fixed = sections.filter((line) => line !== "## Base evaluation");
  if (JSON.stringify(fixed) !== JSON.stringify(SECTIONS)) {
    problems.push(`sections ${JSON.stringify(sections)}`);
  }
  return problems;
}
