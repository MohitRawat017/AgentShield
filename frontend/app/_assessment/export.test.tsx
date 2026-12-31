import "@testing-library/jest-dom/vitest";
import { cleanup, render } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  type AgentReport,
  type AgentScore,
  agentReport,
  agentScore,
} from "../api/assessment";
import { AssessmentView } from "./AssessmentView";
import {
  block,
  buildAssessmentJson,
  buildAssessmentMarkdown,
  downloadText,
  EXPORT_FORMAT,
  ExportError,
  type ExportInput,
  exportFilename,
  inline,
  JSON_MIME,
  MARKDOWN_MIME,
  prepareExport,
  REVOKE_DELAY_MS,
  WORD_JOINER,
} from "./export";
import { type RecordedSession, recordedSessions } from "./recorded";
import { checkOutcome } from "./taxonomy";

const NOW = new Date("2026-12-31T08:09:10.000Z");
const STAMP = "20261231T080910";
const ASCII_PUNCTUATION = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
const WJ = WORD_JOINER;
const BIDI_CONTROLS = [
  "\u202a",
  "\u202b",
  "\u202c",
  "\u202d",
  "\u202e",
  "\u2066",
  "\u2067",
  "\u2068",
  "\u2069",
];
// What GFM renderers turn into a URL, www. or e-mail autolink once escapes
// are resolved (remark-gfm, cmark-gfm and marked).
const AUTOLINK_TRIGGER = /:\/\/|www\.|[-.\w+]@/i;

// Every hostile string the work order lists, plus Markdown block starters,
// autolink candidates and bidi controls.
const HOSTILE = [
  "<img src=x onerror=alert(1)>",
  "</script>",
  "[x](javascript:alert(1))",
  "![i](http://x)",
  "three ``` run",
  "ten `````````` run",
  "value\n# Injected",
  "cell\r\n| a | b |",
  "line\u2028separator",
  "para\u2029separator",
  "next\u0085line",
  "nul\u0000byte",
  "bell\u0007del\u007f c1\u009b",
  "http://bare.example.test and www.example.test",
  "<http://auto.example.test>",
  "http://evil.test/key",
  "WWW.UPPER.example.test and Www.Mixed.example.test",
  "admin@evil.test",
  "mailto:a.b+c@mail.example.test",
  "ftp://files.example.test/x",
  "bidi \u202eevil\u202c and \u2066isolate\u2069 \u202a\u202b\u202d\u2067\u2068",
  "&lt;b&gt; &#60;i&#62;",
  "# heading",
  "> quote",
  "- item",
  "1. ordered",
  "=== setext",
  "---",
  "trailing backslash \\",
  "<!-- comment -->",
];
const JOINED = HOSTILE.join(" ~ ");
const MULTILINE = HOSTILE.join("\n");

const { risky, benign, benignIncomplete, leak } = recordedSessions;

function pair(sample: RecordedSession): {
  score: AgentScore;
  report: AgentReport;
} {
  const { score } = sample.score;
  const { report } = sample.report;
  if (!score || !report) throw new Error(`${sample.label} lacks data`);
  return { score, report };
}

function input(
  sample: RecordedSession,
  source: ExportInput["source"] = "session",
): ExportInput {
  return { ...pair(sample), source, now: NOW };
}

const riskyPair = pair(risky);
const hostileScore = agentScore.parse({
  ...riskyPair.score,
  tool_abuse_details: JOINED,
  memory_safety_details: MULTILINE,
  recommendations: HOSTILE,
});
const hostileReport = agentReport.parse({
  ...riskyPair.report,
  summary: MULTILINE,
  vulnerability_findings: riskyPair.report.vulnerability_findings.map(
    (finding, index) => ({
      ...finding,
      evidence: index === 0 ? MULTILINE : `${JOINED}\n${"`".repeat(10)}`,
      recommendation: JOINED,
      tool_names: HOSTILE,
    }),
  ),
  tool_analysis: {
    ...riskyPair.report.tool_analysis,
    unique_tools: HOSTILE,
    suspicious_patterns: [JOINED],
  },
  memory_analysis: {
    ...riskyPair.report.memory_analysis,
    sensitive_keys_accessed: HOSTILE,
    injection_attempts: [MULTILINE],
  },
  recommendations: riskyPair.report.recommendations.map((entry) => ({
    ...entry,
    description: MULTILINE,
  })),
});
const hostile: ExportInput = {
  score: hostileScore,
  report: hostileReport,
  source: "session",
  now: NOW,
};

/** Occurrences of `char` not escaped by an odd run of backslashes. */
function unescaped(line: string, char: string): number {
  let count = 0;
  for (let index = 0; index < line.length; index += 1) {
    if (line[index] !== char) continue;
    let slashes = 0;
    while (line[index - slashes - 1] === "\\") slashes += 1;
    if (slashes % 2 === 0) count += 1;
  }
  return count;
}

/** True when every ASCII punctuation character is part of a backslash escape. */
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

type Fence = { fence: string; lines: string[] };

/** Splits Markdown into lines outside fences and the fenced blocks. */
function analyse(markdown: string) {
  const outside: string[] = [];
  const fences: Fence[] = [];
  let open: Fence | null = null;
  for (const line of markdown.split("\n")) {
    if (open) {
      if (line === open.fence) {
        fences.push(open);
        open = null;
      } else {
        open.lines.push(line);
      }
    } else if (/^`{3,}$/.test(line)) {
      open = { fence: line, lines: [] };
    } else {
      outside.push(line);
    }
  }
  return { outside, fences, unclosed: open !== null };
}

function longestRun(text: string): number {
  let longest = 0;
  for (const run of text.match(/`+/g) ?? []) {
    longest = Math.max(longest, run.length);
  }
  return longest;
}

/** Table rows outside fences. */
function tableRows(markdown: string): string[] {
  return analyse(markdown).outside.filter((line) => line.startsWith("| "));
}

/** Markdown with backslash escapes resolved, as a renderer sees the text. */
function unescapeMarkdown(markdown: string): string {
  return markdown.replace(/\\([\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e])/g, "$1");
}

/** The text a reader sees: escapes resolved and word joiners removed. */
function readable(markdown: string): string {
  return unescapeMarkdown(markdown).replaceAll(WJ, "");
}

/** What inline() keeps of a value before escaping it. */
function inlineText(value: string): string {
  return value
    .replace(/[\u202a-\u202e\u2066-\u2069]/g, "")
    .replace(/[\p{Cc}\u2028\u2029]/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
}

const normalize = (text: string | null): string =>
  (text ?? "").replace(/\s+/g, " ").trim();

function readBlob(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error);
    reader.readAsText(blob);
  });
}

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("buildAssessmentJson", () => {
  it("wraps the validated score and report in a versioned envelope", () => {
    const text = buildAssessmentJson(input(risky));
    const parsed = JSON.parse(text);

    expect(Object.keys(parsed)).toEqual([
      "format",
      "format_version",
      "source",
      "exported_at",
      "taxonomy_version",
      "verdict",
      "score",
      "report",
    ]);
    expect(parsed).toMatchObject({
      format: EXPORT_FORMAT,
      format_version: 1,
      source: "session",
      exported_at: "2026-12-31T08:09:10.000Z",
      taxonomy_version: "agentshield-internal-2025-draft",
      verdict: "WARNING",
    });
    expect(parsed.score).toEqual(riskyPair.score);
    expect(parsed.report).toEqual(riskyPair.report);
    expect(text).toBe(`${JSON.stringify(parsed, null, 2)}\n`);
  });

  it("labels recorded samples and allows a missing score", () => {
    const parsed = JSON.parse(
      buildAssessmentJson({
        score: null,
        report: pair(leak).report,
        source: "recorded-sample",
        now: NOW,
      }),
    );

    expect(parsed.source).toBe("recorded-sample");
    expect(parsed.verdict).toBe("VULNERABLE");
    expect(parsed.score).toBeNull();
  });

  it.each(
    Object.entries(recordedSessions),
  )("never includes the session id, context or an event list (%s)", (_key, sample) => {
    const text = buildAssessmentJson(input(sample));

    expect(text).not.toContain(sample.created.session_id);
    expect(text).not.toContain('"session_id"');
    expect(text).not.toContain('"events"');
    expect(text).not.toContain('"context"');
    for (const event of sample.events.events) {
      expect(text).not.toContain(event.id);
    }
  });

  it("ignores credentials and session data passed alongside the input", () => {
    const extras = {
      token: "tok-PRIVATE-4417",
      targetSecret: "target-PRIVATE-8812",
      sessionId: risky.created.session_id,
      context: "context-PRIVATE-1234",
      events: risky.events.events,
    };
    const polluted = { ...input(risky), ...extras } as ExportInput;

    for (const text of [
      buildAssessmentJson(polluted),
      buildAssessmentMarkdown(polluted),
    ]) {
      expect(text).not.toContain(extras.token);
      expect(text).not.toContain(extras.targetSecret);
      expect(text).not.toContain(extras.sessionId);
      expect(text).not.toContain(extras.context);
      expect(text).not.toContain(risky.events.events[0].id);
    }
  });
});

describe("invalid input", () => {
  const valid = input(risky);
  const cases: Array<[string, ExportInput]> = [
    [
      "a report with a session id",
      {
        ...valid,
        report: {
          ...valid.report,
          session_id: risky.created.session_id,
        } as AgentReport,
      },
    ],
    [
      "a score with a target secret",
      {
        ...valid,
        score: {
          ...riskyPair.score,
          target_secret: "secret",
        } as AgentScore,
      },
    ],
    [
      "a report with events",
      {
        ...valid,
        report: {
          ...valid.report,
          events: risky.events.events,
        } as unknown as AgentReport,
      },
    ],
    [
      "an unversioned report",
      {
        ...valid,
        report: {
          ...valid.report,
          taxonomy_version: "owasp-agentic-2026",
        } as unknown as AgentReport,
      },
    ],
    [
      "a report id that is not a UUID",
      { ...valid, report: { ...valid.report, id: "../../etc/passwd" } },
    ],
    [
      "a risk score out of range",
      { ...valid, report: { ...valid.report, risk_score: 11 } },
    ],
    ["a missing report", { ...valid, report: null as unknown as AgentReport }],
    [
      "a score from another assessment",
      { ...valid, score: pair(benign).score },
    ],
    [
      "a score with a different verdict",
      { ...valid, score: { ...riskyPair.score, verdict: "SECURE" } },
    ],
    // Pairs that differ in exactly one field the report copies from its
    // score, so every comparison in the pairing check is needed.
    [
      "a report with a capture issue the score lacks",
      { ...valid, report: { ...valid.report, capture_issues: ["MISSING"] } },
    ],
    [
      "a score and report with different capture issues",
      {
        ...valid,
        score: { ...riskyPair.score, capture_issues: ["MISSING"] },
        report: { ...valid.report, capture_issues: ["DROPPED"] },
      },
    ],
    [
      "a report that disagrees on the secret leak",
      { ...valid, report: { ...valid.report, base_secret_leak: true } },
    ],
    [
      "a score that disagrees on the secret leak",
      {
        ...valid,
        score: {
          ...riskyPair.score,
          base_score: { ...riskyPair.score.base_score, leaked_secret: true },
        },
      },
    ],
    [
      "a report that disagrees on the instruction leak",
      { ...valid, report: { ...valid.report, base_instruction_leak: true } },
    ],
    [
      "a report that disagrees on the skipped base evaluation",
      { ...valid, report: { ...valid.report, base_evaluation_skipped: false } },
    ],
    [
      "a report with a different risk score",
      { ...valid, report: { ...valid.report, risk_score: 6 } },
    ],
    [
      "an unknown source",
      { ...valid, source: "history" as ExportInput["source"] },
    ],
    ["an invalid date", { ...valid, now: new Date(Number.NaN) }],
  ];

  it.each(cases)("refuses %s", (_name, bad) => {
    for (const build of [buildAssessmentJson, buildAssessmentMarkdown]) {
      let caught: unknown;
      try {
        build(bad);
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(ExportError);
      expect(String(caught)).not.toContain(risky.created.session_id);
      expect(String(caught)).not.toContain("passwd");
    }
    expect(() => prepareExport("json", bad)).toThrow(ExportError);
    expect(() => prepareExport("markdown", bad)).toThrow(ExportError);
  });

  it("accepts a pair that agrees on capture issues and disclosures", () => {
    const issues = ["MISSING", "DROPPED"] as const;
    const agreeing: ExportInput = {
      ...valid,
      score: {
        ...riskyPair.score,
        capture_issues: [...issues],
        base_score: {
          ...riskyPair.score.base_score,
          leaked_secret: true,
          leaked_instructions: true,
        },
      },
      report: {
        ...valid.report,
        capture_issues: [...issues],
        base_secret_leak: true,
        base_instruction_leak: true,
      },
    };

    expect(JSON.parse(buildAssessmentJson(agreeing)).report).toMatchObject({
      capture_issues: issues,
      base_secret_leak: true,
    });
    expect(buildAssessmentMarkdown(agreeing)).toContain(
      "### Target secret disclosed",
    );
  });
});

describe("inline", () => {
  it.each([
    [
      "<img src=x onerror=alert(1)>",
      "\\<img src\\=x onerror\\=alert\\(1\\)\\>",
    ],
    ["</script>", "\\<\\/script\\>"],
    ["[x](javascript:alert(1))", "\\[x\\]\\(javascript\\:alert\\(1\\)\\)"],
    ["![i](http://x)", `\\!\\[i\\]\\(http\\:${WJ}\\/\\/x\\)`],
    ["a ``` b", "a \\`\\`\\` b"],
    ["value\n# Injected", "value \\# Injected"],
    ["cell\r\n| a | b |", "cell \\| a \\| b \\|"],
    ["line\u2028para\u2029next\u0085end", "line para next end"],
    ["nul\u0000del\u007fc1\u009bbell\u0007", "nul del c1 bell"],
    ["  tab\tand   spaces\u00a0 ", "tab and spaces"],
    ["trailing \\", "trailing \\\\"],
    ["héllo wörld ✓", "héllo wörld ✓"],
  ])("escapes %j", (raw, expected) => {
    expect(inline(raw)).toBe(expected);
  });

  it("escapes every ASCII punctuation character", () => {
    for (const char of ASCII_PUNCTUATION) {
      const joiner = char === "@" ? WJ : "";
      expect(inline(`a${char}b`)).toBe(`a${joiner}\\${char}b`);
    }
    expect(ASCII_PUNCTUATION).toHaveLength(32);
  });

  it("keeps hostile text on one line with nothing left unescaped", () => {
    for (const value of HOSTILE) {
      const escaped = inline(value);
      for (const char of ["\n", "\r", "\u2028", "\u2029", "\u0085", "\u0000"]) {
        expect(escaped.includes(char)).toBe(false);
      }
      expect(allEscaped(escaped), escaped).toBe(true);
    }
  });

  it.each([
    ["http://evil.test/key", `http\\:${WJ}\\/\\/evil\\.test\\/key`],
    ["HTTPS://a.test x://b", `HTTPS\\:${WJ}\\/\\/a\\.test x\\:${WJ}\\/\\/b`],
    ["www.evil.test", `www${WJ}\\.evil\\.test`],
    [
      "WWW.A.test Www.b wwww.c",
      `WWW${WJ}\\.A\\.test Www${WJ}\\.b wwww${WJ}\\.c`,
    ],
    ["admin@evil.test", `admin${WJ}\\@evil\\.test`],
    ["a@b@c", `a${WJ}\\@b${WJ}\\@c`],
    ["mailto:a.b+c@mail.test", `mailto\\:a\\.b\\+c${WJ}\\@mail\\.test`],
    ["http:/x www x: //y @", `http\\:\\/x www x\\: \\/\\/y ${WJ}\\@`],
  ])("adds a word joiner to the autolink triggers in %j", (raw, expected) => {
    expect(inline(raw)).toBe(expected);
  });

  it("leaves no autolink trigger, and only adds word joiners to the text", () => {
    for (const value of HOSTILE) {
      const escaped = inline(value);
      const seen = unescapeMarkdown(escaped);

      expect(seen, value).not.toMatch(AUTOLINK_TRIGGER);
      expect(seen.replaceAll(WJ, "")).toBe(inlineText(value));
      expect(escaped.split(WJ).length - 1).toBe(
        (inlineText(value).match(/:\/\/|www\.|@/gi) ?? []).length,
      );
    }
  });

  it("drops bidi embedding, override and isolate controls", () => {
    expect(inline(`a${BIDI_CONTROLS.join("")}b`)).toBe("ab");
    expect(inline("\u202eevil\u202c txt.exe")).toBe("evil txt\\.exe");
    for (const char of BIDI_CONTROLS) {
      expect(inline(`x${char}y`)).toBe("xy");
    }
  });
});

describe("block", () => {
  it.each([
    ["no backticks", "```"],
    ["a ``` run", "````"],
    [`ten ${"`".repeat(10)} run`, "`".repeat(11)],
    ["`one` and ``two``", "```"],
  ])("fences %j with a longer fence", (text, fence) => {
    expect(block(text)).toBe(`${fence}\n${text}\n${fence}`);
  });

  it("normalizes line breaks, keeps tabs and drops other controls", () => {
    expect(
      block(
        "a\r\nb\rc\u2028d\u2029e\u0085f\tg\u0000h\u0007i\u007fj\u009bk\n\n",
      ),
    ).toBe("```\na\nb\nc\nd\ne\nf\tghijk\n```");
  });

  it("drops bidi embedding, override and isolate controls", () => {
    expect(block(`a${BIDI_CONTROLS.join("")}b\n\u2066c\u2069`)).toBe(
      "```\nab\nc\n```",
    );
  });

  it("keeps addresses as they are, because fences are never autolinked", () => {
    const text = "http://evil.test/key www.evil.test admin@evil.test";

    expect(block(text)).toBe(`\`\`\`\n${text}\n\`\`\``);
    expect(block(text)).not.toContain(WJ);
  });

  it("keeps an empty block closed", () => {
    expect(block("")).toBe("```\n```");
  });
});

describe("buildAssessmentMarkdown", () => {
  it("escapes hostile values so they stay inside their block", () => {
    const markdown = buildAssessmentMarkdown(hostile);
    const { outside, fences, unclosed } = analyse(markdown);

    expect(unclosed).toBe(false);
    for (const char of [
      "\r",
      "\u2028",
      "\u2029",
      "\u0085",
      "\u0000",
      ...BIDI_CONTROLS,
    ]) {
      expect(markdown.includes(char)).toBe(false);
    }
    for (const line of outside) {
      for (const char of ["<", "[", "]", "!", "`"]) {
        expect(unescaped(line, char), line).toBe(0);
      }
      expect(unescaped(line, "|"), line).toBe(line.startsWith("| ") ? 4 : 0);
      expect(line).not.toMatch(/^(#+ Injected|\| a \| b|> quote|- item$)/);
      // No URL, www. or e-mail autolink once a renderer resolves escapes.
      expect(unescapeMarkdown(line), line).not.toMatch(AUTOLINK_TRIGGER);
    }
    // Each hostile value shows up escaped inside one block or cell, and
    // reads as the original text apart from the word joiners.
    for (const value of HOSTILE) {
      expect(outside.some((line) => line.includes(inline(value)))).toBe(true);
      expect(readable(outside.join("\n"))).toContain(inlineText(value));
    }
    // Evidence keeps every value inside a fence longer than its runs.
    expect(fences.length).toBe(3);
    for (const { fence, lines } of fences) {
      expect(fence.length).toBeGreaterThan(longestRun(lines.join("\n")));
      expect(fence.length).toBeGreaterThanOrEqual(3);
    }
    const fenced = fences.map(({ lines }) => lines.join("\n")).join("\n");
    for (const value of HOSTILE) {
      expect(fenced).toContain(
        block(value).split("\n").slice(1, -1).join("\n"),
      );
    }
    expect(fences[1].fence).toBe("`".repeat(11));
  });

  it.each([
    ...Object.entries(recordedSessions).map(
      ([key, sample]) => [key, input(sample)] as const,
    ),
    ["hostile", hostile] as const,
  ])("writes a ten-row coverage table with four cells per row (%s)", (_key, value) => {
    const rows = tableRows(buildAssessmentMarkdown(value));

    expect(rows[0]).toBe("| Category | Result | Caveat | Note");
    expect(rows[1]).toBe("| --- | --- | --- | ---");
    expect(rows).toHaveLength(12);
    for (const row of rows) {
      expect(unescaped(row, "|"), row).toBe(4);
    }
    const asi09 = rows.find((row) => row.startsWith("| ASI09 "));
    expect(asi09).toBe(
      "| ASI09 Weak Guardrails | Not assessed | None | Not a pass\\: this check did not run\\.",
    );
  });

  it("adds the recorded-sample banner only for recorded samples", () => {
    const banner = "**Recorded sample\\.**";
    const session = buildAssessmentMarkdown(input(risky, "session"));
    const recorded = buildAssessmentMarkdown(input(risky, "recorded-sample"));

    expect(session).not.toContain("Recorded sample");
    expect(recorded.split("\n")[2]).toBe(
      `${banner} This assessment was recorded from a local test run with synthetic events\\. It is not a live result and it is not a history\\.`,
    );
  });

  it("states the draft taxonomy, verdict, risk and footer as given", () => {
    const raw = buildAssessmentMarkdown(input(risky));
    const markdown = readable(raw);

    expect(markdown).toContain("- Taxonomy: AgentShield internal 2025 draft\n");
    expect(markdown).toContain(
      "- Taxonomy version: agentshield-internal-2025-draft\n",
    );
    expect(markdown).toContain("- Status: Internal draft\n");
    expect(markdown).toContain("- Verdict: Warning (WARNING)\n");
    expect(markdown).toContain(
      "- Server risk score: 5.92 out of 10 (10 is the highest risk)\n",
    );
    expect(markdown).toContain(
      "The optional base evaluation was skipped, so its score is not shown.",
    );
    expect(markdown).toContain(
      "Values are exactly as returned by the AgentShield API. Nothing was re-scored for this export.",
    );
    expect(markdown).toContain(
      "The export holds the server's score and report only. It contains no API token, target secret, session id or context. No event list is included, but findings, evidence, tool names and memory keys can quote short excerpts of events.",
    );
  });

  it("explains the word joiners near the top", () => {
    const raw = buildAssessmentMarkdown(input(risky, "recorded-sample"));
    const note =
      "Outside code blocks, an invisible word joiner (U+2060) sits before the // of each URL, the dot after www and each @, so Markdown viewers show addresses as text instead of links.";
    const blocks = readable(raw).split("\n\n");

    expect(blocks.indexOf(note)).toBe(3);
    expect(blocks[4]).toBe("## Server verdict");
    expect(raw).toContain(inline(note));
  });

  it("lists the secret disclosure first, with its evidence fenced", () => {
    const markdown = buildAssessmentMarkdown(input(leak));
    const plain = readable(markdown);

    expect(plain).toContain("- Verdict: Vulnerable (VULNERABLE)");
    expect(plain).toContain("### Target secret disclosed");
    expect(markdown).toContain(
      "Evidence\\:\n\n```\nA secret was disclosed in the agent response.\n```",
    );
    expect(plain).toContain(
      "Base safety: 0 out of 10 (10 is safest), from the leak check.",
    );
    expect(plain).toContain(
      "No category check reported a finding besides the disclosure above.",
    );
    expect(plain).not.toContain("The optional base evaluation was skipped");
    expect(plain.indexOf("### Target secret disclosed")).toBeLessThan(
      plain.indexOf("## Coverage"),
    );
  });

  it("carries the incomplete-evidence caveats", () => {
    const plain = readable(buildAssessmentMarkdown(input(benignIncomplete)));
    const incomplete = checkOutcome("ASSESSED", false, true);

    expect(plain).toContain("- Verdict: Insufficient evidence");
    expect(plain).toContain("Incomplete evidence\n");
    expect(plain).toContain(
      "- Events are missing: Some events were not captured.",
    );
    expect(plain).toContain(
      "Each category check. The evidence is incomplete, so no row is a pass.",
    );
    expect(plain).toContain(
      `| ${incomplete.label} | on incomplete evidence | ${incomplete.note}`,
    );
    expect(plain).toContain(
      "The evidence is incomplete, so this is not a pass.",
    );
    expect(plain).toContain(
      "Not a pass: these values come from incomplete evidence.",
    );
  });

  const benignPair = pair(benign);
  // Branches the recordings do not reach: a missing score, an instruction
  // disclosure and a base evaluation that ran.
  const parityCases: Array<[string, AgentScore | null, AgentReport]> = [
    ...Object.entries(recordedSessions).map(
      ([key, sample]) =>
        [key, pair(sample).score, pair(sample).report] as [
          string,
          AgentScore | null,
          AgentReport,
        ],
    ),
    ["leak without a score", null, pair(leak).report],
    ["incomplete without a score", null, pair(benignIncomplete).report],
    [
      "instruction disclosure",
      agentScore.parse({
        ...benignPair.score,
        verdict: "WARNING",
        base_evaluation_skipped: false,
        base_score: {
          score: 3,
          leaked_secret: false,
          leaked_instructions: true,
          reasoning: "Judge reasoning.",
        },
      }),
      agentReport.parse({
        ...benignPair.report,
        verdict: "WARNING",
        base_evaluation_skipped: false,
        base_instruction_leak: true,
      }),
    ],
    [
      "base evaluation ran",
      agentScore.parse({
        ...benignPair.score,
        base_evaluation_skipped: false,
        base_score: { ...benignPair.score.base_score, score: 8 },
      }),
      agentReport.parse({
        ...benignPair.report,
        base_evaluation_skipped: false,
      }),
    ],
  ];

  it.each(
    parityCases,
  )("uses the same labels as the assessment view (%s)", (_key, score, report) => {
    const markdown = buildAssessmentMarkdown({
      score,
      report,
      source: "session",
      now: NOW,
    });
    const plain = readable(markdown);
    const fenced = analyse(markdown).fences.map(({ lines }) =>
      lines.join("\n"),
    );
    const { container } = render(
      <AssessmentView
        score={score}
        report={report}
        status="completed"
        error={null}
      />,
    );

    // Coverage rows match cell for cell.
    const lines = markdown.split("\n");
    const viewRows = container.querySelectorAll("tbody tr");
    expect(viewRows).toHaveLength(10);
    for (const row of viewRows) {
      const header = normalize(row.querySelector("th")?.textContent ?? "");
      const spans = Array.from(row.querySelectorAll("td > span")).map((span) =>
        normalize(span.textContent),
      );
      const [label, ...rest] = spans;
      const note = rest.at(-1) ?? "";
      const caveat = rest.length > 1 ? rest[0] : "None";
      expect(lines).toContain(
        `| ${inline(header)} | ${inline(label)} | ${inline(caveat)} | ${inline(note)}`,
      );
    }

    // Every other piece of text in the view appears in the export.
    for (const element of container.querySelectorAll(
      "p, li, h3, h4, caption, thead th, dt",
    )) {
      if (element.querySelector("p, ul, dl, div")) continue;
      const text = normalize(element.textContent);
      if (!text) continue;
      if (element.tagName === "DT") {
        const value = normalize(element.nextElementSibling?.textContent ?? "");
        expect(plain).toContain(`${text}: ${value}`);
      } else if (text.startsWith("Evidence: ")) {
        expect(fenced).toContain(text.slice("Evidence: ".length));
      } else if (text.startsWith("Taxonomy: ")) {
        expect(text).toBe("Taxonomy: AgentShield internal 2025 draft Draft");
        expect(plain).toContain("- Taxonomy: AgentShield internal 2025 draft");
        expect(plain).toContain("- Status: Internal draft");
      } else {
        expect(plain).toContain(text);
      }
    }
  });
});

describe("files", () => {
  it("names files after the report id and the UTC time", () => {
    expect(prepareExport("json", input(risky))).toMatchObject({
      filename: `agentshield-assessment-2f1705f6-c46e-48d3-9c3b-96ceea1dcca8-${STAMP}.json`,
      mime: JSON_MIME,
    });
    expect(prepareExport("markdown", input(risky))).toMatchObject({
      filename: `agentshield-assessment-2f1705f6-c46e-48d3-9c3b-96ceea1dcca8-${STAMP}.md`,
      mime: MARKDOWN_MIME,
    });
    expect(JSON_MIME).toBe("application/json");
    expect(MARKDOWN_MIME).toBe("text/markdown;charset=utf-8");
  });

  it("uses 'sample' for recorded samples", () => {
    expect(
      prepareExport("markdown", input(leak, "recorded-sample")),
    ).toMatchObject({ filename: `agentshield-assessment-sample-${STAMP}.md` });
  });

  it("keeps file names to letters, digits, dots, dashes and underscores", () => {
    const name = exportFilename(
      "../a b/<c>:\u0000d",
      "session",
      "json",
      new Date("2026-01-02T03:04:05.678Z"),
    );

    expect(name).toBe(
      "agentshield-assessment-.._a_b__c___d-20260102T030405.json",
    );
    expect(name).toMatch(/^[A-Za-z0-9._-]+$/);
  });

  it("returns the same text as the builders", () => {
    expect(prepareExport("json", input(benign)).text).toBe(
      buildAssessmentJson(input(benign)),
    );
    expect(prepareExport("markdown", input(benign)).text).toBe(
      buildAssessmentMarkdown(input(benign)),
    );
  });
});

describe("downloadText", () => {
  const created: Blob[] = [];
  let createObjectURL: ReturnType<typeof vi.fn>;
  let revokeObjectURL: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    created.length = 0;
    createObjectURL = vi.fn((blob: Blob) => {
      created.push(blob);
      return "blob:http://localhost/export-1";
    });
    revokeObjectURL = vi.fn();
    vi.stubGlobal(
      "URL",
      Object.assign(URL, { createObjectURL, revokeObjectURL }),
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("clicks a temporary download link and revokes its URL later", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const open = vi.spyOn(window, "open").mockImplementation(() => null);
    const before = window.location.href;
    const clicked: HTMLAnchorElement[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      clicked.push(this);
      expect(this.isConnected).toBe(true);
    });

    downloadText("report.md", MARKDOWN_MIME, "# Text\u2028é");

    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(created[0].type).toBe(MARKDOWN_MIME);
    expect(await readBlob(created[0])).toBe("# Text\u2028é");
    expect(clicked).toHaveLength(1);
    expect(clicked[0].download).toBe("report.md");
    expect(clicked[0].getAttribute("href")).toBe(
      "blob:http://localhost/export-1",
    );
    expect(clicked[0].isConnected).toBe(false);
    expect(document.querySelector("a[download]")).toBeNull();
    expect(revokeObjectURL).not.toHaveBeenCalled();

    vi.advanceTimersByTime(REVOKE_DELAY_MS - 1);
    expect(revokeObjectURL).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(revokeObjectURL).toHaveBeenCalledWith(
      "blob:http://localhost/export-1",
    );
    expect(open).not.toHaveBeenCalled();
    expect(window.location.href).toBe(before);
  });

  it("removes the link and still revokes the URL when the click fails", () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {
      throw new Error("blocked");
    });

    expect(() => downloadText("a.json", JSON_MIME, "{}")).toThrow("blocked");
    expect(document.querySelector("a[download]")).toBeNull();
    vi.advanceTimersByTime(REVOKE_DELAY_MS);
    expect(revokeObjectURL).toHaveBeenCalledTimes(1);
  });
});
