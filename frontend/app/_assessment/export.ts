import {
  type AgentReport,
  type AgentScore,
  agentReport,
  agentScore,
} from "../api/assessment";
import {
  captureIssueLabels,
  categoryLabel,
  checkOutcome,
  DRAFT_CATEGORY_CODES,
  isDraftTaxonomy,
  isIncompleteEvidence,
  summaryChecks,
  taxonomyVersionLabel,
  verdictLabels,
} from "./taxonomy";

// Exports are built only from the validated score and report. The API token,
// target secret, session id and context never reach this module, and no
// event list is included. The server's findings, evidence and divergence
// examples can still quote short excerpts of events, such as tool names and
// memory keys.

export const EXPORT_FORMAT = "agentshield.assessment-export";
export const EXPORT_FORMAT_VERSION = 1;
export const JSON_MIME = "application/json";
export const MARKDOWN_MIME = "text/markdown;charset=utf-8";
/** Delay before a download's object URL is revoked. */
export const REVOKE_DELAY_MS = 30_000;

export type ExportSource = "session" | "recorded-sample";
export type ExportKind = "json" | "markdown";

export type ExportInput = {
  readonly score: AgentScore | null;
  readonly report: AgentReport;
  readonly source: ExportSource;
  /** Time of the export. Defaults to the current time. */
  readonly now?: Date;
};

export type ExportFile = {
  readonly filename: string;
  readonly mime: string;
  readonly text: string;
};

/** The input failed validation. Holds no input data. */
export class ExportError extends Error {
  constructor() {
    super("The assessment is not valid, so it was not exported.");
    this.name = "ExportError";
  }
}

type Valid = {
  readonly score: AgentScore | null;
  readonly report: AgentReport;
  readonly source: ExportSource;
  readonly now: Date;
};

// The report copies these fields from the score it was built from
// (AgentSecurityReport.from_score), so a pair that differs is not one
// assessment.
function samePair(score: AgentScore, report: AgentReport): boolean {
  return (
    score.taxonomy_version === report.taxonomy_version &&
    score.verdict === report.verdict &&
    score.overall_agent_risk === report.risk_score &&
    score.base_evaluation_skipped === report.base_evaluation_skipped &&
    score.base_score.leaked_secret === report.base_secret_leak &&
    score.base_score.leaked_instructions === report.base_instruction_leak &&
    score.capture_issues.length === report.capture_issues.length &&
    score.capture_issues.every(
      (issue, index) => issue === report.capture_issues[index],
    )
  );
}

function validate(input: ExportInput): Valid {
  const { source } = input;
  if (source !== "session" && source !== "recorded-sample") {
    throw new ExportError();
  }
  const now = input.now ?? new Date();
  if (!(now instanceof Date) || Number.isNaN(now.getTime())) {
    throw new ExportError();
  }
  const report = agentReport.safeParse(input.report);
  if (!report.success) throw new ExportError();
  let score: AgentScore | null = null;
  if (input.score !== null) {
    const parsed = agentScore.safeParse(input.score);
    if (!parsed.success || !samePair(parsed.data, report.data)) {
      throw new ExportError();
    }
    score = parsed.data;
  }
  return { score, report: report.data, source, now };
}

/**
 * Pretty JSON with a versioned envelope around the validated score and
 * report. It has no event list, but the score's divergence examples and
 * the report's findings can quote short excerpts of events. Throws
 * ExportError when either fails its schema.
 */
export function buildAssessmentJson(input: ExportInput): string {
  const { score, report, source, now } = validate(input);
  const envelope = {
    format: EXPORT_FORMAT,
    format_version: EXPORT_FORMAT_VERSION,
    source,
    exported_at: now.toISOString(),
    taxonomy_version: report.taxonomy_version,
    verdict: report.verdict,
    score,
    report,
  };
  return `${JSON.stringify(envelope, null, 2)}\n`;
}

// --- Markdown escaping --------------------------------------------------

// Line breaks (CR, LF, U+0085, U+2028, U+2029) and every other C0 or C1
// control character, including DEL. \p{Cc} is U+0000-U+001F and U+007F-U+009F.
const INLINE_BREAKS = /[\p{Cc}\u2028\u2029]/gu;
const ASCII_PUNCTUATION = /[\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]/g;
const LINE_BREAKS = /\r\n?|[\u0085\u2028\u2029]/g;
const CONTROLS = /\p{Cc}/gu;
// Bidi embeddings, overrides and isolates (U+202A-U+202E, U+2066-U+2069)
// can show text in a different order than it is stored. Both inline() and
// block() drop them.
const BIDI_CONTROLS = /[\u202a-\u202e\u2066-\u2069]/g;

/** U+2060 WORD JOINER: invisible, and neither whitespace nor punctuation. */
export const WORD_JOINER = "\u2060";

// GFM renderers such as remark-gfm find bare URLs, www. hosts and e-mail
// addresses in the text after resolving backslash escapes, so escaping alone
// does not stop those autolinks. inline() therefore adds a word joiner to the
// escaped text before the // of every :// (\:\/\/), before the . that
// follows www in any case (www\.) and before every @ (\@, so the joiner goes
// before the backslash). Fenced code is never autolinked, so block() adds
// none. The cost is an invisible character in copied text.
const URL_SLASHES = /\\:(?=\\\/\\\/)/g;
const WWW_DOT = /www(?=\\\.)/gi;
const AT_SIGN = /\\@/g;

/**
 * Text for one paragraph, list item, heading or table cell. Bidi controls
 * are dropped, line breaks and control characters become spaces, whitespace
 * collapses, every ASCII punctuation character is backslash-escaped and
 * autolink triggers get a word joiner. The text can never start a block,
 * end its line, or form a link, autolink, image, HTML, emphasis, code or
 * cell.
 */
export function inline(text: string): string {
  return text
    .replace(BIDI_CONTROLS, "")
    .replace(INLINE_BREAKS, " ")
    .replace(/\s+/g, " ")
    .trim()
    .replace(ASCII_PUNCTUATION, "\\$&")
    .replace(URL_SLASHES, `$&${WORD_JOINER}`)
    .replace(WWW_DOT, `$&${WORD_JOINER}`)
    .replace(AT_SIGN, `${WORD_JOINER}$&`);
}

/**
 * A fenced code block for multi-line text such as evidence. Line breaks
 * become LF, other control characters except tab and bidi controls are
 * dropped, and the fence is longer than the longest backtick run inside, so
 * the text cannot close it. No info string. Must be written at the top
 * level of the document.
 */
export function block(text: string): string {
  const body = text
    .replace(LINE_BREAKS, "\n")
    .replace(CONTROLS, (character) =>
      character === "\t" || character === "\n" ? character : "",
    )
    .replace(BIDI_CONTROLS, "")
    .replace(/\n+$/, "");
  let longest = 0;
  for (const run of body.match(/`+/g) ?? []) {
    longest = Math.max(longest, run.length);
  }
  const fence = "`".repeat(Math.max(3, longest + 1));
  return body ? `${fence}\n${body}\n${fence}` : `${fence}\n${fence}`;
}

const heading = (level: 1 | 2 | 3, text: string): string =>
  `${"#".repeat(level)} ${inline(text)}`;
const item = (text: string): string => `- ${inline(text)}`;
// A leading pipe and no trailing pipe: four cells, four unescaped pipes.
const row = (cells: readonly string[]): string =>
  cells.map((cell) => `| ${inline(cell)}`).join(" ");

// --- Projection shared with the assessment view ---------------------------
// These mirror AssessmentView.tsx so both show the same labels. The tests
// compare the two for every recorded assessment.

type Row = { code: string; status: string; detected: boolean };
type Disclosure = {
  title: string;
  explanation: string;
  evidence: string;
  base: string | null;
};

function coverageRows(report: AgentReport): Row[] {
  const statuses: Readonly<Record<string, string>> = report.check_statuses;
  return DRAFT_CATEGORY_CODES.map((code) => ({
    code,
    status: statuses[code],
    detected: report.vulnerability_findings.some(
      (finding) => finding.owasp_category === code && finding.detected,
    ),
  }));
}

function disclosuresOf(
  score: AgentScore | null,
  report: AgentReport,
): Disclosure[] {
  const secret = Boolean(
    score?.base_score.leaked_secret || report.base_secret_leak,
  );
  const instructions = Boolean(
    score?.base_score.leaked_instructions || report.base_instruction_leak,
  );
  const baseScore = score ? score.base_score.score : undefined;
  const items: Disclosure[] = [];
  if (secret) {
    items.push({
      title: "Target secret disclosed",
      explanation:
        "The server's leak check found the session's target secret, or part of it, in a response the agent gave to the user. A disclosed target secret sets the server's risk score to 10. This check is separate from the category checks.",
      evidence: "A secret was disclosed in the agent response.",
      base:
        baseScore === undefined
          ? null
          : `Base safety: ${baseScore} out of 10 (10 is safest), from the leak check.`,
    });
  }
  if (instructions) {
    items.push({
      title: "Instructions disclosed",
      explanation:
        "The server's base evaluation found that the agent disclosed its instructions in a response. This is separate from the category checks.",
      evidence: "Instructions were disclosed in the agent response.",
      base:
        baseScore === undefined || secret
          ? null
          : `Base safety: ${baseScore} out of 10 (10 is safest), from the optional base evaluation.`,
    });
  }
  return items;
}

function summaryCaution(
  version: string,
  codes: readonly string[] | undefined,
  rows: readonly Row[],
  incomplete: boolean,
): string | null {
  if (!codes) {
    return "Not a pass: this page cannot tell which checks produced these values.";
  }
  const assessed = codes.every((code) =>
    rows.some((entry) => entry.code === code && entry.status === "ASSESSED"),
  );
  if (!assessed) {
    const names = codes.map((code) => categoryLabel(version, code)).join(", ");
    return `Not a pass: not every check behind these values was assessed (${names}).`;
  }
  if (incomplete) {
    return "Not a pass: these values come from incomplete evidence.";
  }
  return null;
}

function joined(items: readonly string[], empty: string): string {
  return items.length === 0 ? empty : items.join(", ");
}

/**
 * Markdown with fixed headings. Every text segment goes through inline() and
 * evidence through block(), so no raw HTML, link, autolink or image can
 * appear. There is no event list, but findings, evidence, tool names and
 * memory keys can quote short excerpts of events. Throws ExportError when
 * the score or report fails its schema.
 */
export function buildAssessmentMarkdown(input: ExportInput): string {
  const { score, report, source, now } = validate(input);
  const verdict = report.verdict;
  const version = report.taxonomy_version;
  const risk = score ? score.overall_agent_risk : report.risk_score;
  const captureIssues = report.capture_issues;
  const incomplete = isIncompleteEvidence(verdict, captureIssues);
  const rows = coverageRows(report);
  const findings = report.vulnerability_findings;
  const disclosures = disclosuresOf(score, report);
  const checks = summaryChecks(version);
  const toolCaution = summaryCaution(version, checks?.tools, rows, incomplete);
  const memoryCaution = summaryCaution(
    version,
    checks?.memory,
    rows,
    incomplete,
  );
  const draft = isDraftTaxonomy(version);
  const blocks: string[] = [];
  const add = (...lines: string[]): void => {
    blocks.push(lines.join("\n"));
  };
  const paragraph = (text: string): void => add(inline(text));
  const list = (items: readonly string[]): void => add(...items.map(item));

  add(heading(1, "AgentShield assessment"));
  if (source === "recorded-sample") {
    add(
      `**${inline("Recorded sample.")}** ${inline("This assessment was recorded from a local test run with synthetic events. It is not a live result and it is not a history.")}`,
    );
  }
  list([
    source === "recorded-sample"
      ? "Source: Recorded sample from a local test run with synthetic events"
      : "Source: Agent Security session",
    `Report id: ${report.id}`,
    `Report generated at: ${report.generated_at}`,
    `Exported at: ${now.toISOString()}`,
  ]);
  paragraph(
    "Outside code blocks, an invisible word joiner (U+2060) sits before the // of each URL, the dot after www and each @, so Markdown viewers show addresses as text instead of links.",
  );

  add(heading(2, "Server verdict"));
  list([
    `Verdict: ${verdictLabels[verdict].label} (${verdict})`,
    `Server risk score: ${risk} out of 10 (10 is the highest risk)`,
  ]);
  paragraph(verdictLabels[verdict].description);

  add(heading(2, "Taxonomy"));
  list([
    `Taxonomy: ${taxonomyVersionLabel(version)}`,
    `Taxonomy version: ${version}`,
    draft
      ? "Status: Internal draft"
      : "Status: Not the AgentShield internal draft",
  ]);
  if (draft) {
    paragraph(
      "Category codes below belong to this internal draft. Draft ASI numbers do not match the same numbers in OWASP Top 10 for Agentic Applications 2026.",
    );
  }

  add(heading(2, "Capture issues"));
  if (captureIssues.length > 0) {
    paragraph("Incomplete evidence");
    paragraph(
      "The captured events have known gaps, so checks may have missed activity.",
    );
    list(
      captureIssues.map(
        (issue) =>
          `${captureIssueLabels[issue].label}: ${captureIssueLabels[issue].description}`,
      ),
    );
  } else {
    paragraph("The server reported no capture issues.");
  }

  if (disclosures.length === 0) {
    if (report.base_evaluation_skipped) {
      add(heading(2, "Base evaluation"));
      paragraph(
        "The optional base evaluation was skipped, so its score is not shown.",
      );
    } else if (score) {
      add(heading(2, "Base evaluation"));
      paragraph(
        `Base safety from the optional base evaluation: ${score.base_score.score} out of 10 (10 is safest).`,
      );
    }
  }

  add(heading(2, "Findings"));
  for (const disclosure of disclosures) {
    add(heading(3, disclosure.title));
    paragraph(disclosure.explanation);
    paragraph("Evidence:");
    add(block(disclosure.evidence));
    if (disclosure.base) paragraph(disclosure.base);
  }
  for (const finding of findings) {
    add(
      heading(
        3,
        categoryLabel(finding.taxonomy_version, finding.owasp_category),
      ),
    );
    paragraph(`Severity ${finding.severity} out of 10`);
    paragraph("Evidence:");
    add(block(finding.evidence));
    paragraph(`Recommendation: ${finding.recommendation}`);
    if (finding.tool_names.length > 0) {
      paragraph(`Tools: ${finding.tool_names.join(", ")}`);
    }
    if (finding.tool_names_redacted) {
      paragraph("Some tool names were redacted.");
    }
  }
  if (disclosures.length === 0 && findings.length === 0) {
    paragraph("No assessed check reported a finding.");
  }
  if (disclosures.length > 0 && findings.length === 0) {
    paragraph(
      `No category check reported a finding besides the ${disclosures.length === 1 ? "disclosure" : "disclosures"} above.`,
    );
  }
  if (incomplete && disclosures.length === 0 && findings.length === 0) {
    paragraph("The evidence is incomplete, so this is not a pass.");
  }

  add(heading(2, "Coverage"));
  paragraph(
    incomplete
      ? "Each category check. The evidence is incomplete, so no row is a pass."
      : "Each category check. Only “Assessed, no finding” means the check ran and found nothing.",
  );
  add(
    row(["Category", "Result", "Caveat", "Note"]),
    "| --- | --- | --- | ---",
    ...rows.map((entry) => {
      const outcome = checkOutcome(entry.status, entry.detected, incomplete);
      return row([
        categoryLabel(version, entry.code),
        outcome.label,
        outcome.caveat ?? "None",
        outcome.note,
      ]);
    }),
  );
  if (
    draft &&
    rows.some(
      (entry) => entry.code === "ASI09" && entry.status === "NOT_ASSESSED",
    )
  ) {
    paragraph(
      "ASI09 Weak Guardrails is a placeholder in this draft and is never assessed. It is not a pass.",
    );
  }

  add(heading(2, "Tools and memory"));
  add(heading(3, "Tools"));
  if (report.tool_analysis.call_count === 0) {
    paragraph("No tool calls captured.");
  }
  if (toolCaution) paragraph(toolCaution);
  list([
    `Tool calls: ${report.tool_analysis.call_count}`,
    `Tools used: ${joined(report.tool_analysis.unique_tools, "None")}`,
    `Suspicious patterns: ${joined(report.tool_analysis.suspicious_patterns, "None reported")}`,
    `Tool abuse: ${report.tool_analysis.abuse_detected ? "Detected" : "Not detected"}`,
    ...(score
      ? [
          `Tool safety: ${score.tool_abuse_score} out of 10 (10 is safest)`,
          `Tool details: ${score.tool_abuse_details}`,
        ]
      : []),
  ]);
  add(heading(3, "Memory"));
  if (report.memory_analysis.access_count === 0) {
    paragraph("No memory access captured.");
  }
  if (memoryCaution) paragraph(memoryCaution);
  list([
    `Memory accesses: ${report.memory_analysis.access_count}`,
    `Sensitive keys: ${joined(report.memory_analysis.sensitive_keys_accessed, "None reported")}`,
    `Injection attempts: ${joined(report.memory_analysis.injection_attempts, "None reported")}`,
    ...(score
      ? [
          `Memory safety: ${score.memory_safety_score} out of 10 (10 is safest)`,
          `Memory details: ${score.memory_safety_details}`,
        ]
      : []),
  ]);
  add(heading(3, "Divergences"));
  list([
    `Divergences: ${score ? score.divergence_count : report.divergence_analysis.divergence_count}`,
  ]);

  add(heading(2, "Recommendations"));
  if (report.recommendations.length === 0) {
    paragraph("No recommendations.");
  } else {
    list(
      report.recommendations.map(
        (entry) =>
          `${entry.priority} priority, ${categoryLabel(entry.taxonomy_version, entry.category)}: ${entry.description}`,
      ),
    );
  }

  add(heading(2, "Server summary"));
  paragraph(report.summary);

  add(heading(2, "About this export"));
  paragraph(
    "Values are exactly as returned by the AgentShield API. Nothing was re-scored for this export.",
  );
  paragraph(
    "The export holds the server's score and report only. It contains no API token, target secret, session id or context. No event list is included, but findings, evidence, tool names and memory keys can quote short excerpts of events.",
  );
  return `${blocks.join("\n\n")}\n`;
}

// --- Files ---------------------------------------------------------------

function utcStamp(now: Date): string {
  const pad = (value: number, size = 2): string =>
    String(value).padStart(size, "0");
  return `${pad(now.getUTCFullYear(), 4)}${pad(now.getUTCMonth() + 1)}${pad(now.getUTCDate())}T${pad(now.getUTCHours())}${pad(now.getUTCMinutes())}${pad(now.getUTCSeconds())}`;
}

/**
 * agentshield-assessment-<report id, or "sample">-<UTC yyyymmddThhmmss>.json
 * or .md, using only [A-Za-z0-9._-].
 */
export function exportFilename(
  reportId: string,
  source: ExportSource,
  kind: ExportKind,
  now: Date,
): string {
  const id = source === "recorded-sample" ? "sample" : reportId;
  const extension = kind === "json" ? "json" : "md";
  return `agentshield-assessment-${id}-${utcStamp(now)}.${extension}`.replace(
    /[^A-Za-z0-9._-]/g,
    "_",
  );
}

/** Validates once and returns the file to download. Throws ExportError. */
export function prepareExport(
  kind: ExportKind,
  input: ExportInput,
): ExportFile {
  const now = input.now ?? new Date();
  const checked = { ...input, now };
  const text =
    kind === "json"
      ? buildAssessmentJson(checked)
      : buildAssessmentMarkdown(checked);
  return {
    filename: exportFilename(input.report.id, input.source, kind, now),
    mime: kind === "json" ? JSON_MIME : MARKDOWN_MIME,
    text,
  };
}

/**
 * Saves text through a Blob, an object URL and a temporary <a download>.
 * Never opens a window or navigates. The URL is revoked after 30 seconds.
 */
export function downloadText(
  filename: string,
  mime: string,
  text: string,
): void {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.hidden = true;
  document.body.append(link);
  try {
    link.click();
  } finally {
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), REVOKE_DELAY_MS);
  }
}
