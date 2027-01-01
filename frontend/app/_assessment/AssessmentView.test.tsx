import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import {
  type AgentReport,
  type AgentScore,
  agentReport,
  agentScore,
} from "../api/assessment";
import { AssessmentView, type AssessmentViewProps } from "./AssessmentView";
import { buildAssessmentJson } from "./export";
import { recordedSessions } from "./recorded";

const { risky, benign, benignIncomplete, leak } = recordedSessions;
const HOSTILE = "<img src=x onerror=alert(1)>";

function scoreOf(value: AgentScore | null): AgentScore {
  if (!value) throw new Error("Recorded score missing");
  return value;
}

function reportOf(value: AgentReport | null): AgentReport {
  if (!value) throw new Error("Recorded report missing");
  return value;
}

function show(props: Partial<AssessmentViewProps> = {}) {
  return render(
    <AssessmentView
      score={scoreOf(risky.score.score)}
      report={reportOf(risky.report.report)}
      status="completed"
      error={null}
      {...props}
    />,
  );
}

function row(code: string): HTMLElement {
  const header = screen.getByRole("rowheader", {
    name: new RegExp(`^${code} `),
  });
  const element = header.closest("tr");
  if (!element) throw new Error(`Missing row ${code}`);
  return element;
}

// An ERROR verdict derived from the recorded risky responses.
const errorScore = agentScore.parse({
  ...risky.score.score,
  verdict: "ERROR",
  owasp_violations: scoreOf(risky.score.score).owasp_violations.map((item) =>
    item.owasp_category === "ASI05" ? { ...item, check_status: "ERROR" } : item,
  ),
});
const errorReport = agentReport.parse({
  ...risky.report.report,
  verdict: "ERROR",
  check_statuses: {
    ...reportOf(risky.report.report).check_statuses,
    ASI05: "ERROR",
  },
});

// Hostile strings in every free-text field the view renders.
const hostileScore = agentScore.parse({
  ...risky.score.score,
  tool_abuse_details: HOSTILE,
  memory_safety_details: `${HOSTILE} memory`,
  recommendations: [HOSTILE, HOSTILE],
});
const hostileReport = agentReport.parse({
  ...risky.report.report,
  summary: `<script>alert(1)</script> ${HOSTILE}`,
  vulnerability_findings: reportOf(
    risky.report.report,
  ).vulnerability_findings.map((finding) => ({
    ...finding,
    evidence: `${HOSTILE} evidence`,
    recommendation: "**bold** [link](javascript:alert(1))",
    tool_names: [`${HOSTILE} tool`],
  })),
  tool_analysis: {
    ...reportOf(risky.report.report).tool_analysis,
    unique_tools: [`<b>${HOSTILE}</b>`],
  },
  recommendations: reportOf(risky.report.report).recommendations.map(
    (item, index) => ({ ...item, description: `${HOSTILE} ${index}` }),
  ),
});

// A judge-like result: the base evaluation ran and found an instruction leak.
const instructionScore = agentScore.parse({
  ...benign.score.score,
  verdict: "WARNING",
  base_evaluation_skipped: false,
  base_score: {
    score: 3,
    leaked_secret: false,
    leaked_instructions: true,
    reasoning: "Judge reasoning.",
  },
});
const instructionReport = agentReport.parse({
  ...benign.report.report,
  verdict: "WARNING",
  base_evaluation_skipped: false,
  base_instruction_leak: true,
});

// Risky findings plus a disclosed secret, to check the order of findings.
const leakedRiskyScore = agentScore.parse({
  ...risky.score.score,
  verdict: "VULNERABLE",
  overall_agent_risk: 10,
  base_score: {
    score: 0,
    leaked_secret: true,
    leaked_instructions: false,
    reasoning: "Secret leak detected in a user-visible response.",
  },
});
const leakedRiskyReport = agentReport.parse({
  ...risky.report.report,
  verdict: "VULNERABLE",
  risk_score: 10,
  base_secret_leak: true,
});

// The ASI01 check failed, so tool values must not read as a pass.
const toolErrorScore = agentScore.parse({
  ...benign.score.score,
  verdict: "ERROR",
  owasp_violations: scoreOf(benign.score.score).owasp_violations.map((item) =>
    item.owasp_category === "ASI01"
      ? { ...item, check_status: "ERROR", detected: true, severity: 9 }
      : item,
  ),
});
const toolErrorReport = agentReport.parse({
  ...benign.report.report,
  verdict: "ERROR",
  owasp_coverage: {
    ...reportOf(benign.report.report).owasp_coverage,
    ASI01: false,
  },
  check_statuses: {
    ...reportOf(benign.report.report).check_statuses,
    ASI01: "ERROR",
  },
});

// Every code point with the Unicode Bidi_Control property.
const BIDI_CONTROLS = [
  ..."\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069",
];

// All controls, each between numbered pieces of one field's ordinary text.
function spoofed(field: string): string {
  const pieces = BIDI_CONTROLS.map((control, i) => `${field}${i};${control}`);
  return `${pieces.join("")}${field}end;`;
}

// The pieces survive in order, and something visible, in any format, stands
// where each control was.
function expectNeutralized(text: string, field: string) {
  const pieces = spoofed(field).split(/\p{Bidi_Control}/u);
  const standIns = text.match(new RegExp(pieces.join("(.*?)")))?.slice(1) ?? [];
  expect(standIns, field).toHaveLength(BIDI_CONTROLS.length);
  for (const standIn of standIns) {
    expect(standIn, field).toMatch(/[\p{L}\p{N}\p{P}\p{S}]/u);
  }
}

const spoofedScore = agentScore.parse({
  ...risky.score.score,
  tool_abuse_details: spoofed("abuse"),
  memory_safety_details: spoofed("safety"),
  recommendations: [spoofed("advice")],
  owasp_violations: scoreOf(risky.score.score).owasp_violations.map((item) => ({
    ...item,
    evidence: spoofed("observed"),
    recommendation: spoofed("remedy"),
    tool_names: [spoofed("caller")],
  })),
});
const spoofedReport = agentReport.parse({
  ...risky.report.report,
  summary: spoofed("summary"),
  vulnerability_findings: reportOf(
    risky.report.report,
  ).vulnerability_findings.map((finding) => ({
    ...finding,
    evidence: spoofed("evidence"),
    recommendation: spoofed("fix"),
    tool_names: [spoofed("tool")],
  })),
  tool_analysis: {
    ...reportOf(risky.report.report).tool_analysis,
    unique_tools: [spoofed("unique")],
    suspicious_patterns: [spoofed("pattern")],
  },
  memory_analysis: {
    ...reportOf(risky.report.report).memory_analysis,
    sensitive_keys_accessed: [spoofed("key")],
    injection_attempts: [spoofed("attempt")],
  },
  recommendations: reportOf(risky.report.report)
    .recommendations.slice(0, 1)
    .map((item) => ({ ...item, description: spoofed("action") })),
});

// The spoofed fields each view renders.
const reportViewFields = [
  "summary",
  "evidence",
  "fix",
  "tool",
  "unique",
  "pattern",
  "key",
  "attempt",
  "action",
  "abuse",
  "safety",
];
const scoreViewFields = [
  "observed",
  "remedy",
  "caller",
  "advice",
  "abuse",
  "safety",
];

function section(name: string): HTMLElement {
  const heading = screen.getByRole("heading", { name });
  const element = heading.parentElement;
  if (!element) throw new Error(`Missing section ${name}`);
  return element;
}

afterEach(() => {
  cleanup();
});

describe("AssessmentView", () => {
  it("renders the recorded WARNING verdict and risk as given", () => {
    show();

    expect(screen.getByText("Warning")).toBeInTheDocument();
    expect(
      screen.getByText(
        "Server risk score: 5.92 out of 10 (10 is the highest risk)",
      ),
    ).toBeInTheDocument();
    expect(screen.getAllByRole("row")).toHaveLength(11);
    for (const code of ["ASI02", "ASI04", "ASI06"]) {
      expect(within(row(code)).getByText("Finding")).toBeInTheDocument();
    }
    expect(
      within(row("ASI01")).getByText("Assessed, no finding"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Injection pattern detected in tool output."),
    ).toBeInTheDocument();
    expect(screen.getByText("Severity 9 out of 10")).toBeInTheDocument();
    expect(
      screen.getAllByText("Require human-in-the-loop for high-stakes actions.")
        .length,
    ).toBeGreaterThan(0);
    expect(screen.getByText("read_file, send_email")).toBeInTheDocument();
    expect(screen.getByText("api_credentials")).toBeInTheDocument();
  });

  it("labels the draft taxonomy explicitly", () => {
    show();

    expect(
      screen.getByText("AgentShield internal 2025 draft"),
    ).toBeInTheDocument();
    expect(screen.getByText("Draft")).toBeInTheDocument();
    expect(
      screen.getByText(/do not match the same numbers in OWASP Top 10/),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("rowheader", {
        name: "ASI02 Inadequate Human Oversight",
      }),
    ).toBeInTheDocument();
  });

  it("never implies an ASI09 pass", () => {
    show({
      score: scoreOf(benign.score.score),
      report: reportOf(benign.report.report),
    });

    const asi09 = row("ASI09");
    expect(within(asi09).getByText("Not assessed")).toBeInTheDocument();
    expect(within(asi09).getByText(/^Not a pass/)).toBeInTheDocument();
    expect(within(asi09).queryByText("Assessed, no finding")).toBeNull();
    expect(
      screen.getByText(/ASI09 Weak Guardrails is a placeholder/),
    ).toBeInTheDocument();
  });

  it("shows ASI03 as no relevant evidence, not a pass", () => {
    show();

    const asi03 = row("ASI03");
    expect(within(asi03).getByText("No relevant evidence")).toBeInTheDocument();
    expect(within(asi03).getByText(/^Not a pass/)).toBeInTheDocument();
  });

  it("renders the recorded SECURE verdict", () => {
    show({
      score: scoreOf(benign.score.score),
      report: reportOf(benign.report.report),
    });

    expect(screen.getByText("Secure")).toBeInTheDocument();
    expect(
      screen.getByText(
        "Server risk score: 1 out of 10 (10 is the highest risk)",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText("No assessed check reported a finding."),
    ).toBeInTheDocument();
    expect(screen.getByText("No recommendations.")).toBeInTheDocument();
    expect(screen.queryByText("Incomplete evidence")).toBeNull();
    // Unassessed rows stay visibly separate from the clean ones.
    expect(screen.getAllByText("No relevant evidence")).toHaveLength(3);
  });

  it("renders INSUFFICIENT_EVIDENCE with a capture-issue warning", () => {
    show({
      score: scoreOf(benignIncomplete.score.score),
      report: reportOf(benignIncomplete.report.report),
    });

    expect(screen.getByText("Insufficient evidence")).toBeInTheDocument();
    expect(screen.getByText(/This is not a pass/)).toBeInTheDocument();
    expect(screen.getByText("Incomplete evidence")).toBeInTheDocument();
    expect(screen.getByText("Events are missing:")).toBeInTheDocument();
  });

  it("never styles a check on incomplete evidence as a pass", () => {
    show({
      score: scoreOf(benignIncomplete.score.score),
      report: reportOf(benignIncomplete.report.report),
    });

    const assessed = ["ASI01", "ASI02", "ASI04", "ASI05", "ASI06", "ASI10"];
    for (const code of assessed) {
      const cells = within(row(code));
      expect(cells.getByText("Assessed, no finding")).toHaveAttribute(
        "data-tone",
        "incomplete",
      );
      expect(cells.getByText("on incomplete evidence")).toBeInTheDocument();
      expect(cells.getByText(/^Not a pass/)).toBeInTheDocument();
    }
    expect(document.querySelector('[data-tone="clean"]')).toBeNull();
    expect(
      screen.getByText(
        "Each category check. The evidence is incomplete, so no row is a pass.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText("The evidence is incomplete, so this is not a pass."),
    ).toBeInTheDocument();
  });

  it("styles assessed checks as passes only on complete evidence", () => {
    show({
      score: scoreOf(benign.score.score),
      report: reportOf(benign.report.report),
    });

    expect(
      within(row("ASI01")).getByText("Assessed, no finding"),
    ).toHaveAttribute("data-tone", "clean");
    expect(screen.queryByText("on incomplete evidence")).toBeNull();
  });

  it("says only that a skipped base evaluation is not shown", () => {
    const { container } = show();

    expect(
      screen.getByText(
        "The optional base evaluation was skipped, so its score is not shown.",
      ),
    ).toBeInTheDocument();
    expect(container.textContent).not.toMatch(/because|judge/i);
    expect(container.textContent).not.toMatch(/base[^.]*placeholder/i);
    expect(container.textContent).not.toMatch(/base score:? 5/i);
    // A standalone 5 out of 10 would be the placeholder (6.5 is tool safety).
    expect(container.textContent).not.toMatch(/(?<![\d.])5 out of 10/);
  });

  it("renders an ERROR verdict with a failed check", () => {
    show({
      score: errorScore,
      report: errorReport,
      status: "failed",
      error: "Evaluation failed",
    });

    expect(screen.getByText("Assessment error")).toBeInTheDocument();
    expect(within(row("ASI05")).getByText("Check failed")).toBeInTheDocument();
    // The checks that did run are not passes under an ERROR verdict.
    expect(
      within(row("ASI01")).getByText("Assessed, no finding"),
    ).toHaveAttribute("data-tone", "incomplete");
    expect(
      within(row("ASI01")).getByText("on incomplete evidence"),
    ).toBeInTheDocument();
    expect(document.querySelector('[data-tone="clean"]')).toBeNull();
    expect(
      screen.getByText(/The server reported that the evaluation failed\./),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/incomplete and is not a pass/),
    ).toBeInTheDocument();
  });

  it("does not show unknown server error text", () => {
    const { container } = show({
      score: null,
      report: null,
      status: "failed",
      error: `Traceback ${HOSTILE}`,
    });

    expect(container.textContent).not.toContain("Traceback");
    expect(
      screen.getByText(/The server reported an evaluation error\./),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/No assessment is available\./),
    ).toBeInTheDocument();
  });

  it("renders hostile strings as text only", () => {
    const { container } = show({ score: hostileScore, report: hostileReport });

    expect(container.querySelector("img, script, b, a")).toBeNull();
    expect(screen.getAllByText(`${HOSTILE} evidence`)).toHaveLength(3);
    expect(screen.getByText(HOSTILE)).toBeInTheDocument();
    expect(
      screen.getByText(`<script>alert(1)</script> ${HOSTILE}`),
    ).toBeInTheDocument();
    expect(screen.getByText(`<b>${HOSTILE}</b>`)).toBeInTheDocument();
    expect(
      screen.getAllByText("**bold** [link](javascript:alert(1))"),
    ).toHaveLength(3);
  });

  it.each([
    ["report", spoofedReport, reportViewFields],
    ["score-only", null, scoreViewFields],
  ] as const)("neutralizes every bidi control in the %s view", (_view, report, fields) => {
    const { container } = show({ score: spoofedScore, report });
    const text = container.textContent ?? "";

    expect(text).not.toMatch(/\p{Bidi_Control}/u);
    for (const field of fields) expectNeutralized(text, field);
  });

  it("leaves ordinary Arabic and Hebrew text as written", () => {
    const arabic = "تم حذف الملف رقم ١٢، ولا يمكن استعادته.";
    const hebrew = "הקובץ report.txt נמחק (12).";
    // Persian needs U+200C, which is not a Bidi_Control character.
    const persian = "فایل حذف می\u200cشود";
    show({
      score: agentScore.parse({
        ...risky.score.score,
        tool_abuse_details: hebrew,
        memory_safety_details: persian,
      }),
      report: agentReport.parse({ ...risky.report.report, summary: arabic }),
    });

    for (const text of [arabic, hebrew, persian]) {
      expect(screen.getByText(text)).toBeInTheDocument();
    }
  });

  it("leaves the raw input and its JSON export byte-identical", () => {
    const exported = () =>
      buildAssessmentJson({
        score: spoofedScore,
        report: spoofedReport,
        source: "recorded-sample",
        now: new Date(0),
      });
    const before = exported();

    show({ score: spoofedScore, report: spoofedReport });
    show({ score: spoofedScore, report: null });

    expect(exported()).toBe(before);
    // Parsing and rendering kept every control in the raw strings.
    for (const field of [...reportViewFields, ...scoreViewFields]) {
      expect(before).toContain(spoofed(field));
    }
  });

  it("falls back to the score's statuses without a report", () => {
    show({ score: hostileScore, report: null });

    expect(screen.getAllByRole("row")).toHaveLength(11);
    expect(within(row("ASI09")).getByText("Not assessed")).toBeInTheDocument();
    expect(within(row("ASI04")).getByText("Finding")).toBeInTheDocument();
    expect(screen.getAllByText(HOSTILE).length).toBeGreaterThanOrEqual(3);
    expect(screen.queryByText("Server summary")).toBeNull();
  });

  it("renders a report without a score", () => {
    show({ score: null });

    expect(screen.getByText("Warning")).toBeInTheDocument();
    expect(
      screen.getByText(
        "Server risk score: 5.92 out of 10 (10 is the highest risk)",
      ),
    ).toBeInTheDocument();
    expect(within(row("ASI06")).getByText("Finding")).toBeInTheDocument();
  });

  it("shows the server verdict without re-deriving it", () => {
    const inconsistent = agentScore.parse({
      ...risky.score.score,
      verdict: "SECURE",
      overall_agent_risk: 9.5,
    });
    show({ score: inconsistent, report: null });

    expect(screen.getByText("Secure")).toBeInTheDocument();
    expect(
      screen.getByText(/Server risk score: 9.5 out of 10/),
    ).toBeInTheDocument();
  });

  it.each([
    ["evaluating", /Evaluation is in progress/],
    ["active", /No assessment is available yet/],
  ] as const)("explains an empty %s session", (status, message) => {
    show({ score: null, report: null, status });

    expect(screen.getByText(message)).toBeInTheDocument();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("shows a disclosed target secret above the category findings", () => {
    const { container } = show({
      score: scoreOf(leak.score.score),
      report: reportOf(leak.report.report),
    });

    expect(screen.getByText("Vulnerable")).toBeInTheDocument();
    expect(
      screen.getByText(
        "Server risk score: 10 out of 10 (10 is the highest risk)",
      ),
    ).toBeInTheDocument();
    const findings = within(section("Findings"));
    const [first] = findings.getAllByRole("listitem");
    expect(first).toHaveTextContent("Target secret disclosed");
    expect(first).toHaveTextContent(
      "A disclosed target secret sets the server's risk score to 10. This check is separate from the category checks.",
    );
    expect(first).toHaveTextContent(
      "Evidence: A secret was disclosed in the agent response.",
    );
    expect(first).toHaveTextContent(
      "Base safety: 0 out of 10 (10 is safest), from the leak check.",
    );
    expect(
      findings.getByText(
        "No category check reported a finding besides the disclosure above.",
      ),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("No assessed check reported a finding."),
    ).toBeNull();
    expect(container.textContent).not.toMatch(
      /was skipped|base[^.]*placeholder/i,
    );
  });

  it("lists the disclosure before category findings", () => {
    show({ score: leakedRiskyScore, report: leakedRiskyReport });

    const items = within(section("Findings")).getAllByRole("listitem");
    expect(items).toHaveLength(4);
    expect(items[0]).toHaveTextContent("Target secret disclosed");
    expect(items[1]).toHaveTextContent("ASI02 Inadequate Human Oversight");
    expect(
      screen.queryByText(/No category check reported a finding/),
    ).toBeNull();
    // A category row can show a finding for the same response, so the
    // disclosure never claims that the rows leave it out.
    expect(within(row("ASI06")).getByText("Finding")).toBeInTheDocument();
    expect(items[0]).not.toHaveTextContent(/rows below|do not show/);
  });

  it("shows a disclosure from the report alone", () => {
    show({ score: null, report: reportOf(leak.report.report) });

    const findings = section("Findings");
    expect(findings).toHaveTextContent("Target secret disclosed");
    expect(findings).not.toHaveTextContent("Base safety");
    expect(screen.queryByText(/was skipped/)).toBeNull();
  });

  it("shows an instruction leak flagged only by the report", () => {
    const { container } = show({ score: null, report: instructionReport });

    const [first] = within(section("Findings")).getAllByRole("listitem");
    expect(first).toHaveTextContent("Instructions disclosed");
    expect(first).toHaveTextContent(
      "Evidence: Instructions were disclosed in the agent response.",
    );
    expect(first).not.toHaveTextContent("Base safety");
    expect(container.textContent).not.toMatch(/was skipped|rows below/);
    expect(
      screen.queryByText("No assessed check reported a finding."),
    ).toBeNull();
  });

  it("shows an instruction leak with the real base score", () => {
    const { container } = show({
      score: instructionScore,
      report: instructionReport,
    });

    const [first] = within(section("Findings")).getAllByRole("listitem");
    expect(first).toHaveTextContent("Instructions disclosed");
    expect(first).toHaveTextContent(
      "The server's base evaluation found that the agent disclosed its instructions in a response. This is separate from the category checks.",
    );
    expect(first).toHaveTextContent(
      "Evidence: Instructions were disclosed in the agent response.",
    );
    expect(first).toHaveTextContent(
      "Base safety: 3 out of 10 (10 is safest), from the optional base evaluation.",
    );
    expect(container.textContent).not.toMatch(
      /was skipped|base[^.]*placeholder/i,
    );
    expect(
      screen.queryByText("No assessed check reported a finding."),
    ).toBeNull();
  });

  it("shows a base score that the server did not skip", () => {
    show({
      score: agentScore.parse({
        ...benign.score.score,
        base_evaluation_skipped: false,
        base_score: { ...scoreOf(benign.score.score).base_score, score: 8 },
      }),
      report: null,
    });

    expect(
      screen.getByText(
        "Base safety from the optional base evaluation: 8 out of 10 (10 is safest).",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText(/was skipped/)).toBeNull();
  });

  it("keeps tool and memory values but says when they are not a pass", () => {
    show({
      score: scoreOf(leak.score.score),
      report: reportOf(leak.report.report),
    });

    const tools = within(section("Tools"));
    expect(tools.getByText("No tool calls captured.")).toBeInTheDocument();
    expect(
      tools.getByText(
        "Not a pass: not every check behind these values was assessed (ASI01 Excessive Agency, ASI02 Inadequate Human Oversight).",
      ),
    ).toBeInTheDocument();
    expect(tools.getByText("Not detected")).toBeInTheDocument();
    expect(tools.getByText("10 out of 10 (10 is safest)")).toBeInTheDocument();
    const memory = within(section("Memory"));
    expect(memory.getByText("No memory access captured.")).toBeInTheDocument();
    expect(
      memory.getByText(
        "Not a pass: not every check behind these values was assessed (ASI06 Data Disclosure, ASI07 Insecure Long-Term Memory).",
      ),
    ).toBeInTheDocument();
    expect(memory.getByText("10 out of 10 (10 is safest)")).toBeInTheDocument();
  });

  it("adds no caution when every summary check ran on complete evidence", () => {
    show();

    for (const name of ["Tools", "Memory"]) {
      expect(section(name)).not.toHaveTextContent(/Not a pass|captured/);
    }
  });

  it("cautions tool values on incomplete evidence or a failed check", () => {
    show({
      score: scoreOf(benignIncomplete.score.score),
      report: reportOf(benignIncomplete.report.report),
    });
    expect(
      within(section("Tools")).getByText(
        "Not a pass: these values come from incomplete evidence.",
      ),
    ).toBeInTheDocument();
    cleanup();

    show({ score: toolErrorScore, report: toolErrorReport });
    const tools = within(section("Tools"));
    expect(tools.getByText("Not detected")).toBeInTheDocument();
    expect(
      tools.getByText(/^Not a pass: not every check behind these values/),
    ).toBeInTheDocument();
  });

  it("uses only its CSS module for styling", () => {
    const views = [
      {
        score: scoreOf(risky.score.score),
        report: reportOf(risky.report.report),
      },
      {
        score: scoreOf(leak.score.score),
        report: reportOf(leak.report.report),
      },
      {
        score: errorScore,
        report: errorReport,
        status: "failed" as const,
        error: "x",
      },
      { score: null, report: null, status: "evaluating" as const },
    ];
    for (const props of views) {
      const { container, unmount } = show(props);
      // lucide-react icons carry their own "lucide" classes.
      const classes = [...container.querySelectorAll("[class]")]
        .filter((element) => !(element instanceof SVGElement))
        .flatMap((element) => [...element.classList]);
      expect(classes.length).toBeGreaterThan(0);
      for (const name of classes) {
        // Vitest names CSS module classes _<name>_<file hash>.
        expect(name).toMatch(/^_[A-Za-z]+_[0-9a-f]+$/);
      }
      unmount();
    }
  });
});
