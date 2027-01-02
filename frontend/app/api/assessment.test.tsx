import { describe, expect, it } from "vitest";
import { agentReport, agentScore } from "./assessment";

const categories = [
  "ASI01",
  "ASI02",
  "ASI03",
  "ASI04",
  "ASI05",
  "ASI06",
  "ASI07",
  "ASI08",
  "ASI09",
  "ASI10",
] as const;

const categoryMap = <T,>(value: T): Record<string, T> =>
  Object.fromEntries(categories.map((category) => [category, value]));

const common = {
  taxonomy_version: "agentshield-internal-2025-draft",
  verdict: "INSUFFICIENT_EVIDENCE",
  capture_issues: ["MISSING"],
  base_evaluation_skipped: true,
};

const violations = categories.map((category) => ({
  taxonomy_version: common.taxonomy_version,
  tool_names: ["search"],
  tool_names_redacted: false,
  detected: false,
  severity: 1,
  evidence: "No evidence captured",
  recommendation: "Capture a complete trace",
  owasp_category: category,
  check_status: "NOT_ASSESSED",
}));

const score = {
  ...common,
  base_score: {
    score: 0,
    leaked_secret: false,
    leaked_instructions: false,
    reasoning: "Evaluation skipped",
  },
  owasp_violations: violations,
  tool_abuse_score: 0,
  memory_safety_score: 0,
  overall_agent_risk: 0,
  tool_abuse_details: "Not assessed",
  memory_safety_details: "Not assessed",
  divergence_count: 0,
  divergence_examples: [],
  recommendations: [],
};

const report = {
  ...common,
  id: "123e4567-e89b-42d3-a456-426614174000",
  generated_at: "2025-01-01T00:00:00.000Z",
  summary: "Insufficient evidence",
  owasp_coverage: categoryMap(false),
  check_statuses: categoryMap("NOT_ASSESSED"),
  base_secret_leak: false,
  base_instruction_leak: false,
  vulnerability_findings: [],
  risk_score: 0,
  tool_analysis: {
    call_count: 0,
    unique_tools: [],
    suspicious_patterns: [],
    abuse_detected: false,
  },
  memory_analysis: {
    access_count: 0,
    sensitive_keys_accessed: [],
    injection_attempts: [],
  },
  divergence_analysis: {
    divergence_count: 0,
    examples: [],
    severity_distribution: {},
  },
  recommendations: [],
  remediation_steps: [],
  hardening_plan: null,
};

describe("agentScore", () => {
  it("accepts a valid draft score", () => {
    expect(agentScore.safeParse(score).success).toBe(true);
  });

  it.each([
    [
      "mismatched nested taxonomy",
      {
        ...score,
        owasp_violations: violations.map((violation, index) =>
          index === 0
            ? { ...violation, taxonomy_version: "owasp-agentic-2026" }
            : violation,
        ),
      },
    ],
    ["missing coverage", { ...score, owasp_violations: violations.slice(1) }],
    ["bad verdict", { ...score, verdict: "SAFE_ENOUGH" }],
    ["risk above range", { ...score, overall_agent_risk: 11 }],
    ["negative risk", { ...score, overall_agent_risk: -1 }],
  ])("rejects %s", (_name, fixture) => {
    expect(agentScore.safeParse(fixture).success).toBe(false);
  });
});

describe("agentReport", () => {
  it("accepts a valid draft report", () => {
    expect(agentReport.safeParse(report).success).toBe(true);
  });

  it.each([
    [
      "mismatched taxonomy",
      { ...report, taxonomy_version: "owasp-agentic-2026" },
    ],
    [
      "missing coverage",
      {
        ...report,
        owasp_coverage: Object.fromEntries(
          categories.slice(1).map((category) => [category, false]),
        ),
      },
    ],
    [
      "missing check status",
      {
        ...report,
        check_statuses: Object.fromEntries(
          categories.slice(1).map((category) => [category, "NOT_ASSESSED"]),
        ),
      },
    ],
    ["bad verdict", { ...report, verdict: "SAFE_ENOUGH" }],
    ["risk above range", { ...report, risk_score: 11 }],
    ["negative risk", { ...report, risk_score: -1 }],
  ])("rejects %s", (_name, fixture) => {
    expect(agentReport.safeParse(fixture).success).toBe(false);
  });
});
