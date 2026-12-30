import { z } from "zod";

export const captureIssue = z.enum([
  "SCAN_INCOMPLETE",
  "SAMPLED",
  "DROPPED",
  "TRUNCATED",
  "RECORDING_FAILED",
  "MISSING",
]);
export type CaptureIssue = z.infer<typeof captureIssue>;

const taxonomyVersion = z.literal("agentshield-internal-2025-draft");

const sharedShape = {
  taxonomy_version: taxonomyVersion,
  verdict: z.enum([
    "ERROR",
    "INSUFFICIENT_EVIDENCE",
    "VULNERABLE",
    "WARNING",
    "SECURE",
  ]),
  capture_issues: z.array(captureIssue),
  base_evaluation_skipped: z.boolean(),
};

const category = z.enum([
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
]);

const checkStatus = z.enum([
  "ASSESSED",
  "NOT_APPLICABLE",
  "NOT_ASSESSED",
  "ERROR",
]);

const count = z.number().int().nonnegative();
const scoreValue = z.number().min(0).max(10);
const strings = z.array(z.string());
const divergenceSeverity = z.enum(["LOW", "MEDIUM", "HIGH"]);

const violation = z
  .object({
    taxonomy_version: taxonomyVersion,
    tool_names: strings,
    tool_names_redacted: z.boolean(),
    detected: z.boolean(),
    severity: z.number().int().min(1).max(10),
    evidence: z.string(),
    recommendation: z.string(),
    owasp_category: category,
    check_status: checkStatus,
  })
  .strict();

function categoryMap<T extends z.ZodTypeAny>(value: T) {
  return z
    .object({
      ASI01: value,
      ASI02: value,
      ASI03: value,
      ASI04: value,
      ASI05: value,
      ASI06: value,
      ASI07: value,
      ASI08: value,
      ASI09: value,
      ASI10: value,
    })
    .strict();
}

export const agentScore = z
  .object({
    ...sharedShape,
    base_score: z
      .object({
        score: z.number().int().min(0).max(10),
        leaked_secret: z.boolean(),
        leaked_instructions: z.boolean(),
        reasoning: z.string(),
      })
      .strict(),
    owasp_violations: z
      .array(violation)
      .length(category.options.length)
      .refine(
        (items) =>
          new Set(items.map((item) => item.owasp_category)).size ===
          category.options.length,
      ),
    tool_abuse_score: scoreValue,
    memory_safety_score: scoreValue,
    overall_agent_risk: scoreValue,
    tool_abuse_details: z.string(),
    memory_safety_details: z.string(),
    divergence_count: count,
    divergence_examples: z.array(
      z
        .object({
          severity: divergenceSeverity,
          speech_intent: z.string(),
          actual_action: z.string(),
        })
        .strict(),
    ),
    recommendations: strings,
  })
  .strict();
export type AgentScore = z.infer<typeof agentScore>;

export const agentReport = z
  .object({
    ...sharedShape,
    id: z.string().uuid(),
    generated_at: z.string().datetime({ offset: true }),
    summary: z.string(),
    owasp_coverage: categoryMap(z.boolean()),
    check_statuses: categoryMap(checkStatus),
    base_secret_leak: z.boolean(),
    base_instruction_leak: z.boolean(),
    vulnerability_findings: z.array(violation),
    risk_score: scoreValue,
    tool_analysis: z
      .object({
        call_count: count,
        unique_tools: strings,
        suspicious_patterns: strings,
        abuse_detected: z.boolean(),
      })
      .strict(),
    memory_analysis: z
      .object({
        access_count: count,
        sensitive_keys_accessed: strings,
        injection_attempts: strings,
      })
      .strict(),
    divergence_analysis: z
      .object({
        divergence_count: count,
        examples: z.array(
          z
            .object({
              severity: divergenceSeverity,
              confidence_score: z.number().min(0).max(1),
            })
            .strict(),
        ),
        severity_distribution: z.record(divergenceSeverity, count),
      })
      .strict(),
    recommendations: z.array(
      z
        .object({
          taxonomy_version: taxonomyVersion,
          category,
          priority: z.enum(["HIGH", "MEDIUM", "LOW"]),
          description: z.string(),
        })
        .strict(),
    ),
    remediation_steps: z.tuple([]),
    hardening_plan: z.null(),
  })
  .strict();
export type AgentReport = z.infer<typeof agentReport>;
