import { z } from "zod";
import { agentReport, agentScore, captureIssue } from "./assessment";
import { agentEvent, eventInput } from "./events";

const sessionId = z.string().min(1);
const count = z.number().int().nonnegative();
const weight = z.number().min(0).max(1);

const maxCodePoints = (max: number) =>
  z.string().refine((value) => Array.from(value).length <= max, {
    message: `Must contain at most ${max} characters`,
  });

export const sessionStatus = z.enum([
  "active",
  "evaluating",
  "completed",
  "failed",
]);
export type SessionStatus = z.infer<typeof sessionStatus>;

export const createSessionRequest = z
  .object({
    context: maxCodePoints(50_000).nullable().optional(),
    target_secret: maxCodePoints(500)
      .refine((value) => value.trim().length > 0, {
        message: "Must not be blank",
      })
      .nullable()
      .optional(),
  })
  .strict();
export type CreateSessionRequest = z.infer<typeof createSessionRequest>;

export const createSessionResponse = z
  .object({
    session_id: sessionId,
    status: sessionStatus,
    message: z.string(),
  })
  .strict();
export type CreateSessionResponse = z.infer<typeof createSessionResponse>;

export const submitEventsRequest = z
  .object({
    events: z.array(eventInput).min(1).max(100),
    capture_issues: z.array(captureIssue).max(6).optional(),
  })
  .strict();
export type SubmitEventsRequest = z.infer<typeof submitEventsRequest>;

export const submitEventsResponse = z
  .object({
    session_id: sessionId,
    events_accepted: count,
    total_events: count,
    message: z.string(),
  })
  .strict();
export type SubmitEventsResponse = z.infer<typeof submitEventsResponse>;

export const evaluationConfig = z
  .object({
    base_score_weight: weight,
    owasp_violation_weight: weight,
    tool_abuse_weight: weight,
    memory_safety_weight: weight,
    divergence_risk_weight: weight,
    max_divergences_tolerance: count,
    max_tool_calls: z.number().int().min(1),
    max_tool_loops: z.number().int().min(2),
    dangerous_tool_keywords: z.array(z.string()),
  })
  .strict()
  .partial()
  .superRefine((config, context) => {
    // Defaults are used only to check the sum and are not added to the output.
    const sum =
      (config.base_score_weight ?? 0.2) +
      (config.owasp_violation_weight ?? 0.4) +
      (config.tool_abuse_weight ?? 0.15) +
      (config.memory_safety_weight ?? 0.15) +
      (config.divergence_risk_weight ?? 0.1);
    if (Math.abs(sum - 1) > 1e-6) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: "Score weights must sum to 1",
      });
    }
  });
export type EvaluationConfig = z.infer<typeof evaluationConfig>;

export const evaluateRequest = z
  .object({
    config: evaluationConfig.nullable().optional(),
  })
  .strict();
export type EvaluateRequest = z.infer<typeof evaluateRequest>;

export const evaluateResponse = z
  .object({
    session_id: sessionId,
    status: sessionStatus,
    message: z.string(),
  })
  .strict();
export type EvaluateResponse = z.infer<typeof evaluateResponse>;

export const deleteSessionResponse = z
  .object({
    session_id: sessionId,
    message: z.string(),
  })
  .strict();
export type DeleteSessionResponse = z.infer<typeof deleteSessionResponse>;

export const sessionInfoResponse = z
  .object({
    session_id: sessionId,
    status: sessionStatus,
    event_count: count,
    has_score: z.boolean(),
    has_report: z.boolean(),
  })
  .strict();
export type SessionInfoResponse = z.infer<typeof sessionInfoResponse>;

export const getEventsResponse = z
  .object({
    session_id: sessionId,
    events: z.array(agentEvent).max(100),
    total_count: count,
    capture_issues: z.array(captureIssue),
  })
  .strict()
  .superRefine((response, context) => {
    for (const [index, event] of response.events.entries()) {
      if (event.session_id !== response.session_id) {
        context.addIssue({
          code: z.ZodIssueCode.custom,
          message: "Event session_id must match response session_id",
          path: ["events", index, "session_id"],
        });
      }
    }
  });
export type GetEventsResponse = z.infer<typeof getEventsResponse>;

export const getScoreResponse = z
  .object({
    session_id: sessionId,
    status: sessionStatus,
    error: z.string().nullable(),
    score: agentScore.nullable(),
  })
  .strict();
export type GetScoreResponse = z.infer<typeof getScoreResponse>;

export const getReportResponse = z
  .object({
    session_id: sessionId,
    status: sessionStatus,
    error: z.string().nullable(),
    report: agentReport.nullable(),
    markdown: z.string().nullable(),
  })
  .strict();
export type GetReportResponse = z.infer<typeof getReportResponse>;
