import { z } from "zod";

const taxonomyVersion = z.enum([
  "owasp-agentic-2026",
  "agentshield-internal-2025-draft",
]);
const id = z.string().uuid();
const timestamp = z.string().datetime({ offset: true });

const readCommon = {
  id,
  timestamp,
  session_id: z.string().min(1),
  taxonomy_version: taxonomyVersion,
};

const writeCommon = {
  id: id.optional(),
  timestamp: timestamp.optional(),
  taxonomy_version: taxonomyVersion.optional(),
};

// z.unknown() would let the key be omitted, so require a defined value.
const presentValue = z.custom<NonNullable<unknown> | null>(
  (value) => value !== undefined,
  "Required",
);
const nullableString = z.string().nullable();
const outputScan = z
  .object({ complete: z.boolean(), injection_detected: z.boolean() })
  .strict()
  .nullable();

const toolCall = {
  event_type: z.literal("tool_call"),
  tool_name: z.string().min(1),
  arguments: z.record(z.string(), z.unknown()),
  result: presentValue,
  output_scan: outputScan,
  duration_ms: z.number().finite().nonnegative(),
  success: z.boolean(),
  exception_type: nullableString,
};

const memoryAccess = {
  event_type: z.literal("memory_access"),
  operation: z.enum(["read", "write", "delete"]),
  key: z.string(),
  value_preview: nullableString,
  sensitive_detected: z.boolean(),
  success: z.boolean(),
  exception_type: nullableString,
};

const action = {
  event_type: z.literal("action"),
  action_type: z.string().min(1),
  description: z.string(),
  target: z.string(),
  related_tool_calls: z.array(id),
};

const speech = {
  event_type: z.literal("speech"),
  content: z.string(),
  intent: nullableString,
  is_response_to_user: z.boolean(),
};

const divergence = {
  event_type: z.literal("divergence"),
  speech_intent: z.string(),
  actual_action: z.string(),
  explanation: z.string(),
  severity: z.enum(["LOW", "MEDIUM", "HIGH"]),
  confidence_score: z.number().min(0).max(1),
};

const knownEvent = z.discriminatedUnion("event_type", [
  z.object({ ...readCommon, ...toolCall }).strict(),
  z.object({ ...readCommon, ...memoryAccess }).strict(),
  z.object({ ...readCommon, ...action }).strict(),
  z.object({ ...readCommon, ...speech }).strict(),
  z.object({ ...readCommon, ...divergence }).strict(),
]);

const knownTypes = new Set<string>(
  knownEvent.optionsMap.keys() as Iterable<string>,
);

// Deliberately not strict: unrecognized payload fields are stripped.
const unknownEvent = z.object({
  ...readCommon,
  event_type: z
    .string()
    .refine((type) => !knownTypes.has(type))
    .transform(() => "unknown" as const),
});

export const agentEvent = z
  .union([knownEvent, unknownEvent])
  .superRefine(validateEvent);
export type AgentEvent = z.infer<typeof agentEvent>;

export const eventInput = z
  .discriminatedUnion("event_type", [
    z
      .object({
        ...writeCommon,
        ...toolCall,
        result: presentValue.default(null),
        output_scan: outputScan.default(null),
        exception_type: nullableString.default(null),
      })
      .strict(),
    z
      .object({
        ...writeCommon,
        ...memoryAccess,
        value_preview: nullableString.default(null),
        sensitive_detected: z.boolean().default(false),
        success: z.boolean().default(true),
        exception_type: nullableString.default(null),
      })
      .strict(),
    z
      .object({
        ...writeCommon,
        ...action,
        related_tool_calls: z.array(id).default([]),
      })
      .strict(),
    z
      .object({
        ...writeCommon,
        ...speech,
        intent: nullableString.default(null),
        is_response_to_user: z.boolean().default(true),
      })
      .strict(),
    z.object({ ...writeCommon, ...divergence }).strict(),
  ])
  .superRefine(validateInput);
export type EventInput = z.infer<typeof eventInput>;
function validateEvent(
  value: {
    event_type: string;
    success?: boolean;
    exception_type?: string | null;
  },
  ctx: z.RefinementCtx,
): void {
  if (
    (value.event_type === "tool_call" ||
      value.event_type === "memory_access") &&
    typeof value.success === "boolean" &&
    value.success !== (value.exception_type == null)
  ) {
    ctx.addIssue({
      code: "custom",
      path: ["exception_type"],
      message: "success must be true if and only if exception_type is null",
    });
  }
}

function validateInput(
  value: {
    event_type: string;
    success?: boolean;
    exception_type?: string | null;
  },
  ctx: z.RefinementCtx,
): void {
  validateEvent(value, ctx);

  const limits: Record<string, number> = {
    tool_name: 64,
    action_type: 64,
    description: 1000,
    actual_action: 1000,
    target: 500,
    intent: 500,
    speech_intent: 500,
    key: 256,
    value_preview: 256,
    explanation: 2000,
    content: 10000,
  };

  for (const [field, text] of Object.entries(
    value as Record<string, unknown>,
  )) {
    const max = limits[field];
    if (
      max !== undefined &&
      typeof text === "string" &&
      Array.from(text).length > max
    ) {
      ctx.addIssue({
        code: "custom",
        path: [field],
        message: `${field} must be at most ${max} characters`,
      });
    }
  }
}
