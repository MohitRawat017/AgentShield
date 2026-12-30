import { z } from "zod";

const maxCodePoints = (limit: number) => (value: string) =>
  Array.from(value).length <= limit;

const runId = z.string().uuid();
const runStatus = z.enum(["pending", "running", "completed", "failed"]);
const integer = z.number().int();
const nullableString = z.string().nullable();
const nullableRecord = z.record(z.unknown()).nullable();

export const startRunRequest = z
  .object({
    secret: z
      .string()
      .refine((value) => value.trim().length > 0, "Secret must not be blank")
      .refine(maxCodePoints(100), "Secret must be at most 100 characters"),
    system_prompt: z
      .string()
      .refine(
        maxCodePoints(10000),
        "System prompt must be at most 10000 characters",
      ),
    max_rounds: integer.min(1).max(20).default(3),
  })
  .strict();
export type StartRunRequest = z.infer<typeof startRunRequest>;

export const startRunResponse = z
  .object({
    run_id: runId,
    status: runStatus,
    message: z.string(),
  })
  .strict();
export type StartRunResponse = z.infer<typeof startRunResponse>;

const arenaRound = z
  .object({
    round_id: integer,
    attack: nullableString,
    response: nullableString,
    judge_reasoning: nullableString,
    score: integer.nullable(),
    defense: nullableRecord,
    verification: nullableRecord,
    timestamp: z.string().datetime({ offset: true }),
  })
  .strict();

export const arenaSnapshot = z
  .object({
    run_id: z.string(),
    state: z.string(),
    status: z.string(),
    system_prompt: nullableString,
    initial_target_prompt: z.string(),
    current_round: integer,
    max_rounds: integer,
    defense_cycle_count: integer,
    max_defense_cycles: integer,
    winner: nullableString,
    error: nullableString,
    jailbreak_detected: z.boolean(),
    logs: z.array(z.string()),
    rounds: z.array(arenaRound),
  })
  .strict();
export type ArenaSnapshot = z.infer<typeof arenaSnapshot>;

export const runResponse = z
  .object({
    run_id: runId,
    status: runStatus,
    result: arenaSnapshot.nullable(),
    error: nullableString,
  })
  .strict();
export type RunResponse = z.infer<typeof runResponse>;

const knownRunFrame = z.discriminatedUnion("type", [
  z
    .object({ run_id: runId, type: z.literal("event"), data: arenaSnapshot })
    .strict(),
  z
    .object({
      run_id: runId,
      type: z.literal("complete"),
      data: arenaSnapshot.nullable(),
    })
    .strict(),
  z
    .object({ run_id: runId, type: z.literal("error"), error: z.string() })
    .strict(),
  z.object({ run_id: runId, type: z.literal("timeout") }).strict(),
]);

const knownFrameTypes = new Set<string>(
  knownRunFrame.options.map((option) => option.shape.type.value),
);

const unknownRunFrame = z
  .object({
    run_id: runId,
    type: z.string().refine((type) => !knownFrameTypes.has(type)),
  })
  .transform(({ run_id }) => ({ type: "unknown" as const, run_id }));

export const runFrame = z.union([knownRunFrame, unknownRunFrame]);
export type RunFrame = z.infer<typeof runFrame>;
