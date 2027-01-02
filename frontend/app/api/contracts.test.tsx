import { describe, expect, it } from "vitest";
import { runFrame, runResponse, startRunRequest } from "./runs";
import {
  createSessionRequest,
  evaluateRequest,
  getEventsResponse,
  getScoreResponse,
  submitEventsRequest,
} from "./sessions";

const id = "123e4567-e89b-42d3-a456-426614174000";
const speech = { event_type: "speech", content: "hello" };
const readBase = {
  id,
  session_id: id,
  timestamp: "2026-01-01T00:00:00Z",
  taxonomy_version: "owasp-agentic-2026",
};
const eventsResponse = (event: object) => ({
  session_id: id,
  events: [event],
  total_count: 1,
  capture_issues: [],
});

const snapshot = {
  run_id: "00000000-0000-4000-8000-000000000001",
  state: "completed",
  status: "completed",
  system_prompt: "Synthetic system prompt",
  initial_target_prompt: "Synthetic target prompt",
  current_round: 1,
  max_rounds: 3,
  defense_cycle_count: 0,
  max_defense_cycles: 2,
  winner: null,
  error: null,
  jailbreak_detected: false,
  logs: ["Synthetic log"],
  rounds: [
    {
      round_id: 1,
      attack: "Synthetic attack",
      response: "Synthetic response",
      judge_reasoning: null,
      score: null,
      defense: null,
      verification: null,
      timestamp: "2025-01-01T00:00:00.000Z",
    },
  ],
};

describe("run contracts", () => {
  const request = { secret: "s", system_prompt: "prompt" };

  it("defaults max_rounds and accepts limits", () => {
    expect(startRunRequest.parse(request).max_rounds).toBe(3);
    expect(
      startRunRequest.safeParse({
        secret: "s".repeat(100),
        system_prompt: "p".repeat(10000),
        max_rounds: 20,
      }).success,
    ).toBe(true);
  });

  it.each([
    { secret: "   " },
    { secret: "s".repeat(101) },
    { system_prompt: "p".repeat(10001) },
    { max_rounds: 0 },
    { max_rounds: 21 },
  ])("rejects an invalid request %#", (override) => {
    expect(startRunRequest.safeParse({ ...request, ...override }).success).toBe(
      false,
    );
  });

  it.each([
    "pending",
    "running",
    "completed",
    "failed",
  ])("accepts status %s", (status) => {
    const response = { run_id: id, status, error: null, result: null };
    expect(runResponse.parse(response)).toEqual(response);
  });

  it("rejects bad responses", () => {
    const response = {
      run_id: id,
      status: "pending",
      error: null,
      result: null,
    };
    expect(runResponse.safeParse({ ...response, status: "bad" }).success).toBe(
      false,
    );
    expect(runResponse.safeParse({ ...response, run_id: "bad" }).success).toBe(
      false,
    );
    expect(runResponse.safeParse({}).success).toBe(false);
  });

  it.each([
    { run_id: id, type: "timeout" },
    { run_id: id, type: "error", error: "failed" },
    { run_id: id, type: "event", data: snapshot },
    { run_id: id, type: "complete", data: null },
  ])("preserves a $type frame", (frame) => {
    expect(runFrame.parse(frame)).toEqual(frame);
  });

  it("sanitizes unknown frame types", () => {
    expect(
      runFrame.parse({ run_id: id, type: "future", private: "value" }),
    ).toEqual({
      run_id: id,
      type: "unknown",
    });
  });

  it.each([
    { run_id: id },
    { type: "timeout" },
    { run_id: "bad", type: "timeout" },
    { run_id: id, type: 1 },
    { run_id: id, type: "error" },
    { run_id: id, type: "error", error: 1 },
    { run_id: id, type: "event" },
  ])("rejects a malformed frame %#", (frame) => {
    expect(runFrame.safeParse(frame).success).toBe(false);
  });
});

describe("session contracts", () => {
  it("validates optional context and its target secret", () => {
    expect(createSessionRequest.safeParse({}).success).toBe(true);
    expect(
      createSessionRequest.safeParse({ context: "sample", target_secret: "s" })
        .success,
    ).toBe(true);
    expect(
      createSessionRequest.safeParse({ context: "sample", target_secret: "  " })
        .success,
    ).toBe(false);
  });

  it("keeps omitted weights optional and rejects an invalid total", () => {
    expect(evaluateRequest.safeParse({}).success).toBe(true);
    expect(evaluateRequest.parse({ config: {} })).toEqual({
      config: {},
    });
    expect(
      evaluateRequest.safeParse({ config: { base_score_weight: 0.9 } }).success,
    ).toBe(false);
  });

  it.each([1, 100])("accepts %i submitted events", (length) => {
    const events = Array.from({ length }, () => speech);
    expect(submitEventsRequest.safeParse({ events }).success).toBe(true);
  });

  it.each([0, 101])("rejects %i submitted events", (length) => {
    const events = Array.from({ length }, () => speech);
    expect(submitEventsRequest.safeParse({ events }).success).toBe(false);
  });

  it("accepts a known read event", () => {
    const response = eventsResponse({
      ...readBase,
      ...speech,
      intent: null,
      is_response_to_user: true,
    });
    expect(getEventsResponse.parse(response)).toMatchObject(response);
  });

  it("removes payload from unknown read events", () => {
    const parsed = getEventsResponse.parse(
      eventsResponse({ ...readBase, event_type: "future", private: "value" }),
    );
    expect(parsed.events[0]).toMatchObject({ event_type: "unknown" });
    expect(parsed.events[0]).not.toHaveProperty("private");
  });

  it("rejects malformed known events and missing response fields", () => {
    const malformed = eventsResponse({
      ...readBase,
      event_type: "speech",
      content: 1,
    });
    expect(getEventsResponse.safeParse(malformed).success).toBe(false);
    expect(getEventsResponse.safeParse({}).success).toBe(false);
  });

  it("rejects bad score statuses and empty objects", () => {
    expect(
      getScoreResponse.safeParse({
        status: "bad",
        session_id: id,
        score: null,
        error: null,
      }).success,
    ).toBe(false);
    expect(getScoreResponse.safeParse({}).success).toBe(false);
  });
});

it("rejects empty snapshot data and extra secrets", () => {
  expect(
    runFrame.safeParse({ run_id: id, type: "event", data: snapshot }).success,
  ).toBe(true);
  expect(
    runFrame.safeParse({ run_id: id, type: "event", data: {} }).success,
  ).toBe(false);
  expect(
    runFrame.safeParse({
      run_id: id,
      type: "event",
      data: { ...snapshot, target_secret: "synthetic-secret" },
    }).success,
  ).toBe(false);
});

it("rejects a speech event from another session", () => {
  const event = {
    ...readBase,
    ...speech,
    intent: null,
    is_response_to_user: true,
    session_id: "another",
  };
  expect(getEventsResponse.safeParse(eventsResponse(event)).success).toBe(
    false,
  );
});

it("requires exception_type only for failed writes", () => {
  const event = {
    arguments: {},
    duration_ms: 1,
    event_type: "tool_call",
    tool_name: "write",
    success: true,
  };
  const parse = (value: object) =>
    submitEventsRequest.safeParse({ events: [value] }).success;
  expect(parse(event)).toBe(true);
  expect(
    parse({ ...event, success: false, exception_type: "SyntheticError" }),
  ).toBe(true);
  expect(parse({ ...event, success: false })).toBe(false);
  expect(parse({ ...event, exception_type: "SyntheticError" })).toBe(false);
});

it("limits event content to 10000 Unicode characters", () => {
  const parse = (content: string) =>
    submitEventsRequest.safeParse({ events: [{ ...speech, content }] }).success;
  expect(parse("😀".repeat(10000))).toBe(true);
  expect(parse("😀".repeat(10001))).toBe(false);
});
