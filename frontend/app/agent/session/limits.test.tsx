// @vitest-environment node
import { describe, expect, it } from "vitest";
import {
  exceedsDepth,
  hasLoneSurrogate,
  hasUnsafeNumber,
  MAX_CONTEXT_CHARS,
  MAX_EVENTS_PER_BATCH,
  MAX_EVENTS_PER_SESSION,
  MAX_INPUT_CHARS,
  MAX_JSON_DEPTH,
  MAX_REQUEST_BYTES,
  MAX_SECRET_CHARS,
  MAX_SESSION_EVENT_BYTES,
  storedBytes,
  utf8Length,
} from "./limits";

describe("limits", () => {
  it("matches the server limits", () => {
    expect(MAX_EVENTS_PER_BATCH).toBe(100);
    expect(MAX_REQUEST_BYTES).toBe(1024 * 1024);
    expect(MAX_EVENTS_PER_SESSION).toBe(1000);
    expect(MAX_SESSION_EVENT_BYTES).toBe(8 * 1024 * 1024);
    expect(MAX_CONTEXT_CHARS).toBe(50_000);
    expect(MAX_SECRET_CHARS).toBe(500);
    expect(MAX_JSON_DEPTH).toBe(64);
    expect(MAX_INPUT_CHARS).toBe(16_777_216);
  });
});

describe("utf8Length", () => {
  it.each([
    ["", 0],
    ["abc", 3],
    ["é", 2],
    ["漢", 3],
    ["😀", 4],
    ["a\u0000", 2],
    ["h\u00e9llo 😀 漢", 15],
  ])("counts %j as %i bytes", (text, bytes) => {
    expect(utf8Length(text)).toBe(bytes);
    expect(utf8Length(text)).toBe(new TextEncoder().encode(text).byteLength);
  });

  it.each([
    "\ud800",
    "\udc00",
    "a\ud83d",
    "\ude00b",
    "\ud83d\ud83d\ude00",
  ])("counts lone surrogates in %j like TextEncoder", (text) => {
    expect(utf8Length(text)).toBe(new TextEncoder().encode(text).byteLength);
  });
});

describe("hasLoneSurrogate", () => {
  it("accepts paired surrogates and ordinary values", () => {
    expect(
      hasLoneSurrogate({ "😀": ["漢", { nested: "é" }], n: 1, b: true }),
    ).toBe(false);
    expect(hasLoneSurrogate(null)).toBe(false);
    expect(hasLoneSurrogate(42)).toBe(false);
  });

  it.each([
    ["a top-level string", "\ud800"],
    ["an object key", { "key\udc00": 1 }],
    ["a nested key", { a: [{ b: { "\ud83d": true } }] }],
    ["a nested value", { a: [1, { b: ["fine", "bad\ude00"] }] }],
    ["an array item", ["ok", "\ud83d"]],
  ])("detects one in %s", (_name, value) => {
    expect(hasLoneSurrogate(value)).toBe(true);
  });

  it("handles very deep values without recursion", () => {
    let value: unknown = "\ud800";
    for (let level = 0; level < 100_000; level += 1) value = [value];
    expect(hasLoneSurrogate(value)).toBe(true);
  });
});

describe("hasUnsafeNumber", () => {
  it("accepts finite numbers and safe integers anywhere", () => {
    expect(
      hasUnsafeNumber({
        a: [0, -0, 0.1, 1e-7, 2.5e10, Number.MAX_SAFE_INTEGER],
        b: { c: Number.MIN_SAFE_INTEGER, d: "1e400" },
      }),
    ).toBe(false);
  });

  it.each([
    ["Infinity from 1e400", JSON.parse('{"n":1e400}')],
    ["-Infinity", { n: [-Infinity] }],
    ["NaN", { n: { m: Number.NaN } }],
    ["2^53", { n: 2 ** 53 }],
    ["a rounded integer", JSON.parse('{"n":[1,{"m":12345678901234567891}]}')],
  ])("finds %s", (_name, value) => {
    expect(hasUnsafeNumber(value)).toBe(true);
  });

  it("handles very deep values without recursion", () => {
    let deep: unknown = Number.POSITIVE_INFINITY;
    for (let level = 0; level < 100_000; level++) deep = [deep];
    expect(hasUnsafeNumber(deep)).toBe(true);
  });
});

describe("exceedsDepth", () => {
  const nest = (levels: number): unknown => {
    let value: unknown = 1;
    for (let level = 0; level < levels; level += 1) {
      value = level % 2 === 0 ? [value] : { key: value };
    }
    return value;
  };

  it("counts containers, not scalars", () => {
    expect(exceedsDepth("text", 0)).toBe(false);
    expect(exceedsDepth({}, 0)).toBe(true);
    expect(exceedsDepth({}, 1)).toBe(false);
    expect(exceedsDepth({ a: [] }, 1)).toBe(true);
    expect(exceedsDepth({ a: [] }, 2)).toBe(false);
  });

  it("accepts exactly the limit and rejects one more level", () => {
    expect(exceedsDepth(nest(MAX_JSON_DEPTH))).toBe(false);
    expect(exceedsDepth(nest(MAX_JSON_DEPTH + 1))).toBe(true);
  });

  it("finds a deep branch next to shallow ones", () => {
    expect(exceedsDepth({ shallow: 1, deep: nest(64) }, 64)).toBe(true);
    expect(exceedsDepth({ shallow: 1, deep: nest(63) }, 64)).toBe(false);
  });

  it("handles very deep values without recursion", () => {
    expect(exceedsDepth(nest(200_000))).toBe(true);
  });
});

describe("storedBytes", () => {
  it("is zero for no events", () => {
    expect(storedBytes([])).toBe(0);
  });

  it("matches a hand-computed server charge", () => {
    // Python json.dumps(..., ensure_ascii=False, separators=(",", ":")) gives
    // 51 and 109 UTF-8 bytes for these events. The batch adds 2 brackets and
    // 1 separator: 51 + 109 + 3 = 163.
    const events = [
      { event_type: "speech", content: "h\u00e9llo 😀 漢" },
      {
        event_type: "tool_call",
        tool_name: "t",
        arguments: { k: [1, 2.5, true, null] },
        duration_ms: 3,
        success: true,
      },
    ];
    expect(utf8Length(JSON.stringify(events[0]))).toBe(51);
    expect(utf8Length(JSON.stringify(events[1]))).toBe(109);
    expect(storedBytes(events)).toBe(163);
  });

  it("charges one event as its bytes plus two brackets", () => {
    expect(storedBytes([{}])).toBe(4);
    expect(storedBytes([{}, {}, {}])).toBe(10);
  });

  it("counts small floats the way the server's Python writes them", () => {
    // Python repr: 1e-07 (one byte longer than 1e-7) and 1e-05 (two bytes
    // shorter than 0.00001). Values from 1e-4 up are spelled alike.
    expect(storedBytes([{ n: 1e-7 }])).toBe(utf8Length('{"n":1e-07}') + 2);
    expect(storedBytes([{ n: 0.00001 }])).toBe(utf8Length('{"n":1e-05}') + 2);
    expect(storedBytes([{ n: -0.000015 }])).toBe(
      utf8Length('{"n":-1.5e-05}') + 2,
    );
    expect(storedBytes([{ n: 0.0001 }])).toBe(utf8Length('{"n":0.0001}') + 2);
    expect(storedBytes([{ n: 1e-10 }])).toBe(utf8Length('{"n":1e-10}') + 2);
    expect(storedBytes([{ n: 0 }])).toBe(utf8Length('{"n":0}') + 2);
  });

  it("corrects small floats nested in arrays and objects", () => {
    const event = { a: [0.000001, { b: 0.00002 }], c: 2.5 };
    // Python: {"a":[1e-06,{"b":2e-05}],"c":2.5}
    expect(storedBytes([event])).toBe(
      utf8Length('{"a":[1e-06,{"b":2e-05}],"c":2.5}') + 2,
    );
  });
});
