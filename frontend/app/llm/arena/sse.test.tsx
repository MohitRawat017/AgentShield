// @vitest-environment node
import { describe, expect, it, vi } from "vitest";
import { readSse } from "./sse";

const encoder = new TextEncoder();

function streamOf(...chunks: Uint8Array[]): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(chunk);
      controller.close();
    },
  });
}

async function collect(stream: ReadableStream<Uint8Array>): Promise<string[]> {
  const values: string[] = [];
  for await (const value of readSse(stream, new AbortController().signal)) {
    values.push(value);
  }
  return values;
}

describe("readSse", () => {
  it("handles every UTF-8 byte split with CRLF and multiline data", async () => {
    const bytes = encoder.encode(
      "data: hello 🌍\r\ndata: é漢\r\n\r\ndata: next\r\n\r\n",
    );
    const expected = ["hello 🌍\né漢", "next"];

    for (let index = 0; index <= bytes.length; index += 1) {
      const stream = streamOf(bytes.slice(0, index), bytes.slice(index));
      expect(await collect(stream), `split at ${index}`).toEqual(expected);
    }

    const single = Array.from(bytes, (byte) => Uint8Array.of(byte));
    expect(await collect(streamOf(...single))).toEqual(expected);
  });

  it.each([
    ["lone CR", "data: a\rdata: b\r\r", ["a\nb"]],
    ["lone LF", "data: a\ndata: b\n\n", ["a\nb"]],
    [
      "comments and other fields",
      ": ping\n\nevent: x\nid: 1\nretry: 5\ndatax: no\ndata: yes\n\n",
      ["yes"],
    ],
    ["one leading space", "data:  two\n\ndata:none\n\n", [" two", "none"]],
    ["data without colon", "data\n\ndata\ndata\n\n", ["", "\n"]],
    ["unterminated line at EOF", "data: ok\n\ndata: partial", ["ok"]],
    ["unterminated event at EOF", "data: ok\n\ndata: partial\n", ["ok"]],
  ])("parses %s", async (_name, input, expected) => {
    const stream = streamOf(encoder.encode(input));

    expect(await collect(stream)).toEqual(expected);
    expect(stream.locked).toBe(false);
  });

  it("cancels and unlocks the stream on early exit", async () => {
    const cancel = vi.fn();
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode("data: first\n\n"));
      },
      cancel,
    });

    for await (const value of readSse(stream, new AbortController().signal)) {
      expect(value).toBe("first");
      break;
    }

    expect(cancel).toHaveBeenCalledOnce();
    expect(stream.locked).toBe(false);
  });

  it("cancels and unlocks when a blocked read is aborted", async () => {
    const cancel = vi.fn();
    const stream = new ReadableStream<Uint8Array>({ cancel });
    const abort = new AbortController();
    const iterator = readSse(stream, abort.signal);
    const outcome = iterator.next().then(
      (result) => result.done === true,
      () => true,
    );

    abort.abort();

    expect(await outcome).toBe(true);
    expect(cancel).toHaveBeenCalledOnce();
    expect(stream.locked).toBe(false);
  });

  it("rejects invalid UTF-8", async () => {
    const bytes = Uint8Array.of(100, 97, 116, 97, 58, 32, 255, 10, 10);
    const stream = streamOf(bytes);

    await expect(collect(stream)).rejects.toThrow();
    expect(stream.locked).toBe(false);
  });

  it("rejects an unfinished line larger than 2 MiB", async () => {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        const line = `data: ${"a".repeat(2 * 1024 * 1024 + 1)}`;
        controller.enqueue(encoder.encode(line));
      },
    });

    await expect(collect(stream)).rejects.toThrow();
    expect(stream.locked).toBe(false);
  });
});
