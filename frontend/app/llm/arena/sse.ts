const MAX_PENDING_CHARS = 2 * 1024 * 1024;

export async function* readSse(
  stream: ReadableStream<Uint8Array>,
  signal: AbortSignal,
): AsyncGenerator<string> {
  signal.throwIfAborted();
  const reader = stream.getReader();
  const cancel = (): void => {
    // Do not await: an underlying source's cancel may never settle.
    void reader.cancel(signal.reason).catch(() => undefined);
  };
  signal.addEventListener("abort", cancel, { once: true });

  const decoder = new TextDecoder("utf-8", { fatal: true });
  const newline = /[\r\n]/g;
  let line = "";
  let data: string[] = [];
  let dataSize = 0;
  let skipLf = false;
  let ended = false;

  try {
    for (;;) {
      signal.throwIfAborted();
      const result = await reader.read();
      signal.throwIfAborted();
      if (result.done) {
        ended = true;
        return;
      }

      const text = decoder.decode(result.value, { stream: true });
      if (text.length === 0) continue;
      let start = skipLf && text.startsWith("\n") ? 1 : 0;
      skipLf = false;

      while (start < text.length) {
        newline.lastIndex = start;
        const match = newline.exec(text);
        const end = match?.index ?? text.length;
        line += text.slice(start, end);
        if (dataSize + line.length > MAX_PENDING_CHARS) {
          throw new RangeError("SSE event exceeds the size limit");
        }
        if (!match) break;

        start = end + 1;
        if (match[0] === "\r") {
          if (start === text.length) skipLf = true;
          else if (text[start] === "\n") start += 1;
        }

        if (line === "") {
          const event = data.length > 0 ? data.join("\n") : null;
          data = [];
          dataSize = 0;
          if (event !== null) {
            signal.throwIfAborted();
            yield event;
            signal.throwIfAborted();
          }
          continue;
        }

        const colon = line.indexOf(":");
        const field = colon === -1 ? line : line.slice(0, colon);
        if (field === "data") {
          let value = colon === -1 ? "" : line.slice(colon + 1);
          if (value.startsWith(" ")) value = value.slice(1);
          data.push(value);
          dataSize += value.length + 1;
        }
        line = "";
      }
    }
  } finally {
    signal.removeEventListener("abort", cancel);
    if (!ended) cancel();
    reader.releaseLock();
  }
}
