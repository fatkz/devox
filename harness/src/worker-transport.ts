import { Transform, type Readable, type TransformCallback } from "node:stream";
import { jsonObject } from "./integration-runtime";

export interface JsonHeader {
  value: unknown;
  remainder: Buffer;
}

/** Pause exactly after the first newline, retaining a coalesced first request. */
export function readJsonHeader(
  input: Readable,
  maximum: number,
  signal?: AbortSignal,
): Promise<JsonHeader> {
  const result = Promise.withResolvers<JsonHeader>();
  const chunks: Buffer[] = [];
  let bytes = 0;
  let settled = false;

  const cleanup = (): void => {
    input.pause();
    input.off("data", data);
    input.off("end", ended);
    input.off("close", ended);
    input.off("error", failed);
    signal?.removeEventListener("abort", aborted);
  };
  const failed = (error: Error): void => {
    if (settled) return;
    settled = true;
    cleanup();
    result.reject(error);
  };
  const ended = (): void => failed(new Error("Truncated JSON launch header"));
  const aborted = (): void => failed(
    signal?.reason instanceof Error
      ? signal.reason
      : new DOMException("Launch cancelled", "AbortError"),
  );
  const data = (value: Buffer | string): void => {
    if (settled) return;
    const chunk = Buffer.isBuffer(value) ? value : Buffer.from(value);
    const newline = chunk.indexOf(10);
    const prefix = newline < 0 ? chunk : chunk.subarray(0, newline);
    bytes += prefix.length;
    if (bytes > maximum) {
      failed(new Error("JSON launch header exceeds its byte bound"));
      return;
    }
    if (prefix.length) chunks.push(prefix);
    if (newline < 0) return;
    try {
      const line = chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, bytes);
      const parsed: unknown = JSON.parse(line.toString("utf8"));
      settled = true;
      cleanup();
      result.resolve({ value: parsed, remainder: chunk.subarray(newline + 1) });
    } catch (error) {
      failed(error instanceof Error ? error : new Error("Invalid JSON launch header"));
    }
  };

  input.on("data", data);
  input.once("end", ended);
  input.once("close", ended);
  input.once("error", failed);
  signal?.addEventListener("abort", aborted, { once: true });
  if (signal?.aborted) aborted();
  else input.resume();
  return result.promise;
}

/** Complete bounded JSONL frames pass unchanged; no method gains authority here. */
export class WorkerJsonLines extends Transform {
  private chunks: Buffer[] = [];
  private pendingBytes = 0;
  private totalBytes = 0;
  private first = true;

  constructor(
    private readonly maximumLine: number,
    private readonly maximumTotal: number,
    private readonly firstObject?: (value: Record<string, unknown>) => void,
  ) {
    super();
  }

  override _transform(
    value: Buffer | string,
    _encoding: BufferEncoding,
    callback: TransformCallback,
  ): void {
    try {
      const chunk = Buffer.isBuffer(value) ? value : Buffer.from(value);
      this.totalBytes += chunk.length;
      if (this.totalBytes > this.maximumTotal) {
        throw new Error("Worker JSONL stream exceeds its total byte bound");
      }

      let offset = 0;
      while (offset < chunk.length) {
        const newline = chunk.indexOf(10, offset);
        const end = newline < 0 ? chunk.length : newline;
        const part = chunk.subarray(offset, end);
        this.pendingBytes += part.length;
        if (this.pendingBytes > this.maximumLine) {
          throw new Error("Worker JSONL frame exceeds its byte bound");
        }
        if (part.length) this.chunks.push(part);
        if (newline < 0) break;

        const line = this.chunks.length === 1
          ? this.chunks[0]!
          : Buffer.concat(this.chunks, this.pendingBytes);
        const parsed = jsonObject(
          JSON.parse(line.toString("utf8")),
          "worker JSONL frame",
        );
        if (this.first) {
          this.first = false;
          this.firstObject?.(parsed);
        }
        this.push(line);
        this.push("\n");
        this.chunks = [];
        this.pendingBytes = 0;
        offset = newline + 1;
      }
      callback();
    } catch (error) {
      callback(error instanceof Error ? error : new Error("Invalid worker JSONL"));
    }
  }

  override _flush(callback: TransformCallback): void {
    callback(this.pendingBytes ? new Error("Truncated worker JSONL frame") : undefined);
  }
}
