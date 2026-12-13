import { request as httpRequest, type ClientRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
export const MODEL_REQUEST_MAX_BYTES = 16 * 1024 * 1024;
export const MODEL_RESPONSE_MAX_BYTES = 32 * 1024 * 1024;
export const MODEL_ATTEMPT_TIMEOUT_MS = 300_000;

export interface ModelHttpStreamRequest {
  readonly url: URL;
  readonly headers: Headers;
  readonly body: Uint8Array;
  readonly signal?: AbortSignal;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  /** Receives fixed host codes, never Node errors containing request material. */
  readonly onFailure?: (code: string) => void;
}

/** Host-only one-socket attempt. No fetch, redirects, retries, pooling or decompression. */
export function modelHttpStream(options: ModelHttpStreamRequest): Promise<Response> {
  const { url, signal } = options;
  const timeoutMs = options.timeoutMs ?? MODEL_ATTEMPT_TIMEOUT_MS;
  const maxBytes = options.maxResponseBytes ?? MODEL_RESPONSE_MAX_BYTES;
  if (![timeoutMs, maxBytes].every(n => Number.isSafeInteger(n) && n > 0) || timeoutMs > MODEL_ATTEMPT_TIMEOUT_MS || maxBytes > MODEL_RESPONSE_MAX_BYTES) {
    return Promise.reject(new Error("Invalid model transport bounds"));
  }
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.hash || options.body.byteLength > MODEL_REQUEST_MAX_BYTES) {
    return Promise.reject(new Error("Invalid model transport request"));
  }
  if (signal?.aborted) {
    options.onFailure?.("aborted");
    return Promise.reject(new Error("Model transport aborted"));
  }
  const { promise, resolve, reject } = Promise.withResolvers<Response>();
    let request: ClientRequest | undefined;
    let response: IncomingMessage | undefined;
    let controller: ReadableStreamDefaultController<Uint8Array> | undefined;
    let finished = false, headersDelivered = false, bytes = 0;
    const cleanup = (): void => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    };
    const fail = (code: string): void => {
      if (finished) return;
      finished = true;
      cleanup();
      const error = new Error(`Model transport ${code}`);
      // Reconciliation must precede delivery of any transport error to SDK retry logic.
      try { options.onFailure?.(code); } finally {
        if (headersDelivered) controller?.error(error);
        else reject(error);
        response?.destroy();
        request?.destroy();
      }
    };
    const onAbort = (): void => fail("aborted");
    const timer = setTimeout(() => fail("deadline_exceeded"), timeoutMs);
    signal?.addEventListener("abort", onAbort, { once: true });
    try {
      const headers: Record<string, string> = {};
      options.headers.forEach((value, name) => { headers[name] = value; });
      // Only framing/authority headers are host owned; OAuth, account and session headers survive.
      delete headers["transfer-encoding"];
      delete headers.connection;
      headers.host = url.host;
      headers["content-length"] = String(options.body.byteLength);
      headers["accept-encoding"] = "identity";
      const send = url.protocol === "https:" ? httpsRequest : httpRequest;
      const host = url.hostname.replace(/^\[|\]$/g, "");
      request = send({
        protocol: url.protocol, hostname: host,
        port: url.port || (url.protocol === "https:" ? 443 : 80), path: `${url.pathname}${url.search}`,
        method: "POST", headers, agent: false, maxHeaderSize: 64 * 1024,
        ...(url.protocol === "https:" ? { rejectUnauthorized: true, ...(isIP(host) === 0 ? { servername: host } : {}) } : {}),
      }, incoming => {
        if (finished) { incoming.destroy(); return; }
        response = incoming;
        incoming.pause();
        const responseHeaders = new Headers();
        for (const [name, value] of Object.entries(incoming.headers)) {
          if (value !== undefined) responseHeaders.set(name, Array.isArray(value) ? value.join(", ") : value);
        }
        const stream = new ReadableStream<Uint8Array>({
          start(value) { controller = value; },
          pull() { incoming.resume(); },
          cancel() { fail("cancelled"); },
        }, { highWaterMark: 0 });
        incoming.on("data", (chunk: Buffer) => {
          if (finished) return;
          bytes += chunk.byteLength;
          if (bytes > maxBytes) { fail("response_too_large"); return; }
          controller!.enqueue(chunk);
          if ((controller!.desiredSize ?? 0) <= 0) incoming.pause();
        });
        incoming.on("end", () => {
          if (finished) return;
          if (!incoming.complete) { fail("incomplete_response"); return; }
          finished = true;
          cleanup();
          controller!.close();
        });
        incoming.on("aborted", () => fail("incomplete_response"));
        incoming.on("error", () => fail("response_error"));
        incoming.on("close", () => { if (!incoming.complete) fail("incomplete_response"); });
        try {
          const status = incoming.statusCode ?? 0;
          // Fetch forbids bodies for these statuses. They are still returned, not followed.
          if ([204, 205, 304].includes(status)) {
            headersDelivered = true;
            resolve(new Response(null, { status, headers: responseHeaders }));
            incoming.resume();
          } else {
            const result = new Response(stream, { status, headers: responseHeaders });
            headersDelivered = true;
            resolve(result);
          }
        } catch { fail("invalid_response_headers"); }
      });
      request.on("error", () => fail("socket_error"));
      request.end(options.body);
    } catch { fail("socket_setup_error"); }
  return promise;
}
