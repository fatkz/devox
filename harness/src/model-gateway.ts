/**
 * Host-owned model transport gate.
 *
 * Every model request the harness makes leaves this module and nowhere else.
 * The gate exists because the OMP SDK's own provider layer has several
 * ambient paths (provider env fallbacks, `models.yml` discovery, auth storage,
 * provider-internal HTTP retries) that a controlled run must not inherit:
 *
 *  - The upstream endpoint is fixed by configuration. Redirects are not
 *    followed, so a 30x from the endpoint is a hard failure rather than a
 *    silent hop to a different origin.
 *  - Exactly one physical HTTP attempt per admitted model request. The
 *    transport never retries on its own; a retry is a new admitted attempt
 *    with its own reservation.
 *  - The API key comes from exactly one dedicated `HARNESS_MODEL_*`
 *    environment reference. There is no ambient provider key fallback.
 *  - The physical HTTP call is issued by this module (Node `http`/`https`
 *    with an explicit `Host` header), not by the provider transport, so the
 *    bytes on the wire are the bytes this module composed.
 *
 * The provider SDK is still used for serialization (messages and tools into
 * the selected OpenAI-compatible Chat Completions or Responses dialect) and
 * parsing (SSE into assistant messages), but the request itself is dispatched
 * here.
 *
 * The configured API dialect selects one fixed route. This transport never
 * falls back between Chat Completions and Responses.
 */
import { request as httpRequest, type IncomingHttpHeaders } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import type { ModelConfig } from "./types";

/** Upper bound on a single model response body, in bytes. */
export const MAX_RESPONSE_BYTES = 32 * 1024 * 1024;

/** Bound on the request body this module will serialize. */
export const MAX_REQUEST_BYTES = 16 * 1024 * 1024;

export type ModelTransportFailureKind =
  | "not_configured"
  | "missing_credential"
  | "admission_denied"
  | "transport_error"
  | "http_status"
  | "malformed_response"
  | "aborted"
  | "oversized_response";

/**
 * Typed transport failure. `kind` is stable and machine-readable; `message`
 * is human-facing detail and never contains the credential.
 */
export class ModelTransportError extends Error {
  readonly kind: ModelTransportFailureKind;
  readonly status: number | null;
  readonly attemptId: string;
  readonly detail: Record<string, unknown>;

  constructor(
    kind: ModelTransportFailureKind,
    message: string,
    attemptId: string,
    options: { status?: number | null; detail?: Record<string, unknown>; cause?: unknown } = {},
  ) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = "ModelTransportError";
    this.kind = kind;
    this.status = options.status ?? null;
    this.attemptId = attemptId;
    this.detail = options.detail ?? {};
  }
}

export interface ModelEndpoint {
  /** Absolute API base URL without a trailing slash. */
  readonly baseUrl: string;
  /** Fully-qualified URL of the selected OpenAI-compatible route. */
  readonly url: string;
  readonly api: "chat-completions" | "responses";
  readonly protocol: "http:" | "https:";
  readonly hostname: string;
  readonly port: number;
  readonly path: string;
  readonly hostHeader: string;
}

export interface ModelCredentials {
  /** The bearer token, or undefined when the endpoint is configured keyless. */
  readonly apiKey: string | undefined;
  /** The environment variable the credential was read from, for evidence. */
  readonly sourceEnv: string | undefined;
}

/**
 * Resolve the fixed upstream endpoint from configuration.
 *
 * Only `http:` and `https:` are accepted. Credentials embedded in the URL are
 * rejected: an endpoint that carries its own secret is not auditable.
 */
export function resolveModelEndpoint(baseUrl: string, api: "chat-completions" | "responses" = "chat-completions"): ModelEndpoint {
  let url: URL;
  try {
    url = new URL(baseUrl);
  } catch (cause) {
    throw new ModelTransportError("not_configured", "Model base URL is not a valid absolute URL", "endpoint", { cause });
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new ModelTransportError("not_configured", "Model base URL must use http: or https:", "endpoint");
  }
  if (url.username || url.password) {
    throw new ModelTransportError("not_configured", "Model base URL must not embed credentials", "endpoint");
  }
  if (url.hash) {
    throw new ModelTransportError("not_configured", "Model base URL must not carry a fragment", "endpoint");
  }
  const base = url.toString().replace(/\/+$/, "");
  const route = `${base}/${api === "responses" ? "responses" : "chat/completions"}`;
  const target = new URL(route);
  return {
    baseUrl: base,
    url: route,
    api,
    protocol: target.protocol === "https:" ? "https:" : "http:",
    hostname: target.hostname.replace(/^\[|\]$/g, ""),
    port: Number(target.port || (target.protocol === "https:" ? 443 : 80)),
    path: `${target.pathname}${target.search}`,
    hostHeader: target.host,
  };
}

/**
 * Read the model credential from the single configured dedicated reference.
 *
 * The configuration layer has already restricted the reference name to
 * `HARNESS_MODEL_*`. No provider env fallback exists here: a missing
 * reference is a hard failure, never an anonymous request.
 */
export function resolveModelCredentials(config: ModelConfig): ModelCredentials {
  const envName = config.apiKeyEnv;
  if (!envName) return { apiKey: undefined, sourceEnv: undefined };
  if (!/^HARNESS_MODEL_[A-Z0-9_]+$/.test(envName)) {
    throw new ModelTransportError("not_configured", "Model key must use a dedicated HARNESS_MODEL_* reference", "credentials");
  }
  const value = process.env[envName];
  if (!value || !value.trim()) {
    throw new ModelTransportError("missing_credential", `Model credential reference ${envName} is unset`, "credentials");
  }
  if (/[\r\n]/.test(value)) {
    throw new ModelTransportError("missing_credential", `Model credential reference ${envName} contains a control character`, "credentials");
  }
  return { apiKey: value, sourceEnv: envName };
}

export interface ModelTransportResult {
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly body: Buffer;
  readonly requestId: string | null;
  /** Bytes actually read from the socket. */
  readonly bytes: number;
}

export interface ModelTransportOptions {
  readonly endpoint: ModelEndpoint;
  readonly credentials: ModelCredentials;
  /** Absolute wall-clock deadline for the physical attempt, in milliseconds. */
  readonly timeoutMs: number;
  readonly signal?: AbortSignal;
  /** Identifier of the admitted attempt; used for error correlation only. */
  readonly attemptId: string;
  /** Extra headers merged under the host-owned ones. */
  readonly headers?: Record<string, string>;
}

/**
 * Perform exactly one physical HTTP attempt against the fixed endpoint.
 *
 * Redirects are never followed: a 3xx is returned to the caller as an
 * `http_status` failure so the run cannot be silently relocated to another
 * origin.
 */
export async function performModelHttpAttempt(
  body: string,
  options: ModelTransportOptions,
): Promise<ModelTransportResult> {
  const { endpoint, credentials, timeoutMs, signal, attemptId } = options;
  const byteLength = Buffer.byteLength(body);
  if (byteLength > MAX_REQUEST_BYTES) {
    throw new ModelTransportError("admission_denied", "Model request body exceeds the transport limit", attemptId, {
      detail: { bytes: byteLength, limit: MAX_REQUEST_BYTES },
    });
  }
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "text/event-stream",
    "Accept-Encoding": "identity",
    "Content-Length": String(byteLength),
    "User-Agent": "controlled-research-harness/0.1",
    ...(options.headers ?? {}),
  };
  if (credentials.apiKey) headers.Authorization = `Bearer ${credentials.apiKey}`;

  const send = endpoint.protocol === "https:" ? httpsRequest : httpRequest;
  const { promise, resolve, reject } = Promise.withResolvers<ModelTransportResult>();
  let settled = false;
  const finish = (fn: () => void): void => {
    if (settled) return;
    settled = true;
    fn();
  };

  const request = send(
    {
      protocol: endpoint.protocol,
      hostname: endpoint.hostname,
      port: endpoint.port,
      path: endpoint.path,
      method: "POST",
      headers: { ...headers, Host: endpoint.hostHeader },
      agent: false,
      ...(endpoint.protocol === "https:" ? { rejectUnauthorized: true, ...(isIP(endpoint.hostname) === 0 ? { servername: endpoint.hostname } : {}) } : {}),
    },
    response => {
      const chunks: Buffer[] = [];
      let size = 0;
      response.on("data", (part: Buffer) => {
        size += part.length;
        if (size > MAX_RESPONSE_BYTES) {
          finish(() =>
            reject(
              new ModelTransportError("oversized_response", "Model response body exceeds the transport limit", attemptId, {
                status: response.statusCode ?? null,
                detail: { limit: MAX_RESPONSE_BYTES },
              }),
            ),
          );
          request.destroy();
          return;
        }
        chunks.push(part);
      });
      response.on("aborted", () => {
        finish(() =>
          reject(
            new ModelTransportError("aborted", "Model response was aborted before completion", attemptId, {
              status: response.statusCode ?? null,
            }),
          ),
        );
      });
      response.on("error", error => {
        finish(() => reject(new ModelTransportError("transport_error", `Model response failed: ${error.message}`, attemptId, { cause: error })));
      });
      response.on("end", () => {
        finish(() => {
          const normalized: Record<string, string> = {};
          for (const [key, value] of Object.entries(response.headers as IncomingHttpHeaders)) {
            if (value === undefined) continue;
            normalized[key] = Array.isArray(value) ? value.join(", ") : value;
          }
          resolve({
            status: response.statusCode ?? 0,
            headers: normalized,
            body: Buffer.concat(chunks, size),
            requestId: normalized["x-request-id"] ?? null,
            bytes: size,
          });
        });
      });
    },
  );

  const timer = setTimeout(() => {
    request.destroy(new Error("Model request wall-clock deadline exceeded"));
  }, timeoutMs);
  const onAbort = (): void => {
    request.destroy(new Error("Model request aborted by the host"));
  };
  if (signal) {
    if (signal.aborted) onAbort();
    else signal.addEventListener("abort", onAbort, { once: true });
  }
  request.on("error", error => {
    finish(() =>
      reject(
        new ModelTransportError("transport_error", `Model request failed: ${error.message}`, attemptId, { cause: error }),
      ),
    );
  });
  request.on("close", () => {
    clearTimeout(timer);
    signal?.removeEventListener("abort", onAbort);
  });
  request.end(body);
  return promise;
}

/**
 * Whether a response status is acceptable for a chat-completions exchange.
 * A redirect is deliberately *not* acceptable: this transport never follows
 * one, and a 3xx means the request did not reach the intended model.
 */
export function isAcceptableModelStatus(status: number): boolean {
  return status >= 200 && status < 300;
}
