/**
 * Exact token-usage extraction for the Anthropic (Claude) Messages streaming API.
 *
 * The Anthropic SSE stream reports usage across events:
 *   - `message_start`  -> message.usage.input_tokens (and an initial output_tokens)
 *   - `message_delta`  -> usage.output_tokens (cumulative final output count)
 *   - `message_stop`
 *
 * We take the last-seen input/output token counts across the whole stream, which yields
 * the final provider-reported usage. This is a pure function so it is unit-testable without
 * any live API call; the gateway buffers the research-run response and feeds its text here.
 */
export interface AnthropicUsage {
  inputTokens: number;
  outputTokens: number;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}

export function parseAnthropicUsage(streamText: string): AnthropicUsage | undefined {
  let inputTokens: number | undefined;
  let outputTokens: number | undefined;
  for (const rawLine of streamText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.startsWith("data:")) continue;
    const payload = line.slice(5).trim();
    if (!payload || payload === "[DONE]") continue;
    let parsed: unknown;
    try { parsed = JSON.parse(payload); } catch { continue; }
    const obj = asRecord(parsed);
    if (!obj) continue;
    // message_start carries usage under message.usage; delta/other events under usage.
    const usage = obj.type === "message_start"
      ? asRecord(asRecord(obj.message)?.usage)
      : asRecord(obj.usage);
    if (!usage) continue;
    if (typeof usage.input_tokens === "number" && Number.isSafeInteger(usage.input_tokens) && usage.input_tokens >= 0) {
      inputTokens = usage.input_tokens;
    }
    if (typeof usage.output_tokens === "number" && Number.isSafeInteger(usage.output_tokens) && usage.output_tokens >= 0) {
      outputTokens = usage.output_tokens;
    }
  }
  if (inputTokens === undefined || outputTokens === undefined) return undefined;
  if (!Number.isSafeInteger(inputTokens + outputTokens)) return undefined;
  return { inputTokens, outputTokens };
}
