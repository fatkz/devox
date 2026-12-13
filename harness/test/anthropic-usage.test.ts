import { describe, expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parseAnthropicUsage } from "../src/anthropic-usage";

describe("parseAnthropicUsage", () => {
  test("extracts final input/output tokens from a complete SSE stream", () => {
    const stream = [
      `event: message_start`,
      `data: {"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":37,"output_tokens":1}}}`,
      ``,
      `event: content_block_delta`,
      `data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"hi"}}`,
      ``,
      `event: message_delta`,
      `data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":128}}`,
      ``,
      `event: message_stop`,
      `data: {"type":"message_stop"}`,
      ``,
    ].join("\n");
    expect(parseAnthropicUsage(stream)).toEqual({ inputTokens: 37, outputTokens: 128 });
  });

  test("takes the last output_tokens across multiple message_delta events", () => {
    const stream = [
      `data: {"type":"message_start","message":{"usage":{"input_tokens":10,"output_tokens":1}}}`,
      `data: {"type":"message_delta","usage":{"output_tokens":20}}`,
      `data: {"type":"message_delta","usage":{"output_tokens":55}}`,
    ].join("\n");
    expect(parseAnthropicUsage(stream)).toEqual({ inputTokens: 10, outputTokens: 55 });
  });

  test("uses message_start output_tokens when no delta reports usage", () => {
    const stream = `data: {"type":"message_start","message":{"usage":{"input_tokens":5,"output_tokens":9}}}`;
    expect(parseAnthropicUsage(stream)).toEqual({ inputTokens: 5, outputTokens: 9 });
  });

  test("tolerates [DONE], blank data lines and non-JSON noise", () => {
    const stream = [
      `: ping`,
      `data: {"type":"message_start","message":{"usage":{"input_tokens":12,"output_tokens":1}}}`,
      `data: not-json`,
      `data: `,
      `data: {"type":"message_delta","usage":{"output_tokens":40}}`,
      `data: [DONE]`,
    ].join("\n");
    expect(parseAnthropicUsage(stream)).toEqual({ inputTokens: 12, outputTokens: 40 });
  });

  test("returns undefined when usage is absent", () => {
    expect(parseAnthropicUsage(`data: {"type":"content_block_delta","delta":{"text":"x"}}`)).toBeUndefined();
    expect(parseAnthropicUsage("")).toBeUndefined();
    expect(parseAnthropicUsage(`data: {"type":"message_start","message":{"usage":{"input_tokens":5}}}`)).toBeUndefined();
  });

  test("rejects negative or non-integer token counts", () => {
    expect(parseAnthropicUsage(`data: {"type":"message_start","message":{"usage":{"input_tokens":-1,"output_tokens":5}}}`)).toBeUndefined();
    expect(parseAnthropicUsage(`data: {"type":"message_start","message":{"usage":{"input_tokens":1.5,"output_tokens":5}}}`)).toBeUndefined();
  });

  // Guards the exact event shape the live Anthropic Messages API emits (captured from a real
  // streaming call): message_start usage carries cache_creation/cache_read fields alongside
  // input_tokens, and the final output_tokens arrives on message_delta. This is the shape the
  // native research dispatch (dispatchNonCodexResearch) buffers and reconciles against.
  test("reconciles the real live-API message_start + message_delta shape", () => {
    const stream = [
      `event: message_start`,
      `data: {"type":"message_start","message":{"model":"claude-haiku-4-5-20251001","id":"msg_011ChyWoyKkouGP2csJypB9V","type":"message","role":"assistant","content":[],"container":null,"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":23,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":0},"output_tokens":1,"service_tier":"standard"}}}`,
      ``,
      `event: content_block_delta`,
      `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}`,
      ``,
      `event: message_delta`,
      `data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"input_tokens":23,"output_tokens":4}}`,
      ``,
      `event: message_stop`,
      `data: {"type":"message_stop"}`,
    ].join("\n");
    expect(parseAnthropicUsage(stream)).toEqual({ inputTokens: 23, outputTokens: 4 });
  });

  // End-to-end guard: when a real Claude token is provisioned, make one live streaming call and
  // assert the metering parser reconciles its actual bytes. Skipped (not failed) without a token
  // so CI stays green; run `bun test anthropic-usage` locally with .state/harness/claude-key set.
  test("parses usage from a live Anthropic streaming response (requires token)", async () => {
    const keyFile = join(process.cwd(), ".state/harness/claude-key");
    const token = process.env.HARNESS_MODEL_ANTHROPIC || (existsSync(keyFile) ? readFileSync(keyFile, "utf8").trim() : "");
    if (!token) { expect(true).toBe(true); return; } // no credential provisioned — skip the live leg
    const res = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "anthropic-version": "2023-06-01", "anthropic-beta": "oauth-2025-04-20", "content-type": "application/json" },
      body: JSON.stringify({ model: process.env.CLAUDE_MODEL || "claude-haiku-4-5-20251001", max_tokens: 16, stream: true,
        system: "You are Claude Code, Anthropic's official CLI for Claude.", messages: [{ role: "user", content: "say ok" }] }),
    });
    expect(res.status).toBe(200);
    const usage = parseAnthropicUsage(await res.text());
    expect(usage).toBeDefined();
    expect(usage!.inputTokens).toBeGreaterThan(0);
    expect(usage!.outputTokens).toBeGreaterThan(0);
  }, 30000);
});
