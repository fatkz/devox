// Headless real Claude discovery run against the owned vulnerable lab.
// Starts the owned target, attaches a Claude model (Anthropic OpenAI-compatible
// endpoint), runs the metered research loop, and reports what Claude discovered
// plus independent-checker verdicts and token metering.
//
// Requires: HARNESS_MODEL_ANTHROPIC=<anthropic api key, sk-ant-...>
import { startLab } from "../src/lab";
import { executeResearch } from "../src/controller";
import { parseConfig } from "../src/config";
import { verifyRun } from "../src/report";

const KEY = "HARNESS_MODEL_ANTHROPIC";
const modelId = process.env.CLAUDE_MODEL || "claude-sonnet-4-5";
const maxRequests = Number(process.env.MAX_REQUESTS || 24);

function num(value: unknown): number | undefined {
  return typeof value === "number" ? value : undefined;
}
function readField(record: Record<string, unknown>, ...keys: string[]): unknown {
  for (const key of keys) if (record[key] !== undefined) return record[key];
  return undefined;
}

async function main() {
  const lab = startLab("vulnerable");
  try {
    // Attach a Claude model via Anthropic's OpenAI-compatible endpoint.
    const config = parseConfig({
      ...lab.config,
      model: {
        backend: "compatible-api",
        api: "chat-completions",
        id: modelId,
        baseUrl: "https://api.anthropic.com/v1",
        apiKeyEnv: KEY,
        timeoutSeconds: 120,
        maxRequests,
        maxTotalTokens: Number(process.env.MAX_TOTAL_TOKENS || 400000),
      },
    });

    if (!process.env[KEY]) {
      console.log(JSON.stringify({
        status: "needs-credential",
        reason: `Set ${KEY}=<anthropic api key> to run the real Claude discovery.`,
        wired: { target: lab.server.url.origin, model: modelId, endpoint: "https://api.anthropic.com/v1/chat/completions", cases: lab.config.cases.length, actors: lab.config.actors.length },
      }, null, 2));
      return;
    }

    const started = Date.now();
    const summary = await executeResearch(config);
    const runId = String(summary.runId);
    const report: Record<string, unknown> = verifyRun(runId);

    const rawFindings = readField(report, "findings");
    const findings = Array.isArray(rawFindings) ? rawFindings : [];
    const normalized = findings.map(entry => {
      const f = (entry ?? {}) as Record<string, unknown>;
      return { class: readField(f, "vulnerabilityClass", "class"), status: readField(f, "status", "checkerVerdict"), checker: readField(f, "checkerVerdict", "validation") };
    });
    console.log(JSON.stringify({
      status: "completed",
      runId,
      target: lab.server.url.origin,
      model: modelId,
      durationSec: Math.round((Date.now() - started) / 1000),
      requests: num(readField(report, "requestCount")) ?? num(summary.requestCount),
      metering: readField(report, "modelUsage") ?? summary.modelUsage ?? null,
      findings: normalized,
      confirmed: normalized.filter(f => f.status === "confirmed").length,
    }, null, 2));
  } finally {
    lab.stop();
  }
}

main().catch((e: unknown) => { console.error("RUN_FAILED:", e instanceof Error ? e.message : String(e)); process.exit(1); });
