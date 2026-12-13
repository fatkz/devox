import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker } from "./broker";
import { executeResearch } from "./controller";
import { createOfflineSystemFixture, type OfflineFixtureMode } from "./offline-fixture";
import { inside, newId, writeJson } from "./paths";
import { runDirectory, verifyRun } from "./report";
import type { Profile } from "./types";

/** Actual pinned SDK loop + real host gates, with explicitly injected protocol transports. */
export async function runOfflineSmoke(profiles: Profile[], skillIds: string[], skillVerification: "human" | "reviewed"): Promise<Record<string, any>> {
  if (!profiles.length || new Set(profiles).size !== profiles.length || profiles.some(profile => !["baseline", "rag", "skill-rag"].includes(profile))) throw new Error("Select distinct valid offline smoke profiles");
  if (profiles.includes("skill-rag") && !skillIds.length) throw new Error("Skill+RAG offline smoke requires an explicit reviewed selection");
  const results: Record<string, any>[] = [];
  for (const mode of ["vulnerable", "fixed", "public"] as OfflineFixtureMode[]) for (const profile of profiles) {
    const fixture = createOfflineSystemFixture(mode);
    const prior = new Map(Object.keys(fixture.env).map(key => [key, process.env[key]])); Object.assign(process.env, fixture.env);
    try {
      const config = { ...fixture.config, profile, skillIds: profile === "skill-rag" ? skillIds : [], skillVerification };
      const summary = await executeResearch(config, undefined, { brokerFactory: (value, store) => new HttpBroker(value, store, { transport: fixture.targetTransport }), modelTransport: fixture.modelTransport });
      const report = verifyRun(String(summary.runId)); const expected = mode === "vulnerable" ? 1 : 0;
      if (summary.status !== "completed" || (report.accepted as unknown[]).length !== expected || !(report.targetState as any).verified || !(report.labReset as any).verified || fixture.statistics.unexpected.length || fixture.statistics.modelCallbacks !== (profile === "baseline" ? 3 : 4) || fixture.statistics.retrievalToolRequests !== (profile === "baseline" ? 0 : 1)) throw new Error(`Offline protocol integration failed: ${JSON.stringify({ mode, profile, summary, statistics: fixture.statistics })}`);
      const secrets = fixture.privateSecrets().map(secret => Buffer.from(secret));
      const scan = (dir: string): void => {
        for (const entry of readdirSync(dir, { withFileTypes: true })) {
          const path = inside(join(dir, entry.name));
          if (entry.isDirectory()) scan(path);
          else if (entry.isFile()) { const bytes = readFileSync(path); if (secrets.some(secret => bytes.includes(secret))) throw new Error("An offline fixture credential reached a run artifact"); }
        }
      };
      scan(runDirectory(String(summary.runId)));
      results.push({ mode, profile, runId: summary.runId, accepted: (report.accepted as unknown[]).length,
        eventSealVerified: report.eventSealVerified, recordsSealVerified: report.recordsSealVerified, selectedStateVerified: (report.targetState as any).verified,
        selectedResetPostconditionsVerified: (report.labReset as any).verified, transportAssurance: report.transportAssurance,
        modelTransportSource: report.modelTransportSource, fixtureCredentialsAbsentFromArtifacts: true, statistics: fixture.statistics });
    } finally { for (const [key, value] of prior) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } }
  }
  const id = newId("offline_smoke"), artifact = `harness/experiments/${id}/results.json`;
  const result = { schemaVersion: 1, kind: "actual-SDK-real-host-guards-injected-protocol-matrix", id, artifact, networkCalls: 0, actualModelInference: false,
    scientificClaim: "Deterministic integration of SDK/tools/session/workflow/reset/state/checker/evidence; not live HTTP or model discovery performance.", results };
  writeJson(artifact, result); return result;
}
