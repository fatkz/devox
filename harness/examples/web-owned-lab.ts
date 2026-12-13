import { executeValidation } from "../src/controller";
import { verifyRun } from "../src/report";
import { startWebLab, type WebLabMode } from "../src/web-lab";

const requested = process.argv[2] ?? "fixed";
if (!["vulnerable", "fixed", "reflected"].includes(requested)) throw new Error("Usage: bun examples/web-owned-lab.ts vulnerable|fixed|reflected");
if (process.platform !== "linux") throw new Error("Run this owned fixture on the admitted Linux browser backend");
const lab = startWebLab(requested as WebLabMode), previous = new Map(Object.keys(lab.secrets).map(key => [key, process.env[key]]));
Object.assign(process.env, lab.secrets);
try {
  const summary = await executeValidation(lab.config), report = verifyRun(String(summary.runId));
  const accepted = report.accepted, browser = report.browserExecution;
  if (!Array.isArray(accepted) || browser === null || typeof browser !== "object" || !("completeOperations" in browser) || browser.completeOperations !== 4 || accepted.length !== (requested === "vulnerable" ? 1 : 0) || report.recordsSealVerified !== true || lab.outsideHits() !== 0 || lab.mutationHits() !== 0) throw new Error("Owned browser smoke did not satisfy independent proof and sealing");
  console.log(JSON.stringify({ kind: "owned-browser-engineering-fixture-not-model-trial", mode: requested, runId: report.runId, status: report.status, accepted: accepted.length, browserExecution: browser, recordsSealVerified: report.recordsSealVerified }, null, 2));
} finally {
  lab.stop();
  for (const [key, value] of previous) { if (value === undefined) delete process.env[key]; else process.env[key] = value; }
}
