import { expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { parseConfig } from "../src/config";
import { isolateProcess, readProject } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";

test("actual SDK host receipt writer interoperates with event and record sealing offline", async () => {
  isolateProcess();
  // This imports the pinned SDK host module, but creates no model session,
  // provider request, target request, listener or general-purpose tool.
  const { writeToolReceipt } = await import("../src/omp");
  const config = parseConfig({ ...JSON.parse(readProject("harness/examples/owned-api.json")), profile: "rag" });
  const store = new RunStore(config);
  try {
    store.event("synthetic_host_receipt_regression", { noModelOrHttpUsed: true });
    const now = new Date().toISOString();
    writeToolReceipt(store, { tool: "search_knowledge", role: "researcher", toolCallId: "synthetic-offline-call",
      startedAt: now, finishedAt: now, success: true, error: null, args: { query: "synthetic offline receipt" },
      result: { fixture: true, contentPolicy: "untrusted-reference-data", extractions: [] } });
    store.finish("completed");
    const report = verifyRun(store.id);
    expect(report.eventSealVerified).toBe(true);
    expect(report.recordsSealVerified).toBe(true);
    expect(report.toolReceipts).toBe(1);
    expect(report.evidenceFiles).toBe(2);
  } finally { store.close(); rmSync(store.dir, { recursive: true, force: true }); }
});
