import { afterEach, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { newId, sha256, writeExclusive } from "../src/paths";
import { RunStore } from "../src/store";
import { verifyRun } from "../src/report";
import type { RunConfig } from "../src/types";
import { H1Store } from "../src/h1-store";
import { normalizeH1Report } from "../src/h1-format";
import { ReviewedH1Reader } from "../src/h1-reviewed-reader";
import { createReviewedFixture } from "./helpers/h1-reviewed-fixture";

// Synthetic sealed host recordings only: no model, source network or target request.
const stores: RunStore[] = [], roots = new Set<string>(), fixtures: ReturnType<typeof createReviewedFixture>[] = [];
afterEach(() => { for (const store of stores.splice(0)) store.close(); for (const root of roots) rmSync(root, { recursive: true, force: true }); roots.clear(); for (const f of fixtures.splice(0)) f.cleanup(); });
function setup(options: { bodyAccess?: "metadata-only" | "private-reference"; reportIds?: string[] | "all-local"; bundle?: boolean; pin?: { manifestPath: string; sha256: string } } = {}): RunStore {
  const config: RunConfig = { schemaVersion: 1, programId: newId("reviewed_protocol"), profile: "rag", objective: "Synthetic portable reviewed-reference integrity recording only",
    targets: [{ id: "synthetic", origin: "http://127.0.0.1:9", pathPrefixes: ["/"], methods: ["GET"], allowLocal: true }], actors: [], cases: [],
    rate: { globalRps: 1, perHostRps: 1 }, maxRequests: 1, timeoutSeconds: 1, knowledgeDb: "deliverables/vuln_knowledge_base.db", skillIds: [],
    hackerone: { directory: ".state/harness/synthetic-unused-cache", reportIds: options.reportIds ?? ["111"], bodyAccess: options.bodyAccess ?? "private-reference", exclusive: true, maxSearchCalls: 2, maxReadCalls: 2, maxContextBytes: 8192,
      ...(options.bundle === false ? {} : { reviewedBundle: options.pin ?? { manifestPath: ".state/harness/synthetic-unused-bundle/manifest.json", sha256: "a".repeat(64) } }) } };
  const store = new RunStore(config); stores.push(store); roots.add(store.dir); return store;
}
function bind(store: RunStore, version = "2", schemaVersion = 2): void {
  store.set("h1_reference_evidence_version", version);
  store.event("h1_reference_evidence_bound", { schemaVersion, source: schemaVersion === 2 ? "portable-original-and-operator-approved-derived-bytes" : "portable-original-source-bytes", findingProof: false });
}
function receipt(store: RunStore, result: Record<string, unknown>, args: Record<string, unknown> = { reportId: "111", section: "reviewed_report_0", maxBytes: 3072 }): void {
  const id = newId("tool"), tool = "read_hackerone_report", role = "researcher", toolCallId = newId("synthetic_reviewed_call"), now = new Date().toISOString();
  const value = { schemaVersion: 1, id, runId: store.id, generation: store.generation, tool, role, toolCallId, startedAt: now, finishedAt: now, success: true, error: null,
    args, result, representation: "host-observed-tool-execution" };
  const text = JSON.stringify(value, null, 2);
  writeExclusive(join(store.dir, "evidence", id, "receipt.json"), text);
  writeExclusive(join(store.dir, "evidence", id, "receipt.sha256"), sha256(text) + "\n");
  store.event("tool_execution_receipted", { id, tool, role, toolCallId, success: true, error: null });
}

test("protocol2 control receipts expose separate zero counts and byte-only assurance", () => {
  const store = setup(); bind(store); receipt(store, { kind: "h1-reviewed-card", status: "unavailable", reportId: "111", reason: "synthetic-control" }); store.finish();
  const report = verifyRun(store.id) as Record<string, any>;
  expect(report.h1ReferenceEvidence).toEqual({ protocolVersion: 2, availableReadsVerified: 0, rawAvailableReadsVerified: 0, reviewedAvailableReadsVerified: 0,
    assurance: "verified-source-and-operator-approved-card-byte-links", sourceSemanticsVerified: false, currentUpstreamStateVerified: false, findingProof: false });
  expect(report.recordsSealVerified).toBe(true); expect(report.eventSealVerified).toBe(true); expect(report.accepted).toHaveLength(0);
});

test("protocol2 cannot be declared without a reviewed bundle configuration", () => {
  const store = setup({ bundle: false }); bind(store); store.finish(); expect(() => verifyRun(store.id)).toThrow("protocol metadata");
});

test("removed, mixed or unsupported reviewed protocol markers fail after resealing", () => {
  for (const version of [undefined, "1", "3"]) {
    const store = setup(); bind(store); if (version === undefined) store.db.query("DELETE FROM meta WHERE key='h1_reference_evidence_version'").run(); else store.set("h1_reference_evidence_version", version);
    store.finish(); expect(() => verifyRun(store.id)).toThrow("protocol metadata");
  }
  const mixed = setup(); bind(mixed); mixed.event("h1_reference_evidence_bound", { schemaVersion: 1, source: "portable-original-source-bytes", findingProof: false }); mixed.finish(); expect(() => verifyRun(mixed.id)).toThrow("protocol metadata");
});

test("protocol2 binding must precede reference tools in the original generation", () => {
  const late = setup(); receipt(late, { status: "unavailable" }); bind(late); late.finish(); expect(() => verifyRun(late.id)).toThrow("protocol metadata");
  const first = setup(); first.finish(); first.close(); stores.splice(stores.indexOf(first), 1);
  const resumed = new RunStore(first.config, first.id); stores.push(resumed); bind(resumed); resumed.finish(); expect(() => verifyRun(resumed.id)).toThrow("protocol metadata");
});

test("unknown available reference kinds and reviewed data under protocol1 are rejected", () => {
  const unknown = setup(); bind(unknown); receipt(unknown, { kind: "invented-reference", status: "available", reportId: "111" }); unknown.finish(); expect(() => verifyRun(unknown.id)).toThrow("Unknown available");
  const old = setup(); bind(old, "1", 1); receipt(old, { kind: "h1-reviewed-card", status: "available", reportId: "111" }); old.finish(); expect(() => verifyRun(old.id)).toThrow("requires its bound protocol2");
});

test("bound raw and reviewed available reads cannot exceed metadata-only or report allowlist policy", () => {
  for (const kind of ["h1-excerpt", "h1-reviewed-card"]) {
    for (const options of [{ bodyAccess: "metadata-only" as const }, { reportIds: ["222"] }]) {
      const store = setup(options); bind(store); receipt(store, { kind, status: "available", reportId: "111" }); store.finish(); expect(() => verifyRun(store.id)).toThrow("reference access scope");
    }
    const malformed = setup(); bind(malformed); receipt(malformed, { kind, status: "available", reportId: "0111" }); malformed.finish(); expect(() => verifyRun(malformed.id)).toThrow("reference access scope");
  }
});

test("protocol2 independently counts sealed raw and approved-card bytes without original caches or staging", () => {
  const f = createReviewedFixture(); fixtures.push(f); const pin = f.admit(), store = setup({ pin }); bind(store);
  const args = { reportId: "111", section: "reviewed_report_0" as const, maxBytes: 4096 }, reader = new ReviewedH1Reader({ ...pin, bodyAccess: "private-reference" }), snapshot = reader.getProofSnapshot(args), result = snapshot.result;
  const proofKey = join("evidence", "h1-reviewed", sha256(JSON.stringify(result)) + ".proof.json"); writeExclusive(join(store.dir, proofKey), JSON.stringify(snapshot)); receipt(store, result, args);
  const body = f.raws.get(f.sources[0].sourceId)!.toString("utf8"), checkedAt = "2026-10-26T00:00:00.000Z", archive = new H1Store({ directory: join(f.root, "synthetic-cache"), bodyAccess: "private-reference" });
  archive.recordFetch({ reportId: "111", raw: body, normalized: normalizeH1Report("111", { body, fetch: { url: "https://hackerone.com/reports/111.json", checkedAt, statusCode: 200, transport: "synthetic-test", knownPublicId: false } }) });
  const rawArgs = { reportId: "111", section: "description_0", maxBytes: 2048 }, rawResult = archive.read(rawArgs) as Record<string, any>, rawBase = join(store.dir, "evidence", "h1-sources", "111." + rawResult.sourceSha256);
  expect(rawResult.status).toBe("available"); writeExclusive(rawBase + ".json", body);
  writeExclusive(rawBase + ".provenance.json", JSON.stringify({ reportId: "111", sourceSha256: rawResult.sourceSha256, sourceBasis: rawResult.sourceBasis, mirror: null, gitBlobSha1: null, sourceField: null, publicConfirmed: true, knownPublicIndex: false,
    collectionTransport: "synthetic-test", archiveCheckedAt: checkedAt, rights: { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false, use: "private-public-reference-only" }, representation: "untrusted-reference-source-not-target-finding-proof" }));
  receipt(store, rawResult, rawArgs); f.cleanup(); store.finish();
  const report = verifyRun(store.id) as Record<string, any>;
  expect(report.h1ReferenceEvidence.protocolVersion).toBe(2); expect(report.h1ReferenceEvidence.availableReadsVerified).toBe(2);
  expect(report.h1ReferenceEvidence.rawAvailableReadsVerified).toBe(1); expect(report.h1ReferenceEvidence.reviewedAvailableReadsVerified).toBe(1);
  expect(report.h1ReferenceEvidence.assurance).toBe("verified-source-and-operator-approved-card-byte-links");
  expect(report.h1ReferenceEvidence.sourceSemanticsVerified).toBe(false); expect(report.h1ReferenceEvidence.currentUpstreamStateVerified).toBe(false); expect(report.h1ReferenceEvidence.findingProof).toBe(false);
  expect(report.accepted).toHaveLength(0); expect(report.modelAttempts).toHaveLength(0); expect(report.receipts).toBe(0); expect(report.eventSealVerified).toBe(true); expect(report.recordsSealVerified).toBe(true);
});
