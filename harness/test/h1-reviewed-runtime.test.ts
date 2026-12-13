import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { dirname, join } from "node:path";
import { existsSync, rmSync, writeFileSync } from "node:fs";
import { HttpBroker } from "../src/broker";
import { parseH1Config } from "../src/h1-config";
import { normalizeH1Report } from "../src/h1-format";
import { H1Runtime, boundH1ReferenceFingerprint, h1ReferenceFingerprint } from "../src/h1-runtime";
import { ReviewedH1Reader } from "../src/h1-reviewed-reader";
import { H1Store } from "../src/h1-store";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { inside, isolateProcess, newId, readProject, sha256, STATE } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";
import type { RunConfig } from "../src/types";
import { createReviewedFixture, sealReviewedRecord } from "./helpers/h1-reviewed-fixture";

const fixtures = new Set<ReturnType<typeof createReviewedFixture>>(), stores = new Set<RunStore>(), brokers = new Set<HttpBroker>(), runs = new Set<string>(), programs = new Set<string>(), prior = new Map<string, string | undefined>();
afterEach(() => {
  for (const broker of brokers) broker.close(); brokers.clear();
  for (const store of stores) store.close(); stores.clear();
  for (const f of fixtures) f.cleanup(); fixtures.clear();
  for (const run of runs) rmSync(run, { recursive: true, force: true }); runs.clear();
  for (const [key, value] of prior) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } prior.clear();
  if (programs.size) {
    const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true });
    try { for (const id of programs) { db.query("DELETE FROM dispatches WHERE program=?").run(id); db.query("DELETE FROM policies WHERE program=?").run(id); } } finally { db.close(); programs.clear(); }
  }
});
function setup(options: { bodyAccess?: "metadata-only" | "private-reference"; current?: "same" | "private" | "changed"; maxReads?: number; twoReports?: boolean } = {}) {
  isolateProcess();
  const f = createReviewedFixture(); fixtures.add(f);
  if (options.twoReports) {
    const card = sealReviewedRecord({ ...structuredClone(f.card), reportId: "222", sourceIds: [f.sources[1].sourceId], evidence: [{ key: "e1", fragmentId: f.fragments[1].fragmentId }] });
    f.reportCards.push(card); f.searchCards.push(sealReviewedRecord({ ...structuredClone(f.search), reportId: "222", reportCardId: card.cardId, fragmentIds: [f.fragments[1].fragmentId] }));
    f.inventories[1].processingStatus = "processed"; f.inventories[1].reason = null;
  }
  const pin = f.admit(), offline = createOfflineSystemFixture("fixed");
  for (const [key, value] of Object.entries(offline.env)) { if (!prior.has(key)) prior.set(key, process.env[key]); process.env[key] = value; }
  const archive = new H1Store({ directory: join(f.root, "cache"), bodyAccess: "private-reference" });
  const save = (body: string): void => { archive.recordFetch({ reportId: f.card.reportId, raw: body, normalized: normalizeH1Report(f.card.reportId, { body, fetch: { url: `https://hackerone.com/reports/${f.card.reportId}.json`, checkedAt: new Date().toISOString(), statusCode: 200, transport: "synthetic-test" } }) }); };
  if (options.current) save(options.current === "same" ? f.raws.get(f.sources[0].sourceId)!.toString("utf8") : JSON.stringify({ id: f.card.reportId, public: options.current !== "private", title: "Changed synthetic observation", vulnerability_information: "NEW_SOURCE_REVISION" }));
  const h1 = parseH1Config({ directory: archive.directory, reviewedBundle: pin, bodyAccess: options.bodyAccess ?? "private-reference", reportIds: options.twoReports ? ["111", "222"] : [f.card.reportId], maxReadCalls: options.maxReads ?? 2 });
  const config: RunConfig = { ...offline.config, profile: "rag", cases: [], model: undefined, labReset: undefined, targetState: undefined, hackerone: h1 };
  const store = new RunStore(config); stores.add(store); runs.add(store.dir); programs.add(config.programId);
  const runtime = new H1Runtime(h1, store), broker = new HttpBroker(config, store, { transport: offline.targetTransport }); brokers.add(broker);
  const observe = () => broker.request({ target: "offline-api", actor: "owner", path: "/meta", method: "GET" }, "researcher", newId("reviewed_observe"));
  return { f, pin, offline, archive, h1, config, store, runtime, broker, observe, save };
}
const args = { reportId: "111", section: "reviewed_report_0", maxBytes: 3072 };
const budget = (store: RunStore): any => JSON.parse(store.get("h1_context_budget")!);
async function receipt(store: RunStore, result: unknown, input: typeof args = args): Promise<void> {
  const { writeToolReceipt } = await import("../src/omp"), now = new Date().toISOString();
  writeToolReceipt(store, { tool: "read_hackerone_report", role: "researcher", toolCallId: newId("reviewed_read"), startedAt: now, finishedAt: now, success: true, error: null, args: input, result });
}

test("reviewed cards share target/selection gates and reconstruct from portable evidence after all originals disappear", async () => {
  const f = setup();
  expect(f.runtime.search("111")).toEqual({ status: "observe_target_first" });
  expect(f.runtime.read(args)).toEqual({ status: "search_and_select_report_first" });
  await f.observe(); const cards = f.runtime.search("111") as any;
  expect(cards.reports[0].sections).toEqual([{ id: "reviewed_report_0", kind: "reviewed_report_card" }]);
  const result = f.runtime.read(args) as any;
  expect(result.kind).toBe("h1-reviewed-card"); expect(result.status).toBe("available"); expect(result.view.facts.summary.value).toBe(f.f.card.facts.summary.value);
  expect(result.semanticVerified).toBe(false); expect(result.contentPolicy).toBe("untrusted-reference-data"); expect(result.reviewKind).toBe("operator-declared-not-identity-attested");
  expect(JSON.stringify(result)).not.toContain("Synthetic candidate"); expect(result.bytes).toBe(Buffer.byteLength(JSON.stringify(result))); expect(result.bytes).toBeLessThanOrEqual(args.maxBytes);
  const proof = join(f.store.dir, "evidence", "h1-reviewed", sha256(JSON.stringify(result)) + ".proof.json"); expect(existsSync(proof)).toBe(true);
  expect(JSON.parse(readProject(proof)).bundle.sources[0].rawBase64).toBeTypeOf("string");
  await receipt(f.store, result); f.store.finish("completed");
  rmSync(f.f.staging, { recursive: true }); rmSync(f.f.rawDirectory, { recursive: true }); rmSync(dirname(inside(f.pin.manifestPath)), { recursive: true });
  const report = verifyRun(f.store.id) as any;
  expect(report.h1ReferenceEvidence.protocolVersion).toBe(2); expect(report.h1ReferenceEvidence.availableReadsVerified).toBe(1); expect(report.h1ReferenceEvidence.reviewedAvailableReadsVerified).toBe(1); expect(report.h1ReferenceEvidence.rawAvailableReadsVerified).toBe(0);
  expect(report.recordsSealVerified).toBe(true); expect(report.eventSealVerified).toBe(true); expect(report.accepted).toHaveLength(0);
  expect(f.offline.statistics.networkCalls).toBe(0); expect(f.offline.statistics.modelCallbacks).toBe(0);
});

test("an approved bundle still obeys metadata-only and creates no body proof", async () => {
  const f = setup({ bodyAccess: "metadata-only" }); await f.observe(); f.runtime.search("111");
  const result = f.runtime.read(args) as any;
  expect(result.status).toBe("unavailable"); expect(result.reason).toBe("body-export-disabled-metadata-only-mode");
  expect(JSON.stringify(result)).not.toContain(f.f.card.facts.summary.value); expect(existsSync(join(f.store.dir, "evidence", "h1-reviewed"))).toBe(false);
});

test("current primary privacy or source revision suppresses a historical approved card", async () => {
  for (const current of ["private", "changed"] as const) {
    const f = setup({ current }); await f.observe(); const cards = f.runtime.search("111") as any;
    expect(cards.reports.flatMap((card: any) => card.sections).some((section: any) => section.id === "reviewed_report_0")).toBe(false);
    expect(f.runtime.read(args)).toEqual({ status: "current_source_requires_new_review" }); expect(existsSync(join(f.store.dir, "evidence", "h1-reviewed"))).toBe(false);
  }
});

test("original and approved reads consume one shared durable allowance", async () => {
  const f = setup({ current: "same", maxReads: 1 }); await f.observe(); const search = f.runtime.search("111") as any, result = f.runtime.read(args) as any;
  expect(result.status).toBe("available"); expect(budget(f.store).reads).toBe(1);
  expect(f.runtime.read({ reportId: "111", section: "description_0", maxBytes: 2048 })).toEqual({ status: "reference_budget_exhausted" });
  expect(budget(f.store).bytes).toBe(Buffer.byteLength(JSON.stringify(search)) + Buffer.byteLength(JSON.stringify(result))); expect(budget(f.store).bytes).toBeLessThanOrEqual(f.h1.maxContextBytes);
});

test("approved resume keeps its protocol, counters and dedup but requires a current generation observation", async () => {
  const f = setup(); await f.observe(); f.runtime.search("111"); const result = f.runtime.read(args) as any; await receipt(f.store, result); const before = budget(f.store);
  f.broker.close(); brokers.delete(f.broker); f.store.close(); stores.delete(f.store);
  const resumed = new RunStore(f.config, f.store.id); stores.add(resumed); const runtime = new H1Runtime(f.h1, resumed), broker = new HttpBroker(f.config, resumed, { transport: f.offline.targetTransport }); brokers.add(broker);
  expect(runtime.read(args)).toEqual({ status: "observe_target_first" }); expect(budget(resumed)).toEqual(before);
  await broker.request({ target: "offline-api", actor: "owner", path: "/meta", method: "GET" }, "researcher", newId("reviewed_resume"));
  expect((runtime.read(args) as any).status).toBe("already_delivered"); expect(budget(resumed)).toEqual(before); expect(resumed.get("h1_reference_evidence_version")).toBe("2");
  resumed.finish("completed"); expect((verifyRun(resumed.id) as any).h1ReferenceEvidence.reviewedAvailableReadsVerified).toBe(1);
});

test("package changes fail before delivery even when the requested read was already delivered", async () => {
  const f = setup(); await f.observe(); f.runtime.search("111"); f.runtime.read(args);
  writeFileSync(inside(f.pin.manifestPath), readProject(f.pin.manifestPath) + "\n");
  expect(() => f.runtime.read(args)).toThrow(); expect(() => f.runtime.search("synthetic")).toThrow();
});

test("identical views from different approved reports retain their distinct evidence instead of cross-report deduplication", async () => {
  const f = setup({ twoReports: true }); await f.observe(); const cards = f.runtime.search("synthetic", 2) as any;
  expect(cards.reports.map((card: any) => card.id).sort()).toEqual(["111", "222"]);
  const first = f.runtime.read(args) as any, secondArgs = { ...args, reportId: "222" }, second = f.runtime.read(secondArgs) as any;
  expect(first.status).toBe("available"); expect(second.status).toBe("available"); expect(first.viewSha256).toBe(second.viewSha256);
  expect(first.cardSha256).not.toBe(second.cardSha256); expect(first.evidence[0].sourceId).not.toBe(second.evidence[0].sourceId);
  await receipt(f.store, first); await receipt(f.store, second, secondArgs); f.store.finish("completed");
  expect((verifyRun(f.store.id) as any).h1ReferenceEvidence.reviewedAvailableReadsVerified).toBe(2);
});

test("reusing a validated reader cannot substitute a different configured manifest pin", () => {
  const f = setup(), reader = new ReviewedH1Reader({ ...f.pin, bodyAccess: f.h1.bodyAccess });
  expect(boundH1ReferenceFingerprint(f.h1, reader)).toBe(h1ReferenceFingerprint(f.h1));
  expect(() => boundH1ReferenceFingerprint(f.h1)).toThrow("configured manifest pin");
  expect(() => boundH1ReferenceFingerprint({ ...f.h1, reviewedBundle: { ...f.pin, sha256: "f".repeat(64) } }, reader)).toThrow("configured manifest pin");
  const { reviewedBundle: _pin, ...rawOnly } = f.h1;
  expect(() => boundH1ReferenceFingerprint(rawOnly, reader)).toThrow("configured manifest pin");
});
