import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { join } from "node:path";
import { rmSync } from "node:fs";
import { HttpBroker } from "../src/broker";
import { parseH1Config } from "../src/h1-config";
import { normalizeH1Report } from "../src/h1-format";
import { H1Runtime, h1ReferenceFingerprint } from "../src/h1-runtime";
import { guardH1ReferenceHoldout } from "../src/h1-holdout";
import { previewReviewedH1 } from "../src/h1-reviewed-preview";
import { H1Store } from "../src/h1-store";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { isolateProcess, newId, sha256, STATE } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";
import type { RunConfig } from "../src/types";
import { createReviewedFixture, sealReviewedRecord } from "./helpers/h1-reviewed-fixture";

const fixtures = new Set<ReturnType<typeof createReviewedFixture>>(), stores = new Set<RunStore>(), brokers = new Set<HttpBroker>(), paths = new Set<string>(), programs = new Set<string>(), prior = new Map<string, string | undefined>();
afterEach(() => {
  for (const broker of brokers) broker.close(); brokers.clear();
  for (const store of stores) store.close(); stores.clear();
  for (const fixture of fixtures) fixture.cleanup(); fixtures.clear();
  for (const path of paths) rmSync(path, { recursive: true, force: true }); paths.clear();
  for (const [key, value] of prior) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } prior.clear();
  if (programs.size) { const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true }); try { for (const id of programs) { db.query("DELETE FROM dispatches WHERE program=?").run(id); db.query("DELETE FROM policies WHERE program=?").run(id); } } finally { db.close(); programs.clear(); } }
});
function setup(options: { profile?: "rag" | "skill-rag"; multi?: boolean; privateSecondary?: boolean; invariant?: string } = {}) {
  isolateProcess(); const f = createReviewedFixture(); fixtures.add(f);
  if (options.multi) {
    const card = sealReviewedRecord({ ...structuredClone(f.card), reportId: "222", sourceIds: [f.sources[1].sourceId], evidence: [{ key: "e1", fragmentId: f.fragments[1].fragmentId }] });
    f.reportCards.push(card); f.searchCards.push(sealReviewedRecord({ ...structuredClone(f.search), reportId: "222", reportCardId: card.cardId, fragmentIds: [f.fragments[1].fragmentId] }));
    f.inventories[1].processingStatus = "processed"; f.inventories[1].reason = null;
    f.method.sourceReportIds = ["111", "222"]; f.method.supportLevel = "multiple-reports";
    f.method.evidence.push({ key: "e2", reportId: "222", fragmentId: f.fragments[1].fragmentId });
  }
  if (options.invariant) f.method.invariant = options.invariant;
  f.persist(); const methodId = f.method.methodId, pin = f.admit([methodId]), offline = createOfflineSystemFixture("fixed");
  for (const [key, value] of Object.entries(offline.env)) { if (!prior.has(key)) prior.set(key, process.env[key]); process.env[key] = value; }
  const archive = new H1Store({ directory: join(f.root, "cache"), bodyAccess: "private-reference" });
  if (options.privateSecondary) {
    const body = JSON.stringify({ id: "222", public: false, title: "Current private observation", vulnerability_information: "WITHHELD_SECONDARY_BODY" });
    archive.recordFetch({ reportId: "222", raw: body, normalized: normalizeH1Report("222", { body, fetch: { url: "https://hackerone.com/reports/222.json", checkedAt: new Date().toISOString(), statusCode: 200, transport: "synthetic-test" } }) });
  }
  const h1 = parseH1Config({ directory: archive.directory, reviewedBundle: pin, methodIds: [methodId], bodyAccess: "private-reference", reportIds: options.multi ? ["111", "222"] : ["111"] });
  const config: RunConfig = { ...offline.config, profile: options.profile ?? "skill-rag", cases: [], model: undefined, labReset: undefined, targetState: undefined, hackerone: h1 };
  const store = new RunStore(config); stores.add(store); paths.add(store.dir); programs.add(config.programId);
  const runtime = new H1Runtime(h1, store), broker = new HttpBroker(config, store, { transport: offline.targetTransport }); brokers.add(broker);
  const observe = () => broker.request({ target: "offline-api", actor: "owner", path: "/meta", method: "GET" }, "researcher", newId("private_method_observe"));
  return { f, methodId, pin, offline, archive, h1, config, store, runtime, broker, observe, args: { reportId: "111", section: "private_method_" + methodId, maxBytes: 3072 } };
}
const state = (store: RunStore): any => JSON.parse(store.get("h1_context_budget")!);
async function receipt(store: RunStore, args: unknown, result: unknown): Promise<void> {
  const { writeToolReceipt } = await import("../src/omp"), now = new Date().toISOString();
  writeToolReceipt(store, { tool: "read_hackerone_report", role: "researcher", toolCallId: newId("private_read"), startedAt: now, finishedAt: now, success: true, error: null, args, result });
}

test("method-only relevance is discovered after target observation and method/card views share one durable allowance", async () => {
  const f = setup(); expect(f.runtime.search("candidate")).toEqual({ status: "observe_target_first" }); expect(f.runtime.read(f.args)).toEqual({ status: "search_and_select_report_first" });
  await f.observe(); const search = f.runtime.search("candidate") as any;
  expect(search.reports[0].sections.some((section: any) => section.id === f.args.section)).toBe(true); expect(search.reports[0].sections.some((section: any) => section.id === "reviewed_report_0")).toBe(true);
  const method = f.runtime.read(f.args) as any, cardArgs = { reportId: "111", section: "reviewed_report_0", maxBytes: 2048 }, card = f.runtime.read(cardArgs) as any;
  expect(method.status).toBe("available"); expect(method.kind).toBe("h1-private-method"); expect(card.status).toBe("available"); expect(method.semanticVerified).toBe(false);
  expect(state(f.store).reads).toBe(2); expect(state(f.store).bytes).toBe([search, method, card].reduce((sum, value) => sum + Buffer.byteLength(JSON.stringify(value)), 0)); expect(state(f.store).bytes).toBeLessThanOrEqual(f.h1.maxContextBytes);
  expect(f.runtime.read({ ...f.args, focus: "conditions" })).toEqual({ status: "reference_budget_exhausted" });
  await receipt(f.store, f.args, method); await receipt(f.store, cardArgs, card); f.store.finish("completed");
  const report = verifyRun(f.store.id) as any; expect(report.h1ReferenceEvidence.methodAvailableReadsVerified).toBe(1); expect(report.h1ReferenceEvidence.reviewedAvailableReadsVerified).toBe(1); expect(report.h1ReferenceEvidence.availableReadsVerified).toBe(2); expect(report.accepted).toHaveLength(0);
});

test("RAG cannot expose a configured private procedure and ANY unavailable source withholds a multi-report method", async () => {
  const rag = setup({ profile: "rag" }); await rag.observe(); const cards = rag.runtime.search("111") as any;
  expect(cards.reports.flatMap((card: any) => card.sections).some((section: any) => section.id.startsWith("private_method_"))).toBe(false);
  expect(rag.runtime.read(rag.args)).toEqual({ status: "private_method_requires_skill_rag" });
  const multi = setup({ multi: true, privateSecondary: true }); await multi.observe(); const search = multi.runtime.search("111") as any;
  expect(search.reports.flatMap((card: any) => card.sections).some((section: any) => section.id.startsWith("private_method_"))).toBe(false);
  expect((multi.runtime.read(multi.args) as any).status).toBe("search_and_select_method_first"); expect(state(multi.store).reads).toBe(0);
});

test("method selection, counters and exact view dedup survive resume but old target observations do not", async () => {
  const f = setup(); await f.observe(); f.runtime.search("111"); const result = f.runtime.read(f.args) as any; await receipt(f.store, f.args, result); const before = state(f.store);
  f.broker.close(); brokers.delete(f.broker); f.store.close(); stores.delete(f.store);
  const resumed = new RunStore(f.config, f.store.id); stores.add(resumed); const runtime = new H1Runtime(f.h1, resumed), broker = new HttpBroker(f.config, resumed, { transport: f.offline.targetTransport }); brokers.add(broker);
  expect(runtime.read(f.args)).toEqual({ status: "observe_target_first" }); expect(state(resumed)).toEqual(before);
  await broker.request({ target: "offline-api", actor: "owner", path: "/meta", method: "GET" }, "researcher", newId("private_resume"));
  expect((runtime.read(f.args) as any).status).toBe("already_delivered"); expect(state(resumed)).toEqual(before);
  resumed.finish("completed"); expect((verifyRun(resumed.id) as any).h1ReferenceEvidence.methodAvailableReadsVerified).toBe(1);
});

test("credential-free method preview preserves profile, selection, current-source and baseline rules", () => {
  const f = setup(), result = previewReviewedH1({ config: f.config, methodId: f.methodId, focus: "reproduction", maxBytes: 3072 });
  expect(result.result.status).toBe("available"); expect(result.mode).toBe("method"); expect(result.modelCalls).toBe(0); expect(result.targetRequests).toBe(0); expect(result.runCreated).toBe(false); expect(result.previewBytes).toBe(Buffer.byteLength(JSON.stringify(result)));
  expect(previewReviewedH1({ config: { ...f.config, profile: "rag" }, methodId: f.methodId }).result.reason).toBe("private_method_requires_skill_rag");
  expect(() => previewReviewedH1({ config: f.config, methodId: "mth_" + "f".repeat(16) })).toThrow("selection");
  expect(previewReviewedH1({ config: { ...f.config, profile: "baseline", hackerone: undefined }, methodId: f.methodId }).status).toBe("baseline-no-retrieval");
  expect(() => previewReviewedH1({ config: f.config, query: "111", methodId: f.methodId })).toThrow("exactly one");
});

test("exact selected method fields participate in holdout; unselected admitted methods remain inaccessible", () => {
  const label = '{"evaluation_only":"PRIVATE_METHOD_HOLDOUT_SENTINEL"}', f = setup({ invariant: label });
  const check = () => guardH1ReferenceHoldout({ config: f.h1, expectedFingerprint: h1ReferenceFingerprint(f.h1), manifestPath: join(f.f.root, "evaluation-only.json"), digests: [sha256(label), sha256("unused1"), sha256("unused2")] });
  expect(() => check()).toThrow("holdout violated");
  const { methodIds: _methods, ...cardsOnly } = f.h1;
  expect(guardH1ReferenceHoldout({ config: cardsOnly, expectedFingerprint: h1ReferenceFingerprint(cardsOnly), manifestPath: join(f.f.root, "evaluation-only.json"), digests: [sha256(label), sha256("unused1"), sha256("unused2")] }).exactMatches).toBe(0);
});
