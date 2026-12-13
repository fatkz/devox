import { afterEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { HttpBroker } from "../src/broker";
import { parseH1Config } from "../src/h1-config";
import { normalizeH1Report } from "../src/h1-format";
import { H1Runtime } from "../src/h1-runtime";
import { H1Store } from "../src/h1-store";
import { createOfflineSystemFixture } from "../src/offline-fixture";
import { directory, isolateProcess, newId, readProject, sha256, STATE, writeExclusive } from "../src/paths";
import { verifyRun } from "../src/report";
import { RunStore } from "../src/store";
import type { RunConfig } from "../src/types";
import { canonical } from "../src/skill-review";
import { writeFileSync } from "node:fs";

// Actual runtime/broker/SDK receipt writer/seals/verifier. All source text and
// target responses are synthetic local fixtures; no sockets/model/source fetch.
const stores = new Set<RunStore>(), brokers = new Set<HttpBroker>(), paths = new Set<string>(), programs = new Set<string>(), prior = new Map<string, string | undefined>();
afterEach(() => {
  for (const broker of brokers) broker.close(); brokers.clear();
  for (const store of stores) store.close(); stores.clear();
  for (const path of paths) rmSync(path, { recursive: true, force: true }); paths.clear();
  for (const [key, value] of prior) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } prior.clear();
  if (programs.size) {
    const db = new Database(join(STATE, "traffic.sqlite"), { create: false, readwrite: true });
    try { for (const program of programs) { db.query("DELETE FROM dispatches WHERE program=?").run(program); db.query("DELETE FROM policies WHERE program=?").run(program); } }
    finally { db.close(); programs.clear(); }
  }
});
const readArgs = { reportId: "111", section: "description_0", maxBytes: 2048 };
const readReceipt = async (store: RunStore, value: unknown, args: unknown = readArgs) => {
  const { writeToolReceipt } = await import("../src/omp"), now = new Date().toISOString();
  return writeToolReceipt(store, { tool: "read_hackerone_report", role: "researcher", toolCallId: newId("synthetic_h1_read"), startedAt: now, finishedAt: now, success: true, error: null, args, result: value });
};
async function setup(protocol = true) {
  isolateProcess();
  const fixture = createOfflineSystemFixture("fixed"); for (const [key, value] of Object.entries(fixture.env)) { if (!prior.has(key)) prior.set(key, process.env[key]); process.env[key] = value; }
  const root = directory(`.state/harness/tests/${newId("h1_portable_protocol")}`); paths.add(root);
  const archive = new H1Store({ directory: join(root, "cache"), bodyAccess: "private-reference" });
  const body = JSON.stringify({ report: { id: "111", public: true, title: "Synthetic original reference", vulnerability_information: Array.from({ length: 400 }, (_, index) => `## Overview ${index}\r\nORIGINAL_SOURCE_ç漢字_${index}\r\n`).join("") } });
  archive.recordFetch({ reportId: "111", raw: body, normalized: normalizeH1Report("111", { body, fetch: { url: "https://hackerone.com/reports/111.json", checkedAt: "2026-10-26T00:00:00.000Z", statusCode: 200, transport: "synthetic-test", knownPublicId: false } }) });
  const h1 = parseH1Config({ directory: archive.directory, reportIds: ["111"], bodyAccess: "private-reference" });
  const config: RunConfig = { ...fixture.config, profile: "rag", cases: [], model: undefined, labReset: undefined, targetState: undefined, hackerone: h1 };
  const store = new RunStore(config); stores.add(store); paths.add(store.dir); programs.add(config.programId);
  store.event("synthetic_h1_portable_protocol_fixture", { noNetworkOrModelUsed: true });
  let result: Record<string, any>, runtime: H1Runtime | undefined;
  if (protocol) {
    runtime = new H1Runtime(h1, store); const broker = new HttpBroker(config, store, { transport: fixture.targetTransport }); brokers.add(broker);
    await broker.request({ target: "offline-api", actor: "owner", path: "/meta", method: "GET" }, "researcher", newId("synthetic_h1_observation"));
    const cards = runtime.search("111", 1) as any; expect(cards.reports).toHaveLength(1);
    result = runtime.read(readArgs) as Record<string, any>;
  } else result = archive.read(readArgs);
  expect(result.status).toBe("available"); expect(result.truncated).toBe(true);
  return { fixture, archive, store, result, body, runtime };
}
function serializeSize(result: Record<string, any>): void {
  for (let count = 0; count < 8; count++) { const bytes = Buffer.byteLength(JSON.stringify(result)); if (result.bytes === bytes) break; result.bytes = bytes; }
}
function forgeDelivery(store: RunStore, original: Record<string, any>, forged: Record<string, any>): void {
  // Rebind the producer's last delivery hash and event chain too, leaving only
  // independent original-source reconstruction able to reject forged content.
  const row = store.db.query("SELECT seq,at,kind,data,previous_hash FROM events ORDER BY seq DESC LIMIT 1").get() as { seq: number; at: string; kind: string; data: string; previous_hash: string };
  expect(row.kind).toBe("h1_reference_delivered");
  const oldHash = sha256(JSON.stringify(original)), newHash = sha256(JSON.stringify(forged)), event = JSON.parse(row.data), state = JSON.parse(store.get("h1_context_budget")!);
  const difference = Buffer.byteLength(JSON.stringify(forged)) - Buffer.byteLength(JSON.stringify(original));
  event.payloadSha256 = newHash; event.bytes += difference; event.cumulativeBytes += difference; state.bytes += difference;
  state.delivered = Object.fromEntries(Object.entries(state.delivered).map(([key, value]) => [key.startsWith("chunk:") ? "chunk:" + forged.excerptSha256 : key, value === oldHash ? newHash : value]));
  store.set("h1_context_budget", JSON.stringify(state));
  const payload = JSON.stringify(event), hash = sha256(JSON.stringify({ at: row.at, kind: row.kind, payload, previousHash: row.previous_hash }));
  store.db.query("UPDATE events SET data=?,hash=? WHERE seq=?").run(payload, hash, row.seq);
}

test("protocol1 independently verifies the model-visible excerpt against preserved original source bytes", async () => {
  const f = await setup(); await readReceipt(f.store, f.result); f.store.finish("completed");
  const report = verifyRun(f.store.id) as Record<string, any>;
  expect(report.h1ReferenceEvidence.protocolVersion).toBe(1); expect(report.h1ReferenceEvidence.availableReadsVerified).toBe(1);
  expect(report.h1ReferenceEvidence.assurance).toBe("verified-portable-source-excerpt-byte-links"); expect(report.eventSealVerified).toBe(true); expect(report.recordsSealVerified).toBe(true);
  expect(report.accepted).toHaveLength(0); expect(f.fixture.statistics.networkCalls).toBe(0); expect(f.fixture.statistics.modelCallbacks).toBe(0);
});

test("self-consistent forged text, ranges or section hashes fail after receipt/event/seal recomputation", async () => {
  for (const mutation of ["text", "range", "hash"] as const) {
    const f = await setup(), forged = structuredClone(f.result);
    if (mutation === "text") { forged.text = "X".repeat(Buffer.byteLength(f.result.text)); forged.excerptSha256 = sha256(forged.text); }
    if (mutation === "range") { forged.startByte++; forged.endByte++; forged.cursor = forged.cursor.replace(/:0$/, ":1"); forged.nextCursor = forged.nextCursor.replace(/:[0-9]+$/, ":" + forged.endByte); }
    if (mutation === "hash") { forged.sectionSha256 = "f".repeat(64); forged.normalizedSectionSha256 = "f".repeat(64); }
    serializeSize(forged); forgeDelivery(f.store, f.result, forged); await readReceipt(f.store, forged); f.store.finish("completed");
    expect(() => verifyRun(f.store.id)).toThrow();
  }
});

test("legacy marker absence remains reportable with weaker assurance and no verified-read claim", async () => {
  const f = await setup(false); await readReceipt(f.store, f.result);
  expect(f.store.get("h1_reference_evidence_version")).toBeNull(); expect((f.store.db.query("SELECT COUNT(*) AS n FROM events WHERE kind='h1_reference_evidence_bound'").get() as { n: number }).n).toBe(0);
  f.store.finish("completed"); const report = verifyRun(f.store.id) as Record<string, any>;
  expect(report.h1ReferenceEvidence.protocolVersion).toBeNull(); expect(report.h1ReferenceEvidence.availableReadsVerified).toBeNull();
  expect(report.h1ReferenceEvidence.assurance).toBe("legacy-context-hash-links-only"); expect(report.eventSealVerified).toBe(true); expect(report.recordsSealVerified).toBe(true);
});

test("removing or changing the protocol marker cannot downgrade a bound run after resealing", async () => {
  for (const version of [null, "2"]) {
    const f = await setup(); await readReceipt(f.store, f.result);
    if (version === null) f.store.db.query("DELETE FROM meta WHERE key='h1_reference_evidence_version'").run(); else f.store.set("h1_reference_evidence_version", version);
    f.store.finish("completed"); expect(() => verifyRun(f.store.id)).toThrow();
  }
});

test("genuine unversioned resume retains old sidecar bytes and weaker assurance while protocol1 requires exact sidecars", async () => {
  const f = await setup(false), source = f.archive.latest("111")!, base = join(f.store.dir, "evidence", "h1-sources", "111." + f.result.sourceSha256), sidecarPath = base + ".provenance.json";
  const oldSidecar = canonical({ reportId: "111", sourceSha256: f.result.sourceSha256, sourceBasis: f.result.sourceBasis, mirror: null,
    archiveCheckedAt: source.checkedAt, rights: source.rights, representation: "untrusted-reference-source-not-target-finding-proof" });
  writeExclusive(base + ".json", f.body); writeExclusive(sidecarPath, oldSidecar); await readReceipt(f.store, f.result); f.store.finish("completed");
  const config = f.store.config, id = f.store.id; f.store.close(); stores.delete(f.store);
  const resumed = async () => {
    const store = new RunStore(config, id); stores.add(store); const runtime = new H1Runtime(config.hackerone!, store);
    const broker = new HttpBroker(config, store, { transport: f.fixture.targetTransport }); brokers.add(broker);
    await broker.request({ target: "offline-api", actor: "owner", path: "/meta", method: "GET" }, "researcher", newId("synthetic_legacy_observation"));
    return { store, runtime, broker };
  };
  const second = await resumed(); second.runtime.search("111", 1); const firstChunk = second.runtime.read(readArgs) as any;
  await readReceipt(second.store, firstChunk); second.store.finish("completed"); second.broker.close(); brokers.delete(second.broker); second.store.close(); stores.delete(second.store);
  const third = await resumed(), nextArgs = { ...readArgs, cursor: firstChunk.nextCursor }, nextChunk = third.runtime.read(nextArgs) as any;
  expect(nextChunk.status).toBe("available"); expect(nextChunk.startByte).toBe(firstChunk.endByte); expect(nextChunk.excerptSha256).not.toBe(firstChunk.excerptSha256);
  expect(third.store.get("h1_reference_evidence_version")).toBeNull();
  expect((third.store.db.query("SELECT COUNT(*) AS n FROM events WHERE kind='h1_reference_evidence_bound'").get() as { n: number }).n).toBe(0);
  expect(readProject(sidecarPath)).toBe(oldSidecar); await readReceipt(third.store, nextChunk, nextArgs); third.store.finish("completed");
  const report = verifyRun(id) as Record<string, any>;
  expect(report.h1ReferenceEvidence.protocolVersion).toBeNull(); expect(report.h1ReferenceEvidence.availableReadsVerified).toBeNull(); expect(report.h1ReferenceEvidence.assurance).toBe("legacy-context-hash-links-only");
  expect(report.recordsSealVerified).toBe(true); expect(readProject(sidecarPath)).toBe(oldSidecar);
  const current = await setup(), currentPath = join(current.store.dir, "evidence", "h1-sources", "111." + current.result.sourceSha256 + ".provenance.json"), value = JSON.parse(readProject(currentPath));
  delete value.publicConfirmed; writeFileSync(currentPath, canonical(value));
  expect(() => current.runtime!.read({ ...readArgs, cursor: current.result.nextCursor })).toThrow("Reference provenance evidence changed");
});
