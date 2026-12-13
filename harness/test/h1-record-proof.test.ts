import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { buildRecordProofs, createRecordProofVerifier, verifyRecordProof, type RecordProof } from "../src/h1-record-proof";
import { canonicalStaging, parseStagingRecord, STAGING_FACT_FIELDS, type H1ReportInventoryRecord, type StagingRecord } from "../src/h1-staging-schema";

// Synthetic records only. These tests do not open report archives or interpret reports.
const hash = (value: string) => createHash("sha256").update(value, "utf8").digest("hex");
const canHash = (value: unknown) => hash(canonicalStaging(value));
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value));
function inventory(id = "111", reason: string | null = null): H1ReportInventoryRecord {
  return { schemaVersion: 1, recordType: "h1.report_inventory", reportId: id, sourceIds: [], selectedSourceIds: [], contentAvailability: "unconfirmed", processingStatus: "pending", reason, inputDigest: "a".repeat(64), reportCardId: null };
}
function recordId(record: StagingRecord): string {
  return record.recordType === "h1.source" ? record.sourceId : record.recordType === "h1.fragment" ? record.fragmentId : record.recordType === "h1.method_candidate" ? record.methodId : record.recordType === "h1.report_inventory" ? record.reportId : record.cardId;
}
function source(): Extract<StagingRecord, { recordType: "h1.source" }> {
  const value: any = { schemaVersion: 1, recordType: "h1.source", sourceId: "", reportId: "111", canonicalUrl: "https://hackerone.com/reports/111", sourceFormat: "h1_json", sourceSha256: "a".repeat(64), sourceBytes: 123,
    locator: { batchPath: "research/fixture/batches/00000.jsonl", recordIndex: 0, repository: "example/public-mirror", commit: "b".repeat(40), treeSha: "c".repeat(40), path: "reports/111.json", gitBlobSha1: "d".repeat(40), manifestPath: "research/fixture/tree-manifest.json", manifestSha256: "e".repeat(64) },
    contentAvailability: "description_present", sourcePublicFlag: true, currentUpstreamStatus: "not_revalidated", sourceMetadata: { title: "Synthetic source", program: null, disclosedAt: null, severity: null, weaknessLabel: null, cweIds: [] }, rights: { license: "not-established", redistributionAllowed: false, sharedCorpusEligible: false }, trust: "untrusted-reference-data" };
  value.sourceId = "src_" + hash([value.locator.repository, value.locator.commit, value.locator.path, value.sourceSha256].join("\n"));
  return parseStagingRecord(value) as ReturnType<typeof source>;
}
function allTypes(): StagingRecord[] {
  const src = source(), text = "Synthetic evidence\r\n", excerptSha256 = hash(text);
  const fragment: any = { schemaVersion: 1, recordType: "h1.fragment", fragmentId: "", reportId: "111", sourceId: src.sourceId, sourceSha256: src.sourceSha256, sectionKey: "description", sectionKind: "description", sectionPointer: "/vulnerability_information", coordinateSpace: "json-string-utf8", sectionSha256: excerptSha256, startByte: 0, endByte: Buffer.byteLength(text), lineStart: null, lineEnd: null, text, excerptSha256, excerptBytes: Buffer.byteLength(text), inDefaultContext: true };
  fragment.fragmentId = "frg_" + canHash([fragment.sourceId, fragment.sectionPointer, 0, fragment.endByte, excerptSha256]);
  const reportPayload: any = { schemaVersion: 1, recordType: "h1.report_card", reportId: "111", sourceIds: [src.sourceId], contentAvailability: "description_present", analysisStatus: "insufficient", evidence: [], facts: Object.fromEntries(STAGING_FACT_FIELDS.map(field => [field, { value: null, basis: "not-stated", evidenceKeys: [], note: null }])), limitations: ["Synthetic control only."], openQuestions: [], relatedReportIds: [], review: { status: "unreviewed", verifiedByHuman: false }, admission: "staging_only" };
  const reportDigest = canHash(reportPayload), report = { ...reportPayload, contentSha256: reportDigest, cardId: "rpt_111_" + reportDigest.slice(0, 16) };
  const searchPayload: any = { schemaVersion: 1, recordType: "h1.search_card", reportId: "111", title: null, contentAvailability: "description_present", headline: null, keywords: [], preconditions: [], reportCardId: report.cardId, fragmentIds: [fragment.fragmentId], reviewStatus: "unreviewed", admission: "staging_only" };
  const search = { ...searchPayload, cardId: "sch_111_" + canHash(searchPayload).slice(0, 16) };
  const methodPayload: any = { schemaVersion: 1, recordType: "h1.method_candidate", title: "Synthetic candidate", sourceReportIds: ["111"], supportLevel: "single-report", evidence: [], applicability: { features: [], preconditions: [], requiredActors: [], unsupportedConditions: [] }, invariant: "Synthetic boundary", sourceMechanism: { value: null, basis: "not-stated", evidenceKeys: [], note: null }, controlledChecks: [], falsePositiveConditions: [], stopConditions: [], capabilityNeeds: [], limitations: [], review: { status: "unreviewed", verifiedByHuman: false }, admission: "staging_only", sharedPublicationAllowed: false };
  const method = { ...methodPayload, methodId: "mth_" + canHash(methodPayload).slice(0, 16) };
  return [src, inventory(), fragment, report, search, method].map(parseStagingRecord);
}
function checkAll(records: StagingRecord[]): void {
  const tree = buildRecordProofs(records);
  for (const record of records) {
    const id = recordId(record), proof = tree.proofFor(record.recordType, id);
    expect(proof.recordSha256).toBe(canHash(record));
    expect(tree.recordHashFor(record.recordType, id)).toBe(proof.recordSha256);
    expect(() => verifyRecordProof(record, proof, tree.root, tree.count)).not.toThrow();
  }
}

test("empty trees have a domain-separated root and no membership lookup", () => {
  const tree = buildRecordProofs([]);
  expect(tree.count).toBe(0); expect(tree.root).toBe(canHash(["empty"])); expect(Object.isFrozen(tree)).toBe(true);
  expect(() => tree.proofFor("h1.report_inventory", "111")).toThrow("unknown record identity");
  expect(() => tree.recordHashFor("h1.report_inventory", "111")).toThrow("unknown record identity");
  expect(() => verifyRecordProof(inventory(), { recordType: "h1.report_inventory", id: "111", recordSha256: canHash(inventory()), index: 0, siblings: [] }, tree.root, 0)).toThrow("positive record count");
});

test("single-record proofs contain no siblings and use the leaf domain", () => {
  const record = inventory(), tree = buildRecordProofs([record]), proof = tree.proofFor(record.recordType, record.reportId);
  expect(tree.root).toBe(canHash(["leaf", record.recordType, record.reportId, canHash(record)]));
  expect(proof.index).toBe(0); expect(proof.siblings).toEqual([]); checkAll([record]);
});

test("even trees sort ASCII identities and match independently assembled parent hashes", () => {
  const records = [inventory("2"), inventory("11"), inventory("1"), inventory("10")], tree = buildRecordProofs(records);
  const leaves = ["1", "10", "11", "2"].map(id => canHash(["leaf", "h1.report_inventory", id, canHash(inventory(id))]));
  expect(tree.root).toBe(canHash(["node", canHash(["node", leaves[0], leaves[1]]), canHash(["node", leaves[2], leaves[3]])]));
  expect(["1", "10", "11", "2"].map(id => tree.proofFor("h1.report_inventory", id).index)).toEqual([0, 1, 2, 3]);
  expect(buildRecordProofs([...records].reverse()).root).toBe(tree.root); checkAll(records);
});

test("odd trees duplicate the last node at each applicable level", () => {
  for (const count of [3, 5, 7, 9]) {
    const records = Array.from({ length: count }, (_, index) => inventory(String(index + 1))), tree = buildRecordProofs(records), last = records.at(-1)!, proof = tree.proofFor(last.recordType, last.reportId);
    expect(proof.siblings[0]).toEqual({ side: "right", sha256: canHash(["leaf", last.recordType, last.reportId, canHash(last)]) });
    checkAll(records);
  }
});

test("all six schema variants use their exact staging identities", () => {
  const records = allTypes(), tree = buildRecordProofs(records);
  expect(tree.count).toBe(6); checkAll(records);
  expect(() => tree.proofFor("h1.report_card", "111")).toThrow("unknown record identity");
  expect(() => tree.proofFor("h1.unknown" as any, "111")).toThrow("unknown record identity");
  expect(() => tree.recordHashFor("h1.report_inventory", "constructor")).toThrow("unknown record identity");
});

test("identical and differing duplicate identities are both rejected, including source canonical collisions", () => {
  const record = inventory(), src = source();
  expect(() => buildRecordProofs([record, copy(record)])).toThrow("duplicate record identity");
  expect(() => buildRecordProofs([record, inventory("111", "Different valid payload")])).toThrow("duplicate record identity");
  expect(() => buildRecordProofs([src, { ...src, sourceBytes: src.sourceBytes + 1 }])).toThrow("duplicate record identity");
});

test("record parsing precedes admission and proof verification", () => {
  const record = inventory(), tree = buildRecordProofs([record]), proof = tree.proofFor(record.recordType, record.reportId);
  for (const value of [{ ...record, extra: true }, { ...record, recordType: "h1.unknown" }, { ...record, reportId: "0" }]) {
    expect(() => buildRecordProofs([value as any])).toThrow("staging record");
    expect(() => verifyRecordProof(value as any, proof, tree.root, 1)).toThrow("staging record");
  }
  const src = source(); src.sourceId = "src_" + "f".repeat(64);
  expect(() => buildRecordProofs([src])).toThrow("source identity");
});

test("canonical record hashes preserve Unicode and CRLF while ignoring object insertion order", () => {
  const record = inventory("111", "ç漢字\r\né"), reordered = Object.fromEntries(Object.entries(record).reverse()) as unknown as StagingRecord;
  expect(buildRecordProofs([record]).root).toBe(buildRecordProofs([reordered]).root);
  expect(buildRecordProofs([record]).root).not.toBe(buildRecordProofs([inventory("111", "ç漢字\né")]).root);
  expect(buildRecordProofs([inventory("111", "é")]).root).not.toBe(buildRecordProofs([inventory("111", "e\u0301")]).root);
});

test("payload, identity, index, root, hash and sibling tampering fails closed", () => {
  const records = [inventory("1"), inventory("2"), inventory("3"), inventory("4")], tree = buildRecordProofs(records), record = records[0], proof = tree.proofFor(record.recordType, record.reportId);
  expect(() => verifyRecordProof({ ...record, reason: "Changed" }, proof, tree.root, tree.count)).toThrow("canonical hash");
  for (const mutate of [
    (p: RecordProof) => p.id = "2", (p: RecordProof) => p.recordType = "h1.source", (p: RecordProof) => p.recordSha256 = "f".repeat(64),
    (p: RecordProof) => p.index = 1, (p: RecordProof) => p.siblings[0].sha256 = "f".repeat(64), (p: RecordProof) => p.siblings[0].side = "left",
  ]) { const altered = copy(proof); mutate(altered); expect(() => verifyRecordProof(record, altered, tree.root, tree.count)).toThrow("Invalid H1 record proof"); }
  expect(() => verifyRecordProof(record, proof, "f".repeat(64), tree.count)).toThrow("membership root");
});

test("positive count, index and exact proof-height bounds are enforced", () => {
  const record = inventory(), tree = buildRecordProofs([record]), proof = tree.proofFor(record.recordType, record.reportId);
  for (const count of [0, -1, 1.5, 200001, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1, "1"]) expect(() => verifyRecordProof(record, proof, tree.root, count as number)).toThrow("record count");
  for (const index of [-1, 1, 0.5, Infinity, NaN, "0"]) expect(() => verifyRecordProof(record, { ...proof, index: index as number }, tree.root, 1)).toThrow("proof index");
  for (const root of ["", "A".repeat(64), "f".repeat(63), null]) expect(() => verifyRecordProof(record, proof, root as string, 1)).toThrow("root");
  expect(() => verifyRecordProof(record, { ...proof, siblings: [{ side: "right", sha256: tree.root }] }, tree.root, 1)).toThrow("proof height");
  expect(() => verifyRecordProof(record, proof, tree.root, 2)).toThrow("proof height");
});

test("forged duplicate-last siblings fail even when their fabricated root would otherwise match", () => {
  const record = inventory("3"), records = [inventory("1"), inventory("2"), record], tree = buildRecordProofs(records), proof = tree.proofFor(record.recordType, record.reportId), forged = copy(proof);
  forged.siblings[0].sha256 = "f".repeat(64);
  const leaf = canHash(["leaf", record.recordType, record.reportId, canHash(record)]), fabricatedParent = canHash(["node", leaf, forged.siblings[0].sha256]), fabricatedRoot = canHash(["node", forged.siblings[1].sha256, fabricatedParent]);
  expect(() => verifyRecordProof(record, forged, fabricatedRoot, 3)).toThrow("duplicate-last");
  const missing = copy(proof); missing.siblings.pop(); expect(() => verifyRecordProof(record, missing, tree.root, 3)).toThrow("proof height");
  const extra = copy(proof); extra.siblings.push(copy(extra.siblings[0])); expect(() => verifyRecordProof(record, extra, tree.root, 3)).toThrow("proof height");
});

test("proof objects are closed data, with no sparse, hidden or executable properties", () => {
  const record = inventory(), tree = buildRecordProofs([record]), proof = tree.proofFor(record.recordType, record.reportId);
  expect(() => verifyRecordProof(record, { ...proof, surprise: true } as any, tree.root, 1)).toThrow("proof field");
  const missing: any = copy(proof); delete missing.index; expect(() => verifyRecordProof(record, missing, tree.root, 1)).toThrow("proof field");
  let invoked = 0;
  const accessor = copy(proof); Object.defineProperty(accessor, "index", { enumerable: true, get() { invoked++; return 0; } });
  expect(() => verifyRecordProof(record, accessor, tree.root, 1)).toThrow("accessor");
  const proxy = new Proxy(proof, { ownKeys() { invoked++; return []; }, get() { invoked++; return undefined; } });
  expect(() => verifyRecordProof(record, proxy, tree.root, 1)).toThrow("plain data object");
  const siblings: any = []; Object.defineProperty(siblings, "hidden", { value: "x" });
  expect(() => verifyRecordProof(record, { ...proof, siblings }, tree.root, 1)).toThrow("extended");
  expect(() => verifyRecordProof(record, { ...proof, siblings: new Array(1) }, tree.root, 1)).toThrow("sparse");
  expect(invoked).toBe(0);
});

test("outer record arrays and nested record data reject accessors and proxies without invoking them", () => {
  let invoked = 0; const record = inventory(), records: any[] = [record];
  Object.defineProperty(records, "0", { enumerable: true, get() { invoked++; return record; } });
  expect(() => buildRecordProofs(records)).toThrow("accessor");
  expect(() => buildRecordProofs(new Array(1))).toThrow("sparse");
  expect(() => buildRecordProofs(new Array(200001))).toThrow("oversized");
  const extended: any = [record]; extended.extra = true; expect(() => buildRecordProofs(extended)).toThrow("extended");
  const nested = source(); Object.defineProperty(nested.sourceMetadata, "title", { enumerable: true, get() { invoked++; return "not executed"; } });
  expect(() => buildRecordProofs([nested])).toThrow("accessor");
  const proxied = source(); proxied.sourceMetadata = new Proxy(proxied.sourceMetadata, { ownKeys() { invoked++; return []; } });
  expect(() => buildRecordProofs([proxied])).toThrow("proxy");
  const wrapped = new Proxy([record], { ownKeys() { invoked++; return []; } }); expect(() => buildRecordProofs(wrapped)).toThrow("array");
  expect(invoked).toBe(0);
});

test("lazy proofs retain a snapshot and do not share caller-mutable proof arrays", () => {
  const records = [inventory("1"), inventory("2"), inventory("3")], tree = buildRecordProofs(records), before = tree.root, original = copy(records[0]);
  records[0].reason = "Later mutation"; records.reverse();
  const first = tree.proofFor(original.recordType, original.reportId); first.siblings[0].sha256 = "f".repeat(64); first.id = "999";
  const second = tree.proofFor(original.recordType, original.reportId);
  expect(tree.root).toBe(before); expect(second.id).toBe("1"); expect(second.siblings[0].sha256).not.toBe("f".repeat(64));
  expect(() => verifyRecordProof(original, second, tree.root, tree.count)).not.toThrow();
  expect(Object.keys(tree).sort()).toEqual(["count", "proofFor", "recordHashFor", "root"]);
});

test("collection size exceeds the per-record CAN array limit without canonicalizing the collection", () => {
  const records = Array.from({ length: 513 }, (_, index) => inventory(String(index + 1))), tree = buildRecordProofs(records);
  expect(tree.count).toBe(513);
  for (const index of [0, 255, 512]) {
    const record = records[index], proof = tree.proofFor(record.recordType, record.reportId);
    expect(proof.siblings.length).toBe(10); expect(() => verifyRecordProof(record, proof, tree.root, 513)).not.toThrow();
  }
});

test("the maximum declared tree width uses exactly eighteen bounded sibling layers", () => {
  const record = inventory(), digest = canHash(record), proof: RecordProof = { recordType: record.recordType, id: record.reportId, recordSha256: digest, index: 0, siblings: Array.from({ length: 18 }, () => ({ side: "right", sha256: "f".repeat(64) })) };
  let root = canHash(["leaf", record.recordType, record.reportId, digest]); for (const sibling of proof.siblings) root = canHash(["node", root, sibling.sha256]);
  expect(() => verifyRecordProof(record, proof, root, 200000)).not.toThrow();
  proof.siblings.push({ side: "right", sha256: "f".repeat(64) }); expect(() => verifyRecordProof(record, proof, root, 200000)).toThrow("oversized");
});

test("one owned record remains bound to both roots after caller mutation", () => {
  const record = inventory("1");
  const original = buildRecordProofs([record, inventory("2"), inventory("3")]);
  const admitted = buildRecordProofs([record, inventory("3")]);
  const verifier = createRecordProofVerifier(), subject = verifier.parse(record);
  subject.verify(original.proofFor(record.recordType, record.reportId), original.root, original.count);
  subject.verify(admitted.proofFor(record.recordType, record.reportId), admitted.root, admitted.count);
  if (subject.record.recordType !== "h1.report_inventory") throw new Error("Unexpected record kind");
  expect(subject.record.reason).toBeNull();
  record.reason = "caller mutation";
  record.sourceIds.push("src_" + "e".repeat(64));
  expect(subject.record.reason).toBeNull();
  expect(subject.record.sourceIds).toEqual([]);
  expect(() => { subject.record.reason = "change the committed record"; }).toThrow();
  expect(() => verifier.parse(record).verify(original.proofFor(record.recordType, record.reportId), original.root, original.count)).toThrow("canonical hash");
  const changed = copy(original.proofFor(record.recordType, record.reportId));
  changed.siblings[0].side = "left";
  expect(() => subject.verify(changed, original.root, original.count)).toThrow("sibling direction");
  expect(() => subject.verify(original.proofFor(record.recordType, record.reportId), "f".repeat(64), original.count)).toThrow("membership root");
  expect(() => subject.verify(original.proofFor(record.recordType, record.reportId), original.root, 0)).toThrow("record count");
});

test("warm parent hashes retain ordered operands across independently bound trees", () => {
  const record = inventory("1"), recordHash = canHash(record);
  const ownLeaf = canHash(["leaf", record.recordType, record.reportId, recordHash]), sibling = "f".repeat(64);
  const leftRoot = canHash(["node", ownLeaf, sibling]), rightRoot = canHash(["node", sibling, ownLeaf]);
  const subject = createRecordProofVerifier().parse(record);
  const left: RecordProof = { recordType: record.recordType, id: record.reportId, recordSha256: recordHash, index: 0, siblings: [{ side: "right", sha256: sibling }] };
  const right: RecordProof = { recordType: record.recordType, id: record.reportId, recordSha256: recordHash, index: 1, siblings: [{ side: "left", sha256: sibling }] };
  subject.verify(left, leftRoot, 2); subject.verify(right, rightRoot, 2);
  expect(() => subject.verify(left, rightRoot, 2)).toThrow("membership root");
  expect(() => subject.verify(right, leftRoot, 2)).toThrow("membership root");
});
