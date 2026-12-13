import { afterEach, expect, test } from "bun:test";
import { rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { directory, newId, sha256 } from "../src/paths";
import { canonicalStaging } from "../src/h1-staging-schema";
import { H1PrivateMethodEvidenceError, verifyH1PrivateMethodToolEvidence } from "../src/h1-private-method-evidence";
import { H1_REVIEWED_PROOF_MAX_BYTES } from "../src/h1-reviewed-evidence";
import { PrivateH1MethodReader } from "../src/h1-private-method";
import { createReviewedFixture, sealReviewedRecord } from "./helpers/h1-reviewed-fixture";

// Synthetic method data only; no report interpretation, provider, target or shared publication.
const fixtures: ReturnType<typeof createReviewedFixture>[] = [], roots = new Set<string>();
afterEach(() => { for (const f of fixtures.splice(0)) f.cleanup(); for (const root of roots) rmSync(root, { recursive: true, force: true }); roots.clear(); });
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value));
function fixture(twoReports = false) {
  const f = createReviewedFixture(); fixtures.push(f);
  if (twoReports) {
    const card = sealReviewedRecord({ ...copy(f.card), reportId: "222", sourceIds: [f.sources[1].sourceId], evidence: [{ key: "e1", fragmentId: f.fragments[1].fragmentId }] });
    const search = sealReviewedRecord({ ...copy(f.search), reportId: "222", reportCardId: card.cardId, fragmentIds: [f.fragments[1].fragmentId] });
    f.reportCards.push(card); f.searchCards.push(search); Object.assign(f.inventories[1], { processingStatus: "processed", reason: null, reportCardId: card.cardId });
    f.method.sourceReportIds = ["111", "222"]; f.method.supportLevel = "multiple-reports"; f.method.evidence.push({ key: "e2", reportId: "222", fragmentId: f.fragments[1].fragmentId });
  }
  f.persist(); const methodId = f.method.methodId, pin = f.admit([methodId]), reader = new PrivateH1MethodReader({ ...pin, methodIds: [methodId], bodyAccess: "private-reference" });
  const request = { reportId: "111", methodId, maxBytes: 4096 }, snapshot = reader.getProofSnapshot(request), result = snapshot.result;
  expect(result.status).toBe("available");
  const dir = directory(`.state/harness/tests/${newId("private_method_evidence")}`); roots.add(dir);
  const args = { reportId: "111", section: "private_method_" + methodId, maxBytes: 4096 };
  const write = (snap = snapshot, value = snap.result) => {
    const key = join("evidence", "h1-methods", sha256(JSON.stringify(value)) + ".proof.json"), file = join(dir, key), text = JSON.stringify(snap);
    directory(join(dir, "evidence", "h1-methods")); writeFileSync(file, text);
    return { dir, receipt: { tool: "read_hackerone_report", success: true, args, result: value } as Record<string, any>, recorded: new Map([[key, sha256(text)]]), expectedBundleSha256: pin.sha256,
      profile: "skill-rag" as const, bodyAccess: "private-reference" as const, methodIds: [methodId], reportIds: twoReports ? ["111", "222"] : ["111"], key, file };
  };
  return { f, methodId, pin, reader, request, snapshot, result, args, write };
}
function rejected(run: () => unknown): void {
  expect(run).toThrow(H1PrivateMethodEvidenceError);
  try { run(); } catch (error) { expect((error as Error).message).toBe("Portable private HackerOne method evidence does not match its approved method and source bytes"); }
}
function resize(result: Record<string, any>): void { for (let n = 0; n < 8; n++) { const bytes = Buffer.byteLength(JSON.stringify(result)); if (result.bytes === bytes) break; result.bytes = bytes; } }

test("private method bytes verify after original raw, staging, bundle and renderer files disappear", () => {
  const f = fixture(), input = f.write(); f.f.cleanup();
  expect(verifyH1PrivateMethodToolEvidence(input)).toBe(true);
  expect(f.result.methodId).toBe(f.methodId); expect(f.result.semanticVerified).toBe(false); expect(f.result.sourceBasis).toBe("operator-approved-derived-method");
  expect(f.result.methodSha256).toBe(sha256(canonicalStaging(f.f.method))); expect(f.result.bytes).toBe(Buffer.byteLength(JSON.stringify(f.result)));
});

test("copied deterministic skill bytes and both method membership proofs cannot be omitted or altered", () => {
  const f = fixture();
  for (const mutate of [
    (s: any) => delete s.bundle.privateSkills, (s: any) => s.bundle.privateSkills[0].rawBase64 = Buffer.from("FORGED_PRIVATE_SKILL_SENTINEL").toString("base64"),
    (s: any) => s.bundle.privateSkills[0].methodId = "mth_" + "f".repeat(16),
    (s: any) => s.bundle.records.find((e: any) => e.record.recordType === "h1.method_candidate").proof.recordSha256 = "f".repeat(64),
    (s: any) => s.bundle.records.find((e: any) => e.record.recordType === "h1.method_candidate").admissionProof.recordSha256 = "f".repeat(64),
  ]) { const snapshot = copy(f.snapshot); mutate(snapshot); rejected(() => verifyH1PrivateMethodToolEvidence(f.write(snapshot))); }
});

test("whole selected method views, source IDs, omissions, hashes and authority labels are recomputed", () => {
  const f = fixture();
  for (const mutate of [
    (r: any) => r.view.fields[0].value = "FORGED_METHOD_SENTINEL", (r: any) => r.view.unknownFields.push("/invented"),
    (r: any) => r.sourceReports.count++, (r: any) => r.sourceReports.sha256 = "f".repeat(64), (r: any) => r.methodSha256 = "f".repeat(64), (r: any) => r.privateSkillSha256 = "f".repeat(64),
    (r: any) => r.nextCursor = r.cursor, (r: any) => r.semanticVerified = true, (r: any) => r.reviewKind = "authenticated-human-review", (r: any) => r.truncated = !r.truncated,
  ]) { const snapshot = copy(f.snapshot); mutate(snapshot.result); snapshot.result.viewSha256 = sha256(canonicalStaging(snapshot.result.view)); resize(snapshot.result); rejected(() => verifyH1PrivateMethodToolEvidence(f.write(snapshot))); }
});

test("approved method schema data and source/evidence bytes cannot be replaced behind an unchanged proof", () => {
  const f = fixture();
  for (const mutate of [
    (s: any) => { const e = s.bundle.records.find((e: any) => e.record.recordType === "h1.method_candidate"); e.record.invariant = "Changed declared invariant"; sealReviewedRecord(e.record); },
    (s: any) => s.bundle.sources[0].rawBase64 = Buffer.from("Changed source").toString("base64"),
    (s: any) => s.bundle.sourceManifests[0].rawBase64 = Buffer.from("{}").toString("base64"),
    (s: any) => s.bundle.reviewBase64 = Buffer.from("{}").toString("base64"),
    (s: any) => s.bundle.validationBase64 = Buffer.from("{}").toString("base64"),
  ]) { const snapshot = copy(f.snapshot); mutate(snapshot); rejected(() => verifyH1PrivateMethodToolEvidence(f.write(snapshot))); }
});

test("only configured private Skill+RAG methods are admitted and every source report must be in scope", () => {
  const f = fixture(true), input = f.write();
  expect(verifyH1PrivateMethodToolEvidence(input)).toBe(true);
  for (const policy of [{ profile: "baseline" }, { profile: "rag" }, { bodyAccess: "metadata-only" }, { methodIds: [] }, { methodIds: ["mth_" + "f".repeat(16)] }, { methodIds: [f.methodId, f.methodId] }, { reportIds: ["111"] }, { reportIds: ["222"] }, { expectedBundleSha256: "f".repeat(64) }]) {
    rejected(() => verifyH1PrivateMethodToolEvidence({ ...input, ...policy } as any));
  }
  expect(verifyH1PrivateMethodToolEvidence({ ...input, reportIds: "all-local" })).toBe(true);
});

test("method section, report anchor, focus, effective cursor and clamped byte request bind the receipt", () => {
  const f = fixture();
  for (const args of [{ ...f.args, reportId: "222" }, { ...f.args, section: "private_method_mth_" + "f".repeat(16) }, { ...f.args, focus: "impact" }, { ...f.args, cursor: f.result.cursor.replace(/:0$/, ":1") }, { ...f.args, maxBytes: 2048 }, { ...f.args, methodId: f.methodId }]) {
    const input = f.write(); input.receipt.args = args; rejected(() => verifyH1PrivateMethodToolEvidence(input));
  }
  const explicit = f.write(); explicit.receipt.args = { ...f.args, cursor: f.result.cursor }; expect(verifyH1PrivateMethodToolEvidence(explicit)).toBe(true);
  const clamped = f.reader.getProofSnapshot({ ...f.request, maxBytes: 3072 }); expect(verifyH1PrivateMethodToolEvidence(f.write(clamped))).toBe(true);
});

test("private method wire data remains closed, canonical Base64 and strictly file sealed", () => {
  const f = fixture();
  for (const mutate of [(s: any) => s.bundle.privateSkills[0].rawBase64 += "\n", (s: any) => s.bundle.privateSkills[0].extra = true, (s: any) => s.bundle.privateSkills = [], (s: any) => s.extra = true]) {
    const snapshot = copy(f.snapshot); mutate(snapshot); rejected(() => verifyH1PrivateMethodToolEvidence(f.write(snapshot)));
  }
  const missing = f.write(); missing.recorded.clear(); rejected(() => verifyH1PrivateMethodToolEvidence(missing));
  const drift = f.write(); writeFileSync(drift.file, JSON.stringify(f.snapshot) + " "); rejected(() => verifyH1PrivateMethodToolEvidence(drift));
  const linked = f.write(), target = join(linked.dir, "copy.json"); writeFileSync(target, JSON.stringify(f.snapshot)); rmSync(linked.file); symlinkSync(target, linked.file); rejected(() => verifyH1PrivateMethodToolEvidence(linked));
});

test("private method proof byte cap is enforced before reading an oversized file", () => {
  const f = fixture(), input = f.write(); truncateSync(input.file, H1_REVIEWED_PROOF_MAX_BYTES + 1); rejected(() => verifyH1PrivateMethodToolEvidence(input));
});

test("unavailable, failed, duplicate and unrelated tools do not load private method sources", () => {
  for (const receipt of [{ tool: "search_hackerone_reports", success: true, result: { status: "available" } }, { tool: "read_hackerone_report", success: false, result: { status: "available" } },
    ...["unavailable", "already_delivered", "reference_budget_exhausted", "observe_target_first"].map(status => ({ tool: "read_hackerone_report", success: true, result: { status } }))]) {
    expect(verifyH1PrivateMethodToolEvidence({ dir: "/never-open", receipt, recorded: new Map(), expectedBundleSha256: "a".repeat(64), profile: "skill-rag", bodyAccess: "private-reference", methodIds: ["mth_" + "a".repeat(16)], reportIds: ["111"] })).toBe(false);
  }
});
