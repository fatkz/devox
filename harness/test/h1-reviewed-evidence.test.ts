import { afterEach, expect, test } from "bun:test";
import { rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { directory, newId, sha256 } from "../src/paths";
import { canonicalStaging } from "../src/h1-staging-schema";
import { ReviewedH1Reader } from "../src/h1-reviewed-reader";
import { H1_REVIEWED_PROOF_MAX_BYTES, H1ReviewedEvidenceError, verifyH1ReviewedToolEvidence, assertH1PortableSnapshotBounds } from "../src/h1-reviewed-evidence";
import { createReviewedFixture, sealReviewedRecord } from "./helpers/h1-reviewed-fixture";

// Synthetic admitted records only. No archived report analysis, network or model.
const roots = new Set<string>(), fixtures: ReturnType<typeof createReviewedFixture>[] = [];
afterEach(() => { for (const f of fixtures.splice(0)) f.cleanup(); for (const root of roots) rmSync(root, { recursive: true, force: true }); roots.clear(); });
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value));
function fixture() {
  const f = createReviewedFixture(); fixtures.push(f); const pin = f.admit(), reader = new ReviewedH1Reader({ ...pin, bodyAccess: "private-reference" });
  const args = { reportId: "111", section: "reviewed_report_0" as const, maxBytes: 4096 }, snapshot = reader.getProofSnapshot(args), result = snapshot.result;
  expect(result.status).toBe("available");
  const dir = directory(`.state/harness/tests/${newId("reviewed_evidence")}`); roots.add(dir);
  const write = (snap = snapshot, value = snap.result) => {
    const key = join("evidence", "h1-reviewed", sha256(JSON.stringify(value)) + ".proof.json"), file = join(dir, key), text = JSON.stringify(snap);
    directory(join(dir, "evidence", "h1-reviewed")); writeFileSync(file, text);
    return { dir, receipt: { tool: "read_hackerone_report", success: true, args, result: value } as Record<string, any>, recorded: new Map([[key, sha256(text)]]), expectedBundleSha256: pin.sha256, key, file };
  };
  return { f, pin, reader, args, snapshot, result, write };
}
function rejected(run: () => unknown): void {
  expect(run).toThrow(H1ReviewedEvidenceError);
  try { run(); } catch (error) { expect((error as Error).message).toBe("Portable reviewed HackerOne evidence does not match its approved records and source bytes"); }
}
function resize(result: Record<string, any>): void { for (let n = 0; n < 8; n++) { const bytes = Buffer.byteLength(JSON.stringify(result)); if (result.bytes === bytes) break; result.bytes = bytes; } }

test("reviewed available output verifies from sealed copies after original bundle, staging and raw paths are removed", () => {
  const f = fixture(), input = f.write(); f.f.cleanup();
  expect(verifyH1ReviewedToolEvidence(input)).toBe(true);
  expect(f.result.semanticVerified).toBe(false); expect(f.result.reviewKind).toBe("operator-declared-not-identity-attested");
  expect(f.result.view.facts.summary.basis).toBe("direct"); expect(f.result.view.unknownFields.length).toBeGreaterThan(0);
});

test("self-consistent result edits cannot change whole facts, unknown fields, evidence or pagination", () => {
  const f = fixture();
  for (const mutate of [
    (r: any) => r.view.facts.summary.value = "FORGED_FACT_SENTINEL", (r: any) => r.view.unknownFields = [],
    (r: any) => r.evidence[0].excerptSha256 = "f".repeat(64), (r: any) => r.omittedFields = ["summary"],
    (r: any) => r.nextCursor = r.cursor, (r: any) => r.reviewKind = "human-verified", (r: any) => r.semanticVerified = true,
  ]) {
    const snapshot = copy(f.snapshot); mutate(snapshot.result); snapshot.result.viewSha256 = sha256(canonicalStaging(snapshot.result.view)); resize(snapshot.result);
    const input = f.write(snapshot); rejected(() => verifyH1ReviewedToolEvidence(input));
  }
});

test("original and selected admission proofs both remain necessary for portable membership", () => {
  const f = fixture();
  for (const field of ["proof", "admissionProof"]) {
    const snapshot = copy(f.snapshot), entry = snapshot.bundle.records.find((entry: any) => entry.record.recordType === "h1.report_card");
    entry[field].recordSha256 = "f".repeat(64); rejected(() => verifyH1ReviewedToolEvidence(f.write(snapshot)));
  }
  const snapshot = copy(f.snapshot), entry = snapshot.bundle.records.find((entry: any) => entry.record.recordType === "h1.report_card");
  entry.record.facts.summary.value = "FORGED_RECORD_SENTINEL"; sealReviewedRecord(entry.record);
  rejected(() => verifyH1ReviewedToolEvidence(f.write(snapshot)));
});

test("copied original source bytes, manifests and operator declarations are independently bound", () => {
  const f = fixture();
  for (const mutate of [
    (b: any) => b.sources[0].rawBase64 = Buffer.from("Changed raw source").toString("base64"),
    (b: any) => b.sourceManifests[0].rawBase64 = Buffer.from("{}").toString("base64"),
    (b: any) => b.reviewBase64 = Buffer.from("{}").toString("base64"),
    (b: any) => b.validationBase64 = Buffer.from("{}").toString("base64"),
    (b: any) => b.manifestBase64 = Buffer.from("{}").toString("base64"),
  ]) { const snapshot = copy(f.snapshot); mutate(snapshot.bundle); rejected(() => verifyH1ReviewedToolEvidence(f.write(snapshot))); }
  const input = f.write(); input.expectedBundleSha256 = "f".repeat(64); rejected(() => verifyH1ReviewedToolEvidence(input));
});

test("receipt arguments bind report, focus, effective cursor and conservative runtime byte allowance", () => {
  const f = fixture();
  for (const args of [{ ...f.args, reportId: "222" }, { ...f.args, focus: "impact" }, { ...f.args, cursor: f.result.cursor.replace(/:0$/, ":1") }, { ...f.args, maxBytes: 2048 }, { ...f.args, extra: true }]) {
    const input = f.write(); input.receipt.args = args; rejected(() => verifyH1ReviewedToolEvidence(input));
  }
  const clamped = f.reader.getProofSnapshot({ ...f.args, maxBytes: 3072 }), input = f.write(clamped); expect(verifyH1ReviewedToolEvidence(input)).toBe(true);
  const explicit = f.write(); explicit.receipt.args = { ...f.args, cursor: f.result.cursor }; expect(verifyH1ReviewedToolEvidence(explicit)).toBe(true);
});

test("wire snapshots require canonical Base64 and closed snapshot/subset shapes", () => {
  const f = fixture();
  for (const mutate of [
    (s: any) => s.bundle.sources[0].rawBase64 += "\n", (s: any) => s.bundle.sources[0].rawBase64 = "YQ=", (s: any) => s.bundle.sources[0].extra = true,
    (s: any) => s.bundle.extra = true, (s: any) => s.extra = true, (s: any) => s.kind = "h1-reviewed-bundle-subset",
  ]) { const snapshot = copy(f.snapshot); mutate(snapshot); rejected(() => verifyH1ReviewedToolEvidence(f.write(snapshot))); }
});

test("proofs must be manifest-recorded, unchanged regular files within the run", () => {
  const f = fixture(), missing = f.write(); missing.recorded.clear(); rejected(() => verifyH1ReviewedToolEvidence(missing));
  const drift = f.write(); writeFileSync(drift.file, JSON.stringify(f.snapshot) + " "); rejected(() => verifyH1ReviewedToolEvidence(drift));
  const linked = f.write(), target = join(linked.dir, "copied-proof.json"); writeFileSync(target, JSON.stringify(f.snapshot)); rmSync(linked.file); symlinkSync(target, linked.file); rejected(() => verifyH1ReviewedToolEvidence(linked));
});

test("oversized proof files fail before reading or allocating their declared body", () => {
  const f = fixture(), input = f.write(); truncateSync(input.file, H1_REVIEWED_PROOF_MAX_BYTES + 1); rejected(() => verifyH1ReviewedToolEvidence(input));
});

test("nonavailable and unsuccessful receipts skip portable proof loading", () => {
  for (const receipt of [{ tool: "search_hackerone_reports", success: true, result: { status: "available" } }, { tool: "read_hackerone_report", success: false, result: { status: "available" } },
    ...["unavailable", "already_delivered", "reference_budget_exhausted", "observe_target_first"].map(status => ({ tool: "read_hackerone_report", success: true, result: { status } }))]) {
    expect(verifyH1ReviewedToolEvidence({ dir: "/never-open-this-path", receipt, recorded: new Map(), expectedBundleSha256: "a".repeat(64) })).toBe(false);
  }
});

test("pre-delivery snapshot bounds reject executable wrappers and malformed arrays without invoking them", () => {
  let invoked = 0; const getter = {};
  Object.defineProperty(getter, "value", { enumerable: true, get() { invoked++; return "not read"; } });
  expect(() => assertH1PortableSnapshotBounds(getter)).toThrow(H1ReviewedEvidenceError);
  const proxy = new Proxy({}, { ownKeys() { invoked++; return []; } }); expect(() => assertH1PortableSnapshotBounds(proxy)).toThrow(H1ReviewedEvidenceError);
  const array: any = [null]; array.length = 2; array.extra = null; expect(() => assertH1PortableSnapshotBounds(array)).toThrow(H1ReviewedEvidenceError);
  const cycle: any = {}; cycle.self = cycle; expect(() => assertH1PortableSnapshotBounds(cycle)).toThrow(H1ReviewedEvidenceError);
  expect(invoked).toBe(0);
});

test("pre-delivery snapshot depth and serialized-node bounds apply before model delivery", () => {
  let nested: unknown = null; for (let depth = 0; depth < 64; depth++) nested = { value: nested };
  expect(() => assertH1PortableSnapshotBounds(nested)).not.toThrow();
  expect(() => assertH1PortableSnapshotBounds({ value: nested })).toThrow(H1ReviewedEvidenceError);
  // Shared references are not cycles, but JSON serializes each occurrence.
  const block = Array(1000).fill(null), repeated = Array(2000).fill(block);
  expect(() => assertH1PortableSnapshotBounds(repeated)).toThrow(H1ReviewedEvidenceError);
});
