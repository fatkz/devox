import { afterEach, expect, test } from "bun:test";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { admitReviewedH1Bundle, loadReviewedH1Bundle, verifyReviewedH1Subset } from "../src/h1-reviewed-bundle";
import { PrivateH1MethodReader } from "../src/h1-private-method";
import { recordH1StagingReview } from "../src/h1-staging";
import { inside, sha256, writeJson } from "../src/paths";
import { createConvertedFixture } from "./helpers/h1-converted-fixture";

const cleanups: Array<() => void> = [];
afterEach(() => { for (const cleanup of cleanups) cleanup(); cleanups.length = 0; });
function fixture(options: Parameters<typeof createConvertedFixture>[0] = {}) {
  const f = createConvertedFixture(options); cleanups.push(f.cleanup); return f;
}

test("marker-only unconfirmed Markdown fails staging and cannot become a readable private method", () => {
  const f = fixture(), validation = f.check();
  expect(validation.status).toBe("invalid"); expect(validation.provenanceValid).toBe(false);
  expect(validation.issues.map(issue => issue.code)).toContain("fragment_proof");
  expect(() => recordH1StagingReview({ validationPath: validation.artifact, reviewer: "synthetic", decision: "approve", note: "Synthetic rejection control." })).toThrow("cannot be approved");
  expect(() => f.admit([f.method.methodId])).toThrow("fragment_proof");
});

test("old claimed approval cannot admit a marker-only source after fresh content validation", () => {
  const f = fixture(), validation = f.check();
  // Simulate the old validator's positive result, with all byte/root bindings intact.
  const claimed = { ...validation, status: "valid", schemaValid: true, provenanceValid: true, referencesValid: true, issues: [], omittedIssues: 0 };
  writeJson(validation.artifact, claimed);
  const validationSha256 = sha256(readFileSync(inside(validation.artifact))); writeFileSync(inside(validation.artifact + ".sha256"), validationSha256 + "\n");
  const reviewPath = join(f.root, "prior-review.json");
  writeJson(reviewPath, { schemaVersion: 1, kind: "h1-staging-review-receipt", decision: "approve", reviewKind: "operator-declared-not-identity-attested",
    semanticCorrectnessIndependentlyVerified: false, activated: false, sharedPublicationAllowed: false, sourceWrites: 0, modelCalls: 0,
    reviewer: "synthetic-prior-validator", note: "Synthetic old-validation fixture, not actual operator approval.", checkedAt: new Date().toISOString(),
    validationSha256, stagingDigest: validation.stagingDigest, rawSnapshotDigest: validation.rawSnapshotDigest,
    recordProofVersion: validation.recordProofVersion, recordMerkleRoot: validation.recordMerkleRoot, recordCount: validation.recordCount });
  writeFileSync(reviewPath + ".sha256", sha256(readFileSync(reviewPath)) + "\n");
  expect(() => admitReviewedH1Bundle({ validationPath: validation.artifact, reviewPath, methodIds: [f.method.methodId] })).toThrow("approved-inputs-changed");
});

test("summary-bearing source still rejects a technical claim citing its missing details", () => {
  const f = fixture({ summary: "Synthetic actual summary.", availability: "summary_only" }), validation = f.check();
  expect(validation.status).toBe("invalid"); expect(validation.issues.map(issue => issue.code)).toContain("fragment_proof");
  expect(() => f.admit([f.method.methodId])).toThrow("fragment_proof");
});

test("missing-content marker remains readable as metadata without enabling methods", () => {
  const f = fixture({ availability: "metadata_only", sectionKind: "metadata" }); f.omitMethod();
  f.card.facts.rootCause = { value: null, basis: "not-stated", evidenceKeys: [], note: null };
  f.card.facts.summary.value = "Source explicitly states that vulnerability information is unavailable."; f.persist();
  const validation = f.check(); expect(validation.status).toBe("valid"); expect(validation.provenanceValid).toBe(true);
  expect(f.fragments[0].text).toContain("*No vulnerability information available.*");
  expect(() => f.admit()).toThrow("empty-eligible-reference-subset");
});

test.each(["description_present", "unconfirmed"] as const)("real converted prose stays admissible with %s availability", availability => {
  const f = fixture({ details: "Synthetic real source prose.", availability });
  const pin = f.admit([f.method.methodId]), bundle = loadReviewedH1Bundle(pin), subset = bundle.exportSubset([f.method.methodId]);
  const portable = verifyReviewedH1Subset(subset, pin.sha256);
  expect(portable.rawSource(f.sources[0].sourceId)).toEqual(f.raws.get(f.sources[0].sourceId)!);
  expect(portable.methods.get(f.method.methodId)).toEqual(f.method);
  const reader = new PrivateH1MethodReader({ ...pin, methodIds: [f.method.methodId], bodyAccess: "private-reference" });
  expect(reader.read({ reportId: "111", methodId: f.method.methodId, maxBytes: 4096 }).status).toBe("available");
});

test("a valid converted summary is admissible without upgrading its absent details", () => {
  const f = fixture({ summary: "Synthetic actual summary.", availability: "summary_only", sectionKind: "converted_program_summary" });
  const pin = f.admit([f.method.methodId]), bundle = loadReviewedH1Bundle(pin);
  expect(bundle.sources.get(f.sources[0].sourceId)?.contentAvailability).toBe("summary_only");
  expect(bundle.fragments.get(f.fragments[0].fragmentId)?.sectionKind).toBe("converted_program_summary");
  expect(verifyReviewedH1Subset(bundle.exportSubset([f.method.methodId]), pin.sha256).methods.get(f.method.methodId)).toEqual(f.method);
});
