import { afterEach, expect, spyOn, test } from "bun:test";
import * as fs from "node:fs";
import { dirname, join } from "node:path";
import { readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { admitReviewedH1Bundle as admit, loadReviewedH1Bundle, verifyReviewedH1Subset, H1ReviewedBundleError, type ReviewedH1Subset } from "../src/h1-reviewed-bundle";
import { recordH1StagingReview } from "../src/h1-staging";
import { canonical } from "../src/skill-review";
import { inside, sha256 } from "../src/paths";
import { buildRecordProofs } from "../src/h1-record-proof";
import { renderPrivateH1Skill } from "../src/h1-private-skill";
import { createReviewedFixture, sealReviewedRecord } from "./helpers/h1-reviewed-fixture";

// Actual validators and portable files, with synthetic report data only.
const fixtures: ReturnType<typeof createReviewedFixture>[] = [];
const admittedDirectories = new Set<string>();
afterEach(() => {
  for (const fixture of fixtures) fixture.cleanup(); fixtures.length = 0;
  for (const path of admittedDirectories) rmSync(path, { recursive: true, force: true }); admittedDirectories.clear();
});
function admitReviewedH1Bundle(input: Parameters<typeof admit>[0]): ReturnType<typeof admit> {
  const result = admit(input); admittedDirectories.add(dirname(inside(result.manifestPath))); return result;
}
function fixture(options: Parameters<typeof createReviewedFixture>[0] = {}) { const value = createReviewedFixture(options); fixtures.push(value); return value; }
function approve(f: ReturnType<typeof fixture>) {
  const validation = f.check(); expect(validation.status).toBe("valid");
  const review = recordH1StagingReview({ validationPath: validation.artifact, reviewer: "synthetic-bundle-reviewer", decision: "approve", note: "Synthetic mechanical control only; no semantic attestation." });
  return { validation, review, reviewPath: String(review.artifact), validationPath: validation.artifact };
}
function copy(input: ReviewedH1Subset): ReviewedH1Subset {
  return { ...input, manifestBytes: Buffer.from(input.manifestBytes), reviewBytes: Buffer.from(input.reviewBytes), reviewChecksumBytes: Buffer.from(input.reviewChecksumBytes), validationBytes: Buffer.from(input.validationBytes), validationChecksumBytes: Buffer.from(input.validationChecksumBytes),
    records: JSON.parse(JSON.stringify(input.records)), sources: input.sources.map(source => ({ ...source, raw: Buffer.from(source.raw) })), sourceManifests: input.sourceManifests.map(source => ({ ...source, raw: Buffer.from(source.raw) })),
    ...(input.privateSkills ? { privateSkills: input.privateSkills.map(skill => ({ ...skill, raw: Buffer.from(skill.raw) })) } : {}) };
}

test("admission preserves approved A-E bytes, excludes methods and pending reports, and is idempotent", () => {
  const f = fixture(), a = approve(f), before = new Map([...f.inputs].map(([path]) => [path, readFileSync(path)]));
  const result = admitReviewedH1Bundle(a), again = admitReviewedH1Bundle(a);
  expect(result.reused).toBe(false); expect(again.reused).toBe(true); expect(again.sha256).toBe(result.sha256);
  const bundle = loadReviewedH1Bundle({ manifestPath: result.manifestPath, sha256: result.sha256 });
  expect(bundle.manifest.semanticVerified).toBe(false); expect(bundle.manifest.sharedPublicationAllowed).toBe(false); expect(bundle.manifest.activated).toBe(false);
  expect(bundle.manifest.rights.redistributionAllowed).toBe(false); expect(bundle.manifest.reviewKind).toBe("operator-declared-not-identity-attested");
  expect(result.selection).toEqual({ admittedReports: 1, admittedRecords: 5, excludedReports: 1, excludedByReason: { "inventory-pending": 1 }, methodsExcluded: 1 });
  expect(bundle.records.size).toBe(5); expect(bundle.manifest.recordCount).toBe(9); expect(bundle.manifest.admittedRecordCount).toBe(5);
  expect([...bundle.records.values()].some(record => record.recordType === "h1.method_candidate")).toBe(false);
  expect(bundle.reportCards.get(f.card.cardId)).toEqual(f.card); expect(bundle.reportCards.get(f.card.cardId)?.review.verifiedByHuman).toBe(false);
  expect(bundle.rawSource(f.sources[0].sourceId)).toEqual(f.raws.get(f.sources[0].sourceId)!);
  for (const [path, raw] of before) expect(readFileSync(path).equals(raw)).toBe(true);
  expect(result.modelCalls).toBe(0); expect(result.networkRequests).toBe(0);
});

test("portable subset and loader keep working after original staging and raw paths disappear", () => {
  const f = fixture(), pin = f.admit(), bundle = loadReviewedH1Bundle(pin), subset = bundle.exportSubset([f.card.cardId]);
  rmSync(f.staging, { recursive: true }); rmSync(f.rawDirectory, { recursive: true }); rmSync(f.snapshotPath); rmSync(f.pointerPath);
  const portable = verifyReviewedH1Subset(subset, pin.sha256), loaded = loadReviewedH1Bundle(pin);
  expect(portable.reportCards.size).toBe(1); expect(loaded.reportCards.size).toBe(1); expect(portable.rawSource(f.sources[0].sourceId)).toEqual(f.raws.get(f.sources[0].sourceId)!);
  const first = portable.rawSource(f.sources[0].sourceId); first.fill(0); expect(portable.rawSource(f.sources[0].sourceId)).not.toEqual(first);
  expect(() => loaded.assertUnchanged()).not.toThrow();
});

test("review decision, exact validation checksum and fresh approved root are mandatory", () => {
  for (const mutation of ["reject", "legacy-root", "validation-sha", "review-checksum"] as const) {
    const f = fixture(), a = approve(f);
    if (mutation === "review-checksum") writeFileSync(inside(a.reviewPath + ".sha256"), "0".repeat(64) + "\n");
    else {
      const review = JSON.parse(readFileSync(inside(a.reviewPath), "utf8"));
      if (mutation === "reject") review.decision = "reject";
      if (mutation === "legacy-root") delete review.recordProofVersion;
      if (mutation === "validation-sha") review.validationSha256 = "0".repeat(64);
      const bytes = JSON.stringify(review) + "\n"; writeFileSync(inside(a.reviewPath), bytes); writeFileSync(inside(a.reviewPath + ".sha256"), sha256(bytes) + "\n");
    }
    expect(() => admitReviewedH1Bundle(a)).toThrow();
  }
});

test("staging or pinned raw drift after approval cannot be admitted", () => {
  for (const raw of [false, true]) {
    const f = fixture(), a = approve(f);
    if (raw) writeFileSync(f.batchPath, readFileSync(f.batchPath, "utf8").replace("Synthetic source", "Changed source"));
    else { f.card.limitations.push("Changed after approval."); f.persist(); }
    expect(() => admitReviewedH1Bundle(a)).toThrow("approved-inputs-changed");
  }
});

test("empty eligible subset is refused for missing search, insufficient, metadata and private inputs", () => {
  for (const mode of ["missing-search", "insufficient", "metadata", "private"] as const) {
    const f = fixture({ mode: mode === "metadata" || mode === "private" ? mode : "description" });
    if (mode === "insufficient") { f.card.analysisStatus = "insufficient"; f.persist(); }
    if (mode === "missing-search") rmSync(f.files.search);
    const a = approve(f); expect(() => admitReviewedH1Bundle(a)).toThrow("empty-eligible-reference-subset");
  }
});

test("snapshot member, checksum, symlink and manifest pin tampering are rejected", () => {
  for (const mutation of ["raw", "checksum", "extra", "symlink", "pin"] as const) {
    const f = fixture(), pin = f.admit(), bundle = loadReviewedH1Bundle(pin), path = inside(pin.manifestPath), base = dirname(path);
    if (mutation === "raw") { const file = bundle.manifest.files.find(file => file.kind === "raw-source")!; writeFileSync(join(base, file.path), "tampered"); }
    if (mutation === "checksum") writeFileSync(path + ".sha256", "0".repeat(64) + "\n");
    if (mutation === "extra") writeFileSync(join(base, "extra.json"), "{}");
    if (mutation === "symlink") { const file = bundle.manifest.files.find(file => file.kind === "raw-source")!; rmSync(join(base, file.path)); symlinkSync(f.batchPath, join(base, file.path)); }
    expect(() => loadReviewedH1Bundle(mutation === "pin" ? { ...pin, sha256: "0".repeat(64) } : pin)).toThrow();
    if (mutation !== "pin") expect(() => bundle.assertUnchanged()).toThrow();
  }
});

test("portable proof rejects changed facts, missing dependencies and either membership proof", () => {
  const f = fixture(), pin = f.admit(), bundle = loadReviewedH1Bundle(pin), original = bundle.exportSubset([f.card.cardId]);
  for (const mutation of ["fact", "source", "search", "original-proof", "admission-proof", "manifest-pin", "review"] as const) {
    const subset = copy(original), card = subset.records.find(entry => entry.record.recordType === "h1.report_card")!;
    if (mutation === "fact" && card.record.recordType === "h1.report_card") card.record.facts.summary.value = "Forged statement";
    if (mutation === "source") subset.sources = [];
    if (mutation === "search") subset.records = subset.records.filter(entry => entry.record.recordType !== "h1.search_card");
    if (mutation === "original-proof") card.proof.recordSha256 = "0".repeat(64);
    if (mutation === "admission-proof") card.admissionProof.recordSha256 = "0".repeat(64);
    if (mutation === "manifest-pin") subset.manifestSha256 = "0".repeat(64);
    if (mutation === "review") { const review = JSON.parse(subset.reviewBytes.toString()); review.decision = "reject"; subset.reviewBytes = Buffer.from(JSON.stringify(review)); subset.reviewChecksumBytes = Buffer.from(sha256(subset.reviewBytes) + "\n"); }
    expect(() => verifyReviewedH1Subset(subset, pin.sha256)).toThrow();
  }
});

test("approved but unadmitted records cannot join a portable subset", () => {
  const f = fixture(), pin = f.admit(), bundle = loadReviewedH1Bundle(pin), subset = bundle.exportSubset([f.card.cardId]);
  const records = [ ...f.sources, ...f.inventories, ...f.fragments, f.card, f.search, f.method ], original = buildRecordProofs(records as any);
  expect(original.root).toBe(bundle.recordMerkleRoot);
  subset.records.push({ record: f.sources[1], proof: original.proofFor("h1.source", f.sources[1].sourceId), admissionProof: subset.records.find(entry => entry.record.recordType === "h1.source")!.admissionProof });
  expect(() => verifyReviewedH1Subset(subset, pin.sha256)).toThrow();
});

test("rebinding the untrusted container hash cannot change approved original source bytes", () => {
  const f = fixture(), pin = f.admit(), subset = loadReviewedH1Bundle(pin).exportSubset([f.card.cardId]), source = subset.sources[0];
  const raw = Buffer.from(source.raw); raw[raw.length - 2] = raw[raw.length - 2] === 65 ? 66 : 65; source.raw = raw;
  const manifest = JSON.parse(subset.manifestBytes.toString()), member = manifest.files.find((file: any) => file.kind === "raw-source" && file.sourceId === source.sourceId);
  member.sha256 = sha256(raw); member.bytes = raw.length; subset.manifestBytes = Buffer.from(canonical(manifest) + "\n"); subset.manifestSha256 = sha256(subset.manifestBytes);
  expect(() => verifyReviewedH1Subset(subset)).toThrow();
});

test("unknown output locations and corrupted partial immutable artifacts cannot be reused", () => {
  const f = fixture(), a = approve(f);
  expect(() => admitReviewedH1Bundle({ ...a, outputDirectory: join(f.root, "admitted") })).toThrow("output-must-match-immutable-admission-directory");
  const result = admitReviewedH1Bundle(a), path = inside(result.manifestPath), bundle = loadReviewedH1Bundle({ manifestPath: path, sha256: result.sha256 });
  rmSync(path); rmSync(path + ".sha256"); const file = bundle.manifest.files.find(file => file.kind === "records")!; writeFileSync(join(dirname(path), file.path), "corrupt\n");
  expect(() => admitReviewedH1Bundle(a)).toThrow("immutable-member-conflict");
});

test("two admitted reports in one batch require one copy read and one manifest index per verification invocation", () => {
  const f = fixture(), second = sealReviewedRecord({ ...JSON.parse(JSON.stringify(f.card)), reportId: "222", sourceIds: [f.sources[1].sourceId], evidence: [{ key: "e1", fragmentId: f.fragments[1].fragmentId }] });
  const search = sealReviewedRecord({ ...JSON.parse(JSON.stringify(f.search)), reportId: "222", reportCardId: second.cardId, fragmentIds: [f.fragments[1].fragmentId] });
  Object.assign(f.inventories[1], { processingStatus: "processed", reason: null, reportCardId: second.cardId }); f.persist();
  writeFileSync(f.files.inventories, f.inventories.map(canonical).join("\n") + "\n"); writeFileSync(f.files.cards, [f.card, second].map(canonical).join("\n") + "\n"); writeFileSync(f.files.search, [f.search, search].map(canonical).join("\n") + "\n");
  const a = approve(f), manifestText = readFileSync(f.manifestPath, "utf8"), originalOpen = fs.openSync, originalParse = JSON.parse;
  let batchReads = 0, manifestParses = 0;
  const opened = spyOn(fs, "openSync").mockImplementation(((path: any, ...args: any[]) => { if (String(path) === f.batchPath) batchReads++; return (originalOpen as any)(path, ...args); }) as typeof fs.openSync);
  const parsed = spyOn(JSON, "parse").mockImplementation((text: string, ...args: any[]) => { if (text === manifestText) manifestParses++; return (originalParse as any)(text, ...args); });
  let result: ReturnType<typeof admitReviewedH1Bundle>;
  try { result = admitReviewedH1Bundle(a); } finally { opened.mockRestore(); parsed.mockRestore(); }
  // The required first/final authoritative staging checks each read and rehash;
  // grouping allows the immutable copy itself to read the batch only once.
  expect(batchReads).toBe(5);
  // First check, copied manifest, precommit byte verification, final check,
  // then the committed loader: each parses the tree once, independent of N.
  expect(manifestParses).toBe(5);
  const loaded = loadReviewedH1Bundle({ manifestPath: result!.manifestPath, sha256: result!.sha256 });
  expect(loaded.reportCards.size).toBe(2); expect(loaded.records.size).toBe(10); expect(loaded.rawSource(f.sources[1].sourceId)).toEqual(f.raws.get(f.sources[1].sourceId)!);
});

function twoReports(f: ReturnType<typeof fixture>) {
  const card = sealReviewedRecord({ ...JSON.parse(JSON.stringify(f.card)), reportId: "222", sourceIds: [f.sources[1].sourceId], evidence: [{ key: "e1", fragmentId: f.fragments[1].fragmentId }] });
  const search = sealReviewedRecord({ ...JSON.parse(JSON.stringify(f.search)), reportId: "222", reportCardId: card.cardId, fragmentIds: [f.fragments[1].fragmentId] });
  Object.assign(f.inventories[1], { processingStatus: "processed", reason: null, reportCardId: card.cardId });
  const persist = () => {
    f.persist(); writeFileSync(f.files.inventories, f.inventories.map(canonical).join("\n") + "\n");
    writeFileSync(f.files.cards, [f.card, card].map(canonical).join("\n") + "\n"); writeFileSync(f.files.search, [f.search, search].map(canonical).join("\n") + "\n");
  };
  persist(); return { card, search, persist };
}

test("explicit method admission creates format2 while absent selection preserves exact format1 shape and identity", () => {
  const f = fixture(), a = approve(f), v1 = admitReviewedH1Bundle(a), again = admitReviewedH1Bundle({ ...a, methodIds: undefined });
  expect(v1.sha256).toBe(again.sha256);
  const old = loadReviewedH1Bundle({ manifestPath: v1.manifestPath, sha256: v1.sha256 }), oldSubset = old.exportSubset([f.card.cardId]);
  expect(old.manifest.formatVersion).toBe(1); expect(Object.hasOwn(old.manifest, "methodIds")).toBe(false); expect(Object.hasOwn(oldSubset, "privateSkills")).toBe(false);
  expect(Object.hasOwn(old.manifest.selection, "admittedMethods")).toBe(false); expect(old.methods.size).toBe(0); expect(() => old.privateSkill(f.method.methodId)).toThrow();
  const result = admitReviewedH1Bundle({ ...a, methodIds: [f.method.methodId] }), bundle = loadReviewedH1Bundle({ manifestPath: result.manifestPath, sha256: result.sha256 });
  expect(result.admissionId).not.toBe(v1.admissionId); expect(bundle.manifest.formatVersion).toBe(2); expect(bundle.manifest.methodIds).toEqual([f.method.methodId]);
  expect(bundle.manifest.selection).toMatchObject({ admittedMethods: 1, excludedMethods: 0, methodsExcluded: 0, admittedRecords: 6 });
  expect(bundle.manifest.recordCount).toBe(9); expect(bundle.manifest.admittedRecordCount).toBe(6); expect(bundle.methods.get(f.method.methodId)).toEqual(f.method);
  expect(bundle.privateSkill(f.method.methodId).toString()).toBe(renderPrivateH1Skill(f.method));
  expect(bundle.methods.get(f.method.methodId)?.review).toEqual({ status: "unreviewed", verifiedByHuman: false });
  expect(bundle.manifest.activated).toBe(false); expect(bundle.manifest.sharedPublicationAllowed).toBe(false);
  const raw = bundle.privateSkill(f.method.methodId); raw.fill(0); expect(bundle.privateSkill(f.method.methodId)).not.toEqual(raw);
});

test("method subsets carry full approved dependencies and stay portable without exposing methods in card-only subsets", () => {
  const f = fixture(), a = approve(f), pin = admitReviewedH1Bundle({ ...a, methodIds: [f.method.methodId] }), bundle = loadReviewedH1Bundle({ manifestPath: pin.manifestPath, sha256: pin.sha256 });
  const cardOnly = bundle.exportSubset([f.card.cardId]); expect(Object.hasOwn(cardOnly, "privateSkills")).toBe(false); expect(verifyReviewedH1Subset(cardOnly, pin.sha256).methods.size).toBe(0);
  const subset = bundle.exportSubset([f.method.methodId]); expect(subset.privateSkills?.map(skill => skill.methodId)).toEqual([f.method.methodId]);
  expect(subset.records.length).toBe(6); expect(subset.sources.length).toBe(1);
  rmSync(f.staging, { recursive: true }); rmSync(f.rawDirectory, { recursive: true }); rmSync(dirname(inside(pin.manifestPath)), { recursive: true });
  const portable = verifyReviewedH1Subset(subset, pin.sha256); expect(portable.methods.size).toBe(1); expect(portable.reportCards.size).toBe(1);
  expect(portable.privateSkill(f.method.methodId).toString()).toBe(renderPrivateH1Skill(f.method));
});

test("selected method IDs are bounded, explicit, canonical and never silently dropped", () => {
  const f = fixture(), a = approve(f);
  for (const methodIds of [[], ["not-a-method"], [f.method.methodId, f.method.methodId], Array.from({ length: 33 }, (_, index) => "mth_" + index.toString(16).padStart(16, "0")), ["mth_" + "0".repeat(16)]]) expect(() => admitReviewedH1Bundle({ ...a, methodIds })).toThrow();
});

test("method selection is stable in caller order and excludes unselected approved methods", () => {
  const f = fixture(), other = sealReviewedRecord({ ...JSON.parse(JSON.stringify(f.method)), title: "Second synthetic method" });
  writeFileSync(f.files.methods, [f.method, other].map(canonical).join("\n") + "\n"); const a = approve(f);
  const one = admitReviewedH1Bundle({ ...a, methodIds: [f.method.methodId] }), oneBundle = loadReviewedH1Bundle({ manifestPath: one.manifestPath, sha256: one.sha256 });
  expect(oneBundle.methods.size).toBe(1); expect(oneBundle.manifest.selection).toMatchObject({ admittedMethods: 1, excludedMethods: 1, methodsExcluded: 1 }); expect(() => oneBundle.privateSkill(other.methodId)).toThrow();
  const both = admitReviewedH1Bundle({ ...a, methodIds: [f.method.methodId, other.methodId] }), reversed = admitReviewedH1Bundle({ ...a, methodIds: [other.methodId, f.method.methodId] });
  expect(reversed.sha256).toBe(both.sha256); expect(reversed.reused).toBe(true);
  const bundle = loadReviewedH1Bundle({ manifestPath: both.manifestPath, sha256: both.sha256 }); expect(bundle.manifest.methodIds).toEqual([f.method.methodId, other.methodId].sort()); expect(bundle.methods.size).toBe(2);
});

test("operator exclusions create format3, drop only the listed admissible report and keep exact accounting", () => {
  const f = fixture(); twoReports(f); const a = approve(f), exclusions = [{ reportId: "222", reason: "operator-unrepaired-review-major" }];
  const plain = admitReviewedH1Bundle(a), result = admitReviewedH1Bundle({ ...a, exclusions }), again = admitReviewedH1Bundle({ ...a, exclusions: [...exclusions] });
  expect(plain.selection.admittedReports).toBe(2); expect(result.admissionId).not.toBe(plain.admissionId);
  expect(again.sha256).toBe(result.sha256); expect(again.reused).toBe(true);
  expect(result.selection).toMatchObject({ admittedReports: 1, excludedReports: 1, excludedByReason: { "operator-unrepaired-review-major": 1 } });
  const bundle = loadReviewedH1Bundle({ manifestPath: result.manifestPath, sha256: result.sha256 });
  expect(bundle.manifest.formatVersion).toBe(3); expect(bundle.manifest.exclusions).toEqual(exclusions); expect(Object.hasOwn(bundle.manifest, "methodIds")).toBe(false);
  expect([...bundle.reportCards.values()].map(card => card.reportId)).toEqual(["111"]); expect(bundle.methods.size).toBe(0);
  const subset = bundle.exportSubset([f.card.cardId]); expect(verifyReviewedH1Subset(subset, result.sha256).reportCards.size).toBe(1);
  const value = JSON.parse(subset.manifestBytes.toString("utf8")), forgedBytes = Buffer.from(canonical({ ...value, selection: { ...value.selection, excludedByReason: { "missing-search-card": 1 } } }) + "\n");
  const forged = { ...copy(subset), manifestBytes: forgedBytes, manifestSha256: sha256(forgedBytes) };
  expect(() => verifyReviewedH1Subset(forged, forged.manifestSha256)).toThrow("exclusion-accounting");
});

test("operator exclusions must name otherwise admissible reports with operator- reasons and keep selected methods whole", () => {
  const f = fixture(), a = approve(f);
  for (const reportId of ["222", "999"]) expect(() => admitReviewedH1Bundle({ ...a, exclusions: [{ reportId, reason: "operator-x" }] })).toThrow("operator-exclusion-not-admissible");
  for (const exclusions of [[], [{ reportId: "111", reason: "insufficient-content" }], [{ reportId: "111", reason: "operator-x" }, { reportId: "111", reason: "operator-y" }], [{ reportId: "0111", reason: "operator-x" }]]) expect(() => admitReviewedH1Bundle({ ...a, exclusions })).toThrow("invalid-exclusion-selection");
  expect(() => admitReviewedH1Bundle({ ...a, exclusions: [{ reportId: "111", reason: "operator-x" }] })).toThrow("empty-eligible-reference-subset");
  const g = fixture(); twoReports(g); const b = approve(g);
  expect(() => admitReviewedH1Bundle({ ...b, methodIds: [g.method.methodId], exclusions: [{ reportId: "111", reason: "operator-x" }] })).toThrow("method-source-report-not-admitted");
  const pin = admitReviewedH1Bundle({ ...b, methodIds: [g.method.methodId], exclusions: [{ reportId: "222", reason: "operator-x" }] }), bundle = loadReviewedH1Bundle({ manifestPath: pin.manifestPath, sha256: pin.sha256 });
  expect(bundle.manifest.formatVersion).toBe(3); expect(bundle.manifest.methodIds).toEqual([g.method.methodId]); expect(bundle.privateSkill(g.method.methodId).toString()).toBe(renderPrivateH1Skill(g.method));
});

test("a selected method fails if a declared source report lacks eligible admission or method evidence", () => {
  for (const mode of ["ineligible-card", "missing-search", "uncited-report"] as const) {
    const f = fixture(), two = twoReports(f);
    if (mode === "ineligible-card") { f.card.analysisStatus = "insufficient"; two.persist(); }
    if (mode === "missing-search") writeFileSync(f.files.search, canonical(two.search) + "\n");
    if (mode === "uncited-report") { f.method.sourceReportIds = ["111", "222"]; f.method.supportLevel = "multiple-reports"; two.persist(); }
    const a = approve(f); expect(() => admitReviewedH1Bundle({ ...a, methodIds: [f.method.methodId] })).toThrow("method-source-report-not-admitted");
  }
});

test("method support requires actual content fragments rather than title metadata or empty spans", () => {
  for (const metadata of [true, false]) {
    const f = fixture(), raw = metadata ? "Synthetic source" : "";
    const fragment = sealReviewedRecord({ ...JSON.parse(JSON.stringify(f.fragments[0])), sectionKey: metadata ? "title" : "empty-description", sectionKind: metadata ? "metadata" : "description", sectionPointer: metadata ? "/title" : "/vulnerability_information", sectionSha256: metadata ? sha256(raw) : f.fragments[0].sectionSha256,
      startByte: 0, endByte: Buffer.byteLength(raw), excerptBytes: Buffer.byteLength(raw), text: raw, excerptSha256: sha256(raw) });
    f.fragments.push(fragment); f.method.evidence[0].fragmentId = fragment.fragmentId; f.persist();
    if (metadata) {
      const a = approve(f); expect(() => admitReviewedH1Bundle({ ...a, methodIds: [f.method.methodId] })).toThrow("method-body-evidence-binding");
    } else {
      const validation = f.check();
      expect(validation.status).toBe("invalid");
      expect(validation.provenanceValid).toBe(false);
      expect(() => recordH1StagingReview({ validationPath: validation.artifact, reviewer: "synthetic-empty-span",
        decision: "approve", note: "Synthetic rejection control; empty source span." })).toThrow();
    }
  }
});

test("multi-report method export closes both eligible reports and preserves exact approved source bytes", () => {
  const f = fixture(), two = twoReports(f); f.method.sourceReportIds = ["111", "222"]; f.method.supportLevel = "multiple-reports";
  f.method.evidence.push({ key: "e2", reportId: "222", fragmentId: f.fragments[1].fragmentId }); two.persist(); const a = approve(f);
  const pin = admitReviewedH1Bundle({ ...a, methodIds: [f.method.methodId] }), bundle = loadReviewedH1Bundle({ manifestPath: pin.manifestPath, sha256: pin.sha256 }), subset = bundle.exportSubset([f.method.methodId]);
  expect(subset.records.length).toBe(11); expect(subset.sources.length).toBe(2); const portable = verifyReviewedH1Subset(subset, pin.sha256);
  expect(portable.reportCards.size).toBe(2); for (const source of f.sources) expect(portable.rawSource(source.sourceId)).toEqual(f.raws.get(source.sourceId)!);
});

test("method-only evidence fragments outside the report/search evidence lists enter the portable closure", () => {
  const f = fixture(), text = "漢字", fragment = sealReviewedRecord({ ...JSON.parse(JSON.stringify(f.fragments[0])), startByte: 2, endByte: 8, text, excerptBytes: Buffer.byteLength(text), excerptSha256: sha256(text), inDefaultContext: false });
  f.fragments.push(fragment); f.method.evidence.push({ key: "e2", reportId: "111", fragmentId: fragment.fragmentId }); f.persist();
  const a = approve(f), pin = admitReviewedH1Bundle({ ...a, methodIds: [f.method.methodId] }), bundle = loadReviewedH1Bundle({ manifestPath: pin.manifestPath, sha256: pin.sha256 });
  const cardOnly = bundle.exportSubset([f.card.cardId]); expect(cardOnly.records.some(entry => entry.record.recordType === "h1.fragment" && entry.record.fragmentId === fragment.fragmentId)).toBe(false);
  const subset = bundle.exportSubset([f.method.methodId]), portable = verifyReviewedH1Subset(subset, pin.sha256);
  expect(portable.fragments.get(fragment.fragmentId)).toEqual(fragment); expect(portable.records.size).toBe(7);
});

test("private skill, method proof and complete source closure tampering fail independently", () => {
  const f = fixture(), a = approve(f), pin = admitReviewedH1Bundle({ ...a, methodIds: [f.method.methodId] }), bundle = loadReviewedH1Bundle({ manifestPath: pin.manifestPath, sha256: pin.sha256 }), original = bundle.exportSubset([f.method.methodId]);
  for (const mode of ["missing-skill", "duplicate-skill", "skill-bytes", "method-bytes", "original-proof", "admitted-proof", "missing-card", "missing-fragment"] as const) {
    const subset = copy(original), method = subset.records.find(entry => entry.record.recordType === "h1.method_candidate")!;
    if (mode === "missing-skill") delete subset.privateSkills;
    if (mode === "duplicate-skill") subset.privateSkills!.push(subset.privateSkills![0]);
    if (mode === "skill-bytes") subset.privateSkills![0].raw = Buffer.from("Forged skill bytes");
    if (mode === "method-bytes" && method.record.recordType === "h1.method_candidate") method.record.invariant = "Forged invariant";
    if (mode === "original-proof") method.proof.recordSha256 = "0".repeat(64);
    if (mode === "admitted-proof") method.admissionProof.recordSha256 = "0".repeat(64);
    if (mode === "missing-card") subset.records = subset.records.filter(entry => entry.record.recordType !== "h1.report_card");
    if (mode === "missing-fragment") subset.records = subset.records.filter(entry => entry.record.recordType !== "h1.fragment");
    expect(() => verifyReviewedH1Subset(subset, pin.sha256)).toThrow();
  }
  const subset = copy(original), manifest = JSON.parse(subset.manifestBytes.toString()), skill = subset.privateSkills![0]; skill.raw = Buffer.concat([skill.raw, Buffer.from("\n")]);
  const member = manifest.files.find((file: any) => file.kind === "private-skill"); member.sha256 = sha256(skill.raw); member.bytes = skill.raw.length;
  subset.manifestBytes = Buffer.from(canonical(manifest) + "\n"); subset.manifestSha256 = sha256(subset.manifestBytes);
  expect(() => verifyReviewedH1Subset(subset)).toThrow("private-skill-render-mismatch");
});

test("format2 card-only proofs still reject impossible negative method-selection accounting", () => {
  const f = fixture(), a = approve(f), pin = admitReviewedH1Bundle({ ...a, methodIds: [f.method.methodId] }), subset = loadReviewedH1Bundle({ manifestPath: pin.manifestPath, sha256: pin.sha256 }).exportSubset([f.card.cardId]);
  const manifest = JSON.parse(subset.manifestBytes.toString()); manifest.selection.methodsExcluded = -1; manifest.selection.excludedMethods = -1;
  subset.manifestBytes = Buffer.from(canonical(manifest) + "\n"); subset.manifestSha256 = sha256(subset.manifestBytes);
  expect(() => verifyReviewedH1Subset(subset)).toThrow("manifest-method-counts");
});

test("portable subsets choose one deterministic paired search while retaining requested variants and older complete proofs", () => {
  const f = fixture();
  const fragments = [{ text: "ç", startByte: 0, endByte: 2 }, { text: "漢", startByte: 2, endByte: 5 }].map(span => sealReviewedRecord({ ...structuredClone(f.fragments[0]), ...span, excerptBytes: Buffer.byteLength(span.text), excerptSha256: sha256(span.text), inDefaultContext: false }));
  f.fragments.push(...fragments);
  for (let index = 0; index < 16; index++) f.searchCards.push(sealReviewedRecord({ ...structuredClone(f.search), keywords: [`variant-${index}`] }));
  const special = fragments.map((fragment, index) => sealReviewedRecord({ ...structuredClone(f.search), keywords: [`extra-evidence-${index}`], fragmentIds: [fragment.fragmentId] }));
  f.searchCards.push(...special); f.persist(); const a = approve(f);
  const expectedFirst = f.searchCards.map(search => search.cardId).sort()[0], explicitIndex = special[0].cardId === expectedFirst ? 1 : 0, explicit = special[explicitIndex], explicitFragment = fragments[explicitIndex];
  for (const methodIds of [undefined, [f.method.methodId]]) {
    const pin = admitReviewedH1Bundle({ ...a, methodIds }), bundle = loadReviewedH1Bundle({ manifestPath: pin.manifestPath, sha256: pin.sha256 }), before = readFileSync(inside(pin.manifestPath));
    expect(bundle.searchCards.size).toBe(19);
    const anchor = methodIds ? f.method.methodId : f.card.cardId, compact = bundle.exportSubset([anchor]);
    expect(compact.records.filter(entry => entry.record.recordType === "h1.search_card").map(entry => entry.record.cardId)).toEqual([expectedFirst]);
    expect(compact.records.some(entry => entry.record.recordType === "h1.fragment" && entry.record.fragmentId === explicitFragment.fragmentId)).toBe(false);
    expect(verifyReviewedH1Subset(compact, pin.sha256).reportCards.size).toBe(1);
    const requested = bundle.exportSubset([anchor, explicit.cardId]), requestedView = verifyReviewedH1Subset(requested, pin.sha256);
    expect([...requestedView.searchCards.keys()].sort()).toEqual([expectedFirst, explicit.cardId].sort()); expect(requestedView.fragments.has(explicitFragment.fragmentId)).toBe(true);
    // Previously sealed snapshots may include every approved paired variant;
    // verification retains compatibility instead of demanding a minimal subset.
    const legacyComplete = bundle.exportSubset([anchor, ...f.searchCards.map(search => search.cardId)]);
    expect(verifyReviewedH1Subset(legacyComplete, pin.sha256).searchCards.size).toBe(19);
    expect(readFileSync(inside(pin.manifestPath)).equals(before)).toBe(true); expect(bundle.manifestSha256).toBe(pin.sha256); bundle.assertUnchanged();
  }
});

test("operation exit detects same-size member tampering despite restored timestamps", () => {
  const f = fixture(), pin = f.admit(), bundle = loadReviewedH1Bundle(pin);
  const path = join(dirname(inside(pin.manifestPath)), `raw/${f.sources[0].sourceId}.bin`);
  const original = readFileSync(path), stat = fs.statSync(path);
  let failure: unknown;
  try {
    bundle.withReadOperation(() => {
      const changed = Buffer.from(original); changed[changed.length - 1] ^= 1;
      writeFileSync(path, changed); fs.utimesSync(path, stat.atime, stat.mtime);
      return bundle.withReadOperation(() => bundle.rawSource(f.sources[0].sourceId));
    });
  } catch (error) { failure = error; }
  expect(failure).toBeInstanceOf(H1ReviewedBundleError);
  if (!(failure instanceof H1ReviewedBundleError)) throw new Error("Expected byte-integrity rejection");
  expect(failure.code).toBe("member-mismatch");
  writeFileSync(path, original);
  expect(bundle.withReadOperation(() => bundle.rawSource(f.sources[0].sourceId))).toEqual(original);
});

test("body failure and final drift are both retained and do not poison later operations", () => {
  const f = fixture(), pin = f.admit(), bundle = loadReviewedH1Bundle(pin);
  const path = join(dirname(inside(pin.manifestPath)), `raw/${f.sources[0].sourceId}.bin`);
  const original = readFileSync(path), bodyFailure = new Error("owned-operation-failure");
  let failure: unknown;
  try {
    bundle.withReadOperation(() => {
      writeFileSync(path, Buffer.alloc(original.length, 65)); throw bodyFailure;
    });
  } catch (error) { failure = error; }
  expect(failure).toBeInstanceOf(AggregateError);
  if (!(failure instanceof AggregateError)) throw new Error("Expected both failures");
  expect(failure.errors).toContain(bodyFailure);
  expect(failure.errors.some(error => error instanceof H1ReviewedBundleError && error.code === "member-mismatch")).toBe(true);
  writeFileSync(path, original);
  expect(bundle.withReadOperation(() => bundle.rawSource(f.sources[0].sourceId))).toEqual(original);
});

test("public read operations reject asynchronous escape and cannot disable entry integrity", () => {
  const f = fixture(), pin = f.admit(), bundle = loadReviewedH1Bundle(pin);
  expect(() => bundle.withReadOperation(() => Promise.resolve(bundle.manifestSha256))).toThrow("async-read-operation");
  expect(bundle.withReadOperation(() => bundle.manifestSha256)).toBe(pin.sha256);
  writeFileSync(join(dirname(inside(pin.manifestPath)), "unlisted-member.json"), "{}");
  let invoked = false;
  expect(() => Reflect.apply(bundle.withReadOperation, bundle, [() => { invoked = true; }, false])).toThrow("bundle-members-changed");
  expect(invoked).toBe(false);
});
