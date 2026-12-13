import { afterEach, expect, test } from "bun:test";
import { PrivateH1MethodReader, recomputePrivateH1MethodRead } from "../src/h1-private-method";
import { renderPrivateH1Skill } from "../src/h1-private-skill";
import { loadReviewedH1Bundle, verifyReviewedH1Subset } from "../src/h1-reviewed-bundle";
import { decodeH1ReviewedSubset } from "../src/h1-reviewed-evidence";
import { canonicalStaging } from "../src/h1-staging-schema";
import { sha256 } from "../src/paths";
import { canonical } from "../src/skill-review";
import { createReviewedFixture, sealReviewedRecord } from "./helpers/h1-reviewed-fixture";

// Synthetic approved data only. Rendering, admission and view checks never run
// source commands, models, targets, GPU jobs or active OMP/SDK skill discovery.
const fixtures = new Set<ReturnType<typeof createReviewedFixture>>();
afterEach(() => { for (const f of fixtures) f.cleanup(); fixtures.clear(); });
function setup(change?: (fixture: ReturnType<typeof createReviewedFixture>) => void) {
  const f = createReviewedFixture(); fixtures.add(f); change?.(f); f.persist();
  const pin = f.admit([f.method.methodId]), reader = new PrivateH1MethodReader({ ...pin, methodIds: [f.method.methodId], bodyAccess: "private-reference" });
  return { f, pin, reader, input: { reportId: "111", methodId: f.method.methodId, maxBytes: 4096 } };
}

test("private skill rendering is deterministic, fully fenced untrusted data with no SDK registry frontmatter", () => {
  const f = createReviewedFixture(); fixtures.add(f); f.method.title = "INERT TITLE\n`````sh\nDO_NOT_EXECUTE\n`````"; f.persist();
  const rendered = renderPrivateH1Skill(f.method), lines = rendered.split("\n"), index = lines.findIndex(line => /^`{3,}json$/.test(line));
  expect(rendered).toBe(renderPrivateH1Skill(structuredClone(f.method))); expect(rendered.startsWith("---")).toBe(false);
  expect(lines[index + 1]).toBe(canonicalStaging(f.method)); expect(lines[index].length - 4).toBeGreaterThan(5); expect(lines[index + 2]).toBe(lines[index].slice(0, -4));
  expect(rendered).toContain(sha256(canonicalStaging(f.method))); expect(rendered).toContain("Shared publication allowed: false"); expect(rendered).toContain("Semantic correctness independently verified: false");
  expect(rendered.indexOf("DO_NOT_EXECUTE")).toBeGreaterThan(rendered.indexOf(lines[index]));
});

test("explicit selected methods require format2 and metadata-only access cannot export method views/proofs", () => {
  const f = createReviewedFixture(); fixtures.add(f); const legacy = f.admit();
  expect(() => new PrivateH1MethodReader({ ...legacy, methodIds: [f.method.methodId], bodyAccess: "private-reference" })).toThrow("not in the admitted");
  const pin = f.admit([f.method.methodId]), reader = new PrivateH1MethodReader({ ...pin, methodIds: [f.method.methodId] });
  expect(reader.read({ reportId: "111", methodId: f.method.methodId }).reason).toBe("body-export-disabled-metadata-only-mode"); expect(() => reader.getProofSnapshot({ reportId: "111", methodId: f.method.methodId })).toThrow("available private method");
  expect(() => new PrivateH1MethodReader({ ...pin, methodIds: [] })).toThrow(); expect(() => new PrivateH1MethodReader({ ...pin, methodIds: [f.method.methodId, f.method.methodId] })).toThrow("duplicate");
});

test("method-only metadata queries advertise private method and report-card sections without procedure prefill", () => {
  const f = setup(f => { f.method.title = "ONLY_METHOD_TITLE_MATCH"; }), result = f.reader.search({ query: "ONLY_METHOD_TITLE_MATCH", reportIds: ["111"] });
  expect(result.reports).toHaveLength(1); expect(result.reports[0].id).toBe("111"); expect(result.bodyIncluded).toBe(false);
  expect(result.reports[0].sections.map((section: any) => section.id)).toEqual(["private_method_" + f.f.method.methodId, "reviewed_report_0"]);
  expect(result.reports[0].sections.every((section: any) => section.id.length < 64)).toBe(true);
  expect(JSON.stringify(result)).not.toContain(f.f.method.sourceMechanism.value); expect(result.bytes).toBe(Buffer.byteLength(JSON.stringify(result))); expect(result.bytes).toBeLessThanOrEqual(2048);
  const sections = f.reader.searchSections("111"); expect(sections.sections[0].methodId).toBe(f.f.method.methodId); expect(sections.bytes).toBeLessThanOrEqual(1024);
});

test("multi-report methods require every source in scope and eligible while metadata uses a compact source-set hash", () => {
  const f = setup(f => {
    const card = sealReviewedRecord({ ...structuredClone(f.card), reportId: "222", sourceIds: [f.sources[1].sourceId], evidence: [{ key: "e1", fragmentId: f.fragments[1].fragmentId }] });
    f.reportCards.push(card); f.searchCards.push(sealReviewedRecord({ ...structuredClone(f.search), reportId: "222", reportCardId: card.cardId, fragmentIds: [f.fragments[1].fragmentId] }));
    f.inventories[1].processingStatus = "processed"; f.inventories[1].reason = null; f.method.sourceReportIds = ["111", "222"]; f.method.supportLevel = "multiple-reports";
    f.method.evidence.push({ key: "e2", reportId: "222", fragmentId: f.fragments[1].fragmentId });
  });
  expect(f.reader.search({ query: "candidate", reportIds: ["111"] }).reports).toHaveLength(0);
  expect(f.reader.search({ query: "candidate", reportIds: ["111", "222"], isEligible: id => id !== "222" }).reports).toHaveLength(0);
  const result = f.reader.search({ query: "candidate", reportIds: ["222", "111"], isEligible: () => true }); expect(result.reports[0].id).toBe("111");
  const view = f.reader.read(f.input); expect(view.sourceReports).toEqual({ count: 2, sha256: sha256(canonicalStaging(["111", "222"])) }); expect(Object.hasOwn(view, "sourceReportIds")).toBe(false);
  const ids = f.reader.sourceReportIds(f.f.method.methodId) as string[]; ids.push("999"); expect(f.reader.sourceReportIds(f.f.method.methodId)).toEqual(["111", "222"]);
});

test("controlled checks page as whole ordered objects and preserve source-stated versus proposed basis", () => {
  const f = setup(f => { f.method.controlledChecks = Array.from({ length: 12 }, (_, index) => ({ order: index + 1, purpose: "CHECK_" + index + ":" + "X".repeat(180), kind: "control", basis: index % 2 ? "analyst-proposed" : "source-stated", evidenceKeys: index % 2 ? [] : ["e1"], expectedEvidence: ["Owned fixture response only."] })); });
  let cursor: string | undefined, pages = 0; const seen = new Set<number>();
  do {
    const result = f.reader.read({ ...f.input, focus: "reproduction", maxBytes: 3072, ...(cursor ? { cursor } : {}) }); expect(result.status).toBe("available"); expect(result.bytes).toBe(Buffer.byteLength(JSON.stringify(result))); expect(result.bytes).toBeLessThanOrEqual(3072);
    for (const field of result.view.fields) { const index = Number(field.pointer.split("/").at(-1)); expect(field.value).toEqual(f.f.method.controlledChecks[index]); expect(seen.has(index)).toBe(false); seen.add(index); }
    cursor = result.nextCursor ?? undefined; if (++pages > 16) throw new Error("Private method paging failed to terminate");
  } while (cursor);
  expect(pages).toBeGreaterThan(1); expect([...seen]).toEqual(Array.from({ length: 12 }, (_, index) => index));
});

test("large list omissions stay compact, unknown mechanism is explicit and no value is silently cut", () => {
  const f = setup(f => {
    f.method.sourceMechanism = { value: null, basis: "not-stated", evidenceKeys: [], note: null };
    f.method.applicability.preconditions = Array.from({ length: 50 }, (_, index) => "condition-" + index + "-" + "Y".repeat(50));
    f.method.stopConditions = Array.from({ length: 50 }, (_, index) => "stop-" + index + "-" + "Z".repeat(50));
  });
  const overview = f.reader.read(f.input); expect(overview.view.unknownFields).toContain("/sourceMechanism"); expect(overview.view.fields.some((field: any) => field.pointer === "/sourceMechanism")).toBe(false);
  const conditions = f.reader.read({ ...f.input, focus: "conditions", maxBytes: 3072 }); expect(conditions.status).toBe("available"); expect(conditions.bytes).toBeLessThanOrEqual(3072);
  expect(conditions.omittedFieldCount).toBeGreaterThan(8); expect(conditions.omittedFields).toHaveLength(8); expect(conditions.omittedFieldListTruncated).toBe(true); expect(conditions.nextCursor).toBeTruthy();
  for (const field of conditions.view.fields) if (field.pointer.startsWith("/applicability/preconditions/")) expect(f.f.method.applicability.preconditions).toContain(field.value);
  const tiny = f.reader.read({ ...f.input, maxBytes: 256 }); expect(tiny.status).toBe("unavailable"); expect(Buffer.byteLength(JSON.stringify(tiny))).toBeLessThanOrEqual(256);
});

test("valid nested lists can flatten beyond256 omitted pointers without expanding or rejecting the model view", () => {
  const f = setup(f => {
    for (const key of ["features", "preconditions", "requiredActors", "unsupportedConditions"]) f.method.applicability[key] = Array.from({ length: 64 }, (_, index) => key + "-" + index);
    f.method.stopConditions = Array.from({ length: 64 }, (_, index) => "stop-" + index); f.method.capabilityNeeds = Array.from({ length: 64 }, (_, index) => "capability-" + index);
  });
  const result = f.reader.read({ ...f.input, focus: "conditions", maxBytes: 3072 }); expect(result.status).toBe("available"); expect(result.omittedFieldCount).toBeGreaterThan(256); expect(result.omittedFields).toHaveLength(8);
  const selected = new Set(result.view.fields.map((field: any) => field.pointer)), pointers = [...Object.entries(f.f.method.applicability).flatMap(([key, values]) => (values as string[]).map((_, index) => `/applicability/${key}/${index}`)),
    ...f.f.method.stopConditions.map((_: string, index: number) => `/stopConditions/${index}`), ...f.f.method.capabilityNeeds.map((_: string, index: number) => `/capabilityNeeds/${index}`)].filter(pointer => !selected.has(pointer));
  expect(result.omittedFieldsSha256).toBe(sha256(canonical(pointers))); expect(result.bytes).toBeLessThanOrEqual(3072); expect(result.nextCursor).toBeTruthy();
});

test("internal16KiB views can include more than256 whole generated atoms while source arrays retain staging bounds", () => {
  const f = setup(f => {
    f.method.applicability.features = Array.from({ length: 64 }, () => "x"); f.method.applicability.preconditions = Array.from({ length: 64 }, () => "x");
    f.method.applicability.requiredActors = []; f.method.applicability.unsupportedConditions = [];
    f.method.stopConditions = Array.from({ length: 64 }, () => "x"); f.method.capabilityNeeds = Array.from({ length: 64 }, () => "x");
  });
  const result = f.reader.read({ ...f.input, focus: "conditions", maxBytes: 16384 }); expect(result.status).toBe("available"); expect(result.view.fields.length).toBeGreaterThan(256);
  expect(result.viewSha256).toBe(sha256(canonical(result.view))); expect(result.bytes).toBeLessThanOrEqual(16384);
});

test("portable method proof recomputes after all live inputs disappear and verifies exact deterministic skill bytes", () => {
  const f = setup(), expected = f.reader.read(f.input), snapshot = JSON.parse(JSON.stringify(f.reader.getProofSnapshot(f.input))), subset = decodeH1ReviewedSubset(snapshot.bundle);
  expect(snapshot.kind).toBe("h1-private-method-proof-snapshot"); expect(snapshot.bundle.privateSkills).toHaveLength(1); expect(snapshot.bundle.privateSkills[0].rawBase64).toBeTypeOf("string");
  expect(expected.methodSha256).toBe(sha256(canonicalStaging(f.f.method))); expect(expected.privateSkillSha256).toBe(sha256(renderPrivateH1Skill(f.f.method))); expect(expected.semanticVerified).toBe(false); expect(expected.sharedPublicationAllowed).toBe(false);
  f.f.cleanup(); const verified = verifyReviewedH1Subset(subset, f.pin.sha256); expect(verified.methods.size).toBe(1); expect(verified.privateSkill(f.f.method.methodId).toString("utf8")).toBe(renderPrivateH1Skill(f.f.method));
  expect(recomputePrivateH1MethodRead(snapshot.readInput, subset, f.pin.sha256)).toEqual(expected);
  subset.privateSkills![0].raw[0] ^= 1; expect(() => recomputePrivateH1MethodRead(snapshot.readInput, subset, f.pin.sha256)).toThrow("skill bytes");
});

test("selected IDs, anchor/focus/cursor and verified-bundle pin are bound without extra loader authority", () => {
  const f = setup(), result = f.reader.read(f.input), bundle = loadReviewedH1Bundle(f.pin);
  const reused = new PrivateH1MethodReader({ ...f.pin, methodIds: [f.f.method.methodId], bodyAccess: "private-reference", verifiedBundle: bundle }); expect(reused.fingerprint()).toBe(f.pin.sha256); expect(reused.read(f.input)).toEqual(result);
  expect(() => new PrivateH1MethodReader({ ...f.pin, sha256: "0".repeat(64), methodIds: [f.f.method.methodId], verifiedBundle: bundle })).toThrow("pin");
  expect(() => f.reader.read({ ...f.input, reportId: "222" })).toThrow("anchor"); expect(() => f.reader.read({ ...f.input, focus: "impact", cursor: result.cursor })).toThrow("cursor");
  expect(() => f.reader.read({ ...f.input, cursor: result.cursor.replace(/:[0-9]+$/, ":99999") })).toThrow("cursor"); expect(() => f.reader.read({ ...f.input, methodId: "../../tool" })).toThrow("method ID");
  expect(f.reader.read({ ...f.input, methodId: "mth_" + "f".repeat(16) }).reason).toBe("method-not-selected");
});
