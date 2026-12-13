import type { Database } from "bun:sqlite";
import { existsSync } from "node:fs";
import { inside, readProject, sha256, writeJson } from "./paths";

export interface ReviewRecord {
  reviewId: string;
  reviewer: string;
  decidedAt: string;
  releaseDigest: string;
  skills: { skillSlug: string; artifactDigest: string }[];
  note: string;
}

/** Stable serialization for content bindings; timestamps/status are handled separately. */
export function canonical(value: unknown): string {
  const sorted = (input: unknown): unknown => {
    if (Array.isArray(input)) return input.map(sorted);
    if (input && typeof input === "object") return Object.fromEntries(Object.entries(input)
      .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([key, item]) => [key, sorted(item)]));
    return input;
  };
  return JSON.stringify(sorted(value));
}

const HEX = /^[0-9a-f]{64}$/;
export function releaseDigest(skills: ReviewRecord["skills"]): string {
  return sha256([...skills].sort((a, b) => a.skillSlug < b.skillSlug ? -1 : a.skillSlug > b.skillSlug ? 1 : 0)
    .map(entry => `${entry.skillSlug}:${entry.artifactDigest}`).join("\n"));
}

export function readReview(path: string, digest: string, reviewer: string): ReviewRecord {
  const file = JSON.parse(readProject(path));
  if (file.schema_version !== 1 || file.kind !== "harness-knowledge-pilot-reviews" || !Array.isArray(file.reviews)) throw new Error("Malformed review registry");
  const matching = file.reviews.filter((entry: ReviewRecord) => entry?.reviewer === reviewer && entry.releaseDigest === digest);
  if (matching.length !== 1) throw new Error("Expected exactly one recorded independent review for this reviewer and release");
  const review = matching[0] as ReviewRecord;
  if (!review.reviewId?.trim() || !review.note?.trim() || !Number.isFinite(Date.parse(review.decidedAt)) || !HEX.test(review.releaseDigest) || !Array.isArray(review.skills) || !review.skills.length) throw new Error("Incomplete review record");
  const slugs = new Set<string>();
  for (const entry of review.skills) {
    if (!entry || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(entry.skillSlug) || !HEX.test(entry.artifactDigest) || slugs.has(entry.skillSlug)) throw new Error("Malformed or duplicate reviewed skill digest");
    slugs.add(entry.skillSlug);
  }
  if (releaseDigest(review.skills) !== review.releaseDigest) throw new Error("Recorded release digest does not bind its exact artifact set");
  return review;
}

/** All method/context fields and their source/item/document chain, without schema changes. */
export function skillContentDigest(db: Database, skillId: string): string {
  const skill = db.query("SELECT * FROM omp_skills WHERE skill_id=?").get(skillId) as Record<string, unknown> | null;
  if (!skill) throw new Error(`Reviewed skill is missing: ${skillId}`);
  const { status: _status, created_at: _createdAt, ...content } = skill;
  const ids: unknown = JSON.parse(String(skill.supporting_extraction_ids_json));
  if (!Array.isArray(ids) || !ids.length || ids.some(id => typeof id !== "string" || !id.trim()) || new Set(ids).size !== ids.length) throw new Error("Malformed reviewed supporting lineage");
  const provenance = ids.map(id => {
    const extraction = db.query("SELECT * FROM knowledge_extractions WHERE extraction_id=?").get(id) as Record<string, unknown> | null;
    if (!extraction) throw new Error(`Reviewed extraction is missing: ${id}`);
    const { created_at: _extractedAt, ...method } = extraction;
    const document = extraction.doc_id ? db.query("SELECT doc_id,item_id,source_id,url,canonical_sha256,raw_content,license_snapshot,redistribution_allowed FROM raw_documents WHERE doc_id=?").get(String(extraction.doc_id)) : null;
    const item = extraction.item_id ? db.query("SELECT * FROM catalog_items WHERE item_id=?").get(String(extraction.item_id)) : null;
    const source = db.query("SELECT source_id,name,main_url,archive_url,license,access,verification_status,is_rag_eligible,content_class FROM sources WHERE source_id=?").get(String(extraction.source_id));
    if (!source || extraction.doc_id && !document || extraction.item_id && !item) throw new Error("Reviewed provenance is incomplete");
    return { extraction: method, document, item, source };
  });
  return sha256(canonical({ skill: content, provenance }));
}

export interface SkillReviewBinding {
  skillId: string;
  slug: string;
  contentDigest: string;
  artifactPath: string;
  artifactDigest: string;
  reviewFile: string;
  reviewId: string;
  reviewer: string;
  releaseDigest: string;
  reviewRecordDigest: string;
}

export function skillReviewRegistry(database: string): string { return `${inside(database)}.skill-reviews.json`; }

function readBindings(database: string): SkillReviewBinding[] {
  const file = JSON.parse(readProject(skillReviewRegistry(database)));
  if (file.schemaVersion !== 1 || file.kind !== "harness-skill-review-bindings" || file.database !== inside(database) || !Array.isArray(file.entries)) throw new Error("Malformed skill review bindings");
  const ids = new Set<string>();
  for (const entry of file.entries as SkillReviewBinding[]) {
    if (!entry || typeof entry.skillId !== "string" || ids.has(entry.skillId) || !HEX.test(entry.contentDigest) || !HEX.test(entry.artifactDigest) || !HEX.test(entry.reviewRecordDigest) || !HEX.test(entry.releaseDigest) || typeof entry.artifactPath !== "string" || typeof entry.reviewFile !== "string") throw new Error("Malformed or duplicate skill review binding");
    ids.add(entry.skillId);
  }
  return file.entries;
}

/** Written before promotion under the publisher's SQLite write lock. */
export function writeSkillReviewBindings(database: string, entries: SkillReviewBinding[]): void {
  const previous = existsSync(inside(skillReviewRegistry(database))) ? readBindings(database) : [];
  const replaced = new Set(entries.map(entry => entry.skillId));
  writeJson(skillReviewRegistry(database), { schemaVersion: 1, kind: "harness-skill-review-bindings", database: inside(database),
    entries: [...previous.filter(entry => !replaced.has(entry.skillId)), ...entries] });
}

/** Local integrity/provenance check, not a signature against a malicious local writer. */
export function assertRecordedSkillReview(db: Database, database: string, skillId: string): SkillReviewBinding {
  if (!existsSync(inside(skillReviewRegistry(database)))) throw new Error(`No byte-bound independent skill review: ${skillId}`);
  const binding = readBindings(database).find(entry => entry.skillId === skillId);
  if (!binding || binding.contentDigest !== skillContentDigest(db, skillId)) throw new Error(`Reviewed skill content changed or has no byte-bound review: ${skillId}`);
  const review = readReview(binding.reviewFile, binding.releaseDigest, binding.reviewer);
  if (review.reviewId !== binding.reviewId || sha256(canonical(review)) !== binding.reviewRecordDigest || !review.skills.some(entry => entry.skillSlug === binding.slug && entry.artifactDigest === binding.artifactDigest)) throw new Error(`Recorded independent review changed: ${skillId}`);
  if (sha256(readProject(binding.artifactPath)) !== binding.artifactDigest) throw new Error(`Reviewed artifact bytes changed: ${skillId}`);
  return binding;
}
