import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { newId, ROOT, sha256, writeJson } from "../src/paths";
import { loadPilotCorpus, pilotArtifactDigests, publishPilotSkills, runKnowledgePilot } from "../src/pilot";
import { KnowledgeCatalog } from "../src/knowledge";

const WORK = `.state/harness/tests/${newId("pilot")}`;
const DB = join(WORK, "test.db");
const PATHS = {
  database: DB,
  backupDir: join(WORK, "backups"),
  auditDir: join(WORK, "audit"),
  artifactDir: join(WORK, "artifacts"),
  skillDir: join(WORK, "skills"),
  reviews: join(WORK, "reviews/reviews.json"),
};

function seedDatabase(): void {
  mkdirSync(join(ROOT, WORK), { recursive: true });
  const db = new Database(join(ROOT, DB), { create: true });
  try {
    db.exec(readFileSync(join(ROOT, "deliverables/schema.sql"), "utf8"));
    const insert = db.query("INSERT INTO sources(source_id,name,main_url,archive_url,source_type,content_class,access,verification_status,is_rag_eligible,license) VALUES(?,?,?,?,?,?,?,?,?,?)");
    for (const source of loadPilotCorpus().manifest.sources) {
      insert.run(source.source_id, source.source_name, source.canonical_url, source.repository, "methodology", "methodology_guide", "open", "verified", 1, source.license_spdx);
    }
  } finally { db.close(); }
}

function count(db: Database, table: string): number {
  const row = db.query(`SELECT COUNT(*) AS c FROM ${table}`).get();
  return Number(row?.c ?? 0);
}

function approve(digest?: string): ReturnType<typeof pilotArtifactDigests> {
  const digests = pilotArtifactDigests(loadPilotCorpus());
  writeJson(PATHS.reviews, { schema_version: 1, kind: "harness-knowledge-pilot-reviews", reviews: [{
    reviewId: "rev-boundary", reviewer: "reviewer-a", decidedAt: "2026-10-25",
    releaseDigest: digest ?? digests.releaseDigest, skills: digests.skills, note: "synthetic test review",
  }] });
  return digests;
}

function change(sql: string): void {
  const db = new Database(join(ROOT, DB), { readwrite: true });
  try { db.exec(sql); } finally { db.close(); }
}

function reviewedContext(): string {
  const reader = new KnowledgeCatalog({ profile: "skill-rag", knowledgeDb: DB,
    skillIds: ["pilot-bola-object-authorization"], skillVerification: "reviewed" });
  try { return reader.skillContext(); } finally { reader.close(); }
}


describe("pilot ingestion", () => {
  beforeEach(() => {
    rmSync(join(ROOT, WORK), { recursive: true, force: true });
    seedDatabase();
  });
  afterEach(() => {
    rmSync(join(ROOT, WORK), { recursive: true, force: true });
  });

  test("writes documents, extractions and draft skills in one transaction", async () => {
    const result = await runKnowledgePilot(PATHS);
    expect(result.status).toBe("completed");
    expect(result.documents).toHaveLength(3);
    expect(result.extractions).toHaveLength(3);
    expect(result.skills).toHaveLength(3);

    const db = new Database(join(ROOT, DB), { readonly: true });
    try {
      expect(count(db, "raw_documents")).toBe(3);
      expect(count(db, "knowledge_extractions")).toBe(3);
      expect(count(db, "omp_skills")).toBe(3);
      expect(count(db, "catalog_items_fts")).toBe(count(db, "catalog_items"));
      expect(count(db, "extractions_fts")).toBe(count(db, "knowledge_extractions"));
      const statuses = db.query("SELECT status FROM omp_skills").all() as { status: string }[];
      expect(statuses.every(row => row.status === "draft")).toBe(true);
      const verified = db.query("SELECT verified_by_human FROM knowledge_extractions").all() as { verified_by_human: number }[];
      expect(verified.every(row => Number(row.verified_by_human) === 0)).toBe(true);
      const extractors = db.query("SELECT DISTINCT extractor_model FROM knowledge_extractions").all() as { extractor_model: string }[];
      expect(extractors.map(row => row.extractor_model)).toEqual(["manual-curation@knowledge-pilot"]);
    } finally {
      db.close();
    }
  });

  test("is idempotent across repeated runs", async () => {
    await runKnowledgePilot(PATHS);
    const second = await runKnowledgePilot(PATHS);
    expect(second.documents.every(document => !document.inserted)).toBe(true);
    expect(second.extractions.every(extraction => !extraction.inserted)).toBe(true);

    const db = new Database(join(ROOT, DB), { readonly: true });
    try {
      expect(count(db, "raw_documents")).toBe(3);
      expect(count(db, "knowledge_extractions")).toBe(3);
      expect(count(db, "omp_skills")).toBe(3);
    } finally {
      db.close();
    }
  });

  test("takes a project-local backup before mutating", async () => {
    const result = await runKnowledgePilot(PATHS);
    expect(existsSync(result.backup.path)).toBe(true);
    const backup = new Database(result.backup.path, { readonly: true });
    try {
      expect(count(backup, "raw_documents")).toBe(0);
      expect(count(backup, "knowledge_extractions")).toBe(0);
    } finally {
      backup.close();
    }
  });

  test("writes no loadable skill and no publication record", async () => {
    await runKnowledgePilot(PATHS);
    expect(existsSync(join(ROOT, PATHS.skillDir))).toBe(false);
  });
});

describe("pilot publication", () => {
  beforeEach(async () => {
    rmSync(join(ROOT, WORK), { recursive: true, force: true });
    seedDatabase();
    await runKnowledgePilot(PATHS);
  });
  afterEach(() => {
    rmSync(join(ROOT, WORK), { recursive: true, force: true });
  });

  test("rejects an arbitrary recorded release digest even with correct per-skill hashes", async () => {
    approve("0".repeat(64));
    const result = await publishPilotSkills("0".repeat(64), "reviewer-a", PATHS);
    expect(result.status).toBe("rejected");
    expect(result.published).toHaveLength(0);
    expect(existsSync(join(ROOT, PATHS.skillDir))).toBe(false);
  });

  test("rejects the whole release when a required pilot row is missing", async () => {
    const digests = approve();
    change("DELETE FROM omp_skills WHERE skill_slug='pilot-bfla-function-authorization'");
    const result = await publishPilotSkills(digests.releaseDigest, "reviewer-a", PATHS);
    expect(result.status).toBe("rejected");
    expect(result.published).toHaveLength(0);
    expect(existsSync(join(ROOT, PATHS.skillDir))).toBe(false);
  });

  test("rejects changed skill metadata and substituted supporting lineage", async () => {
    const digests = approve();
    change(`UPDATE omp_skills SET title='Unreviewed title', cwe_id='CWE-79',
      supporting_extraction_ids_json='["ext_pilot_bfla_0001"]' WHERE skill_slug='pilot-bola-object-authorization'`);
    const result = await publishPilotSkills(digests.releaseDigest, "reviewer-a", PATHS);
    expect(result.status).toBe("rejected");
    expect(result.published).toHaveLength(0);
  });

  test("rejects substituted supporting lineage even when skill text is unchanged", async () => {
    const digests = approve();
    change(`UPDATE omp_skills SET supporting_extraction_ids_json='["ext_pilot_bfla_0001"]' WHERE skill_slug='pilot-bola-object-authorization'`);
    expect((await publishPilotSkills(digests.releaseDigest, "reviewer-a", PATHS)).status).toBe("rejected");
  });

  test("rejects unreviewed extraction procedure even when its root cause is unchanged", async () => {
    const digests = approve();
    change("UPDATE knowledge_extractions SET discovery_method='unreviewed procedure' WHERE extraction_id='ext_pilot_bola_0001'");
    const result = await publishPilotSkills(digests.releaseDigest, "reviewer-a", PATHS);
    expect(result.status).toBe("rejected");
    expect(result.published).toHaveLength(0);
  });

  test("rejects changed stored source bytes despite an unchanged claimed document hash", async () => {
    const digests = approve();
    change("UPDATE raw_documents SET raw_content='different pinned source bytes' WHERE doc_id=(SELECT doc_id FROM knowledge_extractions WHERE extraction_id='ext_pilot_bola_0001')");
    const result = await publishPilotSkills(digests.releaseDigest, "reviewer-a", PATHS);
    expect(result.status).toBe("rejected");
    expect(result.published).toHaveLength(0);
  });

  test("reviewed loading detects row and extraction changes after publication", async () => {
    const digests = approve();
    expect((await publishPilotSkills(digests.releaseDigest, "reviewer-a", PATHS)).status).toBe("published");
    const context = reviewedContext();
    expect(context).toContain("provenance.human_verified: false");
    expect(context).toContain("provenance.review_basis: independent-review-without-human-verification");
    change("UPDATE omp_skills SET title='changed after review' WHERE skill_slug='pilot-bola-object-authorization'");
    expect(() => reviewedContext()).toThrow();
  });

  test("reviewed loading rejects modified published artifact bytes", async () => {
    const digests = approve();
    expect((await publishPilotSkills(digests.releaseDigest, "reviewer-a", PATHS)).status).toBe("published");
    writeJson(join(PATHS.skillDir, "pilot-bola-object-authorization", "SKILL.md"), { changed: true });
    expect(() => reviewedContext()).toThrow();
  });

  test("reviewed loading rejects changed extraction proof after publication", async () => {
    const digests = approve();
    await publishPilotSkills(digests.releaseDigest, "reviewer-a", PATHS);
    change("UPDATE knowledge_extractions SET verification_proof='unreviewed proof' WHERE extraction_id='ext_pilot_bola_0001'");
    expect(() => reviewedContext()).toThrow();
  });

  test("reviewed loading refuses a revoked review record", async () => {
    const digests = approve();
    await publishPilotSkills(digests.releaseDigest, "reviewer-a", PATHS);
    writeJson(PATHS.reviews, { schema_version: 1, kind: "harness-knowledge-pilot-reviews", reviews: [] });
    expect(() => reviewedContext()).toThrow();
  });

  test("an artifact write failure leaves every skill as a draft", async () => {
    const digests = approve();
    writeJson(PATHS.skillDir, { blocksDirectory: true });
    expect((await publishPilotSkills(digests.releaseDigest, "reviewer-a", PATHS)).status).toBe("rejected");
    const db = new Database(join(ROOT, DB), { readonly: true });
    try { expect(db.query("SELECT status FROM omp_skills WHERE status <> 'draft'").all()).toHaveLength(0); }
    finally { db.close(); }
  });

  test("refuses a release with no recorded review", async () => {
    const digests = pilotArtifactDigests(loadPilotCorpus());
    const result = await publishPilotSkills(digests.releaseDigest, "reviewer-a", PATHS);
    expect(result.status).toBe("rejected");
    expect(result.published).toHaveLength(0);
  });

  test("refuses a digest that is not a sha256 hex string", async () => {
    const result = await publishPilotSkills("not-a-digest", "reviewer-a", PATHS);
    expect(result.status).toBe("rejected");
  });

  test("refuses the whole release when one artifact digest does not match", async () => {
    const digests = pilotArtifactDigests(loadPilotCorpus());
    writeJson(PATHS.reviews, {
      schema_version: 1,
      kind: "harness-knowledge-pilot-reviews",
      reviews: [{
        reviewId: "rev-1",
        reviewer: "reviewer-a",
        decidedAt: "2026-10-25",
        releaseDigest: digests.releaseDigest,
        skills: digests.skills.map(skill => ({
          skillSlug: skill.skillSlug,
          artifactDigest: skill.skillSlug === digests.skills[0].skillSlug ? "0".repeat(64) : skill.artifactDigest,
        })),
        note: "tampered",
      }],
    });
    const result = await publishPilotSkills(digests.releaseDigest, "reviewer-a", PATHS);
    expect(result.status).toBe("rejected");
    expect(result.published).toHaveLength(0);
    expect(result.reasons.length).toBeGreaterThan(0);
    expect(existsSync(join(ROOT, PATHS.skillDir))).toBe(false);

    const db = new Database(join(ROOT, DB), { readonly: true });
    try {
      const statuses = db.query("SELECT status FROM omp_skills").all() as { status: string }[];
      expect(statuses.every(row => row.status === "draft")).toBe(true);
    } finally {
      db.close();
    }
  });

  test("refuses ambiguous duplicate review decisions", async () => {
    const digests = approve();
    const file = JSON.parse(readFileSync(join(ROOT, PATHS.reviews), "utf8"));
    file.reviews.push({ ...file.reviews[0], reviewId: "second-decision" });
    writeJson(PATHS.reviews, file);
    expect((await publishPilotSkills(digests.releaseDigest, "reviewer-a", PATHS)).status).toBe("rejected");
  });

  test("non-rendered extraction changes invalidate the artifact approval", () => {
    const corpus = loadPilotCorpus();
    const prior = pilotArtifactDigests(corpus).releaseDigest;
    corpus.extractions[0].root_cause += " changed after review";
    expect(pilotArtifactDigests(corpus).releaseDigest).not.toBe(prior);
  });

  test("publishes the reviewed release and records the review", async () => {
    const digests = pilotArtifactDigests(loadPilotCorpus());
    writeJson(PATHS.reviews, {
      schema_version: 1,
      kind: "harness-knowledge-pilot-reviews",
      reviews: [{
        reviewId: "rev-2",
        reviewer: "reviewer-a",
        decidedAt: "2026-10-25",
        releaseDigest: digests.releaseDigest,
        skills: digests.skills,
        note: "reviewed",
      }],
    });
    const result = await publishPilotSkills(digests.releaseDigest, "reviewer-a", PATHS);
    expect(result.status).toBe("published");
    expect(result.published).toHaveLength(3);
    for (const entry of result.published) {
      const written = readFileSync(join(ROOT, entry.path), "utf8");
      expect(written.length).toBeGreaterThan(0);
    }

    const db = new Database(join(ROOT, DB), { readonly: true });
    try {
      const statuses = db.query("SELECT status FROM omp_skills").all() as { status: string }[];
      expect(statuses.every(row => row.status === "published")).toBe(true);
      const verified = db.query("SELECT verified_by_human FROM knowledge_extractions").all() as { verified_by_human: number }[];
      expect(verified.every(row => Number(row.verified_by_human) === 0)).toBe(true);
    } finally {
      db.close();
    }
  });

  test("the published artifact bytes match the digest the reviewer approved", async () => {
    const digests = pilotArtifactDigests(loadPilotCorpus());
    writeJson(PATHS.reviews, {
      schema_version: 1,
      kind: "harness-knowledge-pilot-reviews",
      reviews: [{
        reviewId: "rev-3",
        reviewer: "reviewer-a",
        decidedAt: "2026-10-25",
        releaseDigest: digests.releaseDigest,
        skills: digests.skills,
        note: "reviewed",
      }],
    });
    const result = await publishPilotSkills(digests.releaseDigest, "reviewer-a", PATHS);
    const approved = new Map(digests.skills.map(skill => [skill.skillSlug, skill.artifactDigest]));
    for (const entry of result.published) {
      const bytes = readFileSync(join(ROOT, entry.path), "utf8");
      expect(sha256(bytes)).toBe(approved.get(entry.slug));
    }
  });
});


describe("pilot reader-policy cutover", () => {
  beforeEach(seedDatabase);
  afterEach(() => rmSync(join(ROOT, WORK), { recursive: true, force: true }));

  test("a source that is no longer open is refused before any import", async () => {
    const db = new Database(join(ROOT, DB), { readwrite: true });
    db.query("UPDATE sources SET access='restricted' WHERE source_id=?").run(loadPilotCorpus().manifest.sources[0].source_id);
    db.close();
    await expect(runKnowledgePilot(PATHS)).rejects.toThrow();
    const verify = new Database(join(ROOT, DB), { readonly: true });
    try { expect(count(verify, "raw_documents")).toBe(0); } finally { verify.close(); }
  });

  test("a document URL holdout rolls back the entire staged release", async () => {
    const db = new Database(join(ROOT, DB), { readwrite: true });
    const blocked = loadPilotCorpus().manifest.sources[0].documents[0].canonical_url;
    db.query("INSERT INTO eval_contamination_rules(source_name,rule_type,host_or_url_pattern,block_from_rag,block_from_skill_synthesis) VALUES(?,?,?,?,?)").run("reserved evaluation URL", "public_solution_mirror", blocked, 1, 1);
    db.close();
    await expect(runKnowledgePilot(PATHS)).rejects.toThrow();
    const verify = new Database(join(ROOT, DB), { readonly: true });
    try {
      expect(count(verify, "catalog_items")).toBe(0);
      expect(count(verify, "raw_documents")).toBe(0);
      expect(count(verify, "knowledge_extractions")).toBe(0);
      expect(count(verify, "omp_skills")).toBe(0);
    } finally { verify.close(); }
  });
});
