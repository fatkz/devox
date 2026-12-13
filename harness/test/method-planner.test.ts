import { afterEach, beforeEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { KnowledgeCatalog, type KnowledgeCatalogConfig } from "../src/knowledge";
import { planMethods, type ApplicationFeature } from "../src/method-planner";
import { inside, newId, readProject, ROOT, sha256, writeJson } from "../src/paths";
import { loadPilotCorpus, pilotArtifactDigests, publishPilotSkills, runKnowledgePilot } from "../src/pilot";

let work: string;
let database: string;

function config(profile: "baseline" | "rag" | "skill-rag" = "skill-rag", ids: string[] = [], tier: "human" | "reviewed" = "human"): KnowledgeCatalogConfig {
  return { profile, knowledgeDb: database, skillIds: ids, skillVerification: tier };
}
function seedMethod(db: Database, id: string, title: string, options: { status?: string; human?: number; license?: string; holdout?: number; technology?: string } = {}): void {
  db.query("INSERT INTO sources(source_id,name,main_url,source_type,content_class,access,verification_status,is_rag_eligible,license) VALUES(?,?,?,?,?,?,?,?,?)")
    .run(`SRC-${id}`, `Synthetic source ${id}`, `https://${id.toLowerCase()}.fixture.invalid`, "methodology", "methodology_guide", "open", "verified", 1, options.license ?? "MIT");
  db.query("INSERT INTO catalog_items(item_id,source_id,title,url,is_eval_holdout) VALUES(?,?,?,?,?)")
    .run(`ITM-${id}`, `SRC-${id}`, title, `https://${id.toLowerCase()}.fixture.invalid/method`, options.holdout ?? 0);
  db.query("INSERT INTO knowledge_extractions(extraction_id,item_id,source_id,vuln_class,root_cause,preconditions,discovery_method,verification_proof,false_positive_conditions,target_technology,verified_by_human) VALUES(?,?,?,?,?,?,?,?,?,?,?)")
    .run(`EXT-${id}`, `ITM-${id}`, `SRC-${id}`, title, "synthetic root", "owned accounts", "SYNTHETIC_PRIVATE_PROCEDURE_REFERENCE_ONLY", "protected witness", "public object", options.technology ?? "not stated in source", options.human ?? 1);
  db.query("INSERT INTO omp_skills(skill_id,skill_slug,title,vuln_class,applicability_preconditions,discovery_and_test_steps_md,verification_evidence_spec,false_positive_guards,version_and_filter_constraints,supporting_extraction_ids_json,status) VALUES(?,?,?,?,?,?,?,?,?,?,?)")
    .run(`SKL-${id}`, `method-${id.toLowerCase()}`, title, title, "owned accounts", "SYNTHETIC_PRIVATE_PROCEDURE_REFERENCE_ONLY", "protected witness", "public object", "synthetic fixture; no product version claim", JSON.stringify([`EXT-${id}`]), options.status ?? "reviewed");
}
beforeEach(() => {
  work = join(ROOT, ".state/harness/tests", newId("method_planner"));
  mkdirSync(work, { recursive: true }); database = join(work, "knowledge.sqlite");
  const db = new Database(database, { create: true });
  try {
    db.exec(readProject("deliverables/schema.sql").replace("PRAGMA journal_mode = WAL;", "PRAGMA journal_mode = DELETE;"));
    seedMethod(db, "BOLA", "Object-level authorization (BOLA / IDOR)");
    seedMethod(db, "BFLA", "Function-level authorization (BFLA)");
    seedMethod(db, "TENANT", "Cross-tenant and field-level authorization");
    seedMethod(db, "FLOW", "Multi-step workflow prerequisite checks");
    seedMethod(db, "SESSION", "Session authentication and reauthentication");
    seedMethod(db, "DJANGO", "Object identifiers in a Django API", { technology: "Django" });
    seedMethod(db, "HOLDOUT", "Object-level authorization (BOLA / IDOR)", { holdout: 1 });
    seedMethod(db, "UNKNOWNLIC", "Object-level authorization (BOLA / IDOR)", { license: "unknown" });
    seedMethod(db, "DRAFT", "Object-level authorization (BOLA / IDOR)", { status: "draft" });
    seedMethod(db, "WITHDRAWN", "Object-level authorization (BOLA / IDOR)", { status: "withdrawn" });
    seedMethod(db, "NOHUMAN", "Object-level authorization (BOLA / IDOR)", { status: "published", human: 0 });
    seedMethod(db, "QUARANTINE", "Object-level authorization (BOLA / IDOR)");
    db.query("INSERT INTO eval_contamination_rules(source_id,source_name,rule_type,host_or_url_pattern,block_from_rag,block_from_skill_synthesis) VALUES(?,?,?,?,?,?)")
      .run("SRC-QUARANTINE", "Synthetic evaluation method", "public_solution_mirror", "https://quarantine.fixture.invalid/", 0, 1);
  } finally { db.close(); }
});
afterEach(() => rmSync(work, { recursive: true, force: true }));

test("baseline planning returns disabled without opening a missing knowledge database", () => {
  const value = planMethods({ ...config("baseline"), knowledgeDb: join(work, "absent.sqlite") }, { features: ["object-identifiers"] });
  expect(value.state).toBe("disabled");
  expect(value.recommendations).toHaveLength(0);
  expect(value.recommendedContextDigest).toBe(null);
});

test("operator features rank admitted methods without automatic selection or raw context", () => {
  const before = config("rag"); const preserved = JSON.stringify(before);
  const value = planMethods(before, { features: ["privileged-functions", "multi-tenant", "field-authorization"] });
  expect(value.state).toBe("ready");
  expect(value.recommendations[0].skillId).toBe("SKL-TENANT");
  expect(value.recommendedSkillIds).toEqual(["SKL-TENANT", "SKL-BFLA"]);
  expect(value.selectedForExecution).toBe(false);
  expect(value.profile).toBe("rag");
  expect(value.declaration.evidenceBasis).toBe("operator-declared-not-observed");
  expect(JSON.stringify(before)).toBe(preserved);
  expect(JSON.stringify(value)).not.toContain("SYNTHETIC_PRIVATE_PROCEDURE_REFERENCE_ONLY");
});

test("draft, withdrawn, unlicensed, holdout, skill-only quarantine and unverified rows cannot be recommended", () => {
  const value = planMethods(config(), { features: ["object-identifiers"] });
  expect(value.recommendedSkillIds).toEqual(["SKL-BOLA", "SKL-DJANGO"]);
  expect(value.scan.admissionRejected).toBe(4);
  expect(value.recommendations.every(row => row.provenance.humanVerified)).toBe(true);
  const explicit = planMethods(config("skill-rag", ["SKL-DRAFT", "SKL-WITHDRAWN"]), { features: ["object-identifiers"] });
  expect(explicit.state).toBe("no-match");
  expect(explicit.scan.admissionRejected).toBe(2);
});

test("unrecorded AI review is refused even with a published status and reviewed opt-in", () => {
  const value = planMethods(config("skill-rag", ["SKL-NOHUMAN"], "reviewed"), { features: ["object-identifiers"] });
  expect(value.state).toBe("no-match");
  expect(value.scan.admissionRejected).toBe(1);
});

test("technology associations are hints and cannot manufacture feature or version applicability", () => {
  const go = planMethods(config(), { features: ["object-identifiers"], technologies: ["Go"] });
  expect(go.recommendations.find(row => row.skillId === "SKL-DJANGO")!.technologyHints.matchedStoredMetadata).toEqual([]);
  const django = planMethods(config(), { features: ["object-identifiers"], technologies: ["Django"] });
  expect(django.recommendations[0].skillId).toBe("SKL-DJANGO");
  expect(django.recommendations[0].technologyHints.matchedStoredMetadata).toEqual(["Django"]);
  expect(django.recommendations[0].applicability.compatibility).toBe("not-established");
  const workflow = planMethods(config("skill-rag", ["SKL-DJANGO"]), { features: ["multi-step-workflow"], technologies: ["Django"] });
  expect(workflow.state).toBe("no-match");
});

test("context digests identify exactly the reader's ordered explicit method selection", () => {
  const value = planMethods(config(), { features: ["object-identifiers"], limit: 1 });
  expect(value.scan.omittedByLimit).toBe(1);
  const reader = new KnowledgeCatalog(config("skill-rag", value.recommendedSkillIds));
  try {
    expect(value.recommendedContextDigest).toBe(sha256(reader.skillContext()));
    expect(value.recommendations[0].contextDigest).toBe(value.recommendedContextDigest);
  } finally { reader.close(); }
  expect(value.recommendations[0].provenance.sourceIds).toEqual(["SRC-BOLA"]);
  expect(value.recommendations[0].provenance.extractionIds).toEqual(["EXT-BOLA"]);
});

test("planning is readonly and deterministic for identical declarations and catalog bytes", () => {
  const before = sha256(readFileSync(database));
  const input = { features: ["object-identifiers", "session-authentication"] as ApplicationFeature[] };
  const first = planMethods(config(), input);
  const second = planMethods(config(), input);
  expect(first).toEqual(second);
  expect(sha256(readFileSync(database))).toBe(before);
});

test("a concurrent committed knowledge edit invalidates the whole recommendation plan", () => {
  const original = KnowledgeCatalog.prototype.skillContext;
  let edited = false;
  KnowledgeCatalog.prototype.skillContext = function () {
    const context = original.call(this);
    if (!edited && context) {
      const writer = new Database(database, { readwrite: true });
      try { writer.exec("UPDATE knowledge_extractions SET root_cause='concurrent committed revision' WHERE extraction_id='EXT-BOLA'"); }
      finally { writer.close(); }
      edited = true;
    }
    return context;
  };
  try {
    expect(() => planMethods(config(), { features: ["object-identifiers"] })).toThrow("Knowledge database changed during method planning");
    expect(edited).toBe(true);
  } finally { KnowledgeCatalog.prototype.skillContext = original; }
});

test("unsupported features, terminal escapes and unbounded result requests are rejected", () => {
  expect(() => planMethods(config(), { features: ["anything"] as ApplicationFeature[] })).toThrow();
  expect(() => planMethods(config(), { features: [] })).toThrow();
  expect(() => planMethods(config(), { features: ["object-identifiers"], technologies: ["\u001b[2J"] })).toThrow();
  for (const limit of [0, 13, 1.1]) expect(() => planMethods(config(), { features: ["object-identifiers"], limit })).toThrow();
});

test("real pilot review publication admits exact AI-reviewed bytes without upgrading human verification", async () => {
  const paths = { database: join(work, "pilot.sqlite"), backupDir: join(work, "backups"), auditDir: join(work, "audit"),
    artifactDir: join(work, "artifacts"), skillDir: join(work, "skills"), reviews: join(work, "reviews.json") };
  const db = new Database(paths.database, { create: true });
  try {
    db.exec(readProject("deliverables/schema.sql"));
    for (const source of loadPilotCorpus().manifest.sources) {
      db.query("INSERT INTO sources(source_id,name,main_url,archive_url,source_type,content_class,access,verification_status,is_rag_eligible,license) VALUES(?,?,?,?,?,?,?,?,?,?)")
        .run(source.source_id, source.source_name, source.canonical_url, source.repository, "methodology", "methodology_guide", "open", "verified", 1, source.license_spdx);
    }
  } finally { db.close(); }
  await runKnowledgePilot(paths);
  const digests = pilotArtifactDigests(loadPilotCorpus());
  writeJson(paths.reviews, { schema_version: 1, kind: "harness-knowledge-pilot-reviews", reviews: [{ reviewId: "synthetic-review-fixture", reviewer: "synthetic-fixture-reviewer", decidedAt: "2026-10-25", releaseDigest: digests.releaseDigest, skills: digests.skills, note: "Synthetic offline gate regression, not a new real review" }] });
  expect((await publishPilotSkills(digests.releaseDigest, "synthetic-fixture-reviewer", paths)).status).toBe("published");
  const cfg: KnowledgeCatalogConfig = { profile: "skill-rag", knowledgeDb: paths.database, skillIds: [], skillVerification: "reviewed" };
  const value = planMethods(cfg, { features: ["object-identifiers", "privileged-functions", "multi-tenant"] });
  expect(value.state).toBe("ready");
  expect(value.recommendations).toHaveLength(3);
  expect(value.recommendations.every(row => !row.provenance.humanVerified && row.provenance.admissionTier === "reviewed")).toBe(true);
  expect(value.recommendations.every(row => row.technologyHints.matchedStoredMetadata.length === 0)).toBe(true);
  expect(planMethods({ ...cfg, skillVerification: "human" }, { features: ["object-identifiers"] }).state).toBe("no-match");
  const target = value.recommendations[0];
  writeJson(join(paths.skillDir, target.slug, "SKILL.md"), { modified: true });
  const changed = planMethods({ ...cfg, skillIds: [target.skillId] }, { features: ["object-identifiers", "privileged-functions", "multi-tenant"] });
  expect(changed.state).toBe("no-match");
  expect(changed.scan.admissionRejected).toBe(1);
  // The production database was never opened; only this temporary fixture was mutated.
  expect(inside(paths.database)).toBe(paths.database);
});
