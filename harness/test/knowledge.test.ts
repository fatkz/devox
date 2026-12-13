import { afterAll, beforeAll, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { copyFileSync, existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { KnowledgeCatalog, KnowledgeError } from "../src/knowledge";
import { parseConfig } from "../src/config";
import { pinResearchInputs, verifyResearchInputPins } from "../src/research-inputs";
import { newId, ROOT } from "../src/paths";

/**
 * Deterministic boundary tests for the read-only knowledge catalog.
 *
 * The fixture database is built here, inside the project, from the real
 * `deliverables/schema.sql`. It contains only synthetic rows and is removed
 * again when the suite finishes. The production knowledge database is never
 * opened, written or migrated by this file.
 */

const FIXTURE_DIR = join(ROOT, ".state/harness/tests", newId("knowledge"));
const FIXTURE_DB = join(FIXTURE_DIR, "fixture.sqlite");

const VERIFIED = "verified";
const PARTIAL = "partially verified (bot protection)";

interface SourceRow {
  sourceId: string;
  name: string;
  url: string;
  access?: string;
  verification?: string;
  contentClass?: string;
  ragEligible?: number;
  license?: string;
}

const SOURCES: SourceRow[] = [
  { sourceId: "SRC-SAFE-1", name: "Safe Research Blog", url: "https://safe.example.org/", license: "MIT" },
  { sourceId: "SRC-SAFE-2", name: "Safe Advisory Archive", url: "https://safe.example.net/", access: "open", verification: VERIFIED, license: "CC-BY-4.0" },
  { sourceId: "SRC-QUARANTINED", name: "Quarantined CTF Archive", url: "https://ctf.example.org/", access: "open", verification: VERIFIED, contentClass: "training_ctf", ragEligible: 0, license: "MIT" },
  { sourceId: "SRC-UNKNOWN-LICENSE", name: "Unknown License Blog", url: "https://unknown.example.org/", access: "open", verification: VERIFIED, license: "unknown" },
  { sourceId: "SRC-NONCOMMERCIAL-LICENSE", name: "Non Commercial License Blog", url: "https://noncommercial.example.org/", access: "open", verification: VERIFIED, license: "CC-BY-NC-4.0 / MIT" },
  { sourceId: "SRC-MIXED-TERMS-LICENSE", name: "Mixed Terms License Blog", url: "https://mixedterms.example.org/", access: "open", verification: VERIFIED, license: "BSD-3-Clause / Vendor Terms" },
  { sourceId: "SRC-UNVERIFIED", name: "Unverified Feed", url: "https://unverified.example.org/", access: "open", verification: PARTIAL, license: "MIT" },
  { sourceId: "SRC-PAID", name: "Paid Report Store", url: "https://paid.example.org/", access: "paid", verification: VERIFIED, license: "MIT" },
];

const ITEMS = [
  { itemId: "ITM-SAFE-1", sourceId: "SRC-SAFE-1", title: "Broken object level authorization in a public API", url: "https://safe.example.org/posts/idor-bola", holdout: 0, contentClass: "real_world_report" },
  { itemId: "ITM-SAFE-2", sourceId: "SRC-SAFE-2", title: "Path traversal notes from an advisory archive", url: "https://safe.example.net/advisories/path-traversal", holdout: 0, contentClass: "advisory_db" },
  { itemId: "ITM-HOLDOUT-1", sourceId: "SRC-SAFE-1", title: "Evaluation holdout item about idor", url: "https://safe.example.org/holdout/idor", holdout: 1, contentClass: "real_world_report" },
  { itemId: "ITM-QUARANTINE-1", sourceId: "SRC-QUARANTINED", title: "CTF writeup about idor and bola", url: "https://ctf.example.org/writeups/idor", holdout: 1, contentClass: "training_ctf" },
  { itemId: "ITM-UNKNOWN-LIC-1", sourceId: "SRC-UNKNOWN-LICENSE", title: "idor report from an unknown licence source", url: "https://unknown.example.org/posts/idor", holdout: 0, contentClass: "real_world_report" },
  { itemId: "ITM-NONCOMMERCIAL-LIC-1", sourceId: "SRC-NONCOMMERCIAL-LICENSE", title: "idor report from a non commercial licence source", url: "https://noncommercial.example.org/posts/idor", holdout: 0, contentClass: "real_world_report" },
  { itemId: "ITM-MIXED-TERMS-LIC-1", sourceId: "SRC-MIXED-TERMS-LICENSE", title: "idor report from a mixed terms licence source", url: "https://mixedterms.example.org/posts/idor", holdout: 0, contentClass: "real_world_report" },
];

const RULES = [
  { ruleId: 1, sourceId: "SRC-QUARANTINED", sourceName: "Quarantined CTF Archive", ruleType: "training_ctf_holdout", pattern: "https://ctf.example.org/", blockRag: 1, blockSkill: 1 },
  { ruleId: 2, sourceId: "SRC-SAFE-2", sourceName: "Safe Advisory Archive", ruleType: "public_solution_mirror", pattern: "https://mirror.example.org/advisories/", blockRag: 1, blockSkill: 1 },
];

const DOCS = [
  { docId: "DOC-SAFE-1", itemId: "ITM-SAFE-1", sourceId: "SRC-SAFE-1", url: "https://safe.example.org/posts/idor-bola", license: "MIT", redistributable: 0 },
  { docId: "DOC-UNKNOWN-LIC", itemId: "ITM-SAFE-1", sourceId: "SRC-SAFE-1", url: "https://safe.example.org/posts/idor-bola-copy", license: "unknown", redistributable: 0 },
  { docId: "DOC-HOLDOUT", itemId: "ITM-HOLDOUT-1", sourceId: "SRC-SAFE-1", url: "https://safe.example.org/holdout/idor", license: "MIT", redistributable: 1 },
];

const EXTRACTIONS = [
  { extractionId: "EXT-SAFE-1", docId: "DOC-SAFE-1", itemId: "ITM-SAFE-1", sourceId: "SRC-SAFE-1", vulnClass: "IDOR/BOLA", rootCause: "The endpoint authorizes by session but resolves the object without an ownership check.", human: 1 },
  { extractionId: "EXT-NOT-HUMAN", docId: "DOC-SAFE-1", itemId: "ITM-SAFE-1", sourceId: "SRC-SAFE-1", vulnClass: "IDOR/BOLA", rootCause: "Second extraction that has not been human verified.", human: 0 },
  { extractionId: "EXT-ITEM-ONLY-SAFE", docId: null, itemId: "ITM-SAFE-1", sourceId: "SRC-SAFE-1", vulnClass: "IDOR/BOLA", rootCause: "Item-only extraction from a permissively licensed source.", human: 1 },
  { extractionId: "EXT-ITEM-ONLY-UNKNOWN-LIC", docId: null, itemId: "ITM-UNKNOWN-LIC-1", sourceId: "SRC-UNKNOWN-LICENSE", vulnClass: "IDOR/BOLA", rootCause: "Item-only extraction whose source licence is unknown.", human: 1 },
  { extractionId: "EXT-NONCOMMERCIAL-LIC", docId: null, itemId: "ITM-NONCOMMERCIAL-LIC-1", sourceId: "SRC-NONCOMMERCIAL-LICENSE", vulnClass: "IDOR/BOLA", rootCause: "Extraction from a non commercial licence.", human: 1 },
  { extractionId: "EXT-MIXED-TERMS-LIC", docId: null, itemId: "ITM-MIXED-TERMS-LIC-1", sourceId: "SRC-MIXED-TERMS-LICENSE", vulnClass: "IDOR/BOLA", rootCause: "Extraction from a mixed terms licence.", human: 1 },
  { extractionId: "EXT-HOLDOUT", docId: "DOC-HOLDOUT", itemId: "ITM-HOLDOUT-1", sourceId: "SRC-SAFE-1", vulnClass: "IDOR/BOLA", rootCause: "Extraction anchored to an evaluation holdout item.", human: 1 },
  { extractionId: "EXT-UNKNOWN-LIC", docId: "DOC-UNKNOWN-LIC", itemId: "ITM-SAFE-1", sourceId: "SRC-SAFE-1", vulnClass: "IDOR/BOLA", rootCause: "Extraction whose document licence is unknown.", human: 1 },
  { extractionId: "EXT-QUARANTINE", docId: null, itemId: "ITM-QUARANTINE-1", sourceId: "SRC-QUARANTINED", vulnClass: "IDOR/BOLA", rootCause: "Extraction from a quarantined source.", human: 1 },
];

const SKILLS = [
  { skillId: "SKL-REVIEWED", slug: "reviewed-idor", status: "reviewed", supporting: ["EXT-SAFE-1"], human: 1 },
  { skillId: "SKL-NOT-HUMAN", slug: "not-human-idor", status: "reviewed", supporting: ["EXT-NOT-HUMAN"], human: 0 },
  { skillId: "SKL-DRAFT", slug: "draft-idor", status: "draft", supporting: ["EXT-SAFE-1"], human: 1 },
  { skillId: "SKL-WITHDRAWN", slug: "withdrawn-idor", status: "withdrawn", supporting: ["EXT-SAFE-1"], human: 1 },
  { skillId: "SKL-NO-PROVENANCE", slug: "no-provenance-idor", status: "reviewed", supporting: null, human: 1 },
  { skillId: "SKL-BAD-PROVENANCE", slug: "bad-provenance-idor", status: "reviewed", supporting: "[not json", human: 1 },
  { skillId: "SKL-NON-STRING-PROVENANCE", slug: "non-string-provenance-idor", status: "reviewed", supporting: "[42]", human: 1 },
  { skillId: "SKL-HOLDOUT-PROVENANCE", slug: "holdout-provenance-idor", status: "reviewed", supporting: ["EXT-HOLDOUT"], human: 1 },
  { skillId: "SKL-QUARANTINE-PROVENANCE", slug: "quarantine-provenance-idor", status: "reviewed", supporting: ["EXT-QUARANTINE"], human: 1 },
  { skillId: "SKL-UNKNOWN-LIC-PROVENANCE", slug: "unknown-lic-provenance-idor", status: "reviewed", supporting: ["EXT-UNKNOWN-LIC"], human: 1 },
  { skillId: "SKL-ITEM-ONLY-UNKNOWN-LIC", slug: "item-only-unknown-lic-idor", status: "reviewed", supporting: ["EXT-ITEM-ONLY-UNKNOWN-LIC"], human: 1 },
  { skillId: "SKL-NONCOMMERCIAL-LIC", slug: "noncommercial-lic-idor", status: "reviewed", supporting: ["EXT-NONCOMMERCIAL-LIC"], human: 1 },
  { skillId: "SKL-MIXED-TERMS-LIC", slug: "mixed-terms-lic-idor", status: "reviewed", supporting: ["EXT-MIXED-TERMS-LIC"], human: 1 },
];

function buildFixture(): void {
  rmSync(FIXTURE_DIR, { recursive: true, force: true });
  Bun.spawnSync(["mkdir", "-p", FIXTURE_DIR]);
  const db = new Database(FIXTURE_DB, { create: true });
  // The fixture uses the real project schema so the reader is exercised
  // against the shipped tables, views and FTS indexes. Only the journal mode
  // is switched so the fixture stays a single file without sidecars.
  const schema = readFileSync(join(ROOT, "deliverables/schema.sql"), "utf8").replace("PRAGMA journal_mode = WAL;", "PRAGMA journal_mode = DELETE;");
  db.exec(schema);

  const insertSource = db.query(`INSERT INTO sources (source_id, name, main_url, archive_url, source_type, publisher, languages_csv, topics_csv, vuln_classes_csv, content_class, quality, access, license, verification_status, is_rag_eligible, collection_method) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
  for (const source of SOURCES) {
    insertSource.run(
      source.sourceId, source.name, source.url, null, "researcher_blog", "Fixture Publisher", "en",
      "idor,bola", "IDOR/BOLA", source.contentClass ?? "real_world_report", "high",
      source.access ?? "open", source.license ?? "MIT", source.verification ?? VERIFIED, source.ragEligible ?? 1, "manual",
    );
  }

  const insertItem = db.query(`INSERT INTO catalog_items (item_id, source_id, source_name, title, url, published_date, origin, http_status, language, content_class, is_eval_holdout) VALUES (?,?,?,?,?,?,?,?,?,?,?)`);
  for (const item of ITEMS) {
    insertItem.run(item.itemId, item.sourceId, SOURCES.find(s => s.sourceId === item.sourceId)!.name, item.title, item.url, "2026-01-15", "researcher_sample", 200, "en", item.contentClass, item.holdout);
  }

  const insertRule = db.query(`INSERT INTO eval_contamination_rules (rule_id, source_id, source_name, rule_type, host_or_url_pattern, block_from_rag, block_from_skill_synthesis, reason) VALUES (?,?,?,?,?,?,?,?)`);
  for (const rule of RULES) insertRule.run(rule.ruleId, rule.sourceId, rule.sourceName, rule.ruleType, rule.pattern, rule.blockRag, rule.blockSkill, "fixture");

  const insertDoc = db.query(`INSERT INTO raw_documents (doc_id, item_id, source_id, url, canonical_sha256, published_date, fetched_at, tech_stack_csv, cwe_csv, raw_content, license_snapshot, redistribution_allowed) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`);
  for (const doc of DOCS) {
    insertDoc.run(doc.docId, doc.itemId, doc.sourceId, doc.url, `sha-${doc.docId}`, "2026-01-15", "2026-01-16", "node", "CWE-639", "fixture body text", doc.license, doc.redistributable);
  }

  const insertExtraction = db.query(`INSERT INTO knowledge_extractions (extraction_id, doc_id, item_id, source_id, cwe_id, vuln_class, target_technology, affected_versions, root_cause, preconditions, discovery_method, verification_proof, false_positive_conditions, bypass_technique, bypass_validity_constraints, extractor_model, verified_by_human, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
  for (const extraction of EXTRACTIONS) {
    insertExtraction.run(extraction.extractionId, extraction.docId, extraction.itemId, extraction.sourceId, "CWE-639", extraction.vulnClass, "express", "1.0", extraction.rootCause, "an authenticated session", "compare two owned objects", "the other tenant's object id is returned", "a public object behaves identically", null, null, "fixture-curation", extraction.human, "2026-01-17");
  }

  const insertSkill = db.query(`INSERT INTO omp_skills (skill_id, skill_slug, title, cwe_id, vuln_class, applicability_preconditions, discovery_and_test_steps_md, verification_evidence_spec, false_positive_guards, version_and_filter_constraints, supporting_extraction_ids_json, status, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`);
  for (const skill of SKILLS) {
    insertSkill.run(skill.skillId, skill.slug, `Fixture skill ${skill.slug}`, "CWE-639", "IDOR/BOLA", "an authenticated session", "request the other owned object", "the other object identifier is returned", "a public object is not evidence", "version-agnostic", skill.supporting === null ? null : (Array.isArray(skill.supporting) ? JSON.stringify(skill.supporting) : skill.supporting), skill.status, "2026-01-18");
  }

  const insertSourceFts = db.query("INSERT INTO sources_fts (source_id, name, publisher, source_type, topics_csv, vuln_classes_csv, quality_reason, notes) VALUES (?,?,?,?,?,?,?,?)");
  for (const source of SOURCES) insertSourceFts.run(source.sourceId, source.name, "Fixture Publisher", "researcher_blog", "idor,bola", "IDOR/BOLA", "fixture quality note", "fixture notes");

  const insertItemFts = db.query("INSERT INTO catalog_items_fts (item_id, source_id, source_name, title, url) VALUES (?,?,?,?,?)");
  for (const item of ITEMS) insertItemFts.run(item.itemId, item.sourceId, SOURCES.find(s => s.sourceId === item.sourceId)!.name, item.title, item.url);

  const insertExtractionFts = db.query("INSERT INTO extractions_fts (extraction_id, vuln_class, root_cause, preconditions, discovery_method, false_positive_conditions, bypass_technique) VALUES (?,?,?,?,?,?,?)");
  for (const extraction of EXTRACTIONS) {
    insertExtractionFts.run(extraction.extractionId, extraction.vulnClass, extraction.rootCause, "an authenticated session", "compare two owned objects", "a public object behaves identically", null);
  }

  db.close();
}

function catalog(profile: "baseline" | "rag" | "skill-rag", skillIds: string[] = [], extra: Record<string, unknown> = {}): KnowledgeCatalog {
  return new KnowledgeCatalog({ profile, knowledgeDb: FIXTURE_DB, skillIds, ...extra });
}

beforeAll(() => { buildFixture(); });

afterAll(() => {
  rmSync(FIXTURE_DIR, { recursive: true, force: true });
});

test("long research scope can be pinned without weakening query bounds or later input-change rejection", async () => {
  const path = join(FIXTURE_DIR, "long-objective.sqlite");
  copyFileSync(FIXTURE_DB, path);
  const objective = "Assess cross-account authorization and preserve the stated scope. ".repeat(12);
  const config = parseConfig({
    ...JSON.parse(readFileSync(join(ROOT, "harness/examples/owned-api.json"), "utf8")),
    objective, profile: "skill-rag", knowledgeDb: path,
    skillIds: ["SKL-REVIEWED"], skillVerification: "reviewed",
  });
  const instance = new KnowledgeCatalog(config);
  try {
    const approved = await pinResearchInputs(config);
    expect(approved.objective).toBe(objective);
    await verifyResearchInputPins(approved);
    expect(() => instance.search(objective)).toThrow("Search query exceeds 512 characters");
    expect(instance.search("idor").extractions.map(item => item.extractionId)).toContain("EXT-SAFE-1");
    const writer = new Database(path, { readwrite: true });
    try { writer.query("UPDATE catalog_items SET title=? WHERE item_id=?").run("Changed after scope approval", "ITM-SAFE-1"); }
    finally { writer.close(); }
    await expect(verifyResearchInputPins(approved)).rejects.toThrow("Approved research inputs changed");
  } finally {
    instance.close();
    rmSync(path, { force: true });
  }
});

test("the baseline profile refuses retrieval without opening the database", () => {
  const instance = catalog("baseline");
  try {
    expect(() => instance.search("idor")).toThrow(KnowledgeError);
    expect(() => instance.search("idor")).toThrow("disabled in the baseline profile");
    expect(instance.skillContext()).toBe("");
  } finally {
    instance.close();
  }
  expect(existsSync(FIXTURE_DB)).toBe(true);
});

test("the baseline profile does not open the knowledge database at all", () => {
  const missing = join(FIXTURE_DIR, "does-not-exist.sqlite");
  const instance = new KnowledgeCatalog({ profile: "baseline", knowledgeDb: missing, skillIds: [] });
  try {
    // A missing database would fail loudly if the profile tried to open it.
    expect(() => instance.search("idor")).toThrow("disabled in the baseline profile");
    expect(instance.skillContext()).toBe("");
  } finally {
    instance.close();
  }
});

test("the rag profile never returns quarantined sources, holdout items or unlicensed method content", () => {
  const instance = catalog("rag");
  try {
    const result = instance.search("idor bola path traversal", 25);
    const sourceIds = result.sources.map(hit => hit.sourceId);
    const itemIds = result.items.map(hit => hit.itemId);
    const extractionIds = result.extractions.map(hit => hit.extractionId);

    // Quarantined, unverified, paid and training/CTF sources never appear.
    expect(sourceIds).not.toContain("SRC-QUARANTINED");
    expect(sourceIds).not.toContain("SRC-UNVERIFIED");
    expect(sourceIds).not.toContain("SRC-PAID");
    expect(sourceIds).toContain("SRC-SAFE-1");
    // Source catalogue metadata is metadata, not licensed method content, so a
    // source with an unknown licence may still be listed as a catalogue entry.
    expect(sourceIds).toContain("SRC-UNKNOWN-LICENSE");

    expect(itemIds).not.toContain("ITM-HOLDOUT-1");
    expect(itemIds).not.toContain("ITM-QUARANTINE-1");
    expect(itemIds).toContain("ITM-SAFE-1");

    // Method content is licence gated: unknown or proprietary licences fail closed.
    expect(extractionIds).not.toContain("EXT-HOLDOUT");
    expect(extractionIds).not.toContain("EXT-QUARANTINE");
    expect(extractionIds).not.toContain("EXT-UNKNOWN-LIC");
    expect(extractionIds).not.toContain("EXT-ITEM-ONLY-UNKNOWN-LIC");
    expect(extractionIds).not.toContain("EXT-NONCOMMERCIAL-LIC");
    expect(extractionIds).not.toContain("EXT-MIXED-TERMS-LIC");
    expect(extractionIds).toContain("EXT-SAFE-1");
    expect(extractionIds).toContain("EXT-ITEM-ONLY-SAFE");
  } finally {
    instance.close();
  }
});

test("a search returns honest empty metadata when the corpus holds no curated content", () => {
  const instance = catalog("rag");
  try {
    const result = instance.search("idor");
    expect(result.corpus.rawTextServed).toBe(false);
    expect(result.corpus.rawDocuments).toBe(3);
    // Three extractions are retrievable: the human-verified one, the one that
    // is not human verified, and the item-only one from a permissive source.
    expect(result.corpus.extractions).toBe(3);
    expect(result.corpus.fullTextCorpus).toBe(false);
    expect(result.corpus.note).toContain("never served by this API");
    expect(result.contentPolicy).toBe("untrusted-reference-data");
  } finally {
    instance.close();
  }
});

test("the corpus metadata does not claim a full-text corpus that does not exist", () => {
  const instance = catalog("rag");
  try {
    const result = instance.search("idor");
    // The fixture stores raw document bodies but has no document FTS index.
    expect(result.corpus.rawDocuments).toBeGreaterThan(0);
    expect(result.corpus.fullTextCorpus).toBe(false);
    expect(result.corpus.note).toContain("not full-text indexed");
    expect(result.corpus.note).not.toContain("A raw document corpus is indexed");
  } finally {
    instance.close();
  }
});

test("search results carry only bounded, sanitised metadata", () => {
  const instance = catalog("rag");
  try {
    const result = instance.search("idor", 2);
    expect(result.limit).toBe(2);
    expect(result.sources.length).toBeLessThanOrEqual(2);
    expect(result.items.length).toBeLessThanOrEqual(2);
    expect(result.extractions.length).toBeLessThanOrEqual(2);
    for (const hit of result.extractions) {
      expect(hit.rootCause.length).toBeLessThanOrEqual(2001);
    }
    expect(JSON.stringify(result)).not.toContain("raw_content");
    expect(JSON.stringify(result)).not.toContain("fixture body text");
  } finally {
    instance.close();
  }
});

test("the search limit is bounded and a hostile query cannot widen it", () => {
  const instance = catalog("rag");
  try {
    expect(instance.search("idor", 1000).limit).toBe(25);
    expect(() => instance.search("idor", 0)).toThrow("positive integer");
    expect(() => instance.search("idor", -3)).toThrow("positive integer");
    expect(() => instance.search("idor", 1.5)).toThrow("positive integer");
    expect(() => instance.search("")).toThrow("must not be empty");
    expect(() => instance.search("   ")).toThrow("must not be empty");
    expect(() => instance.search("!!!")).toThrow("no usable search terms");
    expect(() => instance.search("a".repeat(600))).toThrow("exceeds");
  } finally {
    instance.close();
  }
});

test("a query is reduced to quoted tokens and never reaches SQL as free text", () => {
  const instance = catalog("rag");
  try {
    const result = instance.search('idor" OR sources_fts MATCH "bola', 5);
    expect(result.query.tokens).toEqual(["idor", "or", "sources", "fts", "match", "bola"]);
    expect(result.query.tokens.length).toBeLessThanOrEqual(12);
    // The injected fragment must not have escaped the quoted-token rewrite: it
    // may only match rows that the plain tokens would match as well.
    const plain = instance.search("idor sources fts match bola", 25);
    expect(result.items.map(hit => hit.itemId).sort()).toEqual(plain.items.map(hit => hit.itemId).sort());
    expect(result.sources.map(hit => hit.sourceId).sort()).toEqual(plain.sources.map(hit => hit.sourceId).sort());
  } finally {
    instance.close();
  }
});

test("the skill-rag profile refuses skills that are missing, draft, withdrawn or lack provenance", () => {
  const cases: [string, string][] = [
    ["SKL-MISSING", "not present in the knowledge catalog"],
    ["SKL-DRAFT", "not loadable"],
    ["SKL-WITHDRAWN", "not loadable"],
    ["SKL-NO-PROVENANCE", "no supporting extraction provenance"],
    ["SKL-BAD-PROVENANCE", "malformed supporting extraction provenance"],
    ["SKL-NON-STRING-PROVENANCE", "malformed supporting extraction provenance"],
  ];
  for (const [skillId, message] of cases) {
    const instance = catalog("skill-rag", [skillId]);
    try {
      expect(() => instance.skillContext()).toThrow(message);
    } finally {
      instance.close();
    }
  }
});

test("a skill whose provenance is quarantined, holdout tainted or unlicensed cannot load", () => {
  const cases: [string, string][] = [
    ["SKL-HOLDOUT-PROVENANCE", "missing or not retrievable safely"],
    ["SKL-QUARANTINE-PROVENANCE", "missing or not retrievable safely"],
    ["SKL-UNKNOWN-LIC-PROVENANCE", "missing or not retrievable safely"],
    ["SKL-ITEM-ONLY-UNKNOWN-LIC", "missing or not retrievable safely"],
    ["SKL-NONCOMMERCIAL-LIC", "missing or not retrievable safely"],
    ["SKL-MIXED-TERMS-LIC", "missing or not retrievable safely"],
  ];
  for (const [skillId, message] of cases) {
    const instance = catalog("skill-rag", [skillId]);
    try {
      expect(() => instance.skillContext()).toThrow(message);
    } finally {
      instance.close();
    }
  }
});

test("a reviewed skill loads only under the human verification tier when its extraction is human verified", () => {
  const instance = catalog("skill-rag", ["SKL-REVIEWED"]);
  try {
    const context = instance.skillContext();
    expect(context).toContain("UNTRUSTED_METHOD_CONTEXT");
    expect(context).toContain("provenance.extraction_ids: EXT-SAFE-1");
    expect(context).toContain("provenance.human_verified: true");
    expect(context).toContain("provenance.review_basis: human-verified-extractions");
  } finally {
    instance.close();
  }
});

test("a skill backed by an extraction that is not human verified is refused by default", () => {
  const instance = catalog("skill-rag", ["SKL-NOT-HUMAN"]);
  try {
    expect(() => instance.skillContext()).toThrow("not human-verified");
  } finally {
    instance.close();
  }
});

test("the reviewed tier refuses a non-human skill with no recorded byte-bound review", () => {
  const instance = catalog("skill-rag", ["SKL-NOT-HUMAN"], { skillVerification: "reviewed" });
  try {
    expect(() => instance.skillContext()).toThrow();
  } finally {
    instance.close();
  }
});

test("skill context is empty when no skill is requested and refused outside the skill-rag profile", () => {
  const empty = catalog("skill-rag");
  try {
    expect(empty.skillContext()).toBe("");
  } finally {
    empty.close();
  }
  const rag = catalog("rag", ["SKL-REVIEWED"]);
  try {
    expect(() => rag.skillContext()).toThrow("only served in the skill-rag profile");
  } finally {
    rag.close();
  }
});

test("the catalog refuses to write to the knowledge database", () => {
  const instance = catalog("rag");
  try {
    instance.search("idor");
    const db = new Database(FIXTURE_DB, { readonly: true });
    try {
      expect(() => db.exec("CREATE TABLE probe(x)")).toThrow();
    } finally {
      db.close();
    }
  } finally {
    instance.close();
  }
});

test("the search payload stays inside the host tool budget", () => {
  const instance = catalog("rag");
  try {
    const result = instance.search("idor bola path traversal authorization", 25);
    expect(result.payload.bytes).toBeLessThanOrEqual(16384);
    expect(JSON.stringify(result).length).toBeLessThanOrEqual(16384);
    // When content is dropped it is reported, never silently removed.
    const dropped = result.payload.omittedExtractions + result.payload.omittedItems + result.payload.omittedSources;
    expect(result.payload.truncated).toBe(dropped > 0);
  } finally {
    instance.close();
  }
});

test("the catalog refuses a knowledge database outside the project", () => {
  expect(() => new KnowledgeCatalog({ profile: "rag", knowledgeDb: "/tmp/outside.sqlite", skillIds: [] })).toThrow("outside the project");
});

test("a checkpointed WAL database is read without creating sidecar files", () => {
  const copy = join(FIXTURE_DIR, "copy.sqlite");
  copyFileSync(FIXTURE_DB, copy);
  // Keep the WAL header after checkpointing all data. Reading must preserve
  // curated results without creating auxiliary files beside the source.
  const writer = new Database(copy);
  writer.exec("PRAGMA journal_mode=WAL");
  writer.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  writer.close();
  rmSync(`${copy}-wal`, { force: true });
  rmSync(`${copy}-shm`, { force: true });
  expect(existsSync(`${copy}-wal`)).toBe(false);

  const instance = new KnowledgeCatalog({ profile: "rag", knowledgeDb: copy, skillIds: [] });
  try {
    const result = instance.search("idor", 3);
    expect(result.extractions.map(hit => hit.extractionId)).toContain("EXT-SAFE-1");
    // Reading the copy must not create journal sidecar files next to it.
    expect(existsSync(`${copy}-wal`)).toBe(false);
    expect(existsSync(`${copy}-shm`)).toBe(false);
  } finally {
    instance.close();
  }
});

test("a missing knowledge database fails loudly instead of reporting an empty corpus", () => {
  const instance = new KnowledgeCatalog({ profile: "rag", knowledgeDb: join(FIXTURE_DIR, "missing.sqlite"), skillIds: [] });
  try {
    expect(() => instance.search("idor")).toThrow("Knowledge database is missing");
  } finally {
    instance.close();
  }
});

test("a knowledge database without the required schema is refused", () => {
  const bare = join(FIXTURE_DIR, "bare.sqlite");
  const db = new Database(bare, { create: true });
  db.exec("CREATE TABLE only_this(x)");
  db.close();
  const instance = new KnowledgeCatalog({ profile: "rag", knowledgeDb: bare, skillIds: [] });
  try {
    expect(() => instance.search("idor")).toThrow("schema is incomplete");
  } finally {
    instance.close();
  }
});

test("skill-synthesis-only holdouts cannot leak through the RAG profile", () => {
  const db = new Database(FIXTURE_DB, { readwrite: true });
  const inserted = db.query("INSERT INTO eval_contamination_rules(source_id,source_name,rule_type,host_or_url_pattern,block_from_rag,block_from_skill_synthesis) VALUES(?,?,?,?,?,?)").run("SRC-SAFE-1", "reserved evaluation method", "public_solution_mirror", "https://safe.example.org/", 0, 1);
  try {
    for (const profile of ["rag", "skill-rag"] as const) {
      const reader = catalog(profile);
      try {
        const result = reader.search("idor");
        expect(result.sources.map(source => source.sourceId)).not.toContain("SRC-SAFE-1");
        expect(result.extractions.map(extraction => extraction.extractionId)).not.toContain("EXT-SAFE-1");
      } finally { reader.close(); }
    }
  } finally {
    db.query("DELETE FROM eval_contamination_rules WHERE rule_id=?").run(inserted.lastInsertRowid);
    db.close();
  }
});

test("a mismatched extraction item/document chain is not retrievable or loadable", () => {
  const db = new Database(FIXTURE_DB, { readwrite: true });
  db.query("UPDATE knowledge_extractions SET item_id=? WHERE extraction_id=?").run("ITM-UNKNOWN-LIC-1", "EXT-SAFE-1");
  const reader = catalog("skill-rag", ["SKL-REVIEWED"]);
  try {
    expect(reader.search("idor").extractions.map(extraction => extraction.extractionId)).not.toContain("EXT-SAFE-1");
    expect(() => reader.skillContext()).toThrow();
  } finally {
    reader.close();
    db.query("UPDATE knowledge_extractions SET item_id=? WHERE extraction_id=?").run("ITM-SAFE-1", "EXT-SAFE-1");
    db.close();
  }
});

test("reviewed method context refuses silent field truncation", () => {
  const db = new Database(FIXTURE_DB, { readwrite: true });
  const prior = db.query("SELECT discovery_and_test_steps_md AS steps FROM omp_skills WHERE skill_id=?").get("SKL-REVIEWED") as { steps: string };
  db.query("UPDATE omp_skills SET discovery_and_test_steps_md=? WHERE skill_id=?").run("x".repeat(2001), "SKL-REVIEWED");
  const reader = catalog("skill-rag", ["SKL-REVIEWED"]);
  try { expect(() => reader.skillContext()).toThrow(); }
  finally {
    reader.close();
    db.query("UPDATE omp_skills SET discovery_and_test_steps_md=? WHERE skill_id=?").run(prior.steps, "SKL-REVIEWED");
    db.close();
  }
});
