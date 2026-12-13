import { afterEach, beforeEach, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { importCorpus, type CorpusImportPaths } from "../src/corpus-import";
import { KnowledgeCatalog } from "../src/knowledge";
import { newId, readProject, ROOT, sha256, writeJson } from "../src/paths";

let work: string, database: string, manifestPath: string, paths: CorpusImportPaths;
beforeEach(() => {
  work = join(ROOT, ".state/harness/tests", newId("corpus_import")); mkdirSync(work, { recursive: true });
  database = join(work, "knowledge.db"); manifestPath = join(work, "manifest.json");
  paths = { database, backupDir: join(work, "backups"), auditDir: join(work, "audit"), dryRun: false };
  const db = new Database(database, { create: true });
  try {
    db.exec(readProject("deliverables/schema.sql"));
    const insert = db.query("INSERT INTO sources(source_id,name,main_url,archive_url,git_repo_url,source_type,content_class,access,verification_status,is_rag_eligible,license) VALUES(?,?,?,?,?,?,?,?,?,?,?)");
    insert.run("SRC-0020", "Licensed advisory fixture", "https://github.com/advisories", "https://github.com/advisories", "https://github.com/github/advisory-database", "advisory_db", "real_world_report", "open", "verified", 1, "CC-BY-4.0");
    insert.run("SRC-0021", "Repository licensed fixture", "https://securitylab.github.com", "https://securitylab.github.com/research", "https://github.com/github/securitylab", "researcher", "real_world_report", "open", "verified", 1, "MIT (github/securitylab repo)");
    insert.run("SRC-0027", "Proprietary platform fixture", "https://hackerone.com/hacktivity", "https://hackerone.com/hacktivity", null, "platform", "real_world_report", "open", "verified", 1, "Proprietary; platform terms");
    insert.run("SRC-0043", "Third-party report index fixture", "https://github.com/index/reports", "https://github.com/index/reports", null, "index", "real_world_report", "open", "verified", 1, "MIT");
  } finally { db.close(); }
});
afterEach(() => rmSync(work, { recursive: true, force: true }));
function counts(path = database): Record<string, number> {
  const db = new Database(path, { readonly: true });
  try { return Object.fromEntries(["catalog_items", "raw_documents", "knowledge_extractions", "omp_skills", "catalog_items_fts", "extractions_fts"].map(table => [table, Number((db.query("SELECT COUNT(*) AS n FROM " + table).get() as { n: number }).n)])); }
  finally { db.close(); }
}
function document(key = "one", body = "# Authorization report\nMissing object ownership authorization.\nUse the other owned account and observe its private marker.\n", canonicalUrl = "https://github.com/advisories/GHSA-" + key) {
  const file = join(work, key + ".md"); writeFileSync(file, body);
  const lines = body.match(/[^\n]*\n|[^\n]+$/g) ?? [];
  return { sourceId: "SRC-0020", canonicalUrl, localPath: file, sha256: sha256(body), license: "CC-BY-4.0", redistributionAllowed: true, title: "Authorization advisory " + key,
    fragments: [{ id: "root-" + key, lineStart: 2, lineEnd: lines.length, sha256: sha256(lines.slice(1).join("")) }],
    extractions: [{ key: "authorization-" + key, vulnClass: "IDOR/BOLA", cweId: "CWE-639", cweNote: "Analyst mapping; the source states the ownership defect rather than a CWE identifier.",
      rootCause: "Object authorization is missing.", preconditions: "Two operator-owned accounts and private owned objects.",
      discovery: "Change only the owned object identifier under the other owned account.",
      verification: "Compare the protected marker against owner and negative controls.", falsePositive: "Public/shared objects or a negative control reproducing the marker do not establish the alleged boundary violation.",
      fragmentIds: ["root-" + key] }] };
}
function manifest(documents: unknown[], metadataOnly: unknown[] = []) { return { schemaVersion: 1, id: "licensed-report-test", documents, metadataOnly }; }
function metadata(url = "https://hackerone.com/reports/42") {
  return { sourceId: "SRC-0027", canonicalUrl: url, title: "Public report link; full text access blocked", access: { status: "blocked", httpStatus: 403, checkedAt: "2026-10-25T12:00:00Z", reason: "Challenge returned; no bypass or fulltext retrieval was performed." } };
}
function sql(command: string, parameters: (string | number | null)[] = []): void {
  const db = new Database(database, { readwrite: true }); try { db.query(command).run(...parameters); } finally { db.close(); }
}

test("dry-run plans on a disposable WAL-aware snapshot without changing production rows or creating a mutation backup", async () => {
  writeJson(manifestPath, manifest([document()]));
  const result = await importCorpus(manifestPath, { ...paths, dryRun: true });
  expect(result.status).toBe("planned"); expect(result.counts.documentsInserted).toBe(1); expect(result.counts.extractionsInserted).toBe(1); expect(result.backup).toBe(null);
  expect(counts()).toEqual({ catalog_items: 0, raw_documents: 0, knowledge_extractions: 0, omp_skills: 0, catalog_items_fts: 0, extractions_fts: 0 });
  expect(existsSync(paths.backupDir)).toBe(false); expect(existsSync(result.auditPath)).toBe(true);
});

test("licensed fulltext and source-fragment extractions enter the existing schema atomically with FTS and no publication", async () => {
  const doc = document(); writeJson(manifestPath, manifest([doc]));
  const result = await importCorpus(manifestPath, paths);
  expect(result.status).toBe("imported"); expect(result.skillsPublished).toBe(0); expect(result.humanVerificationAsserted).toBe(false);
  expect(counts()).toEqual({ catalog_items: 1, raw_documents: 1, knowledge_extractions: 1, omp_skills: 0, catalog_items_fts: 1, extractions_fts: 1 });
  const db = new Database(database, { readonly: true });
  try {
    const stored = db.query("SELECT raw_content,canonical_sha256 FROM raw_documents").get() as any;
    expect(stored.raw_content).toBe(readFileSync(doc.localPath, "utf8")); expect(stored.canonical_sha256).toBe(doc.sha256);
    const extraction = db.query("SELECT * FROM knowledge_extractions").get() as any;
    expect(extraction.verified_by_human).toBe(0); expect(extraction.extractor_model).toBe("AI-assisted-manual-curation@local-corpus-v1");
    expect(extraction.bypass_validity_constraints).toContain(doc.fragments[0].sha256); expect(extraction.bypass_validity_constraints).toContain("Analyst mapping");
  } finally { db.close(); }
  const reader = new KnowledgeCatalog({ profile: "rag", knowledgeDb: database, skillIds: [] });
  try { const found = reader.search("authorization", 2); expect(found.extractions).toHaveLength(1); expect(found.corpus.rawTextServed).toBe(false); }
  finally { reader.close(); }
});

test("consistent backup precedes mutation and repeated import reuses rows and preserves later human review", async () => {
  writeJson(manifestPath, manifest([document()])); const first = await importCorpus(manifestPath, paths);
  expect(first.backup).not.toBe(null); expect(sha256(readFileSync(first.backup!.path))).toBe(first.backup!.sha256); expect(counts(first.backup!.path).raw_documents).toBe(0);
  sql("UPDATE knowledge_extractions SET verified_by_human=1");
  const second = await importCorpus(manifestPath, paths);
  expect(second.counts.documentsInserted).toBe(0); expect(second.counts.documentsReused).toBe(1); expect(second.counts.extractionsReused).toBe(1);
  expect(second.documents[0].extractions[0].extractionId).toBe(first.documents[0].extractions[0].extractionId);
  const db = new Database(database, { readonly: true }); try { expect((db.query("SELECT verified_by_human AS v FROM knowledge_extractions").get() as any).v).toBe(1); } finally { db.close(); }
});

test("a skill-only URL quarantine rolls back all documents/items/extractions and FTS in the batch", async () => {
  const first = document("allowed"), second = document("blocked", "# Other report\nDistinct authorization issue.\n", "https://github.com/advisories/holdout/GHSA-blocked");
  sql("INSERT INTO eval_contamination_rules(source_name,rule_type,host_or_url_pattern,block_from_rag,block_from_skill_synthesis) VALUES(?,?,?,?,?)", ["held-out URL", "public_solution_mirror", "https://github.com/advisories/holdout", 0, 1]);
  writeJson(manifestPath, manifest([first, second]));
  await expect(importCorpus(manifestPath, paths)).rejects.toThrow();
  expect(counts()).toEqual({ catalog_items: 0, raw_documents: 0, knowledge_extractions: 0, omp_skills: 0, catalog_items_fts: 0, extractions_fts: 0 });
});

test("proprietary source cannot be laundered by a CC-BY document label or redistribution flag", async () => {
  const doc = document(); doc.sourceId = "SRC-0027"; doc.canonicalUrl = "https://hackerone.com/reports/42";
  writeJson(manifestPath, manifest([doc])); await expect(importCorpus(manifestPath, paths)).rejects.toThrow("source license");
  expect(counts().raw_documents).toBe(0); expect(counts().knowledge_extractions).toBe(0);
});

test("a permissive source ID cannot launder another origin or an unrelated source namespace", async () => {
  const doc = document(); doc.canonicalUrl = "https://hackerone.com/reports/42";
  writeJson(manifestPath, manifest([doc])); await expect(importCorpus(manifestPath, paths)).rejects.toThrow("source namespace");
  doc.canonicalUrl = "https://github.com/another-owner/unrelated-reports";
  writeJson(manifestPath, manifest([doc])); await expect(importCorpus(manifestPath, paths)).rejects.toThrow("source namespace");
  expect(counts().catalog_items).toBe(0);
});

test("recognized repository-only MIT annotation applies only to that repository, never the publisher website", async () => {
  const doc = document(); doc.sourceId = "SRC-0021"; doc.license = "MIT"; doc.canonicalUrl = "https://github.com/github/securitylab/blob/pinned/advisories/report.md";
  writeJson(manifestPath, manifest([doc])); expect((await importCorpus(manifestPath, paths)).counts.extractionsInserted).toBe(1);
  const website = document("website", "# Different website report\nAnother issue.\n", "https://securitylab.github.com/research/report");
  website.sourceId = "SRC-0021"; website.license = "MIT"; writeJson(manifestPath, manifest([website]));
  await expect(importCorpus(manifestPath, paths)).rejects.toThrow("source license");
  sql("UPDATE sources SET license='MIT (github/securitylab repo); proprietary exceptions' WHERE source_id='SRC-0021'");
  writeJson(manifestPath, manifest([doc])); await expect(importCorpus(manifestPath, paths)).rejects.toThrow("source license");
});

test("blocked metadata archives access evidence without raw text, extraction or fabricated skill", async () => {
  writeJson(manifestPath, manifest([], [metadata()])); const first = await importCorpus(manifestPath, paths), second = await importCorpus(manifestPath, paths);
  expect(first.counts.metadataOnly).toBe(1); expect(second.counts.itemsReused).toBe(1);
  expect(second.metadataOnly[0].fullTextImported).toBe(false); expect(second.metadataOnly[0].latestAccessInAuditOnly).toBe(true);
  expect(counts()).toEqual({ catalog_items: 1, raw_documents: 0, knowledge_extractions: 0, omp_skills: 0, catalog_items_fts: 1, extractions_fts: 0 });
  const audit = JSON.parse(readFileSync(first.auditPath, "utf8"));
  expect(audit.metadataOnly[0].access.httpStatus).toBe(403); expect(audit.metadataOnly[0].access.reason).toContain("no bypass");
});

test("metadata may add the primary source while preserving a preexisting index row with the same URL", async () => {
  const url = "https://hackerone.com/reports/42";
  sql("INSERT INTO catalog_items(item_id,source_id,source_name,title,url,origin,http_status,content_class,is_eval_holdout) VALUES(?,?,?,?,?,?,?,?,0)", ["INDEX-42", "SRC-0043", "Third-party report index fixture", "Historical index title", url, "index", 200, "real_world_report"]);
  sql("INSERT INTO catalog_items_fts(rowid,item_id,source_id,source_name,title,url) VALUES(1,?,?,?,?,?)", ["INDEX-42", "SRC-0043", "Third-party report index fixture", "Historical index title", url]);
  writeJson(manifestPath, manifest([], [metadata(url)])); const imported = await importCorpus(manifestPath, paths);
  expect(imported.counts.itemsInserted).toBe(1); expect(counts().catalog_items).toBe(2);
  const db = new Database(database, { readonly: true });
  try { const rows = db.query("SELECT item_id,source_id,title,http_status FROM catalog_items ORDER BY rowid").all() as any[]; expect(rows[0]).toEqual({ item_id: "INDEX-42", source_id: "SRC-0043", title: "Historical index title", http_status: 200 }); expect(rows[1].source_id).toBe("SRC-0027"); expect(rows[1].http_status).toBe(403); }
  finally { db.close(); }
});

test("catalogue holdout and source quarantine cannot be silently reset by import", async () => {
  const doc = document(); sql("INSERT INTO catalog_items(item_id,source_id,title,url,is_eval_holdout) VALUES(?,?,?,?,1)", ["HELD-OUT", "SRC-0020", "Held out", doc.canonicalUrl]);
  sql("INSERT INTO catalog_items_fts(rowid,item_id,source_id,title,url) VALUES(1,?,?,?,?)", ["HELD-OUT", "SRC-0020", "Held out", doc.canonicalUrl]);
  writeJson(manifestPath, manifest([doc])); await expect(importCorpus(manifestPath, paths)).rejects.toThrow();
  expect(counts().raw_documents).toBe(0);
});

test("changed source bytes/fragments, missing extraction provenance and invalid document classes fail before admission", async () => {
  for (const mutate of [
    (value: any) => { value.sha256 = "0".repeat(64); }, (value: any) => { value.fragments[0].sha256 = "0".repeat(64); },
    (value: any) => { value.fragments[0].lineEnd = 999; }, (value: any) => { value.extractions[0].fragmentIds = ["missing"]; },
    (value: any) => { value.extractions = []; }, (value: any) => { value.contentClass = "agent_benchmark"; },
    (value: any) => { value.extractions[0].verifiedByHuman = true; },
  ]) { const doc = document(); mutate(doc); writeJson(manifestPath, manifest([doc])); await expect(importCorpus(manifestPath, paths)).rejects.toThrow(); }
  expect(counts().raw_documents).toBe(0);
});

test("canonical URL and content collisions fail closed without changing previously imported data", async () => {
  const first = document(); writeJson(manifestPath, manifest([first])); await importCorpus(manifestPath, paths); const before = counts();
  const changed = document("changed", "# New bytes\nDifferent report body.\n", first.canonicalUrl);
  writeJson(manifestPath, manifest([changed])); await expect(importCorpus(manifestPath, paths)).rejects.toThrow("immutable");
  const alias = { ...first, canonicalUrl: "https://github.com/advisories/alias" };
  writeJson(manifestPath, manifest([alias])); await expect(importCorpus(manifestPath, paths)).rejects.toThrow("collides");
  expect(counts()).toEqual(before);
});

test("source spans preserve exact CRLF and final-line bytes without adding a synthetic newline", async () => {
  const doc = document("crlf", "# Report\r\nExact source line without final newline", "https://github.com/advisories/GHSA-crlf");
  writeJson(manifestPath, manifest([doc])); const result = await importCorpus(manifestPath, paths);
  expect(result.counts.documentsInserted).toBe(1);
  const db = new Database(database, { readonly: true }); try { expect((db.query("SELECT raw_content AS c FROM raw_documents").get() as any).c).toBe("# Report\r\nExact source line without final newline"); } finally { db.close(); }
});

test("an explicitly source-unstated CWE remains null rather than being invented", async () => {
  const doc = document(); delete doc.extractions[0].cweId;
  doc.extractions[0].cweNote = "not stated in source: no CWE identifier is assigned";
  writeJson(manifestPath, manifest([doc])); await importCorpus(manifestPath, paths);
  const db = new Database(database, { readonly: true });
  try { const row = db.query("SELECT cwe_id,bypass_validity_constraints FROM knowledge_extractions").get() as any;
    expect(row.cwe_id).toBe(null); expect(row.bypass_validity_constraints).toContain("not stated in source"); }
  finally { db.close(); }
});
