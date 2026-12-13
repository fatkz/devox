import { Database } from "bun:sqlite";
import { constants, closeSync, fstatSync, openSync, readSync, rmSync } from "node:fs";
import { join } from "node:path";
import { assertKnowledgeAdmission } from "./knowledge";
import { backupKnowledgeDatabase } from "./pilot";
import { directory, inside, newId, sha256, writeJson } from "./paths";
import { canonical } from "./skill-review";

interface Fragment { id: string; lineStart: number; lineEnd: number; sha256: string }
interface Extraction {
  key: string; vulnClass: string; cweId?: string; cweNote?: string; technology?: string; affectedVersions?: string;
  rootCause: string; preconditions: string; discovery: string; verification: string; falsePositive: string;
  bypass?: string; constraints?: string; fragmentIds: string[]; method: "AI-assisted-manual-curation";
}
interface CorpusDocument {
  sourceId: string; canonicalUrl: string; localPath: string; sha256: string; license: string; redistributionAllowed: true;
  title: string; publishedAt?: string; language?: string; contentClass: string;
  fragments: Fragment[]; extractions: Extraction[];
}
interface MetadataOnly {
  sourceId: string; canonicalUrl: string; title: string; language?: string; isEvalHoldout: boolean;
  access: { status: "blocked" | "login-required" | "unavailable" | "metadata-only"; httpStatus?: number; checkedAt: string; reason: string };
}
interface Manifest { schemaVersion: 1; id: string; documents: CorpusDocument[]; metadataOnly: MetadataOnly[] }
interface LoadedDocument { document: CorpusDocument; content: string }
interface Source { source_id: string; name: string; main_url: string; archive_url: string | null; git_repo_url: string | null; license: string | null }
export interface CorpusImportPaths { database: string; backupDir: string; auditDir: string; dryRun: boolean }
export interface CorpusImportResult {
  schemaVersion: 1; kind: "bounded-local-licensed-corpus-import"; status: "planned" | "imported"; manifestId: string; manifestDigest: string;
  database: string; dryRun: boolean; modelOrNetworkCalls: 0; skillsPublished: 0; humanVerificationAsserted: false;
  counts: { itemsInserted: number; itemsReused: number; documentsInserted: number; documentsReused: number; extractionsInserted: number; extractionsReused: number; metadataOnly: number };
  documents: { canonicalUrl: string; sourceId: string; itemId: string; documentId: string; sha256: string; extractions: { key: string; extractionId: string; fragmentIds: string[] }[] }[];
  metadataOnly: { canonicalUrl: string; sourceId: string; itemId: string; access: MetadataOnly["access"]; fullTextImported: false; latestAccessInAuditOnly: boolean }[];
  backup: { path: string; sha256: string; bytes: number } | null;
  auditPath: string; contentPolicy: "untrusted-reference-data"; limitations: string[];
}
const DEFAULT_PATHS: CorpusImportPaths = { database: "deliverables/vuln_knowledge_base.db", backupDir: "deliverables/backups",
  auditDir: "research/corpus/import-audit", dryRun: true };
const TABLES = ["sources", "catalog_items", "raw_documents", "knowledge_extractions", "omp_skills", "catalog_items_fts", "extractions_fts", "eval_contamination_rules", "v_rag_safe_sources"];
const LICENSES = new Set(["mit", "apache-2.0", "bsd-2-clause", "bsd-3-clause", "cc-by-4.0", "cc-by-sa-4.0", "cc0-1.0", "cc0", "public domain", "unlicense", "isc", "mpl-2.0"]);
const NOT_STATED = "not stated in source";
function fail(message: string): never { throw new Error("Corpus import: " + message); }
function row(value: unknown, allowed: string[], required: string[], label: string): Record<string, any> {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail(label + " must be an object");
  const result = value as Record<string, any>;
  if (Object.keys(result).some(key => !allowed.includes(key)) || required.some(key => !Object.hasOwn(result, key))) fail(label + " has missing or unsupported fields");
  return result;
}
function text(value: unknown, label: string, max = 2000, multiline = true): string {
  if (typeof value !== "string" || !value.trim() || value.length > max || (multiline ? /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/ : /[\x00-\x1f\x7f]/).test(value)) fail("invalid " + label);
  return value;
}
function identifier(value: unknown, label: string): string {
  const result = text(value, label, 128, false);
  if (!/^[A-Za-z0-9][A-Za-z0-9_.:-]*$/.test(result)) fail("invalid " + label);
  return result;
}
function hash(value: unknown, label: string): string { if (typeof value !== "string" || !/^[a-f0-9]{64}$/.test(value)) fail("invalid " + label); return value; }
function integer(value: unknown, label: string, min: number, max: number): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < min || value > max) fail("invalid " + label);
  return value;
}
function date(value: unknown, label: string): string {
  const result = text(value, label, 64, false);
  if (!/^\d{4}-\d{2}-\d{2}(?:T.*)?$/.test(result) || !Number.isFinite(Date.parse(result))) fail("invalid " + label);
  return result;
}
function canonicalUrl(value: unknown): string {
  const raw = text(value, "canonical URL", 2048, false);
  let url: URL; try { url = new URL(raw); } catch { return fail("invalid canonical URL"); }
  if (!["https:", "http:"].includes(url.protocol) || url.username || url.password) fail("canonical URL must be credential-free HTTP(S)");
  url.hash = ""; return url.href;
}
function licensed(value: unknown, label: string): string {
  const license = text(value, label, 128, false);
  if (!LICENSES.has(license.toLowerCase().trim().replace(/\s+/g, " "))) fail(label + " is not an explicit supported reusable license");
  return license;
}
function boundedFile(path: string, maximum: number): Buffer {
  const fd = openSync(inside(path), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || info.size > maximum) fail("input must be a bounded regular project-local file");
    const buffer = Buffer.alloc(maximum + 1); let bytes = 0;
    while (bytes < buffer.length) { const count = readSync(fd, buffer, bytes, buffer.length - bytes, null); if (!count) break; bytes += count; }
    if (bytes > maximum) fail("input grew beyond its byte limit");
    return Buffer.from(buffer.subarray(0, bytes));
  } finally { closeSync(fd); }
}
function decode(bytes: Uint8Array): string {
  let value: string; try { value = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); } catch { return fail("documents must be complete UTF-8 text"); }
  if (!Buffer.from(value).equals(Buffer.from(bytes)) || value.includes("\0")) fail("document UTF-8 content did not round-trip");
  return value;
}
function load(path: string): { manifest: Manifest; digest: string; loaded: LoadedDocument[] } {
  const bytes = boundedFile(path, 1024 * 1024);
  const value = JSON.parse(decode(bytes).replace(/^\uFEFF/, ""));
  let nodes = 0;
  const bounded = (value: unknown, depth: number): void => {
    if (++nodes > 50000 || depth > 32) fail("manifest exceeds node/depth limits");
    if (Array.isArray(value)) value.forEach(item => bounded(item, depth + 1));
    else if (value && typeof value === "object") Object.values(value).forEach(item => bounded(item, depth + 1));
  }; bounded(value, 0);
  const raw = row(value, ["schemaVersion", "id", "documents", "metadataOnly"], ["schemaVersion", "id", "documents"], "manifest");
  if (raw.schemaVersion !== 1 || !Array.isArray(raw.documents) || raw.documents.length > 32 || raw.metadataOnly !== undefined && (!Array.isArray(raw.metadataOnly) || raw.metadataOnly.length > 128)) fail("manifest exceeds version/document/metadata bounds");
  const urls = new Set<string>(), hashes = new Set<string>();
  let extractionCount = 0;
  const loaded: LoadedDocument[] = [];
  const documents = raw.documents.map((value: unknown): CorpusDocument => {
    const doc = row(value, ["sourceId", "canonicalUrl", "localPath", "sha256", "license", "redistributionAllowed", "title", "publishedAt", "language", "contentClass", "fragments", "extractions", "isEvalHoldout"],
      ["sourceId", "canonicalUrl", "localPath", "sha256", "license", "redistributionAllowed", "title", "fragments", "extractions"], "document");
    if (doc.redistributionAllowed !== true || doc.isEvalHoldout === true) fail("fulltext corpus requires explicit redistribution and non-holdout content");
    if (doc.isEvalHoldout !== undefined && typeof doc.isEvalHoldout !== "boolean") fail("invalid document holdout flag");
    const canonical = canonicalUrl(doc.canonicalUrl), digest = hash(doc.sha256, "document SHA-256");
    if (urls.has(canonical) || hashes.has(digest)) fail("duplicate canonical URL or content hash in one manifest; reconcile the canonical report first");
    urls.add(canonical); hashes.add(digest);
    const contentClass = doc.contentClass === undefined ? "real_world_report" : text(doc.contentClass, "document class", 128, false);
    if (/(?:ctf|benchmark|eval|training|solution_mirror|academic_dataset)/i.test(contentClass)) fail("evaluation/training content cannot enter the active corpus");
    const localPath = text(doc.localPath, "document local path", 2048, false), body = boundedFile(localPath, 1024 * 1024), content = decode(body);
    if (!content.trim() || sha256(body) !== digest) fail("document bytes differ from their pinned nonempty SHA-256");
    if (!Array.isArray(doc.fragments) || !doc.fragments.length || doc.fragments.length > 128 || !Array.isArray(doc.extractions) || !doc.extractions.length || (extractionCount += doc.extractions.length) > 64) fail("each fulltext report needs bounded source fragments and at least one curated extraction; total extractions at most64");
    const lines = content.match(/[^\n]*\n|[^\n]+$/g) ?? [], ids = new Set<string>();
    const fragments = doc.fragments.map((value: unknown): Fragment => {
      const fragment = row(value, ["id", "lineStart", "lineEnd", "sha256"], ["id", "lineStart", "lineEnd", "sha256"], "fragment");
      const id = identifier(fragment.id, "fragment ID");
      if (ids.has(id)) fail("duplicate fragment ID"); ids.add(id);
      const start = integer(fragment.lineStart, "fragment start", 1, lines.length), end = integer(fragment.lineEnd, "fragment end", start, lines.length);
      const span = lines.slice(start - 1, end).join("");
      if (Buffer.byteLength(span) > 65536 || sha256(span) !== hash(fragment.sha256, "fragment SHA-256")) fail("fragment bytes/range exceed or differ from the pinned source span");
      return { id, lineStart: start, lineEnd: end, sha256: fragment.sha256 };
    });
    const keys = new Set<string>();
    const extractions = doc.extractions.map((value: unknown): Extraction => {
      const item = row(value, ["key", "vulnClass", "cweId", "cweNote", "technology", "affectedVersions", "rootCause", "preconditions", "discovery", "verification", "falsePositive", "bypass", "constraints", "fragmentIds", "method"],
        ["key", "vulnClass", "rootCause", "preconditions", "discovery", "verification", "falsePositive", "fragmentIds"], "extraction");
      const key = identifier(item.key, "extraction key"); if (keys.has(key)) fail("duplicate extraction key"); keys.add(key);
      if (!Array.isArray(item.fragmentIds) || !item.fragmentIds.length || item.fragmentIds.length > 8 || new Set(item.fragmentIds).size !== item.fragmentIds.length || item.fragmentIds.some((id: unknown) => typeof id !== "string" || !ids.has(id))) fail("extraction must cite1–8 distinct existing source fragments");
      if (item.method !== undefined && item.method !== "AI-assisted-manual-curation") fail("unsupported extraction method; no model or human verification is inferred");
      const result: Extraction = { key, vulnClass: text(item.vulnClass, "vulnerability class", 512), rootCause: text(item.rootCause, "root cause"),
        preconditions: text(item.preconditions, "preconditions"), discovery: text(item.discovery, "discovery"), verification: text(item.verification, "verification"),
        falsePositive: text(item.falsePositive, "false-positive conditions"), fragmentIds: [...item.fragmentIds], method: "AI-assisted-manual-curation" };
      if (item.cweId !== undefined) {
        if (typeof item.cweId !== "string" || !/^CWE-[1-9]\d{0,5}$/.test(item.cweId)) fail("invalid CWE identifier");
        result.cweId = item.cweId; result.cweNote = text(item.cweNote, "explicit CWE source/analyst basis", 512);
      } else if (item.cweNote !== undefined) {
        result.cweNote = text(item.cweNote, "CWE unknown-source note", 1800);
        if (!/^not stated in source\b/i.test(result.cweNote)) fail("CWE basis requires an identifier or an explicit not-stated-in-source marker");
      }
      for (const field of ["technology", "affectedVersions", "bypass", "constraints"] as const) if (item[field] !== undefined) result[field] = text(item[field], field);
      return result;
    });
    const document: CorpusDocument = { sourceId: identifier(doc.sourceId, "source ID"), canonicalUrl: canonical, localPath, sha256: digest,
      license: licensed(doc.license, "document license"), redistributionAllowed: true, title: text(doc.title, "title", 1024, false),
      contentClass, fragments, extractions };
    if (doc.publishedAt !== undefined && doc.publishedAt !== null) document.publishedAt = date(doc.publishedAt, "published date");
    if (doc.language !== undefined && doc.language !== null) document.language = text(doc.language, "language", 32, false);
    loaded.push({ document, content }); return document;
  });
  const metadataOnly = (raw.metadataOnly ?? []).map((value: unknown): MetadataOnly => {
    const item = row(value, ["sourceId", "canonicalUrl", "title", "access", "language", "isEvalHoldout"], ["sourceId", "canonicalUrl", "title", "access"], "metadata-only item");
    const canonical = canonicalUrl(item.canonicalUrl); if (urls.has(canonical)) fail("duplicate metadata/document URL in one manifest"); urls.add(canonical);
    const access = row(item.access, ["status", "httpStatus", "checkedAt", "reason"], ["status", "checkedAt", "reason"], "access record");
    if (!["blocked", "login-required", "unavailable", "metadata-only"].includes(access.status)) fail("unsupported metadata access status");
    if (item.isEvalHoldout !== undefined && typeof item.isEvalHoldout !== "boolean") fail("invalid metadata holdout flag");
    const result: MetadataOnly = { sourceId: identifier(item.sourceId, "metadata source ID"), canonicalUrl: canonical, title: text(item.title, "metadata title", 1024, false),
      isEvalHoldout: item.isEvalHoldout === true, access: { status: access.status, checkedAt: date(access.checkedAt, "access check date"), reason: text(access.reason, "access reason", 1024) } };
    if (access.httpStatus !== undefined && access.httpStatus !== null) result.access.httpStatus = integer(access.httpStatus, "observed HTTP status", 100, 599);
    if (item.language !== undefined && item.language !== null) result.language = text(item.language, "metadata language", 32, false);
    return result;
  });
  if (!documents.length && !metadataOnly.length) fail("manifest is empty");
  const manifest: Manifest = { schemaVersion: 1, id: identifier(raw.id, "manifest ID"), documents, metadataOnly };
  return { manifest, digest: sha256(canonical(manifest)), loaded };
}

function assertSchema(db: Database): void {
  const present = new Set((db.query("SELECT name FROM sqlite_master").all() as { name: string }[]).map(row => row.name));
  if (TABLES.some(table => !present.has(table))) fail("existing knowledge schema/views/FTS are incomplete; no migration is performed");
}
function source(db: Database, id: string): Source {
  const row = db.query("SELECT source_id,name,main_url,archive_url,git_repo_url,license FROM sources WHERE source_id=?").get(id) as Source | null;
  if (!row) fail("source ID is not present in the existing source inventory"); return row;
}
function sourceUrl(source: Source, url: string, metadata: boolean): void {
  const actual = new URL(url);
  const declared = [source.main_url, source.archive_url, source.git_repo_url].filter(Boolean).flatMap(value => {
    try { const url = new URL(value!); return ["https:", "http:"].includes(url.protocol) && !url.username && !url.password ? [url] : []; } catch { return []; }
  });
  if (!declared.some(base => metadata ? base.origin === actual.origin : base.origin === actual.origin &&
    (base.pathname === "/" || actual.pathname === base.pathname.replace(/\/$/, "") || actual.pathname.startsWith(base.pathname.replace(/\/$/, "") + "/")))) fail("canonical URL is outside the declared source namespace; source IDs cannot launder another publisher's license");
}
function sourceLicense(source: Source, canonical: string): void {
  const value = source.license?.trim() ?? "";
  if (LICENSES.has(value.toLowerCase().replace(/\s+/g, " "))) return;
  // A repository-only registry annotation never licenses the publisher's
  // website. Recognize just this unambiguous MIT(repo) form and require its
  // exact declared GitHub repository namespace, not merely the GitHub host.
  const match = /^MIT \(([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+) repo\)$/.exec(value);
  if (match && source.git_repo_url) {
    try {
      const repo = new URL(source.git_repo_url), target = new URL(canonical), prefix = "/" + match[1];
      if (repo.origin === "https://github.com" && repo.pathname.replace(/\/$/, "") === prefix && !repo.username && !repo.password &&
        target.origin === repo.origin && (target.pathname === prefix || target.pathname.startsWith(prefix + "/"))) return;
    } catch { /* Unrecognized source license or repository remains refused. */ }
  }
  fail("existing source license is not reusable for this exact document namespace");
}
function equal(row: Record<string, unknown> | null, wanted: Record<string, unknown>, label: string): void {
  if (!row || Object.entries(wanted).some(([key, value]) => row[key] !== value)) fail(label + " differs from its immutable imported content/provenance");
}
function fts(db: Database, table: "catalog_items_fts" | "extractions_fts", idColumn: string, id: string, rowid: number, values: Record<string, unknown>): void {
  const existing = db.query("SELECT rowid,* FROM " + table + " WHERE " + idColumn + "=?").all(id) as Record<string, unknown>[];
  if (existing.length > 1) fail("duplicate FTS mirror rows require explicit reconciliation");
  if (existing.length) { equal(existing[0], values, "FTS mirror"); return; }
  if (db.query("SELECT rowid FROM " + table + " WHERE rowid=?").get(rowid)) fail("FTS rowid collides with another item");
  const columns = Object.keys(values);
  db.query("INSERT INTO " + table + "(rowid," + columns.join(",") + ") VALUES(" + new Array(columns.length + 1).fill("?").join(",") + ")").run(rowid, ...columns.map(key => values[key] as string | number | null));
}
function item(db: Database, source: Source, url: string, title: string, language: string | undefined, contentClass: string, origin: string, httpStatus: number | null, holdout: boolean, published: string | null): { id: string; inserted: boolean } {
  const rows = db.query("SELECT rowid,* FROM catalog_items WHERE source_id=? AND url=?").all(source.source_id, url) as Record<string, unknown>[];
  if (rows.length > 1) fail("multiple catalogue rows already claim this URL");
  let row = rows[0];
  if (row && row.source_id !== source.source_id) fail("catalogue URL belongs to another source ID");
  const id = row ? String(row.item_id) : "itm_corpus_" + sha256(source.source_id + "\n" + url).slice(0, 24);
  if (!row) {
    if (db.query("SELECT item_id FROM catalog_items WHERE item_id=?").get(id)) fail("catalogue ID hash collision");
    db.query("INSERT INTO catalog_items(item_id,source_id,source_name,title,url,published_date,origin,http_status,language,content_class,is_eval_holdout) VALUES(?,?,?,?,?,?,?,?,?,?,?)")
      .run(id, source.source_id, source.name, title, url, published, origin, httpStatus, language ?? null, contentClass, holdout ? 1 : 0);
    row = db.query("SELECT rowid,* FROM catalog_items WHERE item_id=?").get(id) as Record<string, unknown>;
  } else if (holdout && Number(row.is_eval_holdout) !== 1) fail("metadata declares an evaluation holdout but existing catalogue row is not quarantined; reconcile explicitly");
  fts(db, "catalog_items_fts", "item_id", id, Number(row.rowid), { item_id: id, source_id: row.source_id, source_name: row.source_name, title: row.title, url: row.url });
  return { id, inserted: !rows.length };
}
function apply(db: Database, loaded: ReturnType<typeof load>): Pick<CorpusImportResult, "counts" | "documents" | "metadataOnly"> {
  assertSchema(db);
  const counts: CorpusImportResult["counts"] = { itemsInserted: 0, itemsReused: 0, documentsInserted: 0, documentsReused: 0, extractionsInserted: 0, extractionsReused: 0, metadataOnly: 0 };
  const documents: CorpusImportResult["documents"] = [], metadataOnly: CorpusImportResult["metadataOnly"] = [];
  const timestamp = new Date().toISOString();
  for (const { document: doc, content } of loaded.loaded) {
    const publisher = source(db, doc.sourceId); sourceLicense(publisher, doc.canonicalUrl); sourceUrl(publisher, doc.canonicalUrl, false);
    assertKnowledgeAdmission(db, [doc.sourceId], []);
    const catalog = item(db, publisher, doc.canonicalUrl, doc.title, doc.language, doc.contentClass, "bounded_licensed_corpus_import", null, false, doc.publishedAt?.slice(0, 10) ?? null);
    counts[catalog.inserted ? "itemsInserted" : "itemsReused"]++;
    const existing = db.query("SELECT * FROM raw_documents WHERE url=? OR canonical_sha256=?").all(doc.canonicalUrl, doc.sha256) as Record<string, unknown>[];
    if (existing.length > 1 || existing.length === 1 && (existing[0].url !== doc.canonicalUrl || existing[0].source_id !== doc.sourceId)) fail("same content hash/canonical URL collides with another document or source; reconcile canonical provenance");
    const documentId = existing.length ? String(existing[0].doc_id) : "doc_corpus_" + sha256(doc.sourceId + "\n" + doc.canonicalUrl + "\n" + doc.sha256).slice(0, 24);
    const wanted = { doc_id: documentId, item_id: catalog.id, source_id: doc.sourceId, url: doc.canonicalUrl, canonical_sha256: doc.sha256, raw_content: content,
      license_snapshot: doc.license, redistribution_allowed: 1 };
    if (existing.length) equal(existing[0], wanted, "Existing document");
    else {
      if (db.query("SELECT doc_id FROM raw_documents WHERE doc_id=?").get(documentId)) fail("document ID hash collision");
      db.query("INSERT INTO raw_documents(doc_id,item_id,source_id,url,canonical_sha256,published_date,fetched_at,tech_stack_csv,cwe_csv,raw_content,license_snapshot,redistribution_allowed) VALUES(?,?,?,?,?,?,?,?,?,?,?,1)")
        .run(documentId, catalog.id, doc.sourceId, doc.canonicalUrl, doc.sha256, doc.publishedAt?.slice(0, 10) ?? null, timestamp, "", "", content, doc.license);
    }
    counts[existing.length ? "documentsReused" : "documentsInserted"]++;
    const refs = new Map(doc.fragments.map(fragment => [fragment.id, fragment]));
    const written: CorpusImportResult["documents"][number] = { canonicalUrl: doc.canonicalUrl, sourceId: doc.sourceId, itemId: catalog.id, documentId, sha256: doc.sha256, extractions: [] };
    for (const extraction of doc.extractions) {
      const provenance = extraction.fragmentIds.map(id => refs.get(id)!);
      const constraints = [extraction.constraints ?? NOT_STATED, ...(extraction.cweNote ? [(extraction.cweId ? "CWE basis: " : "CWE annotation: ") + extraction.cweNote] : []),
        "Pinned source SHA-256: " + doc.sha256, "Source fragments: " + provenance.map(fragment => fragment.id + " lines " + fragment.lineStart + "-" + fragment.lineEnd + " sha256:" + fragment.sha256).join("; ")].join("\n");
      if (constraints.length > 2000) fail("curated constraints/provenance exceed the complete reader field limit");
      const fields: Record<string, string | number | null> = { doc_id: documentId, item_id: catalog.id, source_id: doc.sourceId, cwe_id: extraction.cweId ?? null,
        vuln_class: extraction.vulnClass, target_technology: extraction.technology ?? NOT_STATED, affected_versions: extraction.affectedVersions ?? NOT_STATED,
        root_cause: extraction.rootCause, preconditions: extraction.preconditions, discovery_method: extraction.discovery, verification_proof: extraction.verification,
        false_positive_conditions: extraction.falsePositive, bypass_technique: extraction.bypass ?? NOT_STATED, bypass_validity_constraints: constraints,
        extractor_model: "AI-assisted-manual-curation@local-corpus-v1", verified_by_human: 0 };
      const extractionId = "ext_corpus_" + sha256(canonical(fields)).slice(0, 24);
      const old = db.query("SELECT rowid,* FROM knowledge_extractions WHERE extraction_id=?").get(extractionId) as Record<string, unknown> | null;
      if (old) {
        const { verified_by_human: _verification, ...contentFields } = fields;
        equal(old, { extraction_id: extractionId, ...contentFields }, "Existing extraction");
        if (![0, 1].includes(Number(old.verified_by_human))) fail("existing extraction has an unsupported verification state");
      }
      else {
        const columns = ["extraction_id", ...Object.keys(fields), "created_at"];
        db.query("INSERT INTO knowledge_extractions(" + columns.join(",") + ") VALUES(" + columns.map(() => "?").join(",") + ")")
          .run(extractionId, ...Object.values(fields), timestamp);
      }
      const stored = db.query("SELECT rowid,* FROM knowledge_extractions WHERE extraction_id=?").get(extractionId) as Record<string, unknown>;
      fts(db, "extractions_fts", "extraction_id", extractionId, Number(stored.rowid), { extraction_id: extractionId, vuln_class: extraction.vulnClass, root_cause: extraction.rootCause,
        preconditions: extraction.preconditions, discovery_method: extraction.discovery, false_positive_conditions: extraction.falsePositive, bypass_technique: extraction.bypass ?? NOT_STATED });
      assertKnowledgeAdmission(db, [doc.sourceId], [extractionId]);
      counts[old ? "extractionsReused" : "extractionsInserted"]++;
      written.extractions.push({ key: extraction.key, extractionId, fragmentIds: [...extraction.fragmentIds] });
    }
    documents.push(written);
  }
  for (const meta of loaded.manifest.metadataOnly) {
    const publisher = source(db, meta.sourceId); sourceUrl(publisher, meta.canonicalUrl, true);
    const catalog = item(db, publisher, meta.canonicalUrl, meta.title, meta.language, "report_metadata", "corpus_metadata_only/" + meta.access.status,
      meta.access.httpStatus ?? null, meta.isEvalHoldout, null);
    counts[catalog.inserted ? "itemsInserted" : "itemsReused"]++; counts.metadataOnly++;
    metadataOnly.push({ canonicalUrl: meta.canonicalUrl, sourceId: meta.sourceId, itemId: catalog.id, access: meta.access, fullTextImported: false, latestAccessInAuditOnly: !catalog.inserted });
  }
  return { counts, documents, metadataOnly };
}

/**
 * Dry-run defaults to a disposable project-local SQLite snapshot. The original
 * DB is opened read-only; actual import backs it up before one immediate txn.
 */
export async function importCorpus(manifestPath: string, input: Partial<CorpusImportPaths> = {}): Promise<CorpusImportResult> {
  const paths = { ...DEFAULT_PATHS, ...input };
  if (typeof paths.dryRun !== "boolean") fail("dryRun must be explicit boolean");
  const database = inside(paths.database), loaded = load(manifestPath), suffix = loaded.digest.slice(0, 12) + "." + Date.now() + "." + newId("import").slice(-8);
  const work = paths.dryRun ? directory(join(".state/harness/corpus-plans", newId("snapshot"))) : null;
  const snapshotPath = work ? join(work, "knowledge.db") : null;
  let backup: CorpusImportResult["backup"] = null;
  let db: Database | undefined;
  try {
    if (snapshotPath) backupKnowledgeDatabase(database, snapshotPath);
    else backup = backupKnowledgeDatabase(database, join(paths.backupDir, "knowledge.pre-corpus." + suffix + ".db"));
    db = new Database(snapshotPath ?? database, { readwrite: true, create: false });
    db.exec("PRAGMA busy_timeout=10000; PRAGMA foreign_keys=ON");
    let result: CorpusImportResult | undefined;
    db.transaction(() => {
      const data = apply(db!, loaded);
      const auditPath = inside(join(paths.auditDir, (paths.dryRun ? "corpus-plan." : "corpus-import.") + suffix + ".json"));
      result = { schemaVersion: 1, kind: "bounded-local-licensed-corpus-import", status: paths.dryRun ? "planned" : "imported",
        manifestId: loaded.manifest.id, manifestDigest: loaded.digest, database, dryRun: paths.dryRun, modelOrNetworkCalls: 0, skillsPublished: 0,
        humanVerificationAsserted: false, ...data, backup, auditPath, contentPolicy: "untrusted-reference-data",
        limitations: ["Only bounded project-local UTF-8 report bytes and declared licenses/provenance are imported; this function fetches nothing.",
          "Every fulltext document requires a source-bound curated extraction and the reader's exact admission gate. No raw-only or automatic skill publication occurs.",
          "Source and document licenses must both be explicitly reusable; a document license/redistribution flag cannot launder a proprietary source.",
          "Blocked/proprietary metadata records archive only title/link/access status; no fulltext, extraction, inferred facts or skills are created.",
          "Existing catalogue titles/access fields are preserved on URL reuse; latest metadata-only access observations live in this audit.",
          "The existing fetched_at field records local import/read time, not an independently verified upstream HTTP retrieval time.",
          "Hashes and exact namespace/holdout policy are not semantic plagiarism/dataset-solution detection or resistance to a privileged local writer.",
          "Audit is prepared before SQLite COMMIT; committed DB rows and the returned imported result are authoritative; orphan intent is not completion."] };
      writeJson(auditPath, { ...result, kind: paths.dryRun ? "corpus-plan" : "corpus-import-intent", preparedAt: new Date().toISOString(),
        manifestPath: inside(manifestPath), documents: result.documents.map(document => ({ ...document, fragments: loaded.manifest.documents.find(item => item.canonicalUrl === document.canonicalUrl)!.fragments })),
        extractionMethod: "AI-assisted-manual-curation", verifiedByHuman: false, rawTextServedToModel: false });
    }).immediate();
    return result!;
  } finally { try { db?.close(); } finally { if (work) rmSync(work, { recursive: true, force: true }); } }
}
