import { Database } from "bun:sqlite";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { directory, inside, sha256, writeAtomic, writeJson } from "./paths";
import { assertKnowledgeAdmission } from "./knowledge";
import { canonical, readReview, skillContentDigest, writeSkillReviewBindings, type SkillReviewBinding } from "./skill-review";

/**
 * Knowledge pilot: ingest a small, pinned, licensed set of real method
 * documents into the existing knowledge database.
 *
 * Scope limits, by design:
 *   - three documents from two open-licensed primary OWASP methodology
 *     sources; nothing is crawled and nothing outside the pinned manifest is
 *     fetched;
 *   - no training-lab, CTF, benchmark or solution content;
 *   - no schema migration: the existing `catalog_items`, `raw_documents`,
 *     `knowledge_extractions` and `omp_skills` columns are used as-is;
 *   - the write is transactional, idempotent and preceded by a project-local
 *     backup of the database file.
 *
 * The extractions are AI-assisted manual curation from cited fragments, not a
 * dedicated extraction-model pipeline; `extractor_model` records the method. Nothing here claims
 * an independent human review happened: skills are written as `draft` and stay
 * unloadable until a reviewer records a digest-verified publication.
 */

/* ------------------------------------------------------------------ *
 * Pinned inputs.
 * ------------------------------------------------------------------ */

const CORPUS = "research/corpus/harness-pilot";
const MANIFEST_PATH = `${CORPUS}/sources.manifest.json`;
const FRAGMENTS_PATH = `${CORPUS}/fragments/fragments.json`;
const EXTRACTIONS_PATH = `${CORPUS}/extractions/extractions.json`;

const DOC_ID_PREFIX = "doc_pilot_";
const ITEM_ID_PREFIX = "itm_pilot_";
const SKILL_ID_PREFIX = "skl_pilot_";

/** Statuses the knowledge reader is allowed to load. `draft` is not one. */
const LOADABLE_SKILL_STATUSES = ["reviewed", "published"];

interface ManifestDocument {
  key: string;
  file: string;
  upstream_path: string;
  canonical_url: string;
  stable_channel_url: string;
  last_modified_commit: string;
  last_modified_date: string;
  wstg_id?: string;
  asvs_section?: string;
  local_path: string;
  sha256: string;
  git_blob_sha1: string;
  bytes: number;
  lines: number;
  line_ending: string;
  encoding: string;
}
interface ManifestSource {
  source_id: string;
  source_name: string;
  publisher: string;
  repository: string;
  revision: string;
  revision_kind: string;
  revision_date: string;
  revision_message: string;
  release_tag: string;
  release_published_at: string;
  license_spdx: string;
  license_file: string;
  license_url: string;
  canonical_url: string;
  retrieval: string;
  retrieval_verified_by: string;
  local_dir: string;
  license: { file: string; sha256: string; git_blob_sha1: string; bytes: number };
  documents: ManifestDocument[];
}
interface Manifest {
  schema_version: number;
  kind: string;
  created_at: string;
  scope: Record<string, unknown>;
  retrieval_policy: Record<string, unknown>;
  sources: ManifestSource[];
}
interface Fragment {
  fragment_id: string;
  kind: string;
  doc_key: string;
  source_id: string;
  upstream_path: string;
  canonical_url: string;
  file_sha256: string;
  line_start: number;
  line_end: number;
  span_sha256: string;
  span_bytes: number;
  text: string;
}
interface ExtractionSpec {
  extraction_id: string;
  doc_key: string;
  item_key: string;
  vuln_class: string;
  cwe_id: string;
  cwe_note: string;
  target_technology: string;
  affected_versions: string;
  root_cause: string;
  preconditions: string;
  discovery_method: string;
  verification_proof: string;
  false_positive_conditions: string;
  bypass_technique: string;
  bypass_validity_constraints: string;
  fragment_ids: string[];
  version_and_filter_constraints: string;
}
/* ------------------------------------------------------------------ *
 * Small helpers.
 * ------------------------------------------------------------------ */

function readJson<T>(relative: string): T {
  return JSON.parse(readFileSync(inside(relative), "utf8")) as T;
}

/** Canonical form of a JSON value: key order must not change the digest. */
function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortValue);
  if (value && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return Object.fromEntries(entries.map(([key, item]) => [key, sortValue(item)]));
  }
  return value;
}

/**
 * Deterministic identifiers derived from the pinned content, not from a clock.
 *
 * The prefix keeps pilot rows separate from the Phase-1 `ITM-` identifier
 * space, and the digest means a re-run of the same pinned corpus produces the
 * same identifiers.
 */
function pilotId(prefix: string, material: string[]): string {
  return `${prefix}${sha256(material.join("\n")).slice(0, 16)}`;
}

function firstHeading(content: string): string | null {
  for (const line of content.split("\n")) {
    if (line.startsWith("# ")) return line.slice(2).trim();
  }
  return null;
}

/* ------------------------------------------------------------------ *
 * Input loading and verification.
 * ------------------------------------------------------------------ */

interface LoadedCorpus {
  manifest: Manifest;
  fragments: Map<string, Fragment>;
  extractions: ExtractionSpec[];
}

/**
 * Load the pinned corpus and prove every file still matches its recorded
 * digest, and every cited fragment still matches the span it claims.
 */
export function loadPilotCorpus(): LoadedCorpus {
  const manifest = readJson<Manifest>(MANIFEST_PATH);
  const fragmentFile = readJson<{ fragments: Fragment[] }>(FRAGMENTS_PATH);
  const extractions = readJson<{ extractions: ExtractionSpec[] }>(EXTRACTIONS_PATH).extractions;
  const fragments = new Map(fragmentFile.fragments.map(fragment => [fragment.fragment_id, fragment]));

  if (manifest.sources.length > 2) throw new Error("Pilot manifest exceeds the two-source limit");
  let documentCount = 0;
  for (const source of manifest.sources) {
    for (const document of source.documents) {
      documentCount++;
      const path = inside(document.local_path);
      if (!existsSync(path)) throw new Error(`Pinned source document is missing: ${document.local_path}`);
      const bytes = readFileSync(path);
      if (sha256(bytes) !== document.sha256) throw new Error(`Pinned source document digest changed: ${document.local_path}`);
      if (bytes.length !== document.bytes) throw new Error(`Pinned source document length changed: ${document.local_path}`);
      if (bytes.toString("utf8").split("\n").length - 1 !== document.lines) throw new Error(`Pinned source document line count changed: ${document.local_path}`);
    }
    const licensePath = inside(join(source.local_dir, source.license.file));
    if (!existsSync(licensePath)) throw new Error(`Pinned source license file is missing: ${source.license.file}`);
    if (sha256(readFileSync(licensePath)) !== source.license.sha256) throw new Error(`Pinned source license digest changed: ${source.license.file}`);
  }
  if (documentCount > 3) throw new Error("Pilot manifest exceeds the three-document limit");

  // Every fragment must still be the exact span of its pinned document.
  const documentByKey = new Map<string, { source: ManifestSource; document: ManifestDocument }>();
  for (const source of manifest.sources) for (const document of source.documents) documentByKey.set(document.key, { source, document });
  for (const fragment of fragments.values()) {
    const entry = documentByKey.get(fragment.doc_key);
    if (!entry) throw new Error(`Fragment references an unknown document: ${fragment.fragment_id}`);
    const lines = readFileSync(inside(entry.document.local_path), "utf8").split("\n");
    const span = `${lines.slice(fragment.line_start - 1, fragment.line_end).join("\n")}\n`;
    if (sha256(span) !== fragment.span_sha256) throw new Error(`Fragment span digest changed: ${fragment.fragment_id}`);
    if (span !== fragment.text) throw new Error(`Fragment text does not match its pinned span: ${fragment.fragment_id}`);
    if (fragment.file_sha256 !== entry.document.sha256) throw new Error(`Fragment references a different document revision: ${fragment.fragment_id}`);
  }

  // Every extraction must cite fragments that exist and belong to its document.
  for (const extraction of extractions) {
    if (!extraction.fragment_ids.length) throw new Error(`Extraction cites no fragment: ${extraction.extraction_id}`);
    for (const fragmentId of extraction.fragment_ids) {
      const fragment = fragments.get(fragmentId);
      if (!fragment) throw new Error(`Extraction cites an unknown fragment: ${extraction.extraction_id} -> ${fragmentId}`);
      if (fragment.doc_key !== extraction.doc_key) throw new Error(`Extraction cites a fragment from another document: ${extraction.extraction_id} -> ${fragmentId}`);
    }
  }
  return { manifest, fragments, extractions };
}

/* ------------------------------------------------------------------ *
 * Database helpers.
 * ------------------------------------------------------------------ */

/**
 * Copy a database file to a project-local backup path.
 *
 * `VACUUM INTO` produces a consistent single-file snapshot even when the
 * source database is in WAL mode. The source is opened read-only.
 */
export function backupKnowledgeDatabase(sourcePath: string, target: string): { path: string; sha256: string; bytes: number } {
  const source = inside(sourcePath);
  if (!existsSync(source)) throw new Error(`Knowledge database is missing: ${source}`);
  const destination = inside(target);
  directory(dirname(destination));
  if (existsSync(destination)) throw new Error(`Backup target already exists; refusing to overwrite: ${destination}`);
  const db = new Database(source, { readonly: true });
  try {
    db.run("VACUUM INTO ?", [destination]);
  } finally {
    db.close();
  }
  const bytes = readFileSync(destination);
  return { path: destination, sha256: sha256(bytes), bytes: bytes.length };
}

const REQUIRED_TABLES = ["sources", "catalog_items", "raw_documents", "knowledge_extractions", "omp_skills", "catalog_items_fts", "extractions_fts"];

function assertSchema(db: Database): void {
  const rows = db.query("SELECT name FROM sqlite_master WHERE type='table' AND name IN (SELECT value FROM json_each(?))").all(JSON.stringify(REQUIRED_TABLES)) as { name: string }[];
  const present = new Set(rows.map(row => row.name));
  const missing = REQUIRED_TABLES.filter(name => !present.has(name));
  if (missing.length) throw new Error(`Knowledge database schema is incomplete; missing: ${missing.join(", ")}`);
}

/* ------------------------------------------------------------------ *
 * Skill rendering.
 * ------------------------------------------------------------------ */

interface SkillSpec {
  slug: string;
  title: string;
  cweId: string;
  vulnClass: string;
  applicability: string;
  steps: string;
  verification: string;
  guards: string;
  constraints: string;
  extractionIds: string[];
}

/**
 * Build the draft skill rows from the curated extractions.
 *
 * The step text is the curated extraction text, not source prose copied
 * verbatim: the source paragraphs are cited by fragment id and line span in
 * the provenance block so a reviewer can check every sentence.
 */
export function buildSkillSpecs(corpus: LoadedCorpus): SkillSpec[] {
  const byId = new Map(corpus.extractions.map(extraction => [extraction.extraction_id, extraction]));
  const bola = byId.get("ext_pilot_bola_0001");
  const bfla = byId.get("ext_pilot_bfla_0001");
  const asvs = byId.get("ext_pilot_asvs_authz_0001");
  if (!bola || !bfla || !asvs) throw new Error("The curated extraction set is incomplete");
  const provenance = (extraction: ExtractionSpec): string => extraction.fragment_ids
    .map(id => corpus.fragments.get(id))
    .filter((fragment): fragment is Fragment => Boolean(fragment))
    .map(fragment => `${fragment.fragment_id} [${fragment.kind}] lines ${fragment.line_start}-${fragment.line_end} sha256:${fragment.span_sha256}`)
    .join("; ");

  // Keep each complete context field inside the reader's admission limit.
  const constraints = (extraction: ExtractionSpec): string => [
    extraction.version_and_filter_constraints,
    "",
    `Source fragments (id [kind] lines span sha256): ${provenance(extraction)}`,
  ].join("\n");

  return [
    {
      slug: "pilot-bola-object-authorization",
      title: "Object-level authorization probe for API object references (BOLA / IDOR)",
      cweId: bola.cwe_id,
      vulnClass: bola.vuln_class,
      applicability: bola.preconditions,
      steps: [
        "## Scope",
        "",
        "This method applies to API endpoints that accept a client-controllable object identifier (ID, UUID or similar) and return or act on the referenced object.",
        "",
        "## Procedure",
        "",
        bola.discovery_method,
      ].join("\n"),
      verification: bola.verification_proof,
      guards: bola.false_positive_conditions,
      constraints: constraints(bola),
      extractionIds: [bola.extraction_id],
    },
    {
      slug: "pilot-bfla-function-authorization",
      title: "Function-level authorization probe for privileged API operations (BFLA)",
      cweId: bfla.cwe_id,
      vulnClass: bfla.vuln_class,
      applicability: bfla.preconditions,
      steps: [
        "## Scope",
        "",
        "This method applies when an API exposes operations that belong to distinct roles and the role restriction may be missing or inconsistently applied.",
        "",
        "## Procedure",
        "",
        bfla.discovery_method,
      ].join("\n"),
      verification: bfla.verification_proof,
      guards: bfla.false_positive_conditions,
      constraints: constraints(bfla),
      extractionIds: [bfla.extraction_id],
    },
    {
      slug: "pilot-authorization-design-verification",
      title: "Authorization design verification checklist (function, data, field and cross-tenant levels)",
      cweId: asvs.cwe_id,
      vulnClass: asvs.vuln_class,
      applicability: asvs.preconditions,
      steps: [
        "## Scope",
        "",
        "This method applies when the authorization model of an application is defined or under review, and its function-level, data-specific, field-level and cross-tenant properties must be verified.",
        "",
        "## Procedure",
        "",
        asvs.discovery_method,
      ].join("\n"),
      verification: asvs.verification_proof,
      guards: asvs.false_positive_conditions,
      constraints: constraints(asvs),
      extractionIds: [asvs.extraction_id],
    },
  ];
}

/**
 * Write the canonical review artifacts and their manifest.
 *
 * The artifacts are the exact bytes a reviewer must read and a publisher must
 * reproduce. They live in the corpus, never in the loadable skill directory.
 */
export function writePilotArtifacts(artifactDir: string, corpus: LoadedCorpus): { releaseDigest: string; manifestPath: string; skills: { skillSlug: string; artifactDigest: string }[] } {
  const extractionById = new Map(corpus.extractions.map(extraction => [extraction.extraction_id, extraction]));
  const specs = buildSkillSpecs(corpus);
  assertRenderableFields(specs);
  for (const spec of specs) {
    writeAtomic(join(artifactDir, `${spec.slug}.SKILL.md`), renderSkillMarkdown(spec, extractionById, corpus.manifest));
  }
  const digests = pilotArtifactDigests(corpus);
  const manifest = {
    schema_version: 1,
    kind: "harness-knowledge-pilot-artifacts",
    generated_at: new Date().toISOString(),
    release_digest: digests.releaseDigest,
    note: "Canonical artifact bytes for independent review. A reviewer records these digests in research/corpus/harness-pilot/reviews/reviews.json; publication re-renders and compares before it writes anything.",
    skills: digests.skills,
  };
  const manifestPath = join(artifactDir, "artifacts.manifest.json");
  writeJson(manifestPath, manifest);
  return { releaseDigest: digests.releaseDigest, manifestPath, skills: digests.skills };
}

/**
 * Refuse a skill whose rendered fields would be truncated by the reader.
 *
 * The reader refuses oversized reviewed fields; refuse them before import too.
 */
function assertRenderableFields(specs: SkillSpec[]): void {
  for (const spec of specs) {
    const fields: Record<string, string> = {
      applicability: spec.applicability,
      steps: spec.steps,
      verification: spec.verification,
      guards: spec.guards,
      constraints: spec.constraints,
    };
    for (const [name, value] of Object.entries(fields)) {
      if (value.length > 2000) {
        throw new Error(`Skill ${spec.slug} field '${name}' is ${value.length} characters; the knowledge reader truncates fields above 2000 characters, so the skill would reach the model with its provenance cut`);
      }
    }
  }
}

/**
 * Render the canonical skill artifact.
 *
 * The rendered bytes are identical in draft and published form. The file
 * itself states where the authoritative loadability state lives, so a
 * reviewer may hash exactly the bytes that will later be published.
 */
export function renderSkillMarkdown(spec: SkillSpec, extractions: Map<string, ExtractionSpec>, manifest: Manifest): string {
  const lines: string[] = [
    "---",
    `name: ${spec.slug}`,
    `description: ${spec.title}. Harness knowledge-pilot skill; loadable only after an independent review.`,
    "license: CC-BY-SA-4.0",
    "---",
    "",
    `# ${spec.title}`,
    "",
    "> Publication state is recorded in the knowledge catalog row `omp_skills.status`.",
    "> Review artifacts may exist before approval; loading also requires the exact recorded review and content binding.",
    "",
    "## When to use",
    "",
    `- ${spec.applicability}`,
    "",
    "## Harness policy (not source claims)",
    "",
    "Use only operator-owned accounts and objects, within the declared scope and traffic budget. Source discussion of third-party identifiers or brute force does not grant permission. Status alone never proves or rules out an effect, including HTTP 200, 401 or 403: establish the protected data/state witness and execute positive and negative controls.",
    "",
    spec.steps,
    "",
    "## Verification evidence",
    "",
    spec.verification,
    "",
    "## False-positive guards",
    "",
    spec.guards,
    "",
    "## Version and filter constraints",
    "",
    spec.constraints,
    "",
    "## Provenance",
    "",
    `- skill_id: ${pilotId(SKILL_ID_PREFIX, [spec.slug])}`,
    `- skill_slug: ${spec.slug}`,
    `- supporting_extraction_ids: ${spec.extractionIds.join(", ")}`,
    `- corpus_manifest_sha256: ${sha256(canonical(manifest))}`,
    "- publication_state_source: omp_skills.status (draft until an independent review publishes it)",
  ];
  for (const extractionId of spec.extractionIds) {
    const extraction = extractions.get(extractionId);
    if (!extraction) throw new Error(`Missing artifact extraction: ${extractionId}`);
    const source = manifest.sources.find(source => source.documents.some(document => document.key === extraction.doc_key));
    const document = source?.documents.find(document => document.key === extraction.doc_key);
    if (!source || !document) throw new Error(`Missing artifact source provenance: ${extractionId}`);
    lines.push(
      `- extraction ${extraction.extraction_id}: ${extraction.cwe_note}`,
      `- extraction_spec_sha256: ${sha256(canonical(extraction))}`,
      `- source: [${source.source_name}](${document.canonical_url}), revision ${source.revision}; attribution: ${source.publisher}.`,
      `- license: [${source.license_spdx}](https://creativecommons.org/licenses/by-sa/4.0/); [upstream license](${source.license_url}).`,
      "- changes: manually curated and condensed into a reusable method; analyst mappings and inferred procedure ordering are labelled; harness policy is an added operational constraint.",
    );
  }
  return `${lines.join("\n")}\n`;
}

/** Digest of every publishable artifact, keyed by slug, plus a release digest. */
export function pilotArtifactDigests(corpus: LoadedCorpus): { skills: { skillSlug: string; artifactDigest: string }[]; releaseDigest: string } {
  const extractionById = new Map(corpus.extractions.map(extraction => [extraction.extraction_id, extraction]));
  const specs = buildSkillSpecs(corpus);
  assertRenderableFields(specs);
  const skills = specs
    .map(spec => ({ skillSlug: spec.slug, artifactDigest: sha256(renderSkillMarkdown(spec, extractionById, corpus.manifest)) }))
    .sort((a, b) => (a.skillSlug < b.skillSlug ? -1 : a.skillSlug > b.skillSlug ? 1 : 0));
  const releaseDigest = sha256(skills.map(entry => `${entry.skillSlug}:${entry.artifactDigest}`).join("\n"));
  return { skills, releaseDigest };
}

/* ------------------------------------------------------------------ *
 * The pilot run.
 * ------------------------------------------------------------------ */

export interface PilotPaths {
  database: string;
  backupDir: string;
  auditDir: string;
  artifactDir: string;
  skillDir: string;
}

export interface PilotResult {
  status: "completed";
  database: string;
  backup: { path: string; sha256: string; bytes: number };
  manifestDigest: string;
  releaseDigest: string;
  sources: { sourceId: string; name: string; revision: string; license: string; documents: number }[];
  documents: { docId: string; itemId: string; url: string; sha256: string; inserted: boolean }[];
  extractions: { extractionId: string; docId: string; itemId: string; fragments: number; inserted: boolean }[];
  skills: { skillId: string; slug: string; status: string; artifactDigest: string; extractedFrom: string[] }[];
  auditManifest: string;
  artifactManifest: string;
  notes: string[];
}

export const DEFAULT_PILOT_PATHS: PilotPaths = {
  database: "deliverables/vuln_knowledge_base.db",
  backupDir: "deliverables/backups",
  auditDir: `${CORPUS}/audit`,
  artifactDir: `${CORPUS}/artifacts`,
  skillDir: "harness/skills",
};

/**
 * Ingest the pinned pilot corpus into a knowledge database.
 *
 * The whole write is one transaction. If any part fails, nothing is written.
 * Re-running is a no-op: rows are keyed by content-derived identifiers and
 * identical content is left untouched, so the operation is idempotent.
 */
export async function runKnowledgePilot(paths: PilotPaths = DEFAULT_PILOT_PATHS): Promise<PilotResult> {
  const corpus = loadPilotCorpus();
  const notes: string[] = [];
  const manifestDigest = sha256(JSON.stringify(sortValue(corpus.manifest)));
  const skillSpecs = buildSkillSpecs(corpus);
  assertRenderableFields(skillSpecs);
  const extractionById = new Map(corpus.extractions.map(extraction => [extraction.extraction_id, extraction]));
  const digests = pilotArtifactDigests(corpus);
  const digestBySlug = new Map(digests.skills.map(entry => [entry.skillSlug, entry.artifactDigest]));

  const databasePath = inside(paths.database);
  if (!existsSync(databasePath)) throw new Error(`Knowledge database is missing: ${databasePath}`);
  const db = new Database(databasePath, { readwrite: true });
  db.exec("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=10000;");
  assertSchema(db);

  // The source rows must exist and must still be RAG-eligible. Their identifiers
  // are read from the database, never assumed.
  for (const source of corpus.manifest.sources) {
    const row = db.query("SELECT source_id, name, license, is_rag_eligible, access, verification_status, content_class FROM sources WHERE source_id = ?").get(source.source_id) as
      | { source_id: string; name: string; license: string; is_rag_eligible: number; access: string; verification_status: string; content_class: string }
      | null;
    if (!row) throw new Error(`Pinned source is not present in the knowledge database: ${source.source_id}`);
    if (Number(row.is_rag_eligible) !== 1) throw new Error(`Pinned source is not RAG-eligible: ${source.source_id}`);
    if (row.content_class === "training_ctf") throw new Error(`Pinned source is a training/CTF holdout: ${source.source_id}`);
    const blocked = db.query("SELECT rule_id FROM eval_contamination_rules WHERE source_id = ? AND COALESCE(block_from_rag, 1) = 1 LIMIT 1").get(source.source_id);
    if (blocked) throw new Error(`Pinned source is covered by a quarantine rule: ${source.source_id}`);
  }

  assertKnowledgeAdmission(db, corpus.manifest.sources.map(source => source.source_id), []);
  const backup = backupKnowledgeDatabase(paths.database, join(paths.backupDir, `vuln_knowledge_base.pre-pilot.${manifestDigest.slice(0, 12)}.${Date.now()}.db`));
  notes.push(`Pre-mutation backup written to ${backup.path} (sha256 ${backup.sha256}).`);

  const documents: PilotResult["documents"] = [];
  const extractions: PilotResult["extractions"] = [];
  const skills: PilotResult["skills"] = [];
  const timestamp = new Date().toISOString();

  const insertItem = db.prepare("INSERT INTO catalog_items (item_id, source_id, source_name, title, url, published_date, origin, http_status, language, content_class, is_eval_holdout) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)");
  const insertItemFts = db.prepare("INSERT INTO catalog_items_fts (rowid, item_id, source_id, source_name, title, url) VALUES (?, ?, ?, ?, ?, ?)");
  const insertDocument = db.prepare("INSERT INTO raw_documents (doc_id, item_id, source_id, url, canonical_sha256, published_date, fetched_at, tech_stack_csv, cwe_csv, raw_content, license_snapshot, redistribution_allowed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
  const insertExtraction = db.prepare("INSERT INTO knowledge_extractions (extraction_id, doc_id, item_id, source_id, cwe_id, vuln_class, target_technology, affected_versions, root_cause, preconditions, discovery_method, verification_proof, false_positive_conditions, bypass_technique, bypass_validity_constraints, extractor_model, verified_by_human, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)");
  const insertExtractionFts = db.prepare("INSERT INTO extractions_fts (rowid, extraction_id, vuln_class, root_cause, preconditions, discovery_method, false_positive_conditions, bypass_technique) VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
  const insertSkill = db.prepare("INSERT INTO omp_skills (skill_id, skill_slug, title, cwe_id, vuln_class, applicability_preconditions, discovery_and_test_steps_md, verification_evidence_spec, false_positive_guards, version_and_filter_constraints, supporting_extraction_ids_json, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");

  const transaction = db.transaction(() => {
    for (const source of corpus.manifest.sources) {
      for (const document of source.documents) {
        const docId = pilotId(DOC_ID_PREFIX, [source.source_id, document.upstream_path, document.sha256]);
        const item = pilotId(ITEM_ID_PREFIX, [source.source_id, document.canonical_url]);
        const content = readFileSync(inside(document.local_path), "utf8");
        const title = firstHeading(content) ?? document.file;

        const existingItem = db.query("SELECT item_id, source_id, url FROM catalog_items WHERE item_id = ? OR url = ?").get(item, document.canonical_url) as { item_id: string; source_id: string; url: string } | null;
        if (existingItem) {
          if (existingItem.source_id !== source.source_id) throw new Error(`Catalog item ${existingItem.item_id} belongs to another source; refusing to reassign`);
          if (existingItem.url !== document.canonical_url) throw new Error(`Catalog item ${existingItem.item_id} already uses another URL; refusing to reassign`);
        } else {
          insertItem.run(item, source.source_id, source.source_name, title, document.canonical_url, document.last_modified_date.slice(0, 10), "harness_knowledge_pilot", null, "en", "methodology_guide");
          const itemRow = db.query<{ rowid: number }, [string]>("SELECT rowid FROM catalog_items WHERE item_id = ?").get(item);
          if (!itemRow) throw new Error(`Catalog item was not written: ${item}`);
          insertItemFts.run(Number(itemRow.rowid), item, source.source_id, source.source_name, title, document.canonical_url);
        }

        const existingDoc = db.query("SELECT doc_id, canonical_sha256, raw_content FROM raw_documents WHERE doc_id = ? OR url = ?").get(docId, document.canonical_url) as { doc_id: string; canonical_sha256: string; raw_content: string } | null;
        let docInserted = false;
        if (existingDoc) {
          if (existingDoc.canonical_sha256 !== document.sha256 || existingDoc.raw_content !== content) {
            throw new Error(`Stored document ${existingDoc.doc_id} differs from the pinned revision; refusing to overwrite`);
          }
        } else {
          insertDocument.run(
            docId,
            item,
            source.source_id,
            document.canonical_url,
            document.sha256,
            document.last_modified_date.slice(0, 10),
            timestamp,
            "",
            "",
            content,
            `${source.license_spdx} (${source.license_file}, sha256:${source.license.sha256})`,
            1,
          );
          docInserted = true;
        }
        documents.push({ docId, itemId: item, url: document.canonical_url, sha256: document.sha256, inserted: docInserted });

        for (const spec of corpus.extractions.filter(candidate => candidate.doc_key === document.key)) {
          const extractionRow = db.query("SELECT extraction_id, root_cause FROM knowledge_extractions WHERE extraction_id = ?").get(spec.extraction_id) as { extraction_id: string; root_cause: string } | null;
          let extractionInserted = false;
          if (extractionRow) {
            if (extractionRow.root_cause !== spec.root_cause) {
              throw new Error(`Stored extraction ${spec.extraction_id} differs from the curated text; refusing to overwrite`);
            }
          } else {
            insertExtraction.run(
              spec.extraction_id,
              docId,
              item,
              source.source_id,
              spec.cwe_id,
              spec.vuln_class,
              spec.target_technology,
              spec.affected_versions,
              spec.root_cause,
              spec.preconditions,
              spec.discovery_method,
              spec.verification_proof,
              spec.false_positive_conditions,
              spec.bypass_technique,
              spec.bypass_validity_constraints,
              "manual-curation@knowledge-pilot",
              timestamp,
            );
            const writtenRow = db.query<{ rowid: number }, [string]>("SELECT rowid FROM knowledge_extractions WHERE extraction_id = ?").get(spec.extraction_id);
            if (!writtenRow) throw new Error(`Extraction was not written: ${spec.extraction_id}`);
            insertExtractionFts.run(Number(writtenRow.rowid), spec.extraction_id, spec.vuln_class, spec.root_cause, spec.preconditions, spec.discovery_method, spec.false_positive_conditions, spec.bypass_technique);
            extractionInserted = true;
          }
          extractions.push({ extractionId: spec.extraction_id, docId, itemId: item, fragments: spec.fragment_ids.length, inserted: extractionInserted });
        }
      }
    }

    for (const spec of skillSpecs) {
      const existing = db.query("SELECT skill_id, status FROM omp_skills WHERE skill_id = ? OR skill_slug = ?").get(pilotId(SKILL_ID_PREFIX, [spec.slug]), spec.slug) as { skill_id: string; status: string } | null;
      if (existing) {
        if (existing.skill_id !== pilotId(SKILL_ID_PREFIX, [spec.slug])) throw new Error(`Skill slug ${spec.slug} already belongs to another skill id; refusing to reassign`);
      } else {
        insertSkill.run(
          pilotId(SKILL_ID_PREFIX, [spec.slug]),
          spec.slug,
          spec.title,
          spec.cweId,
          spec.vulnClass,
          spec.applicability,
          spec.steps,
          spec.verification,
          spec.guards,
          spec.constraints,
          JSON.stringify(spec.extractionIds),
          "draft",
          timestamp,
        );
      }
      skills.push({
        skillId: pilotId(SKILL_ID_PREFIX, [spec.slug]),
        slug: spec.slug,
        status: existing?.status ?? "draft",
        artifactDigest: digestBySlug.get(spec.slug) ?? "",
        extractedFrom: spec.extractionIds,
      });
    }
    assertPilotRows(db, corpus, ["draft", "reviewed", "published"]);
  });

  try {
    transaction.immediate();
  } finally {
    db.close();
  }

  // The artifacts a reviewer must inspect. These are written to the corpus,
  // never to the loadable skill directory.
  const writtenArtifacts = writePilotArtifacts(paths.artifactDir, corpus);
  const artifactManifestPath = writtenArtifacts.manifestPath;

  const audit = {
    schema_version: 1,
    kind: "harness-knowledge-pilot-audit",
    generated_at: timestamp,
    manifest_digest: manifestDigest,
    manifest_path: MANIFEST_PATH,
    database: { path: paths.database, backup },
    sources: corpus.manifest.sources.map(source => ({
      source_id: source.source_id,
      name: source.source_name,
      repository: source.repository,
      revision: source.revision,
      revision_date: source.revision_date,
      release_tag: source.release_tag,
      license: source.license_spdx,
      license_sha256: source.license.sha256,
      retrieval: source.retrieval,
      retrieval_verified_by: source.retrieval_verified_by,
    })),
    documents,
    extractions,
    skills,
    integrity: {
      human_verification_asserted_by_this_import: false,
      extractor_model: "manual-curation@knowledge-pilot",
      independent_review_performed_by_this_import: false,
      published_skills_by_this_import: 0,
      loadable_skill_statuses: LOADABLE_SKILL_STATUSES,
    },
    honest_limitations: [
      "The extractions are AI-assisted manual curation from cited fragments, not output from a dedicated extraction model/API or GPU pipeline.",
      "No human verification is claimed. New skills are drafts; existing statuses are preserved on an idempotent rerun.",
      "The pilot covers three documents from two sources and is not coverage of either corpus.",
      "Fields the sources do not state are recorded as 'not stated in source'; analyst mappings (for example the CWE identifiers) are labelled as such in the extraction notes.",
      "The ASVS extraction restates verification requirements; its step order is an analyst mapping, not a procedure printed in the source.",
    ],
  };
  const auditPath = join(paths.auditDir, `pilot-run.${manifestDigest.slice(0, 12)}.${Date.now()}.json`);
  writeJson(auditPath, audit);

  notes.push(`Audit manifest written to ${auditPath}.`);
  notes.push(`Canonical artifacts written to ${paths.artifactDir} for independent review.`);
  notes.push("No skill was published by this import: new skills are drafts and existing statuses are preserved.");
  return {
    status: "completed",
    database: paths.database,
    backup,
    manifestDigest,
    releaseDigest: digests.releaseDigest,
    sources: corpus.manifest.sources.map(source => ({
      sourceId: source.source_id,
      name: source.source_name,
      revision: source.revision,
      license: source.license_spdx,
      documents: source.documents.length,
    })),
    documents,
    extractions,
    skills,
    auditManifest: auditPath,
    artifactManifest: artifactManifestPath,
    notes,
  };
}

/* ------------------------------------------------------------------ *
 * Publication.
 * ------------------------------------------------------------------ */

export interface PublishResult {
  status: "published" | "rejected";
  reviewer: string;
  published: { skillId: string; slug: string; path: string; digest: string }[];
  rejected: { skillId: string; slug: string; reason: string }[];
  reasons: string[];
}

export interface PublishPaths extends PilotPaths {
  reviews: string;
}

/**
 * Publish draft skills as loadable, after an independent review.
 *
 * The reviewer supplies a release digest. That digest must match a review
 * record that was written by a reviewer, and every artifact this function
 * would write must have the exact digest that record lists. A mismatch is
 * refused: the reviewer must have reviewed the bytes that will be published,
 * not some other rendering.
 *
 * Publication is deliberately narrow:
 *   - only skills whose stored status is `draft` are considered;
 *   - the stored draft row must still equal the curated draft;
 *   - every supporting extraction must exist, must still match the curated
 *     text, and its source, document, licence and quarantine state must
 *     satisfy the same rules the knowledge reader applies;
 *   - publication sets the status to `published`; it never asserts human
 *     verification of the supporting extractions, and
 *     `knowledge_extractions.verified_by_human` stays 0.
 */
/** Exact pilot content expected in the existing schema; timestamps are not method content. */
export function pilotExpectedRows(corpus: LoadedCorpus): { documents: Record<string, unknown>[]; extractions: Record<string, unknown>[]; skills: Record<string, unknown>[] } {
  const documents: Record<string, unknown>[] = [];
  const extractions: Record<string, unknown>[] = [];
  for (const source of corpus.manifest.sources) for (const document of source.documents) {
    const docId = pilotId(DOC_ID_PREFIX, [source.source_id, document.upstream_path, document.sha256]);
    const itemId = pilotId(ITEM_ID_PREFIX, [source.source_id, document.canonical_url]);
    documents.push({ doc_id: docId, item_id: itemId, source_id: source.source_id, url: document.canonical_url,
      canonical_sha256: document.sha256, raw_content: readFileSync(inside(document.local_path), "utf8"),
      license_snapshot: `${source.license_spdx} (${source.license_file}, sha256:${source.license.sha256})`, redistribution_allowed: 1 });
    for (const extraction of corpus.extractions.filter(entry => entry.doc_key === document.key)) {
      const { extraction_id, cwe_id, vuln_class, target_technology, affected_versions, root_cause, preconditions,
        discovery_method, verification_proof, false_positive_conditions, bypass_technique, bypass_validity_constraints } = extraction;
      extractions.push({ extraction_id, doc_id: docId, item_id: itemId, source_id: source.source_id,
        cwe_id, vuln_class, target_technology, affected_versions, root_cause, preconditions, discovery_method,
        verification_proof, false_positive_conditions, bypass_technique, bypass_validity_constraints,
        extractor_model: "manual-curation@knowledge-pilot" });
    }
  }
  const skills = buildSkillSpecs(corpus).map(spec => ({ skill_id: pilotId(SKILL_ID_PREFIX, [spec.slug]),
    skill_slug: spec.slug, title: spec.title, cwe_id: spec.cweId, vuln_class: spec.vulnClass,
    applicability_preconditions: spec.applicability, discovery_and_test_steps_md: spec.steps,
    verification_evidence_spec: spec.verification, false_positive_guards: spec.guards,
    version_and_filter_constraints: spec.constraints, supporting_extraction_ids_json: JSON.stringify(spec.extractionIds) }));
  return { documents, extractions, skills };
}

function assertPilotRows(db: Database, corpus: LoadedCorpus, statuses: string[]): void {
  const expected = pilotExpectedRows(corpus);
  for (const [table, key, rows] of [
    ["raw_documents", "doc_id", expected.documents],
    ["knowledge_extractions", "extraction_id", expected.extractions],
    ["omp_skills", "skill_id", expected.skills],
  ] as const) for (const wanted of rows) {
    const row = db.query(`SELECT * FROM ${table} WHERE ${key}=?`).get(String(wanted[key])) as Record<string, unknown> | null;
    if (!row || Object.entries(wanted).some(([field, value]) => row[field] !== value)) throw new Error(`Stored ${table} row differs from the complete curated content: ${wanted[key]}`);
    if (table === "omp_skills" && !statuses.includes(String(row.status))) throw new Error(`Skill ${wanted[key]} has non-publishable status ${row.status}`);
  }
  const expectedIds = new Set(expected.skills.map(row => row.skill_id));
  const pilotRows = db.query("SELECT skill_id FROM omp_skills WHERE skill_slug LIKE 'pilot-%' OR skill_id LIKE 'skl_pilot_%'").all() as { skill_id: string }[];
  if (pilotRows.length !== expected.skills.length || pilotRows.some(row => !expectedIds.has(row.skill_id))) throw new Error("The stored pilot skill set is not the complete reviewed release");
  for (const doc of expected.documents) {
    const item = db.query("SELECT source_id,url,is_eval_holdout FROM catalog_items WHERE item_id=?").get(String(doc.item_id)) as Record<string, unknown> | null;
    if (!item || item.source_id !== doc.source_id || item.url !== doc.url || Number(item.is_eval_holdout) !== 0) throw new Error(`Pinned document/item lineage differs: ${doc.doc_id}`);
  }
  assertKnowledgeAdmission(db, corpus.manifest.sources.map(source => source.source_id), corpus.extractions.map(extraction => extraction.extraction_id));
}

export async function publishPilotSkills(reviewDigest: string, reviewer: string, paths: PublishPaths = { ...DEFAULT_PILOT_PATHS, reviews: `${CORPUS}/reviews/reviews.json` }): Promise<PublishResult> {
  const reject = (reason: string, rejected: PublishResult["rejected"] = []): PublishResult => ({ status: "rejected", reviewer, published: [], rejected, reasons: [reason] });
  const corpus = loadPilotCorpus();
  if (typeof reviewDigest !== "string" || !/^[0-9a-f]{64}$/.test(reviewDigest)) return reject("The review digest must be a lowercase SHA-256 hex digest.");
  if (typeof reviewer !== "string" || !reviewer.trim()) return reject("A reviewer identity is required.");
  const digests = pilotArtifactDigests(corpus);
  if (digests.releaseDigest !== reviewDigest) return reject("The reviewed release digest does not match the complete current canonical release.");
  let review;
  try { review = readReview(paths.reviews, reviewDigest, reviewer); }
  catch (error) { return reject(error instanceof Error ? error.message : String(error)); }
  const approved = new Map(review.skills.map(entry => [entry.skillSlug, entry.artifactDigest]));
  const rejected = digests.skills.filter(entry => approved.get(entry.skillSlug) !== entry.artifactDigest)
    .map(entry => ({ skillId: pilotId(SKILL_ID_PREFIX, [entry.skillSlug]), slug: entry.skillSlug, reason: "Canonical artifact does not match its recorded review." }));
  if (rejected.length || review.skills.length !== digests.skills.length) return reject("The review must cover the exact complete artifact set.", rejected);

  const databasePath = inside(paths.database);
  if (!existsSync(databasePath)) throw new Error(`Knowledge database is missing: ${databasePath}`);
  const db = new Database(databasePath, { readwrite: true });
  try {
    db.exec("PRAGMA busy_timeout=10000; PRAGMA foreign_keys=ON;");
    assertSchema(db);
    const publish = db.transaction(() => {
      // Validation and promotion share the write lock: a concurrent curator
      // cannot change method rows in the gap between checking and promotion.
      assertPilotRows(db, corpus, ["draft"]);
      const specs = buildSkillSpecs(corpus);
      const extractionById = new Map(corpus.extractions.map(entry => [entry.extraction_id, entry]));
      const published = specs.map(spec => ({ skillId: pilotId(SKILL_ID_PREFIX, [spec.slug]), slug: spec.slug,
        path: join(paths.skillDir, spec.slug, "SKILL.md"), digest: approved.get(spec.slug)! }));
      const bindings: SkillReviewBinding[] = published.map(entry => ({ skillId: entry.skillId, slug: entry.slug,
        contentDigest: skillContentDigest(db, entry.skillId), artifactPath: inside(entry.path), artifactDigest: entry.digest,
        reviewFile: inside(paths.reviews), reviewId: review.reviewId, reviewer, releaseDigest: reviewDigest,
        reviewRecordDigest: sha256(canonical(review)) }));
      // File failure rolls the database back to drafts. Readers always require
      // both a loadable status and its byte-bound local review record.
      for (const [index, entry] of published.entries()) writeAtomic(entry.path, renderSkillMarkdown(specs[index], extractionById, corpus.manifest));
      writeSkillReviewBindings(paths.database, bindings);
      const update = db.prepare("UPDATE omp_skills SET status='published' WHERE skill_id=? AND status='draft'");
      for (const entry of published) if (update.run(entry.skillId).changes !== 1) throw new Error(`Concurrent skill promotion refused: ${entry.skillId}`);
      const publicationPath = join(paths.auditDir, `pilot-publication.${sha256(`${reviewDigest}\n${reviewer}`).slice(0, 12)}.json`);
      writeJson(publicationPath, { schema_version: 1, kind: "harness-knowledge-pilot-publication-intent", prepared_at: new Date().toISOString(),
        reviewer, review_id: review.reviewId, review_digest: reviewDigest,
        published: published.map(entry => ({ skillId: entry.skillId, slug: entry.slug, path: entry.path, artifactDigest: entry.digest })),
        note: "Prepared before SQLite COMMIT. Committed catalog status plus the runtime-checked review binding are authoritative; an orphan intent does not prove publication. Independent AI review only; no human verification or malicious-local-writer resistance is claimed." });
      return { status: "published" as const, reviewer, published, rejected: [], reasons: [`Publication record written to ${publicationPath}.`] };
    });
    return publish.immediate();
  } catch (error) {
    return reject(error instanceof Error ? error.message : String(error));
  } finally { db.close(); }
}
