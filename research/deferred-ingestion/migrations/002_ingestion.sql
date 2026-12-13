-- 002_ingestion.sql
-- Phase-2 public research ingestion: strictly ADDITIVE schema changes.
--
-- Rules honoured by this file:
--   * No DROP / no DELETE of Phase-1 data. Phase-1 rows (sources, catalog_items,
--     eval_contamination_rules) keep their identifiers and content.
--   * Every ALTER TABLE ... ADD COLUMN is executed by the migration runner only
--     after PRAGMA table_info() proves the column is missing (introspection-safe).
--   * Every CREATE uses IF NOT EXISTS so re-applying is a no-op.
--   * FTS5 mirrors are rebuilt only when the runner detects rowid drift; the
--     already populated Phase-1 rows are never inserted twice.
--   * Holdout (evaluation contamination) data is *retained* but excluded from the
--     document-safe view; nothing is deleted to "hide" it.
--
-- Objects created:
--   1. catalog_items          : canonical URL columns + discovery attribution/metadata
--   2. catalog_item_origins   : multiple source origins per canonical URL
--   3. raw_documents          : canonical URL, content type, license, holdout, metadata
--   4. document_aliases       : alternate URL / source / license / holdout provenance
--   5. holdout_url_rules      : normalised eval_contamination_rules URL patterns
--   6. ingestion_*            : run, checkpoint, problem and counter bookkeeping
--   7. raw_documents_fts      : real FTS5 document index (+ insert/update/delete triggers)
--   8. catalog_items_fts sync : insert/update/delete triggers (rows already populated)
--   9. v_documents_safe       : document-safe view (holdout source/URL rules + tainted mirrors)

-- ---------------------------------------------------------------------------
-- 1. Catalog discovery attribution and metadata
-- ---------------------------------------------------------------------------
ALTER TABLE catalog_items ADD COLUMN canonical_url TEXT;
ALTER TABLE catalog_items ADD COLUMN canonical_host TEXT;
ALTER TABLE catalog_items ADD COLUMN canonical_path TEXT;
ALTER TABLE catalog_items ADD COLUMN discovery_metadata_json TEXT;
ALTER TABLE catalog_items ADD COLUMN first_seen_at TEXT;
ALTER TABLE catalog_items ADD COLUMN last_seen_at TEXT;
ALTER TABLE catalog_items ADD COLUMN first_run_id TEXT;
ALTER TABLE catalog_items ADD COLUMN last_run_id TEXT;

CREATE INDEX IF NOT EXISTS idx_catalog_items_canonical_url ON catalog_items(canonical_url);
CREATE INDEX IF NOT EXISTS idx_catalog_items_canonical_host ON catalog_items(canonical_host);

CREATE TABLE IF NOT EXISTS catalog_item_origins (
    origin_id INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id TEXT NOT NULL REFERENCES catalog_items(item_id) ON DELETE CASCADE,
    source_id TEXT REFERENCES sources(source_id) ON DELETE SET NULL,
    url TEXT NOT NULL,
    canonical_url TEXT,
    role TEXT NOT NULL DEFAULT 'unknown',
    origin_kind TEXT,
    discovered_at TEXT NOT NULL,
    discovery_metadata_json TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_catalog_item_origins
    ON catalog_item_origins(item_id, IFNULL(source_id, ''), IFNULL(canonical_url, ''), IFNULL(url, ''));
CREATE INDEX IF NOT EXISTS idx_catalog_item_origins_item ON catalog_item_origins(item_id);
CREATE INDEX IF NOT EXISTS idx_catalog_item_origins_source ON catalog_item_origins(source_id);
CREATE INDEX IF NOT EXISTS idx_catalog_item_origins_canonical ON catalog_item_origins(canonical_url);

-- ---------------------------------------------------------------------------
-- 2. Raw document provenance (holdout / content type / metadata / license)
-- ---------------------------------------------------------------------------
ALTER TABLE raw_documents ADD COLUMN canonical_url TEXT;
ALTER TABLE raw_documents ADD COLUMN canonical_host TEXT;
ALTER TABLE raw_documents ADD COLUMN canonical_path TEXT;
ALTER TABLE raw_documents ADD COLUMN title TEXT;
ALTER TABLE raw_documents ADD COLUMN content_class TEXT;
ALTER TABLE raw_documents ADD COLUMN content_type TEXT;
ALTER TABLE raw_documents ADD COLUMN language TEXT;
ALTER TABLE raw_documents ADD COLUMN metadata_json TEXT;
ALTER TABLE raw_documents ADD COLUMN license_id TEXT;
ALTER TABLE raw_documents ADD COLUMN license_origin TEXT;
ALTER TABLE raw_documents ADD COLUMN license_obligation TEXT;
ALTER TABLE raw_documents ADD COLUMN retrieval_scope TEXT;
ALTER TABLE raw_documents ADD COLUMN is_holdout INTEGER DEFAULT 0;
ALTER TABLE raw_documents ADD COLUMN holdout_reason TEXT;
ALTER TABLE raw_documents ADD COLUMN first_seen_at TEXT;
ALTER TABLE raw_documents ADD COLUMN last_seen_at TEXT;
ALTER TABLE raw_documents ADD COLUMN first_run_id TEXT;
ALTER TABLE raw_documents ADD COLUMN last_run_id TEXT;

CREATE INDEX IF NOT EXISTS idx_raw_documents_canonical_url ON raw_documents(canonical_url);
CREATE INDEX IF NOT EXISTS idx_raw_documents_canonical_sha ON raw_documents(canonical_sha256);
CREATE INDEX IF NOT EXISTS idx_raw_documents_source ON raw_documents(source_id);

-- Alternate URL / source / license / holdout provenance for content duplicates.
CREATE TABLE IF NOT EXISTS document_aliases (
    alias_id INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_id TEXT NOT NULL REFERENCES raw_documents(doc_id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    canonical_url TEXT NOT NULL,
    canonical_sha256 TEXT,
    source_id TEXT REFERENCES sources(source_id) ON DELETE SET NULL,
    source_name TEXT,
    item_id TEXT REFERENCES catalog_items(item_id) ON DELETE SET NULL,
    license_id TEXT,
    license_origin TEXT,
    license_snapshot TEXT,
    is_holdout INTEGER NOT NULL DEFAULT 0,
    holdout_reason TEXT,
    discovered_at TEXT NOT NULL,
    metadata_json TEXT,
    first_run_id TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_document_aliases
    ON document_aliases(doc_id, IFNULL(canonical_url, ''), IFNULL(source_id, ''));
CREATE INDEX IF NOT EXISTS idx_document_aliases_canonical ON document_aliases(canonical_url);
CREATE INDEX IF NOT EXISTS idx_document_aliases_doc ON document_aliases(doc_id);

-- ---------------------------------------------------------------------------
-- 3. Normalised holdout URL rules (populated from eval_contamination_rules)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS holdout_url_rules (
    rule_id INTEGER PRIMARY KEY,
    source_id TEXT,
    source_name TEXT,
    rule_type TEXT,
    pattern TEXT NOT NULL,
    canonical_pattern TEXT,
    host TEXT NOT NULL DEFAULT '',
    host_alt TEXT NOT NULL DEFAULT '',
    path_prefix TEXT NOT NULL DEFAULT '',
    block_from_rag INTEGER NOT NULL DEFAULT 1,
    block_from_skill_synthesis INTEGER NOT NULL DEFAULT 1,
    reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_holdout_url_rules_host ON holdout_url_rules(host);

-- ---------------------------------------------------------------------------
-- 4. Ingestion run / checkpoint / problem / counter bookkeeping
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS schema_migrations (
    migration_id TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL,
    checksum TEXT
);

CREATE TABLE IF NOT EXISTS ingestion_runs (
    run_id TEXT PRIMARY KEY,
    adapter TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL DEFAULT 'running',
    db_path TEXT,
    batch_size INTEGER,
    reason TEXT,
    counters_json TEXT,
    notes TEXT
);

CREATE INDEX IF NOT EXISTS idx_ingestion_runs_adapter ON ingestion_runs(adapter, started_at);

CREATE TABLE IF NOT EXISTS ingestion_checkpoints (
    run_id TEXT NOT NULL REFERENCES ingestion_runs(run_id) ON DELETE CASCADE,
    adapter TEXT NOT NULL,
    scope TEXT NOT NULL,
    cursor_json TEXT,
    state TEXT NOT NULL DEFAULT 'running',
    error TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (run_id, scope)
);

CREATE INDEX IF NOT EXISTS idx_ingestion_checkpoints_scope
    ON ingestion_checkpoints(adapter, scope, updated_at);

CREATE TABLE IF NOT EXISTS ingestion_problems (
    problem_id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT REFERENCES ingestion_runs(run_id) ON DELETE SET NULL,
    adapter TEXT,
    scope TEXT,
    message TEXT NOT NULL,
    url TEXT,
    status INTEGER,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ingestion_problems_run ON ingestion_problems(run_id, created_at);

CREATE TABLE IF NOT EXISTS ingestion_counters (
    counter TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- 5. Real FTS5 document index (raw_documents is currently unindexed)
-- ---------------------------------------------------------------------------
CREATE VIRTUAL TABLE IF NOT EXISTS raw_documents_fts USING fts5(
    doc_id UNINDEXED,
    source_id UNINDEXED,
    title,
    url,
    content_class,
    tech_stack_csv,
    cwe_csv,
    raw_content,
    tokenize = 'unicode61'
);

CREATE TRIGGER IF NOT EXISTS raw_documents_fts_ai AFTER INSERT ON raw_documents BEGIN
    INSERT INTO raw_documents_fts(rowid, doc_id, source_id, title, url, content_class, tech_stack_csv, cwe_csv, raw_content)
    VALUES (new.rowid, new.doc_id, new.source_id, new.title, new.url, new.content_class,
            new.tech_stack_csv, new.cwe_csv, new.raw_content);
END;

CREATE TRIGGER IF NOT EXISTS raw_documents_fts_au AFTER UPDATE OF doc_id, source_id, title, url, content_class, tech_stack_csv, cwe_csv, raw_content ON raw_documents BEGIN
    DELETE FROM raw_documents_fts WHERE rowid = old.rowid;
    INSERT INTO raw_documents_fts(rowid, doc_id, source_id, title, url, content_class, tech_stack_csv, cwe_csv, raw_content)
    VALUES (new.rowid, new.doc_id, new.source_id, new.title, new.url, new.content_class,
            new.tech_stack_csv, new.cwe_csv, new.raw_content);
END;

CREATE TRIGGER IF NOT EXISTS raw_documents_fts_ad AFTER DELETE ON raw_documents BEGIN
    DELETE FROM raw_documents_fts WHERE rowid = old.rowid;
END;

-- ---------------------------------------------------------------------------
-- 6. catalog_items_fts synchronisation triggers.
--    The Phase-1 index is already populated (one row per catalog item); the
--    triggers keep it in step for rows inserted/updated during Phase-2 and
--    never re-insert an existing rowid.
-- ---------------------------------------------------------------------------
CREATE TRIGGER IF NOT EXISTS catalog_items_fts_ai AFTER INSERT ON catalog_items BEGIN
    INSERT INTO catalog_items_fts(rowid, item_id, source_id, source_name, title, url)
    VALUES (new.rowid, new.item_id, new.source_id, new.source_name, new.title, new.url);
END;

CREATE TRIGGER IF NOT EXISTS catalog_items_fts_au AFTER UPDATE OF item_id, source_id, source_name, title, url ON catalog_items BEGIN
    DELETE FROM catalog_items_fts WHERE rowid = old.rowid;
    INSERT INTO catalog_items_fts(rowid, item_id, source_id, source_name, title, url)
    VALUES (new.rowid, new.item_id, new.source_id, new.source_name, new.title, new.url);
END;

CREATE TRIGGER IF NOT EXISTS catalog_items_fts_ad AFTER DELETE ON catalog_items BEGIN
    DELETE FROM catalog_items_fts WHERE rowid = old.rowid;
END;

-- ---------------------------------------------------------------------------
-- 7. Document-safe view.
--    Excludes: holdout sources, holdout URL rules, documents tainted by a
--    holdout origin, and exact-content mirrors of holdout documents.
-- ---------------------------------------------------------------------------
CREATE VIEW IF NOT EXISTS v_documents_safe AS
SELECT
    d.doc_id,
    d.item_id,
    d.source_id,
    d.url,
    d.canonical_url,
    d.canonical_sha256,
    d.title,
    d.published_date,
    d.fetched_at,
    d.tech_stack_csv,
    d.cwe_csv,
    d.content_class,
    d.content_type,
    d.language,
    d.license_id,
    d.license_snapshot,
    d.license_origin,
    d.license_obligation,
    d.redistribution_allowed,
    d.retrieval_scope,
    d.metadata_json
FROM raw_documents d
WHERE COALESCE(d.is_holdout, 0) = 0
  AND NOT EXISTS (
        SELECT 1 FROM raw_documents t
        WHERE COALESCE(t.is_holdout, 0) = 1
          AND t.canonical_sha256 IS NOT NULL
          AND t.canonical_sha256 = d.canonical_sha256)
  AND NOT EXISTS (
        SELECT 1 FROM document_aliases a
        WHERE a.doc_id = d.doc_id AND COALESCE(a.is_holdout, 0) = 1)
  AND NOT EXISTS (
        SELECT 1 FROM holdout_url_rules r
        WHERE COALESCE(r.block_from_rag, 1) = 1
          AND r.host <> ''
          AND (d.canonical_host = r.host
               OR (r.host_alt <> '' AND d.canonical_host = r.host_alt))
          AND substr(d.canonical_path, 1, length(r.path_prefix)) = r.path_prefix)
  AND EXISTS (
        SELECT 1 FROM sources s
        WHERE s.source_id = d.source_id AND COALESCE(s.is_rag_eligible, 1) = 1);

-- Diagnostic view: why a stored document is not retrievable (provenance kept).
CREATE VIEW IF NOT EXISTS v_document_holdout_exclusions AS
SELECT
    d.doc_id,
    d.url,
    d.canonical_url,
    d.canonical_sha256,
    d.source_id,
    CASE
        WHEN COALESCE(d.is_holdout, 0) = 1 THEN 'holdout_origin_taint'
        WHEN EXISTS (SELECT 1 FROM raw_documents t
                     WHERE COALESCE(t.is_holdout, 0) = 1
                       AND t.canonical_sha256 IS NOT NULL
                       AND t.canonical_sha256 = d.canonical_sha256)
            THEN 'exact_content_mirror_of_holdout'
        WHEN EXISTS (SELECT 1 FROM document_aliases a
                     WHERE a.doc_id = d.doc_id AND COALESCE(a.is_holdout, 0) = 1)
            THEN 'holdout_alias'
        WHEN EXISTS (SELECT 1 FROM holdout_url_rules r
                     WHERE COALESCE(r.block_from_rag, 1) = 1
                       AND r.host <> ''
                       AND (d.canonical_host = r.host
                            OR (r.host_alt <> '' AND d.canonical_host = r.host_alt))
                       AND substr(d.canonical_path, 1, length(r.path_prefix)) = r.path_prefix)
            THEN 'url_rule'
        WHEN EXISTS (SELECT 1 FROM sources s
                     WHERE s.source_id = d.source_id AND COALESCE(s.is_rag_eligible, 1) = 0)
            THEN 'holdout_source'
        ELSE 'unknown'
    END AS exclusion_reason,
    (SELECT r.rule_id FROM holdout_url_rules r
      WHERE COALESCE(r.block_from_rag, 1) = 1
        AND r.host <> ''
        AND (d.canonical_host = r.host
             OR (r.host_alt <> '' AND d.canonical_host = r.host_alt))
        AND substr(d.canonical_path, 1, length(r.path_prefix)) = r.path_prefix
      LIMIT 1) AS exclusion_rule_id,
    (SELECT r.source_id FROM holdout_url_rules r
      WHERE COALESCE(r.block_from_rag, 1) = 1
        AND r.host <> ''
        AND (d.canonical_host = r.host
             OR (r.host_alt <> '' AND d.canonical_host = r.host_alt))
        AND substr(d.canonical_path, 1, length(r.path_prefix)) = r.path_prefix
      LIMIT 1) AS exclusion_source_id,
    (SELECT r.source_name FROM holdout_url_rules r
      WHERE COALESCE(r.block_from_rag, 1) = 1
        AND r.host <> ''
        AND (d.canonical_host = r.host
             OR (r.host_alt <> '' AND d.canonical_host = r.host_alt))
        AND substr(d.canonical_path, 1, length(r.path_prefix)) = r.path_prefix
      LIMIT 1) AS exclusion_source_name,
    (SELECT r.reason FROM holdout_url_rules r
      WHERE COALESCE(r.block_from_rag, 1) = 1
        AND r.host <> ''
        AND (d.canonical_host = r.host
             OR (r.host_alt <> '' AND d.canonical_host = r.host_alt))
        AND substr(d.canonical_path, 1, length(r.path_prefix)) = r.path_prefix
      LIMIT 1) AS exclusion_reason_detail,
    d.holdout_reason
FROM raw_documents d
WHERE COALESCE(d.is_holdout, 0) = 1
   OR EXISTS (SELECT 1 FROM raw_documents t
              WHERE COALESCE(t.is_holdout, 0) = 1
                AND t.canonical_sha256 IS NOT NULL
                AND t.canonical_sha256 = d.canonical_sha256)
   OR EXISTS (SELECT 1 FROM document_aliases a
              WHERE a.doc_id = d.doc_id AND COALESCE(a.is_holdout, 0) = 1)
   OR EXISTS (SELECT 1 FROM holdout_url_rules r
              WHERE COALESCE(r.block_from_rag, 1) = 1
                AND r.host <> ''
                AND d.canonical_host = r.host
                AND substr(d.canonical_path, 1, length(r.path_prefix)) = r.path_prefix)
   OR EXISTS (SELECT 1 FROM sources s
              WHERE s.source_id = d.source_id AND COALESCE(s.is_rag_eligible, 1) = 0);
