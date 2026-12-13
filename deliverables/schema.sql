PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

-- 1. Main Independent Source Inventory Table
CREATE TABLE IF NOT EXISTS sources (
    source_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    main_url TEXT NOT NULL,
    archive_url TEXT,
    source_type TEXT NOT NULL,
    publisher TEXT,
    country_region TEXT,
    languages_csv TEXT,
    topics_csv TEXT,
    vuln_classes_csv TEXT,
    content_class TEXT NOT NULL,
    sample_1_title TEXT,
    sample_1_url TEXT,
    sample_2_title TEXT,
    sample_2_url TEXT,
    sample_3_title TEXT,
    sample_3_url TEXT,
    last_updated TEXT,
    volume_estimate TEXT,
    volume_basis TEXT,
    content_format TEXT,
    access TEXT,
    api_support TEXT,
    rss_atom_url TEXT,
    sitemap_url TEXT,
    git_repo_url TEXT,
    download_url TEXT,
    collection_features TEXT,
    rate_limits TEXT,
    license TEXT,
    robots_txt_url TEXT,
    robots_txt_status INTEGER,
    robots_txt_summary TEXT,
    robots_disallow_json TEXT,
    robots_crawl_delay TEXT,
    ai_crawlers_blocked_csv TEXT,
    collection_method TEXT,
    collection_difficulty TEXT,
    quality TEXT,
    quality_reason TEXT,
    duplication_risk TEXT,
    duplication_note TEXT,
    http_main_status INTEGER,
    http_archive_status INTEGER,
    bot_challenge_detected INTEGER DEFAULT 0,
    feed_latest_date TEXT,
    github_pushed_at TEXT,
    github_stars INTEGER,
    researcher_verification TEXT,
    verification_status TEXT,
    verification_date TEXT,
    priority_score REAL,
    priority_rank INTEGER,
    is_top30 INTEGER DEFAULT 0,
    top30_justification TEXT,
    is_rag_eligible INTEGER DEFAULT 1,
    contamination_risk_level TEXT,
    contamination_notes TEXT,
    discovered_via TEXT,
    notes TEXT,
    research_group TEXT
);

-- 2. Normalized Many-to-Many Junction Tables for Fast Indexing
CREATE TABLE IF NOT EXISTS source_languages (
    source_id TEXT NOT NULL REFERENCES sources(source_id) ON DELETE CASCADE,
    lang_code TEXT NOT NULL,
    PRIMARY KEY (source_id, lang_code)
);
CREATE INDEX IF NOT EXISTS idx_source_languages_lang ON source_languages(lang_code);

CREATE TABLE IF NOT EXISTS source_topics (
    source_id TEXT NOT NULL REFERENCES sources(source_id) ON DELETE CASCADE,
    topic TEXT NOT NULL,
    PRIMARY KEY (source_id, topic)
);
CREATE INDEX IF NOT EXISTS idx_source_topics_topic ON source_topics(topic);

CREATE TABLE IF NOT EXISTS source_vuln_classes (
    source_id TEXT NOT NULL REFERENCES sources(source_id) ON DELETE CASCADE,
    vuln_class TEXT NOT NULL,
    PRIMARY KEY (source_id, vuln_class)
);
CREATE INDEX IF NOT EXISTS idx_source_vuln_classes_vc ON source_vuln_classes(vuln_class);

-- 3. Separate Individual Report / Write-up / Item Catalog (linked to sources, not counted as independent sources)
CREATE TABLE IF NOT EXISTS catalog_items (
    item_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES sources(source_id) ON DELETE CASCADE,
    source_name TEXT,
    title TEXT NOT NULL,
    url TEXT NOT NULL,
    published_date TEXT,
    origin TEXT,
    http_status INTEGER,
    language TEXT,
    content_class TEXT,
    is_eval_holdout INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_catalog_items_source ON catalog_items(source_id);
CREATE INDEX IF NOT EXISTS idx_catalog_items_url ON catalog_items(url);

-- 4. Evaluation Contamination & Holdout Guard Table (prevents benchmark/lab solution leakage into RAG/skills)
CREATE TABLE IF NOT EXISTS eval_contamination_rules (
    rule_id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id TEXT REFERENCES sources(source_id) ON DELETE SET NULL,
    source_name TEXT NOT NULL,
    rule_type TEXT NOT NULL, -- 'training_ctf_holdout', 'agent_benchmark_holdout', 'public_solution_mirror'
    host_or_url_pattern TEXT NOT NULL,
    block_from_rag INTEGER DEFAULT 1,
    block_from_skill_synthesis INTEGER DEFAULT 1,
    reason TEXT
);

-- 5. Phase-2 Ready Tables for Raw Document Storage, Root-Cause Extraction & OMP Agent Skills
CREATE TABLE IF NOT EXISTS raw_documents (
    doc_id TEXT PRIMARY KEY,
    item_id TEXT REFERENCES catalog_items(item_id),
    source_id TEXT NOT NULL REFERENCES sources(source_id),
    url TEXT NOT NULL UNIQUE,
    canonical_sha256 TEXT,
    published_date TEXT,
    fetched_at TEXT,
    tech_stack_csv TEXT,
    cwe_csv TEXT,
    raw_content TEXT,
    license_snapshot TEXT,
    redistribution_allowed INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS knowledge_extractions (
    extraction_id TEXT PRIMARY KEY,
    doc_id TEXT REFERENCES raw_documents(doc_id),
    item_id TEXT REFERENCES catalog_items(item_id),
    source_id TEXT NOT NULL REFERENCES sources(source_id),
    cwe_id TEXT,
    vuln_class TEXT NOT NULL,
    target_technology TEXT,
    affected_versions TEXT,
    root_cause TEXT NOT NULL,
    preconditions TEXT NOT NULL,
    discovery_method TEXT NOT NULL,
    verification_proof TEXT NOT NULL,
    false_positive_conditions TEXT NOT NULL,
    bypass_technique TEXT,
    bypass_validity_constraints TEXT,
    extractor_model TEXT,
    verified_by_human INTEGER DEFAULT 0,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS omp_skills (
    skill_id TEXT PRIMARY KEY,
    skill_slug TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    cwe_id TEXT,
    vuln_class TEXT NOT NULL,
    applicability_preconditions TEXT NOT NULL,
    discovery_and_test_steps_md TEXT NOT NULL,
    verification_evidence_spec TEXT NOT NULL,
    false_positive_guards TEXT NOT NULL,
    version_and_filter_constraints TEXT,
    supporting_extraction_ids_json TEXT,
    status TEXT DEFAULT 'draft',
    created_at TEXT
);

-- 6. Full-Text Search (FTS5) Virtual Tables with BM25 Ranking
CREATE VIRTUAL TABLE IF NOT EXISTS sources_fts USING fts5(
    source_id UNINDEXED,
    name,
    publisher,
    source_type,
    topics_csv,
    vuln_classes_csv,
    quality_reason,
    notes,
    tokenize = 'unicode61'
);

CREATE VIRTUAL TABLE IF NOT EXISTS catalog_items_fts USING fts5(
    item_id UNINDEXED,
    source_id UNINDEXED,
    source_name,
    title,
    url,
    tokenize = 'unicode61'
);

CREATE VIRTUAL TABLE IF NOT EXISTS extractions_fts USING fts5(
    extraction_id UNINDEXED,
    vuln_class,
    root_cause,
    preconditions,
    discovery_method,
    false_positive_conditions,
    bypass_technique,
    tokenize = 'unicode61'
);

-- 7. Analytical & Operational Views
CREATE VIEW IF NOT EXISTS v_top30_sources AS
SELECT priority_rank, source_id, name, source_type, content_class, languages_csv,
       volume_estimate, access, license, collection_method, collection_difficulty,
       priority_score, top30_justification, main_url, archive_url
FROM sources
WHERE is_top30 = 1
ORDER BY priority_rank ASC;

CREATE VIEW IF NOT EXISTS v_rag_safe_sources AS
SELECT source_id, name, source_type, content_class, languages_csv, vuln_classes_csv,
       quality, access, collection_method, main_url, archive_url
FROM sources
WHERE is_rag_eligible = 1 AND access = 'open' AND verification_status LIKE 'verified%';

CREATE VIEW IF NOT EXISTS v_eval_holdout_sources AS
SELECT source_id, name, source_type, content_class, contamination_risk_level,
       contamination_notes, main_url, archive_url
FROM sources
WHERE is_rag_eligible = 0;

CREATE VIEW IF NOT EXISTS v_stats_by_type AS
SELECT source_type,
       COUNT(*) AS total_sources,
       SUM(CASE WHEN verification_status = 'verified' THEN 1 ELSE 0 END) AS fully_verified,
       SUM(CASE WHEN verification_status LIKE 'partially verified%' THEN 1 ELSE 0 END) AS partially_verified,
       SUM(CASE WHEN rss_atom_url != '' THEN 1 ELSE 0 END) AS with_rss,
       SUM(CASE WHEN api_support != '' THEN 1 ELSE 0 END) AS with_api,
       SUM(CASE WHEN git_repo_url != '' THEN 1 ELSE 0 END) AS with_git
FROM sources
GROUP BY source_type
ORDER BY total_sources DESC;

CREATE VIEW IF NOT EXISTS v_stats_by_language AS
SELECT lang_code, COUNT(DISTINCT source_id) AS source_count
FROM source_languages
GROUP BY lang_code
ORDER BY source_count DESC;
