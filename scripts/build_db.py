#!/usr/bin/env python3
"""Build the SQLite + FTS5 Vulnerability Research Knowledge Base (vuln_knowledge_base.db)
from deliverables/sources_inventory.json and deliverables/items_catalog.json.
Also populates normalized junction tables, FTS5 full-text indexes, Top-30 rankings,
and Evaluation Contamination Holdout rules for the OMP (Oh My Pi) agent harness.
"""
import json
import os
import re
import sqlite3
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.abspath(__file__))
DELIV = os.path.join(ROOT, "deliverables")
DB_PATH = os.path.join(DELIV, "vuln_knowledge_base.db")
SCHEMA_SQL_PATH = os.path.join(DELIV, "schema.sql")

SCHEMA_SQL = """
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
"""


def compute_contamination_fields(s):
    cc = s.get("content_class") or ""
    st = s.get("source_type") or ""
    notes = (s.get("notes") or "") + " " + (s.get("duplication_note") or "")
    if cc == "training_ctf" or st in ("ctf_writeups", "training_lab"):
        return 0, "high_holdout_required", "Training/CTF source: if used as an evaluation lab, its solutions must be excluded from the RAG/skill knowledge pool."
    if st == "agent_benchmark":
        return 0, "high_holdout_required", "AI agent evaluation benchmark: the task list, reference exploit/patch and solutions must not be included in the knowledge pool (RAG)."
    if st == "academic_dataset":
        return 1, "medium_split_required", "Academic dataset: records overlapping with the CVE/commit identifiers in the evaluation set must be filtered out of the RAG pool."
    if "hackerone" in (s.get("name") or "").lower() or "writeup" in st.lower():
        return 1, "low_check_cve_overlap", "Real-world report: only needs overlap checking against the specific CVEs reproduced in the evaluation environment."
    return 1, "low", "General technical research / methodology source."


def select_top30_and_justify(sources):
    """Select a balanced, high-impact Top 30 set covering real-world reports, methodology repos,
    vendor/firm research, advisories with fix commits, and academic datasets (excluding pure CTF labs from top priority)."""
    eligible = [
        s for s in sources
        if s.get("verification_status") == "verified"
        and s.get("access") == "open"
        and s.get("quality") == "high"
        and s.get("content_class") != "training_ctf"
        and s.get("source_type") != "agent_benchmark"
    ]
    FLAGSHIP_NAMES = {
        "OSV.dev (Open Source Vulnerabilities)",
        "GitHub Advisory Database (GHSA)",
        "CVE Program / Official CVE List V5 Repository (cvelistV5)",
        "GitHub Security Lab Advisories (GHSL)",
        "HackerOne Hacktivity (disclosed reports)",
        "reddelexc/hackerone-reports (Top Disclosed HackerOne Reports Index)",
        "GitLab Public Security Issue Tracker (gitlab-org/gitlab)",
        "Google Project Zero Vulnerability Issue Tracker",
        "Google Project Zero Blog",
        "PortSwigger Research",
        "Searchlight Cyber Research (formerly Assetnote Research)",
        "watchTowr Labs",
        "Doyensec Blog",
        "Trail of Bits Blog",
        "Cisco Talos Vulnerability Reports",
        "RedTeam Pentesting GmbH Advisories (DE/EN)",
        "Cure53 Public Pentest & Audit Report Archive",
        "DEVCORE 技術專欄 / Blog",
        "Orange Tsai Blog",
        "Sam Curry's Blog",
        "Mehmet İnce (@mdisec) Turkish and English Security Research",
        "USOM (TR-CERT) Security Advisories & Threat Intelligence API",
        "OWASP Web Security Testing Guide (WSTG)",
        "OWASP Cheat Sheet Series",
        "OWASP Application Security Verification Standard (ASVS)",
        "PayloadsAllTheThings",
        "HackTricks",
        "pathfinding.cloud — AWS IAM Privilege Escalation Knowledge Base (Datadog Security Labs)",
        "IETF OAuth 2.0 Security Best Current Practice (RFC 9700) & JWT BCP (RFC 8725)",
        "PrimeVul",
        "CVEfixes Dataset",
        "ARVO (Atlas of Reproducible Vulnerabilities for Open-Source Software)",
    }
    eligible.sort(key=lambda s: (
        0 if s.get("name") in FLAGSHIP_NAMES else 1,
        -float(s.get("priority_score") or 0),
        -(s.get("live_checks", {}).get("github", {}).get("stars") or 0),
        s.get("name", "")
    ))

    # Ensure diversity across categories while picking top 30
    selected = []
    type_counts = {}
    max_per_type = {
        "github_repository": 5,
        "security_firm_research": 7,
        "individual_researcher_blog": 4,
        "vulnerability_database": 4,
        "vendor_advisory_archive": 2,
        "vendor_research_blog": 2,
        "bug_bounty_platform": 2,
        "vdp_disclosure_archive": 3,
        "academic_dataset": 4,
        "wiki_knowledge_base": 3,
        "conference_archive": 2,
        "community_index": 1,
    }
    for s in eligible:
        st = s.get("source_type", "other")
        cap = max_per_type.get(st, 3)
        if type_counts.get(st, 0) >= cap:
            continue
        selected.append(s)
        type_counts[st] = type_counts.get(st, 0) + 1
        if len(selected) == 30:
            break

    selected.sort(key=lambda s: (-float(s.get("priority_score") or 0), -(s.get("live_checks", {}).get("github", {}).get("stars") or 0), s.get("name", "")))

    if len(selected) < 30:
        sel_ids = {x["source_id"] for x in selected}
        for s in eligible:
            if s["source_id"] not in sel_ids:
                selected.append(s)
                if len(selected) == 30:
                    break

    top_map = {}
    for rank, s in enumerate(selected, 1):
        ma = s.get("machine_access") or {}
        e = s.get("live_checks") or {}
        ch = []
        if e.get("github", {}).get("full_name") or ma.get("git"):
            ch.append("Git repository")
        if ma.get("api"):
            ch.append("Official API")
        if ma.get("rss") or e.get("feed", {}).get("feed_url"):
            ch.append("RSS/Atom")
        if ma.get("download") or e.get("huggingface", {}).get("id"):
            ch.append("Downloadable dataset")
        ch_str = ", ".join(ch) if ch else "Static HTML archive"
        just = (
            f"Technical depth: {s.get('quality_reason', 'high-quality primary source')}. "
            f"Volume: {s.get('volume_estimate', 'large archive')}. "
            f"Access/License: open access, license={s.get('license', 'unknown')}. "
            f"Automation ({s.get('collection_difficulty', 'medium')} difficulty): {ch_str} via {s.get('collection_method', '')}."
        )
        top_map[s["source_id"]] = (rank, just)
    return top_map


def main():
    os.makedirs(DELIV, exist_ok=True)
    with open(SCHEMA_SQL_PATH, "w", encoding="utf-8") as f:
        f.write(SCHEMA_SQL.strip() + "\n")

    inv = json.load(open(os.path.join(DELIV, "sources_inventory.json"), encoding="utf-8"))
    sources = inv["sources"]
    items = json.load(open(os.path.join(DELIV, "items_catalog.json"), encoding="utf-8"))

    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.executescript(SCHEMA_SQL)

    top_map = select_top30_and_justify(sources)

    # Sort all sources by priority_score desc to assign overall priority_rank
    scored_order = sorted(sources, key=lambda x: (-float(x.get("priority_score") or 0), x["source_id"]))
    overall_rank = {s["source_id"]: idx for idx, s in enumerate(scored_order, 1)}

    for s in sources:
        sid = s["source_id"]
        e = s.get("live_checks") or {}
        rob = e.get("robots") or {}
        ma = s.get("machine_access") or {}
        smp = (s.get("samples") or []) + [{}, {}, {}]
        langs = [x.strip() for x in (s.get("language") or []) if x and str(x).strip()]
        topics = [x.strip() for x in (s.get("topics") or []) if x and str(x).strip()]
        vcs = [x.strip() for x in (s.get("vuln_classes") or []) if x and str(x).strip()]

        is_rag, c_level, c_notes = compute_contamination_fields(s)
        is_top30 = 1 if sid in top_map else 0
        p_rank = top_map[sid][0] if is_top30 else overall_rank[sid]
        t_just = top_map[sid][1] if is_top30 else ""

        git_url = ma.get("git") or (("https://github.com/" + e["github"]["full_name"]) if e.get("github", {}).get("full_name") else "")
        sitemap_url = ma.get("sitemap") or "; ".join(rob.get("sitemaps") or [])
        ai_blocked = "; ".join(sorted(set(rob.get("ai_bots_blocked") or [])))

        cur.execute(
            """
            INSERT INTO sources VALUES (
                ?,?,?,?,?,?,?,?,?,?,
                ?,?,?,?,?,?,?,?,?,?,
                ?,?,?,?,?,?,?,?,?,?,
                ?,?,?,?,?,?,?,?,?,?,
                ?,?,?,?,?,?,?,?,?,?,
                ?,?,?,?,?,?,?,?,?,?,?
            )
            """,
            (
                sid, s.get("name"), s.get("main_url"), s.get("archive_url"),
                s.get("source_type"), s.get("publisher"), s.get("country_region"),
                "; ".join(langs), "; ".join(topics), "; ".join(vcs),
                s.get("content_class") or "mixed",
                smp[0].get("title", ""), smp[0].get("url", ""),
                smp[1].get("title", ""), smp[1].get("url", ""),
                smp[2].get("title", ""), smp[2].get("url", ""),
                s.get("last_updated_best") or s.get("last_updated"),
                s.get("volume_estimate"), s.get("volume_basis"),
                s.get("content_format"), s.get("access"),
                ma.get("api", ""), ma.get("rss", ""), sitemap_url, git_url, ma.get("download", ""),
                s.get("collection_features"), s.get("rate_limits"), s.get("license"),
                rob.get("robots_url", ""), rob.get("robots_status"), rob.get("summary", ""),
                json.dumps(rob.get("generic_disallow") or [], ensure_ascii=False),
                rob.get("crawl_delay", ""), ai_blocked,
                s.get("collection_method"), s.get("collection_difficulty"),
                s.get("quality"), s.get("quality_reason"),
                s.get("duplication_risk"), s.get("duplication_note"),
                e.get("main_http"), e.get("archive_http"),
                1 if e.get("bot_challenge") else 0,
                e.get("feed", {}).get("feed_latest", ""),
                e.get("github", {}).get("pushed_at", ""),
                e.get("github", {}).get("stars"),
                s.get("verification"), s.get("verification_status"), s.get("verification_date"),
                float(s.get("priority_score") or 0.0), p_rank, is_top30, t_just,
                is_rag, c_level, c_notes,
                s.get("discovered_via"), s.get("notes"), s.get("research_group")
            ),
        )

        # Junction tables
        for l in set(langs):
            cur.execute("INSERT OR IGNORE INTO source_languages VALUES (?, ?)", (sid, l))
        for t in set(topics):
            cur.execute("INSERT OR IGNORE INTO source_topics VALUES (?, ?)", (sid, t.lower()))
        for vc in set(vcs):
            cur.execute("INSERT OR IGNORE INTO source_vuln_classes VALUES (?, ?)", (sid, vc.lower()))

        # FTS5
        cur.execute(
            "INSERT INTO sources_fts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (sid, s.get("name", ""), s.get("publisher", ""), s.get("source_type", ""),
             "; ".join(topics), "; ".join(vcs), s.get("quality_reason", ""), s.get("notes", ""))
        )

        # Contamination rules for holdout sources
        if is_rag == 0:
            r_type = "agent_benchmark_holdout" if s.get("source_type") == "agent_benchmark" else "training_ctf_holdout"
            pat = s.get("archive_url") or s.get("main_url") or ""
            cur.execute(
                """INSERT INTO eval_contamination_rules
                   (source_id, source_name, rule_type, host_or_url_pattern, block_from_rag, block_from_skill_synthesis, reason)
                   VALUES (?, ?, ?, ?, 1, 1, ?)""",
                (sid, s.get("name", ""), r_type, pat, c_notes)
            )

    # Populate catalog_items & FTS5
    holdout_sids = {s["source_id"] for s in sources if compute_contamination_fields(s)[0] == 0}
    for it in items:
        iid = it["item_id"]
        sid = it["source_id"]
        http_st = it.get("http_status")
        http_int = int(http_st) if str(http_st).isdigit() else None
        is_hold = 1 if sid in holdout_sids else 0
        cur.execute(
            "INSERT OR IGNORE INTO catalog_items VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (iid, sid, it.get("source_name", ""), it.get("title", ""), it.get("url", ""),
             it.get("date", ""), it.get("origin", ""), http_int, it.get("language", ""),
             it.get("content_class", ""), is_hold)
        )
        cur.execute(
            "INSERT INTO catalog_items_fts VALUES (?, ?, ?, ?, ?)",
            (iid, sid, it.get("source_name", ""), it.get("title", ""), it.get("url", ""))
        )

    conn.commit()

    # Quick integrity verification
    n_src = cur.execute("SELECT COUNT(*) FROM sources").fetchone()[0]
    n_itm = cur.execute("SELECT COUNT(*) FROM catalog_items").fetchone()[0]
    n_t30 = cur.execute("SELECT COUNT(*) FROM v_top30_sources").fetchone()[0]
    n_rag = cur.execute("SELECT COUNT(*) FROM v_rag_safe_sources").fetchone()[0]
    n_hold = cur.execute("SELECT COUNT(*) FROM eval_contamination_rules").fetchone()[0]
    print(f"DB built at {DB_PATH}: sources={n_src}, catalog_items={n_itm}, top30={n_t30}, rag_safe={n_rag}, holdout_rules={n_hold}")
    conn.close()


if __name__ == "__main__":
    main()
