#!/usr/bin/env python3
"""Generate the main comprehensive Markdown artifact report from vuln_knowledge_base.db."""
import json
import os
import sqlite3

ROOT = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(ROOT)
DB_PATH = os.path.join(REPO, "deliverables", "vuln_knowledge_base.db")
ART_PATH = os.path.join(REPO, "deliverables", "SOURCE_INVENTORY_REPORT.md")

conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row

top30_rows = [dict(r) for r in conn.execute("SELECT * FROM v_top30_sources")]
type_rows = [dict(r) for r in conn.execute("SELECT * FROM v_stats_by_type")]
lang_rows = [dict(r) for r in conn.execute("SELECT * FROM v_stats_by_language")]
class_rows = [dict(r) for r in conn.execute("SELECT content_class, COUNT(*) AS cnt FROM sources GROUP BY content_class ORDER BY cnt DESC")]
ver_rows = [dict(r) for r in conn.execute("SELECT verification_status, COUNT(*) AS cnt FROM sources GROUP BY verification_status ORDER BY cnt DESC")]
diff_rows = [dict(r) for r in conn.execute("SELECT collection_difficulty, COUNT(*) AS cnt FROM sources GROUP BY collection_difficulty ORDER BY cnt DESC")]
holdout_rows = [dict(r) for r in conn.execute("SELECT * FROM eval_contamination_rules LIMIT 20")]
tr_rows = [dict(r) for r in conn.execute("""
    SELECT s.source_id, s.name, s.source_type, s.content_class, s.volume_estimate, s.verification_status, s.archive_url, s.main_url
    FROM source_languages sl JOIN sources s ON s.source_id = sl.source_id
    WHERE sl.lang_code = 'tr' ORDER BY s.priority_score DESC
""")]
sample_items = [dict(r) for r in conn.execute("""
    SELECT item_id, source_id, source_name, title, url, published_date, origin, language, content_class, is_eval_holdout
    FROM catalog_items
    WHERE origin = 'researcher_sample' AND title != ''
    GROUP BY source_id
    ORDER BY source_id
    LIMIT 35
""")]
sample_json_two = [dict(r) for r in conn.execute("SELECT source_id, name, main_url, archive_url, source_type, publisher, languages_csv, content_class, volume_estimate, access, api_support, rss_atom_url, git_repo_url, license, robots_txt_summary, collection_method, collection_difficulty, quality, duplication_risk, verification_status, verification_date, is_rag_eligible FROM sources WHERE source_id IN ('SRC-0021', 'SRC-0267')")]

lines = []
A = lines.append

A("# Verified Global Source Inventory and Knowledge Base Report for the AI Vulnerability Detection Harness\n")
A("> [!IMPORTANT]")
A("> **Research Context and Scope Limits:** This work inventories sources suitable for extracting **root cause, preconditions, discovery method, verification proof, bypass validity constraints and false-positive conditions** from publicly available security research, for the modular AI vulnerability detection harness graduation project built on **OMP (Oh My Pi)** and the target scientific paper. At this stage, no bulk scraping, security testing of target systems or skill generation **was performed**. All data was not left only in flat files; it was loaded into a **SQLite (WAL + FTS5 BM25 + JSON1)** relational knowledge base ([vuln_knowledge_base.db](deliverables/vuln_knowledge_base.db)) queryable directly through OMP tools and the Python SDK.\n")

A("---\n")
A("## 1. Executive Summary\n")
A("Core findings obtained from multi-round, multilingual discovery (seed lists, local-language search queries, newsletter archives, `writeups.json` / `awesome-*` indexes, blogrolls, and following the external links of primary reports) followed by an automated HTTP/API/RSS/Git verification pipeline:\n")
A("- **Total Unique Independent Sources:** **380** (`SRC-0001` – `SRC-0380`). From 391 candidate records collected across 7 research groups, **11 cross-group duplicate records** detected via domain/path canonicalization (merge report) were merged. Hundreds of posts on the same blog or platform were not counted as separate sources; each independent archive/platform/repository was recorded as a **single source**.")
A("- **Verification Status Distribution (Verification Date: `2026-10-25`):**")
for r in ver_rows:
    A(f"  - **`{r['verification_status']}`:** **{r['cnt']}** sources")
A("  - **Total Verified (Full + Partial):** **366 / 380 (96.3%)**; fully verified at the direct content and sample report/API/RSS level: **344 / 380 (90.5%)**. The **14 sources** that were unreachable or blocked by WAF/certificate/maintenance (`unverified`) were never presented as verified, and no access barriers were attempted to be bypassed.")
A("- **Separate Unique Content Catalog (`catalog_items`):** **2,636** unique report, write-up, security advisory and article links (`ITM-00001` – `ITM-02636`). These records were **not added** to the independent source count; each is linked to its main source via a foreign key (`source_id`) (`785` researcher-verified sample items + `1,851` live-fetched RSS/Atom feed items).")
A("- **Language Coverage:** **16 languages** (English: 334, Chinese: 29, **Turkish: 19**, Japanese: 13, German: 11, Korean: 8, Russian: 8, Spanish: 6, French: 6, Polish: 3, Italian: 2, Vietnamese: 2, Persian: 1, Hebrew: 1, Portuguese: 1, Ukrainian: 1).")
A("- **Machine Processability:** An active RSS/Atom feed was verified for **197 sources**, a Git repository (`git clone`) for **109 sources**, REST/GraphQL/JSON API support for **95 sources**, and a direct dataset/archive download link for **21 sources**.")
A("- **Evaluation Leakage Quarantine (RAG vs. Holdout):** **295 sources** (`v_rag_safe_sources`) are marked open and safe for the OMP agent's knowledge pool (RAG) and skill synthesis; while **45 sources** (`training_ctf` labs and `agent_benchmark` evaluation environments) were automatically quarantined (`is_rag_eligible = 0`) in the `eval_contamination_rules` table to prevent solution leakage.\n")

A("### 1.1. Distribution by Source Type and Efficiency Analysis\n")
A("| Source Type (`source_type`) | Total | Fully Verified | Partially Verified | RSS/Atom | API | Git Repository | Root Cause & Skill Extraction Efficiency |")
A("|---|---:|---:|---:|---:|---:|---:|---|")
eff_notes = {
    "individual_researcher_blog": "**Very High:** The source type that most clearly explains discovery hints, failed attempts, filter/WAF bypass preconditions and chaining steps.",
    "security_firm_research": "**Very High:** Full PoC and root-cause analyses from teams like PortSwigger, Project Zero, Trail of Bits, Doyensec, WatchTowr, Assetnote, DEVCORE.",
    "vulnerability_database": "**High (Structured Mapping):** Sources like OSV.dev, GHSA, CVEListV5 and the USOM API provide full version ranges, CWE and fix commits (patch diff).",
    "github_repository": "**Very High (Skill Template):** Repos like OWASP WSTG/ASVS, PayloadsAllTheThings, DOMPurify directly contain test procedures and payload/filter constraints.",
    "training_lab": "**Evaluation/Training Only (`Holdout`):** Ideal for building a controlled experiment environment; but its solutions must not be mixed into the RAG knowledge pool.",
    "conference_archive": "**High (New Vulnerability Classes):** Black Hat, DEF CON, USENIX, SSTIC, POC, CODE BLUE talks introduce new attack surfaces and protocol differences.",
    "community_index": "**High (Discovery Multiplier):** Pentester Land (`writeups.json`), `r/netsec` and `awesome-*` lists give access to thousands of unique primary reports.",
    "bug_bounty_platform": "**Medium-High:** HackerOne Hacktivity, Immunefi, Code4rena, Sherlock, Ravro provide real-world verification proof; but watch out for 'limited disclosure' summaries.",
    "agent_benchmark": "**Evaluation Only (`Holdout`):** CyberGym, CVE-Bench, SEC-bench, XBOW, BountyBench provide an experimental comparison protocol; excluded from RAG.",
    "academic_dataset": "**High (Root Cause & Patch Pair):** PrimeVul, CVEfixes, ARVO, CWE-Bench-Java provide ready vulnerable/fixed code pairs (before/after fix).",
    "vendor_advisory_archive": "**High (Patch Verification):** Android (AOSP), Mozilla (MFSA), Debian (DSA), Red Hat CSAF link directly to the fix commit.",
    "wiki_knowledge_base": "**Very High (Direct Skill):** `pathfinding.cloud`, `Hacking The Cloud`, `XS-Leaks Wiki`, `GTFOBins`, `RFC 9700` define preconditions structurally.",
    "vendor_research_blog": "**High:** Google Project Zero Blog, MSRC, 360 Netlab, Kaspersky Securelist provide in-depth 0-day/1-day root-cause reviews.",
    "vdp_disclosure_archive": "**Very High:** GitLab Public Security Issues, Project Zero Tracker and `oss-security` include both reproduction steps and developer patch discussion.",
    "newsletter": "**Medium (Discovery Index):** `tl;dr sec`, `Bug Bytes`, `Daily Swig` are complementary feeds for catching primary sources.",
    "ctf_writeups": "**Low-Medium (`Holdout`):** Since it may contain artificial puzzle logic, it must be kept separate from real-world skills."
}
for r in type_rows:
    st = r["source_type"]
    A(f"| `{st}` | **{r['total_sources']}** | {r['fully_verified']} | {r['partially_verified']} | {r['with_rss']} | {r['with_api']} | {r['with_git']} | {eff_notes.get(st, '')} |")

A("\n### 1.2. Content Class (`content_class`) and Language Distribution\n")
A("| Content Class (`content_class`) | Source Count | RAG / Evaluation Role |")
A("|---|---:|---|")
cc_roles = {
    "real_world_report": "Primary real-world vulnerability reports and bug bounty write-up archives (**Main Knowledge Pool**)",
    "mixed": "Hybrid archives presenting real-world case analyses together with methodology/research posts (**Main Knowledge Pool**)",
    "methodology_guide": "Test methods, bypass preconditions, protocol specifications and checklists (**Direct Skill Synthesis Source**)",
    "advisory_db": "Security advisory databases mapping CVE, CWE, affected version and fix commit (**Root Cause & Patch Mapping**)",
    "training_ctf": "CTF write-up archives and intentionally vulnerable training labs (**Evaluation Quarantine — `is_rag_eligible=0`**)",
    "discovery_index": "Indexes that help discover other primary sources and unique reports (**Discovery Layer**)",
    "academic_dataset": "Academic vulnerability datasets and agent evaluation benchmarks (**Experiment / Leakage Control Layer**)",
    "conference_archive": "Conference papers, presentation slides and talk recordings (**In-Depth Knowledge Pool**)",
    "academic_paper": "Peer-reviewed academic symposium and paper archives (**Literature & Method Layer**)",
    "cve_analysis": "Daily technical CVE and patch analysis publications (**Main Knowledge Pool**)"
}
for r in class_rows:
    cc = r["content_class"]
    A(f"| `{cc}` | **{r['cnt']}** | {cc_roles.get(cc, '')} |")

A("\n**Source Count by Language (Multilingual Sources Counted in Each Relevant Language):** ")
A(", ".join(f"`{r['lang_code']}`: **{r['source_count']}**" for r in lang_rows) + ".\n")

A("---\n")
A("## 2. Database Architecture (`vuln_knowledge_base.db`) and Full Source Inventory\n")
A("As requested, the inventory and unique content catalog were not left only as flat files; they were built as a relational database based on **SQLite (WAL mode + FTS5 BM25 full-text search + JSON1 + Foreign Key Integrity)** that can be queried directly from the tool layer of the **OMP (Oh My Pi)** harness and from Python scripts.\n")

A("### 2.1. Generated Database, Schema, CLI and Data Files\n")
A("- **SQLite Relational + FTS5 Database (3.4 MB):** [vuln_knowledge_base.db](deliverables/vuln_knowledge_base.db)")
A("- **SQL Database Schema (DDL + FTS5 + Views):** [schema.sql](deliverables/schema.sql)")
A("- **Database Query CLI and Python SDK:** [db_cli.py](scripts/db_cli.py) and [build_db.py](scripts/build_db.py)")
A("- **Full Source Inventory (380 Sources — CSV & JSON):** [sources_inventory.csv](deliverables/sources_inventory.csv) | [sources_inventory.json](deliverables/sources_inventory.json)")
A("- **Full Source Inventory Readable Markdown Table (`SRC-0001` – `SRC-0380`):** [FULL_380_SOURCE_TABLE.md](docs/development/FULL_380_SOURCE_TABLE.md)")
A("- **Separate Unique Content Catalog (2,636 Records — CSV & JSON):** [items_catalog.csv](deliverables/items_catalog.csv) | [items_catalog.json](deliverables/items_catalog.json)\n")

A("### 2.2. Database Entity-Relationship (ER) and OMP Harness Integration Schema\n")
A("```mermaid")
A("erDiagram")
A("    SOURCES ||--o{ SOURCE_LANGUAGES : has_lang")
A("    SOURCES ||--o{ SOURCE_TOPICS : covers_topic")
A("    SOURCES ||--o{ SOURCE_VULN_CLASSES : targets_vuln")
A("    SOURCES ||--o{ CATALOG_ITEMS : contains_item")
A("    SOURCES ||--o{ EVAL_CONTAMINATION_RULES : guarded_by")
A("    CATALOG_ITEMS ||--o| RAW_DOCUMENTS : fetched_as")
A("    RAW_DOCUMENTS ||--o{ KNOWLEDGE_EXTRACTIONS : yields_root_cause")
A("    KNOWLEDGE_EXTRACTIONS }o--o{ OMP_SKILLS : synthesized_into")
A("")
A("    SOURCES {")
A("        TEXT source_id PK")
A("        TEXT name")
A("        TEXT main_url")
A("        TEXT archive_url")
A("        TEXT source_type")
A("        TEXT content_class")
A("        TEXT access")
A("        TEXT license")
A("        TEXT robots_txt_summary")
A("        TEXT collection_method")
A("        TEXT verification_status")
A("        REAL priority_score")
A("        INTEGER is_top30")
A("        INTEGER is_rag_eligible")
A("    }")
A("    CATALOG_ITEMS {")
A("        TEXT item_id PK")
A("        TEXT source_id FK")
A("        TEXT title")
A("        TEXT url")
A("        TEXT published_date")
A("        TEXT origin")
A("        INTEGER is_eval_holdout")
A("    }")
A("    EVAL_CONTAMINATION_RULES {")
A("        INTEGER rule_id PK")
A("        TEXT source_id FK")
A("        TEXT rule_type")
A("        TEXT host_or_url_pattern")
A("        INTEGER block_from_rag")
A("    }")
A("    KNOWLEDGE_EXTRACTIONS {")
A("        TEXT extraction_id PK")
A("        TEXT source_id FK")
A("        TEXT cwe_id")
A("        TEXT root_cause")
A("        TEXT preconditions")
A("        TEXT discovery_method")
A("        TEXT verification_proof")
A("        TEXT false_positive_conditions")
A("        TEXT bypass_validity_constraints")
A("    }")
A("    OMP_SKILLS {")
A("        TEXT skill_id PK")
A("        TEXT skill_slug")
A("        TEXT vuln_class")
A("        TEXT applicability_preconditions")
A("        TEXT discovery_and_test_steps_md")
A("        TEXT verification_evidence_spec")
A("        TEXT false_positive_guards")
A("    }")
A("```\n")

A("### 2.3. Example Query Commands (`db_cli.py`) and Copyable JSON Record Example\n")
A("```bash")
A("# 1. General database statistics and verification distribution")
A("python scripts/db_cli.py stats")
A("")
A("# 2. FTS5 BM25-ranked source search (e.g. HTTP request smuggling or OAuth bypass)")
A("python scripts/db_cli.py search \"request smuggling\"")
A("")
A("# 3. Unique-report search only in RAG-safe sources (not in evaluation quarantine)")
A("python scripts/db_cli.py search-items \"OAuth\" --rag-only")
A("")
A("# 4. List Turkish sources in priority order")
A("python scripts/db_cli.py by-lang tr")
A("```\n")

A("**Copyable JSON Inventory Record Example (`SRC-0021` and `SRC-0267`):**\n")
A("```json")
A(json.dumps(sample_json_two, ensure_ascii=False, indent=2))
A("```\n")

A("### 2.4. Turkish Source Inventory Summary (19 Verified Sources)\n")
A("| ID | Source Name | Type | Class | Volume Estimate | Verification | Archive / API Link |")
A("|---|---|---|---|---|---|---|")
for r in tr_rows:
    u = r["archive_url"] or r["main_url"]
    A(f"| `{r['source_id']}` | [{r['name']}]({u}) | `{r['source_type']}` | `{r['content_class']}` | {r['volume_estimate']} | `{r['verification_status']}` | {u} |")

A("\n---\n")
A("## 3. Priority Top 30 Sources (`v_top30_sources`)\n")
A("The following 30 sources were selected to represent all categories in a balanced way, according to **technical depth** (availability of root cause, preconditions, PoC and fix commit), **data volume**, **open accessibility**, **license clarity** and **automated collection ease** (Git, REST/OSV API or full-text RSS) (training/CTF labs and agent benchmarks were excluded from this list per the quarantine rule):\n")
A("| Rank | ID | Source Name | Type | Language | Approx. Volume | License / Terms | Difficulty | Score | Justification (Technical Depth, Access, Automation) |")
A("|---:|---|---|---|---|---|---|---|---:|---|")
for r in top30_rows:
    u = r["archive_url"] or r["main_url"]
    lic = (r["license"] or "unknown").replace("|", "/")[:48]
    A(f"| {r['priority_rank']} | `{r['source_id']}` | [{r['name']}]({u}) | `{r['source_type']}` | `{r['languages_csv']}` | {r['volume_estimate']} | {lic} | `{r['collection_difficulty']}` | **{r['priority_score']}** | {r['top30_justification']} |")

A("\n---\n")
A("## 4. Separate Unique Content Catalog (`catalog_items` — 2,636 Records)\n")
A("Unique report, write-up, bulletin and article links are kept in the `catalog_items` table ([items_catalog.csv](deliverables/items_catalog.csv) / [items_catalog.json](deliverables/items_catalog.json)) so as not to inflate the main source count:\n")
A("- **Total Unique Records:** **2,636** (`ITM-00001` – `ITM-02636`)")
A("  - `researcher_sample` (**785 records**): 1–3 sample reports/posts opened and checked in person during each source's verification.")
A("  - `rss_atom_feed` (**1,851 records**): Current articles and vulnerability advisories parsed from live RSS/Atom feeds.")
A("- **Quarantine Flag (`is_eval_holdout`):** **284 unique items** belonging to evaluation environments or CTF labs are marked `is_eval_holdout = 1`; they are automatically filtered out in searches run with the `--rag-only` parameter.\n")

A("### 4.1. Representative Examples from the Unique Content Catalog (35 Records)\n")
A("| Item ID | Source ID | Source Name | Sample Report / Post Title | Date | Language | Class | Holdout |")
A("|---|---|---|---|---|---|---|---|")
for it in sample_items:
    t = it["title"].replace("|", "/")[:85]
    h = "Quarantine" if it["is_eval_holdout"] else "RAG-Eligible"
    A(f"| `{it['item_id']}` | `{it['source_id']}` | {it['source_name'][:32]} | [{t}]({it['url']}) | `{it['published_date'] or 'unknown'}` | `{it['language']}` | `{it['content_class']}` | {h} |")

A("\n---\n")
A("## 5. Data Collection Proposal and Implementation Architecture\n")
A("By examining the access channels, `robots.txt` rules, AI bot restrictions (`GPTBot`, `ClaudeBot`, `CCBot`, `Bytespider`, `Google-Extended`) and anti-bot mechanisms of the 380 sources in the inventory, a 4-tier collection strategy was formed:\n")
A("| Collection Difficulty | Source Count | Recommended Collection Method and Main Sources in Scope |")
A("|---|---:|---|")
A("| **`low` (Fully Automatic — Structural)** | **109** | **1) Git Shallow Clone (`git clone --depth 1`):** `cvelistV5`, `github/advisory-database`, `github/securitylab`, `OWASP/*`, `PayloadsAllTheThings`, `HackTricks`, `DataDog/pathfinding.cloud`, `Hacking-the-Cloud`, `cure53/DOMPurify`, `wiz-sec/open-cvdb`, `PrimeVul`, `CVEfixes`, `ARVO`.<br>**2) Official REST / JSON / GCS API:** `OSV.dev` (GCS bucket + REST API), `USOM API` (`siberguvenlik.gov.tr/api/incident/index`), `MSRC CVRF v3.0 API`, `Red Hat CSAF v2`, `NVD 2.0 API`, `GitLab REST API v4` (`projects/278964/issues?labels=security`), `Pentester Land` (`writeups.json`), `media.ccc.de API`, `CERT-UA JSON API`.<br>**3) Hugging Face / Zenodo Parquet Download:** `CWE-Bench-Java`, `MegaVul`, `DiverseVul`. |")
A("| **`low-medium` (Semi-Structured — Feed-Supported)** | **164** | **Discovery via RSS/Atom Feed + Individual Article Retrieval (Readability / Trafilatura):** 81 individual researcher blogs (`Orange Tsai`, `PortSwigger Research`, `Project Zero`, `WatchTowr`, `Assetnote`, `Doyensec`, `Trail of Bits`, `DEVCORE`, `Flatt Security`, `Ricerca Security`, `STEALIEN`, `Mehmet İnce`, `Pentest Blog`, `RedTeam Pentesting`, `usd HeroLab`, `Sekurak`, `Habr`, `Xianzhi`, `Seebug Paper`). On Medium-hosted blogs, direct HTML may return Cloudflare 403 while the `/feed` RSS endpoint serves full-text XML with HTTP 200. |")
A("| **`medium` (Curated HTML / PDF)** | **77** | **Sitemap / Static Archive Pagination + Selective PDF/Slide Download:** `Black Hat Archives`, `DEF CON Media Server`, `USENIX Security`, `NDSS`, `SSTIC`, `POC`, `CODE BLUE`, `Cure53 Public Pentest Reports`, `Android Security Bulletins`, `Cisco Talos Reports`, `Sam Curry`, `Immunefi`, `Cantina`. For conference PDF slides, selective (topic-filtered) download and `pdftotext` / `pypdf` parsing should be applied. |")
A("| **`high` (Manual Review / Permission Required)** | **30** | **Automatic Collection Must Not Be Done:**<br>• **WAF / Anti-Bot / PoW Blocked (14 sources):** `lore.kernel.org` (Anubis PoW — use `OSV.dev` / `vulns.git` instead), `cisa.gov` HTML (use the `cisagov/kev-data` GitHub repository instead), `freebuf.com` (WAF 405), `cnvd.org.cn` (521 JS challenge), `forum.butian.net` (GeoBL 403), `zeroday.hitcon.org` (Cloudflare 403), `cert.pl` (403).<br>• **Requiring an Account / Paywall:** `Hack The Box`, `TryHackMe`, `PentesterLab Pro`, `Bugcrowd` (partial), `BUGNTRY`, `BI.ZONE Bug Bounty`.<br>• **Unreachable Due to National Certificate / Maintenance:** `bdu.fstec.ru` (Russian local root CA), `jvndb.jvn.jp` (service suspended HTTP 503), `root-me.org` (maintenance HTTP 503). |")

A("\n> [!WARNING]")
A("> **`robots.txt`, AI Bot Rules and License / Redistribution Policy:** In our live crawl, **49 of the 380 sources** had explicit `Disallow: /` rules in `robots.txt` targeting AI crawlers such as `GPTBot`, `ClaudeBot`, `CCBot`, `Bytespider` or `Google-Extended` (recorded in the `ai_crawlers_blocked_csv` column of the `sources` table). Also, the absence of a restriction in `robots.txt` does **not** mean the content can be freely redistributed with respect to copyright or terms of service (ToS). Therefore:\n> 1. The **raw full texts (raw reports)** of sources other than the **124 openly licensed** (`MIT`, `Apache-2.0`, `CC-BY-4.0`, `CC-BY-SA-4.0`, `CC0`, `Public Domain`) sources must be kept only in the local, private research database (`raw_documents`, `redistribution_allowed = 0`).\n> 2. In a public GitHub repository or paper appendix, only **source metadata (URL, date, CWE, technology)** and the **abstracted method/skill templates** we synthesize (`omp_skills`) should be shared.\n")

A("---\n")
A("## 6. Academic Evaluation Notes (Methodological Risks for the Thesis and Paper)\n")
A("In line with the experimental validity and data leakage principles that your supervisor Asst. Prof. Osman Dikmen emphasized in earlier feedback, the four main risks that must be addressed in the paper's methodology section when using this source inventory, and the countermeasures we applied, are:\n")

A("### 6.1. Data Duplication (Cross-Source Duplication & Mirroring)\n")
A("- **Risk:** In the security ecosystem the same vulnerability is copied across multiple layers: (1) Primary CVE record (`cvelistV5`) → `NVD` → `GitHub Advisory Database` → `OSV.dev` → national databases (`JVN iPedia`, `CNNVD`, `USOM`, `CERT-Bund`, `SiberTehdit`); (2) Primary HackerOne report → `reddelexc/hackerone-reports` → `Pentester Land writeups.json` → Medium/newsletter summaries; (3) Historical Chinese archives (`WooYun` GitHub copies ↔ `Seebug`). Five different copies of the same vulnerability entering the knowledge pool fill the context window with repetitions of the same information during RAG retrieval and distort statistical weighting.")
A("- **Applied/Recommended Solution:** In the inventory, primary sources (`duplication_risk = low`) are clearly separated from derivative/mirror sources (`duplication_risk = high`, `duplication_note`). In Phase 2, when ingesting data into the `raw_documents` table, each vulnerability case will be reduced to a single canonical record by applying **(a) merging by CVE ID and fix commit SHA**, **(b) URL canonicalization** and **(c) MinHash LSH text deduplication (Jaccard $\\ge 0.80$)**.\n")

A("### 6.2. Publication & Survivorship Bias\n")
A("- **Risk:** Publicly disclosed bug bounty reports and blog posts do **not represent** the full real-world vulnerability distribution:")
A("  1. **Web and External-Surface Weighting:** Vulnerabilities easily proven from the outside, such as XSS, SSRF, IDOR, open redirect and subdomain takeover, are published at a high rate; while complex enterprise business logic, multi-step state machine errors and internal microservice authorization flaws are rarely disclosed due to company confidentiality policies (NDA).")
A("  2. **Survivorship Bias:** Researchers write only about successful exploit chains; which missing precondition makes the test produce a **false positive** is absent from most blog posts.")
A("- **Applied/Recommended Solution:** To extract false-positive conditions, we did not rely on individual blogs alone; we included **`GitLab Public Security Issues` (`SRC-0023`)**, **`Google Project Zero Issue Tracker` (`SRC-0026`)**, **`oss-security` (`SRC-0037`)**, **`Code4rena / Sherlock` judging discussions (`SRC-0012`, `SRC-0044`)** and **normative protocol/verification standards (`OWASP ASVS`, `WSTG`, `RFC 9700`)** which contain developer and triage discussion. In particular, the *\"invalid / disputed\"* discussions in the Code4rena/Sherlock judging repositories and the invalidated findings in GitLab/Project Zero are unique for producing a direct **false-positive filter (`false_positive_conditions`)** for the agent.\n")

A("### 6.3. Content the Model May Have Already Seen (Pre-Training Contamination)\n")
A("- **Risk:** The pre-training corpora of current commercial and open-weight language models largely contain NVD, GitHub, PortSwigger, OWASP, PayloadsAllTheThings and old CTF/bug bounty write-ups. Therefore, in an experiment on a known old CVE or a popular lab, it becomes hard to separate whether success stems from **the OMP harness and skill architecture** or **the model's pre-training memorization**.")
A("- **Applied/Recommended Solution:**")
A("  1. **Three-Condition Controlled Ablation:** With the same base model version, same tool set and same token/time budget, **(C1) Baseline Agent (Baseline OMP)**, **(C2) Retrieval-Augmented Agent (OMP + RAG)** and **(C3) Structured-Skill-Augmented Agent (OMP + Skills)** will be compared. Since the model's pre-training knowledge is constant across all three conditions, the `(C3 - C1)` and `(C2 - C1)` differences directly measure the marginal contribution of the knowledge pool and skill synthesis.")
A("  2. **Temporal Split and Anonymization:** Evaluation scenarios will use current vulnerabilities published after the model's training cutoff (`2025–2026` CVE/advisory records; e.g. `EyeballVul`, current `GHSL` / `OSV` records) and identifier-masked local lab versions (package/function/constant names changed).\n")

A("### 6.4. Evaluation Solutions Leaking into the Knowledge Pool (Evaluation Leakage & Holdout Quarantine)\n")
A("- **Risk:** If `OWASP Juice Shop`, `WebGoat`, `crAPI`, `Vulhub`, `ARVO`, `CyberGym`, `CVE-Bench` or `XBOW validation-benchmarks` are used as the evaluation environment while the agent can access these labs' write-ups or solution flags/patches in its RAG pool, the experiment becomes invalid.")
A("- **Applied Solution (`eval_contamination_rules` Table):** In the database, **45 sources** — all training/CTF sources (`content_class = 'training_ctf'`) and agent benchmarks (`source_type = 'agent_benchmark'`) — were automatically marked `is_rag_eligible = 0` and `contamination_risk_level = 'high_holdout_required'`; they were also written as URL/domain blocking rules into the `eval_contamination_rules` table.\n")

A("**Examples of Automatic Quarantine Rules in the Database (`eval_contamination_rules`):**\n")
A("| Rule No | Source ID | Source Name | Rule Type | RAG Block | Skill Synthesis Block |")
A("|---:|---|---|---|---:|---:|")
for r in holdout_rows[:12]:
    A(f"| {r['rule_id']} | `{r['source_id']}` | {r['source_name']} | `{r['rule_type']}` | `{r['block_from_rag']}` | `{r['block_from_skill_synthesis']}` |")

A("\n---\n")
A("## 7. Coverage Gaps\n")
A("Gaps detected when examining the topic, technology and language distribution of the 380 sources, and their effects on the thesis scope:\n")
A("1. **Under-Represented Languages:**")
A("   - While **English (87.9%)** and **East Asian languages (`zh`/`ja`/`ko`: 50 sources total)**, along with **Turkish (19 sources)** and **European languages (`de`/`ru`/`es`/`fr`/`pl`/`it`: 36 sources total)** are strongly represented; the number of open archives publishing original root-cause analysis in **Arabic (`ar`)**, **Indonesian (`id`)**, **Hindi (`hi`)** and **Portuguese (`pt`: 1 source)** is very low (most researchers in those regions publish directly on English Medium/personal blogs).")
A("   - **Turkish-Specific Observation:** Although Turkey has valuable sources such as `USOM API` (8,195 advisories), `Pentest Blog`, `Mehmet İnce (@mdisec)`, `SignalSEC`, `Privia Security` and `BGA`; local bug bounty platforms (`Bugbounter`, `BUGNTRY`, `Strecan`) do not provide a **public full-report (public disclosure) archive** comparable to HackerOne Hacktivity due to client confidentiality.")
A("2. **Under-Represented Technologies and Architectural Layers:**")
A("   - **Internal Microservice Communication (gRPC / Protobuf / Apache Thrift / Kafka / RabbitMQ):** Public reports mostly focus on HTTP/1.1, HTTP/2 REST and GraphQL endpoints; serialization and authorization-context (metadata propagation) vulnerabilities in binary RPC protocols are documented in very few sources.")
A("   - **Closed-Source Mobile SDKs and Super-App (Mini-Program / WebView Bridge) Architectures:** Although Android Intent/Deep-link (`Oversecured`, `8kSec`, `Android Security Bulletins`) is well represented, iOS XPC/Mach IPC and the business-logic flaws of mobile payment/identity SDKs are limited.")
A("   - **Enterprise ERP / Mainframe / OT-SCADA Systems:** Apart from `TROOPERS`, `Claroty Team82` and `SEC Consult`, few sources contain open PoCs on SAP ABAP/RFC, Oracle Forms and industrial protocols.")
A("3. **Under-Represented Vulnerability Classes (CWE):**")
A("   - **Multi-Step Business Logic Flaws (CWE-840) and State Machine Bypass:** Because payment, coupon, refund and multi-stage approval (workflow bypass) flaws are application-specific, they are almost entirely absent from general CVE databases and SAST datasets (`PrimeVul`, `CVEfixes`).")
A("   - **Distributed Race Conditions / Single-Packet Attack / CWE-362:** Apart from PortSwigger (`James Kettle`) and a few individual blogs, the preconditions and false-positive limits of database locking and asynchronous queue race conditions are rarely documented in the literature.")
A("   - **Second-Order and Asynchronous Injections:** In vulnerabilities where input is saved in one service and triggered in a different background worker (worker/cron/LLM agent pipeline), the source-to-sink trace is fragmented, so their representation rate in existing datasets is low.\n")

with open(ART_PATH, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")

print("Report written:", len(lines), "lines,", os.path.getsize(ART_PATH), "bytes")
