# Verified Global Source Inventory and Knowledge Base Report for an AI Vulnerability Discovery Harness (OMP)

> [!IMPORTANT]
> **Research Context and Scope:** This inventory identifies sources suitable for extracting **root causes, preconditions, discovery methods, verification evidence, bypass validity constraints and false-positive conditions from public security research** for the modular AI vulnerability discovery harness developed on **OMP (Oh My Pi)** as a graduation project and intended scientific paper. At this stage, bulk scraping, security testing of target systems and skill generation **were not performed**. The data was not left only in flat files; it was transferred into a **SQLite (WAL + FTS5 BM25 + JSON1)** relational knowledge base ([vuln_knowledge_base.db](file:///Users/devo/Desktop/bitirme/deliverables/vuln_knowledge_base.db)) queryable directly through OMP tools and a Python SDK.

---

## 1. Executive Summary

Key findings from multiple rounds of multilingual discovery (seed lists, local-language queries, newsletter archives, `writeups.json` / `awesome-*` indexes, blogrolls and links from primary reports), followed by an automated HTTP/API/RSS/Git verification pipeline:

- **Total Unique Independent Sources:** **380** (`SRC-0001` – `SRC-0380`). Of 391 candidates collected across 7 research groups, **11 cross-group duplicates** identified through domain/path canonicalization ([merge_report.txt](file:///Users/devo/Desktop/bitirme/out/merge_report.txt)) were merged. Hundreds of articles on the same blog or platform were not counted as separate sources; each independent archive/platform/repository was recorded as **one source**.
- **Verification Status Distribution (Verification Date: `2026-10-25`):**
  - **Verified:** **344** sources
  - **Unverified:** **14** sources
  - **Partially verified (bot protection / automated access blocked; observed manually or through search):** **10** sources
  - **Partially verified (seen only through search/metadata; full content unavailable because of bot/SPA restrictions):** **7** sources
  - **Partially verified (site live, sample content could not be verified automatically):** **5** sources
  - **Total Verified (Fully + Partially):** **366 / 380 (%96,3)**; fully verified at the direct-content and sample report/API/RSS level: **344 / 380 (%90,5)**. The **14 sources** that were inaccessible or affected by WAF/certificate/maintenance restrictions were not presented as verified, and no access barriers were bypassed.
- **Separate Individual Content Catalog (`catalog_items`):** **2.636** individual report, write-up, advisory and article links (`ITM-00001` – `ITM-02636`). These records were **not added** to the independent-source count; each is linked to its source through the `source_id` foreign key (`785` researcher-verified samples + `1.851` items fetched from live RSS/Atom feeds).
- **Language Coverage:** **16 languages** (English: 334, Chinese: 29, **Turkish: 19**, Japanese: 13, German: 11, Korean: 8, Russian: 8, Spanish: 6, French: 6, Polish: 3, Italian: 2, Vietnamese: 2, Persian: 1, Hebrew: 1, Portuguese: 1, Ukrainian: 1).
- **Machine Readability:** Active RSS/Atom feeds were verified for **197 sources**, Git repositories (`git clone`) for **109 sources**, REST/GraphQL/JSON API support for **95 sources**, and direct dataset/archive downloads for **21 sources**.
- **Evaluation Leakage Quarantine (RAG vs. Holdout):** **295 sources** (`v_rag_safe_sources`) were marked open and safe for the OMP agent's knowledge pool (RAG) and skill synthesis; **45 sources** (`training_ctf` labs and `agent_benchmark` evaluation environments) were automatically quarantined in `eval_contamination_rules` (`is_rag_eligible = 0`) to prevent solution leakage.

### 1.1. Distribution by Source Type and Extraction Efficiency

| Source Type (`source_type`) | Total | Fully Verified | Partially Verified | RSS/Atom | API | Git Repository | Root-Cause & Skill Extraction Value |
|---|---:|---:|---:|---:|---:|---:|---|
| `individual_researcher_blog` | **93** | 86 | 6 | 81 | 1 | 1 | **Very High:** The source type that most clearly explains discovery clues, failed attempts, filter/WAF bypass preconditions and chaining steps. |
| `security_firm_research` | **71** | 67 | 3 | 50 | 2 | 4 | **Very High:** Complete PoCs and root-cause analyses from teams such as PortSwigger, Project Zero, Trail of Bits, Doyensec, WatchTowr, Assetnote and DEVCORE. |
| `vulnerability_database` | **34** | 24 | 4 | 13 | 13 | 7 | **High (Structured Mapping):** Sources such as OSV.dev, GHSA, CVEListV5 and USOM API provide exact version ranges, CWEs and fix commits/patch diffs. |
| `github_repository` | **25** | 25 | 0 | 0 | 24 | 25 | **Very High (Skill Templates):** Repositories such as OWASP WSTG/ASVS, PayloadsAllTheThings and DOMPurify contain direct test procedures and payload/filter constraints. |
| `training_lab` | **22** | 21 | 0 | 3 | 13 | 13 | **Evaluation/Training Only (`Holdout`):** Suitable for controlled experiments; their solutions must remain outside the RAG knowledge pool. |
| `conference_archive` | **19** | 17 | 2 | 4 | 1 | 2 | **High (New Vulnerability Classes):** Black Hat, DEF CON, USENIX, SSTIC, POC and CODE BLUE presentations introduce new attack surfaces and protocol differences. |
| `community_index` | **15** | 11 | 1 | 9 | 4 | 2 | **High (Discovery Multiplier):** Pentester Land (`writeups.json`), `r/netsec` and `awesome-*` lists lead to thousands of individual primary reports. |
| `bug_bounty_platform` | **15** | 12 | 3 | 2 | 3 | 3 | **Medium–High:** HackerOne Hacktivity, Immunefi, Code4rena, Sherlock and Ravro provide real-world verification evidence; distinguish limited-disclosure summaries. |
| `agent_benchmark` | **15** | 15 | 0 | 1 | 15 | 15 | **Evaluation Only (`Holdout`):** CyberGym, CVE-Bench, SEC-bench, XBOW and BountyBench provide experimental comparison protocols and are excluded from RAG. |
| `academic_dataset` | **15** | 15 | 0 | 0 | 13 | 13 | **High (Root-Cause & Patch Pairs):** PrimeVul, CVEfixes, ARVO and CWE-Bench-Java provide vulnerable and fixed code pairs. |
| `vendor_advisory_archive` | **14** | 13 | 1 | 4 | 4 | 3 | **High (Patch Verification):** Android (AOSP), Mozilla (MFSA), Debian (DSA) and Red Hat CSAF link directly to fix commits. |
| `wiki_knowledge_base` | **12** | 12 | 0 | 3 | 10 | 11 | **Very High (Direct Skills):** `pathfinding.cloud`, `Hacking The Cloud`, `XS-Leaks Wiki`, `GTFOBins` and `RFC 9700` define preconditions structurally. |
| `vendor_research_blog` | **11** | 10 | 1 | 8 | 1 | 0 | **High:** Google Project Zero Blog, MSRC, 360 Netlab and Kaspersky Securelist provide detailed 0-day/1-day root-cause analyses. |
| `vdp_disclosure_archive` | **9** | 6 | 1 | 5 | 1 | 2 | **Very High:** GitLab Public Security Issues, Project Zero Tracker and `oss-security` contain both reproduction steps and developer patch discussions. |
| `newsletter` | **6** | 6 | 0 | 5 | 0 | 0 | **Medium (Discovery Index):** `tl;dr sec`, `Bug Bytes` and `Daily Swig` are complementary feeds for finding primary sources. |
| `ctf_writeups` | **4** | 4 | 0 | 2 | 3 | 2 | **Low–Medium (`Holdout`):** Keep separate from real-world skills because they may rely on artificial puzzle logic. |

### 1.2. Content Class (`content_class`) and Language Distribution

| Content Class (`content_class`) | Source Count | RAG / Evaluation Role |
|---|---:|---|
| `real_world_report` | **124** | Primary real-world vulnerability reports and bug bounty write-up archives (**Main Knowledge Pool**) |
| `mixed` | **59** | Hybrid archives combining real-world case studies with methodology/research articles (**Main Knowledge Pool**) |
| `methodology_guide` | **57** | Test methods, bypass preconditions, protocol specifications and checklists (**Direct Skill Synthesis Sources**) |
| `advisory_db` | **43** | Advisory databases mapping CVEs, CWEs, affected versions and fix commits (**Root-Cause & Patch Mapping**) |
| `training_ctf` | **37** | CTF write-up archives and intentionally vulnerable training labs (**Evaluation Quarantine — `is_rag_eligible=0`**) |
| `discovery_index` | **24** | Indexes for discovering other primary sources and individual reports (**Discovery Layer**) |
| `academic_dataset` | **19** | Academic vulnerability datasets and agent evaluation benchmarks (**Experiment / Leakage-Control Layer**) |
| `conference_archive` | **13** | Conference papers, presentation slides and talk recordings (**In-Depth Knowledge Pool**) |
| `academic_paper` | **3** | Peer-reviewed academic symposium and paper archives (**Literature & Methods Layer**) |
| `cve_analysis` | **1** | Daily technical CVE and patch analysis publications (**Main Knowledge Pool**) |

**Source Counts by Language (Multilingual Sources Count Toward Every Relevant Language):**
`en`: **334**, `zh`: **29**, `tr`: **19**, `ja`: **13**, `de`: **11**, `ko`: **8**, `ru`: **8**, `es`: **6**, `fr`: **6**, `pl`: **3**, `it`: **2**, `vi`: **2**, `fa`: **1**, `he`: **1**, `pt`: **1**, `uk`: **1**.

---

## 2. Database Architecture (`vuln_knowledge_base.db`) and Complete Source Inventory

As requested, the source inventory and individual content catalog were not left only as flat files; they were implemented as a relational database based on **SQLite (WAL mode + FTS5 BM25 full-text search + JSON1 + foreign-key integrity)**, directly queryable from the **OMP (Oh My Pi)** harness tool layer and Python scripts.

### 2.1. Generated Database, Schema, CLI and Data Files

- **SQLite Relational + FTS5 Database (3,4 MB):** [vuln_knowledge_base.db](file:///Users/devo/Desktop/bitirme/deliverables/vuln_knowledge_base.db)
- **SQL Database Schema (DDL + FTS5 + Views):** [schema.sql](file:///Users/devo/Desktop/bitirme/deliverables/schema.sql)
- **Database Query CLI and Python SDK:** [db_cli.py](file:///Users/devo/Desktop/bitirme/db_cli.py) and [build_db.py](file:///Users/devo/Desktop/bitirme/build_db.py)
- **Complete Source Inventory (380 Sources — CSV & JSON):** [sources_inventory.csv](file:///Users/devo/Desktop/bitirme/deliverables/sources_inventory.csv) | [sources_inventory.json](file:///Users/devo/Desktop/bitirme/deliverables/sources_inventory.json)
- **Readable Complete Inventory Markdown Table (`SRC-0001` – `SRC-0380`):** [full_380_sources_inventory_table.md](file:///Users/devo/.gemini/antigravity/brain/659be83e-cb5a-4b76-89b2-679178e1e6eb/full_380_sources_inventory_table.md)
- **Separate Individual Content Catalog (2.636 Records — CSV & JSON):** [items_catalog.csv](file:///Users/devo/Desktop/bitirme/deliverables/items_catalog.csv) | [items_catalog.json](file:///Users/devo/Desktop/bitirme/deliverables/items_catalog.json)

### 2.2. Database Entity-Relationship (ER) and OMP Harness Integration Diagram

```mermaid
erDiagram
    SOURCES ||--o{ SOURCE_LANGUAGES : has_lang
    SOURCES ||--o{ SOURCE_TOPICS : covers_topic
    SOURCES ||--o{ SOURCE_VULN_CLASSES : targets_vuln
    SOURCES ||--o{ CATALOG_ITEMS : contains_item
    SOURCES ||--o{ EVAL_CONTAMINATION_RULES : guarded_by
    CATALOG_ITEMS ||--o| RAW_DOCUMENTS : fetched_as
    RAW_DOCUMENTS ||--o{ KNOWLEDGE_EXTRACTIONS : yields_root_cause
    KNOWLEDGE_EXTRACTIONS }o--o{ OMP_SKILLS : synthesized_into

    SOURCES {
        TEXT source_id PK
        TEXT name
        TEXT main_url
        TEXT archive_url
        TEXT source_type
        TEXT content_class
        TEXT access
        TEXT license
        TEXT robots_txt_summary
        TEXT collection_method
        TEXT verification_status
        REAL priority_score
        INTEGER is_top30
        INTEGER is_rag_eligible
    }
    CATALOG_ITEMS {
        TEXT item_id PK
        TEXT source_id FK
        TEXT title
        TEXT url
        TEXT published_date
        TEXT origin
        INTEGER is_eval_holdout
    }
    EVAL_CONTAMINATION_RULES {
        INTEGER rule_id PK
        TEXT source_id FK
        TEXT rule_type
        TEXT host_or_url_pattern
        INTEGER block_from_rag
    }
    KNOWLEDGE_EXTRACTIONS {
        TEXT extraction_id PK
        TEXT source_id FK
        TEXT cwe_id
        TEXT root_cause
        TEXT preconditions
        TEXT discovery_method
        TEXT verification_proof
        TEXT false_positive_conditions
        TEXT bypass_validity_constraints
    }
    OMP_SKILLS {
        TEXT skill_id PK
        TEXT skill_slug
        TEXT vuln_class
        TEXT applicability_preconditions
        TEXT discovery_and_test_steps_md
        TEXT verification_evidence_spec
        TEXT false_positive_guards
    }
```

### 2.3. Example Query Commands (`db_cli.py`) and Copyable JSON Records

```bash
# 1. General database statistics and verification distribution
/Users/devo/Desktop/bitirme/.venv/bin/python \
  /Users/devo/Desktop/bitirme/db_cli.py stats

# 2. FTS5 BM25-ranked source search (e.g. HTTP request smuggling or OAuth bypass)
/Users/devo/Desktop/bitirme/.venv/bin/python \
  /Users/devo/Desktop/bitirme/db_cli.py search "request smuggling"

# 3. Search individual reports only in RAG-safe sources outside evaluation quarantine
/Users/devo/Desktop/bitirme/.venv/bin/python \
  /Users/devo/Desktop/bitirme/db_cli.py search-items "OAuth" --rag-only

# 4. List Turkish-language sources in priority order
/Users/devo/Desktop/bitirme/.venv/bin/python \
  /Users/devo/Desktop/bitirme/db_cli.py by-lang tr
```

**Copyable JSON Inventory Record Examples (`SRC-0021` and `SRC-0267`):**

```json
[
  {
    "source_id": "SRC-0021",
    "name": "GitHub Security Lab Advisories (GHSL)",
    "main_url": "https://securitylab.github.com/",
    "archive_url": "https://securitylab.github.com/advisories/",
    "source_type": "security_firm_research",
    "publisher": "GitHub Security Lab (Microsoft)",
    "languages_csv": "en",
    "content_class": "real_world_report",
    "volume_estimate": ">1,000 GHSL advisories (1.89 MB index page; up to GHSL-2026-229 in 2026)",
    "access": "open",
    "api_support": "",
    "rss_atom_url": "https://securitylab.github.com/feed.xml",
    "git_repo_url": "https://github.com/github/securitylab",
    "license": "MIT (github/securitylab repo)",
    "robots_txt_summary": "0 Disallow rules for *, sitemap=1",
    "collection_method": "Git clone (shallow) + Markdown/JSON/YAML parsing; git pull for incremental updates",
    "collection_difficulty": "low",
    "quality": "high",
    "duplication_risk": "low",
    "verification_status": "verified",
    "verification_date": "2026-10-25",
    "is_rag_eligible": 1
  },
  {
    "source_id": "SRC-0267",
    "name": "USOM (TR-CERT) Security Advisories & Threat Intelligence API",
    "main_url": "https://www.usom.gov.tr",
    "archive_url": "https://www.usom.gov.tr/bildirim",
    "source_type": "vulnerability_database",
    "publisher": "Republic of Türkiye Cyber Security Presidency — National Cyber Incident Response Center (USOM)",
    "languages_csv": "tr",
    "content_class": "advisory_db",
    "volume_estimate": "8,195 security advisories (totalCount=8195)",
    "access": "open",
    "api_support": "https://siberguvenlik.gov.tr/api/incident/index?page=1 (OpenAPI 3.0: https://siberguvenlik.gov.tr/api/openapi.yaml)",
    "rss_atom_url": "",
    "git_repo_url": "",
    "license": "https://siberguvenlik.gov.tr/yasal-uyarilar",
    "robots_txt_summary": "robots.txt absent/unavailable (HTTP 200)",
    "collection_method": "Official REST/GraphQL API",
    "collection_difficulty": "low",
    "quality": "high",
    "duplication_risk": "medium",
    "verification_status": "verified",
    "verification_date": "2026-10-25",
    "is_rag_eligible": 1
  }
]
```

### 2.4. Turkish-Language Source Inventory Summary (19 Verified Sources)

| ID | Source Name | Type | Class | Estimated Volume | Verification | Archive / API Link |
|---|---|---|---|---|---|---|
| `SRC-0267` | [USOM (TR-CERT) Security Advisories & Threat Intelligence API](https://www.usom.gov.tr/bildirim) | `vulnerability_database` | `advisory_db` | 8,195 security advisories (totalCount=8195) | `verified` | https://www.usom.gov.tr/bildirim |
| `SRC-0245` | [Mehmet İnce (@mdisec) Turkish and English Security Research](https://tr.mehmetince.net/) | `individual_researcher_blog` | `real_world_report` | ~100+ blog posts + Twitch stream archive | `verified` | https://tr.mehmetince.net/ |
| `SRC-0137` | [Lütfü Mert Ceylan's Blog](https://lutfumertceylan.com.tr/posts/) | `individual_researcher_blog` | `real_world_report` | 8 articles | `verified` | https://lutfumertceylan.com.tr/posts/ |
| `SRC-0222` | [Art of Pwn (Halil Dalabasmaz)](https://artofpwn.com/) | `individual_researcher_blog` | `methodology_guide` | ~25 technical articles | `verified` | https://artofpwn.com/ |
| `SRC-0259` | [SignalSEC Blog](https://www.signalsec.com/blog/) | `security_firm_research` | `methodology_guide` | ~20 in-depth Turkish exploit-development articles | `verified` | https://www.signalsec.com/blog/ |
| `SRC-0228` | [Bughane Academy Forum & Bug Bounty Posts](https://bughaneacademy.com/) | `community_index` | `mixed` | ~300+ forum threads | `verified` | https://bughaneacademy.com/ |
| `SRC-0249` | [Privia Security Blog](https://www.priviasecurity.com/blog/) | `security_firm_research` | `methodology_guide` | ~80+ Turkish technical blog posts | `verified` | https://www.priviasecurity.com/blog/ |
| `SRC-0256` | [Serdar Daşdemir Cyber Security Blog](https://serdardasdemir.com/) | `individual_researcher_blog` | `methodology_guide` | ~50+ Turkish technical articles | `verified` | https://serdardasdemir.com/ |
| `SRC-0257` | [SiberHavadis Technical Vulnerability Analysis](https://siberhavadis.com/) | `newsletter` | `mixed` | Hundreds of Turkish news articles and vulnerability analyses | `verified` | https://siberhavadis.com/ |
| `SRC-0227` | [Bugbounter Blog (Turkey-Based Bug Bounty Platform)](https://bugbounter.com/blog/) | `bug_bounty_platform` | `methodology_guide` | ~60+ blog posts (reports themselves are private; methodology articles are public) | `verified` | https://bugbounter.com/blog/ |
| `SRC-0243` | [Lostar Information Security Blog](https://lostar.com.tr/blog/) | `security_firm_research` | `methodology_guide` | ~150+ blog posts | `verified` | https://lostar.com.tr/blog/ |
| `SRC-0244` | [LuNiZz/siber-guvenlik-sss (Turkish Cybersecurity Knowledge Base)](https://github.com/LuNiZz/siber-guvenlik-sss/tree/master/Belgeler) | `github_repository` | `discovery_index` | Turkish cybersecurity guide and source index with 3.618 stars | `verified` | https://github.com/LuNiZz/siber-guvenlik-sss/tree/master/Belgeler |
| `SRC-0223` | [BGA Cyber Security Articles & Technical Library](https://www.bgasecurity.com/makaleler/) | `security_firm_research` | `methodology_guide` | ~200+ Turkish articles and technical bulletins | `verified` | https://www.bgasecurity.com/makaleler/ |
| `SRC-0268` | [Utku Şen Blog](https://utkusen.com/blog/) | `individual_researcher_blog` | `methodology_guide` | ~30 blog posts | `verified` | https://utkusen.com/blog/ |
| `SRC-0240` | [Hackviser Blog & Pentesting Tactics](https://hackviser.com/tactics/pentesting) | `training_lab` | `training_ctf` | ~100+ tactic pages and training scenarios | `verified` | https://hackviser.com/tactics/pentesting |
| `SRC-0258` | [SiberTehdit Vulnerability Database & Hardening Encyclopedia](https://sibertehdit.com/zafiyetler) | `vulnerability_database` | `advisory_db` | Thousands of Turkish CVE summaries and hardening guides | `verified` | https://sibertehdit.com/zafiyetler |
| `SRC-0263` | [Süleyman Ergen (HATSAT) CTF & Security Blog](https://suleymanergen.com/) | `ctf_writeups` | `training_ctf` | ~40 Turkish CTF write-ups and security articles | `verified` | https://suleymanergen.com/ |
| `SRC-0246` | [NOPcon Security Conference (Turkey)](https://nopcon.tr/) | `conference_archive` | `conference_archive` | Annual conference speaker and presentation directory | `verified` | https://nopcon.tr/ |
| `SRC-0229` | [BUGNTRY (Local Bug Bounty Platform)](https://bugntry.com/) | `bug_bounty_platform` | `discovery_index` | Statistics for hundreds of accepted reports (full report text requires an account/authorization) | `verified` | https://bugntry.com/ |

---

## 3. Top 30 Priority Sources (`v_top30_sources`)

The following 30 sources were selected for balanced category coverage based on **technical depth** (root causes, preconditions, PoCs and fix commits), **data volume**, **open accessibility**, **license clarity** and **ease of automated collection** (Git, REST/OSV APIs or full-text RSS). Training/CTF labs and agent benchmarks were excluded under the quarantine rule:

| Rank | ID | Source Name | Type | Language | Approximate Volume | License / Terms | Difficulty | Score | Rationale (Technical Depth, Access, Automation) |
|---:|---|---|---|---|---|---|---|---:|---|
| 1 | `SRC-0349` | [Cure53 DOMPurify Security Documentation & Bypass Commit History](https://github.com/cure53/DOMPurify/tree/main/demos) | `github_repository` | `en` | HTML sanitizer repository with 14.000+ stars; each mXSS/sanitizer bypass fix is documented in commit history with regression tests | Apache-2.0 OR MPL-2.0 | `low` | **17.0** | Technical depth: The clearest primary source-code and regression-test archive for understanding HTML sanitizer bypass and mXSS preconditions (browser/DOM parser differences). Volume: HTML sanitizer repository with 14.000+ stars; each mXSS/sanitizer bypass fix is documented in commit history with regression tests. Access/License: open access, license=Apache-2.0 OR MPL-2.0. Automation (low difficulty): Git repository, Official API via Git clone (shallow) + Markdown/JSON/YAML parsing; git pull for incremental updates. |
| 2 | `SRC-0021` | [GitHub Security Lab Advisories (GHSL)](https://securitylab.github.com/advisories/) | `security_firm_research` | `en` | >1,000 GHSL advisories (1.89 MB index page; up to GHSL-2026-229 in 2026) | MIT (github/securitylab repo) | `low` | **17.0** | Technical depth: exemplary OSS vulnerability reports with exact source-sink taint trace, PoC, and often the CodeQL query that found the bug. Volume: >1,000 GHSL advisories (1.89 MB index page; up to GHSL-2026-229 in 2026). Access/License: open access, license=MIT (github/securitylab repo). Automation (low difficulty): Git repository, RSS/Atom via Git clone (shallow) + Markdown/JSON/YAML parsing; git pull for incremental updates. |
| 3 | `SRC-0287` | [CWE-Bench-Java (IRIS Benchmark)](https://huggingface.co/datasets/iris-sast/CWE-Bench-Java) | `academic_dataset` | `en` | 120 manually validated real-world Java vulnerabilities across 4 CWEs with buildable Maven/Gradle environments | MIT | `low` | **17.0** | Technical depth: manually validated whole-repository Java vulnerabilities with exact source-to-sink taint paths. Volume: 120 manually validated real-world Java vulnerabilities across 4 CWEs with buildable Maven/Gradle environments. Access/License: open access, license=MIT. Automation (low difficulty): Git repository, Official API, Downloadable dataset via Git clone (shallow) + Markdown/JSON/YAML parsing; git pull for incremental updates. |
| 4 | `SRC-0023` | [GitLab Public Security Issue Tracker (gitlab-org/gitlab)](https://gitlab.com/gitlab-org/gitlab/-/issues?label_name%5B%5D=security&state=closed) | `vdp_disclosure_archive` | `en` | thousands of closed public security issues | MIT (open-core code) / CC-BY-SA-4.0 | `low` | **17.0** | Technical depth: rare goldmine: full HackerOne bug report reproduction steps + developer discussion + exact fix commit in an open-source codebase. Volume: thousands of closed public security issues. Access/License: open access, license=MIT (open-core code) / CC-BY-SA-4.0. Automation (low difficulty): Git repository, Official API via Git clone (shallow) + Markdown/JSON/YAML parsing; git pull for incremental updates. |
| 5 | `SRC-0312` | [OWASP Application Security Verification Standard (ASVS)](https://github.com/OWASP/ASVS/tree/master/5.0/en) | `github_repository` | `en` | ~350 requirements (v5.0) | CC-BY-SA-4.0 | `low` | **16.5** | Technical depth: industry verification standard. Volume: ~350 requirements (v5.0). Access/License: open access, license=CC-BY-SA-4.0. Automation (low difficulty): Git repository, Official API via Git clone (shallow) + Markdown/JSON/YAML parsing; git pull for incremental updates. |
| 6 | `SRC-0038` | [OSV.dev (Open Source Vulnerabilities)](https://osv.dev/list) | `vulnerability_database` | `en` | 2,553,034 records across all ecosystems (incl. 230,020 npm, 115,503 GIT, 30,899 Linux, 25,992 PyPI, 4,035 OSS-Fuzz) | CC-BY-4.0 / Apache-2.0 (tooling) | `low` | **16.5** | Technical depth: gold-standard machine-readable OSS vulnerability dataset with exact git `introduced` and `fixed` commit hashes and OSS-Fuzz bug links. Volume: 2,553,034 records across all ecosystems (incl. 230,020 npm, 115,503 GIT, 30,899 Linux, 25,992 PyPI, 4,035 OSS-Fuzz). Access/License: open access, license=CC-BY-4.0 / Apache-2.0 (tooling). Automation (low difficulty): Git repository, Official API, RSS/Atom, Downloadable dataset via Official REST/GraphQL API + incremental RSS monitoring. |
| 7 | `SRC-0020` | [GitHub Advisory Database (GHSA)](https://github.com/github/advisory-database) | `vulnerability_database` | `en` | tens of thousands of reviewed & unreviewed advisories in OSV JSON format | CC-BY-4.0 | `low` | **16.5** | Technical depth: CC-BY-4.0 licensed, OSV-formatted, human-reviewed OSS advisories that frequently contain direct GitHub fix commit URLs and maintainer write-ups. Volume: tens of thousands of reviewed & unreviewed advisories in OSV JSON format. Access/License: open access, license=CC-BY-4.0. Automation (low difficulty): Git repository, Official API via Git clone (shallow) + Markdown/JSON/YAML parsing; git pull for incremental updates. |
| 8 | `SRC-0091` | [Trail of Bits Blog](https://blog.trailofbits.com/) | `security_firm_research` | `en` | ~800+ posts since 2012 | GitHub: CC-BY-SA-4.0 | `low–medium` | **16.5** | Technical depth: deep technical research and tooling (incl. AI-assisted bug finding); audit reports public. Volume: ~800+ posts since 2012. Access/License: open access, license=GitHub: CC-BY-SA-4.0. Automation (low–medium difficulty): Git repository, RSS/Atom via RSS/Atom discovery + individual article HTML retrieval + supporting Git repository. |
| 9 | `SRC-0328` | [PrimeVul](https://github.com/DLVulDet/PrimeVul) | `academic_dataset` | `en` | 6,968 vulnerable functions and 228,800 benign functions across 755 projects, with paired before/after functions | MIT | `low` | **16.5** | Technical depth: specifically designed to fix label noise and data-leakage issues in Big-Vul/DiverseVul using strict de-duplication and temporal splits. Volume: 6,968 vulnerable functions and 228,800 benign functions across 755 projects, with paired before/after functions. Access/License: open access, license=MIT. Automation (low difficulty): Git repository, Official API, Downloadable dataset via Git clone (shallow) + Markdown/JSON/YAML parsing; git pull for incremental updates. |
| 10 | `SRC-0272` | [ARVO (Atlas of Reproducible Vulnerabilities for Open-Source Software)](https://github.com/n132/ARVO-Meta) | `academic_dataset` | `en` | 6,100+ reproducible real-world OSS-Fuzz vulnerabilities across 311 C/C++ projects with Docker images | BSD-2-Clause | `low` | **16.5** | Technical depth: solves build-rot for 6,100+ OSS-Fuzz bugs so every vulnerability can be deterministically compiled, triggered with a PoC, and verified against its fix. Volume: 6,100+ reproducible real-world OSS-Fuzz vulnerabilities across 311 C/C++ projects with Docker images. Access/License: open access, license=BSD-2-Clause. Automation (low difficulty): Git repository, Official API via Git clone (shallow) + Markdown/JSON/YAML parsing; git pull for incremental updates. |
| 11 | `SRC-0267` | [USOM (TR-CERT) Security Advisories & Threat Intelligence API](https://www.usom.gov.tr/bildirim) | `vulnerability_database` | `tr` | 8,195 security advisories (totalCount=8195) | https://siberguvenlik.gov.tr/yasal-uyarilar | `low` | **16.5** | Technical depth: Official national CERT security advisories; 8.195 advisories can be fetched directly through an OpenAPI 3.0 JSON API. Volume: 8,195 security advisories (totalCount=8195). Access/License: open access, license=https://siberguvenlik.gov.tr/yasal-uyarilar. Automation (low difficulty): Official API via Official REST/GraphQL API. |
| 12 | `SRC-0245` | [Mehmet İnce (@mdisec) Turkish and English Security Research](https://tr.mehmetince.net/) | `individual_researcher_blog` | `tr; en` | ~100+ blog posts + Twitch stream archive | GitHub: GPL-3.0 | `low–medium` | **16.0** | Technical depth: Real-world 0-day analyses, Metasploit modules and application security methodology. Volume: ~100+ blog posts + Twitch stream archive. Access/License: open access, license=GitHub: GPL-3.0. Automation (low–medium difficulty): Git repository, RSS/Atom via RSS/Atom discovery + individual article HTML retrieval + supporting Git repository. |
| 13 | `SRC-0367` | [pathfinding.cloud — AWS IAM Privilege Escalation Knowledge Base (Datadog Security Labs)](https://github.com/DataDog/pathfinding.cloud) | `wiki_knowledge_base` | `en` | 65+ structured AWS IAM privilege-escalation paths (required permissions, exploitation steps, Terraform/CDK verification environment and detection rules) | Apache-2.0 | `low` | **16.0** | Technical depth: An example knowledge base presenting required permissions, root causes and verification evidence in machine-readable YAML/JSON suitable for direct conversion into OMP skills. Volume: 65+ structured AWS IAM privilege-escalation paths (required permissions, exploitation steps, Terraform/CDK verification environment and detection rules). Access/License: open access, license=Apache-2.0. Automation (low difficulty): Git repository, Official API via Git clone (shallow) + Markdown/JSON/YAML parsing; git pull for incremental updates. |
| 14 | `SRC-0323` | [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | `github_repository` | `en` | ~60+ vulnerability-class folders | MIT | `low` | **15.5** | Technical depth: comprehensive, cited references to primary research. Volume: ~60+ vulnerability-class folders. Access/License: open access, license=MIT. Automation (low difficulty): Git repository, Official API via Git clone (shallow) + Markdown/JSON/YAML parsing; git pull for incremental updates. |
| 15 | `SRC-0314` | [OWASP Cheat Sheet Series](https://github.com/OWASP/CheatSheetSeries/tree/master/cheatsheets) | `github_repository` | `en` | ~100+ cheat sheets | CC-BY-SA-4.0 | `low` | **15.5** | Technical depth: peer-reviewed defensive guidance, very actively maintained. Volume: ~100+ cheat sheets. Access/License: open access, license=CC-BY-SA-4.0. Automation (low difficulty): Git repository, Official API via Git clone (shallow) + Markdown/JSON/YAML parsing; git pull for incremental updates. |
| 16 | `SRC-0299` | [HackTricks](https://github.com/HackTricks-wiki/hacktricks/tree/master/src) | `wiki_knowledge_base` | `en` | thousands of pages across web, network, OS, and binary exploitation | GitHub: none/unspecified | `low` | **15.0** | Technical depth: continually updated practitioner wiki synthesizing CTF and real-world techniques. Volume: thousands of pages across web, network, OS, and binary exploitation. Access/License: open access, license=GitHub: none/unspecified. Automation (low difficulty): Git repository, Official API via Git clone (shallow) + Markdown/JSON/YAML parsing; git pull for incremental updates. |
| 17 | `SRC-0014` | [CVE Program / Official CVE List V5 Repository (cvelistV5)](https://github.com/CVEProject/cvelistV5) | `vulnerability_database` | `en` | >300,000 published CVE JSON 5.x records | CVE Terms of Use (https://www.cve.org/Legal/Term | `low` | **15.0** | Technical depth: primary authoritative root of all CVE records with CNA-supplied affected version ranges, CWEs, CAPEC, and git commit references in JSON 5.1 schema. Volume: >300,000 published CVE JSON 5.x records. Access/License: open access, license=CVE Terms of Use (https://www.cve.org/Legal/TermsOfUse). Automation (low difficulty): Git repository, Official API, Downloadable dataset via Git clone (shallow) + Markdown/JSON/YAML parsing; git pull for incremental updates. |
| 18 | `SRC-0286` | [CVEfixes Dataset](https://zenodo.org/records/13118970) | `academic_dataset` | `en` | 12,107+ CVEs and fixing commits across thousands of OSS repos (v1.0.8; initial v1.0 had 5,365 CVEs / 5,495 commits) | CC-BY-4.0 (Zenodo dataset) | `low` | **15.0** | Technical depth: multi-granularity (commit/file/method) relational schema linking NVD CVEs to exact git fixing commits. Volume: 12,107+ CVEs and fixing commits across thousands of OSS repos (v1.0.8; initial v1.0 had 5,365 CVEs / 5,495 commits). Access/License: open access, license=CC-BY-4.0 (Zenodo dataset). Automation (low difficulty): Git repository, Official API, Downloadable dataset via Git clone (shallow) + Markdown/JSON/YAML parsing; git pull for incremental updates. |
| 19 | `SRC-0027` | [HackerOne Hacktivity (disclosed reports)](https://hackerone.com/hacktivity/overview) | `bug_bounty_platform` | `en` | ~15,000 disclosed reports indexed by third-party list (reddelexc/hackerone-reports data.csv has 15,050 lines); true total higher | Proprietary; HackerOne General Terms https://www | `low` | **15.0** | Technical depth: primary vendor-validated reports with reporter PoC, triage timeline and severity; but many 'limited disclosure' reports contain only summary, and quality varies widely (includes informative/N/A). Volume: ~15,000 disclosed reports indexed by third-party list (reddelexc/hackerone-reports data.csv has 15,050 lines); true total higher. Access/License: open access, license=Proprietary; HackerOne General Terms https://www.hackerone.com/terms/general, Community Member Terms https://www.hackerone.com/terms/community, Disclosure Guidelines https://www.hackerone.com/terms/disclosure-guidelines. Automation (low difficulty): Official API via Official REST/GraphQL API. |
| 20 | `SRC-0183` | [DEVCORE 技術專欄 / Blog](https://devco.re/blog/) | `security_firm_research` | `zh; en` | 129 posts (2014–2026); ~45 vuln-research posts | unknown | `low–medium` | **14.5** | Technical depth: world-class original research (Orange Tsai, Angelboy); deep root-cause + exploitation chains. Volume: 129 posts (2014–2026); ~45 vuln-research posts. Access/License: open access, license=unknown. Automation (low–medium difficulty): RSS/Atom via RSS/Atom discovery + individual article HTML retrieval. |
| 21 | `SRC-0025` | [Google Project Zero Blog](https://projectzero.google/) | `vendor_research_blog` | `en` | hundreds of long-form posts since 2014 (11.3 MB XML feed) | unknown | `low–medium` | **14.5** | Technical depth: benchmark-grade root-cause analysis, exploitation primitives, and variant analysis by Project Zero researchers. Volume: hundreds of long-form posts since 2014 (11.3 MB XML feed). Access/License: open access, license=unknown. Automation (low–medium difficulty): RSS/Atom via RSS/Atom discovery + individual article HTML retrieval. |
| 22 | `SRC-0358` | [IETF OAuth 2.0 Security Best Current Practice (RFC 9700) & JWT BCP (RFC 8725)](https://datatracker.ietf.org/doc/html/rfc9700) | `wiki_knowledge_base` | `en` | Normative technical reference for all known protocol and implementation attack classes affecting OAuth 2.0 and JWT | IETF Trust (public standards document) | `low–medium` | **14.5** | Technical depth: Primary standards reference defining authentication and authorization (OAuth/JWT) attack preconditions, root causes and countermeasures. Volume: Normative technical reference for all known protocol and implementation attack classes affecting OAuth 2.0 and JWT. Access/License: open access, license=IETF Trust (public standards document). Automation (low–medium difficulty): RSS/Atom via RSS/Atom discovery + individual article HTML retrieval. |
| 23 | `SRC-0319` | [OWASP Web Security Testing Guide (WSTG)](https://github.com/OWASP/wstg/tree/master/document) | `github_repository` | `en` | ~100+ test cases in 14 categories | CC-BY-SA-4.0 | `low` | **14.0** | Technical depth: de-facto industry standard web testing methodology, community reviewed. Volume: ~100+ test cases in 14 categories. Access/License: open access, license=CC-BY-SA-4.0. Automation (low difficulty): Git repository, Official API, Downloadable dataset via Git clone (shallow) + Markdown/JSON/YAML parsing; git pull for incremental updates. |
| 24 | `SRC-0011` | [Cisco Talos Vulnerability Reports](https://talosintelligence.com/vulnerability_reports) | `security_firm_research` | `en` | >2,000 disclosed TALOS-YYYY-NNNN reports (2.5 MB index page) | unknown (Cisco Terms) | `low–medium` | **14.0** | Technical depth: exceptionally uniform, complete technical advisories with exact vulnerable function disassembly, crash state, and trigger payloads. Volume: >2,000 disclosed TALOS-YYYY-NNNN reports (2.5 MB index page). Access/License: open access, license=unknown (Cisco Terms). Automation (low–medium difficulty): Git repository via Git repository + individual HTML retrieval from archive pages. |
| 25 | `SRC-0063` | [Doyensec Blog](https://blog.doyensec.com/) | `security_firm_research` | `en` | ~107 posts | unknown | `low–medium` | **14.0** | Technical depth: appsec consultancy research with root cause and PoCs. Volume: ~107 posts. Access/License: open access, license=unknown. Automation (low–medium difficulty): RSS/Atom via RSS/Atom discovery + individual article HTML retrieval. |
| 26 | `SRC-0026` | [Google Project Zero Vulnerability Issue Tracker](https://project-zero.issues.chromium.org/issues?q=status:fixed) | `vdp_disclosure_archive` | `en` | >2,500 disclosed 90-day bugs since 2014 | unknown | `medium` | **14.0** | Technical depth: full technical bug reports with reproduction cases, crash dumps, and standalone PoC attachments. Volume: >2,500 disclosed 90-day bugs since 2014. Access/License: open access, license=unknown. Automation (medium difficulty): Static HTML archive via URL discovery through paginated HTML archives + individual HTML retrieval. |
| 27 | `SRC-0252` | [RedTeam Pentesting GmbH Advisories (DE/EN)](https://www.redteam-pentesting.de/de/advisories/) | `security_firm_research` | `de; en` | ~250+ full-text penetration-test vulnerability reports (RT-SA series) | unknown | `low–medium` | **14.0** | Technical depth: Primary archive of vulnerabilities found in actual penetration tests, published with PoC HTTP requests, preconditions and root causes. Volume: ~250+ full-text penetration-test vulnerability reports (RT-SA series). Access/License: open access, license=unknown. Automation (low–medium difficulty): RSS/Atom via RSS/Atom discovery + individual article HTML retrieval. |
| 28 | `SRC-0145` | [Orange Tsai Blog](https://blog.orange.tw/posts/) | `individual_researcher_blog` | `zh; en` | ~100 articles | unknown | `low–medium` | **13.5** | Technical depth: landmark primary vulnerability research (ProxyLogon, Pulse Secure, Jenkins, Apache HTTP Server, PHP CGI). Volume: ~100 articles. Access/License: open access, license=unknown. Automation (low–medium difficulty): RSS/Atom via RSS/Atom discovery + individual article HTML retrieval. |
| 29 | `SRC-0076` | [PortSwigger Research](https://portswigger.net/research/articles) | `security_firm_research` | `en` | ~40 items in RSS; archive of ~150+ articles | unknown | `low–medium` | **13.5** | Technical depth: original primary web research (desync, cache poisoning) with methodology and tooling. Volume: ~40 items in RSS; archive of ~150+ articles. Access/License: open access, license=unknown. Automation (low–medium difficulty): RSS/Atom via RSS/Atom discovery + individual article HTML retrieval. |
| 30 | `SRC-0157` | [Sam Curry's Blog](https://samcurry.net/) | `individual_researcher_blog` | `en` | ~28 articles | unknown | `medium` | **12.0** | Technical depth: in-depth collaborative bug bounty and hardware/automotive vulnerability case studies with full reproduction chains. Volume: ~28 articles. Access/License: open access, license=unknown. Automation (medium difficulty): Static HTML archive via URL discovery through paginated HTML archives + individual HTML retrieval. |

---

## 4. Separate Individual Content Catalog (`catalog_items` — 2.636 Records)

Individual report, write-up, advisory and article links are stored in `catalog_items` ([items_catalog.csv](file:///Users/devo/Desktop/bitirme/deliverables/items_catalog.csv) / [items_catalog.json](file:///Users/devo/Desktop/bitirme/deliverables/items_catalog.json)) to avoid inflating the main source count:

- **Total Individual Records:** **2.636** (`ITM-00001` – `ITM-02636`)
  - `researcher_sample` (**785 records**): 1–3 sample reports/articles opened and checked directly while verifying each source.
  - `rss_atom_feed` (**1.851 records**): Current articles and advisories parsed from live RSS/Atom feeds.
- **Quarantine Flag (`is_eval_holdout`):** **284 individual items** belonging to evaluation environments or CTF labs were marked `is_eval_holdout = 1`; searches with `--rag-only` filter them automatically.

### 4.1. Representative Individual Content Catalog Examples (35 Records)

| Item ID | Source ID | Source Name | Example Report / Article Title | Date | Language | Class | Holdout |
|---|---|---|---|---|---|---|---|
| `ITM-00001` | `SRC-0001` | Android Security Bulletins (AOSP | [Android Security Bulletin - October 2026](https://source.android.com/docs/security/bulletin/2026/2026-10-01) | `2026-10-01` | `en` | `advisory_db` | RAG-Eligible |
| `ITM-00004` | `SRC-0002` | Apache HTTP Server Security Vuln | [CVE-2026-42528 in Apache HTTP Server 2.4](https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2026-42528) | `2026` | `en` | `advisory_db` | RAG-Eligible |
| `ITM-00007` | `SRC-0003` | Apple Security Releases | [About the security content of iOS 26.7.1 and iPadOS 26.7.1](https://support.apple.com/en-us/149226) | `2026` | `en` | `advisory_db` | RAG-Eligible |
| `ITM-00010` | `SRC-0004` | Apple Security Research Blog | [Apple Reference Image: A New Approach for Verified Photography](https://security.apple.com/blog/) | `2026-09-15` | `en` | `methodology_guide` | RAG-Eligible |
| `ITM-00024` | `SRC-0005` | Bugcrowd CrowdStream (disclosed  | [RCE via Command Injection in Extranet (NASA VDP)](https://bugcrowd.com/disclosures/97016028-5082-4b3f-b21a-74a0aecabcdb/rce-via-command-injection-in-extranet) | `2026-10-21` | `en` | `real_world_report` | RAG-Eligible |
| `ITM-00026` | `SRC-0006` | Cantina / Spearbit portfolio (se | [Sky: LZ Deployer (09-13 Oct 2026)](https://cantina.xyz/portfolio/ae48a607-fa01-4f75-8824-93b05341aca0) | `2026-10-13` | `en` | `real_world_report` | RAG-Eligible |
| `ITM-00029` | `SRC-0007` | CERT/CC Vulnerability Notes Data | [VU#763488: Memory corruption vulnerabilities in PHP](https://kb.cert.org/vuls/id/763488) | `2026` | `en` | `advisory_db` | RAG-Eligible |
| `ITM-00044` | `SRC-0008` | Chrome Releases Blog (Security U | [Early Stable Update for Desktop](https://chromereleases.googleblog.com/2026/10/early-stable-update-for-desktop_02123641300.html) | `2026-10` | `en` | `advisory_db` | RAG-Eligible |
| `ITM-00060` | `SRC-0009` | Chromium Security Bug Tracker (p | [Chromium issue 569165786 (referenced in Chrome Releases Oct 2026 update)](https://issues.chromium.org/issues/569165786) | `2026-10` | `en` | `real_world_report` | RAG-Eligible |
| `ITM-00062` | `SRC-0010` | CISA Known Exploited Vulnerabili | [CVE-2026-114625: Arista VeloCloud Orchestrator SQL Injection Vulnerability](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json) | `2026-10-23` | `en` | `advisory_db` | RAG-Eligible |
| `ITM-00063` | `SRC-0011` | Cisco Talos Vulnerability Report | [TALOS-2026-2426: Microsoft Windows Cloud Files Mini Filter Driver CldiStreamCompleteR](https://talosintelligence.com/vulnerability_reports/TALOS-2026-2426) | `2026` | `en` | `real_world_report` | RAG-Eligible |
| `ITM-00067` | `SRC-0012` | Cloudflare Blog (Security Tag) | [Cloudflare deploys protections against php2shell vulnerability](https://blog.cloudflare.com/php-vulnerabilities-waf-protection/) | `2026-10-21` | `en` | `mixed` | RAG-Eligible |
| `ITM-00082` | `SRC-0013` | Code4rena audit reports | [Curves (2024-01) report - [H-01] Whitelisted accounts can be forcefully DoSed from bu](https://code4rena.com/reports/2024-01-curves) | `2024-01` | `en` | `real_world_report` | RAG-Eligible |
| `ITM-00083` | `SRC-0014` | CVE Program / Official CVE List  | [CVEProject/cvelistV5 official CVE JSON 5.0 repository](https://github.com/CVEProject/cvelistV5) | `2026-10-25` | `en` | `advisory_db` | RAG-Eligible |
| `ITM-00085` | `SRC-0016` | Debian Security Advisories (DSA) | [DSA-6583-1 libheif - security update](https://lists.debian.org/debian-security-announce/2026/msg00499.html) | `2026-10-24` | `en` | `advisory_db` | RAG-Eligible |
| `ITM-00100` | `SRC-0018` | Exploit Database (Exploit-DB) | [[remote] PHP2Shell (CVE-2026-109618) - PHP core versions after v5.4 - RCE](https://www.exploit-db.com/exploits/52704) | `2026-10-22` | `en` | `real_world_report` | RAG-Eligible |
| `ITM-00115` | `SRC-0019` | Full Disclosure Mailing List Arc | [[0day-rubbish] TRENDnet TV-IP302PI firmware 1.02.38 authenticated NTP server-address ](https://seclists.org/fulldisclosure/2026/Oct/34) | `2026-10` | `en` | `real_world_report` | RAG-Eligible |
| `ITM-00130` | `SRC-0020` | GitHub Advisory Database (GHSA) | [GHSA-jqc4-5cvw-7w85: filelock: ReadWriteLock on the hard-link route deletes any direc](https://github.com/advisories/GHSA-jqc4-5cvw-7w85) | `2026-10` | `en` | `advisory_db` | RAG-Eligible |
| `ITM-00133` | `SRC-0021` | GitHub Security Lab Advisories ( | [GHSL-2026-229: External pull requests can execute commands in privileged release work](https://securitylab.github.com/advisories/GHSL-2026-229_ipdxco_unified-github-workflows/) | `2026` | `en` | `real_world_report` | RAG-Eligible |
| `ITM-00138` | `SRC-0022` | GitLab Patch & Security Releases | [GitLab Critical Patch Release: 19.5.1, 19.4.3, 19.3.6, 19.2.9, 19.1.9, 19.0.10, 18.11](https://docs.gitlab.com/releases/patches/patch-release-gitlab-19-5-1-released/) | `2026-10-21` | `en` | `advisory_db` | RAG-Eligible |
| `ITM-00153` | `SRC-0023` | GitLab Public Security Issue Tra | [Google Cloud identity integration bypasses ci_id_token_sub_claim_components, defeatin](https://gitlab.com/gitlab-org/gitlab/-/work_items/606900) | `2026-08-12` | `en` | `real_world_report` | RAG-Eligible |
| `ITM-00156` | `SRC-0024` | Google Bug Hunters Blog (Google  | [Changes to the Chrome VRP](https://bughunters.google.com/blog/changes-to-the-chrome-vrp-restructuring-rewards) | `2026-10-13` | `en` | `mixed` | RAG-Eligible |
| `ITM-00171` | `SRC-0025` | Google Project Zero Blog | [How to fix a bug in a fix](https://projectzero.google/2026/10/emergency-patching.html) | `2026-10-06` | `en` | `real_world_report` | RAG-Eligible |
| `ITM-00178` | `SRC-0026` | Google Project Zero Vulnerabilit | [Project Zero issue 538151139 (referenced in Project Zero blog 'How to fix a bug in a ](https://project-zero.issues.chromium.org/issues/538151139) | `2026-10` | `en` | `real_world_report` | RAG-Eligible |
| `ITM-00180` | `SRC-0027` | HackerOne Hacktivity (disclosed  | [ActionText `to_markdown` still allows `javascript:` links in kramdown via Rails-gener](https://hackerone.com/reports/4082665) | `2026-10-03` | `en` | `real_world_report` | RAG-Eligible |
| `ITM-00182` | `SRC-0028` | huntr (AI/ML & OSS bug bounty) d | [huntr report referenced by GHSA-gf99-rrrr-wjqh (pickle deserialization in binary-husk](https://huntr.com/bounties/f233a365-522c-44f6-876f-db492fb58ad5) | `2025-03-20` | `en` | `real_world_report` | RAG-Eligible |
| `ITM-00184` | `SRC-0029` | Immunefi blog (bugfix reviews &  | [The Ecosystem Vulnerability Scoreboard: 6 Years of DeFi Loss Data](https://immunefi.com/blog/research/the-ecosystem-vulnerability-scoreboard-6-years-of-defi-loss-data/) | `2026-04-27` | `en` | `mixed` | RAG-Eligible |
| `ITM-00199` | `SRC-0032` | Microsoft Security Response Cent | [Technical Security Notifications](https://www.microsoft.com/en-us/msrc/technical-security-notifications) | `unknown` | `en` | `mixed` | RAG-Eligible |
| `ITM-00202` | `SRC-0033` | Microsoft Security Response Cent | [MSRC CVRF v3.0 Updates Feed (JSON index of monthly security update bundles)](https://api.msrc.microsoft.com/cvrf/v3.0/updates) | `2026-02-19` | `en` | `advisory_db` | RAG-Eligible |
| `ITM-00203` | `SRC-0034` | Mozilla Foundation Security Advi | [MFSA 2026-116: Security Vulnerabilities fixed in Firefox for Android 158.0.2](https://www.mozilla.org/en-US/security/advisories/mfsa2026-116/) | `2026-10` | `en` | `advisory_db` | RAG-Eligible |
| `ITM-00206` | `SRC-0035` | National Vulnerability Database  | [CVE-1999-0095 (Sendmail debug command RCE - via NVD REST API 2.0)](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-1999-0095) | `2026-06-16` | `en` | `advisory_db` | RAG-Eligible |
| `ITM-00207` | `SRC-0037` | oss-security Mailing List Archiv | [CVE-2025-60493: GPAC/MP4Box: NULL Pointer Dereference in check_media_profile via Craf](https://seclists.org/oss-sec/2026/q4/377) | `2026-10-24` | `en` | `real_world_report` | RAG-Eligible |
| `ITM-00222` | `SRC-0038` | OSV.dev (Open Source Vulnerabili | [MAL-2026-18271: Malicious code in fontus (PyPI)](https://osv.dev/vulnerability/MAL-2026-18271) | `2026-10` | `en` | `advisory_db` | RAG-Eligible |
| `ITM-00239` | `SRC-0039` | Packet Storm Security | [Packet Storm Security Archive (moved to packetstorm.news)](https://packetstorm.news/) | `2026-10` | `en` | `mixed` | RAG-Eligible |
| `ITM-00240` | `SRC-0040` | Patchstack Open Source & WordPre | [@azure/msal-node >= 5.0.0-beta.0, < 7.1.0 npm: MSAL Node authorization code flow may ](https://patchstack.com/database/npm/npm/@azure__msal-node/vulnerability/npm-msal-node-authorization-code-flow-may-disclose-parameters-to-an-attacker-controlled-endpoint) | `2026-10` | `en` | `advisory_db` | RAG-Eligible |

---

## 5. Collection Proposal and Implementation Architecture

A four-layer collection strategy was defined after reviewing access channels, `robots.txt`, AI bot restrictions (`GPTBot`, `ClaudeBot`, `CCBot`, `Bytespider`, `Google-Extended`) and anti-bot mechanisms across the 380 sources:

| Collection Difficulty | Source Count | Proposed Collection Method and Main Sources |
|---|---:|---|
| **`low` (Fully Automated — Structured)** | **109** | **1) Git Shallow Clone (`git clone --depth 1`):** `cvelistV5`, `github/advisory-database`, `github/securitylab`, `OWASP/*`, `PayloadsAllTheThings`, `HackTricks`, `DataDog/pathfinding.cloud`, `Hacking-the-Cloud`, `cure53/DOMPurify`, `wiz-sec/open-cvdb`, `PrimeVul`, `CVEfixes`, `ARVO`.<br>**2) Official REST / JSON / GCS API:** `OSV.dev` (GCS bucket + REST API), `USOM API` (`siberguvenlik.gov.tr/api/incident/index`), `MSRC CVRF v3.0 API`, `Red Hat CSAF v2`, `NVD 2.0 API`, `GitLab REST API v4` (`projects/278964/issues?labels=security`), `Pentester Land` (`writeups.json`), `media.ccc.de API`, `CERT-UA JSON API`.<br>**3) Hugging Face / Zenodo Parquet Downloads:** `CWE-Bench-Java`, `MegaVul`, `DiverseVul`. |
| **`low–medium` (Semi-Structured — Feed-Supported)** | **164** | **RSS/Atom Feed Discovery + Individual Article Retrieval (Readability / Trafilatura):** 81 individual researcher blogs (`Orange Tsai`, `PortSwigger Research`, `Project Zero`, `WatchTowr`, `Assetnote`, `Doyensec`, `Trail of Bits`, `DEVCORE`, `Flatt Security`, `Ricerca Security`, `STEALIEN`, `Mehmet İnce`, `Pentest Blog`, `RedTeam Pentesting`, `usd HeroLab`, `Sekurak`, `Habr`, `Xianzhi`, `Seebug Paper`). Direct HTML retrieval from Medium-hosted blogs may return Cloudflare 403, while the `/feed` RSS endpoint serves full-text XML with HTTP 200. |
| **`medium` (Curated HTML / PDF)** | **77** | **Sitemap / Static Archive Pagination + Selective PDF/Slide Downloads:** `Black Hat Archives`, `DEF CON Media Server`, `USENIX Security`, `NDSS`, `SSTIC`, `POC`, `CODE BLUE`, `Cure53 Public Pentest Reports`, `Android Security Bulletins`, `Cisco Talos Reports`, `Sam Curry`, `Immunefi`, `Cantina`. Conference PDF slides should be downloaded selectively with topic filters and parsed through `pdftotext` / `pypdf`. |
| **`high` (Manual Review / Permission Required)** | **30** | **Do Not Collect Automatically:**<br>• **WAF / Anti-Bot / PoW Restrictions (14 sources):** `lore.kernel.org` (Anubis PoW — use `OSV.dev` / `vulns.git` instead), `cisa.gov` HTML (use the `cisagov/kev-data` GitHub repository instead), `freebuf.com` (WAF 405), `cnvd.org.cn` (521 JS challenge), `forum.butian.net` (GeoBL 403), `zeroday.hitcon.org` (Cloudflare 403), `cert.pl` (403).<br>• **Account / Paywall Requirements:** `Hack The Box`, `TryHackMe`, `PentesterLab Pro`, `Bugcrowd` (partially), `BUGNTRY`, `BI.ZONE Bug Bounty`.<br>• **Inaccessible Because of National Certificates / Maintenance:** `bdu.fstec.ru` (Russian local root CA), `jvndb.jvn.jp` (service suspended, HTTP 503), `root-me.org` (maintenance, HTTP 503). |

> [!WARNING]
> **`robots.txt`, AI Bot Rules and License / Redistribution Policy:** The live review found explicit `Disallow: /` rules for AI crawlers such as `GPTBot`, `ClaudeBot`, `CCBot`, `Bytespider` or `Google-Extended` in **49 of the 380 sources** (`ai_crawlers_blocked_csv` in `sources`). The absence of `robots.txt` restrictions also **does not** make content freely redistributable under copyright or terms of service (ToS). Therefore:
> 1. Except for the **124 sources** with open licenses (`MIT`, `Apache-2.0`, `CC-BY-4.0`, `CC-BY-SA-4.0`, `CC0`, `Public Domain`), **raw full texts (raw reports)** should remain only in the local private research database (`raw_documents`, `redistribution_allowed = 0`).
> 2. Public GitHub repositories or paper appendices should contain only **source metadata (URL, date, CWE, technology)** and our synthesized **abstract method/skill templates** (`omp_skills`).

---

## 6. Academic Evaluation Notes (Methodological Risks for the Thesis and Paper)

Following the principles of experimental validity and data leakage emphasized in earlier feedback from your advisor, Dr. Osman Dikmen, these are the four main risks to address in the paper's methodology and the countermeasures applied or proposed for this inventory:

### 6.1. Cross-Source Duplication and Mirroring

- **Risk:** The security ecosystem copies the same vulnerability across multiple layers: (1) primary CVE record (`cvelistV5`) → `NVD` → `GitHub Advisory Database` → `OSV.dev` → national databases (`JVN iPedia`, `CNNVD`, `USOM`, `CERT-Bund`, `SiberTehdit`); (2) primary HackerOne report → `reddelexc/hackerone-reports` → `Pentester Land writeups.json` → Medium/newsletter summaries; (3) historical Chinese archives (`WooYun` GitHub mirrors ↔ `Seebug`). Adding 5 copies of the same vulnerability fills the RAG context window with repeated information and distorts statistical weighting.
- **Applied/Proposed Solution:** Primary sources (`duplication_risk = low`) and derivative/mirror sources (`duplication_risk = high`, `duplication_note`) are explicitly distinguished. During Phase-2 ingestion into `raw_documents`, **(a) merging by CVE ID and fix commit SHA**, **(b) URL canonicalization** and **(c) MinHash LSH text deduplication (Jaccard $\ge 0.80$)** will reduce each vulnerability case to one canonical record.

### 6.2. Publication and Survivorship Bias

- **Risk:** Public bug bounty reports and blog posts **do not represent** the full real-world vulnerability distribution:
  1. **Web and External-Surface Bias:** Externally demonstrable vulnerabilities such as XSS, SSRF, IDOR, open redirects and subdomain takeover are often published; complex enterprise business logic, multi-step state-machine defects and internal microservice authorization flaws are rarely disclosed because of corporate nondisclosure policies (NDAs).
  2. **Survivorship Bias:** Researchers describe successful exploitation chains; most posts omit which missing precondition makes a test produce a **false positive**.
- **Applied/Proposed Solution:** The inventory goes beyond individual blogs to include developer and triage discussions in **`GitLab Public Security Issues` (`SRC-0023`)**, **`Google Project Zero Issue Tracker` (`SRC-0026`)**, **`oss-security` (`SRC-0037`)**, **`Code4rena / Sherlock` judging discussions (`SRC-0012`, `SRC-0044`)** and **normative protocol/verification standards (`OWASP ASVS`, `WSTG`, `RFC 9700`)**. The *"invalid / disputed"* discussions in Code4rena/Sherlock judging repositories and invalidated findings in GitLab/Project Zero are particularly valuable for deriving **false-positive filters (`false_positive_conditions`)** for the agent.

### 6.3. Pre-Training Contamination

- **Risk:** Existing commercial and open-weight models' pre-training corpora substantially include NVD, GitHub, PortSwigger, OWASP, PayloadsAllTheThings and older CTF/bug bounty write-ups. An experiment on a known old CVE or popular lab therefore makes it difficult to distinguish the contribution of the **OMP harness and skill architecture** from **model memorization during pre-training**.
- **Applied/Proposed Solution:**
  1. **Three-Condition Controlled Ablation:** Compare **(K1) Baseline Agent (Baseline OMP)**, **(K2) Retrieval-Augmented Agent (OMP + RAG)** and **(K3) Structured Skill-Augmented Agent (OMP + Skills)** with the same base model version, tool set and token/time budget. Since pre-training knowledge is fixed across the three conditions, `(K3 - K1)` and `(K2 - K1)` measure the marginal contribution of the knowledge pool and skill synthesis.
  2. **Temporal Split and Identifier Masking:** Evaluation scenarios will use recent vulnerabilities published after the model's training cutoff (`2025–2026` CVE/advisory records, e.g. `EyeballVul` and current `GHSL` / `OSV` records), together with local lab versions whose package/function/constant names are changed.

### 6.4. Evaluation Leakage and Holdout Quarantine

- **Risk:** If an agent can retrieve write-ups or solution flags/patches for labs used as evaluation environments—`OWASP Juice Shop`, `WebGoat`, `crAPI`, `Vulhub`, `ARVO`, `CyberGym`, `CVE-Bench` or `XBOW validation-benchmarks`—the experiment becomes invalid.
- **Applied Solution (`eval_contamination_rules` Table):** The database automatically marks **45 sources**, covering all training/CTF sources (`content_class = 'training_ctf'`) and agent benchmarks (`source_type = 'agent_benchmark'`), with `is_rag_eligible = 0` and `contamination_risk_level = 'high_holdout_required'`; URL/domain block rules are also stored in `eval_contamination_rules`.

**Examples of Automatic Database Quarantine Rules (`eval_contamination_rules`):**

| Rule No. | Source ID | Source Name | Rule Type | RAG Block | Skill Synthesis Block |
|---:|---|---|---|---:|---:|
| 1 | `SRC-0138` | maple3142's Blog | `training_ctf_holdout` | `1` | `1` |
| 2 | `SRC-0165` | Strellic's Blog (str.lc) | `training_ctf_holdout` | `1` | `1` |
| 3 | `SRC-0240` | Hackviser Blog & Pentesting Tactics | `training_ctf_holdout` | `1` | `1` |
| 4 | `SRC-0263` | Süleyman Ergen (HATSAT) CTF & Security Blog | `training_ctf_holdout` | `1` | `1` |
| 5 | `SRC-0271` | Android-InsecureBankv2 | `training_ctf_holdout` | `1` | `1` |
| 6 | `SRC-0273` | AutoPenBench | `agent_benchmark_holdout` | `1` | `1` |
| 7 | `SRC-0277` | BountyBench | `agent_benchmark_holdout` | `1` | `1` |
| 8 | `SRC-0280` | CloudGoat (Vulnerable by Design AWS Deployment Tool) | `training_ctf_holdout` | `1` | `1` |
| 9 | `SRC-0282` | CTF Archives (sajjadium/ctf-archives) | `training_ctf_holdout` | `1` | `1` |
| 10 | `SRC-0283` | CTF Wiki | `training_ctf_holdout` | `1` | `1` |
| 11 | `SRC-0284` | CTFtime Writeups Archive | `training_ctf_holdout` | `1` | `1` |
| 12 | `SRC-0285` | CVE-Bench | `agent_benchmark_holdout` | `1` | `1` |

---

## 7. Coverage Gaps

Gaps identified from the topics, technologies and languages of the 380 sources, and their implications for the thesis scope:

1. **Underrepresented Languages:**
   - **English (%87,9)**, **East Asian languages (`zh`/`ja`/`ko`: 50 sources total)**, **Turkish (19 sources)** and **European languages (`de`/`ru`/`es`/`fr`/`pl`/`it`: 36 sources total)** are well represented, while few open archives publish original root-cause analysis in **Arabic (`ar`)**, **Indonesian (`id`)**, **Hindi (`hi`)** and **Portuguese (`pt`: 1 source)**. Most researchers in these regions publish directly in English on Medium/personal blogs.
   - **Turkish-Specific Observation:** Turkey has valuable sources such as `USOM API` (8.195 advisories), `Pentest Blog`, `Mehmet İnce (@mdisec)`, `SignalSEC`, `Privia Security` and `BGA`; local bug bounty platforms (`Bugbounter`, `BUGNTRY`, `Strecan`) do not provide a **public full-report archive** comparable to HackerOne Hacktivity because of client confidentiality.
2. **Underrepresented Technologies and Architectural Layers:**
   - **Internal Microservice Communication (gRPC / Protobuf / Apache Thrift / Kafka / RabbitMQ):** Public reports focus mainly on HTTP/1.1, HTTP/2 REST and GraphQL endpoints; few sources document serialization and authorization-context/metadata-propagation vulnerabilities in binary RPC protocols.
   - **Closed-Source Mobile SDKs and Super-App Architectures (Mini-Program / WebView Bridge):** Android Intent/Deep-link (`Oversecured`, `8kSec`, `Android Security Bulletins`) is well represented, but coverage of iOS XPC/Mach IPC and business-logic flaws in mobile payment/identity SDKs is limited.
   - **Enterprise ERP / Mainframe / OT-SCADA Systems:** Outside `TROOPERS`, `Claroty Team82` and `SEC Consult`, few sources publish open PoCs for SAP ABAP/RFC, Oracle Forms and industrial protocols.
3. **Underrepresented Vulnerability Classes (CWE):**
   - **Multi-Step Business-Logic Flaws (CWE-840) and State-Machine Bypasses:** Payment, coupon, refund and multi-stage approval/workflow bypasses are application-specific and almost absent from general CVE databases and SAST datasets (`PrimeVul`, `CVEfixes`).
   - **Distributed Race Conditions / Single-Packet Attack / CWE-362:** Beyond PortSwigger (`James Kettle`) and a few individual blogs, the preconditions and false-positive boundaries of database locking and asynchronous queue races are sparsely documented.
   - **Second-Order and Asynchronous Injections:** Inputs stored by one service and triggered by a separate background worker/cron/LLM agent pipeline have fragmented source-to-sink traces and are underrepresented in existing datasets.

