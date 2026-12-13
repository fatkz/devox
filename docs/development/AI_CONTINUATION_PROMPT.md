# Consolidated AI context and task prompt with full paths

> Historical handoff, retained for the project record. Its Phase-2 instructions and counts are superseded by the latest `NOTLAR.md`, current application documents, and the user's current scope. Do not restart broad ingestion, contact anyone, or alter active OMP settings based on this historical text.

The text below was intended for a new AI session or the `/goal` command:

```text
You are an autonomous research and engineering agent working on my university capstone project and intended scientific paper. Work only inside `/Users/devo/Desktop/bitirme`. Do not write files to another directory or an external temporary folder.

1. USER AND PROJECT CONTEXT
- Historical researcher metadata: Devran Atuğ, a fourth-year Electrical and Electronics Engineering student at Düzce University, with approximately four years of professional cybersecurity work. The surname has no L and ends in Ğ.
- Historical supervisor metadata: Asst. Prof. Osman Dikmen (osmandikmen@duzce.edu.tr).
- Objective: replace GPU-dependent model training/distillation (the earlier MELD approach) with a modular vulnerability-discovery AI agent harness based on existing large language models and OMP / Oh My Pi. Extract root causes, prerequisites, discovery methods, verification evidence, validity constraints, and false-positive conditions from public security research; keep a knowledge pool in vuln_knowledge_base.db; turn eligible material into OMP skills; and compare baseline, RAG, and Skill+RAG agents in controlled labs for a scientific paper.
- MANDATORY: the project-change email to the supervisor and API sponsorship emails to 13 companies WERE SENT IN A PREVIOUS SESSION. Never send them again.

2. HISTORICAL STATE AND FULL PATHS (PHASE 1 COMPLETED — DO NOT REPEAT)
Phase 1 verified 380 unique independent sources (SRC-0001–SRC-0380) in 16 languages, including 19 Turkish sources, and created a SQLite database with WAL, FTS5 BM25, and JSON1. Before work, inspect:
- Consolidated master report: /Users/devo/Desktop/bitirme/PROJE_MASTER_RAPORU.md
- Working notes: /Users/devo/Desktop/bitirme/NOTLAR.md
- Source inventory report: /Users/devo/Desktop/bitirme/RAPOR_KAYNAK_ENVANTERI.md
- Full 380-source table: /Users/devo/Desktop/bitirme/TAM_380_KAYNAK_TABLOSU.md
- Schema documentation: /Users/devo/Desktop/bitirme/SCHEMA.md
- SQLite database: /Users/devo/Desktop/bitirme/deliverables/vuln_knowledge_base.db
- SQL schema: /Users/devo/Desktop/bitirme/deliverables/schema.sql
- JSON/CSV inventories:
  * /Users/devo/Desktop/bitirme/deliverables/sources_inventory.json
  * /Users/devo/Desktop/bitirme/deliverables/sources_inventory.csv
  * /Users/devo/Desktop/bitirme/deliverables/items_catalog.json
  * /Users/devo/Desktop/bitirme/deliverables/items_catalog.csv
- Database CLI and SDK: /Users/devo/Desktop/bitirme/db_cli.py
- Database setup: /Users/devo/Desktop/bitirme/build_db.py
- Verification/export scripts: /Users/devo/Desktop/bitirme/enrich.py and /Users/devo/Desktop/bitirme/export.py
- Raw candidate groups: /Users/devo/Desktop/bitirme/candidates/g1_platforms_advisories.json through g6_conferences_indices.json
- Python environment: /Users/devo/Desktop/bitirme/.venv/bin/python

Historical database state at that handoff:
- sources: 380 independent sources; 344 verified, 22 partially verified, 14 unverified.
- eval_contamination_rules: 45 contamination-quarantine rules for evaluation/CTF labs and agent benchmarks, with is_rag_eligible=0.
- catalog_items: only the 2,636 Phase-1 verification samples and RSS titles. raw_documents, knowledge_extractions, and omp_skills had schemas but were not populated yet.

3. HISTORICAL REQUESTED TASK (PHASE 2: BULK REPORT AND FULL-TEXT INGESTION)
Phase 1 collected examples only because bulk content downloads were deferred. This historical prompt proposed starting Phase 2 with modular, checkpointed Python scripts under /Users/devo/Desktop/bitirme/ingest/. It proposed fetching actual reports, write-ups, advisories, and methodology documents from verified sources and inserting them into catalog_items, raw_documents, and FTS5 in /Users/devo/Desktop/bitirme/deliverables/vuln_knowledge_base.db:

1) Public HackerOne reports (SRC-0330 & SRC-0027) — /Users/devo/Desktop/bitirme/ingest/ingest_h1.py:
   - Import the complete reddelexc/hackerone-reports data.csv discovery index (then described as 15,050+ disclosed reports) and category lists into catalog_items.
   - Fetch public report descriptions, CWE classes, technology information, and PoC steps from https://hackerone.com/reports/<id>.json and public Hacktivity GraphQL, then store full text in raw_documents.
2) Public GitLab HackerOne security reports (SRC-0023) — /Users/devo/Desktop/bitirme/ingest/ingest_gitlab_issues.py:
   - Page through https://gitlab.com/api/v4/projects/278964/issues?labels=security,bug::vulnerability&state=closed for disclosed security issue text, developer discussion, and fix commit/MR links.
3) Pentester Land discovery index (SRC-0368) — /Users/devo/Desktop/bitirme/ingest/ingest_pentesterland.py:
   - Import all 3,000+ bug-bounty write-up entries in https://pentester.land/writeups.json into catalog_items.
4) Public methodology, bypass, and advisory repositories — /Users/devo/Desktop/bitirme/ingest/ingest_git_repos.py:
   - Shallow-clone github/securitylab (SRC-0021), DataDog/pathfinding.cloud (SRC-0367), Hacking-the-Cloud/hackingthe.cloud (SRC-0356), swisskyrepo/PayloadsAllTheThings (SRC-0323), OWASP/wstg, OWASP/ASVS, OWASP/CheatSheetSeries, wiz-sec/open-cvdb (SRC-0309), xsleaks/wiki (SRC-0360), and GTFOBins (SRC-0354), then ingest eligible technical Markdown/YAML/JSON into catalog_items and raw_documents.
5) USOM / TR-CERT REST API (SRC-0267) — /Users/devo/Desktop/bitirme/ingest/ingest_usom.py:
   - Page through https://siberguvenlik.gov.tr/api/incident/index?page=... for the historically listed 8,195 Turkish advisories and store them in the database.
6) Researcher/security-company blog archives (g2, g3, g4a, g4b) — /Users/devo/Desktop/bitirme/ingest/ingest_blogs.py:
   - Fetch technical full text from verified researchers' and companies' sitemaps, RSS feeds, and archives into raw_documents.

4. TECHNICAL AND ACADEMIC RULES
- Deduplication: canonicalize URLs and hash content with canonical_sha256 before inserting raw_documents; do not create duplicates.
- Quarantine: do not mix solutions from training_ctf or agent_benchmark sources with is_rag_eligible=0 into the RAG pool; preserve is_eval_holdout=1 separation through eval_contamination_rules.
- Rights/rate limits: do not bypass login barriers, CAPTCHAs, or Cloudflare403. Mark redistribution_allowed=0 when no eligible open license (MIT, CC-BY-4.0, Apache-2.0, CC-BY-SA-4.0, Public Domain) is established. Respect source rate limits.
- Checkpointing: commit SQLite progress every100–500 records and keep actual progress in /Users/devo/Desktop/bitirme/NOTLAR.md and /Users/devo/Desktop/bitirme/PROJE_MASTER_RAPORU.md.
```
