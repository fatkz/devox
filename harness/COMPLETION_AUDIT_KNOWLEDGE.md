# Completion audit: knowledge, methods and experiment profiles

> Historical recovery-phase audit. Observations below describe that checkpoint, including staging availability and OMP isolation. For the later HTTP/content fixes, 769-test result, unknown current producer progress and explicitly authorized agent-model-only settings change, use the [current audit](COMPLETION_AUDIT.md) and [post-fix release](../.state/harness/verification/recovered-source-release-final.json).

26 October 2026. This audit compares the original knowledge/method/profile requirements with the current implementation and the user's later instructions. It does not redefine the objective as only the features already implemented.

**Updated conclusion:** the licensed representative pilot has a working source→structured extraction→reviewed method→RAG/Skill+RAG path. The H1 method-candidate consumer identified as missing in the initial audit has now been implemented and verified with explicit private admission, inspectable data artifacts, bounded lazy Skill+RAG views and portable evidence. The full knowledge/method research objective remains incomplete because actual H1 semantic output is absent and a scientific real-model comparison has not been performed. Raw collection, data interpretation, software admission and experimental evidence are separate completion states.

## Scope and authorization

The original contract called for representative real sources with provenance/license/canonical URL/hash/holdout controls; structured methods tied to source fragments; retrieval and inspectable skills; and baseline, RAG and Skill+RAG under the same host controls. The later H1 priority did not erase that method-based objective.

Later user instructions explicitly assigned actual H1 interpretation to another AI, kept raw downloads separate and then resumed harness engineering. Consequently, this audit performs no new interpretation or extraction. It also does not start downloads, paid models, target tests, PoCs, GPU work, migrations or publication, or change the installed OMP. SQLite was opened read-only with query-only mode. Existing document text was treated as opaque bytes for hashing. Persistent DB/WAL hashes before and after the read-only checks matched.

## Current shared SQL evidence

Database: [vuln_knowledge_base.db](../docs/development/vuln_knowledge_base.db). Schema: [schema.sql](../docs/development/schema.sql). The following are current direct counts, not copied Phase-1 estimates:

| Item | Observed |
|---|---:|
| Independent source inventory | 380 |
| Individual catalog items | 2,651 |
| Raw documents | 13 |
| Structured extractions | 13 |
| Published methods | 4 |
| Contamination/holdout rules | 45 |
| Sources with eligibility flag set | 335 |
| Open, verified sources in `v_rag_safe_sources` | 295 |
| Human-verified extractions | 0 |

The 380-source inventory is not 380 collected full-text documents. The actual pilot consists of three OWASP documents, eight GHSA advisory JSON files and two SecurityLab repository READMEs. The latter two retain repository-specific MIT scope; no website or linked material was silently covered by that license. All 13 documents have explicit license snapshots and redistribution flags, non-holdout item anchors and matching source/item/document lineage.

Actual read-only SQL included:

```sql
SELECT
  (SELECT count(*) FROM sources) AS sources,
  (SELECT count(*) FROM catalog_items) AS items,
  (SELECT count(*) FROM raw_documents) AS documents,
  (SELECT count(*) FROM knowledge_extractions) AS extractions,
  (SELECT count(*) FROM omp_skills) AS skills,
  (SELECT count(*) FROM eval_contamination_rules) AS holdout_rules;

SELECT status, count(*) FROM omp_skills GROUP BY status;
SELECT verified_by_human, extractor_model, count(*)
FROM knowledge_extractions GROUP BY verified_by_human, extractor_model;

SELECT e.extraction_id
FROM knowledge_extractions e
LEFT JOIN raw_documents d ON d.doc_id=e.doc_id
LEFT JOIN catalog_items c ON c.item_id=e.item_id
WHERE d.doc_id IS NULL OR c.item_id IS NULL
   OR d.source_id<>e.source_id OR c.source_id<>e.source_id
   OR d.item_id<>e.item_id;

SELECT
  (SELECT count(*) FROM sources_fts) AS sources_fts,
  (SELECT count(*) FROM catalog_items_fts) AS items_fts,
  (SELECT count(*) FROM extractions_fts) AS extractions_fts;
PRAGMA quick_check;
```

Results: all four method statuses are `published`; all 13 extraction human flags are zero; the lineage query returned no rows; FTS counts were **380 / 2,651 / 13**; `quick_check` returned `ok`. Direct UTF-8 SHA256 recomputation of every `raw_content` matched all **13/13** `canonical_sha256` values, covering 65,588 stored source bytes. Canonical URLs are commit-pinned GitHub paths in the recorded OWASP/GHSA/SecurityLab repositories.

Read-only `loadPilotCorpus()` verified **3 documents / 24 fragments / 3 extractions** against the original OWASP manifests. Independent byte/span recomputation of the report pilot verified **10 documents / 34 fragments / 10 extractions**, with zero hash mismatches. Its manifest SHA256 remained `9af58998e8cea538ba06f00a1bc91f8c87568b30143e9c0977edc86e45b87d40`. Relevant inputs: [OWASP manifest](../research/corpus/harness-pilot/sources.manifest.json), [OWASP extractions](../research/corpus/harness-pilot/extractions/extractions.json), [report manifest](../research/corpus/report-pilot/corpus-manifest.json).

## Method publication and retrieval are real, but the pilot is bounded

The four published methods cover authorization-design verification, BOLA/IDOR, BFLA and permission parity across alternate object operations. They are inspectable under [skills/](skills/), with current byte-bound review bindings in [the DB sidecar](../docs/development/vuln_knowledge_base.db.skill-reviews.json).

Actual read-only checks during this audit:

- `assertKnowledgeAdmission` accepted the **4 supporting sources and all 13 extractions** using the actual common SQL gate.
- `assertRecordedSkillReview` passed for all **4** methods, including current complete content/provenance, recorded review and published artifact bytes.
- The explicit `reviewed` tier loaded **4 method contexts / 20,935 UTF-8 bytes**. This is a byte count, not a token or model-performance measurement.
- The default human tier rejected the methods because their supporting extraction flags are zero. No AI review was promoted to human verification.
- RAG retrieved an actual authorization extraction. Baseline refused retrieval and returned an empty method context even with a nonexistent knowledge DB path.

The three OWASP methods bind release `ca5fbb87c2019f1ce341f6603160ed8f74388e744a533d5c6f33eff099454407`; the report-derived method binds release `52f0acdf59baa793388f29da426addc71b7fbcd7a66ae7b5a5ed91e0847d256b`. These are completed local review/publication links, not human attestations or proof of target exploitation.

This is an AI-assisted manually curated pilot. The importer consumes structured extraction records; it does not run an automatic extraction model. `corpus-import` publishes zero skills by default, and the original pilot publisher is deliberately bounded. A generic whole-corpus automatic method-generation/publication claim would be incorrect. The user's separate AI-production assignment does not require this audit to invent such outputs or start a model service.

## Admission, profiles and evaluation controls

[knowledge.ts](src/knowledge.ts) shares source/item/document/URL quarantine, holdout, lineage and license predicates between readers and importer/publication checks. [corpus-import.ts](src/corpus-import.ts) additionally binds local original bytes/fragments, explicit reusable rights and idempotent canonical URL/hash identity, with backup/transaction controls for an actual apply. This audit performed no apply.

[experiment.ts](src/experiment.ts) creates baseline/RAG/Skill+RAG variants while preserving the control digest and clearing skills in baseline/RAG. All knowledge arms are admitted before physical execution. The journal binds trial/profile/run identity, local backend/knowledge/method/API/H1 inputs and budgets; mutations require explicit reset/state coverage. The actual shared engine therefore exists for the four eligible licensed methods. Method planning remains advisory on operator-declared features; it does not establish real applicability or exhaustive vulnerability-class coverage.

[evaluation.ts](src/evaluation.ts) keeps labels outside model context, requires usable sealed configured-model trials for measured results, withholds injected protocol-driver metrics and keeps unresolved/unrun observations separate. [h1-holdout.ts](src/h1-holdout.ts) extends exact-content checks to permitted original/converted sections and admitted derived fields/search metadata. Exact hash/URL/span checks do not establish semantic or event-level decontamination. Local state/input equality also does not attest remote model weights or independently reset the target.

Controlled SDK/fixture runs establish protocol and control behavior. They do not demonstrate that skills improve real discovery, recall, false positives, reproducibility, elapsed time, tokens or cost. Those original research measures still require a declared experiment, appropriate repetitions and actual model/target observations.

## H1 status and the corrected method-consumer gap

After the authorized recovery integration, the current raw pointer hash is `2f0049b708109e0ddefa2d9051c4dd71383c3b9bb6b225617ae9022a3b366b05`, binding snapshot `69930173ae975b4d97a2cabf7920fe4a641b8b23216b4854131f75e8ea5d1657`: **15,485 unique IDs / 131,043,928 bytes / 140 batches**, covering **14,985 of 15,049 primary IDs**, with **64 still pending** and another **500 outside** that CSV. The pending status is `not_downloaded`; no private, 404 or no-content status is inferred. These are historical mirror source files, not proof of complete technical descriptions or current upstream access. [Raw handoff](../research/corpus/hackerone/RAW_DOWNLOADS.md).

The declared source universe consists of seven pinned repositories: `zzzteph/bugbounty-monitor`, `ramosslyz/hackerone_reports_downloader`, `ajaysenr/HackerOne-Disclosed-Reports`, `aldaor/HackerOneReports`, `zeroc00I/AllVideoPocsFromHackerOne`, `AndyYSWoo/CS269I-Cybersecurity` and `tamilanmkv/HackeroneAllDIsclosedRepots`. The [final metadata-only check](../.state/harness/verification/recovery-source-universe-check.json) of `Krishnathakur063/All_HackerOne_Report_POC` added **0** remaining-primary or novel IDs. A pinned commit/tree metadata recheck confirmed **18,517 untruncated tree entries / 9,597 exact report filenames**, with the same report-ID set as the saved Zeroc mirror tree; matching filenames do not prove matching report bytes. No Krishna report bytes were fetched or admitted. This bounded source universe is not a claim to have collected every public HackerOne report.

The previous **15,154-ID / 124,218,751-byte / 133-batch** snapshot remains reproducible through [the preserved old pointer](../research/corpus/hackerone/raw-download-previous-2cf3da731279-pointer.json), SHA256 `6ab637f9f250af9791f639064d3c48dc184ae43728b378b80ae5d1d317d7cfc2`, which still binds snapshot `2cf3da731279d608cb05467ab22a4598a0a56b1cf919e47c337a0c04bdcc3d66`. Its former **380 pending downloads** are historical raw accounting, separate from the unchanged **380-source shared SQL inventory** above.

An [independent read-only scope audit](../.state/harness/verification/knowledge-recovery-scope-audit.json) constructed the default `StagingSourceCatalog` and the explicit preserved-old-pointer catalog: **15,485 / 15,154** declared report IDs, with the respective snapshot digests above. One transient source record for recovered report `18501` passed the new source proof and failed the old scope with `source-locator-row-unavailable`. The record was never written to staging. Both catalogs passed their final rehash; all **157** protected pointer/snapshot/manifest/batch/SQL inputs remained unchanged during the audit. Direct read-only SQL reconfirmed **380 sources / 13 documents / 13 extractions / 4 published methods**.

The completed [cache verification](../.state/harness/verification/recovered-cache-verification.json) records **331 new reports**, **15,154 reused reports**, **63,034 old cache files unchanged** and **331 default body-access denials**. The [import](../.state/harness/verification/recovered-cache-import.json) and [resume](../.state/harness/verification/recovered-cache-resume.json) results are durable cache accounting, not semantic processing. This scope audit checked their artifacts but did not repeat the full cache traversal.

The actual semantic staging tree currently contains **0 JSONL output files**; both `inventory/sources.jsonl` and `inventory/reports.jsonl` are absent. The latest saved production check is [not-ready with zero records](../.state/harness/verification/recovered-production-staging-status.json). Its previous mechanical one-source success and the reviewed-bundle SDK/CLI tests are fixtures, not interpreted H1 corpus delivery. Expanding the raw catalog does not fabricate these inventories, cards or methods.

The implemented report/search consumer can validate, explicitly review/admit, pin and lazily retrieve eligible **private data** with original-source and record-membership proofs. It preserves unreviewed/staging-only values and records operator approval separately. Unknown H1 reuse rights still prohibit automatic shared-DB or published-skill promotion. [Private reference contract](REVIEWED_REFERENCES.md).

**Historical finding, now corrected in code:** initial format1 packages excluded `h1.method_candidate`, had no method view and rejected exclusive H1 Skill+RAG. This was a real missing consumer, not something another AI's output alone would solve. The subsequent implementation now provides:

- Explicit operator method-ID admission in format2, with every source report admitted and every method evidence alias bound to a selected, content-bearing original fragment. No-method admission retains format1 compatibility.
- Deterministic inspectable `private-skills/<methodId>/SKILL.md` artifacts containing fenced untrusted JSON and exact hashes. They are private reference data, not SDK/active OMP registry entries, shared publications or new tool authority.
- Explicit runtime method selection, whole-field/check/list-item paging, compact source/omission hashes and current-policy checks for **every** source report. Raw, report and method reads share the existing target-first, selection, call/byte/time and dedup/resume controls.
- Protocol3 portable verification of method views, original sources, approval bytes, both membership roots and exact private skill bytes. Report verification works without original staging/package paths.
- An exclusive baseline/RAG/Skill+RAG comparison using the same host controls and existing four tools, without opening shared SQL. Baseline retrieves nothing; RAG retrieves report data; Skill+RAG alone retrieves selected method data.

Implementation and usage: [private method guide](PRIVATE_METHODS.md), [admission design](PRIVATE_METHOD_ADMISSION_DESIGN.md), [bundle admission](src/h1-reviewed-bundle.ts), [pure renderer](src/h1-private-skill.ts), [reader](src/h1-private-method.ts), [independent method verifier](src/h1-private-method-evidence.ts).

Focused evidence recorded by the implementing workstreams:

| Check | Result |
|---|---:|
| Format2 bundle admission/compatibility | 22 passed / 0 failed / 170 assertions |
| Private method reader/renderer | 10 passed / 0 failed / 122 assertions |
| Source-independent protocol3/report checks | 26 passed / 0 failed / 231 assertions |
| Exclusive three-profile actual-SDK scripted comparison | 5 passed / 0 failed / 109 assertions |
| Runtime method policy | 5 passed / 0 failed / 38 assertions |

The [private-method shared offline verification](../.state/harness/verification/private-method-full-final.json), `verification_a3401a2345d747d4b2fa234e035ed042`, passed **733 tests / 0 failures / 6,216 assertions** across **66 of 69 test files**. Three real-wire suites were excluded; this is not a successful full real-HTTP/provider run.

The subsequent [recovery-aware offline verification](../.state/harness/verification/recovered-source-full-final.json), `verification_4a3f1a4c4c314f76a939ac7a4522e702`, passed **743 tests / 0 failures / 6,390 assertions** across **67 test files**. It retains the offline/injected-fixture limitation; real provider experiments remain unrun.

The [durable actual CLI/scripted comparison](../.state/harness/verification/h1-private-method-smoke-current.json), experiment `experiment_276ddeac4fff44258b628ddedbf263e7`, completed baseline/RAG/Skill+RAG with **2 / 4 / 4 scripted model callbacks**, three injected target callbacks and no shared SQL creation. It verified credential-free operator preview and portable CLI reporting after the original package/staging were removed. Actual network calls, real model inference, actual-corpus interpretation/admission, GPU use and active OMP changes were zero/false. This proves the mechanical consumer/profile integration; it does not establish semantic quality or scientific method benefit.

## Completion classification

| Requirement or remaining work | Classification |
|---|---|
| Representative licensed source→fragment/extraction→reviewed inspectable methods→RAG/profile integration | Implemented and verified for the bounded 13-document/4-method pilot |
| Same-control baseline/RAG/Skill+RAG experiment/evaluation engine | Implemented; scientific real-model contribution remains unmeasured |
| H1 raw acquisition/cache and private report/search admission/retrieval | Implemented mechanical path; 64 primary downloads and actual interpreted outputs remain incomplete; all-public-report completeness is not established |
| Actual H1 interpretation, source-supported cards and method candidates | External producer work explicitly delegated to the other AI; no output fabricated here |
| H1 method-candidate admission and Skill+RAG consumer | Initial genuine code gap corrected by explicit private format2 admission, lazy selected-method views and protocol3; production candidates remain absent |
| Shared publication of unknown-license H1 content | Blocked rights/policy condition; never a missing permission check to bypass |
| Real target/model experiment and paper-level benefit claims | External inputs/authorization and experimental work remain; fixtures do not substitute |

There was no observed corruption, failed licensed-pilot admission or missing generic three-profile coordinator in this audit. The initially missing H1 method consumer is now implemented; absent real semantic/experimental outputs and the 64 pending primary downloads remain explicit. No unexamined corpus or method is counted as processed, reviewed, effective or published, and private reference admission is not shared skill publication.

## Format2 source-policy follow-up review

A subsequent read-only review checked the independently authored bundle admission/loader changes, not the reviewer's own reader implementation. `selectedMethods` requires explicit canonical distinct IDs; format1 rejects method fields and retains its prior admission-ID input. Format2 binds the sorted selection into a distinct admission ID, both record roots and the exact private-skill member set.

`verifyMethodGraph` requires every declared source report to have an admitted content-bearing report card and method evidence. Each evidence reference must match that report's selected source, reconstructible non-metadata fragment and nonempty original span. Invalid requested methods fail instead of being silently dropped. The portable verifier checks original/admitted membership, source/public policy, raw bytes and deterministic skill rendering again; a valid original-review proof alone cannot inject an unselected method into the admitted subset.

Private skill bytes are hash-bound and compared with deterministic rendering of the exact approved F record. They remain files in the private package, not SDK/OMP registry installation. Method subset export closes source-report/card/search/source/fragment dependencies and includes skill bytes only when F records are present; card-only subsets do not gain method contents. The manifest continues to require private/reference-only use, unestablished rights, no shared publication/activation and false semantic-verification flags.

No concrete source-policy or format1-compatibility blocker was found in that focused review. No additional broad tests, source changes or real data admission were performed for it. It is not an endorsement of candidate semantics, human identity or scientific effectiveness.
