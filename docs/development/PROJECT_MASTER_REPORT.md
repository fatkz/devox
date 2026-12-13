# Graduation project — current master report

**Updated:** 26 October 2026  
**Project root:** `/Users/devo/Desktop/bitirme`

## Current result

The project-local CLI and controlled HTTP research harness based on OMP SDK **18.12.6** are implemented, including private report/method retrieval and controlled profile comparisons. Both confirmed continuation defects are corrected at engineering level. [Post-fix focused verification](.state/harness/verification/continuation-fixes-focused.json): **154 passed / 0 failures / 1,031 assertions**, 10 files, exit 0. [Post-fix common offline verification](.state/harness/verification/continuation-fixes-offline.json): **769 passed / 0 failures / 6,451 assertions**, 68 executed of 71 available files, exit 0, `verification_4867cb4cf6854dd88c9035ac75e9846d`. Three genuine HTTP files remain excluded. This is test selection, not instrumented line/branch coverage or real HTTP/model success. The [743-test result](.state/harness/verification/recovered-source-full-final.json) and earlier [665-test result](.state/harness/verification/verification_f68cf505a36745e59454aeec5a2d565d/result.json) are historical checkpoints.

Harness code, dependencies, caches, temporary files and evidence stay inside the project. The user later narrowly amended the no-active-OMP-change boundary: only global `task.agentModelOverrides` was changed, setting all nine CLI agent types to `openai-codex/gpt-6-astra:max`. No credentials, provider configuration, skills, session or Chrome profile changed, and no restart occurred. The initial two task-agent and two reviewer-agent attempts failed before edits with provider `403` / `TOP_UP`; the subsequent Astra agents are development tooling, not harness model experiments. GPU/Colab/H100 work remains suspended and is not a prerequisite for the current CPU harness.

AI interpretation of new H1 reports is separate from this engineering work. The user has given the [detailed handoff prompt](deliverables/prompts/HACKERONE_ANLAMLANDIRMA_PROMPTU.md) to a separate producer, which owns private `semantic-staging/v1`. Its current progress is **unknown and not rechecked here**. Wait for stable output, mechanically check it and obtain an independent content review before explicit admission; do not overwrite its files or infer a current zero-record state from older checks. This continuation performed no actual-corpus semantic review/admission or new H1 skill publication.

## Research objective and implemented architecture

The objective is to measure how source-bound knowledge and reviewed methods contribute to security research under the same target, tool, actor and usage limits. Baseline, RAG and Skill+RAG profiles share a control and experiment coordinator. A checker separate from the model verifies owned-account identity, positive/negative controls, target effects and actual receipts.

Implemented layers:

- Exact scope, DNS pinning, redirect rejection, shared traffic and target quotas; durable model attempt/token/cost reservations.
- Optional version-1 shared run deadline across model/target/session/RPS waits, validation and reset, retaining the original deadline on resume. [Time-budget guide](harness/TIME_BUDGET.md).
- Owned user/tenant/role and bearer/cookie lifecycle; fresh identity and credential redaction.
- Response-bound workflows/captures, mutation intent/replay protection, explicit loopback reset and selected state checks.
- Local OpenAPI declared/observed/probed inventory, coverage and evaluation-only ground truth/holdout.
- HTTP/tool receipts, v2 event/record seals, one-to-one HTTP event/receipt reconciliation, resume/lease handling and honest partial/null/withheld results; legacy v1 remains a weaker assurance tier.
- Mechanical staging schema/source/reference/review gates, actual-section converted-content checks and verified-run SARIF export; neither activates new semantic data automatically.
- Four host tools for H1-exclusive RAG; functional target observation first, then a small card and the required source section. Baseline receives only target observation/candidate proposal capabilities.
- Protocol-1 portable H1 source/excerpt byte verification independent of the current cache, with explicit weaker legacy assurance and no marker downgrade. [Reference-evidence guide](harness/H1_REFERENCE_EVIDENCE.md).
- Immutable private admission of report/search records and explicitly selected format-2 methods, exact pins, deterministic private skill artifacts, lazy four-tool Skill+RAG and protocol-3 portable verification. Shared budgets/holdout apply; no SDK/active-OMP registration or shared publication. [Private method guide](harness/PRIVATE_METHODS.md).
- Credential-free operator preview with configuration-matched access/source/allowlist checks and bounded compact output; no model, target or run activity. [Preview usage](harness/REVIEWED_REFERENCES.md#operator-preview).

The model has no general shell/browser/scanner or free-form URL/header tool. Sources are untrusted references; they grant no scope or tool authority. A proposed candidate is not an accepted finding without independent checker evidence.

## Two separate data areas

### Shared SQL knowledge pilot

The last recorded pilot counts for `deliverables/vuln_knowledge_base.db` are:

| Record | Count |
|---|---:|
| Source inventory | 380 |
| Catalog items | 2,651 |
| Raw documents | 13 |
| Source-bound extractions | 13 |
| Published methods | 4 |

The pilot contains three OWASP documents, eight GHSA advisory JSON files and two SecurityLab repository READMEs. Exact content/artifact bindings are preserved through source/license/fragment/holdout checks and independent AI review. Human flags are zero. [Pilot report and evidence](RAPOR_GERCEK_KAYNAK_PILOTU.md).

### Private H1 raw archive and cache

The promoted snapshot contains **15,485 unique IDs / 131,043,928 original source bytes / 140 batches**, in 10 groups from seven repositories:

| Raw group | Format | Records |
|---|---|---:|
| `mirror` | JSON snapshot | 10,520 |
| `additional-json-mirror` | JSON snapshot | 1,117 |
| `markdown-mirror` | Converted Markdown | 2,205 |
| `text-mirror` | Historical TXT | 1,155 |
| `text-mirror-extra` | Historical TXT | 157 |
| `recovered-json-mirror` | JSON recovery | 257 |
| `andyyswoo-json-mirror` | JSON recovery | 5 |
| `tamilanmkv-json-mirror` | JSON recovery | 54 |
| `recovered-json-mirror-extra` | Outside-index JSON | 8 |
| `andyyswoo-json-mirror-extra` | Outside-index JSON | 7 |

Of the primary CSV's 15,049 IDs, 14,985 are archived and **64 remain `not_downloaded`**; another 500 archived IDs are outside the CSV. Recovery added 331 disjoint records: **201 source descriptions and 130 summaries only**, not 331 complete original reports. These figures do not establish platform-wide coverage or complete PoCs. [Raw handoff](research/corpus/hackerone/RAW_DOWNLOADS.md), [promoted pointer](research/corpus/hackerone/raw-download-latest.json), [remaining IDs](research/corpus/hackerone/archive-pending-primary-after-recovery.json).

Recovery plan `h1ingest_907f4c1b133c483dbb5617f0e1f49be6` completed/resumed **15,485 rows / 140 batches**, importing 331 and reusing 15,154, with zero skipped/state updates. All 63,034 previous cache files remain byte-identical; the cache contains 11,968 JSON and 3,517 converted records. Every new source/Git/manifest/public/rights link and all 331 default body denials passed. [Import](.state/harness/verification/recovered-cache-import.json), [resume](.state/harness/verification/recovered-cache-resume.json), [post-check](.state/harness/verification/recovered-cache-verification.json). Local ingestion used zero network/model calls or semantic processing.

Five closed JSON repository/path contracts are enforced; the three new contracts require flat matching-ID payloads and literal `public:true`. MD/TXT remain historical converted sources; TXT `Summary` is not inferred to be an original description or official program summary. MD's 225 missing-description markers and 57 external-link-only sections stay explicit. Access defaults to metadata-only, and any latest primary JSON record blocks older converted fallback. [Raw source policy](research/corpus/hackerone/RAW_DOWNLOADS.md).

The immutable recovery snapshot has SHA256 `69930173ae975b4d97a2cabf7920fe4a641b8b23216b4854131f75e8ea5d1657`. The [promotion record](.state/harness/verification/recovered-pointer-promotion.json) binds the finalized live pointer and preserved old-pointer backup. Original snapshot `2cf3...`, all old raw files and the old 380-ID frontier remain immutable. Acquisition/proposal “pointer unchanged” fields record creation time, not current live state. No shared SQL publication, report interpretation, model inference, GPU or active OMP work occurred in recovery.

The post-fix continuation made **no new acquisition**. The [metadata-only candidate checkpoint](.state/harness/verification/remaining64-acquisition-checkpoint.json) preserves 64 successful exact-URL queries and 154 metadata locations with four candidates: **1795197, 2233480, 2265400, 2583500**, in `bugbountywithmarco/bugbounty-disclosed-reports` at indexed commit `b6c76d1437e08a0ef77b7fbed612791c71cc4aa5`. It records zero body fetches/zero raw candidate files; commit/tree/blob/size/license/header contracts remain unverified. These candidates are not in the frozen snapshot or cache and do not reduce the 64 pending IDs. The initial invalid zero-candidate parser result was withdrawn and its retry history preserved.

The [input-binding record](.state/harness/verification/continuation-fixes-input-binding.json) confirms the frozen prompt SHA256 `595a988b96d76d55421c22a8e69d30d9a6c739fe27526d5188b59fc3e06ce8ec`, live pointer SHA256 `2f0049b708109e0ddefa2d9051c4dd71383c3b9bb6b225617ae9022a3b366b05` and immutable snapshot SHA256 `69930173ae975b4d97a2cabf7920fe4a641b8b23216b4854131f75e8ea5d1657` remain unchanged. Preserve this generation while the external producer works.

An explicit reuse license for these reports has not been established. The H1 cache stays outside the shared SQL pilot of 13 documents; it is not automatically transferred to the shared DB or published skills. Known holdout URL/source/section hash matches are blocked at admission; this is not a certificate of semantic freedom from contamination. Every retrieved original source and its provenance are copied into the run; the model receives only a budgeted section.

The engineering path from reviewed staging to bounded private report/method retrieval is implemented. An operator approves exact validation bytes, explicitly selects methods when needed, admits an immutable source-bound bundle and pins it in RunConfig. Dual record membership proofs, original sources and exact private skill bytes make derived views reproducible. Raw/card/method reads share gates and budgets; each method's full source-report set must pass scope/privacy/revision checks. Holdout covers exact method/context/skill values as well as source/card data. This grants no target authority, publication rights, authenticated reviewer identity or semantic attestation. The [earlier production staging check](.state/harness/verification/reviewed-production-staging-status.json) recorded `not-ready` with zero records; that is historical, not the present producer's progress or a new staging check.

## Verification and practical limits

### Post-fix engineering evidence

- **HTTP reconciliation:** sealed v2 now requires exactly one `http_receipt` event per stored receipt; missing, duplicate and orphan events fail. Receipt ID/run identity, role, phase, status, error, `bodySha256` and canonical actor must agree. Negative regressions cover resealed body/file/DB changes and mismatched bound fields; successful, denied and failed receipts retain linkage across resume. Legacy v1 keeps its explicitly weaker assurance.
- **Converted content:** the shared `h1-staging-source.ts` check classifies the cited section itself during staging, fresh admission recheck and portable subset verification. Empty/recognized-missing/pure-external-link sections cannot become technical evidence, but metadata remains possible. Real converted prose, including `unconfirmed` content, stays admissible, and a valid summary cannot validate missing details. JSON/private restrictions, valid pins and legacy byte-proof behavior are preserved.
- **Regression coverage:** 26 permanent cases were added across `report-offline.test.ts`, `h1-staging-source.test.ts` and new `h1-converted-content.test.ts` with a synthetic helper. They cover old claimed approval rejection, marker-only method denial, metadata-only preservation, summary/detail separation and positive prose/summary controls, alongside the HTTP cases. Exact focused/common results are recorded above; no real report bodies were interpreted.
- **Binding and readiness:** [source/input binding](.state/harness/verification/continuation-fixes-input-binding.json) confirms source/tests/helpers/package/lock stability before and after common verification. [Actual CLI doctor](.state/harness/verification/continuation-fixes-doctor.json) returned ready with the pinned SDK packages, no credentials and zero model/target calls; this does not establish authentication or remote readiness.
- **Actual post-fix CLI HTTP smoke:** [retained result](.state/harness/verification/continuation-http-postfix-smoke.json) records positive `report` exit 0 with both seals true, then exit 1 / `HTTP receipt/event mismatch` for coherently resealed body/DB/file/manifest data whose original events were unchanged. One injected broker call and zero external network/model calls; owned run/fixture and traffic-row cleanup passed. This exercises the CLI/protocol, not live HTTP.
- **Actual post-fix converted-content smoke:** [retained result](.state/harness/verification/continuation-content-postfix-smoke.json) records five CLI staging controls. Marker-only and real-summary/missing-details inputs failed with exit 2 / `fragment_proof`, and their CLI review failed with exit 1. Real prose with either `description_present` or `unconfirmed` passed CLI staging and method previews after synthetic API review/admission. Metadata-only missing content passed staging but API admission rejected an empty eligible subset. Two API portable subsets verified after original fixture/config/check/bundle cleanup. No actual corpus, semantic review, live target, model or GPU work is represented.
- **Consolidated release:** [post-fix engineering release](.state/harness/verification/recovered-source-release-final.json) binds both fixes, focused/common/doctor evidence, 140 stable source/test/helper/package/lock hashes, frozen inputs and both passed smoke records. Temporary smoke drivers were removed; permanent regressions and the [control](harness/CONTINUATION_REVIEW_CONTROLS.md) / [H1](harness/CONTINUATION_REVIEW_H1.md) historical reproductions remain. The release is not whole-project completion or live-provider evidence.

### Protocol evidence and external limits

The actual pinned SDK serializer/parser/tool loop uses scripted model/target transports to verify JSON and TXT card→section flows, the exact tool set and evidence bindings. [CLI doctor](.state/harness/verification/h1-development-doctor.json), [actual TXT card](.state/harness/verification/h1-development-text-card.json) and [source section](.state/harness/verification/h1-development-text-excerpt.json) are also recorded. These checks are not live LLM inference or evidence of open-ended discovery success.

Real HTTP/lab checks still require an environment that permits loopback listening. A real model comparison requires an explicit authorized target/owned account/model endpoint/credential/budget and an appropriate number of repetitions. No actual harness target/model/GPU run was added by the fixes; paid experiments and GPU work are not started automatically.

The historical [source-aware full-mode CLI attempt](.state/harness/verification/recovered-source-full-mode-attempt.json) reported `environment-blocked` / exit 3 after loopback `EPERM` and executed only the 743-test offline fallback; the earlier [733-test attempt](.state/harness/verification/private-method-full-mode-attempt.json) is also historical. Full mode was not rerun for this continuation. Current offline selection still excludes unchanged `boundaries.test.ts`, `denial-evidence.test.ts` and `integrity.test.ts`; none is counted as new live-wire success.

Local hashes/seals are not digital signatures, wire captures or attestation of remote model weights. Unobserved scope is not counted as scanned; unknown cost is not recorded as zero. Selected state/reset observations do not prove atomic or continuous equality of the whole target.

The historical [real-cache TXT reference-protocol smoke](.state/harness/verification/h1-reference-smoke-current.json) completed with 4 scripted model callbacks, 1 verified available read, both seals true and 0 accepted findings. Actual model inference, network calls and semantic processing were zero. `h1ReferenceEvidence` reports byte-link assurance only: source semantics, current upstream state and finding proof remain false; host collection/public/index metadata is not independent upstream attestation.

The historical [reviewed-reference CLI/pinned-SDK smoke](.state/harness/verification/h1-reviewed-smoke-current.json) completed with 4 scripted callbacks, 1 verified derived read and both seals true. Credential-free preview search/read, metadata/private behavior, baseline without archive access and compact stdout byte counts also passed. Portable report verification succeeded after the original staging and bundle were removed. Inputs were synthetic, with zero network calls, actual model inference, real-corpus interpretation or real-corpus admission. It verifies the earlier mechanical integration and byte proof, not a post-fix smoke or semantic correctness.

The historical [private-method CLI/SDK three-arm smoke](.state/harness/verification/h1-private-method-smoke-current.json), experiment `experiment_ba5589318b434c6891ca7a36488f8c12`, completed baseline/RAG/Skill+RAG with 2/4/4 scripted callbacks and three injected target observations. Methods appeared only in Skill+RAG; no shared SQL was created. Every run had both seals, and portable experiment reports verified after original staging/bundle removal. Actual inference/network calls, accepted findings and actual-corpus interpretation/admission were zero. This is earlier integration evidence, not post-fix standalone smoke or measured method superiority.

## Optional deadline and its limits

`timeBudget` is opt-in: `schemaVersion:1`, integer `maxSeconds` 1..86400 and integer `cleanupSeconds` 0..60/default 0. Positive cleanup time requires an explicit operator-owned loopback `labReset`; otherwise old behavior remains unchanged. The fixed original deadline is carried across resume. Authorized after-cleanup has only remaining main time plus the extension, bounded by the original main deadline plus `cleanupSeconds`, and only exact validator cleanup/state/identity paths. It grants no model, researcher or unrelated-case work.

This is an asynchronous/admission deadline, not preemption of synchronous parsing/evidence sealing or proof that remote mutations were cancelled. Unknown usage remains reserved, uncertain side effects require reconciliation and unexecuted cases remain unknown. Injected clocks/transports are host-only verification seams, not RunConfig authority or physical-time attestation. The deadline fixtures and current common suite use scripted offline transports; no real model experiment was added. Derived session configurations retain the configured main allowance and force cleanup extension to zero. SARIF carries bounded policy/binding labels and whitelisted stop/failure codes only. [Budgeted controller smoke](.state/harness/verification/time-budget-smoke-current.json), [export](.state/harness/verification/time-budget-sarif-cli-current.json), [repeat](.state/harness/verification/time-budget-sarif-cli-reuse-current.json).

## File guide and next step

- [Usage](harness/README.md), [delivery](harness/DELIVERY.md), [implementation contract](harness/UYGULAMA_DURUMU.md), [roadmap](harness/YOL_HARITASI.md).
- [Deadline configuration](harness/TIME_BUDGET.md), [portable reference assurance](harness/H1_REFERENCE_EVIDENCE.md), [private reviewed references](harness/REVIEWED_REFERENCES.md), [private methods/Skill+RAG](harness/PRIVATE_METHODS.md), [mechanical staging](harness/STAGING.md), [verified SARIF](harness/SARIF.md).
- [Eight-project primary-source research queue](research/harnesses/RESEARCH_QUEUE.md), [LangGraph/OpenHands recovery and sandbox review](research/harnesses/RECOVERY_AND_SANDBOX_REVIEW_2026-10-26.md).
- [H1 format and access contract](harness/HACKERONE.md), [interpretation prompt for another AI](deliverables/prompts/HACKERONE_ANLAMLANDIRMA_PROMPTU.md).
- [Source inventory](RAPOR_KAYNAK_ENVANTERI.md), [380-source table](TAM_380_KAYNAK_TABLOSU.md), [schema](SCHEMA.md).
- [Harness comparison](HARNESS_KARSILASTIRMA_VE_MIMARI.md), [CLI/OMP decision](OMP_VE_OZEL_CLI_KARARI.md).
- Historical session/test counts and decisions are preserved in [NOTLAR.md](NOTLAR.md); older combined prompts are not current authorization or source collection instructions.

The next separate task is to coordinate the external producer's stable source-bound output, run mechanical `staging-check`, obtain independent review of actual content and only then explicitly admit eligible report/search data and selected methods through the implemented private integration. The producer's present progress is unknown; no new actual-corpus approval/admission is claimed here, and shared publication stays disabled. Keep the four metadata-only raw candidates outside the frozen generation. Real HTTP/provider evaluation remains a separate prerequisite; no academic claim of method superiority is made before a real model/lab experiment is complete.
