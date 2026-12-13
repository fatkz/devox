# Harness delivery and usage boundaries

The controlled HTTP-JSON research engine and local H1 reference data path are implemented. No conclusion about academic model superiority or the security of all targets is claimed. The installed/test OMP code and registrations remain unchanged; the only explicitly authorized global-settings change is `task.agentModelOverrides`, setting all nine agent types to `openai-codex/gpt-6-astra:max`. Credentials, provider configuration, skills, session/Chrome state and restart behavior were not changed. This assistant-runtime override is separate from harness model experiments. The pinned SDK, caches, temporary files, and evidence are project-local. GPU work is suspended.

## Delivered features

- Versioned RunConfig, exact target scope, DNS pinning, redirect rejection, shared RPS, target quotas, and durable model reservations.
- Opt-in shared run deadline across model/target/session/RPS/validation/reset work, with the original deadline retained on resume and exact authorized cleanup grants. [Deadline contract](TIME_BUDGET.md).
- Owned-account user/tenant/role observations; bearer/cookie login, refresh, expiry, and logout; lifecycle-content suppression and known-credential redaction.
- Independent checker, positive/negative controls, versioned witness/taxonomy, response-bound workflows, and intent/replay controls for mutating steps.
- Explicitly authorized loopback reset, selected before/after state verification, and scoped OpenAPI declared/observed/probed inventory.
- Actual HTTP/tool receipt formats, v2 event/record seals, lease/resume, and honest `completed/partial/failed` results. Sealed v2 verification requires one `http_receipt` event per stored receipt, rejects missing/duplicate/orphan events and compares receipt ID/run identity, role, phase, status, error, `bodySha256` and canonical actor; legacy v1 retains weaker assurance.
- Baseline/RAG/Skill+RAG experiment coordination, evaluation-only ground truth and holdout gates; null/withheld metrics when measurements are incomplete.
- Five closed JSON repository/path contracts plus historical MD/TXT references; source-byte/Git/manifest/ID checks, private cache and journaled ingestion. The three new JSON contracts require flat matching-ID payloads and literal `public:true`.
- Four H1-exclusive tools, target-observation-before-card-before-section access, durable call/byte budgets, deduplication, combined source fingerprints, and run-local original-source evidence.
- Protocol-1 portable source/excerpt recomputation in report verification, explicit byte-only assurance and weaker legacy tier without marker downgrade. [Reference contract](H1_REFERENCE_EVIDENCE.md).
- Explicit operator admission of immutable private reviewed-reference bundles; format 1 retains report/search behavior, while selected format-2 methods add deterministic private skill artifacts and protocol-3 lazy Skill+RAG. Dual membership/source proofs, shared retrieval limits and selected-method holdout apply; no shared publication or SDK skill registration. [Operator workflow](PRIVATE_METHODS.md).
- Configuration-matched operator preview without model/target/RunStore activity, preserving metadata/private defaults, source revision/privacy checks and baseline archive denial. [Preview usage](REVIEWED_REFERENCES.md#operator-preview).
- Mechanical semantic-staging schemas/checks and separately recorded review; verified-run SARIF export without changing the sealed run. Neither feature activates semantic data automatically.
- Converted section eligibility comes from the actual selected content, not just `contentAvailability`: empty, recognized-missing and pure external-link sections may verify as metadata, not technical fragments. Real converted prose including `unconfirmed` remains eligible; a real summary does not validate absent details. Staging, admission rechecks and portable subset verification share the check, preserving JSON/private/metadata rules, valid pins and legacy byte-proof compatibility.

## Quick use

From the project root:

```sh
bun harness/src/cli.ts --help
bun harness/src/cli.ts doctor
bun harness/src/cli.ts inspect --config harness/examples/hackerone-rag.json
bun harness/src/cli.ts verify --mode offline
bun harness/src/cli.ts smoke-offline --profiles baseline,rag
```

Cache planning and controlled single-batch application:

```sh
bun harness/src/cli.ts h1-cache-plan --snapshot research/corpus/hackerone/raw-download-latest.json --cache research/corpus/hackerone --plans research/corpus/hackerone-ingest
bun harness/src/cli.ts h1-cache-import --ingest h1ingest_<id> --plans research/corpus/hackerone-ingest --batches 1 --body-access metadata-only
```

Take `ingestId` from the plan output. Import records preserve batch intent, completed records, and stop reasons; the whole corpus is not one atomic transaction. Raw batch/manifest files are unchanged. This path performs no network/model calls, semantic extraction, or shared SQL ingestion. H1 search/read and target-run examples are in [README.md](README.md); format details are in [HACKERONE.md](HACKERONE.md).

Staging and export commands:

```sh
bun harness/src/cli.ts staging-schema
bun harness/src/cli.ts staging-check --directory research/corpus/hackerone/semantic-staging/v1
bun harness/src/cli.ts staging-review --validation <result.json> --reviewer <reviewer-id> --decision approve --note "Reference to the actual review"
bun harness/src/cli.ts staging-admit --validation <result.json> --review <review.json>
bun harness/src/cli.ts export-sarif --run run_<id>
```

The last production inventory check recorded missing inventory and `not-ready`/exit 3; this is historical, not a current inspection. A historical mechanical one-source fixture passed with the remaining scope pending and `reviewed:false`, `activated:false`. [Staging contract](STAGING.md). The historical actual SARIF CLI produced 1 accepted result and then `reused:true`; it exports no unconfirmed proposal or raw evidence text. [SARIF contract](SARIF.md).

Reviewed-reference integration is implemented and opt-in: use an approved validation/review pair, admit eligible data and pin the returned manifest/SHA256 in RunConfig. Optional `--methods` selects 1–32 source-bound methods into format 2; private Skill+RAG also requires explicit `hackerone.methodIds` and private access. Validation/review alone does not enable retrieval. Original `unreviewed/staging_only` values remain, with operator approval recorded separately. No SDK/active-OMP skill registration or shared publication occurs. The [production staging check](../.state/harness/verification/reviewed-production-staging-status.json) is a historical zero-record/`not-ready` observation. Active external semantic-agent status is unknown; no inspection, semantic review or actual-corpus admission occurred in this continuation.

## Executed evidence

- Current combined offline verification: **769 passed / 0 failed / 6,451 assertions**, 68 executed of 71 available test files, `verification_4867cb4cf6854dd88c9035ac75e9846d`. The three genuine HTTP files (`boundaries`, `denial-evidence`, `integrity`) remain excluded; no line/branch coverage is claimed. [Current result](../.state/harness/verification/continuation-fixes-offline.json). The **743 / 0 / 6,390** result is the [pre-fix historical checkpoint](../.state/harness/verification/recovered-source-full-final.json); **665 / 0 / 5,624** is an [earlier historical checkpoint](../.state/harness/verification/verification_f68cf505a36745e59454aeec5a2d565d/result.json).
- The continuation fixes added 26 permanent regression cases. [Focused verification](../.state/harness/verification/continuation-fixes-focused.json): **154 passed / 0 failed / 1,031 assertions**, 10 files, exit 0. [Input binding](../.state/harness/verification/continuation-fixes-input-binding.json) confirms source/tests/helpers/package/lock stability before/after the suite and unchanged frozen prompt, raw pointer and snapshot.
- The actual recovery plan verified **15,485 rows / 140 batches / 10 groups / seven repositories**. [Plan](../.state/harness/verification/recovered-cache-plan.json).
- Recovery import/resume completed: **331 imported, 15,154 reused, zero skipped/state updates**. All 63,034 prior cache files remain byte-identical; the cache contains 11,968 JSON and 3,517 converted records. All new source/rights links and 331 default body denials passed. [Import](../.state/harness/verification/recovered-cache-import.json), [resume](../.state/harness/verification/recovered-cache-resume.json), [post-check](../.state/harness/verification/recovered-cache-verification.json), [pointer promotion](../.state/harness/verification/recovered-pointer-promotion.json). Local ingestion used zero network/model calls or semantic processing; source acquisition traffic is separate.
- The post-fix actual CLI [doctor](../.state/harness/verification/continuation-fixes-doctor.json) is ready. The earlier [doctor](../.state/harness/verification/h1-development-doctor.json), historical TXT metadata [card](../.state/harness/verification/h1-development-text-card.json) and 2,048-byte original-source [excerpt](../.state/harness/verification/h1-development-text-excerpt.json) remain historical evidence; no real report body was reread in this continuation.
- Actual post-fix [HTTP CLI smoke](../.state/harness/verification/continuation-http-postfix-smoke.json): the intact report exited 0 with both seals true; coherent body/DB/file/manifest resealing with unchanged original events was rejected with exit 1 and `HTTP receipt/event mismatch`. One injected broker call, zero external network/model calls, with run and program-traffic cleanup verified.
- Actual post-fix [converted-content CLI smoke](../.state/harness/verification/continuation-content-postfix-smoke.json): five staging controls; marker-only and real-summary/missing-details cases failed with `fragment_proof`/exit 2 and their CLI reviews failed with exit 1. Valid prose with `description_present` and `unconfirmed` passed actual CLI method previews after synthetic API admission. Missing-content metadata passed staging but API admission rejected it. Two portable subsets verified after original fixture/config/check/bundle cleanup. No real corpus, semantic review, external network, actual target or model inference was involved.
- The [final release manifest](../.state/harness/verification/recovered-source-release-final.json) binds focused/combined/doctor evidence, source hashes, frozen inputs, both passed post-fix CLI smokes and the authorized agent-model settings exception. Throwaway post-fix smoke drivers were removed; JSON evidence and original historical reproduction scripts remain.

SDK integration fixtures exercise the real serializer/parser/tool loop and host controls; physical model/target transport is scripted. They are not real LLM inference or a live-target discovery benchmark. The earlier loopback `EPERM` run is not presented as current HTTP success.

The CLI/SDK/controller/SARIF smoke records below predate the continuation fixes and are preserved as historical evidence, separate from the actual post-fix CLI smokes above. The first two task and two reviewer attempts failed with fal provider `403 TOP_UP` before edits; the later explicitly requested Astra agent override enabled the continuation work. Those assistant-provider events are not harness target/model measurements.

The [real-cache TXT protocol smoke](../.state/harness/verification/h1-reference-smoke-current.json) verified 1 available read using 4 scripted callbacks, with both seals true and 0 accepted findings. Network, actual model inference and semantic interpretation were zero. `h1ReferenceEvidence` records byte links only; source semantics, current upstream state and finding proof remain unverified/false.

The [reviewed-reference CLI/pinned-SDK smoke](../.state/harness/verification/h1-reviewed-smoke-current.json) completed with 4 scripted callbacks, 1 independently verified derived read and both seals true. Credential-free preview search/read, metadata/private behavior, baseline without archive access and compact stdout byte counts also passed. The portable report verified after the original staging and bundle were removed. Inputs were synthetic; actual model inference, network calls, real-corpus extraction and real-corpus admission were zero. Raw/derived counts remain separate, and byte links do not establish semantic correctness or target findings. The **658 / 0 / 5,535** admission-only result is a [historical checkpoint](../.state/harness/verification/reviewed-admission-checkpoint.json).

The [private-method CLI/SDK three-arm smoke](../.state/harness/verification/h1-private-method-smoke-current.json) completed with 2/4/4 scripted callbacks and three injected target observations. Methods appeared only in Skill+RAG; every run had both seals, portable reports survived original-directory removal and credential-free method preview passed. Shared SQL creation, actual inference/network calls, accepted findings and actual-corpus interpretation/admission were zero.

The [budgeted controller smoke](../.state/harness/verification/time-budget-smoke-current.json) used host clocks and an injected target, completed with 1 accepted fixture case and both seals true, and made no model/network calls. [Budgeted SARIF export](../.state/harness/verification/time-budget-sarif-cli-current.json) and [repeat](../.state/harness/verification/time-budget-sarif-cli-reuse-current.json) succeeded with the same digest; only bounded policy/binding labels and whitelisted stop/failure codes are exported, not arbitrary error text. These are offline control-path results.

## Time-budget delivery boundary

The optional `timeBudget` version-1 object accepts `maxSeconds` 1..86400 and `cleanupSeconds` 0..60 (default 0); a positive cleanup extension requires explicit `labReset`. Config absence preserves existing behavior. After-cleanup uses unused main time plus the configured extension, ending by the original main deadline plus `cleanupSeconds`, and permits only declared validator cleanup paths. It grants no model/researcher/other-case authority. Clock injection is a host test seam, not a RunConfig option. Derived session configurations retain the configured main allowance and set cleanup extension to zero after removing reset authority.

The deadline-focused fixtures are included in the current combined offline result; their clocks and physical transports are injected. They do not establish live HTTP or physical-time attestation. Deadlines guard asynchronous work/admission, not synchronous parsing or evidence sealing. Aborting a client request cannot establish that a remote mutation stopped; uncertain usage stays held and uncertain effects require reconciliation. [Configuration and details](TIME_BUDGET.md).

## Data and authorization boundary

The promoted raw archive contains 15,485 IDs / 131,043,928 bytes / 140 batches. Primary coverage is 14,985 of 15,049, with 64 pending and 500 archived outside the CSV. The recovery adds 201 description-bearing and 130 summary-only records; these are not 331 complete reports. [Raw handoff](../research/corpus/hackerone/RAW_DOWNLOADS.md). The original snapshot `2cf3...` and old 380-ID frontier remain immutable. Earlier acquisition/proposal “pointer unchanged” fields describe collection time; the promotion artifact records the later update. Any latest primary JSON record still blocks older converted fallback.

Open reuse rights for H1 report content have not been established. The private reference cache is separate from the shared SQL pilot of **13 documents / 13 extractions / 4 methods**. Access defaults to metadata-only. Declared holdout URL/hash/section matches are excluded from context; this is not a semantic contamination-free guarantee.

The [other-AI interpretation prompt](../docs/development/prompts/HACKERONE_CURATION_PROMPT.md) defines private staging work. Its producer schema, mechanical validation or declared review receipt does not activate data. Separate [admission and configuration pins](PRIVATE_METHODS.md) permit bounded private report/method retrieval. No actual-corpus operator review or admission was performed in this continuation, and active external producer progress was not inspected; shared publication stays disabled. This development performed no AI semantic extraction of H1 reports.

## External verification prerequisites

Real HTTP/lab/SDK smoke requires permission to listen on loopback. A real model experiment requires an operator target, owned accounts, explicit endpoint/credentials, and budget. These are external verification conditions, not missing control engines. Paid experiments, model training, GPU work, and changes to the installed OMP are not started automatically.

The historical [full-mode CLI attempt](../.state/harness/verification/private-method-full-mode-attempt.json) requested `full`, encountered loopback `EPERM`, and reported `environment-blocked` after its offline fallback passed 733/0/6,216. This is not a successful full HTTP run; full mode was not rerun for the continuation fixes.

Evidence consists of local integrity records, not digital signatures or packet captures. Unknown usage/prices remain unknown; there is no guarantee of detecting arbitrary secret encodings, resetting an entire target, or exhaustively covering OpenAPI/security behavior.
