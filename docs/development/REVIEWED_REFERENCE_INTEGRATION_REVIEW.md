# Reviewed reference integration review

Review date: 2026-10-26. This review covers the root agent's changes to [runtime](harness/src/h1-runtime.ts), [holdout checks](harness/src/h1-holdout.ts), [configuration](harness/src/h1-config.ts), [CLI dispatch](harness/src/commands.ts), and the corresponding [runtime](harness/test/h1-reviewed-runtime.test.ts), [holdout](harness/test/h1-reviewed-holdout.test.ts), and [configuration](harness/test/h1-config.test.ts) controls.

The review was read-only apart from this document. It did not modify production sources, SQL data, the active OMP installation, or targets. No report interpretation, model inference, network request, or GPU work was performed. The reviewer authored the separate record-proof and portable-evidence modules; this document is an independent review of the root agent's integration, not an independent certification of the reviewer's own modules.

## Findings

### 1. Cross-report derived-view deduplication — corrected

The initial runtime used `reviewed-view:` plus `viewSha256` as the delivered-view key. That hash covers the selected fact values and unknown-field list, excluding report, card, bundle, and evidence identity. Two different approved reports with identical derived fact values and evidence aliases could therefore make the second read return `already_delivered`, referring to a first report whose evidence does not establish delivery of the second report.

The root agent confirmed the defect. The inspected correction hashes `reportId`, `bundleSha256`, `cardSha256`, and `viewSha256` together. This preserves deduplication within an immutable card while distinguishing separate source lineages. The new two-report regression supplies identical derived views and independently verifies two delivered reads.

### 2. Repeated full search-card scans during holdout — corrected

The reviewed holdout loop initially converted and filtered the entire search-card map for every report card. Its work is proportional to report-card count multiplied by search-card count, with repeated temporary arrays. This is avoidable synchronous work as approved bundles grow.

The inspected correction builds one index from `reportCardId` to its search cards before the report loop. The subsequent exact-field comparisons and source eligibility rules remain unchanged. No runtime benchmark or latency claim was made in this review.

### 3. Admission output flag wording — corrected

`staging-admit --directory` is forwarded to an admission API that intentionally accepts only the exact deterministic immutable bundle directory. The initial help phrase `bundle-output` could suggest an arbitrary selectable output directory. The corrected help labels the argument `expected-immutable-directory`. This was a usability issue, not a path or capability bypass.

## Controls checked

- The configuration extension is optional, requires a project-local manifest and an exact SHA-256 pin, and does not change the default metadata-only body policy or reference quotas.
- Reviewed and raw reads share the same persistent search/read/context-byte counters, report selection, current-generation target-observation gate, and read admission path. Proof snapshots are host evidence files and are not added to the model-visible result.
- Reviewed metadata and bodies are suppressed when a current primary observation is private, unavailable, lacks stored body bytes, or has a different source hash. A converted observation with a different source hash also suppresses the approved historical card. These are local cache-policy checks, not a fresh upstream-status attestation.
- An unbound resumed run cannot invent protocol 2. Bound resumes retain the immutable fingerprint, counters, selection and dedup state while requiring a new generation's target observation. Bundle/cache drift is checked before delivery, including duplicate-read paths.
- The runtime preserves a copied proof before delivering an available reviewed result and applies the explicit host proof-file size bound. The independently verified report keeps raw-source and reviewed-card counts separate, with semantic, upstream and finding-proof flags false.
- Reviewed holdout checks include model-visible derived search metadata, and include fact values and notes only when private body access is enabled. They compare exact, trimmed and CRLF-normalized fields, apply the same current-source eligibility rule, keep evaluation labels outside both cache and bundle, and return no labels or source text. They do not detect paraphrases, arbitrary concatenations or semantic contamination.
- CLI admission delegates to the explicit review/validation and immutable-copy gate. It adds no source-fetch, authentication, browser, shell, model, method-activation or SQL publication capability.

## Verification and limits

The separate evidence/report compatibility checkpoint completed **58 tests, 0 failures and 309 assertions**, covering protocol 1, legacy reports, protocol 2, record/source/review tampering, access-policy negatives, and verification after original staging, raw and admitted-bundle files were removed. This is a focused checkpoint, not the final common-suite result after the integration corrections.

After the corrections above, the root agent reported **18 tests, 0 failures and 174 assertions** for the focused runtime, holdout and reader controls. The inspected code and new two-report regression match the reported corrections. The final unified suite and scripted SDK smoke are separate release evidence.

Fingerprint and bundle drift checks deliberately reread and hash pinned files. The runtime reuses a validated reader and a precomputed source-hash index, avoiding a full package reload for every eligibility predicate. Full package hashing still has synchronous I/O/CPU cost. The run deadline admits and aborts asynchronous work; it does not preempt synchronous parsing, hashing or evidence sealing. No hard-real-time or large-pack performance claim is supported here.

No unresolved delivery-blocking finding, source-policy downgrade, resume-budget reset, model-prefill path, or new execution capability was identified in the inspected integration. Final common-suite and scripted SDK verification remain the root agent's responsibility.

## Operator preview follow-up

The subsequent read-only review covers [the operator preview backend](harness/src/h1-reviewed-preview.ts), its shared runtime policy helpers and the `h1-reviewed-preview` CLI branch. No blocking defect was identified.

- The baseline branch returns before accessing `config.hackerone`, constructing an archive/reader, or computing a reference fingerprint. Request shape and finite numeric bounds are checked first; a baseline preview does not open reference sources.
- The backend imports no SDK, credential resolver, model ledger, HTTP broker or run store. It performs no environment-secret lookup, target/source network call, SQL operation, run creation, proof snapshot export or evidence write. CLI configuration loading validates environment-reference names without resolving model or actor credentials.
- Configuration remains the only body-access authority. The preview input and CLI reject a body-access override, require an exact local bundle pin for retrieval, enforce the configured report selection, and share `reviewedH1SourceEligible` with runtime. A current blocked/private/different primary source cannot be replaced by an older approved card.
- An initial implementation loaded and fully validated the bundle three times. The inspected correction creates one reader and calls `boundH1ReferenceFingerprint(config, reader)` before and after inspection. Pin and disk-drift checks remain active without the redundant package reloads.
- Query mode allows a bounded metadata result; read mode uses the same immutable-card focus/cursor and whole-fact rendering as runtime. `resultBytes` and `maxResultBytes` describe that result, while `previewBytes` describes the compact wrapper. The CLI adds one trailing LF, which is outside the declared wrapper byte count.
- Operator inspection intentionally does not require or create a runtime target observation, selected-report state, or durable context allowance. Its wrapper explicitly grants no model-tool authority or runtime budget. It therefore does not predict a particular run's remaining context/call allowance. No preview command is registered as a model tool.

This follow-up records static control-flow and API review. Preview regression tests and the root agent's credential-free CLI smoke are separate release evidence; they are not included in the earlier focused checkpoint counts above.
