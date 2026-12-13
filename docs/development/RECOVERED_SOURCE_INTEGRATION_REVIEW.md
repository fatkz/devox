# Recovered source integration review

26 October 2026. This read-only review covers the root agent's recovered-snapshot composition, production-cache application, completed resume, preservation checks and canonical pointer promotion. The reviewer authored the separate source-adapter additions and isolated smoke; this is not an independent certification of those additions. No code or source data was changed during this review. No semantic extraction, actual content review/admission, research-provider inference, target request, PoC execution, shared publication or active OMP change was performed.

## Current verified state

| Item | Recorded result and independently checked boundary |
|---|---|
| Raw snapshot | [Recovery artifact](research/corpus/hackerone/raw-download-recovery-final.json), SHA-256 `69930173ae975b4d97a2cabf7920fe4a641b8b23216b4854131f75e8ea5d1657`: **15,485 unique IDs / 131,043,928 source bytes / 140 batches / 10 source groups / 7 repositories** |
| Previous inputs | The first five source groups exactly equal those in the retained original `2cf3da731279d608cb05467ab22a4598a0a56b1cf919e47c337a0c04bdcc3d66` snapshot. All ten source-manifest hashes and all 140 batch-file hashes were independently reread and matched; no body text was printed by those hash checks. |
| New raw/cache records | **331 IDs / 6,825,177 bytes / 5 new groups / 7 new batches**. Every new row/cache copy was checked for matching ID, original bytes, Git blob hash, source SHA-256, repository/commit/tree/path/manifest binding, literal top-level `public:true`, private rights and normalized-file hash. |
| Existing cache preservation | All **63,034** entries from the [before inventory](.state/harness/verification/recovered-cache-before.json) were independently rehashed: **0 changed files**. The 331 new IDs have no intersection with the 15,154 prior cached IDs. |
| Actual application/resume | [Import](.state/harness/verification/recovered-cache-import.json) and [completed resume](.state/harness/verification/recovered-cache-resume.json) exactly agree: **331 imported / 15,154 reused / 0 skipped / 0 state updates / 0 pending batches**. The [plan](.state/harness/verification/recovered-cache-plan.json) alone is a dry run; these separate results establish completed application. |
| Default body policy | Actual read-only `H1Store` calls independently confirmed **331 metadata-only body denials**. The cache contains **11,968 JSON IDs + 3,517 converted IDs = 15,485**. [Recorded cache verification](.state/harness/verification/recovered-cache-verification.json). |
| Current raw catalog | [Default catalog check](.state/harness/verification/recovered-default-catalog.json) binds the promoted `6993…` snapshot and declares 15,485 raw IDs. This is raw input accounting, not interpreted-report coverage. |
| Remaining scope | **14,985 / 15,049** primary-index IDs are archived; [64 remain `not_downloaded`](research/corpus/hackerone/archive-pending-primary-after-recovery.json). Another [500 archived IDs are outside that CSV](research/corpus/hackerone/archive-outside-primary-after-recovery.json). Neither absence nor these counts establish private/404 status or coverage of all HackerOne reports. |

The recorded new availability split is **201 `full_description` / 130 `summary_only`**. These are parser field-presence labels, not proof of a complete report, successful PoC, current upstream availability or semantic correctness.

## Pointer marker correction and promotion gates

The initial live-pointer copy retained proposal-only flags. The root agent caught and corrected that metadata defect before handoff. The inspected [promotion script](.state/harness/verification/promote-recovered-raw-pointer.ts) now constructs the canonical bytes with `proposed:false`, `actualLatestPointerUpdated:true` and the proposal hash, rather than copying the candidate blindly.

The script requires the independently verified old/proposed/new snapshot pins, completed matching import/resume records, unchanged-cache counts, default-access denials and the passing source regression result. It preserves the original pointer with write-once backup semantics, atomically replaces the live pointer, then verifies the exact written bytes. The current [promotion receipt](.state/harness/verification/recovered-pointer-promotion.json) matches all independently recomputed hashes:

- [Live pointer](research/corpus/hackerone/raw-download-latest.json): `2f0049b708109e0ddefa2d9051c4dd71383c3b9bb6b225617ae9022a3b366b05`, with finalized flags and snapshot `6993…`.
- [Immutable proposal](research/corpus/hackerone/raw-download-recovery-proposed-pointer.json): `af77dbd28f59ef9f531ffb2ec64d2d3a994980185bcb59b350bd4efd572aff74`, still `proposed:true` / `actualLatestPointerUpdated:false`.
- [Original pointer backup](research/corpus/hackerone/raw-download-previous-2cf3da731279-pointer.json): `6ab637f9f250af9791f639064d3c48dc184ae43728b378b80ae5d1d317d7cfc2`, still referencing the retained `2cf3…` original snapshot.

The ingest operation is explicitly batch-journaled and `corpusAtomic:false`; it is not a transaction across every cache file. Pointer replacement is atomic for that file, not a multi-file filesystem transaction or a digital signature against replacing all local trust anchors. A running harness bound to an earlier all-local cache fingerprint must reject drift rather than silently accepting the enlarged source set on resume. Existing portable sealed reports use their own copied evidence; recovery does not rewrite them.

## Source and publication boundaries

The three new JSON repositories use exact closed repository/path contracts, mandatory pinned manifests and literal **top-level** public confirmation. Alias flags, disclosure dates, known-index hints or nested report objects cannot grant body access. Unknown repositories remain denied. The original JSON wrapper/disclosure conventions and converted Markdown/TXT formats remain compatible. The [source contract regressions](harness/test/h1-recovered-json.test.ts) were exercised in a focused **125 passed / 0 failed / 1,026 assertions** run. Separately, the [316-record isolated real-data smoke](.state/harness/verification/recovered_json_smoke_7a5c1b340e0c4450911d22ca299c3070/result.json) checked three main recovery groups before the two additional groups and production application.

The [source common verification](.state/harness/verification/recovered-source-full-final.json), `verification_4a3f1a4c4c314f76a939ac7a4522e702`, passed **743 tests / 0 failures / 6,390 assertions across 67 of 70 files**. Three genuine loopback-wire files remain excluded; line and branch coverage were not measured. Actual provider inference remains `not-run`.

Unknown reuse rights remain `not-established`, with redistribution/shared eligibility false. The collectors used public GitHub source access; the cache import and this verification used local bytes. No attachment, browser, source script or report PoC was executed. No data was promoted into shared SQL, active SDK/OMP skills or semantic approval. The [fresh production staging check](.state/harness/verification/recovered-production-staging-status.json) is `not-ready` with zero records; both actual semantic inventory files remained absent at this review.

## Bounded tool-output exposure during this review

One overly broad verification search also matched an isolated cache directory and returned raw report text in tool output. That search was stopped. Subsequent checks used exact metadata/script paths and in-process byte/hash/ID/public-flag checks, returning only selected counts and flags. The exposed text was not treated as instructions, quoted into this review, executed, or used for semantic extraction/review/admission.

This incident is separate from the collectors' [raw transfer proof](.state/harness/verification/recovered-raw-transfer-provenance.json) and their source-specific transfer receipts: the review makes **no global claim that a report body never reached any tool output**. It does not invalidate the narrower verified boundary that report bytes were transferred as data and were not interpolated into executable shell code or executed as source.

No unresolved snapshot/cache/promotion correctness defect was identified after the marker correction. Raw recovery and mechanical cache completion do not complete the project's real-provider, live-wire, semantic-review or academic-effectiveness requirements.
