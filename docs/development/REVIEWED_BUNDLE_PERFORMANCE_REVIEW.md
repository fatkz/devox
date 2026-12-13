# Reviewed bundle performance review

26 October 2026. This was a read-only review of the frozen performance changes in [h1-reviewed-bundle.ts](harness/src/h1-reviewed-bundle.ts) and the instrumented [bundle tests](harness/test/h1-reviewed-bundle.test.ts). No new tests, model/source processing or source edits were performed by this review. The bundle author reported **11 passed / 0 failures / 76 assertions** for the focused suite.

## Checked changes

| Earlier amplification | Frozen implementation | Integrity invariant retained |
|---|---|---|
| Repeated JSON parsing and full manifest-member filtering for each source | `sourceManifestVerifier()` builds one path/count index per manifest SHA within each invocation | First use checks byte bounds/hash and pinned metadata; every source still checks repository/commit/tree and unique path/blob/size membership |
| Reopening the same raw batch for every selected source | Selected sources are grouped by normalized batch path; `rawBatchReader()` retains only the current bounded batch | Each copied row still matches its locator and passes original source byte/hash/public-state verification |
| Recomputing the byte length of an accumulating shard | `shard()` tracks incremental UTF-8 row bytes plus LF | Whole records remain uncut; shard bytes and hashes are computed from the final exact buffer |
| Repeated full search-card scans for each report card | `searchesByCard()` indexes the admission, portable-verification and subset-export paths | Same-report pairing remains mandatory; all paired admitted search variants remain included and independently checked |

The manifest cache is local to one verification/admission invocation. It is not a long-lived replacement for checking current files. During portable verification, the source-manifest buffers are already uniquely keyed and bound to manifest-member hashes before the index is used. Duplicate member paths are counted and rejected for a selected source, rather than silently collapsed.

Grouping affects copy order, not record identity or proof order: admitted records retain canonical type/ID sorting, final file entries retain path sorting, and approved/admitted Merkle roots are still recomputed and checked. The raw-batch cache is bounded to one batch and does not substitute a different source's bytes; each source is verified separately.

## Operation-count evidence

The new two-report/one-batch test instruments actual admission rather than asserting a timing threshold. It expects **5 batch opens**: the required first/final staging read-and-rehash pairs, plus one immutable-copy read. It also expects **5 tree-manifest parses**, one for each required independent validation/copy/load invocation, rather than a parse per admitted source within an invocation. The loaded bundle still contains two cards, ten records and the second source's exact bytes.

These counts demonstrate removal of repeated per-source work for that fixture. They are not a benchmark of a completed interpreted corpus, an asymptotic measurement across many batch layouts, or a throughput guarantee for the full report archive. Source normalization/sorting and deliberate full integrity checks still have real costs.

## Trust boundary and conclusion

The following checks remain present after the optimization:

- Original staging file hashes, byte counts and approved record root before selection.
- Exact original source bytes, source manifest pins, source/public availability and fragment reconstruction.
- Both the operator-approved record root and the narrower admitted-subset root, with membership proofs.
- Private/reference-only rights and review labels; methods remain excluded and semantic verification remains false.
- Final staging/raw revalidation and approval-byte rechecks before the manifest commit.
- Immutable output conflict rejection, final bundle-member hash checks and a complete committed-bundle load/recheck.
- Loader `assertUnchanged()` and portable subset verification, including the final recheck after export.

No concrete correctness or admission-boundary regression was found in the reviewed performance changes. This is a scoped source review, not semantic approval of report cards, human verification, a digital signature, an atomic multi-file snapshot guarantee or general security certification. Final shared verification is recorded separately by the integration workstream.
