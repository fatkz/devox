# Checking another AI's staging output

This layer does not interpret reports. It checks another AI's output against closed schemas, deterministic identities, source bytes, and cross-record references. It does not modify the active OMP, shared knowledge DB, raw archive, or staging files. Separately, the user's later explicit request changed only global `task.agentModelOverrides` for all nine agent types to `openai-codex/gpt-6-astra:max`; no credentials/provider configuration/skills/session/Chrome changes or restart occurred. That assistant-runtime setting is not staging authority or a harness model experiment.

Producer contract: [detailed prompt](../docs/development/prompts/HACKERONE_CURATION_PROMPT.md). Six machine schemas: [`schemas/h1-staging-v1/`](schemas/h1-staging-v1). The schemas and local parser are both required: JSON Schema alone does not validate duplicate keys, CAN hashes, source files, or byte ranges.

```sh
bun harness/src/cli.ts staging-schema
bun harness/src/cli.ts staging-check --directory research/corpus/hackerone/semantic-staging/v1
```

`staging-schema` reuses identical bytes for the same version and does not overwrite differing existing files. `staging-check` defaults to the pinned raw-download pointer. The operator may explicitly choose `--raw-snapshot <project-local-pointer.json>` if needed; a package's `run.json` does not grant that authority.

## Files and bounds

Required files are `inventory/sources.jsonl` and `inventory/reports.jsonl`. Optional data directories contain JSONL under `fragments/`, `cards/reports/`, `cards/search/`, and `methods/`. Auxiliary audit/schema/draft-skill files are not read as model instructions or approval. Missing required inventory yields `not-ready`; malformed existing records yield `invalid`. Optional files with zero candidates may be empty; an empty JSONL line is not a valid record.

Each line is bounded to 64 KiB, depth 20, and 10,000 nodes. The general array bound is 256; a search card's entire JSON envelope is limited to 1,536 UTF8 bytes, and default fragment text to 2,048 bytes. A package is bounded to 512 MiB, 200,000 lines, and 4,096 files. Paths stay inside the project without symlinks; reads are bounded and use fatal UTF8 decoding. Unicode separators are not JSONL record delimiters; records are separated by LF.

The source layer validates pointer/artifact/manifest/batch hashes and membership under closed approved repository/path contracts. IDs including `report_<id>.json` are preserved. JSON fragment coordinates address UTF8 bytes of the decoded source string; MD/TXT coordinates address the original raw file. Source/section/excerpt hashes, actual ranges, and any supplied text are checked exactly; CRLF is not normalized. Private/unknown source bodies cannot be made visible through metadata evidence. Source bytes are held as a snapshot, and every linked file is rehashed before acceptance.

Source→inventory→fragment→report-card→search/method references resolve within the same report and selected source set. A card cannot borrow another selected source's description availability for its own metadata-only source. A technical fact supported only by title/metadata fragments is also rejected. These are mechanical evidence requirements; whether the text's conclusion is actually correct still requires semantic review.

Converted-section technical eligibility is checked from the actual selected content, independently of the declared `contentAvailability` and heading-plus-marker byte range. Empty, recognized-missing and pure external-link sections cannot verify as technical fragments, even with `unconfirmed`; they may still verify as metadata. Real prose including converted `unconfirmed` remains eligible. A real summary does not validate an absent details section. This shared check is applied during staging, admission rechecks and portable subset verification. It preserves JSON/private/metadata rules, valid pinned inputs and legacy byte-proof behavior; it does not assert semantic correctness.

## Results and review

- Exit 0 / `valid`: schema, provenance, and reference checks passed.
- Exit 2 / `invalid`: validation rejected the package; bounded reasons omit source text.
- Exit 3 / `not-ready`: required inventories have not been produced yet.

Results are retained under `.state/harness/staging-checks/<id>/result.json` with a byte checksum. `schemaValid`, `provenanceValid`, `referencesValid`, `reviewed`, and `activated` are separate fields. Inventory/card coverage is only record counting, not security coverage or an extraction-accuracy rate. A pilot package may be valid while explicitly leaving another 15,000 records pending.

The operator can separately record a review declaration:

```sh
bun harness/src/cli.ts staging-review --validation <result.json> --reviewer reviewer-1 --decision approve --note "Explanation referencing the independent review record"
```

The command verifies the checksum and the same inputs again; it does not approve a changed/invalid package. Validation also binds a deterministic record Merkle root and count; approval requires the same fresh record membership binding. The receipt records an operator-declared reviewer ID, not authenticated identity, human review, or a semantic correctness certificate. **Even approval does not activate runtime data or permit shared publication.** Data retains its original `unreviewed/staging_only` declarations. Separate [private reference admission](REVIEWED_REFERENCES.md) packages eligible reviewed cards for an explicitly pinned RunConfig; default format 1 excludes methods, while explicit `--methods` selection admits eligible format-2 methods for private use. Draft skill files are not SDK/OMP registrations. [Private method contract](PRIVATE_METHODS.md).

The historical actual-corpus mechanical smoke in the [.state record](../.state/harness/verification/staging-real-source-check-current.json) validated only one source/inventory, produced no cards/methods, and reported the remaining scope as incomplete. It did not write into the other AI's real staging directory; the scaffold returned `not-ready` at that time, not `invalid`. The fixture remained unreviewed and inactive. The [last production staging check](../.state/harness/verification/reviewed-production-staging-status.json) likewise records a historical zero-record/`not-ready` result. Neither was rerun for this continuation: current external semantic-agent progress is unknown, and no actual staging output was inspected, semantically reviewed or admitted.

## Post-fix evidence

The [converted-content smoke](../.state/harness/verification/continuation-content-postfix-smoke.json) passed with five actual CLI staging controls. Marker-only and real-summary/missing-details cases were rejected with `fragment_proof`/exit 2; both CLI review attempts failed with exit 1. Valid prose with `description_present` and `unconfirmed` passed staging and actual CLI method previews after genuine synthetic API admission. Missing-content metadata passed staging but was rejected by API admission. Two portable subsets verified after original fixture/config/check/bundle cleanup. These are synthetic mechanical controls, not real-corpus interpretation or operator review.

Current combined offline verification is **769 passed / 0 failed / 6,451 assertions**, 68 of 71 test files: [record](../.state/harness/verification/continuation-fixes-offline.json). The three genuine HTTP files (`boundaries`, `denial-evidence`, `integrity`) remain excluded; the **743 / 0 / 6,390** [checkpoint](../.state/harness/verification/recovered-source-full-final.json) is historical. [Focused post-fix checks](../.state/harness/verification/continuation-fixes-focused.json) passed 154/0/1,031 across 10 files.

Separately, sealed v2 `report` requires exactly one `http_receipt` event per stored HTTP receipt and rejects missing/duplicate/orphan events or mismatched ID/run identity, role, phase, status, error, `bodySha256` and canonical actor. Legacy v1 retains weaker assurance. The actual [HTTP CLI smoke](../.state/harness/verification/continuation-http-postfix-smoke.json) accepted the intact sealed report and rejected a coherently resealed body/receipt with unchanged original events. It used one injected broker call and no external network/model calls; run and traffic cleanup were verified. Neither smoke establishes live-wire success, model efficacy or source semantics.

The [final release manifest](../.state/harness/verification/recovered-source-release-final.json) binds focused/combined/doctor evidence, source hashes, frozen inputs, both passed post-fix CLI smokes and the authorized agent-model settings exception. Production staging status remains uninspected in this continuation.
