# Private reviewed HackerOne references

This is the handoff from another AI's staging output to bounded reference retrieval. It does not interpret the raw reports, publish a shared corpus or modify the active OMP. Report/search data uses format 1; explicitly selected private method data uses [format 2](PRIVATE_METHODS.md) and is never installed in SDK/OMP skill registries; operator report exclusions use format 3. An operator declaration remains separate from authenticated human review and independently established semantic correctness.

## Operator workflow

Run commands from the project root with the project harness CLI:

```sh
bun harness/src/cli.ts staging-check --directory research/corpus/hackerone/semantic-staging/v1
bun harness/src/cli.ts staging-review --validation <result.json> --reviewer <reviewer-id> --decision approve --note "Reference to the actual review"
bun harness/src/cli.ts staging-admit --validation <result.json> --review <review.json>
```

Only use `approve` after reviewing the actual output. The harness does not perform that review on the operator's behalf. Missing inventories remain `not-ready`; invalid or changed inputs cannot be admitted. Old validation receipts without record membership roots require a new validation and review. An empty eligible selection is rejected.

Admission creates an immutable private package under `harness/reference-bundles/`. It selects eligible report/search cards and their source/evidence dependencies. Private, metadata-only, pending or otherwise unsupported report content does not become a technical reference. Without `--methods`, format 1 still excludes methods. Explicit method selection creates format 2 with complete source-report/body evidence and inspectable private skill artifacts; [method workflow](PRIVATE_METHODS.md). Original record values and their `unreviewed/staging_only` declarations are preserved; the separate operator receipt records the review decision.

### Operator exclusions (format 3)

Reports with known, unrepairable defects can be kept out of an admission without touching the producer's immutable records:

```sh
bun harness/src/cli.ts staging-admit --validation <result.json> --review <review.json> [--methods <mth-id,...>] --exclusions <h1-admission-exclusions.json>
```

The file is `{"schemaVersion": 1, "kind": "h1-admission-exclusions", "reports": [{"reportId": "...", "reason": "operator-..."}]}`; other per-entry fields (batch, review file, why) are kept for the operator and ignored by admission. Each reason must start with `operator-`, report IDs must be unique, and every listed report must otherwise be admissible; a stale or unknown entry, or excluding a selected method's source report, fails the admission. The manifest becomes format 3: it records the sorted `exclusions`, counts each reason in `selection.excludedByReason`, and derives the admission ID from format version, staging digest, review SHA, method selection and exclusions. Loaders and portable-subset verification reject a format-3 package whose operator reasons do not match its counts or that contains an excluded report's inventory, report card or search card. Formats 1 and 2 keep their exact bytes and identities.

A package's members are bounded to 1 GiB in total (64 MiB per member, 200,000 records); the loader reads all members into memory. The 1,717-batch corpus needs about 520 MiB, of which per-record membership proofs are more than half.

Admission does not edit any RunConfig. Select the returned manifest and exact SHA256 explicitly:

```json
{
  "hackerone": {
    "directory": "research/corpus/hackerone",
    "reportIds": "all-local",
    "bodyAccess": "private-reference",
    "reviewedBundle": {
      "manifestPath": "harness/reference-bundles/<admission-id>/manifest.json",
      "sha256": "<exact manifest SHA256 from admission>"
    },
    "maxSearchCalls": 2,
    "maxReadCalls": 2,
    "maxContextBytes": 8192
  }
}
```

The placeholder values above are not runnable pins. Keep `bodyAccess` at its default `metadata-only` when only search cards are needed. A pin never grants source network access, target permissions, shared publication rights or a new tool. Baseline does not instantiate retrieval. Exclusive HackerOne Skill+RAG requires explicit admitted `hackerone.methodIds`, private-reference access and empty shared `skillIds`; [configuration](PRIVATE_METHODS.md#configure-the-private-profile).

## Operator preview

Use the configured private bundle without starting a model or target run:

```sh
bun harness/src/cli.ts h1-reviewed-preview --config <configured-run.json> --query "search terms" --limit 3 --max-bytes 2048
bun harness/src/cli.ts h1-reviewed-preview --config <configured-run.json> --report <report-id> --focus overview --max-bytes 3072
bun harness/src/cli.ts h1-reviewed-preview --config <configured-skill-rag.json> --method <selected-method-id> --focus reproduction --max-bytes 3072
```

Choose exactly one of `--query`, `--report` or `--method`. `--limit` applies only to search; `--focus` and `--cursor` apply only to report/method reads. Method preview requires Skill+RAG and explicit selected method IDs, validates every source report and anchors on the first declared one. The preview uses the same configuration pin, report allowlist, current source/public/revision checks and whole-field byte limits. Metadata-only remains the default; reading derived fields requires `bodyAccess: "private-reference"` in that configuration, with no CLI access override. Baseline is refused before cache or bundle loading. This operator diagnostic creates no RunStore, target receipt or model call; it does not satisfy a research run's functional-target-observation gate or establish a finding.

Search defaults to 3 cards and a 2,048-byte result limit (allowed: 1–5 cards, 256–2,048 bytes). Reads default to 3,072 bytes, with a 1,024–4,096-byte limit. Output is compact JSON: `resultBytes` counts the nested result, `maxResultBytes` is its configured cap, and `previewBytes` counts the whole operator envelope as serialized UTF-8, excluding the final stdout LF. Envelope overhead is separate from the result limit.

## Runtime behavior and cost

The existing `search_hackerone_reports` and `read_hackerone_report` tools are used. A functional researcher target observation in the current run generation is required before retrieval. A report must be selected from search before reading. The reader prefers eligible approved cards and advertises `reviewed_report_0`; original JSON/MD/TXT sections remain available through their existing IDs.

The same durable search/read call limits and serialized UTF8 byte allowance cover original sources, report cards and private methods together: defaults are 2 searches, 2 reads and 8,192 bytes. Search envelopes stay within 2 KiB; run reads stay within the requested 1–4 KiB. These are byte limits, not tokenizer-exact token estimates. The model sees selected whole fields, their declared basis, unknown/omitted fields and compact evidence hashes. Host proof/skill files and original sources are not inserted into model context.

Focus selects overview, reproduction, impact, or conditions fields. Oversized facts are omitted whole; their text is not cut into a statement with a different meaning. Bound cursors page through whole fields and cannot be reused with a different bundle, report-card revision, or focus. Repeated views are deduplicated across resume. All references remain untrusted data and cannot establish a target finding.

An existing newer primary cache observation takes precedence over historical approved material: unavailable/private content is withheld, and a different source hash requires a new review. A converted cache revision must also match the approved source set. Changed cache/package fingerprints fail the run before reference delivery. With no current cache observation, the approved package retains its explicitly historical source status.

## Portable verification

Validation binds exact canonical records through a deterministic Merkle root and count. Operator review binds that validation's original bytes. Admission adds membership in the selected package as well as in the reviewed original staging set. These are local integrity links, not remote signatures or protection against a privileged writer replacing every local trust anchor.

A selected available read copies a proof snapshot under `evidence/h1-reviewed/<result-sha256>.proof.json`. It contains the exact approved records, original source bytes, source manifests, approval bytes and membership proofs needed by the independent checker. The host snapshot is bounded to 128 MiB, with bounded Base64 decoding and aggregate decoded bytes; the model payload retains its much smaller shared context limit.

New report-bundle runs bind protocol 2; runs configured with private method IDs bind protocol 3. `verifyRun` reconstructs derived views from sealed copied evidence without the original staging directory, raw-download files, bundle directory, current cache, model or target. Protocol 3 additionally validates selected method scope/profile, exact private skill bytes and full source-report closure. Reports expose separate raw/card/method verified-read counts. Earlier protocols retain their original assurance; a missing or incompatible binding cannot silently upgrade or downgrade them.

The evaluation holdout guard includes admitted derived fact values/notes, searchable card fields and selected private method/skill/context values using exact hashes, including trim and CRLF variants. It does not establish semantic or paraphrase deduplication. Ground-truth manifests must remain outside the raw cache and selected reviewed package.

Schema/provenance success, operator approval, reference admission, independent byte verification, semantic correctness, current upstream disclosure, and accepted target vulnerability evidence are distinct states. Source rights remain unestablished and shared publication stays disabled.
