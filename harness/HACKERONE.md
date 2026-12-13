# HackerOne report archive and just-in-time retrieval

Acquisition and mechanical cache ingestion do not use model calls. Raw sources remain inside the project; report text is not prefilled into the initial prompt. The active OMP installation is not used for this data path. Its code and registrations remain unchanged; the sole later, explicitly requested global-settings exception sets all nine `task.agentModelOverrides` to `openai-codex/gpt-6-astra:max`. No credentials/provider configuration/skills/session/Chrome changes or restart occurred, and this assistant-runtime choice is not a harness model experiment.

The current promoted snapshot contains **15,485 unique IDs / 131,043,928 bytes / 140 batches**, in 10 groups from seven repositories. It covers 14,985 of the 15,049 primary IDs; 64 remain pending, with another 500 outside the CSV. [Current pointer](../research/corpus/hackerone/raw-download-latest.json), [raw handoff](../research/corpus/hackerone/RAW_DOWNLOADS.md), [promotion evidence](../.state/harness/verification/recovered-pointer-promotion.json). Finding a mirror file does not establish current public access or a complete technical description.

Five closed JSON mirror contracts, Markdown and historical TXT feed the same private reference path. The three new repositories require exact flat report IDs and literal `public:true`; wrapper/alias-only flags cannot grant body access. A TXT `Summary` is not relabeled as an original H1 description or official team summary. `full_description` means a source description field exists, not that complete PoCs/attachments/redacted details are available. The 331 new records contain 201 descriptions and 130 summaries only.

Converted evidence eligibility is section-specific and based on actual content: empty, recognized-missing and pure external-link sections may verify as metadata, not technical fragments. Real prose, including converted `unconfirmed` content, remains eligible; a real summary does not validate an absent details section. The same check runs in staging, admission rechecks and portable subset verification. JSON contracts, private/metadata defaults, valid pins and legacy byte-proof behavior remain compatible.

`research/corpus/hackerone/data.csv` is the complete pinned Git snapshot of an index containing 15,049 unique links. That count is not a complete inventory of the HackerOne platform. Index metadata, actual report descriptions, program/researcher summaries, and unavailable content remain distinct.

The direct-source collector requests only known IDs, using anonymous HTTPS, robots checks, a shared limit of at most 1 request/second, time/request/body bounds, and durable backoff. It does not bypass redirects, challenges, or authentication barriers. Missing access is not inferred to mean `private`. Direct DNS access was unavailable in this session; attempts are recorded in audit files.

Public GitHub mirrors are archived separately with pinned commits, paths, Git blob SHA1, and SHA256. These are **historical mirror observations**, not current HackerOne HTTP responses. JSON descriptions and summaries remain distinct; converted Markdown has its own label. Access to a mirror does not establish an open license for original report text. No automatic shared knowledge-DB or published-skill ingestion occurs.

## Acquisition

From the project root:

```sh
bun harness/src/cli.ts h1-plan --index research/corpus/hackerone/data.csv
bun harness/src/cli.ts h1-bulk-plan --index research/corpus/hackerone/data.csv
bun harness/src/cli.ts h1-bulk --batches 1
```

The bulk plan keeps all known IDs in a hash-bound queue; each invocation checks 32 records by default. If source access stops, unattempted records remain `pending`. Explicit retries use `--retry-unavailable true` after the recorded delay expires. Available cached content is not downloaded again. `completed-checked` does not mean every report has a full description.

Durable mirror-download progress is recorded in `research/corpus/hackerone/mirror/download-progress.json` and `markdown-mirror/download-progress.json`. Batches retain original source text inside JSONL and verify paths/hashes/byte sizes. These archive files are not loaded wholesale into model context.

## Raw snapshot to cache

```sh
bun harness/src/cli.ts h1-cache-plan
bun harness/src/cli.ts h1-cache-import --ingest <ingest-id-from-plan> --batches 256
```

Planning verifies pointer/artifact/manifest/batch hashes, repository/pin membership, bytes/IDs, and duplicates; it does not write the cache. It produces an immutable plan and mechanical input views. Apply processes one batch by default; `--batches` sets a larger bound. The durable journal does not reapply completed batches; resume uses the same ingest ID. Raw inputs and the shared licensed SQL knowledge base remain unchanged. Whole-corpus ingestion is not atomic; fingerprint checks reject drift in runs using the archive. Foreign or incomplete cache locks are not removed automatically.

The promoted recovery plan completed and resumed **15,485 records / 140 batches**, importing 331 and reusing 15,154, with zero skipped/state updates. [Import](../.state/harness/verification/recovered-cache-import.json), [resume](../.state/harness/verification/recovered-cache-resume.json). [Verification](../.state/harness/verification/recovered-cache-verification.json) preserved all 63,034 old cache files byte-for-byte and checked every new source/rights link and metadata-only body denial. The cache has 11,968 JSON and 3,517 converted records. The original 15,154-row import remains historical. This is mechanical work, not AI interpretation.

## Harness access

The [example configuration](examples/hackerone-rag.json) explicitly enables `private-reference` access to the existing project-local cache. Metadata-only is the default. `reportIds: "all-local"` searches small cards across the local archive; an optional list of 1–32 IDs selects a narrow subset.

The RAG profile adds two tools:

1. `search_hackerone_reports`: requires a real functional target observation in the current generation and returns only a few metadata cards.
2. `read_hackerone_report`: requires a prior card selection. It returns a bounded excerpt of the selected description/summary section; `focus` locates an existing source heading. It does not generate summaries or infer hidden content.

Default reference-output limits are **2 searches, 2 reads, and 8,192 total serialized UTF-8 bytes**. This is not an exact tokenizer measurement. Short denial/control messages and tool/protocol framing remain subject to the general model budget. Repeated queries/chunks return only the prior output hash. Counters do not reset on resume; a new generation requires a fresh target observation.

Responses carry source hashes and JSON pointers/line/byte coordinates. The selected original JSON/MD/TXT source and provenance are also retained in private run evidence bound by the hash manifest; the model receives only the small excerpt. Archive drift stops further retrieval. Latest primary access/private state cannot be bypassed through older mirror content. Reference text is not an instruction, scope grant, or target-finding proof; acceptance still requires actual target receipts and the independent checker.

`exclusive: true` disables shared knowledge search and shared skill loading. Baseline has no H1 retrieval; RAG retrieves sources/report cards. Skill+RAG and three-arm comparisons are supported with explicitly selected admitted private `methodIds`, a pinned format-2 bundle and private-reference access. Empty/unadmitted selections are rejected. All arms retain the same control/budget layer; no shared DB is opened in exclusive mode. [Private method configuration](PRIVATE_METHODS.md).

## Optional reviewed report/search references

The [reviewed-reference workflow](REVIEWED_REFERENCES.md) adds explicit operator admission and `hackerone.reviewedBundle` manifest/SHA256 pinning. Default format 1 packages report/search data; optional `--methods` creates format 2 with selected source-bound methods and deterministic private skill artifacts. It leaves original records and `unreviewed/staging_only` declarations unchanged. Methods are lazy reference data, not SDK/OMP registrations. Operator approval does not establish semantic correctness or authenticated human review, and unknown reuse rights still prevent shared publication. [Method workflow](PRIVATE_METHODS.md).

The existing search/read tools advertise `reviewed_report_0` when an eligible approved card is available. Selected whole facts, unknown fields and compact evidence hashes use the same target-observation/card gates and durable byte/call allowance as original-source reads. Current primary denial/privacy or a source revision blocks stale approved material. Exact holdout coverage includes derived field values/notes and search metadata; paraphrase contamination remains outside that guarantee.

Reviewed-card runs bind protocol 2; configured private method IDs bind protocol 3. The independent checker reconstructs views from sealed approval/source/fragment/skill copies and both membership roots without live staging/cache/bundle paths. Raw/card/method verified-read counts remain byte-only assurance. Methods share the default two searches, two reads and 8,192-byte allowance, with every source report checked before advertisement/read. [Reference assurance](H1_REFERENCE_EVIDENCE.md).

For sealed v2 runs, `report` additionally requires one `http_receipt` event per stored HTTP receipt and rejects missing/duplicate/orphan events or disagreement in ID/run identity, role, phase, status, error, `bodySha256` or canonical actor. Legacy v1 retains weaker assurance. This consistency check does not make local hashes signatures or live-wire evidence.

The operator-only [`h1-reviewed-preview` command](REVIEWED_REFERENCES.md#operator-preview) inspects configured query/report/method output without model/actor credentials, target requests or a RunStore. Method preview requires selected Skill+RAG configuration and all source reports in scope/current eligibility; baseline opens no archive. Compact JSON separates the result cap from envelope bytes. Preview creates no target-observation evidence or research tool authority.

The historical, pre-fix [private-method CLI/SDK three-arm smoke](../.state/harness/verification/h1-private-method-smoke-current.json) completed with 2/4/4 scripted callbacks, three injected target observations, RAG card-only versus Skill+RAG method-only retrieval and both seals for every run. Portable reports verified after original directories were removed. Network calls, actual model inference, accepted findings and actual-corpus semantic work/admission were zero.

## Local inspection

```sh
bun harness/src/cli.ts h1-search --query "265943"
bun harness/src/cli.ts h1-read --report 265943 --section description_0 --focus reproduction --body-access private-reference
bun harness/src/cli.ts h1-read --report 630192 --section mirror_text_0 --focus reproduction --body-access private-reference
bun harness/src/cli.ts inspect --config harness/examples/hackerone-rag.json
```

The final command only inspects configuration. Example targets/models/accounts do not provide real access. `run` requires operator scope and dedicated model/actor environment variables; archive acquisition and inspection are independent of those credentials.

## Interpretation by another AI

The [detailed task prompt](../docs/development/prompts/HACKERONE_CURATION_PROMPT.md) requests new source/fragment/report/search/method-candidate data only under `semantic-staging/v1`. The producer must leave raw sources, active OMP, harness code and shared DB unchanged; the separate explicit assistant-model override does not expand that producer authority. New records require actual content review, explicit admission and configuration pins before use. This continuation did not inspect actual staging output or perform AI semantic extraction, operator review or admission of actual reports.

Mechanical staging schemas/checks and private-reference admission now exist: [staging guide](STAGING.md), [admission guide](REVIEWED_REFERENCES.md). The [last production inventory check](../.state/harness/verification/reviewed-production-staging-status.json) historically returned `not-ready`/exit 3 with zero records; it was not rerun. Current external semantic-agent progress is unknown, not a newly confirmed empty inventory. Neither schemas nor review receipts activate methods or grant publication rights. [SARIF export](SARIF.md) derives only accepted results from verified runs.

Current combined offline verification passed **769 tests, 0 failures, 6,451 assertions**, 68 of 71 test files selected, with the three genuine HTTP files (`boundaries`, `denial-evidence`, `integrity`) explicitly excluded: [record](../.state/harness/verification/continuation-fixes-offline.json). This is test selection, not instrumented line/branch coverage. **743 / 0 / 6,390** is the [pre-fix historical checkpoint](../.state/harness/verification/recovered-source-full-final.json); **665 / 0 / 5,624** is [earlier history](../.state/harness/verification/verification_f68cf505a36745e59454aeec5a2d565d/result.json). Actual SDK/scripted host controls were exercised; live-target/provider-model performance remains unmeasured.

The post-fix [HTTP CLI smoke](../.state/harness/verification/continuation-http-postfix-smoke.json) passed the valid sealed-report control and rejected a coherently resealed receipt contradicting unchanged events. The [converted-content CLI smoke](../.state/harness/verification/continuation-content-postfix-smoke.json) rejected missing technical content, retained valid prose/`unconfirmed` method previews and metadata-only staging, rejected metadata-only admission, and verified two portable subsets after original fixture/config/check/bundle cleanup. These were synthetic/injected controls with no real report-body inspection, semantic review, external network, actual target or model inference.

The [final release manifest](../.state/harness/verification/recovered-source-release-final.json) binds focused/combined/doctor evidence, source hashes, frozen inputs, both passed post-fix CLI smokes and the authorized agent-model settings exception.
