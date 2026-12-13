# Private HackerOne methods and Skill+RAG

The harness can explicitly admit another AI's source-bound method candidates and retrieve their selected fields in the private Skill+RAG profile. This is an implemented data consumer, not semantic extraction, human verification, shared skill publication or an SDK/active-OMP skill installation. The [last production staging check](../.state/harness/verification/reviewed-production-staging-status.json) is historical: it recorded zero records/`not-ready`, but was not rerun in this continuation. Active external semantic-agent progress is unknown; no actual-corpus output was inspected, interpreted, reviewed or admitted here. Development fixtures are synthetic.

The only later, explicitly requested active-OMP settings exception is global `task.agentModelOverrides`, setting all nine agent types to `openai-codex/gpt-6-astra:max`. No credentials/provider configuration/skills/session/Chrome changes or restart occurred. This assistant-runtime choice is not private skill installation or a harness model experiment.

## Validate, review and select

Run from the project root after the producer has supplied actual output:

```sh
bun harness/src/cli.ts staging-check --directory research/corpus/hackerone/semantic-staging/v1
bun harness/src/cli.ts staging-review --validation <result.json> --reviewer <reviewer-id> --decision approve --note "Reference to the actual content review"
bun harness/src/cli.ts staging-admit --validation <result.json> --review <review.json> --methods <method-id-1>,<method-id-2>
```

Use 1–32 distinct exact IDs from the reviewed `h1.method_candidate` records, formatted as `mth_` plus 16 lowercase hexadecimal characters. The placeholders above are not runnable IDs or approvals. Review must concern the actual output; the harness does not perform semantic review on the operator's behalf. The receipt is an operator declaration, not authenticated reviewer identity.

Without `--methods`, admission keeps format 1 and excludes methods. Explicit selection produces format 2 with a distinct deterministic admission ID, sorted `methodIds` and admitted/excluded method counts. Unknown or unsupported requested methods fail the whole admission; none are silently dropped or regenerated.

Every declared source report needs an eligible admitted report/search card and method evidence from its selected nonempty body fragments. Private, metadata-only, external-only, insufficient or pending source content cannot supply technical support. Each declared source report must have method evidence; listing an uncited second report does not establish multiple-report support. Source records, values, evidence aliases and analyst-proposed/source-stated distinctions remain unchanged.

For converted sources, eligibility comes from the actual selected section, separately from its availability label. Empty, recognized-missing and pure external-link sections cannot verify as technical fragments, even when declared `unconfirmed`; they may still verify as metadata. Real prose including converted `unconfirmed` remains eligible. A real summary cannot validate an absent details section. Staging, admission rechecks and portable subset verification share this check; JSON/private/metadata rules, valid pins and legacy byte-proof behavior remain compatible.

The immutable private bundle includes both original-review and selected-package membership proofs, required raw sources/manifests and `private-skills/<methodId>/SKILL.md`. Each skill file is a deterministic inspection rendering of the exact approved record with canonical hashes and fenced JSON. It has no registry frontmatter, executable workflow or authority grant. Original `unreviewed/staging_only` flags remain intact; the separate receipt records operator approval. Reuse rights remain unestablished and shared publication stays disabled.

## Configure the private profile

Add these fields to a complete version-1 RunConfig:

```json
{
  "profile": "skill-rag",
  "skillIds": [],
  "hackerone": {
    "directory": "research/corpus/hackerone",
    "exclusive": true,
    "bodyAccess": "private-reference",
    "reportIds": "all-local",
    "reviewedBundle": {
      "manifestPath": "harness/reference-bundles/<admission-id>/manifest.json",
      "sha256": "<exact manifest SHA256>"
    },
    "methodIds": ["<selected-method-id>"],
    "maxSearchCalls": 2,
    "maxReadCalls": 2,
    "maxContextBytes": 8192
  }
}
```

Replace every placeholder with the actual admitted pin/selection. Methods require both the pinned reviewed bundle and explicit `private-reference` access. Ordinary report/search access still defaults to metadata-only. Admission does not edit configuration. A narrow `reportIds` list must include **every** source report of each selected method.

| Profile | H1-exclusive capabilities |
|---|---|
| Baseline | `target_request`, `propose_finding`; no H1 cache/bundle retrieval. |
| RAG | The same two tools plus `search_hackerone_reports` and `read_hackerone_report`; original/report-card references, no method views. |
| Skill+RAG | The same four tools; only explicitly selected admitted private methods can also be retrieved. |

Common comparison configuration may retain method selection in all three arms; baseline and RAG still do not expose method data. Exclusive mode opens no shared knowledge DB/context and rejects nonempty shared `skillIds`. A nonexclusive configuration can retain existing licensed shared-skill prefill as well as private lazy methods; private selections are validated before shared DB access, and shared-prefill/private-method digests remain separate.

## Lazy retrieval and limits

The model must first obtain a functional researcher target observation in the current run generation. Search can then advertise an eligible `private_method_<methodId>` section on a source-report card. A method read requires both that selected anchor report and the advertised method selection. An identity request alone is not a functional target observation.

Method reads share the ordinary defaults: **2 searches, 2 reads and 8,192 total serialized UTF-8 bytes** across raw sources, report cards and methods together. Searches stay within 2 KiB; runtime reads request 1–4 KiB, default 3,072 bytes. These limits are not exact tokenizer measurements. Reading a report overview and then a procedure uses the same two-read allowance; methods receive no extra hidden budget. Deduplication and counters persist across resume, which still requires a fresh-generation target observation.

Focus selects existing whole fields: overview contains identity/support/invariant/mechanism; reproduction contains controlled checks; conditions contains applicability/stop/capability fields; impact contains false-positive/limitation fields. Oversized items are omitted whole, with explicit omitted/unknown fields and bound cursors. A cursor binds bundle, method revision, anchor, focus and position. Full skill files, raw sources and host proofs are not automatically inserted into the model prompt.

Every source report must remain within the configured scope and pass current cache public/revision checks before advertising, reading or comparing its method. A latest primary denial/private state suppresses historical material; changed source bytes require a new review. Package/cache drift stops delivery. No current observation means the package remains explicitly historical, not freshly revalidated upstream content.

Method text grants no new actor, HTTP mutation, scope, tool, budget or finding-acceptance authority. Target findings still require the separate broker/checker/positive-negative-control path.

## Operator preview and comparison

Preview configured methods without a model, target request, credentials or RunStore:

```sh
bun harness/src/cli.ts h1-reviewed-preview --config <configured-skill-rag.json> --method <selected-method-id> --focus reproduction --max-bytes 3072
bun harness/src/cli.ts compare-plan --config <configured-skill-rag.json> --repetitions 3
```

Choose exactly one preview mode: `--query`, `--report` or `--method`. Method preview requires Skill+RAG and a configured selected method, checks all its source reports and uses its first declared report as the anchor. Baseline returns before archive access; RAG does not expose methods. `--limit` is search-only; focus/cursor are read-only options. Compact output reports nested `resultBytes` separately from whole-envelope `previewBytes`, excluding the final stdout LF. Preview grants no research observation, model-tool or budget authority.

`compare-plan` validates all private arms and pins source/method/skill digests without opening shared SQL. Actual `compare` uses the explicitly configured model/target and budgets; the placeholders here supply neither access nor a real experiment. Profile rotation, target/account/control budgets, state/reset contracts and honest partial results remain common across arms.

## Portable proof and holdout

New original-generation runs configured with method IDs bind protocol 3. Available method reads preserve `evidence/h1-methods/<result-sha256>.proof.json`. The checker verifies copied approvals, both record membership roots, full method source-report closure, exact fragment/source bytes and exact private skill rendering, then reconstructs the bounded method view. Verification needs no live cache, bundle/staging directory, target or model. Unavailable/already-delivered messages are not newly verified method reads.

Reports separate `rawAvailableReadsVerified`, `reviewedAvailableReadsVerified` and `methodAvailableReadsVerified`. Source semantics, current upstream state and finding proof remain false. Existing protocol-1/2 and pre-protocol runs keep their original assurance; resume cannot silently upgrade them. Host proof size/structure/decoded-byte limits apply before available delivery as well as on verification. A compact subset uses one deterministic paired search card per required report while preserving explicitly requested evidence; older complete search-variant proofs remain accepted.

Sealed v2 reports also reconcile every stored HTTP receipt with exactly one `http_receipt` event, rejecting missing/duplicate/orphan events or mismatched ID/run identity, role, phase, status, error, `bodySha256` or canonical actor. Legacy v1 retains its weaker assurance. This is local evidence consistency, not a signature or target-finding proof.

Evaluation holdout checks exact selected method text, notes/context and rendered skill hashes, including trim/CRLF variants, under the same source/scope policy. It does not detect all semantic/paraphrase contamination or establish methodological correctness.

Focused synthetic checks cover bundle admission/compatibility, runtime gates/budgets, protocol-3 forgery controls and an actual-SDK three-arm comparison. They establish mechanical integration only. Actual report interpretation, operator approval/admission of that output, live HTTP verification and real model efficacy remain separate work; current external producer progress was not inspected. See [completion audit](COMPLETION_AUDIT_CONTROLS.md), [reviewed references](REVIEWED_REFERENCES.md) and [reference assurance](H1_REFERENCE_EVIDENCE.md).

The historical, pre-fix [durable CLI/SDK smoke](../.state/harness/verification/h1-private-method-smoke-current.json), experiment `experiment_ba5589318b434c6891ca7a36488f8c12`, completed all three arms with 2/4/4 scripted callbacks, three injected GET observations, a card read in RAG and a method read only in Skill+RAG. Every run's event/record seals passed. Credential-free method preview and portable report verification after original staging/package removal passed; shared SQL creation, actual inference/network calls, accepted findings and actual-corpus interpretation/admission were zero.

The current combined offline run passed **769 tests / 0 failures / 6,451 assertions**, executing 68 of 71 available test files: [record](../.state/harness/verification/continuation-fixes-offline.json), `verification_4867cb4cf6854dd88c9035ac75e9846d`. The three genuine HTTP files (`boundaries`, `denial-evidence`, `integrity`) remain excluded. The **743 / 0 / 6,390** result is the [pre-fix historical checkpoint](../.state/harness/verification/recovered-source-full-final.json), not current evidence. These are selected-test results, not instrumented line/branch coverage, real HTTP success or scientific model evaluation.

The post-fix [converted-content smoke](../.state/harness/verification/continuation-content-postfix-smoke.json) exercised five actual CLI staging controls: marker-only and real-summary/missing-details cases failed with `fragment_proof`/exit 2 and their CLI reviews failed with exit 1; real prose with `description_present` and `unconfirmed` passed actual CLI method previews after synthetic API admission; missing-content metadata passed staging but API admission rejected it. Two portable subsets verified after original fixture/config/check/bundle cleanup. The [HTTP smoke](../.state/harness/verification/continuation-http-postfix-smoke.json) separately verified CLI report success and rejection of a coherently resealed receipt contradicting its unchanged event. Both are synthetic/injected evidence, not real-corpus review, target traffic or actual model inference.

The [final release manifest](../.state/harness/verification/recovered-source-release-final.json) binds focused/combined/doctor evidence, source hashes, frozen inputs, both passed post-fix CLI smokes and the authorized agent-model settings exception. No real HTTP, model efficacy or actual-corpus semantic assurance is inferred from these synthetic controls.
