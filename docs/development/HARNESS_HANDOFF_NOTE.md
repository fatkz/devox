# Harness continuation handoff — 2026-10-26

Read this file first, then the current sections of [NOTLAR.md](NOTLAR.md). Continue from the on-disk state; do not reconstruct the old chat. The user requested this handoff for another development agent. The project is `/Users/devo/Desktop/bitirme`; there is no root Git repository.

## User constraints and work ownership

- Develop only this project's isolated harness. The original no-active-OMP-change boundary was narrowly amended by the user's later explicit request: only global `task.agentModelOverrides` was changed, setting all nine CLI agent types to `openai-codex/gpt-6-astra:max`. No credentials, provider configuration, skills, session or Chrome profile changed, and no restart occurred. This development-agent override is not a harness model experiment or permission for further global changes. Keep harness code, dependencies, HOME, cache, temporary files and runs inside the project.
- GPU/Colab/H100 work is suspended. Do not start GPU jobs or paid/live-provider experiments without the actual dedicated prerequisites.
- The user has now given [the completed producer prompt](deliverables/prompts/HACKERONE_ANLAMLANDIRMA_PROMPTU.md) to a separate agent for HackerOne semantic interpretation. That agent owns `research/corpus/hackerone/semantic-staging/v1`. Do not duplicate its interpretation, overwrite its files or assume its output has finished.
- Preserve the handed-off prompt and raw snapshot below while that agent works. Newly discovered source candidates stay outside that generation until a deliberate later integration.
- Authored Markdown is English. Preserve canonical filenames, literal IDs/schema/DB codes, source hashes, raw/vendored/sealed data and original report bytes.
- Raw acquisition and mechanical schema/provenance/hash checks are permitted. Do not read whole report bodies into the development context, execute source PoCs/attachments, infer methods from titles, or publish unknown-rights H1 material into shared SQL/skills.

## Implemented and exercised

1. Separate Bun CLI, versioned RunConfig and project-pinned OMP SDK **18.12.6**. Actual SDK protocol tests exercise a fixed allowlisted tool registry; no general shell/browser/scanner is exposed.
2. Target origin/path/method/DNS controls, redirect denial, shared SQLite traffic/run quotas, durable model token/cost reservations and optional wall-clock limits. Unknown usage stays reserved.
3. Owned actors, identity/tenant/role observations, login/refresh/logout/expiry, redaction, workflows/captures, mutation intent and no blind replay after uncertain side effects. Resume uses leases, generations and stale-state checks.
4. Persistent HTTP/tool records, event/record/file seals, independent checker, negative controls, selected before/after state, explicit loopback reset, partial coverage and SARIF export. The two confirmed continuation defects are now corrected at engineering level, with the post-fix evidence and limits below.
5. A licensed shared pilot: **380 source inventory rows, 2,651 items, 13 actual documents, 13 extractions, 4 published methods**. Inventory is not a collected-document count. Human verification flags remain zero.
6. Private H1 raw ingestion/resume, metadata-first search and bounded lazy reads after target observations; shared read/call budgets, holdout checks and exact source/cache pins.
7. Six external-producer record schemas, staging checks, explicit review receipts, immutable admission, source/card/method proofs and portable evidence verification. Format 2 supports selected private methods and inspectable private `SKILL.md` data artifacts. Methods are exposed only to Skill+RAG; no global skill installation occurs.
8. Baseline/RAG/Skill+RAG orchestration, operator-only credential-free preview, actual CLI/pinned-SDK scripted smoke and independent portable report reconstruction. Scripted callbacks are not actual LLM inference or measured method effectiveness.

Relevant guides: [delivery](harness/DELIVERY.md), [private methods](harness/PRIVATE_METHODS.md), [original requirement audit](harness/COMPLETION_AUDIT.md), [raw data handoff](research/corpus/hackerone/RAW_DOWNLOADS.md), [master report](PROJE_MASTER_RAPORU.md).

## Frozen handoff inputs

| Input | SHA256 |
|---|---|
| `deliverables/prompts/HACKERONE_ANLAMLANDIRMA_PROMPTU.md` | `595a988b96d76d55421c22a8e69d30d9a6c739fe27526d5188b59fc3e06ce8ec` |
| `research/corpus/hackerone/raw-download-latest.json` | `2f0049b708109e0ddefa2d9051c4dd71383c3b9bb6b225617ae9022a3b366b05` |
| `research/corpus/hackerone/raw-download-recovery-final.json` | `69930173ae975b4d97a2cabf7920fe4a641b8b23216b4854131f75e8ea5d1657` |

The [post-fix input-binding record](.state/harness/verification/continuation-fixes-input-binding.json) confirms these frozen hashes are unchanged and binds stable source/test/helper/package/lock inputs before and after common verification. The English prompt is 403 lines and defines exact file paths, six output types, source/fragment/hash rules, missing/private/summary distinctions and token-saving retrieval. Its previous version is retained as `HACKERONE_ANLAMLANDIRMA_PROMPTU_PRE_RECOVERY.md`.

The frozen archive contains **15,485 unique IDs, 131,043,928 original mirror bytes, 140 batches, 10 groups and 7 repositories**. It covers **14,985/15,049** primary-index IDs; **64 remain not_downloaded** in this snapshot, and 500 archived IDs are outside the primary index. This is not all of HackerOne or a full original description for every ID.

The last recovery added 331 records: 201 with descriptions and 130 summary-only. Private cache ingestion completed with 331 imported, 15,154 reused and zero skips/state updates. All 63,034 previous cache files remained byte-identical. No shared SQL or semantic extraction was performed by that integration.

## Last completed verification

- [Post-fix focused result](.state/harness/verification/continuation-fixes-focused.json): **154 passed, 0 failed, 1,031 assertions; 10 files; exit 0**.
- [Post-fix common offline result](.state/harness/verification/continuation-fixes-offline.json): **769 passed, 0 failed, 6,451 assertions; 68 of 71 files; exit 0**, `verification_4867cb4cf6854dd88c9035ac75e9846d`. The three unchanged real HTTP suites remain excluded: `boundaries.test.ts`, `denial-evidence.test.ts`, `integrity.test.ts`. Line/branch coverage is not measured.
- [Actual post-fix CLI doctor](.state/harness/verification/continuation-fixes-doctor.json) reports ready with SDK packages pinned to **18.12.6**, no credentials and zero model/target calls. It is a local pin/readiness check, not provider authentication or live-target proof.
- [Input binding](.state/harness/verification/continuation-fixes-input-binding.json) records unchanged source/tests/helpers/package/lock during common verification and the three unchanged frozen handoff hashes. This is an executed checkpoint binding, not a new claim of signed or remote attestation.
- [Earlier 743-test result](.state/harness/verification/recovered-source-full-final.json) and [full-mode attempt](.state/harness/verification/recovered-source-full-mode-attempt.json) are historical: full mode was **environment-blocked, exit 3, EPERM**, and ran only the offline fallback. Full mode was not rerun for these fixes; no new wire success is claimed.
- [Post-fix actual CLI HTTP smoke](.state/harness/verification/continuation-http-postfix-smoke.json): positive `report` exit 0 with both seals true; coherently changed body/DB/file/manifest records with unchanged original events were rejected with exit 1, `HTTP receipt/event mismatch`. One injected broker call, zero external network/model calls; owned run/fixture and traffic rows were cleaned.
- [Post-fix converted-content smoke](.state/harness/verification/continuation-content-postfix-smoke.json): five actual CLI staging controls. Marker-only and real-summary/missing-details cases failed `staging-check` with exit 2 / `fragment_proof`, and CLI approval failed with exit 1. Valid prose with either `description_present` or `unconfirmed` passed staging and actual CLI method previews after synthetic API review/admission. Missing-section metadata passed staging but API admission rejected the empty eligible subset. Two portable subsets verified through the API after original fixture/config/check/bundle cleanup. This is generated-fixture eligibility/byte-proof evidence, not actual content review or corpus admission.
- [Consolidated post-fix release](.state/harness/verification/recovered-source-release-final.json) binds both fixes, focused/common/doctor results, 140 stable source/test/helper/package/lock hashes, frozen handoff inputs and both passed CLI smoke records. Temporary smoke drivers were removed after execution; retained JSON, permanent regressions and historical reproductions remain. The release explicitly preserves live HTTP/provider/semantic/GPU limits and the narrow global agent-model authorization exception.
- Historical [private three-arm CLI/SDK smoke](.state/harness/verification/h1-private-method-smoke-current.json) used scripted callbacks 2/4/4 and three injected observations; historical [recovered-source SDK byte smoke](.state/harness/verification/recovered-json-sdk-smoke-current.json) used six scripted callbacks and two verified raw-reference reads. Neither is a post-fix run, actual inference, live HTTP evidence or measured method effectiveness.
- Actual other-AI staging was absent at the earlier completed check. The user has since started another agent; present progress is **unknown and not rechecked here**. Do not overwrite it or continue reporting zero records.
- The two engineering defects are closed by the implementation and regressions below; the overall research objective is not claimed complete.

## Latest continuation checkpoint

- The user requested parallel development. The first two task-agent and two reviewer-agent attempts failed before any edits with provider `403` / `TOP_UP`. After the narrowly authorized global CLI agent override, Astra development agents ran. These tool-provider failures and model selection are separate from harness target/provider experiments.
- **HTTP event/receipt reconciliation — corrected:** sealed v2 verification now requires exactly one `http_receipt` event per stored HTTP receipt and rejects missing, duplicate or orphan events. It compares receipt ID/run identity, role, phase, status, error, `bodySha256` and canonical actor. Regressions reject body/file/DB resealing that contradicts the original event, each changed bound field and broken event cardinality; successful, denied and failed receipts remain linked across resume. Legacy v1 records deliberately retain weaker assurance. The [control review](harness/CONTINUATION_REVIEW_CONTROLS.md), [reproduction script](.state/harness/verification/continuation-http-event-repro.ts) and [pre-fix result](.state/harness/verification/continuation-controls-repro.json) remain historical evidence of the original defect, not the fixed behavior.
- **Converted H1 content gate — corrected:** `h1-staging-source.ts` now classifies the actual cited converted section separately. Empty sections, recognized missing-content markers and pure external links cannot verify as technical fragments; they may remain metadata. The shared check applies to staging, fresh admission recheck and portable subset verification. Real converted prose, including `unconfirmed` sources, remains valid; a real summary does not validate absent details. JSON/private controls, valid pins and legacy byte-proof behavior remain intact. Regressions cover marker-only staging/method denial, rejection of old claimed approval, summary/detail separation, metadata-only preservation and valid prose/summary admission. The [H1 review](harness/CONTINUATION_REVIEW_H1.md), [reproduction script](.state/harness/verification/continuation-md-unconfirmed-repro.ts) and [pre-fix result](.state/harness/verification/continuation-md-unconfirmed-result.json) remain historical. No actual report interpretation, semantic review or admission was performed.
- **Raw metadata search completed:** [search ledger](.state/harness/verification/remaining64-exact-url-search.json) records 64 successful queries, 154 retained metadata locations and four exact-ID Markdown candidates: **1795197, 2233480, 2265400, 2583500**, repository `bugbountywithmarco/bugbounty-disclosed-reports`, indexed commit `b6c76d1437e08a0ef77b7fbed612791c71cc4aa5`. [Frozen acquisition checkpoint](.state/harness/verification/remaining64-acquisition-checkpoint.json): **zero body fetches, zero raw candidate files, no network work in flight**. Commit/tree/blob/size/license/header contracts remain unverified. These candidates are **not** in the handed-off snapshot or cache.
- An initial metadata parser used an unavailable V8 `URL` global and discarded locations. That false-zero result was withdrawn; the corrected complete ledger uses durable per-query metadata files and preserves retry history. Do not repeat the invalid zero-candidate conclusion.
- **Permanent regression coverage:** 26 added cases across `report-offline.test.ts`, `h1-staging-source.test.ts` and new `h1-converted-content.test.ts`, using a synthetic converted-source helper, are included in the focused and common results above. No new acquisition, raw/cache/snapshot/prompt/staging changes or actual harness target/model/GPU run accompanied these fixes.

## Resume in this order

1. Coordinate with the separate semantic producer and obtain a stable completed output set before checking it. Its current progress is unknown; preserve its ownership and frozen prompt/raw generation rather than restarting interpretation.
2. Mechanically run `staging-check` on that stable output, resolve reported errors, then obtain an actual independent content review before any explicit review/admission receipt. Schema validity and source-byte verification are not semantic approval. Follow the private-method guide for eligible report/search data and explicitly selected methods.
3. Keep raw candidates **1795197, 2233480, 2265400, 2583500** separate from the active generation. Exact source/tree/Git/UTF-8/canonical-ID, size, license metadata and format contracts must be checked before considering acquisition, a closed adapter or a new snapshot. No new body acquisition has occurred.
4. Preserve the [consolidated post-fix release](.state/harness/verification/recovered-source-release-final.json), its input bindings, passed synthetic CLI smoke JSON and historical reproductions. Older smoke/release artifacts remain historical; the current release is engineering evidence, not whole-project or scientific completion.
5. Real HTTP and actual provider/model experiments still need an environment allowing loopback plus dedicated authorized target/account/model configuration and budget. Do not rerun unchanged environment-blocked full mode merely to increase test counts. Never use active OMP credentials as a substitute. GPU remains suspended.

From the project root:

```sh
/Users/devo/.bun/bin/bun harness/src/cli.ts doctor
/Users/devo/.bun/bin/bun harness/src/cli.ts verify --mode offline
/Users/devo/.bun/bin/bun harness/src/cli.ts staging-check --directory research/corpus/hackerone/semantic-staging/v1
```

The last command is appropriate only after the producer has finished a stable output set. The completed offline suite need not be repeated without a relevant input change. Follow the existing private-method guide for real review/admission; do not create approval merely because files exist. The authorized agent-model override is the sole global-settings exception: do not make further global OMP changes, regenerate raw bytes or resume a mutable snapshot-promotion script blindly.

## Honesty and provenance notes

The previous recovery review accidentally used a broad search glob that returned raw report text. It was stopped, narrowed and recorded in `RECOVERED_SOURCE_INTEGRATION_REVIEW.md`; no report interpretation, source execution or semantic output followed. Do not make a global claim that source bodies never entered tool output. The initial recovery pointer also retained proposal-only flags; they were corrected with an audit record while keeping immutable source snapshots unchanged. These historical issues and the original defect reproductions remain preserved alongside the post-fix evidence.
