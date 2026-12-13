# Data, accepted native release, Stage-2 and engagement-v2 handoff

**Post-Stage-2 harness productization is complete, and the H1 Cont1117 wave is closed: stopped, fully reviewed and fixed.** On explicit user instruction the HackerOne producer resumed at `00902`. On 2026-11-17 the operator declared the curated reports sufficient for now. Later that day the operator asked for the remaining problems to be fixed and for improvements driven by new hypotheses (`deliverables/H1_CARD_QUALITY_HYPOTHESES.md`), and chose in a form:

- the 30 already-reserved batches are authored;
- all findings are fixed through each batch's single repair;
- unrepairable majors are excluded from the admission.

The bounded Stage-2 report and the engagement-v2 release remain unchanged historical evidence. No GHSA curation or reservation takeover resumed. Do not start new source work or live target testing without a new explicit authorized scope.

Current data closure: `.state/harness/verification/stage2-h1-cont1117-current.json` (previous: `stage2-h1-sol32-current.json`). Current engagement release: `.state/harness/verification/engagement-v2-release.json`. Historical Stage-2 results: `deliverables/STAGE2_RESULTS_REPORT.md`. H1 validation is the 1,717-batch generation recorded under "New compatibility export and future private admission". Acquisition and WSTG work were not repeated.

## Current corpus state

| Corpus | Acquired originals | Curated checkpoint | Remaining / derived output |
|---|---:|---|---|
| HackerOne archive | 15,485 unique report IDs | **1,717 batches / 13,736 report-search pairs**, 19 method candidates | 1,749 pending, no open reservations; 5,208 supported / 7,571 partial / 957 insufficient cards |
| GitHub Advisory Database, state/v1 | 37,192 advisories + 2 support files | **2,491 commits / 19,928 records / 13,393 semantic extractions**; eight prior-curated unchanged | 17,234 pending; **24 documents in three externally owned, user-paused reservations**; 13,360 documents / 13,391 extractions import-eligible |
| OWASP WSTG v4.2, wstg-v2 | 138 methodology documents + 2 support files | **140/140 records / 18 commits**, unchanged | 110 methodology extractions; completed curation/validation/import carried forward, not repeated |
| Official HackerOne API | 12,675 discovered IDs / 12,763 successful detail responses | **203/203 date windows**, unchanged | 147 IDs outside the archive; 54,840 synced files / 567.97 MB; zero nonempty original description fields in the inherited acquisition checkpoint |

H1 inventory accounting: 6,165 processed, 7,571 partial, 1,749 pending; zero skipped/quarantined/uncommitted intents. Insufficient cards are recorded honestly, not treated as meaningful technical references. Official API numbers are inherited verified acquisition evidence, not new requests; its older `QUICK_SUMMARY.json` remains historical.

## HackerOne Cont1117 wave (stopped, reviewed, fixed)

- **Scope.** 815 batches (`00902..01716`) / 6,520 report-search pairs. Effective dispositions after the fix round: **2,441 supported / 3,625 partial / 454 insufficient**. No new methods. Completed range `00000..01716`; `activeIntentBatchId: null`; the next unreserved ID `01717` is not prepared.
- **Authorship.** `00902..00910` were authored by the parent session. 776 queued batches came from 92 subagent authors (self-declared `anthropic/claude-fable-5-2`) and the parent. The final 30 reserved batches were authored by 5 `anthropic/claude-opus-5-5` subagents after Fable subagent calls began failing with HTTP 429 `credits_required`. Usage/cost was not measured; it is not zero-dollar evidence.
- **Review.** Independent review now covers **all 815 batches**: 6,190 ok, 300 minor and 30 major report verdicts.
- **Fix round.** Every batch with an unused repair got one fixer input. In total, 348 batches carried 501 issues: 288 from review, 202 automatic status checks and 11 author notes. 235 batches were changed and repaired; in 113, every issue was rejected. 247 review/fix repairs are committed. A blind check found 45/45 sampled changes correct with no new error, and 25/25 sampled rejections correct; verifier and fixer are the same model.
- **Exclusions.** The 15 reports with an open major in `00902..00909` cannot be repaired, because their single repair was spent on the earlier citation fix. They are excluded from the new admission through format-3 operator exclusions; producer records are unchanged.
- **Hypotheses and tooling.** Six hypotheses were tested (lint, status calibration, reviewer drift, refusals, fix accuracy); see `deliverables/H1_CARD_QUALITY_HYPOTHESES.md`. New tooling:
  - a calibrated card lint (`lint.py`);
  - a `lint-v2` status gate in `submit.py` (refuses until `--confirm-supported`);
  - blind study tools (`study.py`, `fixcheck.py`);
  - a fixer-input builder (`build_fix_inputs.py`);
  - an exclusion builder (`build_exclusions.py`);
  - an `ONLY_RESERVED` claim mode;
  - `staging-admit --exclusions` (harness format 3, with tests).
- **Producer tools.** Three explicit tool-only rebinds earlier in the wave changed `pipeline.py` speed and let `validator.py` accept annotation arrays under `checkpoints/drafts/`. The follow-up changed no producer tool, and the 49 tool tests pass. Receipt: `research/corpus/hackerone/semantic-staging/v1/validation/drafts/Cont1117/authoring-receipt.json`. Producer handoff: `research/corpus/hackerone/semantic-staging/v1/HANDOFF.md`.
- **Earlier wave.** The fixed Sol32 wave (`00850..00854,00857..00901`) stays closed as recorded in `.state/harness/verification/stage2-h1-sol32-current.json`. The historical pinned producer label `openai-codex/gpt-6-astra` was not rewritten and is not author identity attestation.

Strict evidence rule remains: every key in a non-null technical fact's `evidenceKeys`, including `affectedVersions`, must resolve to content-bearing text. Metadata, placeholders and link-only fragments are forbidden there. If `omittedFragmentCount > 0`, `analysisStatus` cannot be `supported`. Unknowns remain null; source claims, unread attachments and project reproduction stay distinct.

## New compatibility export and future private admission

- Producer `run.json` SHA-256: `e47697a58e3490fcddc0fac1a211e436e35225dec1742b1cfffb5da1385d2cb3`. `validation/result.json` SHA-256: `2ab1eb3b685efeb987312323b65583354e276dff35ccf6983a23fa822793bc74` (**overallPassed, 11/11 gates, zero issues**, validated `2026-11-17T19:27:09Z`).
- Raw snapshot SHA-256 remains `69930173ae975b4d97a2cabf7920fe4a641b8b23216b4854131f75e8ea5d1657`.
- Export: `research/corpus/hackerone/compatibility-exports/e47697a58e3490fcddc0fac1/export-manifest.json`, SHA-256 `e902888b3bf307aa6771b31be7fc9329ca4c89840c4ce9a6374d8cbcebedbedd`.
- Independent `staging-check`: `.state/harness/staging-checks/staging_00bea95faf5c462d948ea0ecb06e011d/result.json`, **valid / 109,004 records** (15,485 sources, 15,485 inventory rows, 50,543 fragments, 13,736 report cards, 13,736 search cards, 19 methods).
- Operator-declared native-AI review: `.state/harness/staging-checks/staging_review_b2c59d7679e24dd48da2c2d653a00ca0/review.json`. Its note covers review coverage, the fix round, the blind checks and the exclusions, and carries 902 prior batches / 19 methods forward.
- New immutable manifest (format 3): `harness/reference-bundles/h1bundle_7e2ad5238b5d02bc54355e49596722c9279c4ce33daadc7f81efb7a9d984ed97/manifest.json`, SHA-256 `b36510218311cd7f2546275f13ecd12cb7c5b25887be9994db54d2e0e6873f4e`.
- Private admission: **12,764 reports / 19 methods / 86,337 records**. Exclusions: 1,749 pending, 957 insufficient-content and 15 `operator-unrepaired-review-major`. Earlier future admissions `h1bundle_1668d285…` (12,563 reports) and `h1bundle_8a2d8693…` (6,713) are superseded but kept.
- The package has 515.3 MiB of members. That exceeded the reviewed-bundle aggregate bound of 512 MiB, so the bound was raised to 1 GiB (`harness/src/h1-reviewed-bundle.ts`, documented in `harness/REVIEWED_REFERENCES.md`).

**This new bundle is prepared, not selected for native research or old experiments.** The actual native configurations retain `h1bundle_cd001850d7765aee8ba80a337b61a471253c2094f5fa36c68bebd859eeed4efd`, manifest SHA-256 `e310d227ed4226be68cc34cbb99f8e755144baaff02abc90e9531186d212acc0`. Existing offline evaluation plans/configs keep their historical input pins; no measured run was retargeted.

Consumer proof used only the separate `.state/harness/stage2-h1-cont1117-future-preview.json`, which now pins the format-3 bundle. Through `./harness/omp h1-reviewed-preview` on macOS:

- Cont1117 report `1173040` (status `partial`, reflecting its review repair) and the carried method `mth_23b2d2208a7b3009` returned **available**.
- The operator-excluded report `344429` returned **unavailable**.

Receipts are in the closure record. The VM was not used in this continuation. All three previews report **zero model, target and source-network requests**, no research run and no model tool authority. Admission is private reference access, not authenticated human review, semantic-truth certification, publication or reproduced vulnerability evidence.

## Selected Stage-2 knowledge database

Database: `harness/knowledge-stage2/vuln_knowledge_base_stage2.db`.

| Table | Rows |
|---|---:|
| `catalog_items` | 15,801 |
| `raw_documents` | 13,163 |
| `knowledge_extractions` | 13,181 |
| `omp_skills` | 4 |

Fresh read-only checks on both hosts at the previous closure: SQLite `quick_check: ok`, zero foreign-key violations, matching logical digest `9efc91f42ee94ac921f7e42d241d927cffe95b65f2bcaf6fc9166052572bef23`. Physical snapshots legitimately differ: Mac SHA-256 `3c311be6015ed9c1c63a91c20979aff341a833b10ac5d7b436a8cd02ea16385f`; VM `a5d0db44e846dc9071d5afbe9f74163f6dce8f34c74a21df8d6665038e2d2de6`. Receipt: `.state/harness/verification/stage2-selected-data-logical-current.json` and current readiness summary. On 2026-11-17 the Mac copy was re-checked read-only: same SHA-256, same row counts, `quick_check: ok`, zero foreign-key violations; the VM copy was not re-checked.

**No DB import was performed for either H1 wave.** Prior licensed imports, including the last six GHSA documents/extractions, remain intact; H1 stays in its separate private bundle. The separately paused GHSA session's 52 committed packets yield an unselected 320-document / 333-extraction delta. Do not silently import it into the selected runtime snapshot. Completed WSTG and baseline imports were not repeated. Earlier baseline-preservation and actual `keepUndefinedParameters` retrieval receipts remain historical evidence, not newly rerun checks.

## Licensed producer and cross-session ownership

Actual full `semantic/tools/pipeline.py validate` passed after all currently committed licensed output: **2,491 commits**, exit 0, no model calls or knowledge DB access by validation. Receipt: `.state/harness/verification/data-expansion-sol32-licensed-validation.json`. It was re-run read-only on 2026-11-17 with the same result (`status: validated`, 2,491 commits, 19,928 committed / 17,366 pending / 32 reserved records).

The separate session is **paused**, not actively draining the queue. Its three unfinished GHSA reservations belong to `ParallelGhsa_20261029_A2`, `B2`, `C2`; original drafts/read checkpoints are preserved in `deliverables/GHSA_PARALLEL_HANDOFF.md` and `semantic/state/v1/drafts/ParallelGhsa/progress.json`. This session created, stole, released or completed none of those reservations. Global GHSA reservation count is **not zero**; do not claim complete licensed queue closure.

Legacy state/v1 retains 132 pending + eight reserved WSTG rows, superseded by completed `semantic/state/wstg-v2`; do not curate/import those rows again. The aggregate licensed queue therefore has 17,366 pending + 32 reserved records.

H1 cross-session guard: `Stage2Sol32/parallel-session-coordination.json` still records the earlier pause; the Cont1117 wave above was a separate, explicitly user-requested continuation and is stopped again. Preserve any other H1 drafts; do not transfer writer ownership or resume authoring until a later explicit user resume.

## Native acceptance and Stage-2 result

Project-owned entry: `./harness/omp`. The Mac TUI uses the approved Linux VM worker; Linux uses contained local workers. App-private OAuth, real Mac/Linux replies, VM workspace tools, admitted skills/memory, contained integrations, Sol/max scout inheritance, native plan review, resize/cancel/recovery, history/fork/tree behavior and clean exits retain their separate receipts. Global OMP credentials/settings remain untouched.

Current engineering evidence (`stage2-native-current-suite-index.json`):

| Host | Passed | Platform skips | Failed | Assertions |
|---|---:|---:|---:|---:|
| macOS ARM64 | 1,086 | 109 Linux-only | 0 | 33,561 |
| VirtualBox Linux ARM64 | 1,195 | 0 | 0 | 34,221 |

The engagement-v2 release passes **1,086 Mac tests with 109 Linux-only skips** and **1,195 Linux tests**, zero failures, across 103 files; TypeScript passes on both. The final 256-file source/test/package/documentation surface is byte-equal on Mac/VM. Existing Stage-2 run/input pins are not retargeted; the prior 250-file Gate-S binding remains the measured release for the historical P6 report.

**System Gate S passed.** Fresh native run `run_4091c965428146d2aafe4c6893850907` used the operator-owned target, licensed knowledge and current H1 bundle, submitted exact `IDOR/BOLA`, and received independent checker validation `validation_c21ceb29d2744acfb2803295f12af412` (`confirmed`). Event/record seals pass. The workbench exited 0, reopened the same journal, displayed the same sealed report and exited 0. Receipt: `stage2-native-s9-sol32-complete.json`.

Earlier outcomes remain unchanged: `run_216556915a114ffa800db008635afb18` is sealed partial/unmapped with zero accepted findings; `run_75fb3515d023468ab69f1ede80acf3f2` is sealed failed after provider usage reconciliation failed before candidate submission. A stale Linux companion config startup was rejected by the unchanged accounting guard before successful cutover; no grant reset or failure relabeling occurred.

The same stores retain the approved cumulative **400 calls / 12,000,000 tokens / 32,768 output reservation** and all previous unknown reservations. After the actual engagement smoke, authority usage is 264 attempts / 2,410,437 input / 100,936 output / 2,908,464 held tokens. Monetary cost remains unknown.

### P6 controlled comparisons

Frozen protocol: `.state/harness/evaluation-private/stage2-p6-frozen-protocol.json`. Two operator-owned read-only service variants (one vulnerable, one fixed), three profiles and three repetitions produced **18 configured-model trials**. Every trial has matching event/record seals and verified selected target state.

| Profile | Trials | Completed | Partial | Resolved case observations | Attempts | Input / output tokens |
|---|---:|---:|---:|---:|---:|---:|
| Baseline | 6 | 0 | 6 | 0 | 28 | 78,930 / 11,028 |
| RAG | 6 | 0 | 6 | 0 | 30 | 119,931 / 13,588 |
| Skill+RAG | 6 | 1 | 5 | 1 | 28 | 191,714 / 13,762 |

Only one Skill+RAG observation reached a terminal confirmed verdict on the vulnerable variant. Seventeen runs remained partial/not-attempted. The evaluator therefore withholds unconditional recall/FPR/FNR and all treatment-superiority claims. Resolved-subset precision and conditional recall are both 1.0 on **one** selected observation only; no fixed-case terminal verdict and no complete vulnerable/fixed repetition pair exist. P6 trials used zero verified H1 report/method reads, so the result cannot be attributed to HackerOne retrieval or private methods.

Experiment IDs:

- vulnerable: `experiment_53695146a35246b4b3b3bdb23b73434a`;
- fixed: `experiment_29c211d999bc4d48a4eca4b2dd8f2e52`.

Public evaluator exit 0; local inputs matched; exact licensed/H1 holdout checks found zero manifest matches. Remote model revision and operator target labels are not independently attested. Evaluation: `.state/harness/verification/stage2-p6-evaluation.json`; closure: `stage2-p6-execution-closure.json`.

## Engagement-v2 product release

New engagement-enabled programs declare an immutable engagement ID/revision, selected attack packs, technology hints, bounded coverage units and a mandatory evidence policy. A functional target observation now triggers host-side routing before the model can submit a non-Baseline candidate:

- licensed knowledge search is automatic when the profile admits the shared DB;
- configured H1 search and one bounded reviewed-card/private-method read are automatic, including safe overview fallback when the preferred focus has no stated facts;
- the exact route is a sealed evidence artifact with digest, source counts, selected report/section and portable H1 proof;
- a candidate must reference an executed receipt belonging to the matching routed unit;
- only the existing independent checker can mark the finding reportable;
- unsupported, blocked, inconclusive and absent candidates remain unresolved coverage, never negatives.

The registry contains 20 versioned packs spanning BOLA/BFLA/BOPLA, auth/session/MFA, business logic/races, GraphQL/WebSocket, XSS/CSRF, SSRF, injection, upload, traversal, OAuth/SSO, cache/desync and rate/enumeration. Read-only packs run only with declared capabilities. Mutation, concurrency, OOB, WebSocket and upload packs remain visibly blocked until separately approved broker adapters exist; prompt text cannot grant them.

Native controls: `/engagement list|status|summary`, `/coverage`, `/findings`, `/report`. Headless controls: `attack-packs` and `engagement-report`. Cross-run summaries include only sealed chat-owned runs and deduplicate finding fingerprints.

Actual smoke:

- stale deployment state was rejected before model inference in preserved failed run `run_b27c8ae32c7b438eabed1af24ed987a2` (0 model attempts);
- the registry was rebound to fresh actor/case/target-state evidence and a new approval was used;
- successful run `run_958d163eb75a44aaa9319a60d377f8d6` completed with 4 model attempts, 27,576 input / 1,816 output tokens;
- host routing returned 2 licensed matches, 462 H1 matches and verified reviewed report `1004750`;
- BOLA unit `unit_69bed0976f66f4b14db75196764fce7b` reached independent validation `validation_c2d1ba7815f2493483b238b1eec5aec7` and reportable finding `finding_8aa9cd9203a9d1978273d6c7fa35c5cc`;
- the adjacent BOPLA hypothesis was honestly closed as unsupported;
- `/coverage`, `/findings`, `/engagement summary` and `/report` all returned the sealed state; normal TUI exit was 0.

Legacy sealed run `run_4091c965428146d2aafe4c6893850907` still verifies through the new CLI with `engagement: null`. No old approval, run, experiment or Stage-2 metric was rewritten.

## Owned VAmPI/crAPI normal-OMP comparison

The user explicitly authorized a two-target comparison on privately deployed VM labs. No public target was tested. Both valid arms used the supplied OpenAI Platform credential with exact model `gpt-5.6-sol` and reasoning `high`; during execution the key existed only in private `0600` files and was absent from valid run/session evidence. Cleanup deleted both temporary key files and the isolated OMP profile. Because the key was pasted into chat, rotate it after this checkpoint.

Normal OMP `18.13.2` found both BOLA candidates in isolated-profile runs: VAmPI used 4 model turns / 7 requests / 16.237 s; crAPI used 7 turns / 9 requests / 26.560 s. Private session scans found only the `bash` tool and no platform/actor credentials. Model-free external recipes confirmed both effects.

The engagement-v2 arm used the project harness on macOS through owned SSH forwards to the VM loopback proxies. `run_e10d2baac1fc4e3b809b0d270fca28e3` completed VAmPI with six settled model attempts, sealed event/record chains and one integrated confirmed/reportable BOLA. `run_1a1c6956e9da4f7e8e6ff04d90d2b36c` sealed crAPI as partial: the model submitted the correct BOLA candidate, but the original anonymous negative control returned a non-JSON 401 representation, so integrated validation remained inconclusive and reportable count stayed zero. A corrected model-free own-object control then confirmed the same effect in `run_846d0b79d3f448119f1efe44b51b36cd`; the sealed partial was not relabeled.

Mandatory routing produced two licensed knowledge matches on each of three routes in both harness runs. VAmPI had zero eligible H1 reads. crAPI had one verified routed read of reviewed report `1004750` on the vehicle-list route; the final candidate route had no selected H1 section, so discovery is not attributed to H1.

OpenAI Chat Completions rejected `gpt-5.6-sol` function tools with high reasoning. The compatible backend now explicitly supports `api: "responses"` plus `tokenLimitField: "max_output_tokens"` while retaining the old Chat Completions default. The host still admits one fixed endpoint and one physical attempt per reservation. Actual valid runs record `https://api.openai.com/v1/responses`, `high`, the restricted five-tool registry and fully settled provider usage. The current complete suite, including the later WAL portability regressions, passes **1,089 tests with 109 macOS platform skips / 0 failures / 33,574 assertions** and **1,198 Linux VM tests / 0 failures / 34,234 assertions** across 103 files; both TypeScript checks pass and synchronized changed-source hashes match.

Full bounded report: `deliverables/OMP_VS_HARNESS_OWNED_TARGET_COMPARISON.md`. Frozen protocol and private receipts: `.state/harness/comparison-private/omp-vs-harness-vampi-crapi/`. Earlier pre-change, ambient-profile, VM binding and incompatible Chat Completions attempts remain preserved and explicitly excluded. H1/GHSA curation queues, selected corpora, Stage-2 DB and historical experiments were not modified.

## Expanded owned-lab inventory assessment

A later explicit continuation exercised the remaining public inventories with deterministic controls before any model attribution. VAmPI produced **7 unique confirmed vulnerabilities out of 9 documented entries**: the prior BOLA plus SQL injection, unauthorized password change, registration mass assignment, unauthenticated debug password disclosure, credential enumeration and weak-key JWT forgery. Rate limiting remains a five-request bounded observation; RegexDoS was not executed.

crAPI produced **13 confirmed numbered challenge effects mapping to 12 unique vulnerabilities**: the prior vehicle BOLA; mechanic-report BOLA; community identifier exposure; video internal-property exposure; video BFLA; negative-quantity credit inflation (challenges 8/9 deduplicated); video mass assignment; controlled private-network SSRF; NoSQL injection; SQL injection; unauthenticated return-QR access; and invalid-signature JWT dashboard access. Challenge 3 and 6 remain bounded observations. Chatbot challenges 16–18 were blocked because the local chatbot had no self-contained model credential; the assessment key was not injected. The secret-challenge count is inconsistent in source (heading three, prose two) and remains residual.

Combined target-specific count: **19 unique confirmed vulnerabilities**. Availability attacks were not executed; all mutations affected synthetic accounts/disposable objects; SSRF used an isolated Docker callback with no public target.

The expanded `gpt-5.6-sol/high` harness attempt `run_f39fbc58bb2343149bbef290f27ce21c` reached zero target requests because the platform account exhausted API credit. Five attempts remain unreconciled with 257,520 held tokens. This produces zero model findings and does not alter deterministic counts.

That failed run exposed a SQLite portability defect: read-only reporting could depend on absent WAL sidecars. `RunStore.close()` now checkpoints/truncates WAL and uses delete-journal mode when the transition lock is available; an active-reader `SQLITE_BUSY` preserves sidecars without changing the completed run result. Permanent regressions cover both paths. Full post-fix host counts are the current suite totals above.

Expanded report: `deliverables/EXPANDED_OWNED_LABS_REPORT.md`. Protocol and private evidence: `.state/harness/expanded-owned-labs-v1/`. H1/GHSA queues and selected corpora were not changed.

## Current stop/resume boundary

The engagement-v2 release and expanded deterministic assessment are installed and verified. All owned lab containers, callback/forwarding/SSH services and temporary credentials are stopped or deleted, and the test VM was restored to its observed pre-continuation `poweroff` state. H1 authoring is stopped at the operator's request with no open reservation; the next unreserved ID, `01717`, was not prepared. The separately owned, paused GHSA/WSTG reservations (four reservations, 32 documents) remain untouched. Any new live target or higher-impact adapter still requires explicit operator-authorized scope.

Current machine checkpoints: `.state/harness/verification/stage2-h1-cont1117-current.json`, `expanded-owned-labs-current.json`, `omp-vs-harness-owned-comparison.json`, `engagement-v2-release.json`, `data-expansion-quick-delivery.json`, `stage2-readiness-summary.json`, `interactive-system-acceptance-current.json`, and `stage2-report-gate-r.json`. Historical Gate S/P6 failures and partials remain durable.
