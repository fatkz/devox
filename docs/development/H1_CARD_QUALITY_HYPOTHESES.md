# HackerOne report-card quality: hypotheses, tests and fixes

Follow-up to the Cont1117 curation wave of `research/corpus/hackerone/semantic-staging/v1`. The operator asked for the known problems to be fixed and for new hypotheses to drive further improvements. Six hypotheses were stated, tested on data already on disk or in small blind studies, and turned into tooling where the evidence supported it. All judges, reviewers, fixers and verifiers are AI subagents. "Blind" means they never saw the lint result, the original verdict or the fixer's reasoning. It does not mean independent human review.

Machine-readable results live in `.state/harness/h1-curation/analysis/`: `lint-eval.json`, `lint-scan.json`, `study-results.json`, `h4.json`, `h5.json` and `fixcheck-results.json`. Tools are `lint.py`, `study.py`, `fixcheck.py`, `build_fix_inputs.py` and `build_exclusions.py`.

## Data and designs

- **Labels.** All 815 Cont1117 batches (`00902..01716`, 6,520 cards) now carry an independent review: 6,190 ok, 300 minor and 30 major report verdicts. Batches `00902..01533` were reviewed by `anthropic/claude-fable-5-2` and the rest by `anthropic/claude-opus-5-5`.
- **Dev/test split.** Lint rules were tuned and frozen as `lint-v1` on the 632 batches reviewed before this follow-up (dev). The 183 batches reviewed afterwards (`01534..01716`, including the 30 formerly reserved ones) served as a held-out test set.
- **Blind adjudication.** 164 stratified dev items (rule ± × reviewer ±) were judged by four adjudicators who were blind to both the rule result and the original verdict. Population estimates weight each stratum by its size.
- **Blind re-review.** 12 batches from before and 12 from after the 15:37 UTC contract update were re-reviewed by a single reviewer model.
- **Fixer round.** 348 batches received every known issue in one input file. Issues came from three origins: the review, the automatic status check and the author's own note. Each batch was fixed through the producer's single repair.
- **Blind fix verification.** A random sample of 45 changed reports and 25 rejected issues was re-checked.

## Results

|Hypothesis|Verdict|Key evidence|
|---|---|---|
|H1 Copied payloads/secrets can be caught by a deterministic lint|Refuted as a reviewer replacement, kept as a cheap pre-filter|Against reviewer labels on dev: precision 0.33, recall 0.57. Under adjudication the rule's precision is 0.35 and reviewer precision/recall are about 0.97. Only 1 of 35 rule-only hits was a real leak|
|H2 Low lexical overlap between a fact and its cited fragments predicts unsupported claims|Refuted as a detector|Fact-level AUC 0.72 on dev and 0.61 on test. The specific-token rule reaches precision 0.13 and recall 0.10 on dev, and 0.07 / 0.06 on test|
|H3 "Supported" cards resting on thin or summary-only text are over-claimed, and reviewers miss them|Supported|Reviewers' status flags are confirmed (25/26), but reviewer recall is only about 0.16. Rule-only flags are right 25% of the time (10/40, CI 14–40%). An estimated ~156 of 1,956 dev supported cards (~8%) are over-claims|
|H4 The 15:37 UTC contract update lowered the error rate|Partly an artefact; residual effect inconclusive|Original reviews: 8.6% → 2.5% issue rate (within the same reviewers 9.9% → 1.2%). Blind single-model re-review: 12.5% → 7.3% (z = 1.21, p = 0.23). Agreement between original and re-review on ok vs not-ok: 88.5%, Cohen κ = 0.25|
|H5 Payload density predicts content-filter refusals of authors|Refuted|AUC 0.53 for density and 0.55 for payload count. Batch size is weakly related (AUC 0.64). Per-claim hazard grows with session position, 2.0% → 3.9%, but not significantly|
|H6 Single-pass fixes are accurate and introduce no new errors|Supported, with a same-model caveat|45/45 changes correct (CI 92–100%) with 0 new errors (CI 0–8%). 25/25 rejections were right (CI 87–100%). Verifier and fixer are the same model|

### H1: copied payloads and secrets

The rule looks for payload, command and secret patterns, plus special-character tokens, that occur in card text *and* verbatim in the source. Reviewers already catch copied payloads reliably, so the lint adds little. Its value is corpus-level measurement.

Rule hits by era:

|Era|Cards|Cards with a strong leak hit|
|---|---:|---:|
|Before 1117 (`00000..00901`)|7,216|538 (7.5%)|
|Cont1117|6,520|58 (0.9%)|

Even at the measured precision of about 0.35, the older corpus carries several times more copied payload text. Any corpus-wide redaction policy should therefore be decided for both eras together, not just for the 15 cards flagged in `00902..00909`.

### H3: status calibration and the authoring gate

Fixers judged the 202 status flags from `lint-v1` and accepted 29 of them (14%), consistent with the adjudication confidence interval. Their explanations exposed two rule defects:

- The `historical_text` format stores the reporter's own write-up as `historical_summary` (pointer `raw-text`).
- Non-Latin descriptions, for example Russian ones, counted as zero words.

`lint-v2` fixes both. On the same 202 candidates it keeps 21 flags, with precision 0.38 and recall 0.28; this measurement is in-sample.

`lint-v2` now gates `submit.py`. A supported row that trips the check is refused until the author re-checks it and resubmits with `--confirm-supported=<id>`; confirmations are recorded in the ready marker. In the 30 batches authored afterwards the gate fired once, and the author confirmed that card. Those 30 batches still got an independent review and a fixer round, and no status issue was found in them.

### H4: reviewer drift

Within the same Fable reviewers the flag rate fell eightfold between early and late batches. A blind re-review by one model found a much smaller gap that is not statistically significant, and agreement between the two passes is only fair (κ = 0.25). Single-pass AI review labels are therefore noisy enough that rates should only be compared under a fixed reviewer.

Two further observations point the same way:

|Batches|Authors|Reviewers|Issue rate|
|---|---|---|---:|
|`01534..01687`|Fable|Opus|2.5%|
|Final 30|Opus|Opus|8.3%|

The difference may reflect author experience or reviewer strictness; the design cannot separate the two.

### H5: refusals

Content-filter deaths are not explained by payload density. The weak trends point to cumulative session context and batch size.

**Proposed test:** for the next wave, compare 5-batch and 14-batch author sessions under the same claim queue.

## Fixes applied

- **Fix round.** 348 batches carried 501 collected issues: 288 from reviews, 202 from the status check and 11 from authors' own notes. Reviewer findings were almost all accepted: 286 of 288 led to a corrected card. Of the status checks, 165 were declined and 37 led to a changed card. Of the author notes, 8 led to a change and 3 were declined. Statuses changed for 52 cards: 43 from supported to partial, 6 from partial to insufficient, and 3 from insufficient to partial. 235 batches were changed and repaired; in 113 batches every issue was rejected.
- **Admission exclusions.** The 15 cards in `00902..00909` with an unrepairable major are excluded from the new Stage-2 admission. Their repair budget was spent before the review, and the producer allows only one repair. The exclusion uses the new format-3 manifest (`staging-admit --exclusions`, harness tests added) with the reason `operator-unrepaired-review-major`. The producer's immutable records are unchanged.
- **Open reservations.** The 30 reserved, uncommitted batches (`01684`, `01688..01716`) were authored, committed, reviewed and fixed. No new batch was reserved.

## New hypotheses for later work

- **H7.** Retrieved reference cards that contain payload strings raise provider refusal rates at agent runtime. Test: replay retrieval of flagged and clean cards in an offline harness run.
- **H8.** Status-calibrated cards (partial instead of over-claimed supported) improve the precision of Skill+RAG agents in owned labs. Test: a Stage-2 arm with the current admission versus one with the pre-fix admission. Needs authorised scope.
- **H9.** Two independent reviewers plus the status check raise status recall above 50%. Test: a second reviewer on a stratified sample.
- **H10.** Shorter author sessions reduce content-filter deaths. Test: as proposed under H5.
- **H11.** A shared-tree proof encoding shrinks admitted packages by about 20×. Today each admitted record carries two full Merkle membership proofs: 289 of the earlier admission's 507 MiB. That pushed the 1,717-batch admission past the old 512 MiB package bound, which was raised to 1 GiB. Storing each tree level once instead (about 2n hashes per tree) would need roughly 14 MB. Test: implement it as a new package format and compare bytes and load time.

## Limitations

- All judgments are AI-made; the reviewer, adjudicator, fixer and verifier models are self-declared.
- Agreement between same-model passes, as in H6, can overstate accuracy.
- Lint rules were tuned on reviewer labels that are themselves noisy (H4).
- Sample sizes for the rare classes (leaks, status flags) give wide confidence intervals.
- No source text was fetched or executed. No live target was contacted.
