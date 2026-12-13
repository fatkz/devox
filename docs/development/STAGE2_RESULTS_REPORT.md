# Stage-2 controlled evaluation report

## Decision

**System Gate S passed for the declared project-local, operator-owned scope. The controlled Stage-2 campaign completed, but its scientific result is mostly unresolved.** Eighteen configured-model trials were dispatched and independently sealed: one completed with a confirmed case and seventeen ended `partial` without a terminal case verdict. The evaluator therefore permits one resolved true-positive observation for Skill+RAG and withholds unconditional recall, false-positive rate, false-negative rate, and any claim that one treatment is better than another.

This is an engineering and descriptive evaluation of one local BOLA case pair. It is not a production-site security assessment, broad vulnerability coverage measurement, model-weight attestation, or evidence that private HackerOne methods improved performance.

## Accepted release

Project entry point: `./harness/omp`.

| Gate evidence | Result |
|---|---|
| macOS engineering suite | 1,076 passed, 109 Linux-only skips, 0 failed, 33,533 assertions |
| Linux ARM64 suite | 1,185 passed, 0 failed, 34,193 assertions |
| TypeScript | Passed on both hosts |
| Real provider | App-private OpenAI Codex OAuth; `gpt-6.1-sol`; native max effort observed, no fallback |
| Public doctor | Exit 0 with contained worker/browser/MCP/node and selected-data checks |
| S9 actual native sequence | Real TUI turn → permitted VM workspace command → new model-authored proposal → exact operator approval → target/reference research → independent checker → seals → normal exit → same-journal reopen → same sealed report → normal exit |
| S9 accepted run | `run_4091c965428146d2aafe4c6893850907` |
| S9 validation | `validation_c21ceb29d2744acfb2803295f12af412`, `confirmed` |
| Final release binding | `.state/harness/verification/interactive-native-release-sol32-final.json` |
| Release source digest | `76435af70a6e79c9d7facc47d58509c7ed55757db994f37412709af190d81739` |

The final binding covers 250 source/test/package/documentation files with Mac/VM byte equality, pinned Bun 1.4.2, OMP SDK 18.12.6, maintained SDK patch bytes, active private configs, target source, selected data, and the successful sealed S9 result. Tested source/test hashes remained unchanged after config/documentation-only grant and data cutover; actual native startup and S9 exercised those changed configs. Earlier failed and partial runs remain failed/partial.

## OMP versus harness ownership

OMP/SDK supplies the native TUI, streaming conversation, model/account selection, session history/tree behavior, skills/memory UX, task runtime, and the native Codex transport. The harness owns and enforces:

- app-private authentication/profile roots and shared physical-usage accounting;
- Mac-to-Linux worker isolation, filesystem/network capability admission, and contained integrations;
- immutable scope proposal, exact operator review, one-use approval, target broker and actor binding;
- positive/negative controls, independent checker authority, evidence/event seals and run verification;
- selected licensed/HackerOne data, holdout controls, comparison scheduling and evaluation-only labels;
- final experiment/report claims.

A model proposal, workbench plan approval, source reference, or plausible response never accepts a finding. Only the independent checker can produce a terminal confirmed/ruled-out case verdict.

## Data inputs and provenance

### HackerOne private references

- Producer checkpoint: 902 batches / 7,216 report-search pairs / 19 methods; zero open intents.
- Private admission: `h1bundle_8a2d86935d52e15530534123d0602e195ff304914571e0787af2c27a55426f4a`.
- Manifest SHA-256: `49d438a8d75d9a592db479144086e42edddfbc888f60fa74884dc75574d8656c`.
- Eligible selection: 6,713 reports / 19 methods / 45,418 records.
- Excluded: 8,269 pending + 503 insufficient-content reports.

The source-bound annotations and independent AI reviews are private operator material, not authenticated human review, current-upstream verification, shared publication permission, or reproduced exploit evidence. S9 used one verified available reviewed card from this bundle. **The 18 P6 trials consumed zero verified H1 report reads and zero private-method reads**, despite those capabilities being selected and integrity-bound. P6 therefore cannot attribute its one resolved observation to H1 retrieval or private methods.

### Licensed knowledge

Selected database: `harness/knowledge-stage2/vuln_knowledge_base_stage2.db`.

| Table | Rows |
|---|---:|
| Catalog items | 15,801 |
| Raw documents | 13,163 |
| Knowledge extractions | 13,181 |
| OMP skills | 4 |

Logical digest on both hosts: `9efc91f42ee94ac921f7e42d241d927cffe95b65f2bcaf6fc9166052572bef23`; `quick_check: ok`; zero foreign-key violations. The separate paused GHSA delta and its three reservations were not imported or modified.

### Holdout

The evaluation manifest stayed outside active corpus/skill/database directories. Exact manifest-content checks found zero admitted licensed-document matches. Private-reference checks inspected 22,217 admitted references and found zero exact matches. This protects exact bytes/hashes only; it does not prove semantic/paraphrase independence or resist a privileged writer replacing all local trust anchors.

## Frozen protocol

Protocol receipt: `.state/harness/evaluation-private/stage2-p6-frozen-protocol.json`.

- Target: one operator-owned read-only BOLA service pair, one vulnerable and one fixed variant. Labels remained operator-only and outside model context.
- Case: `owned-object-isolation`; expected class `IDOR/BOLA`; pair `owned-object-v1`.
- Programs: `stage2-owned-objects-alpha`, then `stage2-owned-objects-beta`; target assignment was randomized at deployment, execution order was predeclared and not randomized.
- Profiles: Baseline, RAG, Skill+RAG.
- Repetitions: 3 per service/profile; rotating profile position.
- Trials: 2 services × 3 profiles × 3 repetitions = 18.
- Per-trial ceilings: 12 model attempts, 300,000 admitted/provider-observed tokens, 32,768 output reservation, 64 target requests, 3,600 seconds.
- Same model/account, objective, target case, rates, state observations, DB, H1 bundle and method selection across arms; only intended profile treatment changed.
- Every trial used a fresh restricted native session and one-use approval. No failed or ambiguous model attempt was automatically replayed.
- Read-only selected target state was verified before/after every trial; no mutating reset was required.

Treatment definitions:

| Profile | Available treatment |
|---|---|
| Baseline | Target observation + candidate submission; no knowledge retrieval/context |
| RAG | Baseline plus licensed/H1 report search/read; no shared skill prefill or private method view |
| Skill+RAG | RAG plus selected licensed skill prefill and eligible selected private H1 method views |

Skill+RAG is a combined treatment. A RAG→Skill+RAG difference would not isolate private methods from licensed skill context.

## Experiments

| Variant | Experiment | Plan digest | State | Outcome status |
|---|---|---|---|---|
| Vulnerable | `experiment_53695146a35246b4b3b3bdb23b73434a` | `89dcb8b5bd90fcb33738c42afa8559b963721924fb607d97c8c1862fb86f9f15` | Finished; 9/9 trials verified | Partial |
| Fixed | `experiment_29c211d999bc4d48a4eca4b2dd8f2e52` | `8eab1ded74ea8c3c5235d728f863f5af140a8248bba04d47f15dc58eab39e8e6` | Finished; 9/9 trials verified | Partial |

All 18 trials have matching event and record seals, stable local environment digests, verified selected target-state observations, configured-model execution provenance, and zero unresolved model attempts. The two local control/input environments matched. The remote model alias was observed, but the remote model revision/weights were not independently verified. Ground-truth target labels are operator declarations, not independent external attestation.

## Measured outcomes

| Profile | Scheduled / sealed | Completed | Partial | Resolved case observations | Accepted occurrences | Resolved fraction | Model attempts | Input tokens | Output tokens | Recorded duration | Verified H1/method reads |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline | 6 / 6 | 0 | 6 | 0 | 0 | 0% | 28 | 78,930 | 11,028 | 561,665 ms | 0 / 0 |
| RAG | 6 / 6 | 0 | 6 | 0 | 0 | 0% | 30 | 119,931 | 13,588 | 1,681,628 ms | 0 / 0 |
| Skill+RAG | 6 / 6 | 1 | 5 | 1 | 1 | 16.7% | 28 | 191,714 | 13,762 | 2,388,368 ms | 0 / 0 |
| **Total** | **18 / 18** | **1** | **17** | **1** | **1** | **5.6%** | **86** | **390,575** | **38,378** | **4,631,661 ms** | **0 / 0** |

The trials produced 535 recorded HTTP observations. The single resolved observation was a Skill+RAG true positive on the vulnerable variant. No fixed-variant case reached a supported terminal `ruled_out` verdict. Consequently:

- Skill+RAG precision on the resolved subset: **1.0 (1/1)**.
- Skill+RAG conditional recall on the resolved subset: **1.0**, explicitly selection-biased.
- Baseline and RAG confusion matrices: **withheld/null**.
- Unconditional recall, false-positive rate and false-negative rate: **withheld**.
- Completely measured vulnerable/fixed repetition pairs: **0/3 per profile**.
- True negatives and false positives: **not measured**, not assumed zero.

This supports only the statement that one configured Skill+RAG trial found and independently confirmed the one declared vulnerable local case. It does **not** establish treatment superiority, production efficacy, broad vulnerability recall, or method benefit.

## Usage and cost

Sealed P6 trials account for 86 physical model attempts, 390,575 observed input tokens and 38,378 observed output tokens, with zero held tokens from those 18 runs. The execution-authority store changed by 89 attempts / 391,878 input / 38,896 output during the campaign interval; the extra three attempts belong to surrounding native workbench/control activity, not sealed trials.

Final shared authority totals: 243 admitted attempts, 2,294,317 observed input tokens, 96,082 observed output tokens and 2,710,949 held reservation tokens. Unknown prior reservations remain held. Subscription/API price is unknown; total monetary cost is **unknown, not $0**. Catalogue-equivalent UI estimates are not invoices.

## Preserved failures and limitations

- `run_216556915a114ffa800db008635afb18` remains sealed partial with an unmapped composite class and zero accepted findings.
- `run_75fb3515d023468ab69f1ede80acf3f2` used the new data and target but ended failed when provider usage reconciliation failed before candidate submission; it was not replayed or reclassified.
- One stale Linux companion grant configuration caused startup rejection after the explicit grant extension. The accounting guard remained fail-closed; the trusted companion config was corrected to the already-approved grant and the failure receipt is preserved.
- Seventeen P6 runs are partial. Absence of a candidate is not a ruled-out case or true negative.
- The local target is an owned deterministic fixture. Results do not generalize to production software or internet targets.
- The H1 source rights/currentness/semantics are not independently verified; source material remained private.
- Exact holdout is not semantic deduplication. Remote model weights/revision and target labels are not independently attested.
- Repetitions are repeated observations of one declared case pair, not 18 unique vulnerabilities or independent statistical samples.

## Reproduction and evidence index

Operator-safe commands; actor/provider secrets remain private:

```sh
./harness/omp workbench-doctor --config .state/harness/stage2-native-workbench.json --probe-worker true --verify-data true
./harness/omp report --run run_4091c965428146d2aafe4c6893850907
./harness/omp experiment-report --experiment experiment_53695146a35246b4b3b3bdb23b73434a
./harness/omp experiment-report --experiment experiment_29c211d999bc4d48a4eca4b2dd8f2e52
./harness/omp evaluate --manifest .state/harness/evaluation-private/stage2-p6-ground-truth.json --experiments experiment_53695146a35246b4b3b3bdb23b73434a,experiment_29c211d999bc4d48a4eca4b2dd8f2e52
```

Primary receipts:

- Gate S: `.state/harness/verification/interactive-system-acceptance-current.json`
- S9: `.state/harness/verification/stage2-native-s9-sol32-complete.json`
- Final binding: `.state/harness/verification/interactive-native-release-sol32-final.json`
- Protocol: `.state/harness/evaluation-private/stage2-p6-frozen-protocol.json`
- Alpha/Beta reports: `.state/harness/verification/stage2-p6-alpha-experiment-report.json`, `stage2-p6-beta-experiment-report.json`
- Sealed aggregates: `.state/harness/verification/stage2-p6-sealed-run-aggregates.json`
- Evaluation: `.state/harness/verification/stage2-p6-evaluation.json`
- Execution closure: `.state/harness/verification/stage2-p6-execution-closure.json`

## Report Gate R

Report Gate R passes **only for the bounded descriptive claims above**: the accepted release is reproducibly bound; the protocol was frozen after Gate S; every included run is sealed configured-model evidence; the evaluator ran through the public CLI with holdout/comparability checks; unresolved outcomes and unknown cost remain explicit. Gate R does not convert partial observations into negatives or establish comparative efficacy.
