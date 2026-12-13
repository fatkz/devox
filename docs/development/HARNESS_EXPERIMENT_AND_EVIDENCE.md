# Experiment runner and evidence integrity improvements

25 October 2026. Colab/H100 work was postponed at the user's instruction; it is not a prerequisite for local harness development. The installed OMP, provider settings and running session were not changed.

## Completed behavior

- `compare-plan` checks every knowledge arm without model/target calls; it records the plan, repetition order, local input hashes and total maximum budget.
- `compare` supports 1–30 repetitions. In each group of three repetitions, every profile occupies every order position once. Baseline/RAG receive no skills; Skill+RAG requires an explicit, nonempty, loadable selection.
- The plan and every trial transition are immediately written as atomic files. The host journals the run identity before broker/model dispatch. Interruption or failure does not erase previous trials; there is no blind automatic replay.
- Experiment/trial/plan identity is bound to the run's closing records. A run from another experiment with the same config, or a run resumed/resealed later, cannot be assigned to the old trial.
- `experiment-report` revalidates every reference's evidence, config/profile, experiment binding and observed manifest digest instead of trusting a cached summary. Corrupt, missing, legacy, incorrect or repeated references are excluded from comparison.
- Source/lockfile, the complete control config, a consistent logical knowledge snapshot including WAL and the actual skill context hash are checked. Local input drift stops the next trial or makes the current one unusable.

## Fixed defects and source boundaries

| Initial problem | New boundary | Source |
|---|---|---|
| A nonempty skill list broke baseline/RAG, while an empty list left Skill+RAG without a method | Separate config per profile; admission before calls for all arms | `experiment.ts:47`, `:78` |
| Results were saved only after all runs ended | Plan-first journal, pre-dispatch runId, persistence at every transition | `experiment.ts:124`, `:156`; `controller.ts:17` |
| Compare trusted a raw summary | Actual `verifyRun`, complete config/control, experiment and manifest binding | `experiment.ts:145`, `:200` |
| Removing the event chain tail left a valid prefix | Manifest v2 event count, final sequence/hash and terminal status seal | `store.ts:168`; `report.ts:105` |
| Tool file/checksum and execution event could diverge | Execution-time receipt hash and matching event/file/metadata/generation | `store.ts:71`; `report.ts:33` |
| Model usage/case tables could change without altering the event seal | Logical record snapshot digest; five tables and metadata excluding the lease | `store.ts:11`; `report.ts:118` |

These findings concern local integrity, invalid comparisons and stale records. The model has no SQL or general file tool; the defects were not classified as remote privilege escalation. All changes focus on these control boundaries. Older schemaVersion 1 manifests remain readable; they show weaker assurance with `eventSealVerified:false` and `recordsSealVerified:false` and are excluded from new comparisons. Resuming old tool history does not silently grant strong assurance.

The seal consists of logical record and file hashes; it is not a digital signature against a malicious local writer or a guarantee of whole-OS immutability. The checker is not rerun; recorded validation and evidence bindings are checked. Provider usage declarations and operator-supplied prices are not independent invoice verification.

## Usage

Example target/model addresses, owned-account identities and the private marker must be adapted to the operator's actual controlled environment. Planning requires no credential value and produces no network traffic:

```sh
bun harness/src/cli.ts compare-plan --config harness/examples/compare-owned-api.json --repetitions 3
bun harness/src/cli.ts experiment-report --experiment experiment_d4fd136ceeca416982da070e54f182c0
```

After explicitly configuring the actual model and target, `compare --config ... --repetitions 3` makes real model calls. Each trial uses the same budget; the plan separately displays the aggregate upper limits. Three repetitions contain nine trials. `experiment-report` is read-only; planned/partial/failed states exit 2, while a verified completed state exits 0. Planning is a separate operation; `compare` starts a new experiment and does not automatically replay an old plan.

`harness/experiments/<id>/plan.json` stores config and plan; `results.json` stores the journal/progress. Journal state, actual run outcome and comparison usability are separate fields. Usage missing because of a driver exception, uncertain physical attempt or interruption is not assumed to be zero.

## Actual verification

| Run | Result | Evidence |
|---|---|---|
| Latest combined offline suite: pilot, knowledge, process contention, experiment, report, actual SDK host writer | **82 passed, 0 failures; 268 assertions; six files** | [.state/.../combined-offline.log](.state/harness/verification/experiment-20261025/combined-offline.log) |
| Actual pinned OMP host module + `writeToolReceipt` + RunStore + verifyRun | Passed without opening a network/model session; verified new event/record seals and tool binding | [sdk-writer.log](.state/harness/verification/experiment-20261025/sdk-writer.log) |
| Actual CLI compare-plan, three repetitions | Exit 0; nine planned trials; **0 model/target calls** | [cli-checks.json](.state/harness/verification/experiment-20261025/cli-checks.json) |
| Actual CLI experiment-report, unexecuted plan | Exit 2/partial; three pending trials per profile; cost and duration `null` | [planned-report.json](.state/harness/verification/experiment-20261025/planned-report.json) |

Actual generated plan: [experiment_d4fd136ceeca416982da070e54f182c0/plan.json](harness/experiments/experiment_d4fd136ceeca416982da070e54f182c0/plan.json). Total upper limits: 360 target requests, 72 model attempts, 900.000 reserved tokens; total dollar limit is `null` because no price/USD cap was supplied. These are not consumption counts; no trial was executed.

Regressions use actual SQLite/RunStore/ledger/manifest/report components. In tests, the coordinator driver is an explicitly labelled synthetic offline record, `injected-host-test-driver`; no successful real LLM or HTTP scan is claimed. Tested cases include WAL-only changes, all-arm admission, runId capture at interruption, preserving earlier trials, side-effect rejection, wrong profile/experiment/run references, duplicates, resealing, event-tail deletion, tool/checksum divergence, model/case/metadata changes, legacy resume, lease release and VACUUM.

An independent read-only AI reviewer assessed the new coordinator, CLI, tests and host callback/lineage flow; the reported usage snapshot and manifest A/B race were fixed. No open blocking finding remained in the final source review. Dynamic counts belong to the main agent's final combined run. The working root is not a Git repository, so no commit/blame history could be produced.

## Measurement and remaining work

The report separates trial states, accepted **case IDs** and occurrences, case states, observed tokens, pending reservations, unresolved attempts, known cost subtotals and recorded wall-clock duration. If a trial is missing/uncertain, total cost is `null`; actual zero prices and zero durations are preserved. Repetitions are not converted into unique vulnerability counts, false-positive/recall rates without ground truth, or claims of method superiority.

Local fingerprint equality does not prove remote target reset/state equality or the weight version behind a model alias; the plan explicitly records `not-reset-or-equivalence-verified`. Backend/knowledge drift is observed; remote state requires a separate operator experiment/reset design.

No attempt was made to bypass the earlier sandbox loopback restriction. Current full HTTP/lab/three-profile SDK smoke runs still need separate verification. No paid-model, GPU, bulk-ingestion or email action occurred in this work. The SDK host writer test was not substituted for a real model session or network protocol smoke test.
