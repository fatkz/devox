# Primary-source comparison — 26 October 2026

This is a source review. No repository agents, installation scripts, target tests, or model calls were executed. Copied repositories, active OMP, and global settings were unchanged. No benchmark or discovery-performance result was reproduced.

## Current pins and license verification

Repository addresses came from local READMEs and [snapshots.json](snapshots.json). On 26 October, the read-only GitHub connection retrieved `GET /repos/<repo>/commits/main`, repository metadata, pinned README/LICENSE files, and relevant source files. All three current main HEADs matched the existing local pins; no new source checkout was made.

| Repository | Observed main HEAD | Repository status | Root license |
|---|---|---|---|
| [usestrix/strix](https://github.com/usestrix/strix/commit/200a501f15a24a4152f92897a6b72af238ee69ef) | `200a501f15a24a4152f92897a6b72af238ee69ef` | Public; commit 24 October 2026 | [Apache-2.0](https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/LICENSE) |
| [KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon/commit/4bd88c12a9096d0b78ceb2828729d12dca70fa60) | `4bd88c12a9096d0b78ceb2828729d12dca70fa60` | Public; commit 15 October 2026 | [AGPL-3.0](https://github.com/KeygraphHQ/shannon/blob/4bd88c12a9096d0b78ceb2828729d12dca70fa60/LICENSE); subcomponents may have separate licenses |
| [westonbrown/Cyber-AutoAgent](https://github.com/westonbrown/Cyber-AutoAgent/commit/54897ff91d16ed05bacfb9b96526021d7aaa3026) | `54897ff91d16ed05bacfb9b96526021d7aaa3026` | Archived in GitHub metadata; latest commit 29 November 2025 | [MIT](https://github.com/westonbrown/Cyber-AutoAgent/blob/54897ff91d16ed05bacfb9b96526021d7aaa3026/LICENSE) |

Current READMEs: [Strix](https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/README.md), [Shannon](https://github.com/KeygraphHQ/shannon/blob/4bd88c12a9096d0b78ceb2828729d12dca70fa60/README.md), [Cyber-AutoAgent](https://github.com/westonbrown/Cyber-AutoAgent/blob/54897ff91d16ed05bacfb9b96526021d7aaa3026/README.md). Product/benchmark statements in those READMEs are source claims, not measurements made by this comparison. A public GitHub code license does not automatically establish reuse rights for report datasets.

## Concrete control and evidence designs

### Strix: evidence identities and report closure fields

[`_verify_http_exchange_ids`](https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/tools/reporting/tool.py#L231) normalizes proxy exchange IDs and checks the current Caido project. Unknown IDs are rejected; a failed proxy query preserves IDs with a warning. The latter state must not be treated as a verified exchange. [`_validate_analysis_fields`](https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/tools/reporting/tool.py#L303) requires counterevidence, confidence, and conditions that would change severity; nonempty text alone is not independent validation.

Our [`checkedProposal`](../../harness/src/controller.ts) checks actual researcher receipt/run/generation/actor/endpoint binding. Acceptance depends on host-checker positive/negative controls and [`verifyRun`](../../harness/src/report.ts) seal verification. The tolerant proxy-unavailability behavior should not be transferred into the accepted-evidence gate. General Docker/device/browser/exploitation tools are outside this iteration's capability scope.

### Shannon: canonical output and restart integrity

[`canonicalizeReport` / `buildInputFingerprint` / `finalizeReport`](https://github.com/KeygraphHQ/shannon/blob/4bd88c12a9096d0b78ceb2828729d12dca70fa60/apps/worker/src/services/report-finalization.ts#L177) produce ordered canonical output from a model-authored report, and the input fingerprint includes renderer versions. The manifest records canonical JSON/Markdown separately from SARIF disposition: `committed`, `absent`, or `render_failed`. Integrity failures are distinct from retryable rendering failures.

[`readFileAtCheckpoint` / `validateDraftProgress`](https://github.com/KeygraphHQ/shannon/blob/4bd88c12a9096d0b78ceb2828729d12dca70fa60/apps/worker/src/services/report-checkpoints.ts#L44) distinguish absent, corrupt, and transient-read outcomes, and check model→canonical→final checkpoint lineage. Our durable receipt/seal/lease and batch-journal controls already cover much of this concern; adding Temporal or a Git-checkpoint executor would expand this iteration unnecessarily.

[`renderSarif`](https://github.com/KeygraphHQ/shannon/blob/4bd88c12a9096d0b78ceb2828729d12dca70fa60/apps/worker/src/services/sarif-renderer.ts#L260) emits SARIF 2.1.0 and does not present unassessed classes as a successful assessment. The same file can omit findings without locations and construct synthetic locations from HTTP metadata. Our black-box exporter must not invent source-code lines/locations; omission and incomplete scope must remain visible.

### Cyber-AutoAgent: structured tool output and retry scope

[`set_tool_execution_state` / `OutputInterceptor`](https://github.com/westonbrown/Cyber-AutoAgent/blob/54897ff91d16ed05bacfb9b96526021d7aaa3026/src/modules/handlers/output_interceptor.py#L27) buffer tool stdout/stderr and emit structured UI events. This UI path alone is not a durable, independently verifiable receipt; buffering does not establish a hard byte budget.

[Botocore configuration in `_create_remote_model`](https://github.com/westonbrown/Cyber-AutoAgent/blob/54897ff91d16ed05bacfb9b96526021d7aaa3026/src/modules/agents/cyber_autoagent.py#L219) enables adaptive retry with `max_attempts:10`. That retry setting should not be imported into our [host transport](../../harness/src/omp.ts), which reserves usage before each physical model attempt. General shell/plugin/automatic-installation surfaces are also excluded. The repository is archived; ongoing maintenance is not assumed.

## Small improvement selected for this iteration

**An operator-only deterministic SARIF export from a verified run.** No SARIF exporter existed on our CLI/report surface when this review began. This is separate from the semantic-staging validator: it does not interpret source reports or add a model tool.

Independent implementation boundaries:

1. Call `verifyRun(runId)` first; no export from broken seals/receipts/source evidence.
2. Emit only accepted cases. Do not promote proposals, source references, or incomplete cases. Failed/partial status and observed scope remain explicit; zero results do not establish absence of vulnerabilities.
3. Derive deterministic rule/fingerprint identities from verified existing data. Do not infer CWE/CVSS/severity or source-code locations.
4. Exclude raw response/header/credential data, query values, URL userinfo/fragments, and source-report text. Retain only origin+pathname when an endpoint is needed, and disclose that paths can still contain private information.
5. Do not write into a sealed run. Use immutable output/sidecars under `harness/exports/<runId>/`, bound to input-manifest digest and exporter version. Identical evidence should produce identical bytes.
6. Add offline 0/1-accepted, partial/failed, corrupt-evidence, query-secret-redaction, and repeated-export fixtures. No benchmark or live HTTP is required.

The design can inform an independent adapter; copying AGPL implementation code is not proposed. Keep the exporter small. This file records the comparison and design decision; implementation evidence is separate. The independent exporter and actual CLI export/reuse are now implemented: [SARIF guide](../../harness/SARIF.md).

## Source matching and limitations

GitHub pinned-file blob SHA1 values matched Git blob hashes calculated from local files:

| File | Git blob SHA1 |
|---|---|
| Strix `strix/tools/reporting/tool.py` | `3faf7fbd60ba1c75881ac44f3c264c87b2519277` |
| Shannon `report-finalization.ts` | `a263222d1cee75a7d593a637f4a28caf7e3bb7c2` |
| Shannon `sarif-renderer.ts` | `2869be855720d508aee529597bee30af1bd1a750` |
| Cyber-AutoAgent `output_interceptor.py` | `a4bdd9b0a05c25735d0e9eddc77b765cd7820261` |
| Cyber-AutoAgent `cyber_autoagent.py` | `cec80bb5763c1094ec3f732826fa59196fb3dd02` |

These matches pin the source review; they do not establish execution, security, or benchmark results. The entire repository/tool surface was not audited. A later research cycle starts by checking current HEAD differences; no continuous service or unperformed research is claimed.
