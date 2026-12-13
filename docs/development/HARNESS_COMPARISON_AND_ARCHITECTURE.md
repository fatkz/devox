# Black-box harness comparison and transferable design

## Decision

**Recommendation [INFERENCE]: our thin CLI and security-research control layer, with a pinned OMP SDK as the first agent backend.** This review did not establish sufficient reason to rewrite the full model/provider/session runtime. Nor did it establish that an existing harness's report boolean is independent verification.

This is not a conclusion that OMP discovers the most vulnerabilities. It is an architectural choice based on source-visible integration, licensing/maintenance costs, and the required black-box control contract. Detailed CLI decision: [OMP_VE_OZEL_CLI_KARARI.md](OMP_VE_OZEL_CLI_KARARI.md).

**Preserve the existing OMP installation:** these reviews/recommendations were not applied to the OMP code/config/session under test and do not authorize changing it. Separate local source snapshots were read.

## 1. Review scope and local files

- Target visibility: URL/domain/API/public specification and owned test accounts; no target source code.
- Priorities: IDOR/BOLA/BFLA, authentication/session, role/tenant boundaries, multistep business logic, reproducible impact.
- Five publicly accessible alternatives and OMP infrastructure were reviewed. This does not exhaust all harnesses. Selection represents distinct mechanisms: framework/handoff, deterministic compiler, durable workflow, phase/artifact pipelines, and semantic/adaptive memory.
- Reviews are source-level. Those harnesses were not installed/executed; no target/model run, new test result, or benchmark measurement was produced.
- Strix's previous 907-test record and historical XBEN results belong to earlier work, not new measurements from this comparison.
- All snapshots/reports remain inside the project. Commit manifest: [snapshots.json](research/harnesses/snapshots.json).

| System | Pinned commit | Detailed source review |
|---|---|---|
| Strix | `200a501f15a24a4152f92897a6b72af238ee69ef` | [Strix report](STRIX_BLACKBOX_INCELEME_VE_PLAN.md); source and earlier evidence under `research/strix/` |
| CAI, archive branch | `6dc79257777f5f1c9500b4d2319935d34a47412e` | [CAI](research/reports/cai-blackbox-review.md) |
| PentestGPT | `e8b1bb77d1ac00329675cec3b060aba971ec1ac8` | [PentestGPT](research/reports/pentestgpt-blackbox-review.md) |
| PentAGI | `cffed9485aa1cca70762cd08a57ac62a80406258` | [PentAGI](research/reports/pentagi-blackbox-review.md) |
| Shannon | `4bd88c12a9096d0b78ceb2828729d12dca70fa60` | [Shannon](research/reports/shannon-blackbox-review.md) |
| Cyber-AutoAgent | `54897ff91d16ed05bacfb9b96526021d7aaa3026` | [Cyber-AutoAgent](research/reports/cyber-autoagent-blackbox-review.md) |
| OMP | `0b5c27ab24719c86a5986b95ee55f4e75bc1aaa0` | [OMP integration review](research/reports/omp-integration-review.md) |

### Evidence classes

- **K — Behavior verified in source.** A mechanism enforced at the stated boundary, not a deployment/performance guarantee.
- **T — Design/operational gap.** A difference required by our black-box objective, not a confirmed target vulnerability/CVSS score.
- **A — Unresolved question.** Requires runtime, external dependency, deployment, or independent experiment evidence.

Prompt instructions, code enforcement, agent claims, recorded execution output, and independent reproduction are different evidence levels. A code-enforced mechanism is not automatically a semantic exploit oracle.

## 2. Distinct mechanisms actually visible in source

| System | Concrete mechanism — K | Relevant strength | Assumptions/gaps not directly transferable — T/A |
|---|---|---|---|
| Strix | Dynamic root/child research, shared proxy/browser/shell, provenance-labelled coverage, post-response shared LLM budget | Feature-oriented discovery and varied tools | Role chain largely prompt-based; HTTP IDs/report fields are not semantic proof |
| CAI | Selection/handoff orchestrator/workers, 2–4 bounded workers, real shell approvals, some provider pacing reservations | Bounded fan-out, explicit partial failure, approval semantics | Shell approvals do not cover every tool; archive/commercial versions/licenses differ |
| PentestGPT | Supervisor proposal → deterministic compile_plan → SQLite revision/lease → Executor → receipt-grounded compile_execution | Model alone cannot commit state; wrong task/run proof rejected | Receipt quotation does not establish the correct actor or unauthorized impact; external current backend remains a dependency |
| PentAGI | PostgreSQL Flow→Task→Subtask, real role-specific tool maps, distinct terminal/toolcall/vector logs | Durable task ownership, restricted reporter, restart handling | Platform users/tenants are not target actors; done/finished is not semantic verification |
| Shannon | Temporal activities, producer→reconciled task, deterministic materialization, digest/lineage-controlled publication, report state machine | Candidate retention, artifact integrity, separation of model drafts from canonical publication | OSS full scans require a source repository; white-box contribution is not URL-only black-box success |
| Cyber-AutoAgent | Strands+Mem0, operation-specific prompt copy, adaptive rebuilding, proof-pack existence gate | Working memory and experimental method versioning | Memory is not truth; proof-file presence is not semantic proof; self-rewriting policy is risky |
| OMP | Shared SDK/RPC/TUI engine, explicit restricted tools, fail-closed tool hook, durable session entries | Host our domain controls without rebuilding model/session infrastructure | Generic coding-agent capabilities are not target policy/actor/proof controls |

## 3. Critical findings and easy misreadings

### 3.1. Current PentestGPT is not its earlier paper architecture

**K:** the current autonomous entry point is the nested `pentestgpt_agent` package. The legacy three-LLM/PTT architecture and root compatibility wrapper are distinct sources. References: `pentestgpt_agent/pyproject.toml:14-32`; `trial.py:68-104,320-347`.

**K:** `compile_plan` checks target scope and dependency/basis relationships. EXPLOIT must reference the latest completed TEST observation for the same target. `plan.py:193-249`.

**K:** `compile_execution` checks run/revision/task/attempt/episode identities and recorded receipt text; ambiguous/truncated/fallback evidence can reduce DONE to PROGRESS. `execution.py:271-322,343-380`.

**T:** a completed TEST is not necessarily positive vulnerability evidence, the right target account, or fresh HTTP verification. Extend the compiler pattern with our actor/assertion contract rather than importing the entire implementation.

### 3.2. PentAGI's role-based tool separation is real

**K:** `GetReporterExecutor` exposes only `ReportResultToolName` and its handler. Primary, pentester, installer, and other roles have separate executors. `backend/pkg/tools/tools.go:997-1067,1296-1428,1811-1830`.

**T:** `TaskResult.Validate` and `Done.Validate` require a success field, but do not verify PoCs/negative controls. Restricting reporter authority is useful but distinct from evidence validation. `backend/pkg/tools/args.go:398-411`.

**K/T:** durable flow/task/subtask relations are useful; operator finish may mark open work finished. Separate closed lifecycle from assessed/validated cases. `controller/task.go:512-531`; `controller/flow_finish.go:176-235`.

### 3.3. Shannon has a strong artifact pipeline, not our source-free entry point

**K:** `parseStartArgs` requires both URL and repository. `apps/cli/src/index.ts:196-245`. Source-aware reconnaissance/authz prompts also depend on this input; accepting an empty directory does not establish URL-only support.

**K:** the inspected substrate uses `@earendil-works/pi-* ^0.84.4` and Temporal `1.15.0`, not OMP `@oh-my-pi/* 18.12.6`. `apps/worker/package.json:41-49`.

**K:** task materialization, candidate lineage, and final JSON/Markdown/SARIF hashes are actual controls. `ai/reconciliation/materialize.ts:92-137,193-203`; `services/report-finalization.ts:107-245`.

**T:** `proof_of_impact` text, `status=exploited`, and file hashes are not independent exploit assertions. `collectors/exploit-collector.ts:358-401,449-520`; `services/renumber-core.ts:128-165`.

### 3.4. Cyber-AutoAgent does not fully separate memory from evidence

**K:** Mem0 provides persistent semantic memory for selected findings/plans/observations; it is not model training. A reporting agent can have a narrower tool set than the main agent.

**K:** missing High/Critical proof-packs cause a real code-enforced downgrade to hypothesis. **T:** the essential check is `os.path.exists`; rationale is optional, and content/actor/run/assertion linkage is not established. `src/modules/tools/memory.py:1403-1430,1519-1530`.

**T:** adaptive rewriting that promotes memory/plan text into a privileged prompt may confuse source trust with policy authority. Our memory/RAG must stay data and cannot change fixed program policy. This review did not execute a prompt-injection exploit.

### 3.5. CAI's archive/license boundary affects selection

**K:** this snapshot is the `archive` branch. Selection/handoff and bounded workers exist, but this is not the same version as an older public package or current commercial product.

**K:** root LICENSE distinguishes MIT-derived components from research-only proprietary additions; commercial/professional/production use requires additional licensing. `LICENSE:3-23`.

**T:** a public repository or technical flag disabling a license check does not make the entire tree MIT. Understanding design patterns and copying code/prompts into a product are separate decisions.

### 3.6. OMP requires the correct control surface

**K:** `toolNames` alone is not an allowlist. Restricted host-owned tools require `restrictToolNames:true`; explicit SDK custom tools need `allowRestrictedCustomTools:true`. `sdk.ts:802-808,3546-3559,4235-4247`.

**K:** tool-handler timeout/errors block calls. The before-provider payload handler has different fail-closed semantics. The normal agent loop's awaited `addBeforeModelCall` is a separate gate. This difference matters for our CLI/SDK choice. `extensions/runner.ts:1609-1695,1945-1992,2171-2204`; `agent/src/agent.ts:1180-1199`; `agent-loop.ts:1380-1424`.

**T:** these APIs do not supply the target-scope/actor/evidence domain. Our host/broker/checker must provide it.

## 4. Closing shared gaps

These are **T** design decisions and proposed acceptance criteria, not executed results.

| Area | Observed limitation | Our contract | Measurable acceptance |
|---|---|---|---|
| Real egress | Scope text/task fields/filters often do not enforce dispatch | Host/OS egress enforcement plus HTTP policy broker; all tools use one policy revision | Zero forbidden-listener connections, including shell/browser/scanner without proxy environment |
| Traffic | Tool concurrency/scanner flags are not total RPS | Global+canonical-host admission covering retry/redirect/H2/subresources | Rate/burst or sliding-window policy reconciles with listener counters |
| Identity | Agent/platform/session names are not target accounts | Host-issued actors, fresh identity/role/tenant/owner, credential generation | Wrong cookie/tenant cannot establish B→A; A→A/B→B controls retained |
| Authority | Prompt roles differ from capabilities | Planner/discoverer/validator/reporter tool sets plus final dispatch gate | Renaming a role/direct tool call grants no capability |
| Evidence | Text/receipt/file presence/HTTP IDs have different strength | Case→attempt→execution→exchange→actor→assertion/control linkage | Unrelated/missing/cross-run/tampered artifacts cannot confirm a finding |
| Persistence | Transcript, model context, raw proof differ | Authoritative store not mutable by agent; minimum sealed portable bundle | Recipe/baseline/proof/controls/hash remain readable after sandbox removal |
| Recovery | Rereading state does not freeze a remote target | Lease/revision, uncertain-side-effect reconciliation, auth/state invalidation | No blind mutation replay after lost acknowledgement; fresh identity required |
| Completion | Done/finished is not coverage/impact | Separate run lifecycle, planned-case accounting, proof verdict | Failed/blocked/unattempted cases visible; zero findings is not a security judgment |
| Cost | Post-hoc totals omit helpers/in-flight work | Per-attempt reservation/settlement, unknown≠known-zero, same resume cap | If parallel reservations exceed budget, an inadmissible dispatch does not start |
| Memory/skills | Prior claims/adaptive prompts may become policy | Provenance/trust levels; fixed policy separate from versioned methods | RAG/memory cannot change actor/scope/proof enforcement |
| Files | A project-only prompt is not enforcement | OS/API confinement, controlled writer, separate sandbox for arbitrary subprocesses | All enabled paths reject external writes and record denial |

## 5. Mechanisms to combine in our harness

**Recommendation [INFERENCE]: independently combine small domain mechanisms instead of copying one complete product.**

1. **PentestGPT:** proposal→deterministic compilation→lease/revision→host commit; retain canonical receipt provenance.
2. **PentAGI:** actual role-specific tools, durable ownership, narrow reporter.
3. **Shannon:** producer/candidate lineage, lossless materialization, draft/canonical/final publication.
4. **CAI:** bounded fan-out, typed partial/all-failed outcomes, timeout→reject approval semantics, implemented independently within licensing constraints.
5. **Cyber-AutoAgent:** operation-specific method/prompt versions and short-reference working memory, without turning rewritten policy/vector memory into truth.
6. **Strix:** coordinated discovery tools and agent_reported/runtime separation, augmented with independent checker/evidence admission.
7. **OMP:** provider/tool loop, session/compaction, skills, SDK/RPC, without treating a generic engine as security-domain control.

These are transferable mechanisms; no measured performance superiority is inferred.

## 6. Measuring contribution

- Baseline/RAG/Skill+RAG should share engine/model/tool authority/scope/actor/evidence/checker/budget controls, so stronger reliability controls are not mistaken for skill benefit.
- RAG versus Skill+RAG measures marginal skill contribution; baseline versus RAG measures retrieval contribution. Use versioned feature/actor/operation/state cases, not merely a broad 'find IDOR' instruction.
- Keep vulnerable/fixed fixtures, positive/negative controls, public-resource explanations, wrong credentials, stale sessions, interruptions, and partial proof separate.
- Record distinct confirmed findings, independent reproduction, false positives, inconclusive/proof gaps, planned/attempted/assessed cases, actual target requests, tokens, duration, and cost certainty.
- Real programs lack exhaustive ground truth. Do not invent a 'no vulnerabilities' conclusion or miss rate. Coverage is relative to a known versioned planned inventory.
- Shannon source-aware benchmarks, CAI archive/PyPI/commercial variants, PentestGPT legacy/current designs, and historical Strix XBEN results cannot simply be placed in the same comparison table.

## 7. Open questions and review limits

- Current external provider/wrapper dependencies, image inventories, live OS/network enforcement, provider invoices, and actual authorization/business-logic performance were not fully reviewed/measured.
- PentestGPT's pinned external UnifiedAgent dependency, PentAGI Cloud SDK notice/README licensing differences, and CAI file-level licensing remain questions in their individual reports.
- This was research/architecture delivery, not a complete product implementation or demonstrated benchmark superiority. The harness was not yet implemented at this historical point.
- Bulk ingestion and production migration were stopped. Preparation code was removed from active packages into `research/deferred-ingestion/`, an archive not to execute. No new bulk run was applied to the existing database.
- A deferred subtask violated the project-local temporary-file rule and reported touching other jobs' temporary files during cleanup. Complete cleanup/restoration was not verified. `.state/operation-incident.json` records the incident separately; it was not concealed as full compliance of these harness reviews.
