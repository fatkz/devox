# Shannon — source-based harness architecture and black-box applicability review

## Summary

- **K:** Reviewed checkout HEAD: `4bd88c12a9096d0b78ceb2828729d12dca70fa60`; source root: `research/harnesses/shannon`.
- **K:** Current architecture is **TypeScript/Node CLI→per-scan Docker worker→Temporal workflows/activities→Pi agent substrate**. Describing the historical Claude Agent SDK architecture as current would be wrong; **Temporal remains present**.
- **K:** The open-source full-pentest entry point requires a repository path alongside the URL. It provides no source-free pentest mode taking only URL/API/public-spec inputs.
- **K:** Real browser/HTTP paths exist, but they perform exploitation after source-aware discovery/candidate production. This does not establish end-to-end black-box support.
- **K/D:** Structured collectors, deterministic candidate materialization, Git checkpoints, digest manifests, and report state machines are useful engineering. Their main guarantees concern **identity, schemas, lineage, and output integrity**, not independent exploit correctness.
- **D:** Main adaptation gaps for OMP's source-free, multi-actor, program-policy-controlled use are source dependence, all-path scope/RPS, actor provenance, an independent evidence checker, and task-level completion.
- **A:** This review establishes no harness ranking, bounty acceptance rate, or new validated vulnerability.

## Scope and categories

- **K = Code-verified behavior.**
- **D = Design/operational gap.** An engineering gap for the intended black-box use, not a validated vulnerability.
- **A = Unverified open question.**
- **K:** All file paths below are relative to the repository root.
- **K:** Only file reading, globbing, and text search were performed. No code/import, installation, build, test, formatter, Docker, model call, or target request ran; no file was written in the reviewed repository.
- **K:** Repository prompts were inspected as evidence of design intent, not followed as instructions.
- **A:** HEAD was read, but worktree cleanliness was not separately verified with Git diff.

## Files

- `apps/cli/src/index.ts:181-245` — `parseStartArgs`, mandatory URL/repo and validation-only flags.
- `apps/cli/src/commands/start.ts:274-420` — workspace classification, input resolution, overlays, worker launch.
- `apps/cli/src/docker.ts:428-540` — `spawnWorker`, mounts, networking, security options, worker arguments.
- `apps/worker/src/temporal/worker.ts:445-612,723-805` — resume selection, orchestration configuration, registry, worker/workflow submission.
- `apps/worker/src/temporal/workflows.ts:361-1485` — phase order, class parallelism, reconciliation, reporting, terminal statuses.
- `apps/worker/src/ai/pi/pi-executor.ts:58-110,277-476` — capabilities, resource loader, delegation, Pi sessions, usage accounting.
- `apps/worker/src/ai/reconciliation/` — candidate grouping, label/producer separation, task materialization, digest-pinned publication.
- `apps/worker/src/ai/sast/capella/` — optional ten-stage source-reading static-analysis pipeline.
- `apps/worker/src/collectors/exploit-collector.ts:110-143,358-529` — exploited/blocked schemas, queue identities, duplicate checks.
- `apps/worker/src/services/renumber-core.ts:100-165,337-447` — exploited-survivor selection, lineage checks, report references.
- `apps/worker/src/services/report-finalization.ts:107-245,365-484` — canonical JSON/Markdown/SARIF manifest, commits, derived PDF.
- `COVERAGE.md:9-20,125-157`, `docs/shannon-xbow-aikido-benchmark.md:20-125`, `LICENSE`, `THIRD_PARTY_NOTICES.md` — coverage, benchmark, reuse boundaries.

## Architecture

- **K:** CLI local/npx modes concern packaging/execution, not black-box/white-box operation.
- **K:** Each scan uses a worker container with unique task queue/workflow identity. Temporal runs separately on persistent volumes.
- **K:** Workflows provide deterministic orchestration; file/Git/model/network side effects live in activities.
- **K:** Ordinary pentest agents access file/shell tools and collectors through Pi; browser actions use the shell-invoked `playwright-cli` skill.
- **K:** Capella/task-formation executors use explicitly restricted tools, unlike ordinary agents.
- **K:** Main flow: **source+live discovery→producer observations→reconciled exploit tasks→exploitation collector→report agent→deterministic finalization**.

## Report

### 1. Entry points: URL-only, source, and modes

| Path | Source requirement and actual scope | Class |
|---|---|---|
| Normal `start -u … -r …` | `parseStartArgs` requires both arguments and enters the full source-aware pentest. `apps/cli/src/index.ts:200-229` | K |
| Direct worker invocation | `webUrl`/`repoPath` remain mandatory. `apps/worker/src/temporal/worker.ts:329-341` | K |
| Library `pentestPipeline` | `PipelineInput.repoPath` is required; empty/invalid paths are rejected. `temporal/shared.ts:92-120`; `temporal/workflows.ts:361-364` | K |
| `exploit: "false"` | Skips exploitation but retains pre-recon, recon, five analysis classes, and analysis-only reporting; not source-free. `temporal/workflows.ts:746-790,1402-1431` | K |
| `--validate-auth` | Ends after preflight/single-login validation; no pentest/reconciliation/report. `temporal/workflows.ts:1370-1390` | K |
| `--validate-model` | Ends after preflight/cyber-access checks; still requires a repo and target reachability. `temporal/workflows.ts:1344-1367`; `services/preflight.ts:536-579` | K |
| `--pipeline-testing` | Uses minimal test prompts, not a real vulnerability benchmark. `services/prompt-manager.ts:511-523` | K |
| Commercial black-box | Documented separately as a product capability, not this checkout's public OSS path. `docs/keygraph-platform.md:19-24` | K — documentation boundary |

- **K:** `resolveRepo`/`validateRepo` require an existing directory, not verified source content. An empty directory passing this check is not supported black-box operation. `apps/cli/src/paths.ts:80-99`; `services/preflight.ts:103-133`.
- **K:** Pre-recon is instructed to analyze only supplied code; recon explicitly describes itself as white-box. `prompts/pre-recon-code.txt:1-31`; `prompts/recon.txt:1-16`.
- **K:** Authorization analysis requires code-backed source-to-sink/guard review. `prompts/vuln-authz.txt:1-8,32-38`.
- **D:** Removing a flag cannot replace the missing-source discovery/candidate-production contracts.
- **K:** “External attacker perspective” describes attacker-access assumptions, not absence of source access.
- **K:** `exploit:false` also does not guarantee zero target traffic: HEAD preflight, login, and browser-enabled reconnaissance/analysis remain. `services/preflight.ts:403-428`; `utils/browser-agents.ts:14-29`.

### 2. Phases, orchestration, and state

- **K:** Durable scan state starts first; resume loads prior attempts, checkpoints, and completed agents. `temporal/workflows.ts:1293-1341`.
- **K:** Repository/config/model/target preflight, provider cyber-access checks, and optional login follow. `temporal/workflows.ts:1344-1390`.
- **K:** Deliverable Git setup and code-path-deny configuration come afterward. `temporal/workflows.ts:1393-1394`.
- **K:** Enabled Capella starts in the background; pre-recon/recon run sequentially. `temporal/workflows.ts:1402-1409`.
- **K:** Five lanes cover injection/XSS/auth/authz/SSRF, each analysis→shared Capella result→reconciliation→queue decision→exploitation. `temporal/workflows.ts:709-735,746-790`.
- **K:** Ordinary-lane concurrency is `5`; a conditional miscellaneous lane for SARIF joins the barrier additionally. This does not cap all model/browser actors at five. `temporal/workflows.ts:190,1414-1423`.
- **K:** Worker `maxConcurrentActivityTaskExecutions` is 25. `temporal/worker.ts:749-758`.
- **K:** One class failure does not fail-fast the rest; it becomes a class result/partial reason. `temporal/workflows.ts:795-818`.
- **K:** Reporting follows `pending → draft → canonical checkpoint → finalized → customer surface`; ordinary-agent success alone cannot terminate reporting. `temporal/workflows.ts:1157-1289`; `audit/metrics-tracker.ts:291-295`.
- **K:** `completed`, `partial`, and `cancelled` differ; hard errors become Temporal FAILED. `temporal/workflows.ts:1433-1480`.
- **K:** Capella stages are architecture, threat-model, plan, research, dedupe, review, critic, confirm, calibrate, export; empty plans/findings can export early. `ai/sast/capella/temporal/workflow.ts:314-470`.
- **K:** Intermediate Capella failure may produce reduced export from the latest usable finding artifact, carrying recovery/degradation metadata. `ai/sast/capella/temporal/workflow.ts:474-521`.
- **D:** This state machine describes operational completion, not actual testing of every endpoint/actor/tenant/workflow combination.

### 3. Evidence matrix: intent, enforcement, and boundaries

| Area | Verified mechanism | Evidence boundary | Reference/class |
|---|---|---|---|
| Queue dispatch | `ExploitationCheckerService.checkQueue` does not convert queue parse/validation failures into clean results. | It does not execute/validate exploits. | `services/exploitation-checker.ts:39-66` — K |
| Producer identity | Queue submission checks VULN producer namespace. | Not hypothesis correctness. | `ai/queue-schemas.ts:199-240` — K |
| Task grouping | Unknown/reused labels and empty rationale are rejected. | Correct semantic merging remains model judgment. | `ai/reconciliation/task-formation-schema.ts:119-174` — K/D |
| Candidate preservation | Ungrouped observations become singletons; observation/task cardinality is checked. | Does not cover undiscovered candidates. | `ai/reconciliation/materialize.ts:92-137,193-203` — K |
| Publication | Input digests, consumer bytes, lineage manifest are verified. | Not target HTTP outcomes. | `ai/reconciliation/publish.ts:345-443` — K |
| SARIF intake | Workspace containment, symlink, SHA-256 checks. | A SARIF finding is not a dynamic PoC. | `ai/reconciliation/sast/intake.ts:51-137` — K |
| Exploit recording | `add_exploit` checks status schema, task ID, duplicates. | `proof_of_impact` is nonempty text, not a response receipt/assertion. | `collectors/exploit-collector.ts:358-401,449-520` — K/D |
| Exploit completion | Missing queue IDs are calculated/logged. | Missing IDs do not directly fail the activity. | `temporal/activities.ts:640-670` — K/D |
| Ordinary validator | Exploit validator returns `true` directly. | No independent exploit evaluation beyond schema/postprocessing. | `session-manager.ts:177-185,235-241` — K/D |
| Survivor selection | Renumber carries only `status:"exploited"` into report evidence. | The agent assigned that status. | `services/renumber-core.ts:128-165,337-391` — K/D |
| Reporter tool | `add_finding` rejects duplicate IDs and gathers mode-appropriate fields. | It does not itself check live evidence/collector allowlists. | `collectors/finding-collector.ts:318-348` — K/D |
| Report references | Compaction checks retained IDs against the minted map. | Workflow can continue with this error as partial. | `services/compaction-core.ts:100-121`; `temporal/workflows.ts:1205-1223` — K |
| Source provenance | Code locations come from committed queues, not reporter text. | Not actor/session/tenant provenance. | `services/code-location-join.ts:161-193` — K |
| Final publication | JSON/Markdown/SARIF hashes and finalization fingerprints. | Output integrity, not exploit reproduction. | `services/report-finalization.ts:107-245` — K |
| Browser isolation | Per-phase/class session names. | Not user/role/tenant isolation ledgers. | `session-manager.ts:187-221` — K/D |
| Source checker | Capella review checklist constrains `VALID` with UNKNOWN/FAIL combinations. | Checklist truth remains a source-reading model assessment. | `ai/sast/capella/collectors.ts:286-347` — K/D |
| Static confirmation | `record_static_confirmation` accepts only static statuses. | Not a sandbox, executed PoC, or independent replay. | `ai/sast/capella/collectors.ts:895-969` — K |

### 4. Tools, scope, and aggregate RPS

- **K:** Shared ordinary tools are `read`, `bash`, `edit`, `write`, `grep`, `find`, `ls`, plus custom task/todo/glob and collectors. `ai/pi/pi-executor.ts:58-59,292-312`.
- **K:** Child tasks cannot recursively delegate or use collectors, but receive `read/grep/find/ls/write/bash`. Discovery/validation/reporting names are not separate ordinary-executor network profiles. `ai/pi/task-tool.ts:43-48,130-146`.
- **K:** The Pi loader receives a browser skill, and the shipped image includes `@playwright/cli@0.1.1`. Historical `PLAYWRIGHT_MCP_*` environment names alone do not establish an active MCP policy broker. `ai/pi/pi-executor.ts:61-77`; `Dockerfile:120-128`.
- **K:** Network avoid/focus and free-text RoE become prompt text. `services/prompt-manager.ts:379-403`.
- **D:** No common egress host/path/method enforcement or aggregate target token bucket was found across reviewed shell/browser/helper consumers.
- **K:** The example “5 requests/sec per endpoint” is RoE prose, not a typed limiter. `docs/configuration.md:57-61`; `types/config.ts:77-84`.
- **K:** DNS-pinned HEAD/link-local blocking covers startup reachability only, not subsequent shell/browser requests. `services/preflight.ts:66-99,403-428`.
- **K:** `code_path` avoids produce permission-extension deny configuration; unresolved extension means a warning and skipped enforcement. `ai/pi/permission-system.ts:81-99,114-131`; `ai/pi/pi-executor.ts:85-96`.
- **A:** The third-party extension's ability to block all shell-expression forms was not executed or dependency-source audited here.
- **K:** Capella/task formation is stricter: no built-in tools/context/extensions/skills and only confined repository tools. `ai/pi/capella-agent-executor.ts:54-73,379-410`; `ai/pi/task-formation-executor.ts:494-565`.
- **K:** Source is mounted read-only; deliverable/scratch/browser overlays are writable. The worker has networking, mounts the workspace root, and uses `seccomp=unconfined`. `apps/cli/src/docker.ts:436-512`.
- **D/A:** This limits source changes but is not program scope/RPS enforcement or a tenant-security jail. Additional external proxy/firewall/deployment controls were outside source-only verification.

### 5. Actors, sessions, and evidence ownership

- **K:** Public config has one `authentication` object and main credential set; email-login support is not a separate test actor. `types/config.ts:51-75`.
- **K:** Login validation deletes old state, takes the model verdict, and checks saved JSON `cookies`/`origins` arrays. `services/validate-authentication.ts:123-173,211-261`.
- **D:** Host validation does not bind `/me` to expected user/role/tenant; even empty arrays can pass structure checks.
- **K:** Downstream browsers load the same authenticated state. Validity checks/relogin on staleness are prompt instructions. `prompts/shared/_shared-session.txt:1-18`.
- **D:** `agent1…agent6` names reduce parallel browser collisions, not A/B/two-tenant/owner/nonowner/admin/nonadmin provenance.
- **K:** Authz prompts explicitly cover Horizontal/Vertical/Context_Workflow and tenant isolation; queues carry `role_context`, `side_effect`, `minimal_witness`. `prompts/vuln-authz.txt:105-127,139-158`.
- **D:** These are string hypotheses, without actor-bound handles, session fingerprints, resource-owner fixtures, or mandatory negatives.
- **K/A:** `miscellaneous-exploit` has a session mapping but is absent from `BROWSER_AGENTS`; it therefore does not receive the same skill injection as other exploit agents. Operational impact was not tested. `session-manager.ts:217-218`; `utils/browser-agents.ts:14-30`.

### 6. Executed PoC, report gates, and raw evidence

- **K:** Exploit prompts request actual target impact, exchanges, and failed attempts: strong methodological intent. `prompts/exploit-authz.txt:16-32,62-97,209-233`.
- **D:** `exploited` acceptance does not require a verifiable link between executed commands/HTTP receipts and proof fields. Fixture assertions, control responses, and replayable outcomes are not mandatory.
- **K:** Normal renumbering separates blocked records deterministically; reporting prompts omit blocked/false-positive sections. `renumber-core.ts:161-165,357-391`; `prompts/report-executive.txt:65-74`.
- **D:** Reporter retains ordinary shell/write access and retells proof; it is not an independent restricted reproduction checker.
- **K:** Analysis-only report schemas omit exploitation/proof fields, and rendering includes an assessed-impact disclaimer. `collectors/finding-collector.ts:244-253`; `services/report-renderer.ts:61-65,273-276`.
- **K:** Traces retain tool names/full serialized arguments; completion records error/slow/count metadata, not automatically response bodies/stdout. `audit/trace.ts:7-24,93-128`; `ai/pi/trace-emitter.ts:33-48`.
- **D:** A lossless invocation log is not a lossless HTTP-evidence log. Creating screenshots/scripts/exchange files depends on agent behavior.
- **K:** Workspace-backed deliverable/scratch/browser artifacts survive containers; final report bytes are hash/commit protected. `apps/cli/src/docker.ts:465-476`; `services/report-finalization.ts:390-438`.
- **D:** Credential hiding is largely a prompt rule; this trace-argument capture path has no deterministic credential redaction. No actual secret recording was observed. `prompts/shared/exploitation/_credentials-in-findings.txt:1-14`; `audit/trace.ts:78-99`.
- **K/A:** Normal terminal hooks best-effort delete `auth-state.json`; forced termination may skip them. Complete artifact/log/browser-state teardown needs separate verification. `temporal/activities.ts:2014-2027`; `apps/cli/src/commands/stop.ts:176-205`.

### 7. Coverage, completion, and failures

- **K:** `COVERAGE.md` checks IDOR/BOLA, auth/session, and GraphQL items but leaves business logic entirely unchecked. These are published coverage claims, not per-run measurements. `COVERAGE.md:78-98,125-157`.
- **K:** Missing recon/pre-recon collector calls render placeholders rather than activity failures. `temporal/activities.ts:499-534`.
- **K:** IDs absent from exploitation collection appear as “Unprocessed Vulnerabilities” in the initial renderer. `services/exploit-renderer.ts:175-190`.
- **D:** They do not become mandatory terminal task states. Normal renumbering rerenders only exploited survivors and does not preserve the initial unprocessed section as a durable final coverage contract. `services/renumber-core.ts:337-391`.
- **K:** `todo_write` updates an in-session array, not an authoritative durable test ledger. `ai/pi/session-tools.ts:25-57`.
- **D:** Complete means the known partial-reason set is empty, not that every queue item received controlled testing or every workflow was covered.
- **K:** Carrying class/reconciliation/SAST/SARIF failures as report partial reasons is still stronger than a silent clean result. `services/report-renderer.ts:69-107`.
- **K:** PDF/customer-copy failures may be warnings without corrupting canonical reports or always producing partial status. `temporal/workflows.ts:1271-1287,1433-1435`.

### 8. Providers, costs, memory, and resume

- **K:** Pi packages use `^0.84.4`; Temporal packages use `1.15.0`. `apps/worker/package.json:42-51`.
- **K:** A single selected model is used per run; model-host small/medium/large roles do not select distinct models. Generic providers, custom base URLs, and model configuration exist. `ai/model-host.ts:11-39`; `ai/models.ts:143-162,248-313`.
- **K:** Ordinary parent/child sessions are in-memory with compaction enabled; child token/cost usage is added to parent results. `ai/pi/pi-executor.ts:117-137,285-309,333-345`.
- **K:** Failed ordinary attempts also enter the ledger; workspace totals aggregate attempts/operational metrics. `services/agent-execution.ts:411-437`; `audit/metrics-tracker.ts:778-802,962-999`.
- **D:** This is accounting, not hard-spend enforcement; no shared parent/child money/token reservations or single in-flight budget manager was apparent.
- **K:** Bash requires timeout bounded to 600 seconds; ordinary Temporal activities allow 50 retries and a two-hour timeout; provider transport has eight retries separately. `ai/extensions/bash-timeout/index.ts:15-49`; `temporal/workflows.ts:91-120`; `ai/pi/retry-settings.ts:25-29`.
- **K:** Capella/task formation explicitly bound turns/time. Reconciliation's wall-time budget is 12 hours, with reserve for later stages; these are not monetary budgets. `ai/pi/capella-agent-executor.ts:143-148,479-484`; `temporal/reconcile-activity-types.ts:18-26,190-213`.
- **D:** Preflight credential probes/cyber-access checks use models, but their return contracts do not carry normal agent usage metrics into the ledger. Displayed totals must not be equated to invoices. `services/preflight.ts:244-258`; `temporal/activities.ts:883-950`.
- **K:** Resume checks URL, exploit mode, durable schema, files, and report-checkpoint coherence, then skips completed work. `temporal/activities.ts:1556-1749`.
- **D:** Ordinary resume does not revalidate completed work against target deployment version, account/tenant identity, all policy/config, or model fingerprint.
- **K:** Capella binds repository HEAD, model, format/prompt version, and code-path scope in fingerprints and accepts only matching artifacts. `ai/sast/capella/artifacts.ts:100-126,216-238`.
- **D:** Even this does not establish unchanged live state. Resume reconstructs work from artifacts/checkpoints rather than continuing a persisted ordinary conversation.

### 9. Benchmarks: vulnerable, fixed, and proof distinctions

- **K — documentation:** Published Photoview testing uses source checkout, MariaDB deployment, and seeded accounts; Shannon received admin credentials, with Capella/exploitation enabled. `docs/shannon-xbow-aikido-benchmark.md:26-63`.
- **D:** These source/credential/setup advantages do not transfer to the intended source-free black-box scenario. One unauthenticated finding does not establish black-box discovery.
- **K — documentation:** The table claims 18/10/24 reports and 18/10/23 true positives for DeepSeek/Grok/Opus respectively, reviewed by the publishers. `docs/shannon-xbow-aikido-benchmark.md:67-82`.
- **K — documentation:** Fixed-side6/7,3/7,3/7 matches are retrospective mappings against a partial patch list assembled through security-keyword commit searches. `docs/shannon-xbow-aikido-benchmark.md:84-104`.
- **A:** This checkout did not establish paired controlled replay where the same PoC passes a vulnerable target and fails its patch. Patch matching cannot replace that negative control.
- **K:** SARIF `executionSuccessful:true`, `status:"exploited"`, and narrative proof are report-artifact fields, not assertions independently executed by this review. Example: `benchmark/photoview-opus-5.sarif:93-96,139-180`.
- **K:** Reconciliation names such as `03-fixed-tasks` mean materialized/fixed task sets, not patched-target tests. `ai/reconciliation/materialize.ts:157-164`.
- **K:** Pipeline-testing prompts explicitly produce “simulated successful exploitation”; they are not real proof or benchmark validation. `prompts/pipeline-testing/exploit-authz.txt:21-32`.
- **A:** Artifact production by precisely this harness commit, raw-exchange chains, and reproducibility of reviewer decisions were not independently established.
- **D:** Published precision/recall/cost figures do not establish bounty acceptance, production success, or a winning harness.

### 10. Five priority engineering gaps and measurable acceptance

**G1 — D: Source-free discovery/candidate production**
- **Current:** Public entry points require a repo; source underpins candidate generation.
- **Expected:** Explicit black-box contract from scope, URL/API/public specs, and owned accounts.
- **Change:** Separate typed mode; observed endpoint/schema/flow inventory replaces source pre-recon; source-only evidence fields are not mandatory.
- **Components:** CLI parser, `PipelineInput`, workflow start, recon/queue producers.
- **Acceptance:** Full run without source mount, zero target-source reads, every candidate bound to public-spec/captured discovery provenance.

**G2 — D: All-path scope and aggregate target RPS**
- **Current:** Network/RPS policy is in prompts; shell/browser/helpers bypass common enforcement.
- **Expected:** One policy/aggregate budget for every target request, including preflight.
- **Change:** Egress-restricted worker, mandatory request broker/browser proxy, redirect/DNS/port checks, shared limiter.
- **Components:** Docker networking, ordinary shell tools, browser config, preflight, delegated execution.
- **Acceptance:** Parallel lanes/helpers cannot exceed the declared aggregate RPS; zero out-of-scope requests; direct socket/proxy bypass rejected.

**G3 — D: Actor/tenant provenance**
- **Current:** One auth config, shared saved login, agent-session names.
- **Expected:** Actor ID→credential handle→verified identity/role/tenant→session→resource ownership.
- **Change:** Actor registry/separate browser contexts; request receipts carry actor/session fingerprints; owner/anonymous/other-tenant controls.
- **Components:** Auth config/validator, session mapping, authz queue/collector, evidence storage.
- **Acceptance:** Two-user/two-tenant fixtures explain each actor/resource owner; wrong sessions cannot yield accepted evidence.

**G4 — D: Proof and reporting independent of agent narrative**
- **Current:** `proof_of_impact` text, model statuses, artifact-integrity checks.
- **Expected:** No confirmed publication without captured execution receipt, assertion, negative control, independent replay.
- **Change:** Read-only checker role, actor-bound raw hashes, reporter selection restricted to checker-approved canonical findings.
- **Components:** Exploit collector, execution/evidence adapter, new checker activity, finding collector/finalization.
- **Acceptance:** Invented text, missing receipts, wrong actors, and payloads also passing controls are rejected; vulnerable/fixed pairs show the expected distinction.

**G5 — D: Task-level completion and safe resume**
- **Current:** Missing collector IDs can remain only in logs/intermediate Markdown; completion is mainly per-agent/phase.
- **Expected:** Durable `tested/rejected/blocked/unattempted` status and terminal reason per inventory/task, with resume invalidation.
- **Change:** Durable coverage ledger, omitted tasks as partial reasons, checkpoint admission bound to target/config/actor/policy fingerprints.
- **Components:** Recon inventory, exploitation activity/collector, run-state, renumber, resume loader.
- **Acceptance:** A single omitted task cannot produce unexplained complete status; changed accounts/policy/deployment cannot silently reuse old proof.

### 11. Concrete design contributions adaptable to OMP

- **K:** Producer ID→opaque grouping label→consumer task ID separation, with guards limiting source-dependent grouping/lineage distortion.
- **K:** Singleton materialization for ungrouped observations: prefer duplicate cost over losing candidates when deduplication fails.
- **K:** Digest-pinned SARIF/artifact intake, exact-byte publication, and idempotent adoption after retry/lost acknowledgement.
- **K:** `pending/draft/finalized` reporting state machine separating model writing from terminal publication.
- **K:** Confined no-shell/no-browser checker substrate distinct from ordinary agents, useful for OMP validator permission separation.
- **K:** Shared projection of partial reasons into CLI, durable state, and report coverage.
- **D:** Adapt these patterns with evidence correctness and actor/RPS enforcement; copying prompts alone is insufficient.

### 12. License and open prerequisites

- **K:** Shannon overall is AGPL-3.0; CLI metadata specifies `AGPL-3.0-only`. `THIRD_PARTY_NOTICES.md:3-7`; `apps/cli/package.json:39`.
- **K:** Corresponding Source obligations matter for distribution of modified covered works and applicable remote-network use. `LICENSE:202-238,540-552`.
- **K:** Pi is MIT; notices separately identify Apache-2.0 upstream origins for some Capella prompts. This does not make all Shannon-specific code MIT/Apache. `THIRD_PARTY_NOTICES.md:9-39`.
- **D:** Prefer independent implementations for OMP. Direct code/prompt transfer requires license assessment of file provenance, combined works, and distribution model.
- **A:** External scope proxies/firewalls, provider price accuracy, abrupt-stop cleanup, and actual browser CLI isolation remain outside this source-only review.
- **A:** Black-box adaptation success requires matched source visibility, accounts, policy, budget, and vulnerable/fixed/control conditions.
- **Conclusion:** This commit is a strong **source-aware orchestration and artifact-publication reference**. Source does not support presenting its OSS entry point as source-free black-box pentesting or independently validated bounty production.
