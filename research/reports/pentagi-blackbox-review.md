# PentAGI — Black-box research harness architecture review

- **Reviewed source:** `research/harnesses/pentagi`.
- **Pinned revision:** `cffed9485aa1cca70762cd08a57ac62a80406258`; `.git/refs/heads/main` points to this value.
- **Source link:** [pinned revision](https://github.com/vxcontrol/pentagi/tree/cffed9485aa1cca70762cd08a57ac62a80406258).
- Paths below are relative to this repository root.
- **Method:** local file reading, text searches and file-layout inspection only.
- **No target execution:** no code/import, tests, build, Docker, model calls, network tests, email or database operations were run; no files were changed.
- Git working-tree cleanliness was not measured separately; the revision basis is the stated checkout pointer.
- **K:** behavior verified in source code.
- **E:** design or operational gap.
- **S:** unresolved question.
- Gaps were not described as verified target vulnerabilities; no CVSS or performance ranking was produced.

## Summary

- **K:** PentAGI centers on a PostgreSQL-persisted **Flow → Task → Subtask → agent message-chain/toolcall** hierarchy, rather than a freely growing agent graph.
- **K:** Distinct tool sets for fixed specialist roles are actually enforced: the primary orchestrator cannot directly use a terminal; pentester/coder/installer can; reporter can call only `report_result`.
- **K:** Durable lifecycle, terminal/toolcall records, helper model chains and reload paths are actual engineering contributions, not merely README claims.
- **E:** This persistence does not provide an acceptance contract for in-scope traffic, aggregate target RPS, correct target accounts, independent exploit validation or portable raw evidence.
- **E:** In particular, `finished`, toolcall `success` and graph “successful tools” must not be read as equivalent to verified security impact on the target.
- **S:** Black-box discovery success, false-positive and independent reproduction rates under the same model/target/budget cannot be derived from this source review.

## Files

- `backend/cmd/pentagi/main.go:124-275` — PostgreSQL/sqlc/GORM, migrations, Docker/provider/controller setup and active-flow restoration.
- `backend/pkg/controller/flows.go:270-388` — flow reservation, asynchronous preparation and durable preparation errors.
- `backend/pkg/controller/flow.go:172-337,339-527,1288-1337` — execution context, container preparation, restoration and continuation.
- `backend/pkg/controller/task.go:50-156,341-483` — task creation, sequential subtask execution and reporter result.
- `backend/pkg/controller/subtasks.go:78-193` — plan generation, refinement, replacement of planned rows and next work.
- `backend/pkg/providers/{provider.go,performer.go,performers.go}` — primary barrier, agent loop, supervisor calls, reporting and usage accounting.
- `backend/pkg/tools/tools.go:811-1067,1296-1428,1811-1831` — actual role-specific tool/callback sets.
- `backend/pkg/tools/{executor.go,terminal.go,browser.go}` — dispatch, logging, result reduction, shell and scraper execution.
- `backend/pkg/docker/{client.go,worker_spec.go,sandbox.go}` — worker capabilities, network/volume setup and optional nested-Docker policy preflight.
- `backend/migrations/sql/20241026_115120_initial_state.sql:113-243` and `backend/sqlc/models/` — persistent workflow/log model.
- `frontend/src/lib/report/report.ts:91-185` — actual Markdown/PDF report export inputs.
- `LICENSE`, `NOTICE`, `EULA.md`, `README.md:4231-4247` — source license, usage terms and conflicting SDK descriptions.

## Architecture — Actual entrypoint and execution flow

1. **K — Input:** REST `CreateFlow` uses the session user and `flows.create` permission; it receives `input`, provider and optional functions/resources.
   Source: `backend/pkg/server/services/flows.go:329-381`; `backend/pkg/server/models/flows.go:85-95`.
2. **K — Black-box prerequisite:** a target repository is not required; URL/API/public spec and owned-account information can be supplied as text or attachments.
   This establishes that black-box use is possible, not that black-box methodology is enforced by code.
3. **K — Asynchronous preparation:** the flow is first persisted as `created`; preparation continues in the background while the API returns the flow ID.
   `prepareFlow` uses a 30-minute preparation allowance; on error it attempts to persist a description and `failed` state: `controller/flows.go:270-388`.
4. **K — Initial model work:** image selection, language, title and tool-call-ID format detection may call models during preparation.
   Source: `backend/pkg/providers/providers.go:299-410`; these are not yet target research steps.
5. **K — Execution environment:** a primary worker container and shared executor are bound to the flow; attachments are moved under `/work/uploads` and `/work/resources`.
   Source: `controller/flow.go:226-308`; `tools/tools.go:481-550`.
6. **K — Plan:** after task creation and input logging, the generator creates a subtask plan; an explicitly empty plan falls back to running the original task as one subtask.
   Source: `controller/task.go:50-121`; `controller/subtasks.go:78-118`.
7. **K — Execution:** the task runs the next subtask, then the refiner reviews the remaining plan; this core flow is sequential.
   Source: `controller/task.go:341-378`; `controller/subtasks.go:120-193`.
8. **K — Delegation:** each subtask's primary agent delegates to fixed specialists through `pentester`, `coder`, `maintenance`, `search`, `memorist`, `advice` tools.
   Source: `tools/tools.go:997-1067`; `providers/provider.go:724-913`.
9. **K — Supervisor:** an optional planner requests an initial plan; mentor/advice calls occur at monitor thresholds; the reflector directs tool-free replies toward structured closure.
   Source: `providers/performers.go:825-968`; `providers/performer.go:58-280,390-412`.
10. **K — User interaction:** `ASK_USER=false` is the default; when enabled, the primary can wait at an `ask` barrier.
    This is not a general “approval before every dangerous tool” gate: `config/config.go:25`; `tools/tools.go:1061-1064`; `providers/provider.go:883-901`.
11. **K — Report:** reporter evaluates existing task/subtask results and, where needed, reduced execution context/logs.
    `TaskResult.Success` makes the task `finished` or `failed`: `providers/provider.go:544-641`; `controller/task.go:382-426`.
12. **K — Resume/closure:** running/waiting flows can reload; incomplete non-waiting tasks resume automatically. `Finish` is resource/lifecycle closure separate from report acceptance.
    Source: `controller/flow.go:339-527,849-884,1308-1329`.

## Report — Source-based evidence matrix

| ID | Class | Observation and exact source |
|---|---|---|
| P01 | K | Flow/task/subtask enums are `created/running/waiting/finished/failed`; toolcalls have a separate `received/running/finished/failed` model. `migrations/sql/20241026_115120_initial_state.sql:113-216`. |
| P02 | K | Message-chain rows carry role, model/provider, JSON conversation and flow/task/subtask references. Initial schema `…initial_state.sql:218-243`; current insert/update `sqlc/models/msgchains.sql:87-124`. |
| P03 | K | The primary's actual handler map contains only delegation and barrier tools; no terminal/file tools. `tools/tools.go:1028-1067`. |
| P04 | K | Pentester receives terminal/file, optional scraper, knowledge, Graphiti and web search. `tools/tools.go:1296-1428`. |
| P05 | K | The reporter executor defines only `report_result`, so it cannot itself execute a new HTTP or shell PoC. `tools/tools.go:1811-1831`. |
| P06 | K | `customExecutor.Execute` executes only a registered handler; unknown tool names are not executed and return explanatory text. `tools/executor.go:289-307`. |
| P07 | K | A toolcall row is created before execution; arguments, result, status and duration are persisted. `tools/executor.go:328-379`; `controller/tclog.go:48-113`. |
| P08 | K | Some tool results are summarized/truncated before toolcall success is written; the default threshold is 16 KiB. `tools/executor.go:29,352-379,425-445`. |
| P09 | K | Terminal stdin is logged before execution; successful attach output is also written to termlog and an exit code is added for the model. `tools/terminal.go:217-237,263-350`. |
| P10 | K | Terminal errors become error text + `nil` error in `wrapCommandResult`; a nonzero process exit may also be a textual result. `tools/terminal.go:101-122,329-350`. |
| P11 | K | Scraper browser arguments are only URL/action/message; actions are `markdown/html/links`. No actor/profile/cookie handle. `tools/args.go:50-54`; `tools/browser.go:130-186`. |
| P12 | K | Each browser content/link operation starts two parallel scraper jobs, including a screenshot. `tools/browser.go:188-300`. One browser toolcall is not a single target-request counter. |
| P13 | K | Public/private URL classification selects a scraper endpoint; it does not enforce a program allowlist. `tools/browser.go:302-359`. |
| P14 | K | Worker uses an explicit capability allowlist; it includes `NET_RAW` and `SYS_PTRACE`, with optional `NET_ADMIN`. `docker/worker_spec.go:18-44`. |
| P15 | K | Worker can use bridge or `host` networking; two callback ports are published and `/work` is attached through a bind/named volume. `docker/client.go:351-435`. |
| P16 | K | Nested Docker access can use a separate daemon/TLS; a failed startup policy test disables **nested Docker access**, not the application/normal terminal worker. `docker/sandbox.go:224-296`. |
| P17 | K | Policy testing is disabled by default; when enabled, the same WorkerSpec is probed. `config/config.go:54-60`; `docker/sandbox.go:113-176,245-279`. |
| P18 | K | `Done.Validate` and `TaskResult.Validate` only require the `success` field; they require no execution receipt, HTTP exchange, actor or assertion. `tools/args.go:398-413`. |
| P19 | K | The pentester `hack_result` callback decodes JSON and returns text; there is no independent validator call. `providers/performers.go:648-704`. |
| P20 | K | Graphiti tool status is derived from Go `execErr`; a textual terminal error returning `nil` error can appear as `success` here. `providers/performer.go:1092-1156`; P10. |
| P21 | K | Memory anonymizes and chunks argument/result text; metadata includes user/flow/task/subtask/tool. `tools/executor.go:598-660`. |
| P22 | K | Memory fallback removes only task/subtask filters; flow/doc-type filters remain. `tools/memory.go:75-86,139-158,261-266`. |
| P23 | K | Usage is added to the DB after completed results; helper `performSimpleChain` also creates a cost-bearing msgchain. `providers/performer.go:944-975`; `providers/performers.go:970-1043`. |
| P24 | K | Fallback calling methods switch to backup; other metadata/pricing access stays on primary. `providers/provider/failover.go:25-34,54-116`. |
| P25 | K | Markdown/PDF reports combine task/subtask input/result/status fields; they do not resolve raw tool/HTTP artifacts. `frontend/src/lib/report/report.ts:91-145,182-185`. |
| P26 | K | Cached container files can be downloaded; pulling from a container is a separate operator API requiring a running container. `server/services/flow_files.go:451-596,613-790`. |
| P27 | K | Open work can become `finished` through operator finish without executed tests or assertions. `controller/task.go:512-531`; `controller/flow_finish.go:176-235`. |
| P28 | K | Generic MCP and stateful BrowserOS are only RFCs here; documents explicitly state they introduce no runtime/dependency/schema changes. `examples/proposals/mcp_client_integration.md:3-23`; `browseros_mcp_browser_backend.md:3-17`. |

## Concrete differences from Strix's dynamic graph

Comparison basis: `STRIX_BLACKBOX_INCELEME_VE_PLAN.md:31-60`; Strix was not rerun in this task.

| Dimension | Different PentAGI mechanism | Black-box limitation |
|---|---|---|
| Orchestration | Durable task/subtask plans and fixed specialist delegation. | Process hierarchy instead of a dynamic agent graph; not an endpoint/actor test matrix. |
| Tool authority | Primary/pentester/reporter executors actually differ. | Role separation exists, but no discovery/independent-validation/report-acceptance capability separation. |
| Reporter | Only one result tool; no direct shell access. | Can write without disturbing research; cannot serve as an independent reproducer because it cannot run fresh validation. |
| Restoration | Worker, conversation, plan and container bindings reload from PostgreSQL. | Does not revalidate remote login/tenant/owner/workflow state. |
| Memory | SQL logs + pgvector + optional Graphiti are separate layers. | A Graphiti knowledge graph is not an agent execution graph or evidence oracle. |
| Runtime control | Concrete design for a separate nested-Docker daemon and optional policy probe. | Host isolation, program scope and HTTP request admission are distinct controls. |
| Spending | Durable chain-level token/cost statistics and provider catalogs. | Post-hoc accounting rather than a shared monetary admission/reservation ceiling. |

- **K:** Planner and mentor are additional model jobs triggered by code; planner/monitor are disabled by default: `config/config.go:310-320`.
- **K:** Mentor output is appended to a tool response after the requested operation has already occurred: `providers/performer.go:360-412`.
- **E:** “Supervision” must therefore not be presented as a preventive scope/approval gate or independent exploit validation.
- **K:** Default loop limits are general=100, limited=20; the counter measures agent-chain iterations, not global target requests or money: `providers/performer.go:30-41,100-123`.

## Persistent state, evidence and target actors are distinct

- **K:** `FlowContext.UserID` is the platform user; `TENANT_ID` is the deployment namespace. Neither is an A/B account or tenant in the target application.
- Basis: `controller/context.go:20-49`; `config/tenant.go:79-111`.
- **K:** Terminal termlog can retain output longer than the toolcall summary; claiming that “all output is only summarized” would be incorrect.
- **E:** However, termlog has no automatic baseline/proving/control HTTP distinction, credential generation or test-object owner binding.
- **K:** Agent narrative and tool result text are sent to Graphiti with flow-scoped groups and observation/trace references: `providers/performer.go:979-1196`.
- **E:** A graph entity or “successful execution” label is not a newly executed target assertion; it does not improve the epistemic status of incoming tool text.
- **K:** Graphiti access errors may not stop the main research; client cancellation stops waiting, but the underlying call can continue until timeout: `graphiti/client.go:97-132`.
- **K:** `restoreChain` reloads a previous role chain, refreshes its system prompt, clears reasoning and may summarize it: `providers/helpers.go:469-632`.
- **E:** A restored conversation and rediscovered container do not prove that a cookie still belongs to the correct account or that an earlier side effect did not occur.
- **K:** An evidence receipt/signature/export chain is an RFC, not a current feature: `examples/proposals/evidence_chain.md:1-17,75-108`.

## Five highest-value fix contracts

### G1 — Scope and aggregate RPS for all actual traffic

- **Class: E. Current:** shell executes arbitrary commands; scraper is a separate service; Docker host networking is possible; backend proxy settings affect only particular HTTP clients.
- Source: `tools/terminal.go:196-260`; `tools/browser.go:302-359,511-553`; `docker/client.go:390-435`; `system/utils.go:49-91`.
- **Expected:** the operator's versioned program policy must apply to every actual target request; the agent must not widen it.
- **Change:** egress enforcement outside workers/containers plus an HTTP-level scope/admission broker; scraper subresources, redirects and screenshots must pass the same gate.
- **Components:** flow input/policy model, worker networking, scraper deployment, HTTP broker, future MCP transport/dispatch.
- **Acceptance 1:** zero target connections to a forbidden fixture listener through shell without proxy env, browser, nested container or future MCP.
- **Acceptance 2:** with multiple flows/assistants/workers, global ≤5 and per-host ≤2 requests within the selected rolling window; redirects, retries and browser subresources count.
- **Acceptance 3:** a public spec, agent prompt or Docker/network tool cannot widen the policy revision; broker records reconcile with listener counts.
- **Limit:** OPA Docker authorization or a TCP CONNECT proxy alone does not guarantee HTTP path/method/RPS policy.

### G2 — Target actor/session/tenant broker and resume validity

- **Class: E. Current:** context carries platform identity; browser receives only URL/action; authentication/session work is left to shell or external scraper behavior.
- Source: `controller/context.go:20-49`; `tools/args.go:50-54,186-192`; `tools/browser.go:302-359`.
- **Expected:** every authorization experiment must bind an owned-account actor handle, observed role/tenant, credential generation and object ownership.
- **Change:** credential/browser broker separated from shell; explicit `same_actor/actor_switch/anonymous` operations; stateful browser backend.
- **Components:** flow actor registry, browser/replay API, evidence metadata, worker restore and task continuation.
- **Acceptance 1:** parallel/sequential A and B use must not mix cookie/profile/storage; missing or incorrect handles are rejected.
- **Acceptance 2:** IDOR/BOLA A→A, B→B, B→A and, where needed, anonymous controls are recorded as distinct exchanges with owner/canary observations.
- **Acceptance 3:** restart, cookie loading, login/logout and role/tenant changes stale old identity observations; no authorization experiment starts without fresh verification.
- **Limit:** session isolation proposed in the BrowserOS RFC must not be treated as implemented in this revision.

### G3 — Separate tool success, exploit validation and sealed evidence

- **Class: E. Current:** terminal error text can return with `nil` error; executor writes success; a reporter-model boolean determines lifecycle outcome.
- Source: `tools/terminal.go:101-122`; `tools/executor.go:343-379`; `tools/args.go:398-413`; `controller/task.go:382-426`.
- **Expected:** transport/tool completion, process exit, target assertion and independent validation verdict need separate typed fields.
- **Change:** candidate/validation-run model; distinct validator capability; versioned checker; baseline/proving/control and raw artifact manifest.
- **Components:** tool result type, SQL/sqlc, dispatcher, reporter acceptance, Graphiti ingestion and report renderer.
- **Acceptance 1:** timeout, nonzero exit, textual tool errors and unverified `success:true` never produce a validated finding.
- **Acceptance 2:** missing actor/control/assertion/artifact references reject report acceptance; changing report proof invalidates earlier acceptance.
- **Acceptance 3:** after container/scraper removal, the delivered package alone resolves raw exchanges, recipes, exit/timeout and artifact hashes.
- **Acceptance 4:** the same effect is reproduced with new owned-account identities in an independently resettable fixture; signature verification does not replace exploit validation.

### G4 — Turn durable plans into honest coverage and closure

- **Class: E. Current:** refiner can delete/recreate planned rows; finish can mark unexecuted work `finished`.
- Source: `controller/subtasks.go:120-173`; `controller/task.go:512-531`; `controller/flow_finish.go:176-235`.
- **Expected:** lifecycle closed, attempted, assessed, skipped, cancelled, failed and validated remain separate.
- **Change:** append-only plan revision/test-case ledger; endpoint/method × actor/role/tenant/owner × risk × workflow-state key.
- **Components:** task/subtask schema, refiner patch application, finish/report paths, usage/coverage API and frontend status display.
- **Acceptance 1:** after operator finish, never-executed work is closed but `not_assessed`; a green success indicator is not coverage evidence.
- **Acceptance 2:** plan revisions preserve prior case identities/results; a database error cannot leave a partial delete/insert plan.
- **Acceptance 3:** failed/waiting/interrupted work and tool-log persistence failures produce explicit incomplete reasons in the final report.
- **Acceptance 4:** restart handles created/running/waiting task/subtask states separately; lost work is not silently considered complete.

### G5 — Shared monetary admission, including provider/helper/fallback

- **Class: E. Current:** the DB accumulates chain usage and cost; many helpers are accounted for, but this total is not a pre-call reservation.
- Source: `providers/performer.go:944-975`; `providers/performers.go:970-1043`; `sqlc/models/msgchains.sql:113-136`.
- **Current detail:** setup `Call` work, embeddings and separate Graphiti/search services are not fully represented by that msgchain total.
- Source: `providers/providers.go:319-377`; `providers/embeddings/wrapper.go:20-116`; `docker-compose-graphiti.yml:107-147`; `tools/searchers/perplexity.go:126-211`.
- **Expected/change:** durable reservation/settlement for every paid attempt; actual provider/model/pricing revision; unknown-cost and outstanding-work states.
- **Components:** shared provider wrapper, setup/helper paths, fallback, embedding/search/Graphiti adapters, SQL ledger and restore.
- **Acceptance 1:** under parallel calls, settled + outstanding reservations do not exceed the shared cap; restart does not reset it.
- **Acceptance 2:** primary-failure→backup-success records each attempt against its actual provider; unknown-price calls are not shown as free.
- **Acceptance 3:** rate-limit retries, tool-call fixer, summarizer, planner/mentor, setup and external-service work reconcile in the same run cost view.
- **Limit:** source shows primary metadata/pricing use after fallback; the size of any actual invoice divergence was not measured here.

## Useful design contributions for OMP

- **K → Adaptation:** SQL-backed workflow/log hierarchy, idempotent lifecycle locks and explicit preparation-error records make long investigations manageable.
- **K → Adaptation:** role-specific handler maps demonstrate more concrete authority separation than the shared tool set in the Strix baseline.
- **K → Adaptation:** using one `WorkerSpec` for actual workers and policy probes reduces control drift.
- **K → Adaptation:** recording terminal stdin before execution and retaining long stdout separately are useful evidence-infrastructure patterns.
- **K → Adaptation:** retain reporter's output-only capability, but add an actual validator and proof acceptance gate.
- **K → Adaptation:** memory fallback retaining the flow boundary and Graphiti group IDs carrying the instance namespace are useful for working memory.
- **E:** graph/semantic memory should support discovery, not replace accepted evidence, actor registry or coverage ledger.

## License/EULA and reuse

- **K:** `LICENSE:1-21` is MIT; copying/modifying/distributing source requires preserving copyright and permission notices.
- **K:** `EULA.md:5-21` asserts additional terms for source, image and UI use; it explicitly gives MIT precedence in source-code conflicts.
- **K:** the EULA also includes authorized-use, external-service/data responsibility and revocable-use language; Docker image use must not be reduced to the bare source MIT terms.
- **K:** `NOTICE:5-8` describes Cloud SDK as “AGPL-3.0 + an exception exclusive to official PentAGI.”
- **K:** by contrast, `README.md:4239-4245` says SDK code is MIT while Cloud Services access requires separate license keys/terms.
- **K:** `backend/go.mod:58` pins the actual dependency to `github.com/vxcontrol/cloud v1.0.1`.
- **S:** this checkout inconsistency cannot be resolved without examining the license text for that SDK version; generated dependency license reports were absent from the checkout.
- **Recommendation:** adapting architecture patterns and copying SDK/anonymizer/patterns or official images are separate decisions; do not conclude that everything is freely copyable before clarifying transitive licenses.

## Open prerequisites, documentation/code differences and limits

- **E:** `functions.disabled/functions/token` is stored by the API; no consumer enforcing these fields was found in the reviewed executor builders.
- Basis: `tools/tools.go:40-68,366-402,441-443,997-1067`; `docs/config.md:1554-1582` describes them as an operational filter/external-handler mechanism.
- **S:** deployments relying on these fields to disable tools need separate actual inventory observation; this source discrepancy alone is not an exploit claim.
- **S:** the scraper image's actual cookie/session isolation, redirect/subresource traffic and raw HTTP retention cannot be verified from this checkout.
- **S:** actual worker-node OPA/seccomp/firewall, shared-socket and external network policy state is unknown; repository examples are not deployment evidence.
- **S:** named-volume/host-bind retention, backups and operator pull procedures are unknown; container removal does not guarantee portable evidence export.
- **S:** Graphiti server-side extraction accuracy, retention and paid fan-out depend on separate image/service sources.
- **S:** provider price catalogs, stream cancellation and failed-attempt billing were not reconciled against service invoices.
- **K:** README, prompts, RFCs and tests are evidence of intended behavior/design, not independent bounty acceptance or target reproduction.
- **Conclusion:** PentAGI is a valuable reference for durable research workflows and implemented role-based tool separation; a reliable black-box research contract still requires the scope, actor, proof, coverage and budget layers above.
