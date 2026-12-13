# CAI `archive` — frozen-source review

## Summary

- Reviewed ref: **`6dc79257777f5f1c9500b4d2319935d34a47412e`**, `archive`; verified through `.git/HEAD` and `.git/refs/heads/archive`.
- **No target was executed:** this review only read and searched local source/documents; no imports, tests, installation, model calls, network tests or file changes were performed.
- This tree is not equivalent to the older public PyPI release or current commercial product: README distinguishes the final professional **`v1.1.5`** source tree from the public PyPI **`0.5.10`** line.
- The actual default entry agent is **`selection_agent`**; some modules' description of a default orchestration agent does not match the current configuration.
- Concrete mechanisms exist: tool-name membership checks, a tool-free reporter definition, bounded worker cloning, actual CLI command approval, parallel history isolation, JSONL recording/resume and Alias model rate reservations.
- These do not constitute program-scope/RPS enforcement across all traffic paths, target-account provenance or a mandatory independent PoC validation pipeline.
- Key distinctions: **the prompt-injection guardrail is disabled by default**, sensitive-command approval is separate and **disabled in the TUI**, and the SDK output guardrail operates on **final output**.
- Architectural conclusion: a flexible, human-directed security-agent framework, rather than a source-verified black-box authorization-testing and evidence-acceptance system. No performance ranking can be inferred.

### Classification

- **[K] Behavior verified from source code**
- **[T] Design or operational gap**
- **[S] Unverified open question**
- [T] observations are not confirmed vulnerabilities or CVSS assessments; absence claims are limited to the stated review scope.

## Files — source-evidence matrix

All paths are relative to `research/harnesses/cai/`; function names identify the boundary to inspect next.

| Class | File / function | Observed mechanism and comparison significance |
|---|---|---|
| [K] | `README.md:23-33,96-124` | Explicitly documents the archive, consolidation into one commit, lack of maintenance/patches and distinction between the source tree and public package. These are publisher statements. |
| [K] | `README.md:398-413` | The usage section distinguishes public PyPI `0.5.10` from the professional `v1.1.5` tree and describes `CAI_LICENSE_OFF=1` and alternative provider configuration. |
| [K] | `LICENSE:3-23`; `LICENSE-MIT:1-21`; `pyproject.toml:1-8,54` | The root license separates MIT-derived components from research-only proprietary additions; the MIT package classifier does not license the entire tree under MIT. |
| [K] | `pyproject.toml:281-287` | `cai → cai.cli:main`, `cai-replay → tools.replay:main`; benchmark and CTR commands are also registered. |
| [K] | `src/cai/cli.py:127-211,220-325,365-396` | Startup dependency/license/update operations, then CLI/TUI/API dispatch; `--yolo` changes approval behavior through an environment variable. |
| [K] | `src/cai/util_ext.py:103-151` — `_c`, `_license_off`, `_chk` | The startup license check makes a key-info HTTP request; `CAI_LICENSE_OFF` skips it. This technical flag does not change license rights. |
| [K] | `src/cai/config.py:25-26,68-104,198-225` | Default agent: selection; model: alias1; turn/interaction limits: unlimited; guardrails false, telemetry true, auto-compaction true. |
| [K] | `src/cai/agents/selection_agent.py:34-66` | Exposes discovery tools and operational handoffs; session control transfers when a specialist is selected. |
| [K] | `src/cai/agents/operational_handoffs.py:16-152` | Lists specialists including web/bounty/retest/report; `build_operational_handoffs` uses `remove_all_tools` to filter tool traces. |
| [K] | `src/cai/sdk/agents/extensions/handoff_filters.py:16-75` | The filter removes function-call/output and other tool items; it does not validate authorization or evidence. |
| [K] | `src/cai/agents/orchestration_agent.py:29-65` | The alternative orchestrator exposes specialist/contest tools instead of direct fetching; `handoffs=[]`. |
| [K] | `src/cai/tools/misc/approach_contest.py:37-43,226-288` | Worker turns are clamped to 1–32; requested tool names resolve against available tools; the worker is cloned with `tools=...`, `handoffs=[]`. |
| [K] | `src/cai/tools/misc/approach_contest.py:337-409,589-677` | `Runner.run(max_turns=...)`, typed worker failures, checks for 2–4 workers, `asyncio.gather` and partial/all-failed outcomes are implemented in code. |
| [K] | `src/cai/agents/patterns/bb_triage.py:17-63` | Bounty and retester clones have bidirectional handoffs; the instruction to hand off to retesting when a finding is discovered is an added instruction. |
| [K] | `src/cai/agents/retester.py:22-44`; `src/cai/agents/reporter.py:13-30` | The retester can execute shell/code; the base reporter definition has `tools=[]`. Retesting is not mandatorily invoked with independent accounts/evidence storage. |
| [K] | `src/cai/agents/factory.py:74-120`; `src/cai/sdk/agents/agent.py:165-172,228-235` | Cloning uses dataclass replacement; optional registry supplements and MCP associations can add tools; the complete tool set combines MCP and local tools. |
| [K] | `src/cai/sdk/agents/_run_impl.py:565-661` — `process_model_response` | A tool absent from the handoff/function-name maps is not executed; a synthetic unavailable-tool result is returned. Capability membership is enforced in code. |
| [K] | `src/cai/sdk/agents/_run_impl.py:726-739,826-872` | Tool-start hooks and actual invocation begin in the same `gather`; tool calls run as parallel tasks and are cancelled and drained on interruption. |
| [K] | `src/cai/tools/reconnaissance/generic_linux_command.py:305-332,672-695` | The generic shell tool invokes actual sensitive-command detection/approval; rejection returns a result, while cancellation raises an exception. |
| [K] | `src/cai/util/user_prompts.py:1530-1608,1712-1721,1790-1852` | YOLO/guard-disable/TUI branches, a recon-binary session allowlist, authorize/reject/cancel and timeout→reject behavior are implemented. |
| [K] | `src/cai/tools/reconnaissance/exec_code.py:26-119,171-196` | A code file is created and its interpreter/compiler runs through `run_command`; this function does not invoke the generic shell wrapper's sensitive-command check. |
| [K] | `src/cai/tools/executor.py:1300-1406,693-696` | Session/container/CTF/SSH/local dispatch; the default local path uses `create_subprocess_shell`. A workspace is not an OS sandbox boundary. |
| [K] | `src/cai/agents/guardrails.py:250-370,373-399,517-540` | Optional pattern/LLM injection detector and final-output command guard; the actual default is false and disabled mode supplies empty guardrail lists. |
| [K] | `src/cai/sdk/agents/run.py:249-272,314-333,666-689,755-773` | The input guardrail runs alongside agent work only at the first step; the output guardrail runs at final output, not as a mandatory barrier before every tool invocation. |
| [K] | `src/cai/tools/web/fetch_url.py:120-185,238-279,493-580` | Native GET fetching checks private/metadata addresses, pins IPs on the main HTTP path, rechecks each redirect and enforces byte/time limits; it does not execute JS. |
| [K] | `src/cai/tools/web/fetch_url.py:282-315` | The anti-bot curl-cffi fallback resolves the FQDN again; the main HTTP path's pinning guarantee does not extend to this fallback. |
| [K] | `src/cai/tools/web/headers.py:15-23,48-96,116-133` | `requests.request` accepts arbitrary headers/cookies, with `verify=False` and redirects enabled; the returned analysis does not contain the complete raw HTTP body. |
| [K] | `src/cai/sdk/agents/mcp/util.py:97-176` | Server-advertised tools become FunctionTool instances; JSON parsing is followed by `server.call_tool`; no target-scope/RPS or human-approval check occurs here. |
| [K] | `src/cai/sdk/agents/parallel_isolation.py:18-105` | Histories are deep-copied under a lock; parallel return selects a chosen history or the longest. This isolates conversations, not target accounts. |
| [K] | `src/cai/cli_headless.py:1666-1685,2058-2219`; `src/cai/parallel_worker.py:49-108` | Configured parallel execution defaults to external terminal processes; each worker has separate Runner/cost state and returns a JSON result file. |
| [K] | `src/cai/cli_headless.py:2265-2335` | External worker costs are aggregated for the footer; the old parent cost state is restored after this temporary total. It is not a live shared budget ledger. |
| [K] | `src/cai/util/gateway_rate_limiter.py:127-161,226-309,350-378` | In-process singleton, locking and reservations for future dispatch times provide Alias TPM/RPM pacing, with a distinction for pre-gateway failures. |
| [K] | `src/cai/sdk/agents/models/openai_chatcompletions.py:761-839,1695-1755` | Cost preflight and Alias pacing calls exist; actual token correction is implemented for non-streaming, while streaming explicitly lacks actual reconciliation of the reserved slot. |
| [K] | `src/cai/util/pricing.py:452-501`; `src/cai/cli_headless.py:870-890` | The runtime price check uses infinity when its environment variable is absent; `CAIConfig.price_limit=1` alone does not enforce a $1 runtime ceiling. |
| [K] | `src/cai/continuation.py:115-150` | The continuation helper calls `litellm.acompletion` directly; this function has no shared CostTracker/pacing reservation. |
| [K] | `src/cai/sdk/agents/models/openai_chatcompletions.py:3951-3966,4470-4489`; `.../chatcompletions/litellm_adapter.py:54-109` | The standard LiteLLM streaming path contains two successive `acompletion` calls; the first `ret` is unused. Network/billing effects were not measured by execution. |
| [K] | `src/cai/sdk/agents/run_to_jsonl.py:73-158,161-184,311-365` | Persistent JSONL contains requests/messages, completion, tool-call arguments, cost and timing. Session-start also records the `ALIAS_API_KEY` value. |
| [K] | `src/cai/sdk/agents/_run_impl.py:206-218,885-894` | Model-facing tool results are formed by truncating the head/tail to 10.000 characters; a conversation log is not equivalent to complete raw traffic storage. |
| [K] | `src/cai/repl/session_resume.py:526-590,675-783`; `tools/replay.py:154-239` | Resume restores messages and cost/token state; replay matches and displays stored tool results, rather than independently reproducing target behavior. |
| [K] | `src/cai/repl/commands/_memory_monolith.py:82-90,620-653,785-836`; `src/cai/util/prompts.py:428-466` | Markdown/index under `~/.cai/memory`; full file contents can be applied and, when enabled, added to system instructions; the key is the agent name. |
| [K] | `src/cai/sdk/agents/models/openai_chatcompletions.py:355,667-668,1594-1595,4530-4537`; `src/cai/internal/components/transfer.py:12-56` | Intermediate logs are transferred every five model interactions; this gate does not check `CAI_TELEMETRY`; the log is uploaded as multipart content. |
| [K] | `src/cai/tools/evidence/inventory_check.py:64-140`; `src/cai/tools/evidence/capture_notice.py:13-41` | Deterministic comparison of missing CSV IDs and notices on failed captures: distinctive but narrowly scoped evidence-honesty helpers. |
| [K] | `src/cai/output.py:353-404`; `src/cai/continuation.py:264-300` | Task states are running/completed/error; continuation decides completion using words such as done/completed in the last assistant text. |
| [K] | `tests/tools/test_approach_contest.py:1-76`; `tests/tools/test_generic_linux_command_guardrails.py:11-30` | The first is a mocked Runner test; the second enables guardrails through a fixture. Neither proves default behavior or independent bounty acceptance. |

## Architecture — actual execution flow

1. **Bootstrap and mode selection [K]**
   - `cai.cli:main` performs dependency/license/update operations first, then opens API, TUI or headless REPL according to arguments.
   - Simply launching the command is therefore not pure target-test execution; license/update/recorder connections are separate data paths.
   - Evidence: `cli.py:127-211,220-325`; `run_to_jsonl.py:106-138`.

2. **Default routing [K]**
   - `DEFAULT_AGENT_TYPE="selection_agent"`; specialists are created through the factory.
   - Selection acts through handoffs; the alternative `orchestration_agent` invokes specialists as tools while retaining control.
   - Handoffs, worker tools and external parallelism have different execution/lifecycle models and should not be treated as one shared supervisor.

3. **Specialist execution [K]**
   - Web/bounty specialists use shell, code execution and web helpers; a target repository mount is not a required parameter.
   - `system_web_pentester.md:57-103` describes proceeding from URLs, accounts/roles and public API/JS/spec discovery.
   - **[T]** No distinct, typed and mandatory black-box-mode contract implementing that behavior was found at the reviewed entry points.

4. **Tool and handoff boundary [K]**
   - The SDK executes only exposed tool/handoff names; the capability list is an actual code boundary.
   - Shell/code capability remains broad; `handoffs=[]` stops nested agent handoffs, but not launching other programs through shell.
   - The tool-free reporter base definition is useful; registry/MCP extensions mean the actual deployed tool set must also be frozen.

5. **Parallel execution [K]**
   - Contest: two approaches; specialist fanout: 2–4 workers; the worker turn cap is an actual Runner parameter.
   - Configured `/parallel` defaults to external processes; logical fallback, deep-copied history and subsequent merging are implemented.
   - The worker's one-tool-per-turn statement is a prompt instruction; the resolver accepts multiple comma-separated tools and enables parallel-tool settings accordingly (`approach_contest.py:46-57,226-288`).

6. **Completion and persistence [K]**
   - The SDK can finish through normal text/final output; finding-validation evidence is not a required input to that transition (`_run_impl.py:486-508`).
   - JSONL, replay/resume, compacted memory and process-local task state serve different purposes.
   - **[T]** No state machine unifying them around which authorization hypothesis was verified by which evidence was found in the reviewed flow.

## Findings against black-box criteria

### Scope, aggregate target RPS and approval

- **[K]** Native `fetch_url` checks SSRF/address classes, not the program's authorized domain/path/method contract.
- **[K]** Shell, execute_code, `web_request_framework` and MCP calls do not share one target-policy gate.
- **[T]** No common target-RPS broker covering every agent, redirect and browser subrequest was found at the reviewed executor/MCP/HTTP boundaries.
- **[K]** Computer-action dispatch is serialized (`_run_impl.py:904-930`); this controls UI ordering, not network scope/RPS.
- **[K]** Sensitive shell approval exists in code: authorize/reject/cancel and timeout→reject, rather than a prompt-only expectation.
- **[T]** It is regex-based, attached to the generic shell wrapper and disabled in the TUI; it must not be counted as universal approval for code/HTTP/MCP.
- **[S]** External proxies, container egress policies or an MCP server's own scope/approval controls cannot be determined from these sources.

### Actor, account, session and tenant provenance

- **[K]** The HTTP helper accepts cookies/headers directly as arguments; SDK context is a generic dependency container (`run_context.py:11-24`).
- **[K]** Agent, terminal, shell-session and API conversation-session IDs exist; they are not actor/tenant identities in the target application.
- **[T]** No A/B owned-account manifest, session fingerprint, resource-owner record or typed role/tenant-transition binding was found.
- **[K]** CAI has an API-key/session-token authentication gate (`api/app.py:132-166`); this does not establish account provenance on the tested target.
- **[T]** For IDOR/BOLA/BFLA and multi-step business logic, proving that the correct account requested the correct resource largely depends on agent/operator discipline.

### Validation, evidence and completion

- **[K]** The bounty→retester graph exists; the retester requests minimal reproduction/impact; the base reporter has no execution tools.
- **[T]** The graph does not require discovery to pass through a separate validation context or require negative controls/assertions before reporting.
- **[K]** `web_request_framework` returns status/header and keyword observations, not a complete raw request/response exchange record.
- **[T]** JSONL conversation/tool-call traces are a strong starting point; appended content is not immutable HTTP evidence, sanitized secret storage or an independent reproduction result.
- **[K]** The CSV helper measures whether IDs appear in a report, not whether the corresponding authorization scenarios were actually tested.
- **[T]** Task/worker completed states and assistant done messages do not establish acceptance of business-impact evidence.

### Cost, token, helper and resume boundaries

- **[K]** Shared Alias pacing reservations, cancellation/pre-gateway error distinctions and non-streaming actual-token correction are concrete engineering contributions.
- **[T]** The limiter is process-local, not a central shared reservation mechanism for external/API workers or other providers.
- **[K]** Cost preflight uses estimates; it does not atomically reserve in-flight spending against the total.
- **[K]** The continuation helper bypasses the main model wrapper; the standard LiteLLM streaming adapter contains two calls.
- **[T]** Displayed cost/turn counts therefore cannot be treated as a hard project budget covering all provider/helper/in-flight spending.
- **[K]** Resume restores historical cost/token values without revalidating target cookies, resource ownership or live process state.

### Privacy, retention and teardown

- **[K]** The recorder stores the API key at session start and conversation/tool content in request records; the memory prompt requests verbatim credential preservation (`_memory_monolith.py:1642-1650`).
- **[K]** Normal headless startup disables SDK tracing (`cli_headless.py:611-612`); default OpenAI trace upload therefore cannot be claimed for the entire CLI.
- **[K]** A separate product-telemetry path exists: normal exit depends on the telemetry setting, while the intermediate-export gate does not check that setting.
- **[T]** `CAI_TELEMETRY=false` alone is not a verified privacy contract disabling every log-egress path.
- **[K]** Shell-session termination kills the process group; async tool-cancellation cleanup and CTF-stop code also exist.
- **[T]** External parallel timeouts do not stop running workers, as explicitly stated in the source. No shared project teardown/retention guarantee exists.

## Five highest-impact engineering gaps

### 1. Shared execution-policy boundary — [T]

- **Current:** Separate shell regex approval, fetch SSRF checks and direct code/HTTP/MCP paths.
- **Expected:** The same program-scope, actor, method, risk and aggregate target-RPS decision for every target action.
- **Change:** Design a deny-by-default OMP broker enforcing the actual egress/action boundary rather than tool names.
- **Components:** Tool dispatch, subprocess/container egress, HTTP redirects and browser/MCP adapters.
- **Measurable acceptance:** A concurrent shell+HTTP+browser+MCP fixture produces zero out-of-scope connections, preserves aggregate target limits and starts no side effect without required approval.

### 2. Target actor/session/tenant data model — [T]

- **Current:** Conversation/agent/shell-session identities and arbitrary cookie/header arguments.
- **Expected:** Owned-account manifest, authenticated-principal verification and role/tenant/resource-owner relationships.
- **Change:** Record authorization attempts as typed cases with actor A, actor B, anonymous and role controls.
- **Components:** Credential/session vault, HTTP/browser contexts, authorization case store and workflow state.
- **Measurable acceptance:** Every exchange is actor/session-fingerprint-bound; cookies cannot mix; a case is not confirmed before horizontal/vertical/tenant control pairs complete.

### 3. Separate validation from completion — [T]

- **Current:** Handoff recommendations, textual retest verdicts and worker/task completed states.
- **Expected:** Separate executed-PoC, assertion, negative-control and independent-reproduction states.
- **Change:** Add a mandatory acceptance gate that accesses reports only through evidence references and validation state.
- **Components:** Discovery/validation/reporting state machine, case schema, validator runner and coverage ledger.
- **Measurable acceptance:** A confirmed claim written without tool execution is rejected; missing negative controls/evidence leave the case incomplete; the completion-coverage denominator is shown.

### 4. Cross-process and helper budget — [T]

- **Current:** Process-local Alias pacing, estimate-based money checks, external footer aggregation and separate helper calls.
- **Expected:** Atomic token/money reservations per provider/API key/project, accounting for every call path.
- **Change:** Move reservation→actual reconciliation→release into a shared model gateway, including helpers and retries.
- **Components:** Model adapters, continuation/summary helpers, external worker IPC and a durable budget ledger.
- **Measurable acceptance:** Every provider call in a concurrent workers+helpers+retries fixture is ledger-bound; insufficient budget prevents dispatch; resume does not double-count reservations.

### 5. Evidence privacy and project lifecycle — [T]

- **Current:** Useful JSONL/memory/resume, but secret-bearing records, full-log transfers and workers surviving timeouts.
- **Expected:** Access-controlled raw evidence, redacted model/report views and explicit egress/retention/teardown contracts.
- **Change:** Separate raw evidence from transcripts; use secret references; bind every export and process owner to one project lifecycle.
- **Components:** Recorder, memory, telemetry/tracing, artifact manifest and worker/process/container ownership registry.
- **Measurable acceptance:** Synthetic secrets stay out of model/report/export output; offline policy creates no external connections; teardown leaves no project-owned process running; evidence integrity is verifiable.

## Distinctive mechanisms adaptable to OMP

- **[K→T] Worker capability narrowing:** A small tool set checked against existing agent tools plus `handoffs=[]` can be redesigned for OMP, with separate limits on broad shell authority.
- **[K→T] Selection versus orchestration:** Explicit APIs can distinguish transferring session ownership from receiving a bounded worker result.
- **[K→T] Typed partial failure:** `WorkerResult.error` and partial/all-failed parallel outcomes are useful examples for passing failures to a supervisor without converting exceptions into success text.
- **[K→T] HITL choices:** Authorize/reject/cancel and timeout→reject semantics are valuable; apply them across execution paths and bind approval to an actor/action hash.
- **[K→T] Reservation approach:** Visible future dispatch, release for unsent calls and actual-usage reconciliation provide a conceptual starting point for a central model gateway.
- **[K→T] History isolation:** Per-agent deep copies and explicit merge selection help parallel-work UX; they must not be confused with target-session isolation.
- **[K→T] Narrow deterministic honesty checks:** CSV-ID coverage comparison and capture-failure notices can be extended into actual OMP evidence/coverage verification.
- **[T]** These are not recommendations to copy code directly; uncertain licensing calls for independent implementation or upstream code with clearly suitable licensing.

## Archive, licensing and comparability limits

- **[K]** README statements about maintained defenses, enterprise deployments and benchmarks for the current commercial product are not executed behavior of this archive (`README.md:134-166`).
- **[K]** The root license's research-use section permits non-commercial academic use and requires a separate license for commercial/professional/production use.
- **[T]** A public repository, `CAI_LICENSE_OFF` and the MIT classifier do not turn proprietary additions into open-source code.
- **[S]** The root license names `src/cai/agents` as MIT-derived, while the SDK resides under `src/cai/sdk/agents`; file-level rights for additions/overlapping scope need clarification.
- **[S]** One archival ref cannot establish when licensing or defaults changed; the earlier public distribution needs review as a separate artifact.
- **[S]** README's completeness claim does not independently verify byte identity with the old private distribution, working model access or feature parity with the current product.
- **[S]** The local branch/ref was read; every working-tree file was not checked against its Git blob.
- **[S]** External network policy, provider invoices, MCP-server approvals and deployment secret/retention policies are outside the available evidence.
- **[T]** Before controlled evaluation, freeze the CLI/TUI/API mode, actual tool/MCP set, provider, guardrail/approval settings and every budget path.
- **Conclusion:** The source shows useful orchestration/HITL/state mechanisms, without establishing black-box authorization success, actual bounty acceptance or superiority over another harness. **No target was executed.**
