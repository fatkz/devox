# Cyber-AutoAgent — source-based architecture and engineering review

## Summary

- **Reviewed version:** `54897ff91d16ed05bacfb9b96526021d7aaa3026`; local `.git/refs/heads/main:1` matches this commit.
- **Method:** Read-only source review. No files were changed; no code, imports, tests, Docker, model calls or target requests were executed.
- **[K]** The system comprises a main Strands agent, general-purpose execution tools, operation plugins, Mem0 memory, an adaptive prompt hook and a separate report agent.
- **[K]** Concrete distinguishing mechanisms include persistent semantic working memory, structured plan records, operation-specific prompt copies and runtime LLM prompt rewriting.
- **[T]** These are not equivalent to verified findings: tool execution, claims stored in memory, file existence, the report's Verified label and independent reproduction are not reliably bound together.
- **[T]** No ready-made actor matrix, session vault, policy-controlled network gateway or deterministic validation layer was found for OMP's IDOR/BOLA/BFLA, role/tenant and multi-step business-logic priorities.
- **[A]** Runtime performance and actual finding-acceptance rates cannot be inferred from this review; no controlled comparison was performed.

**Classification:**  
**[K]** Behavior verified from source code.  
**[T]** Design or operational gap; not a confirmed target vulnerability.  
**[A]** Unverified open question.

## Files

All paths are relative to `research/harnesses/cyber-autoagent/`.

| File / range | Contents |
|---|---|
| `src/cyberautoagent.py:254-441,570-790,893-987` | CLI, operation identity, main execution loop, stopping, reporting and shutdown. |
| `src/modules/agents/cyber_autoagent.py:42-99,384-540,779-1003` | Router, agent setup, tool registration, hooks and conversation window. |
| `src/modules/config/manager.py:710-936` | Operation directories, prompt copying, shared memory path and provider configuration. |
| `src/modules/tools/memory.py:512-692,745-955,1271-1682` | Mem0 storage/search, plan selection, global client and proof-pack gate. |
| `src/modules/prompts/factory.py:389-677,719-924,1008-1077` | Memory instructions, system prompt, prompt/plugin resolution and findings table. |
| `src/modules/handlers/prompt_rebuild_hook.py:111-199,250-476` | Rebuild triggers, memory selection and automatic prompt optimization. |
| `src/modules/tools/prompt_optimizer.py:145-384,469-777` | Overlay mutations, rewriting agent and output-acceptance boundary. |
| `src/modules/handlers/react/react_bridge_handler.py:601-720,973-1140,2669-2988` | Step/tool tracking, output attribution, report recording and termination state. |
| `src/modules/handlers/report_generator.py:25-369` | Report-agent invocation and memory gathering before reporting. |
| `src/modules/tools/report_builder.py:94-491` | Structured report sections generated from memory records. |
| `src/modules/evaluation/trace_parser.py:32-40,433-566,589-605,718-789,916-975` | Transforming traces into tool calls and evaluation samples. |
| `src/modules/evaluation/evaluation.py:139-216,495-665,845-918,1115-1197` | Ragas metrics, LLM summaries, scoring policy and evaluation limits. |
| `docker/Dockerfile:150-169,229-244`; `docker/docker-compose.yml:1-100` | Container identity, persistence, networking/capabilities and default entry point. |
| `src/modules/interfaces/react/src/services/{PythonExecutionService,DirectDockerService,OperationManager}.ts` | Local/container execution, shutdown, cost and UI operation state. |

## Architecture and actual execution flow

1. **[K]** The package CLI entry point is `cyberautoagent:main`; `pyproject.toml:74-75`. Docker defaults to the Node/React terminal; `docker/Dockerfile:242-244`.
2. **[K]** The frontend selects a Python or Docker adapter and may switch to alternative execution modes according to configuration: `ExecutionServiceFactory.ts:108-175,285-337`.
3. **[K]** The Python CLI accepts `target`, `objective`, `module`, provider and step limit; `CYBER_OBJECTIVE` can override the CLI objective: `src/cyberautoagent.py:267-348`.
4. **[K]** The default `general` prompt explicitly requests an external-attacker/network-only approach; target source code is not a prerequisite: `general/execution_prompt.md:1-3`.
5. **[K]** `code_security` is a separate white-box mode requiring a repository path and source files: `code_security/execution_prompt.md:13-18,168-173`.
6. **[K]** `create_agent()` prepares output directories, initializes Mem0, dynamically loads plugin Python tools, builds the prompt and registers hooks.
7. **[K]** Main tools are shell, HTTP, Python REPL, editor/load_tool, swarm, memory, prompt optimizer and stop: `agents/cyber_autoagent.py:903-919`.
8. **[K]** The main agent is not one deterministic discovery→validation→reporting state machine; those stages are largely prompt instructions.
9. **[K]** A separate report agent is configured with only `build_report_sections`: `agents/report_agent.py:109-139`; this is actual tool-authority narrowing.
10. **[T]** Swarm does not require an independent validator role; specialization/tools come from agent input. There is no mandatory validator separate from discovery that reruns the evidence.

## Evidence matrix

| No. | Class | Source / function | Verified mechanism and boundary |
|---|---|---|---|
| E01 | [K] | `agents/cyber_autoagent.py:51-99`, `_ToolRouterHook._on_before_tool` | Unresolved tool names are routed to shell; name, options, target and extra fields are concatenated into command text. |
| E02 | [K] | `src/cyberautoagent.py:385-399` | Tool approval is disabled by default; `BYPASS_TOOL_CONSENT=true`, and the default shell timeout is set to 600 seconds. |
| E03 | [K] | `agents/cyber_autoagent.py:546-570,903-938` | Plugin modules are imported to register their tools; loading tools from a directory is also enabled. |
| E04 | [K] | `tools/memory.py:243-314,344-390` | Backend precedence is Mem0 Platform→OpenSearch→FAISS; FAISS defaults to a directory per target. |
| E05 | [K] | `tools/memory.py:512-536`, `store_memory` | Agent text is stored as a `role=user` message with `infer=False`; automatic fact filtering is explicitly disabled. |
| E06 | [K] | `tools/memory.py:568-683`, `search` | Semantic search, API compatibility attempts and a listing-plus-keyword-matching fallback are implemented. |
| E07 | [K] | `tools/memory.py:765-854,895-950` | Plan fields are checked; plan JSON is stored in metadata; selection uses listing, dates and the active field. |
| E08 | [T] | `tools/memory.py:920-935`; `handlers/prompt_rebuild_hook.py:312-326` | If no operation plan is found, another operation's plan is used as fallback; the rebuild query omits the operation ID. |
| E09 | [K] | `tools/memory.py:1403-1430,1510-1553` | The High/Critical proof-pack gate checks whether artifact paths exist; failure demotes the finding to a hypothesis and caps confidence. |
| E10 | [T] | `tools/memory.py:1474-1507,1544-1549` | Content is whitespace-normalized; a model-provided operation ID is preserved; an exploited type may be derived from the confidence percentage. |
| E11 | [T] | `tools/memory.py:1561-1577` | Some JSON parse exceptions produce `status=stored` without rechecking persistence. |
| E12 | [K] | `handlers/prompt_rebuild_hook.py:119-199` | An interval, phase change, optimized-file mtime or force flag rebuilds the system prompt; automatic optimization may follow. |
| E13 | [T] | `tools/prompt_optimizer.py:564-579,737-777` | Memory text enters the rewriting agent's system message; the code acceptance gate is mainly a ±%15 length bound. |
| E14 | [T] | `prompts/factory.py:639-658`; `templates/system_prompt.md:82-93` | The factory looks for `## PLANNING AND REFLECTION`; the local template uses an XML tag, so that section is not found locally. |
| E15 | [T] | `tools/report_builder.py:138-161` | `_get_mem_client` is imported but `_get_memory_client` is called; the caught error falls back to a new client. |
| E16 | [T] | `tools/report_builder.py:165-280,354-380` | Finding collection scans all user memory without operation filtering; `raw_evidence` is parsed memory text. |
| E17 | [T] | `prompts/factory.py:1008-1043` | Key Findings grouping is not verified-only; its Verified label comes from the first record's metadata. |
| E18 | [K] | `handlers/react/hooks.py:46-115`; `react_bridge_handler.py:973-993` | Tool start is recorded with ID/input; a result without an ID falls back to the last tool ID/name. |
| E19 | [T] | `react_bridge_handler.py:2382-2411` | A swarm actor may be inferred from tool membership; with multiple candidates, the current/first agent is selected. |
| E20 | [T] | `trace_parser.py:553-565,589-605` | Success defaults to true when `statusMessage` is absent; evidence counts come from keywords in store input. |
| E21 | [K] | `evaluation.py:161-194,845-918` | Rubrics request evidence from the current session and enforce LLM-based score ceilings; the goal metric is reference-free. |
| E22 | [T] | `react_bridge_handler.py:2674-2707,2777-2823` | The report flag is set before generation; any nonempty text is accepted as a report file and completion. |

## The actual role of Mem0, vectors and RAG

- **[K]** Mem0 is persistent working memory for selected observations, findings, plans and decisions, not a mandatory source-RAG layer indexing target source code.
- **[K]** Embeddings support semantic recall; FAISS provides local vector storage, with OpenSearch and Mem0 Platform as alternative backends.
- **[K]** `infer=False` is a useful data-preservation choice reducing Mem0 filtering of model-written content, not correctness verification.
- **[K]** `get_memory_history()` only delegates to backend `.history()`: `memory.py:689-691`; history is absent from the current tool action list.
- **[T]** Memory history is not an immutable event history of executed HTTP requests or shell processes; required fields do not bind finding→tool-call→response→artifact.
- **[T]** Whitespace normalization prevents memory-copied HTTP/terminal text from being a byte-faithful transcript; complete content should remain in separate artifacts.
- **[T]** `cyber_agent` is the Mem0 user/agent identity, not the target application's user, role, tenant or session identity.
- **[T]** Remote backends do not require a target namespace filter at this call layer; listing/search uses the same user ID.
- **[T]** `fresh` mode creates no new namespace/directory: `create_agent():479-498` changes only the existing-memory decision; FAISS selects the same target path.
- **[K]** Per-target persistence enables reuse of earlier discoveries; it is not an actual per-operation restart/checkpoint.
- **[T]** Rebuild code selecting recent context takes the first 30 records without explicit date sorting or operation filtering: `prompt_rebuild_hook.py:260-287,380-407`.
- **[T]** Example content from the memory overview is not copied directly into the main system prompt; the factory mainly produces memory counts and retrieval instructions: `factory.py:413-450`.
- **[T]** Documentation examples using `reflect`/`store_reflection` do not match current tool actions; helper methods do not prove that reflection executes automatically.
- **[A]** Actual backend pagination, disk-persistence and history guarantees depend on dependency implementations, which were not executed in this review.

## Tool routing, networking and actor isolation

- **[K]** The router aims to continue execution when a model mistakes an installed binary name for a native tool; E01 and `tests/test_tool_router_hook.py:7-45` describe this.
- **[T]** The router is not a policy gate: it does not enforce an executable allowlist, argument schema, shell quoting or target scope.
- **[T]** The YAML tool whitelist limits only plugin discovery; it does not remove shell/Python/load_tool authority: `factory.py:882-919`.
- **[T]** No scope matcher or aggregate target-RPS controller spanning every egress path was found at the reviewed agent/helper/Docker boundaries.
- **[K]** Helpers call `subprocess.run` directly; auth probing invokes multiple curl commands and payload discovery calls `arjun -t 20`: `auth_chain_analyzer.py:205-225`; `advanced_payload_coordinator.py:196-208`.
- **[K]** The recon helper passes discovered hosts to httpx and katana: `specialized_recon_orchestrator.py:264-350`; discovered targets must not automatically be treated as authorized scope.
- **[T]** No first-class browser-context or MCP policy adapter was found on the registered tool surface; traffic added through shell/Python/custom tools is not automatically constrained by existing hooks.
- **[K]** Local Python execution inherits the host environment and runs at the project root: `PythonExecutionService.ts:660-668,852-859`.
- **[K]** Ad-hoc Docker runs as root with writable outputs/tools mounts and `NET_RAW/NET_ADMIN/SYS_PTRACE`: `DirectDockerService.ts:496-539`.
- **[K]** Compose defines some CPU/memory limits, but these are not a target allowlist or HTTP request quota: `docker-compose.yml:83-100`.
- **[T]** The auth helper signature accepts only target/auth_type and shares `/tmp/cookies.txt`: `auth_chain_analyzer.py:14,562-570`. No broker binds owned accounts to separate sessions.
- **[A]** The source repository cannot establish whether external firewalls, egress proxies, DNS restrictions or deployment secret policies exist.

## Adaptive prompting: contribution, consistency and trust boundary

- **[K]** The module prompt is copied into the operation directory at startup: `config/manager.py:710-809`; the original template is unchanged.
- **[K]** The loader prefers the optimized copy over Langfuse and the local template: `factory.py:730-811`; this precedence matters when a startup copy exists.
- **[K]** The learning mechanism rewrites execution instructions from memory rather than updating model weights.
- **[T]** PROTECTED sections, XML structure and zero-growth preservation are rewriting instructions, not structural comparisons enforced by code.
- **[T]** Because of E14, the local base template's persona, confidence formula and evidence rules cannot all be assumed to appear in the active prompt.
- **[T]** Rebuild omits the initial `tools_context`, `tools_path`, artifact path and existing-memory flags: `prompt_rebuild_hook.py:145-163`; the tool guide is also omitted without `tools_path`: `factory.py:664-672`.
- **[T]** The hook receives no `operation_root`; `AgentConfig` has no output_dir. A custom output directory can diverge from the hook's default `outputs` path: `agents/cyber_autoagent.py:140-153,874-886`; hook `:77-93`.
- **[T]** The overlay's `reviewer` is optional text, not an approved identity. Cooldown also depends on the caller providing `current_step`: `prompt_optimizer.py:264-278,317-345`.
- **[T]** An overlay change alone is not a rebuild trigger; apply does not guarantee activation for the next model call.
- **[T]** Memory text enters the rewriting agent's system message and plan text enters the main system prompt. No provenance/trust check was found preventing low-trust target content from being promoted into instructions through this path.
- **[A]** Actual exploitability through prompt injection was not tested; the source shows a trust boundary and missing controls.

## Evidence, report and evaluation reliability

- **[K]** Demotion to hypothesis when a High/Critical proof-pack is missing is implemented in code, not merely requested by a prompt.
- **[T]** The gate uses only `os.path.exists()`; it does not check whether an artifact is a regular file, belongs to the current operation, is unchanged or supports the claim.
- **[T]** Rationale, negative controls, HTTP pairs, actor identity and executed assertion results are not mandatory; Medium/Low findings lack the same proof gate.
- **[T]** An admin URL returning HTTP 200 makes the auth helper set `successful=True`; body, authorized controls and actual protected operations are not checked: `auth_chain_analyzer.py:890-1010`.
- **[T]** Unencoded reflection may set `vulnerable=True` in the payload helper without browser-execution evidence: `advanced_payload_coordinator.py:389-429`.
- **[T]** Helper top levels mostly return counts and short descriptions rather than complete internal results/transcripts as durable evidence: auth helper `:46-127`; payload helper `:45-145`.
- **[K]** Logging duplicates stdout/stderr into persistent files: `config/environment.py:253-384`; this is useful observability.
- **[T]** Terminal logs normalize ANSI/carriage returns; they are not raw HTTP storage and share the agent's writable workspace.
- **[T]** The frontend interprets event markers in stdout as JSON: `PythonExecutionService.ts:999-1045`; trusted events and tool stdout are parsed from the same transport.
- **[T]** E15–E17 limit report reliability for current-operation attribution, the original memory client and verified-only policy; the test also expects findings from every operation: `test_report_builder_filtering.py:1-62`.
- **[K]** The evaluator requires current-session evidence, can skip low-data samples and applies LLM score ceilings.
- **[T]** Tool outputs are nevertheless truncated; a multi-turn sample appends at most 10 tool outputs as system messages instead of chronologically interleaving them: `trace_parser.py:916-975`.
- **[T]** LLM summary code, instead of fields such as `input/input_tool`, looks for `input`/`tool_input`; the dataclass uses `input_data`, so tool inputs may disappear from the summary: `evaluation.py:1131-1146`; `trace_parser.py:32-40`.
- **[T]** Ragas here evaluates retrieval/agent quality; it does not provide independent exploit reproduction or bounty-acceptance evidence.

## Cost, stopping, checkpointing and recovery

- **[K]** Although `--iterations` help says maximum tool executions, the active handler counts an assistant tool batch as one step: `src/cyberautoagent.py:278-282`; `react_bridge_handler.py:630-668`.
- **[T]** Swarm substeps are explicitly exempt from the main step limit; their limits depend on SDK/swarm input.
- **[T]** The constructor records `tools.parallel_limit=8` as a trace attribute, not a queue limit: `agents/cyber_autoagent.py:976-989`.
- **[T]** No shared monetary reservation/stop mechanism covering the main model, swarm, embedding/memory, prompt rewriting, reports and evaluators was found.
- **[T]** The backend publishes cumulative SDK token counts; UI `updateTokenUsage()` adds them again. Repeated updates may inflate estimated cost: handler `:1990-2011,2050-2113`; `useOperationManager.ts:440-450`; `OperationManager.ts:297-315`.
- **[K]** Token/provider timeouts transition to reporting; user interruption may skip report/evaluation/flush stages: `src/cyberautoagent.py:696-789,869-918`.
- **[T]** Using the stop tool is counted as Objective Achieved in the terminal summary without an independent objective assertion: `src/cyberautoagent.py:823-830`.
- **[T]** Plan checkpoints are prompt-level self-assessments and new plan records, not transactions with machine-evaluated evidence criteria.
- **[T]** Fresh startup does not restore conversations, in-flight jobs, cookies or budget ledgers; `OperationManager.ts:458-476` describes session persistence as in-memory only.
- **[K]** Local stopping attempts TERM/KILL on the process group; Docker kills ad-hoc containers and sends Ctrl-C to reused exec sessions: `PythonExecutionService.ts:305-345`; `DirectDockerService.ts:1000-1048`.
- **[T]** A reused container is not a clean operation sandbox: files/installations persist. No target-side rollback or verified project teardown manifest exists.
- **[T]** `--keep-memory` is store_true with an already-true default; cleanup also targets a different subdirectory from the actual FAISS path: CLI `:330-334,933-945`; `environment.py:36-54`.

## Five highest-impact engineering gaps

### G1 — Scope and aggregate RPS across every path
- **[T] Current:** E01–E03; shell, Python, helper and swarm traffic bypass a shared policy point.
- **Expected:** No path sends requests outside scope; all concurrent work shares one target quota.
- **Change:** A mandatory gateway separating target/service egress, with scope normalization, redirect/DNS rechecks and a shared request scheduler.
- **Components:** Router, HTTP/Python/shell executor, helper subprocess boundary, swarm and Docker networking.
- **Measurable acceptance:** Every tool path in an isolated fixture produces zero out-of-scope egress; aggregate traffic stays within the RPS/burst contract.

### G2 — Actor/session/tenant provenance and actual authorization verification
- **[T] Current:** Mem0 `user_id` is not the target actor; a shared cookie path and HTTP-200-based success labels are used.
- **Expected:** Every request is bound to an owned account, role, tenant, session version and tested object.
- **Change:** Separate credential/session broker, actor-bound HTTP/browser contexts and owner/other-user/other-tenant/unauthenticated control matrix.
- **Components:** `AgentConfig`, memory schema, HTTP adapters, auth helper and validator contract.
- **Measurable acceptance:** A two-tenant fixture rejects unsubstantiated actor fields; BOLA/BFLA cannot be verified without positive impact and negative controls.

### G3 — Reliable binding from memory claims to executed evidence
- **[T] Current:** E09–E11, E15–E20; file existence, agent text, mixed-operation reports and heuristic counts.
- **Expected:** Findings bound to actual tool invocations, actors, raw request/responses, artifact hashes and assertion outcomes.
- **Change:** An append-only evidence ledger the agent cannot write; memory stores only ledger references and historical records remain separate context.
- **Components:** Mem0 store schema, tool event sink, proof-pack validator, report builder and evaluator parser.
- **Measurable acceptance:** Old-operation, modified, unrelated or merely existing files cannot produce verified findings; persistence errors return typed failure.

### G4 — Trust/consistency boundary for adaptive prompts and routing
- **[T] Current:** Memory text can become privileged instructions; rewrite acceptance emphasizes length and rebuild loses context.
- **Expected:** Learned tactics cannot change fixed security policy; startup/rebuild preserve the same runtime context.
- **Change:** Immutable policy layer, typed adaptation proposals, structural comparison of protected sections and recorded prompt version/hash.
- **Components:** Prompt factory, rebuild hook, optimizer, overlay schema and unknown-tool router.
- **Measurable acceptance:** Instruction-like memory text cannot change scope/actor/proof policy; custom output paths and rebuild preserve identical tool/evidence paths.

### G5 — Correct budgets, recovery and terminal states
- **[T] Current:** Batch steps, swarm exemptions, helper-model costs, cumulative token aggregation and the early report-complete flag are inconsistent.
- **Expected:** A budget covering every provider/helper/in-flight operation, with persistent completed/partial/failed/cancelled states.
- **Change:** A budget ledger reserving before calls, typed report results, atomic checkpoints and reconciliation state for uncertain side effects.
- **Components:** Main loop, model/embedding factories, swarm, metrics bridge, report handler and frontend operation store.
- **Measurable acceptance:** Repeated synthetic usage receipts do not change totals; limits prevent new work; restart does not silently replay operations.

## Concrete contributions adaptable to OMP

- **[K] Memory architecture:** Keeping artifact bodies outside prompts and storing short finding/plan references is reusable; the evidence ledger, not the vector database, must be the source of truth.
- **[K] `infer=False`:** Reducing loss of security findings during automatic fact extraction is useful when combined with mandatory namespace/provenance binding.
- **[K] Deterministic plan selection:** Selecting plans from structured lists/date fields rather than semantic similarity is useful; cross-operation fallback should be removed.
- **[K] Operation-specific prompt copies:** Preserving the base template while isolating experimental execution instructions can support controlled prompt versioning/A-B research.
- **[K] Hook separation:** Separating pre-model adaptation from tool lifecycle observation is a useful extension point; security gates belong in the mandatory executor rather than callbacks.
- **[K] Narrow report agent:** Providing only a structured evidence reader without shell is a reusable separation of authority.
- **[K] Evaluation approach:** Current-operation evidence, failure and incomplete coverage are useful distinct evaluation features.
- **[T] Adaptation condition:** Judge scores must not replace evidence; every score should be grounded in verified ledger records and reported separately from reproduction.

## Open questions, licensing and limits

- **[A]** SDK hook ordering, hook propagation to child agents and subprocess cancellation guarantees cannot be established from this repository alone.
- **[A]** Live Langfuse prompt versions may differ from local files; the production prompt hash/version is unknown.
- **[A]** This checkout supplied no reviewed independent acceptance evidence for IDOR/business-logic performance in actual account/tenant workflows.
- **[K]** The benchmark directory contains a temporary minimal status document rather than an active benchmark delivery: `benchmark_harness/README.md:1-10`.
- **[K]** Reviewed tests mainly express mock/fixture expectations; none were executed in this review or counted as accepted target findings.
- **[K]** The repository is MIT-licensed: `LICENSE:1-21`; distribution of copies or substantial portions must retain the notice and license text.
- **[T]** Repository MIT licensing does not imply that every bundled third-party container tool has the same license; an OMP distribution needs a separate dependency/license inventory.
- **[K]** The lockfile records Mem0 `0.1.116`, Strands `1.11.0`, tools `0.2.9` and Ragas `0.3.1`; rolling/latest Docker components are not equally frozen.
- **[A]** Without external deployment controls and controlled runtime results, architectural gaps cannot be reclassified as confirmed vulnerabilities or performance rankings.
- **Conclusion:** The source offers concrete examples of adaptive working memory and prompt engineering; a reliable black-box evidence chain and controlled autonomous execution still require separate design. **No target was executed.**
