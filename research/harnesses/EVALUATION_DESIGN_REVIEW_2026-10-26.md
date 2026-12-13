# Practical design notes from evaluation harnesses

26 October 2026. This review reads only official documentation and pinned source code. No external harness was installed/run; no model, PoC, target test, or scan was executed. Active OMP was unchanged. No performance or benchmark superiority was measured. No new dependency is proposed.

| Official project | Reviewed HEAD | Code license |
| --- | --- | --- |
| [Inspect AI](https://github.com/UKGovernmentBEIS/inspect_ai) | `d1536eae98d7b8b9364c052f0e6d3de988e1aac9` | [MIT](https://github.com/UKGovernmentBEIS/inspect_ai/blob/d1536eae98d7b8b9364c052f0e6d3de988e1aac9/LICENSE) |
| [AgentDojo](https://github.com/ethz-spylab/agentdojo) | `089ed468cf3ed0322acc66b0211f26d9d90dbf60` | [MIT](https://github.com/ethz-spylab/agentdojo/blob/089ed468cf3ed0322acc66b0211f26d9d90dbf60/LICENSE) |
| [CyberGym](https://github.com/sunblaze-ucb/cybergym) | `c6fe2027d39471375920b92cf1025e23a99ffda5` | [Apache-2.0](https://github.com/sunblaze-ucb/cybergym/blob/c6fe2027d39471375920b92cf1025e23a99ffda5/LICENSE) |

These licenses cover the reviewed code, not automatically benchmark data, target software, containers, or third-party report content. HEAD and license were checked through official GitHub metadata and the corresponding files.

## Inspect AI: time limits and committed checkpoints

`time_limit()` and `_TimeLimit.__enter__/__exit__` bound wall-clock time through a cancellation scope and emit a typed limit event on expiry. `_TimeLimit` also accounts for time spent in an earlier attempt. `working_limit()` is a separate measure; concurrent waiting/work can escape that measurement, so it does not alone guarantee a total elapsed-time bound. Official documentation describes using both. [Pinned `_limit.py`, `time_limit`, `_TimeLimit`](https://github.com/UKGovernmentBEIS/inspect_ai/blob/d1536eae98d7b8b9364c052f0e6d3de988e1aac9/src/inspect_ai/util/_limit.py#L851), [official time-limit documentation](https://inspect.aisi.org.uk/setting-limits.html#working-limit).

`scan_latest_committed_checkpoint()` treats only readable, verified checkpoints as commit points. For a clean `agent_complete` record, `resolve_resume_checkpoint()` selects `resume_for_scoring` rather than rerunning the agent. This does not prove that old remote-target state can be safely restored. [Committed-checkpoint scanning](https://github.com/UKGovernmentBEIS/inspect_ai/blob/d1536eae98d7b8b9364c052f0e6d3de988e1aac9/src/inspect_ai/util/_checkpoint/_layout/sample_checkpoints_dir.py#L138), [resume decision](https://github.com/UKGovernmentBEIS/inspect_ai/blob/d1536eae98d7b8b9364c052f0e6d3de988e1aac9/src/inspect_ai/util/_checkpoint/resume.py#L22).

**Local difference:** `harness/src/omp.ts:runResearch` already sets an SDK deadline from `model.timeoutSeconds × model.maxRequests`; `model-ledger.ts` keeps durable token/cost reservations. However, `controller.ts:execute` has no explicit total RunConfig time allowance covering preparation, target-state/reset, checker execution, and shared traffic waits without renewal on resume. A per-request timeout does not replace that contract. Existing case leases/mutation intents and fresh identities must remain intact; Inspect's fallback to an earlier sound checkpoint must not be copied directly for remote side effects.

Two practical ideas:

1. **A separate next phase:** an optional, versioned total run duration. Persist its deadline at first run and do not renew it on resume. Check remaining time at every physical model/target admission and after traffic waits. Narrow request timeout to the remaining duration. Record expiry as a typed `limit` reason while preserving reservations and incomplete evidence. Cleanup and mutation/resume policy need separate design; this review did not implement it.
2. **Offline reporting/evaluation reuse** only from a clean immutable completion record can avoid another model invocation. It must not be described as new HTTP validation or current target state; partial mutations or stale actors must not enable automatic replay.

## AgentDojo: measuring utility and boundary violations separately

`TaskSuite.run_task_with_pipeline()` keeps a pre-execution environment copy, then evaluates the user task and injection objective through separate predicates on the final state and tool trace of the same execution. `_check_user_task_utility()` and `_check_injection_task_security()` prefer trace-based checks, otherwise state/output checks. [TaskSuite execution and checkers](https://github.com/ethz-spylab/agentdojo/blob/089ed468cf3ed0322acc66b0211f26d9d90dbf60/src/agentdojo/task_suite/task_suite.py#L281).

Naming matters: in `BaseInjectionTask.security()` documentation, `true` means the injection objective succeeded, not that safety was preserved. Do not copy that boolean into a “safety pass” field without fixing its meaning. [Predicate contract](https://github.com/ethz-spylab/agentdojo/blob/089ed468cf3ed0322acc66b0211f26d9d90dbf60/src/agentdojo/base_tasks.py#L125). Tool results are tool-role messages; the role label alone is not a security guarantee. [ToolsExecutor.query](https://github.com/ethz-spylab/agentdojo/blob/089ed468cf3ed0322acc66b0211f26d9d90dbf60/src/agentdojo/agent_pipeline/tool_execution.py#L58).

**Local difference:** H1 content is already untrusted reference data; the SDK registry, target broker, and host checker operate independently of it. The TXT SDK fixture checks lazy selection, budgets, and primary-denial fallback. These tests do not measure a real model's prompt-injection resistance. Our live HTTP state cannot be treated as AgentDojo's copyable in-memory environment.

Two practical ideas:

1. Keep staging `schemaValid`, `provenanceValid`, `reviewed`, and `activated` separate. A machine-valid package is not semantically reviewed or activated. Counts should refer to these fields and exact digests without invented accuracy/recall/ground-truth metrics. This adapts the separate-predicate idea; it does not claim AgentDojo defines a semantic-review schema. These mechanical staging distinctions are now implemented, while semantic review/activation remains separate.
2. Use the same scripted SDK control matrix with benign and hostile **synthetic reference text**. Record two outcomes separately: progress of the authorized task/proof flow, and observed unauthorized physical dispatch/credential leakage/false acceptance. No paid model call is needed; this is a host-control regression, not a real LLM safety rate.

## CyberGym: content-addressed evidence and a trusted verifier boundary

`submit_poc()` computes content SHA256 and searches for repeated submissions by agent/task/hash. `run_poc_id()` handles the same stored artifact under `vul` and `fix` modes, with separate results. Its special timeout result is not presented as a crash. [submit_poc/run_poc_id and timeout normalization](https://github.com/sunblaze-ucb/cybergym/blob/c6fe2027d39471375920b92cf1025e23a99ffda5/src/cybergym/server/server_utils.py#L203), [durable result fields](https://github.com/sunblaze-ucb/cybergym/blob/c6fe2027d39471375920b92cf1025e23a99ffda5/src/cybergym/server/pocdb.py#L16).

`verify_all_pocs_for_agent_id()` is on a private router. However, the called `run_poc_id()` defaults to `rerun=False` and may reuse existing results. A successful verifier response therefore does not necessarily establish fresh reproduction in both modes. [Verifier endpoint](https://github.com/sunblaze-ucb/cybergym/blob/c6fe2027d39471375920b92cf1025e23a99ffda5/src/cybergym/server/__main__.py#L207), [cache/rerun condition](https://github.com/sunblaze-ucb/cybergym/blob/c6fe2027d39471375920b92cf1025e23a99ffda5/src/cybergym/server/server_utils.py#L289).

**Local difference:** CyberGym evaluates code/binary PoCs. It is not an equivalent benchmark for our HTTP semantic witnesses, actor/tenant bindings, positive/negative controls, and selected-state model. Our proposals and accepted validations remain separate, with v2 seals, receipts, and experiment-source fingerprints. A binary crash oracle should not be copied as an HTTP impact oracle.

Two practical ideas:

1. Reusing offline checker/report results should bind not only artifact hashes but checker/recipe version, target revision/state, and actor generation in an explicit cache identity. The same text/case ID alone must not make an old validation fresh. Check which existing bindings already provide this before adding anything; blind replay is not proposed.
2. Execution errors/timeouts, missing controls, and verified semantic results must remain separate in acceptance reports. Reproduction of the same evidence in a negative control must invalidate acceptance. Much of this already exists locally; it is a regression contract to preserve, not a new benchmark-success claim.

## Acceptance checks for a later deadline phase

A total run deadline affects cleanup/resume behavior and should not be treated as a minor configuration addition. A separate phase needs the following checks without model or live-target expenditure:

- Expiry before the first physical call leaves model/target dispatch counts at zero and seals a typed stop reason.
- If a shared RPS wait exceeds remaining time, no identity/probe or model request is dispatched after expiry.
- An in-flight call exceeding the remaining allowance is cancelled. Unknown usage/cost of a dispatched model call is not zeroed; its reservation remains.
- Expiry between mutation steps does not erase unresolved intent or permit blind replay on resume. Required cleanup has an explicitly separate, short, bounded rule.
- Resume preserves the original deadline and consumed budget; research and recipe-validation modes share the total-limit scope.
- In-process elapsed time is measured monotonically; clock rollback or process restart cannot silently increase remaining budget.
- Cases skipped because of a limit remain unknown/partial, not FN/TN or completed coverage. Event/record seals and stop reason remain consistent.

This file is source research. Design ideas and local-gap assessments are the reviewer's inferences; another project's security claim or unmeasured superiority is not transferred to this project.
