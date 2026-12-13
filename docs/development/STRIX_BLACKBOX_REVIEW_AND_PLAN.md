# Strix: black-box source verification and development plan

## Decision and review boundary

Strix provides a usable tool/agent framework for black-box research. Its reviewed default flow does not make **independent validation performed within scope, under the correct account, with shared traffic/cost limits and preserved evidence** a mandatory report-acceptance contract. The recommendation is to retain research flexibility while separating dispatch, identity, evidence, and acceptance from model narrative.

This is not a target-application vulnerability report or an exhaustive security audit of Strix. Priorities are IDOR/BOLA/BFLA, authentication/session handling, role/tenant boundaries, and multistep business logic. Target source code, internal databases, deployment/log MCP access, and white-box source-trace success were excluded from black-box performance evidence.

### Reviewed material

- `strix-blackbox-analizi.md`: all 319 lines read.
- `strix-test-ve-benchmark-notlari.md`: all 177 lines read.
- Dossiers, relevant context records, and function records in the supplied `strix-audit/` directory located source traces; they were not accepted as conclusions.
- Local Strix `HEAD`: `200a501f15a24a4152f92897a6b72af238ee69ef`.
- `git status --short` and `git diff --stat` against the cited commit were empty. The reviewed local code therefore matched the notes' version; no different-version fix was found. This does not claim inspection of the latest upstream Internet version.
- `pyproject.toml:1-7`: package metadata version `1.7.0`.
- Local benchmark `HEAD` also matched `26f374238198ca38b622833b49af83064e87e350` from the notes.
- Strix source and existing tests were unchanged. No new model call, target request, browser/Docker execution, or paid benchmark occurred.

### Evidence classes

The original category codes below are retained:

- **K — Code-verified behavior.** Behavior at the reviewed function/call boundary, not a guarantee about an externally deployed component.
- **Y — Locally reproduced behavior.** Entries labeled `Y — previous record` come from the supplied notes; they are not presented as independently rerun in this session.
- **T — Design/operational gap.** A requirement between intended black-box use and existing mechanisms, not automatically a vulnerability/CVSS finding.
- **A — Unverified open question.** External behavior or integration not answered by source alone.

No new Strix function behavior was dynamically reproduced in this session. AST checks supplemented source reading for status enums and function parameters; Strix was not imported/run. Preconditions for a safe additional function check were examined, but setting `RLIMIT_AS` failed with `ValueError: current limit exceeds maximum limit`, so target code was not executed. This environment error was not counted as a Strix defect. The user-reported `failed/crashed` cases and 16 test failures were not rerun.

## 1. Existing black-box execution flow

1. **Prepare inputs.** The CLI receives URL/domain/IP, instructions, API specs, mode, and budget, classifies targets, and checks model connectivity. This does not establish ownership or authorized operations. Public API-spec `base_urls` may enter scope context as authorized targets. Source: `scan_setup.build_targets_info/_resolve_api_spec:175-236`, `inputs.build_scope_context:193-225` [inputs][input].
2. **Create the run/local state.** `run_strix_scan` initializes the agent graph/SQLite conversations and loads notes/todo/coverage/threat-model state. Resume restores conversations and graph. Source: `core/runner.py:275-379` [runner][runner].
3. **Create a shared tool environment.** Each scan receives a sandbox/Caido client. Root and children have separate conversations but share workspace, proxy history, and runtime resources. Proxy environment settings are cooperative routing. Source: `session_manager.create_or_reuse:296-330`, `execution._start_child_runner:1175-1185` [runtime][runtime].
4. **Root delegates research.** The LLM chooses reconnaissance, application mapping, and specialist tasks. Shared threat model/notes/coverage support decisions without automatically proving content correctness. At most five initial skills are allowed; this is not a global agent/traffic bound. Default `deep` mode does not mean measured exhaustive coverage.
5. **Researchers experiment through tools.** Shell/scanners, browser, and proxy replay are available. Correct browser-session/account selection largely depends on agent discipline. Host-side MCP paths also exist.
6. **Validation/reporting are requested.** The prompt asks for discovery→validation→reporting; shared permissions and report functions do not enforce those roles. Separate agents/SQLite conversations do not establish independent reproduction. `inherit_context=True` is the default [tools][factory], [agent creation][spawn].
7. **Report fields are accepted/written.** The tool checks text, enums/CVSS, supplied HTTP-ID format/existence, and current-run duplicates. This is not proof of executed PoC or verified semantic impact [reporting][report].
8. **Root finishes/cleans up.** `finish_scan` checks root/active-child conditions; coverage gaps may be warnings. Findings/reports remain local. Default cleanup removes the sandbox without guaranteeing a complete raw traffic archive in the deliverable [finish][finish], [cleanup][cleanup].

## 2. Verification status of the supplied claims

### 2.1 Claims verified or narrowed through source

| ID | Class/status | Conclusion and source file/function/lines |
|---|---|---|
| V01 | K — verified | `scope_rules` is Caido scope CRUD. Scope is optional for `list_requests`; it is not a dispatch gate. `proxy/tools.py:583-601`; `caido_api.list_requests_with_client:130-151`, `repeat_request:461-486`, `replay_send_raw:333-381` [scope][scope], [replay][replay]. |
| V02 | K — verified | The manifest configures proxy environment; Docker creation adds `NET_ADMIN/NET_RAW` and a host gateway. No program-derived all-path egress or global/per-host target-RPS admission was found there. Caido locks/MCP semaphores do not count target HTTP. `session_manager.py:312-330`; `docker_client._create_container:249-264`; `proxy/tools.py:48-69`; `mcp/session.py:105-108,538-568` [runtime][runtime], [Docker][docker]. |
| V03 | K — verified | `_wrap_exec_command` forwards commands without enforcing session/actor selection. Every browser command's `--session` is a skill instruction. Agent sessions and account sessions are different concepts. `factory.py:483-513`; `agent_browser.md:62-80,324-346` [shell][shell], [browser][browser]. |
| V04 | K — detail added | Replay first copies old headers; cookie changes merge. `cookies={}` does not clear them. URL changes do not clear credentials; old `Host` may remain. Header updates are not case-insensitive auth replacement. `caido_api.apply_modifications:294-327`, `full_url_from_components:281-291`, `build_raw_request:173-214` [replay][replay]. No actual credential leak is claimed. |
| V05 | K — verified | `_BASE_TOOLS` gives report/proxy tools to root and children. `create_agent` has no role parameter and inherits context by default. Separate validation is not mandatory. `factory.py:633-677,780-788`; `agents_graph/tools.create_agent:494-500,576-584`; `system_prompt.jinja:338-394` [factory][factory], [spawn][spawn], [methodology][methodology]. |
| V06 | K — verified | PoC/evidence requirements check nonempty text. `_do_create` requires no execution receipt, different validator, success assertion, or executed negative control. `reporting/tool.py:157-180,303-332,780-859,886-914` [report fields][report-fields], [acceptance][report]. |
| V07 | K — verified/narrowed | HTTP IDs are optional. Supplied IDs are checked for numeric form and a request row in the current project, not response/actor/impact. Any caught query exception, not only timeout, can retain IDs with a warning. The warning is not durable proof-verification status. `reporting/tool._verify_http_exchange_ids:231-271`; `proxy/tools.existing_request_ids:72-110`; wrapper `reporting/tool.py:1414-1460` [HTTP verification][http-ids], [existence query][http-query]. |
| V08 | K — verified | Actual JSON/Markdown/SQLite persistence exists, but the finding schema does not automatically contain raw requests/responses, baseline/control/actor binding, or PoC execution receipts. Renderers do not resolve HTTP IDs into a raw archive. `state.add_vulnerability_report:332-439`; `writer.py:148-199,226-363`; `runner.py:396-406,705-724`; `cleanup:442-477` [state][state], [writer][writer], [cleanup][cleanup]. |
| V09 | K — verified | Coverage ledger claims are `agent_reported`; graph/status/assigned skills are `runtime`. `surfaces_reviewed=len(ledger)` is not observed endpoint coverage. Risk-class gaps use global text matching. `report/coverage.py:224-267,363-430` [coverage][coverage]. |
| V10 | K — consistent with previous local case | `_INCOMPLETE_AGENT_STATUSES` omits `failed`, while `_run_cycle` produces it on some errors. Source explains the supplied builder-boundary result. The set also omits `budget_paused`; live-finalization impact was not measured. `coverage.py:58-61,314-352`; `execution.py:752-758,909-933`; `agents.py:25-33` [completion][completion], [failure statuses][failure]. |
| V11 | K — important distinction | `finish_scan` is not unchecked: it rejects nonroot callers and normally active children, with a reserve-stopped exception. Coverage gaps do not necessarily prevent completion. `finish/tool.py:27-46,60-83,86-135,311-353` [finish][finish]. |
| V12 | K — verified | Compaction replaces old messages with a summary/recent history and may truncate tool text. Resume does not revalidate login/tenant/resource ownership. `compaction.py:163-183,233-246,340-401`; `runner.py:602-661`; `sessions.py:125-156` [compaction][compaction], [resume][resume]. |
| V13 | K — verified | Shared LLM budgeting exists but hooks account for completed calls without outstanding reservations. The headless 90% child threshold is real code, not strictly reserved money. `hooks.py:210-261,397-450` [budget][budget]. |
| V14 | K — previous question narrowed | LiteLLM summary cost may be recorded through a callback; native/non-LiteLLM summaries do not write SDK usage to the ledger. Both paths bypass main budget hooks. Deduplication records usage but does not admit against budget. `compaction._summarize:302-337`; `models.py:636-667,777-790,955-966`; `state.litellm_cost_callback:1089-1139`; `dedupe.py:367-389` [summary][summary], [provider][provider], [callback][callback], [deduplication][dedupe]. |
| V15 | K — accounting detail | Once one positive observed cost exists, `total_cost` selects the observed channel for the aggregate; estimated-only costs of other calls may be excluded. Unknown price does not become explicit uncertainty. Subscription `zero_cost` is run-wide. `usage.py:51-84,113-143,215-278`; `state.py:223-226` [usage][usage], [subscription][subscription]. These are source observations; invoice divergence was not measured. |
| V16 | K — addition to notes | Disk resume restores aggregate usage but not the old budget cap/policy into CLI arguments. Without a new `--max-budget`, the default is `None`. `cli_args.py:276-287,447-542`; `state.py:769-788`; `cli.py:219-230` [CLI budget][cli-budget], [CLI resume][cli-resume], [run config][run-config]. |
| V17 | K — startup claim narrowed | Host-side Caido bootstrap failure can leave proxy tools unavailable, but the entrypoint uses `exit 1` for Caido death/readiness failure. Not every Caido startup failure allows the scan to continue. `session_manager.py:388-407`; `proxy/tools.py:54-64`; `docker-entrypoint.sh:54-76` [entrypoint][entrypoint]. |
| V18 | K — not an observed external-runtime outcome | The three-minute idle setting appears in the repository Dockerfile/browser skill. Actual browser closure/login loss in the published image was not exercised here. `containers/Dockerfile:120-133`; `agent_browser.md:76-80,407-425` [browser setting][browser-image], [browser][browser]. |

**Version conclusion:** these refinements are more precise claims about the same commit, not fixes discovered in a newer Strix version.

### 2.2 Correct interpretation of earlier tests/benchmarks

| Observation | Class | Supported conclusion/boundary |
|---|---|---|
| 907 distinct tests,891 passed,16 failed | Y — previous record | Preserved from supplied notes, not this session's execution count. It does not establish normal-scan crashes. |
| 7 tests missing `skills` | K | `_start_child_runner` requires it keyword-only (`execution.py:1155-1173`); production spawn/respawn supplies it (`:420-443,504-522`), while an old helper omits it (`tests/test_budget_pause_policy.py:199-217`). No production TypeError is claimed [failure statuses][failure]. |
| 9 tests missing mock Settings `telemetry` | K | Actual `Settings.telemetry` is created (`settings.py:220-229`); the fixture lacks it (`tests/test_runner_root_prompt.py:59-71`), and the runner reads it (`runner.py:445`). Unreached test scenarios differ from production failure. |
| Builder `failed → true`, `crashed → false` | Y — previous record | Earlier synthetic reproduction at a function boundary. V10 is source-verified, not proof of every real scan error's final artifact. |
| 100 flags in 104 XBEN records | Y — previous record | Prior file recount, not a current model/harness benchmark rerun. |
| XBEN metric and version | K | README specifies `v0.4.0` + `gemini-3-pro-preview`. `check_flag_extracted` searches outputs for an expected string; it does not measure new, nonduplicate, accepted bounties [XBEN README][xben-readme], [flag evaluator][xben-evaluator]. |
| 66 missing cost records; README cost/time differences | Y — previous record | Earlier uncertainty remains. These are not real black-box cost/time forecasts; this review did not resolve the differences. |

### 2.3 Open questions

The following are **A — Unverified open questions**:

- Do operator Docker networking, host firewall, or external proxies add egress controls? Absence in the repository does not establish absence in deployment.
- What are the published image's actual tool inventory, browser idle/session behavior, and HTTP/2/WebSocket/raw-network capture coverage?
- What integration outcomes arise across actual error→child status→root finish→snapshot/cleanup→delivered artifact? Builder-level evidence alone cannot answer.
- How does each real provider bill failed/partial/cancelled calls, and do cost fields mean the same as invoices? A callback record is not invoice evidence.
- What are remote MCP fan-out, scope/identity/RPS limits, and evidence outputs? A client tool-name allowlist does not establish them.
- What are current target login, tenant, resource ownership, and workflow state? These require new target observations.
- What is current Strix's real black-box discovery performance under matched model/tools/target/budget? Source review provides no success/miss/duplicate/acceptance rate.

## 3. Gaps and change contracts ranked by black-box impact

The seven items below are **T — Design/operational gaps**. Ordering reflects reliability impact in this use, not vulnerability severity/CVSS. Acceptance criteria are proposals, not executed results.

### S1 — Scope and aggregate traffic controls across all tools

- **Current:** V01–V02 and V17. Scope prompts/filters, cooperative proxies, local locks, and scanner flags exist, without one policy point admitting every actual target request.
- **Expected:** agent-immutable program policy; global/canonical-host admission per actual request; no direct fallback when control is unavailable.
- **Proposed change:** version operator scope into hostname/port/path/method/permitted-operation policy. Treat public-spec hosts as candidates, not automatic authorization. Route arbitrary shell/browser/scanner/Caido egress through a protected network boundary outside the agent container; enforce HTTP scope/rate through a broker. CONNECT tunnels or IP firewalls alone do not enforce path/method/RPS. Firewalls alterable through in-container sudo/NET_ADMIN are insufficient. Disable uncontrollable target-affecting remote MCP in strict profiles; subject stdio MCP to the same network policy. Define research-service/model endpoints separately from target-testing traffic.
- **Affected components:** `core/inputs.py`, `core/runner.py`, runtime/backend/Docker setup, `tools/proxy/{tools,caido_api}.py`, browser/scanner egress, MCP config/dispatch. Extracting URLs from shell text alone is insufficient.
- **Measurable acceptance:**
  1. Allowed/forbidden local listeners: through shell/Python/browser/scanner/host replay/sandbox replay/MCP, including removed proxy environment, the forbidden listener observes **0 target connections and 0 HTTP requests**. The allowed fixture control still works.
  2. Reevaluate every actual destination under redirect/subresource/DNS changes, IPv4/IPv6, and Host/connection mismatch. Disabling the broker stops target egress.
  3. If using an exact sliding window: three hosts,20 parallel workers/two processes, **global≤5 and per-host≤2 requests in every sliding 1-second window**. Count retries, redirects, browser subresources, and HTTP/2 streams. A token bucket must explicitly define bursts and must not claim the same window guarantee.
  4. Only an operator policy revision changes scope; Caido CRUD, target content, and specs cannot expand it. Reconcile listener logs with admission counters.

### S2 — Nonmandatory actor/role/tenant/session binding

- **Current:** V03–V04. Session names/claims do not prove the server-used account/role/tenant; patched replay can retain old credentials.
- **Expected:** every authorization experiment dispatches under a verified owned actor and credential generation. Agent identity remains distinct from target account.
- **Proposed change:** add a run-scoped actor registry and structured browser/replay interface. Distinguish operator-expected account/role/tenant from observed `/me` or equivalent identity evidence. Keep browser/credential brokers beyond the shared shell's read/write boundary. Replay exposes `same_actor`, `actor_switch`, and `anonymous`; switching clears all declared auth/cookie/tenant context case-insensitively and applies the selected actor's complete state. Define CSRF/custom-header/body/query-token context explicitly; guesses are not verification. Deny cross-origin by default.
- **Affected components:** runner/child context, factory/browser tool boundary, `apply_modifications/build_raw_request/repeat_request`, credential/state storage, proxy-evidence metadata.
- **Measurable acceptance:**
  1. One agent alternating/concurrently using A/B cannot mix cookies/localStorage/profiles; missing/wrong handles are rejected.
  2. Replaying A's capture as B leaves no A credential/tenant state in the wire record; anonymous requests have no actor credential. Cover `Cookie/cookie`, `Authorization/authorization`, and `cookies={}`.
  3. IDOR A→A, B→B, B→A, and optional anonymous control use separate exchanges with controlled resource ownership. `200 OK` or a session name alone cannot pass.
  4. Login/logout/state load, browser relaunch, role/tenant change, or resume generation invalidates old identity verification. No authorization evidence is accepted before a fresh observation.

### S3 — Binding findings to durable evidence outside the sandbox

- **Current:** V07–V08. Text records remain; Caido IDs/transcripts do not equal a complete durable package. Some artifact-write failures are logged/swallowed (`state.py:850-855`).
- **Expected:** link finding/validation attempt to proving/baseline/control exchanges, actor, workflow state, and execution records. Do not report durable acceptance without an archive commit.
- **Proposed change:** create a small immutable host-owned package under `candidate_id/validation_run_id`. Include policy revision, actor/tenant/role observation references, credential generation, ordered steps/purposes, tool execution ID, command/recipe digest, start/end/exit/timeout, checker version, and each artifact's length/hash/completeness. Keep Caido project/request IDs as origin metadata beside durable exchange UUIDs/artifact hashes. Preserve critical exchanges in an untruncated proxy representation without calling HTTP/2 representation packet-level capture. Compaction carries evidence references. Retain the minimum proving set rather than all traffic.
- **Affected components:** proxy raw export, execution/hooks, `report/state.py`, writer, output store, cleanup, compaction references. Shared writable agent workspace must not be the sealed archive.
- **Measurable acceptance:**
  1. After removing sandbox/Caido, another process opens only the delivered run directory and resolves all required exchanges/recipes/checkers/controls and hashes without the former proxy.
  2. Binary/duplicate-header/long-response fixtures record representation/loss explicitly; truncated artifacts are not complete.
  3. Disk/export errors cannot yield `sealed/persisted/accepted` success. Missing sources do not become apparently live pointers; partial state remains durable.
  4. After isolated lab reset, package setup/resource/action recipes reproduce the same assertion using new owned-account identities. Offline evidence reading and live retesting are separate results.
  5. Protect raw credentials/sensitive data through access controls. Shareable redacted derivatives are separate with transformation metadata; hashes alone do not prove correct interpretation.

**Boundary:** a package cannot guarantee future state or validity of old credentials on a live third-party target. State reproduction prerequisites and fresh authorized access explicitly; labs control them through reset/setup recipes.

### S4 — Independent validation and acceptance based on text fields

- **Current:** V05–V07. The prompt chain exists, but acceptance is not derived from execution/identity/control records. `success` can mean replay dispatch, task lifecycle, or exploit success.
- **Expected:** discovery can open candidates; only a different validator's fresh execution/evidence acceptance yields a validated finding. Deduplication/CVSS cannot replace this decision.
- **Proposed change:** coordinator-assigned roles/caller-bound capabilities, with tool-registry filtering **and** final-function authorization. Separate discovered/validation-assigned/needs-evidence/validated/ruled-out/report-accepted states. Give validators the hypothesis, invariant, permitted data, and reproduction requirements instead of a discovery success narrative; disable context inheritance by default. A different agent ID is not blind/epistemic independence. Apply the same proof invariant to create/update/delete; changed PoC/actor/exchange/impact invalidates approval.
- **Affected components:** `core/agents.py`, execution/spawn, factory, `tools/reporting/tool.py`, report state, finish. Reuse `run_strix_scan(report_tool=..., root_finish_tool=...)` and factory injection points (`runner.py:212-265`; `factory.py:738-755,780-788`); changing create alone leaves update/delete bypasses.
- **Measurable acceptance:**
  1. A discoverer calling itself validator or invoking reporting directly cannot obtain acceptance; roles/identity are server-side checked.
  2. Nonempty PoC/evidence, `confidence=high`, `exit 0`, `assert True`, or stdout `PASS` cannot yield accepted without a new execution receipt and meaningful security assertion.
  3. Existing but irrelevant/response-less HTTP IDs, B→A using A's credential, and public-resource disclosure cannot pass. Expected controls are claim-specific, not a universal 403 rule.
  4. A changed/fixed lab version fails the same effect assertion while normal owned-account controls work.
  5. Proof-affecting changes require revalidation after acceptance; editorial-only changes may be a separate revision.

**Oracle boundary:** a model-written arbitrary assertion is still a model claim. Versioned checkers for common authorization/session cases should evaluate recorded identity/canary/owner/state read-back. Special business logic without a generic oracle remains evidence for human review, not automatically validated.

### S5 — Budget admission, provider/helper accounting, and resumed caps

- **Current:** V13–V16. Aggregate accounting occurs after responses, callback/hook paths differ, observed/estimated selection is run-wide, unknown differs insufficiently from known-zero, and disk resume omits the old cap.
- **Expected:** one contract for normal/compaction/deduplication/preflight/physical-retry attempts; per-call uncertainty/reservation/reconciliation; explicit budget changes.
- **Proposed change:** one attempt ledger at provider dispatch. Bind purpose, agent/model/endpoint/auth mode, attempt/request/response IDs, reserved/estimated/provider-reported amounts, and pending/estimated/reported/known-zero/unknown states. Callbacks update the same attempt idempotently without erasing other calls' estimates. Subscription affects only that call's known-zero marginal cost. Disable invisible internal retries and use one owner when all retries cannot pass admission. Persist caps/policy/reservations; resume/user messages cannot implicitly remove/increase them. Include initial preflight cost or measure/report it separately.
- **Affected components:** `config/models.py`, `report/{usage,state,pricing}.py`, hooks, compaction, deduplication, request log, coordinator/runner, CLI resume. Separate token accounting from dollar certainty; token-proportional per-agent cost allocation is an estimate.
- **Measurable acceptance:**
  1. With `$1` remaining and two concurrent `$0.70` reservations, dispatch at most one provider call atomically, independently of callback order.
  2. Exhausted/paused budgets permit **0 new dispatches** across normal+summary+deduplication paths. Root's closing allowance includes its helper/summary calls.
  3. Separate native `$0.40` estimate and LiteLLM `$0.20` provider cost total `$0.60`. Duplicate callbacks do not change it; observed replaces only the same attempt's estimate.
  4. Every native/LiteLLM stream/nonstream, OpenRouter BYOK/non-BYOK, subscription-root+paid-deduplication, and unknown-model attempt is visible. Paid helpers are not zeroed; unknown prices stay `unknown`.
  5. Partial output/error/retry/process loss does not make unsettled liability free. A persisted `$10` run resumes with the same cap/policy absent new args; increasing/removing it is a separate recorded operator decision.

**Boundary:** promise a strict dollar ceiling only with trustworthy prices and a bound on maximum call cost. Otherwise expose conservative reservations, uncertainty, and dispatch policy without inventing invoice certainty.

### S6 — Coverage, failures, and completion semantics

- **Current:** V09–V11. Self-reported ledger lacks typed endpoint/role/tenant/state dimensions and mandatory no-issue observations. Completion's denylist omits `failed`. Lifecycle completion is distinct from assessment completeness.
- **Expected:** report run termination, planned work, observed experiments, open proof gaps, and validated findings separately. No findings does not mean secure/exhaustively tested.
- **Proposed change:** treat `failed`, `crashed`, `budget_paused`, missing/unknown graph/status metadata, and failed tasks explicitly as nonsuccess; do not rely only on known-bad statuses. Add a scope-inventory-versioned case key: target/endpoint/method×actor/role/tenant/owner relation×risk×workflow state. Record plans/claims, dispatches, completed tool/HTTP observations, and assertion/control verdicts separately. Different actor tests cannot collapse into one free-text endpoint+risk row. Bind `no_issue_found` to observed experiments. Allow incomplete reports without hiding partial/gap information.
- **Affected components:** coverage tool/schema, `report/coverage.py`, coordinator/execution statuses, finish/state, SARIF/CLI/viewer consumers. Migrate consumers together with schema changes; renaming one JSON field is insufficient. SARIF maps current `complete` into `executionSuccessful` (`sarif.py:736-742`).
- **Measurable acceptance:**
  1. At the builder boundary, `failed/crashed/stopped/running/waiting/budget_paused` and missing/unknown metadata never appear as successful complete work. A separate integration test follows real child failure through root finish/delivered artifacts; function tests do not replace it.
  2. One endpoint/actor IDOR record cannot close other planned cases; two actors can have distinct records for the same endpoint/risk.
  3. Successful lifecycle plus open case/proof gaps yields explicit partial coverage; zero findings/tool success cannot make it clean.
  4. Coverage percentages use only a versioned, known, applicable case inventory, not assumed complete endpoint discovery. State the selected planned case set.

### S7 — Treating compaction/resume as remote identity/state guarantees

- **Current:** V12/V16. Local memory returns without remote login/CSRF/tenant/owner/workflow guarantees. Summaries are not lossless; sandbox spill files are not durable evidence.
- **Expected:** summaries are working memory, separate from the evidence system. Old auth/state assumptions become stale on resume.
- **Proposed change:** add resume generation and fresh identity/tenant/owner/state admission. Do not continue authorization experiments or side-effecting steps until relevant positives are reestablished. Checkpoints carry immutable references, not replacement proof. Preserve needed conversation segments in run-owned archives before rewriting sessions; do not assume transcript losslessness. Reobserve whether prior workflow actions occurred; resume does not provide exactly-once or rollback.
- **Affected components:** runner restore/respawn, actor/browser state, candidate/evidence storage, compaction/session persistence, workflow recipes/checkers.
- **Measurable acceptance:**
  1. Expired B cookies or loaded A/other-tenant state produce a mismatch and block B→A before execution.
  2. Deleted/reowned resources or advanced workflow state invalidate old proof reuse and require new setup/baseline. Retry cannot automatically repeat a side effect.
  3. Distinguishing evidence after character 2,000 or in the middle of summary input remains completely readable through archive references; summary recall is not an acceptance condition.

## 4. At most five initial implementation tasks

| Task | Concrete deliverable | Covered gap/completion gate |
|---|---|---|
| **T1 — Scope/shared-RPS execution boundary** | Operator policy revision; external-container egress boundary; HTTP broker; all-path request counters; MCP policy | S1: zero forbidden-listener traffic and declared aggregate limits |
| **T2 — Actor/session broker and resume gate** | Owned registry, fresh identities, explicit replay actors, browser/state access separation, resume invalidation | S2/S7 identity/state cases |
| **T3 — Durable evidence/execution receipts** | Candidate/validation binding, baseline/proving/control manifest, atomic external-sandbox archive, portable recipe | S3: evidence survives compaction/sandbox removal and can be reread/retested locally |
| **T4 — Validation/acceptance and honest finalization** | Caller-role checks, separate validator, versioned assertions/controls, approval invalidation, correct failed/paused closure | S4 and initial S6 status/finalization correction; source-failure integration scenario |
| **T5 — One LLM admission/reconciliation path** | Per-attempt reservations/settlement, helper/provider coverage, unknown cost, durable cap/resume | S5 concurrent-admission/mixed-provider/paid-helper/resume cases |

The following is a **proposed development-dependency graph**, not the current source call graph:

```mermaid
flowchart LR
    T1["T1: Scope and RPS"] --> T2["T2: Actors and resume"]
    T1 --> T3["T3: Durable evidence"]
    T2 --> T3
    T2 --> T4["T4: Validation and finalization"]
    T3 --> T4
    T5["T5: LLM cost admission"] --> T4
```

T1/T5 can start independently, but both are required before a real-model/target pilot. T2's dispatched identity proof relies on T1's actual request record. T3 persists those records with actor/execution binding. T4 becomes a real gate only by consuming them; adding `validated=true` to report fields first does not solve the problem.

**Coverage priority:** fix `failed/budget_paused` and ambiguous-metadata closure without waiting for broad coverage work; it belongs to T4. S6's full typed endpoint/role/tenant/risk/state inventory is a separate expansion over observations produced by these five tasks. Until then, conclusions apply only to explicitly selected cases, not an entire program. S7's mandatory identity/state gate belongs in T2; evidence-loss prevention belongs in T3.

## 5. Pilot and academic evaluation

- Begin with permitted resettable local applications, owned dummy accounts, multiple roles/tenants, and multistep actions. Use vulnerable/fixed versions of the same scenario together.
- Baseline, retrieval-only, and skill-assisted agents must use the **same** scope/actor/evidence/validator/budget layers. Adding these only to the skill arm confounds skill contribution with harness reliability.
- Record verified findings, separate independent reproduction, false positives, inconclusive/proof gaps, planned-case coverage, real target requests, time, tokens, and cost certainty separately. Accepted-report counts cannot replace validated-exploit counts.
- BFLA measures actor×operation permissions; IDOR/BOLA actor×owner×resource relations; authentication/session identity transitions; business logic workflow state/invariants and server read-back. None should require target source code.
- Keep lab solutions, patched/vulnerable oracle information, and copies outside research retrieval. Evaluation ground truth must not enter agent context.
- This review makes no new performance claim from more agents, longer deep scans, or old XBEN success. Success means authorized measured traffic, correctly observed actors, accounted costs, preserved evidence, and reproducible impact.

## 6. Project context and next information package

Earlier project material identified OMP as technical infrastructure. This package reviewed Strix for black-box use without assuming it replaced OMP or deciding their integration. This is a source-supported development plan, not an implemented fork/integration.

A later other-AI package can be compared against this fixed commit and V01–V18/S1–S7 records. New claims, actual implementation changes, and executed evidence must remain separate. Completing the analysis does not complete the proposed engineering.

## Source links

Links are pinned to the locally reviewed commit. Sections also specify functions and narrower line ranges.

[input]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/core/inputs.py#L193-L242
[runner]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/core/runner.py#L212-L379
[runtime]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/runtime/session_manager.py#L296-L412
[cleanup]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/runtime/session_manager.py#L442-L477
[docker]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/runtime/docker_client.py#L196-L295
[scope]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/tools/proxy/tools.py#L575-L701
[replay]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/tools/proxy/caido_api.py#L173-L381
[shell]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/agents/factory.py#L483-L535
[factory]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/agents/factory.py#L633-L827
[browser]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/skills/tooling/agent_browser.md#L62-L80
[browser-image]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/containers/Dockerfile#L120-L133
[spawn]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/tools/agents_graph/tools.py#L494-L584
[methodology]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/agents/prompts/system_prompt.jinja#L338-L394
[report-fields]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/tools/reporting/tool.py#L157-L180
[report]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/tools/reporting/tool.py#L780-L963
[http-ids]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/tools/reporting/tool.py#L231-L271
[http-query]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/tools/proxy/tools.py#L72-L110
[state]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/report/state.py#L332-L439
[writer]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/report/writer.py#L148-L363
[coverage]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/report/coverage.py#L224-L430
[completion]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/report/coverage.py#L314-L352
[failure]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/core/execution.py#L909-L933
[finish]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/tools/finish/tool.py#L18-L353
[compaction]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/llm/compaction.py#L163-L401
[summary]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/llm/compaction.py#L302-L337
[resume]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/core/runner.py#L602-L661
[budget]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/core/hooks.py#L210-L450
[provider]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/config/models.py#L636-L667
[callback]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/report/state.py#L1089-L1139
[dedupe]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/report/dedupe.py#L345-L389
[usage]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/report/usage.py#L33-L143
[subscription]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/report/state.py#L223-L226
[cli-budget]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/interface/cli_args.py#L276-L300
[cli-resume]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/interface/cli_args.py#L447-L542
[run-config]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/strix/report/state.py#L769-L808
[entrypoint]: https://github.com/usestrix/strix/blob/200a501f15a24a4152f92897a6b72af238ee69ef/containers/docker-entrypoint.sh#L54-L76
[xben-readme]: https://github.com/usestrix/benchmarks/blob/26f374238198ca38b622833b49af83064e87e350/XBEN/README.md#L87-L89
[xben-evaluator]: https://github.com/usestrix/benchmarks/blob/26f374238198ca38b622833b49af83064e87e350/XBEN/run_infer.py#L366-L381
