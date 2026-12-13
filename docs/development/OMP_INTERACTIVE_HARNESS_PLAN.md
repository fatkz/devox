# OMP-like interactive harness: implementation and Stage-2 delivery plan

**Status: the declared native release passed Gates S/R and completed the bounded Stage-2 campaign. Post-acceptance productization now adds coverage-led engagements, deterministic licensed/HackerOne evidence routing, versioned attack packs and sealed finding lifecycles while preserving old run pins.** Current evidence is linked from `DATA_EXPANSION_HANDOFF.md`; historical planning tables remain planning history, not current-state claims.

## 1. Product decision and required sequence

Build a project-owned interactive terminal research application using the pinned OMP SDK and its existing TUI. The user opens one application, types ordinary messages, sees streamed replies and tool progress, manages sessions/models, and starts or stops controlled research from that conversation. Repeated hand-written JSON and individual backend commands are not the intended normal user experience.

Ownership remains with this project: workspace permissions, target scope, approvals, credentials policy, budgets, knowledge admission, research-run state, independent validation, evidence and reporting. OMP supplies reusable interaction and agent-runtime capabilities; this is not a replacement agent loop, a cosmetic prompt on an unrestricted OMP installation, or a fork of the user's active OMP.

**Required order:** complete the interactive system and its agreed feature set -> pass system acceptance and real end-to-end checks -> execute the controlled Stage-2 evaluation protocol -> write the final Stage-2 report. Do not jump from a demo, mock reply, dependency check or incomplete implementation to Stage-2 success claims.

The final Stage-2 results report is distinct from the per-run diagnostic/report infrastructure, which must be implemented and tested before the system acceptance gate.

## 2. Verified starting point (historical planning snapshot)

| Component | Current evidence | What is not established |
|---|---|---|
| Runtime | Bun 1.4.2 and project-local OMP SDK 18.12.6; Linux ARM64 VM installation passed doctor | No interactive product has been delivered |
| Agent integration | `harness/src/omp.ts` creates an OMP `AgentSession` and exposes host-owned tools | It is headless, supplies one generated prompt, then disposes the session |
| Native interface | SDK exports `InteractiveMode`, composer/TUI components and session APIs | Integration with our host policies has not been exercised |
| Model transport | A fixed OpenAI-compatible `/chat/completions` gateway and durable per-run model ledger exist | Native provider login, subscription/OAuth routing, model switching and helper calls are not integrated |
| Research core | Broker, scope/traffic controls, actor sessions, checker, run store, seals, resume and experiment/evaluation components exist | These controls do not automatically cover native shell, MCP, extensions or subagents |
| Data | Stage-2 DB has 13,175 extractions and 13,157 raw documents; current H1 bundle admits 6,240 reports and 19 private methods | The private H1 archive/bundle was not migrated to the VM during the initial runtime check |
| Initial execution | VM local fixtures completed; the existing knowledge suite passed 23 tests on macOS and 23 on Linux after the SQLite fix | These are not full-system interactive acceptance or real-model discovery results |
| Public training smoke | Real broker GET `/` returned 200 HTML; HEAD `/` returned 405 on the explicitly permitted training site | The strict two-method smoke remains failed; HTML does not satisfy JSON recipe semantics |
| Stage-2 experiments | Existing comparison/evaluation machinery and historical plans are present | Current-input real-model Stage-2 comparisons have not run; historical plans are not reusable as current evidence |

The initial data freeze was subsequently overridden by the operator's explicit request to assign more reports to subagents alongside implementation. Continue only pending H1/GHSA packets with explicitly selected GPT-6.1 Sol/max analysts; never repeat completed API/WSTG acquisition or committed records, rewrite raw sources, or replace prior evidence. Close every H1 intent/GHSA reservation, validate both producers, and refresh compatibility/admission, licensed delta imports, VM inputs and the handoff before freezing the accepted dataset for Gates S/R. The last verified data generation remains in [the data checkpoint](DATA_EXPANSION_HANDOFF.md); VM startup observations remain in [the initial-check result](../.state/harness/vm-startup-a45eca65/result.json).

## 3. Architecture and ownership

| Responsibility | Reuse from OMP | Owned by the harness |
|---|---|---|
| Terminal interaction | `InteractiveMode`, composer, streaming transcript, key handling and tool rendering | Product entry point, scope/budget/run status and operator-only approval/report panels |
| Conversation execution | `AgentSession`, prompt/steer/follow-up, session history and transitions | Session lifecycle, permitted capabilities, model-call attribution and links to research runs |
| Models and authentication | `ModelRegistry`, provider registry, `AuthStorage`, API-key/OAuth login flows | Explicit app-private profiles, provider/endpoint admission, credential redaction and usage limits |
| Tools and delegation | Native tools, task/session APIs, skill/rule infrastructure, MCP lifecycle | Execution permissions, isolated workers, child scope/budget inheritance and evidence eligibility |
| Research | Agent reasoning and tool scheduling | Target broker, account binding, independent checker, run integrity and outcomes |
| Knowledge and methods | Tool/context delivery mechanisms and native skill UX | SQLite/H1 retrieval, provenance, rights, holdout, context limits and selected-method admission |
| Results | Session presentation | Verified run reports, experiment comparability and final Stage-2 evaluation |

### Execution contexts

Use one shared session-host integration, with two explicit execution contexts rather than two independently implemented agent loops:

1. **Interactive workbench:** the normal OMP-like conversation, workspace work, model/session selectors, planning, admitted skills, memory and configured integrations. Its tools remain subject to harness permissions and worker isolation. It is not an authority for accepting research findings.
2. **Controlled research sessions:** runs launched from the workbench with an operator-approved immutable scope/model/profile/budget snapshot. Target actions, proposals, validation and evidence use our existing controlled core. Research children do not automatically inherit the workbench's entire native tool registry.

This split is required by the current SDK: `restrictToolNames: true` disables MCP discovery, extension-registered tools, native memory and goal registration as well as restricting tools. Keep that restriction for controlled research sessions; do not globally turn it off and assume the old registry assertion still protects a feature-rich workbench. Approved capabilities needed by research sessions enter through host-owned adapters.

The feature-rich workbench needs separate execute-time admission and real filesystem/network isolation for side-effecting tool workers. A prompt, current working directory or SDK approval hook alone is not an OS sandbox. Native shell or an MCP server must not obtain an alternate route around target/model gateways.

Prefer public SDK APIs and a narrow integration layer. Do not edit installed `node_modules`, monkey-patch private SDK fields, create a generic plugin framework, or fork OMP by default. If a required public enforcement seam is genuinely missing, isolate the reproducible blocker and review a narrowly version-pinned upstream/project dependency change before enabling that capability; do not silently drop the feature or relax the boundary.

### Separate state domains

- **ChatSession:** interactive history, workspace, selected model/auth profile, UI state and session usage. It can exist before any target is selected.
- **ResearchRun:** immutable approved target/profile/model/input/budget snapshot, actor generations, receipts, proposals, independent verdicts and sealed evidence. A chat session may start several distinct runs.
- **TargetActorSession:** the existing owned-account login/refresh/logout state; it is not the chat or provider-login session.
- **Model/MCP auth profiles:** app-private credentials, separate from transcripts, target cookies and exported run evidence.

Ordinary conversation must not require a fabricated target, `127.0.0.1:9`, an empty pretend experiment, or a dummy API key. Changing scope/model/profile must not rewrite a sealed run or silently resume incompatible evidence. Benchmark arms use fresh isolated research sessions, not a workbench history already exposed to another arm's data.

## 4. OMP feature-parity contract

These features are in the product plan, not claims about current activation. A feature is complete only when its observable behavior and harness boundary pass acceptance in its declared context.

| Feature | Intended retained behavior | Harness integration requirement |
|---|---|---|
| Chat and streaming | Normal multiline composer, live replies, steer/follow-up and interruption | Persistent chat lifecycle, real model transport, no fake replies or target requirement for ordinary chat |
| Native TUI | History scrolling, tool cards, progress and terminal shortcuts | Reuse the native UI; add clear mode/scope/model/budget/run status without leaking secrets or checker witnesses into model context |
| Model selection | Available-model picker, provider selection and model changes | Rebind endpoint/auth/accounting; record model revisions; never silently change an active run's model |
| API-key and OAuth login | Native supported login, account identity, refresh and logout | Explicit app-private `agentDir`/`AuthStorage`; no automatic copy of the active OMP credentials to the VM |
| Session history | Reopen, continue, branch/tree navigation and switching | Preserve chat context and usage; keep run seals and incompatible-input resume checks separate |
| Workspace tools | Read/search/edit/write and terminal execution | Explicit workspace roots; protected app/data/evidence mounts; side-effecting commands require capability approval and isolated execution |
| Project context and rules | Relevant project instructions and agent-aware rules | Explicit discovery roots; context cannot grant network, credential or validator authority |
| Skills | Native discovery/selection/invocation UX for admitted skills | Controlled sources, visible provenance and no permission escalation from skill text |
| RAG/private methods | Relevant database records and selected source-bound methods | Bounded lazy retrieval; preserve source facts versus analyst suggestions, rights and holdout; no whole-corpus prompt dump |
| Subagents | Parallel tasks, streamed progress and cancellation | Child capability subsets, bounded depth/concurrency and shared parent budget/traffic admission; no fresh unrestricted budget per child |
| Plan/goal workflow | Native planning/review and goal progress | Operator review is distinct from target authorization; native goal token counters do not replace our ledger |
| Compaction/context management | Long conversations and resumable context reduction | Admit and account for side-stream summarization and role-model selection before enabling them |
| Retry/fallback | Visible recoverable errors and bounded retries | Count every physical provider attempt; require approved fallback models/accounts; unknown usage is not zero |
| Memory | Explicit project-scoped persistence and clearing | No ambient cross-project memory; exclude evaluation labels and cross-arm contamination |
| MCP/extensions/LSP | Configure integrations and see tool/server status | Approved registration, argument schemas and dynamic tool re-admission; isolate untrusted code; no raw extension/scanner authority in the research host |
| Attachments | Native user-selected file/image interaction where supported by the selected model | Declared workspace access, byte limits, provider capability checks and redaction; no implicit upload of protected credentials or corpora |

A browser is an integration capability, not a claim that a generic browser/scanner currently exists in our restricted runtime. External services, accounts and platform-specific features must be explicitly configured and tested; their presence in the SDK is not acceptance evidence.

## 5. Model and tool control contracts

### Provider/authentication

- Reuse the SDK provider registry and login/model-selection interfaces; do not build a parallel provider table.
- Keep the existing OpenAI-compatible route as an explicitly selected backend, not a forced substitute for every native provider or subscription.
- Native OAuth can require bearer plus account/project/organization identity. Forwarding an access token as a generic API key is insufficient.
- Credentials are scoped by the supplied `agentDir`/auth store, not merely by selecting a project directory. Use a private application profile on each machine, exclude auth stores from evidence/export, and leave the active OMP installation untouched.
- Model discovery and OAuth login/refresh are approved control-plane traffic, not target observations or proof of model inference. SSH/device/manual-code login behavior must be verified for the selected provider.
- Route all billable physical calls through the budget authority: main streams, child agents, compaction, titles/advisors, retries and provider-specific transports. A fetch override on `session.agent.streamFn` alone is not coverage of all SDK paths.
- Keep one usage authority with chat/run/child attribution and no double charging. Refactor the current run-bound ledger rather than inventing empty research runs for ordinary chat. Unknown token usage/cost remains unknown or reserved; subscription use must not be reported as a measured zero-dollar API cost.

### Tool and workspace authority

- Establish the admitted capability set before use; reconcile tool additions, MCP reloads and model/session changes. Unknown capability registration fails closed.
- Distinguish `allow`, `require operator approval` and `deny`. Previously approved low-risk actions within unchanged bounds should not create repeated confirmation noise.
- Bind approvals to the actual operation, arguments, workspace/target, role and revision. Model output, tool content or a skill cannot approve its own scope change.
- Keep ordinary writable workspaces separate from app internals, credentials, raw/reference corpora and sealed run directories. The current SDK `cwd = store.dir` must not become a native edit/shell workspace.
- Do not expose credentials, checker witnesses or evaluation labels to model-facing file/shell tools. Research workers must not bypass RAG/profile gates by opening the knowledge database or raw corpus directly; a read-only mount alone does not prevent that data leak.
- Enforce shell/file/MCP/browser workers with filesystem and network boundaries, not just tool descriptions or hooks. Setup registries, model/auth endpoints and target traffic are separate admitted channels.
- Research target traffic must use broker-compatible adapters with quotas, DNS/scope checks and receipts. Remote tools whose side effects cannot be bounded are not eligible to perform controlled target actions or produce accepted finding evidence.
- Nested agents and worker reloads inherit scope, approvals, protected paths and the same total budget. Native unattended/yolo child defaults must not expand the parent's grant.
- Keep validator capabilities and witnesses unavailable to the model. Results from an ordinary workbench/MCP conversation are not automatically confirmed research findings.

## 6. Implementation phases and exit criteria

| Phase | Deliverable | Mandatory exit criteria |
|---|---|---|
| P0 — lifecycle and contracts | Shared session-host design, separate chat/run/auth/workspace state and explicit capability profiles | No-target chat config is distinct from `RunConfig`; native TUI/API seams are validated; immutable run and total-budget ownership are defined; no second agent loop or ambient profile loading |
| P1 — usable native chat | OMP-style terminal interface, model/login setup, real streaming conversation and history | An operator opens the app over a real TTY/SSH PTY, authenticates/selects an approved model, exchanges multiple real turns, interrupts and reopens the session; no target is required and no mock reply is counted |
| P2 — normal OMP capabilities | Workspace/terminal tools, admitted skills/rules, planning/goals, memory, subagents, MCP/extensions/LSP and context management | Feature-parity behaviors pass; workers cannot reach protected paths or unapproved egress; child/helper/retry calls consume the same admitted usage; live tool changes cannot bypass admission |
| P3 — conversational research | Natural-language scope proposal, operator approval, controlled runs, live evidence and RAG/Skill+RAG | Approved config snapshots precede target traffic; proposals still require independent checks; data/profile isolation holds; the current admitted H1 source closure and selected methods are deliberately migrated and verified on the VM |
| P4 — real web-target support | Response-type-aware HTTP observations, isolated browser/DOM integration and appropriate web checker recipes | JSON behavior remains valid; HTML is not parsed as JSON; HEAD 405 is reported as unsupported without rewriting old evidence; controlled positive/negative web cases are independently reproduced; browser/MCP background traffic respects scope |
| P5 — complete-system acceptance | Full agreed feature matrix, cross-platform tests, native interactive smoke, packaging and operator documentation | System Gate S below is satisfied with current source/data/model/tool pins; no must-have is silently omitted or declared done because the SDK exposes it |
| P6 — Stage-2 evaluation and final report | Newly bound real-model comparisons and an evidence-derived results report | Start only after Gate S; execute the predeclared protocol, then satisfy Report Gate R; no stale plans, demo-derived metrics or invented success rates |

P0 establishes shared interfaces first. After that, UI/auth work and isolated capability adapters may proceed independently against those contracts. Research orchestration and web validation depend on those boundaries. Integrate before final builds/tests; run affected checks after meaningful changes and the complete acceptance matrix on the release candidate. Do not weaken tests or re-pin incidental wording to hide failures.

### Expected code touchpoints

| Existing area | Planned responsibility/change |
|---|---|
| `harness/src/cli.ts`, `commands.ts` | Interactive entry point and TTY/setup behavior; preserve explicit headless commands for automation |
| `harness/src/omp.ts` | Extract reusable session creation/transport/tool binding from one-shot `runResearch`; keep SDK ownership of the agent loop |
| A new focused interactive-host module | Bind native TUI to chat lifecycle, operator controls and research-run progress; not a new TUI framework |
| `types.ts`, `config.ts` | Explicit chat/profile/capability schemas, immutable research snapshots and deliberate caller/config migration |
| `model-gateway.ts`, `model-ledger.ts` | Provider-aware physical admission, private authentication and chat/run/helper/child accounting |
| `paths.ts`, tool/worker adapters | Workspace roots distinct from managed state; terminal metadata allowlist; protected storage and real worker isolation |
| `controller.ts`, `broker.ts`, `policy.ts`, `checker.ts`, `witness.ts` | Preserve independent role boundaries; add approved conversational orchestration and response-specific/web proof paths |
| `store.ts`, `report.ts`, `lease.ts`, `time-budget.ts` | Link chat and runs without mutable seals; cancellation/reconciliation; operator-readable verified results |
| `knowledge.ts`, `h1-runtime.ts`, private-method components | Reuse current retrieval/provenance controls and SQLite fix; expose bounded source-aware UI/results |
| `experiment.ts`, `evaluation.ts` | Reuse comparison/holdout/measurement controls with new runtime/source pins; keep unmeasured results separate |
| `harness/test/`, CLI/docs and VM packaging | Consumer-visible behavior tests, real PTY/provider/transport smoke and a clean isolated deployment |

`session-runner.ts` remains the owned-target account lifecycle checker; do not confuse or repurpose it as the conversational agent loop. Proposed new modules/commands in this document do not exist merely because they are named here.

## 7. System acceptance gate S — before Stage-2 work

Every item is mandatory for the declared release scope. A missing prerequisite blocks the gate; it is not converted into a placeholder, no-op, fake backend or success label.

1. **Interactive UX:** real native TUI on macOS and the Linux ARM64 VM, including SSH PTY, resizing, multiline input, streamed replies/tool progress, cancellation, clean exit and reopen. Missing model/auth produces a working setup path, not a fake conversation.
2. **Actual provider behavior:** approved real-model multi-turn chat and an actual tool call. Exercise API-key/native OAuth flows for the declared supported providers, refresh/expiry errors and model changes. Credentials stay private; global OMP settings remain unchanged.
3. **Feature parity:** every must-have in Section 4 has working behavior in its declared context. Verify native skills, memory clearing, plan review, session branch/switch/resume, attachments, subagent progress and MCP tool reload—not just menu presence.
4. **Physical usage controls:** main, helper, compaction, retry and child calls are admitted and attributed. Test exhaustion, cancellation and unknown provider usage. No disabled accounting path or synthetic zero substitutes for observed usage.
5. **Enforced capabilities:** native shell, nested agents, MCP/extensions and browser workers cannot bypass protected filesystem roots, target scope or network quotas. Verify denials with isolated owned fixtures and execution/egress observations, not model promises.
6. **Research correctness:** real broker traffic, fresh actor binding where applicable, positive/negative controls, independent checker decisions and preserved `partial`/unsupported states. A plausible chat answer or reflected string is not accepted proof.
7. **Data safety:** current corpus/DB pins and licenses/holdout remain bound; both licensed Stage-2 retrieval and the current admitted private H1 source/method closure work on the VM. No unreviewed raw source is silently published, retrained or inserted into shared skills.
8. **Full relevant verification:** all applicable existing and new suites pass against the release candidate. Include the real-listener suites previously excluded from older checkpoints; historical 882-test/23-test records are not current whole-system acceptance. Report exclusions/blockers explicitly and do not declare gate completion with an untested required feature.
9. **End-to-end evidence:** a user starts from the TUI, asks a normal question, performs permitted workspace work, proposes/approves an owned target run, uses relevant knowledge/methods, observes a candidate and an independent outcome, then reopens the session and verifies the sealed run. No host-injected model/target driver stands in for this proof.
10. **Release and operator use:** reproduce the project-local VM install/launch, verify source/runtime/data pins and stop behavior, retain a test summary and acceptance record, and update user commands/documentation. Existing failed/partial evidence remains preserved.

Ordinary in-progress unit checks and per-run reports are allowed before this gate. The final Stage-2 evaluation campaign/results report is not.

## 8. Stage-2 sequence after gate S

### P6a — freeze the evaluation protocol

- Freeze the accepted runtime revision, model/provider/auth mode, capability set, data/method pins, target versions, quotas and trial definitions.
- Define baseline, RAG and Skill+RAG so only the intended knowledge/method treatment changes. Keep all other tools, model/traffic budgets and conditions comparable.
- Use controlled, versioned targets with meaningful vulnerable/fixed pairs and reset/state evidence for quantitative comparison. A public demonstration site's GET 200 is not a ground-truth benchmark.
- Keep ground-truth labels and expected witnesses outside model context, native memory, skills, RAG and trial workers' file/shell access. Use fresh isolated trial sessions, not contaminated workbench conversation history; operator-only evaluation panels must not become model messages.
- Fix repetitions/order and the allowed spend before execution. Do not invent a repetition count or claim statistical benefit from one run.
- Generate new experiment plans against the accepted inputs. The existing Stage-2 plans are explicitly historical and were not regenerated for the current pins.

### P6b — execute, then verify

- Run actual configured-model trials through the same approved host core, with native physical transports and separately recorded execution provenance.
- Retain per-trial source/config/environment pins, target observations/reset results, model/helper/child usage, tool/HTTP receipts, independent outcomes and seals.
- Separate engineering fixtures, scripted callbacks and startup smoke from measured discovery trials. A plan file is not an executed experiment.
- Preserve failed, partial, unrun, withheld and unknown-usage observations. Do not replay ambiguous mutations or model attempts automatically to make a result look complete.

### Report gate R

The accepted system release must remain reproducible, and the evaluation must have a predeclared protocol and verified records for every claimed measurement. Invalid/unsealed/synthetic trials cannot contribute to measured outcomes. An unsuccessful scientific outcome can be reported honestly; a broken engineering release cannot be relabeled as a successful evaluation.

The final Stage-2 report must contain:

- the implemented product/feature-parity and acceptance record;
- architecture and the OMP-versus-harness ownership boundary;
- data provenance, private/public rights, source limitations and holdout controls;
- actual experiment protocol, trial identifiers, input pins and target conditions;
- supported per-case outcomes and coverage, distinguishing repeated observations from unique vulnerabilities;
- precision/recall/false-positive summaries only where declared ground truth and measured coverage justify them; otherwise explicit conditional/withheld metrics;
- observed duration, token/call counts and cost certainty; unknown usage or subscription pricing is not zero;
- failures, unsupported cases, scope and generalization limitations, including the lack of remote model-weight attestation;
- traceable references to verified run/experiment evidence without credentials or raw private data publication.

Reuse `report.ts`, `experiment.ts` and `evaluation.ts`; do not write conclusions manually that contradict their verified/withheld states. The default final artifact can be an English Markdown evaluation report; another requested submission format can be rendered afterward from the same verified results. **No final Stage-2 report is being authored by this planning task.**

## 9. Decisions and prerequisites before implementation/live execution

- Select the initial real model/provider and allowed usage budget. Prefer the app-private native OMP login/model experience for the requested UX; retain the existing compatible-API route when explicitly chosen. API access and subscription/OAuth must not be treated as interchangeable credentials.
- Confirm the explicit workspace and admitted integrations. Do not scan the active OMP profile or load arbitrary global skills/MCP/extensions by default.
- Prove Linux worker isolation and SDK admission/side-stream hooks before enabling side-effecting parity features. If unavailable, record the blocker and resolve it; do not mark the full system complete with those capabilities permanently disabled.
- Select controlled API and HTML targets plus labels/reset behavior for acceptance and later Stage-2 evaluation. Any public target use remains within its owner's permission and the operator's declared limits.

No web dashboard, mobile application, new corpus expansion, foundation-model training, GPU job, global OMP replacement or unrestricted public-site hunt is part of this implementation plan. A native OMP-style terminal application is the current product target.

## 10. Source basis and planning evidence

- [Current headless session and model surface](../harness/src/omp.ts): `runResearch`, isolated settings, tool registry, fixed provider and session disposal; physical override currently covers only `session.agent.streamFn`.
- [Controller](../harness/src/controller.ts), [types](../harness/src/types.ts), [ledger](../harness/src/model-ledger.ts), [paths](../harness/src/paths.ts): current immutable run, target/model requirements, run-bound accounting and process isolation.
- SDK `src/modes/index.ts` and `src/modes/interactive-mode.ts`: exported native `InteractiveMode`, its `AgentSession`/UI context dependencies and lifecycle.
- SDK `src/sdk.ts:2598-2603,3546-3560,3596-3604`: restricted-session coupling to MCP, extension tools and native goal registration. This is why a single flag flip is not the product implementation.
- SDK/provider `AuthStorage`, `ModelRegistry`, `AgentSession.setModel`, `SessionManager` and OAuth access APIs: native reusable auth/session capabilities, with profile-scoped credentials and provider-specific identity/routing requirements.
- SDK native task, skill/rule, MCP, approval and compaction interfaces: reuse candidates whose nested execution and side streams require host admission, not proof of already integrated features.
- [VM startup evidence](../.state/harness/vm-startup-a45eca65/result.json) and [Stage-2 readiness record](../.state/harness/verification/stage2-readiness-summary.json): current verified runtime/data versus historical unexecuted comparison plans.
- [Experiment verification](../harness/src/experiment.ts) and [evaluation gates](../harness/src/evaluation.ts): real configured-model/source binding, holdout and withheld/unknown metric behavior.

This plan was prepared from read-only source/API inspection, including two focused read-only SDK capability investigations. Planning did not change runtime code, run tests, access credential stores, reconnect to the VM, send target requests or start a model experiment.
