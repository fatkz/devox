# Architecture decision: integrate OMP or build our own CLI?

> Historical design recommendation. The implementation and verification state subsequently evolved; use the latest `NOTLAR.md` and harness delivery documents for current results. The original distinction between recommendations and executed evidence is retained below.

## Recommendation

**Our CLI + our security-research core + OMP SDK as the first backend.**

Build our CLI without rewriting provider adapters, the general tool loop, or session/history/compaction foundations. Adding a prompt and a few tools to OMP's TUI/extension environment alone should not be presented as a complete security harness.

**This is an engineering recommendation [INFERENCE], not an implemented product or measured performance advantage.** Source basis: [OMP integration review](research/reports/omp-integration-review.md), [harness comparison](HARNESS_KARSILASTIRMA_VE_MIMARI.md), and [pinned commit manifest](research/harnesses/snapshots.json).

**Do not modify the existing test environment:** the installed OMP currently under test, including its code, version, settings, skills/tools/providers, and running session, remains unchanged. This report uses a separate source snapshot. Any future prototype must use a separate project/profile and controlled permissions, without overwriting the existing installation.

## 1. Separate two ownership decisions

- **Owning the CLI:** defining run/config/resume commands, case/evidence inspection, validation, export, and experiments.
- **Owning the agent runtime:** also implementing model/provider calls, tool scheduling, streaming, cancellation/retry, context/compaction, authentication, and session lifecycle.

The first does not require rebuilding the second. OMP exposes real SDK and RPC paths for this separation.

## 2. Three options and their tradeoffs

This is a relative maintenance/control assessment, not a measured time or cost estimate.

| Criterion | A — Extension inside OMP | B — Our CLI + OMP engine | C — Our CLI + fully custom runtime |
|---|---|---|---|
| Initial work | Shortest integration with the existing TUI/command/tool surface | CLI/controller/backend connection required; engine exists | Entire engine/provider/tool/session foundation required |
| User experience | Existing OMP TUI, slash commands, renderers | Simple domain-specific commands; rebuilding a TUI is optional | Entire CLI/UI lifecycle is ours |
| Domain ownership | Coupled to OMP session/extension lifecycle | We own cases, policy, actors, evidence, validators | Both domain and infrastructure are ours |
| Experiment isolation | Ambient skill/MCP/extension/config requires explicit closure | Explicit SDK sessions can pin model/tool/knowledge profiles | Potential full control, with full correctness/reproduction burden |
| Tool permissions | Hooks and discovery need care | Restricted profile plus host-owned execution boundary | We implement/audit the dispatcher and capability model |
| Scope/actors/evidence | An extension is not an OS/network or actor broker | Our broker/checker boundaries apply independently of CLI | The same broker/checker is still needed |
| Provider compatibility | Benefits from OMP updates | Benefits from a pinned version; upgrades require compatibility checks | We track every provider's streaming/tool/schema/auth changes |
| Durable session/context | Existing support; separate from domain state | Existing session plus canonical case/evidence storage | We implement journal, compaction, recovery, cancellation |
| Cost control | Usage events alone are not a hard cap | Add host admission/ledger; verify helper paths | Admission can be native, but provider accounting remains hard |
| Backend coupling | Highest dependence on OMP behavior | One concrete adapter; generic plugins unnecessary initially | Less external engine dependence, highest internal maintenance |
| Scientific contribution | Methods/skills can be measured, with environment effects controlled | Domain controls and knowledge conditions are explicit | Writing an engine alone does not establish discovery benefit |
| Distribution | Extension deployed into OMP installation/config | Our command plus pinned engine/runtime dependency | Our package with all dependency/security responsibilities |

## 3. Is option B supported by actual source?

### 3.1. Embedded SDK exists

**Verified in source:** the OMP package root exports `createAgentSession`, `SessionManager`, `ModelRegistry`, `discoverAuthStorage`, and event/session APIs. The inspected SDK requires **Bun >=1.3.14**. References: `docs/sdk.md:3-35`; `packages/coding-agent/package.json`.

**Implication:** our Bun/TypeScript CLI can use the engine without opening the OMP TUI. A source fork should not be the default assumption.

### 3.2. Restricted tool sets are available

**Verified in source:** `restrictToolNames:true`, `toolNames`, and `allowRestrictedCustomTools:true` can select explicit host-provided custom tools while limiting ambient MCP/extension/discovery paths. References: `sdk.ts:802-808,2533-2542,2598-2602,3546-3559,4235-4247`.

**Caution:** `toolNames` alone is not a secure allowlist. Do not assume an extension-registered tool becomes active in a restricted session. Register our tools as SDK-owned customTools and enforce domain policy inside their execution boundary.

### 3.3. Python CLI is possible; transport is not a security policy

**Verified in source:** the first-party repository includes a typed Python `omp-rpc` client, `set_custom_tools`, and host-tool dispatch. References: `sdk/python/omp-rpc/src/omp_rpc/client.py:1023-1045,1524-1637`; `modes/rpc/rpc-mode.ts:2181-2185`.

**Tradeoff:** Python fits existing SQLite/data/experiment code. RPC adds process lifecycle, framing/chunking, correlation, cancellation, and settled-state contracts. The first-party client implements these; do not reproduce them manually.

**Decision:** a direct **Bun/TypeScript SDK host** is clearer for the initial control surface because restricted-session choices are explicit in host code. Python is not mandatory; existing Python knowledge/data utilities may remain separate read-only tools/services. A Python CLI would need a narrow compatibility experiment rather than assuming stock RPC flags establish the same restricted profile. This is a control-surface simplicity choice, not a measured language-speed claim.

### 3.4. Normal model-loop admission exists, but does not cap every expense

**Verified in source:** `session.agent.addBeforeModelCall` preserves a host callback and adds a pre-model gate; `agent-loop.ts:1380-1424` awaits it and stops dispatch on a stop decision. `AgentSession.agent` is accessible at `agent-session.ts:842-845`.

**Risk:** an extension's `before_provider_request` error/timeout default is not the same fail-closed boundary (`extensions/runner.ts:1609-1695,2171-2204`). This review also did not prove that the normal loop gate covers all compaction/cache/advisor/embedding/provider-retry paths.

**Implication:** define our own per-attempt admission/budget contract. Merely collecting OMP events or throwing in a hook does not establish a hard dollar cap.

## 4. Ownership boundary

### Leave with OMP

- Supported model/provider protocols and normal tool-calling loop.
- Streaming, basic session journal, compaction, cancellation lifecycle.
- Skill loading and explicit custom-tool/extension/RPC APIs.
- Optional general TUI for debugging/operator use.

### Own in the harness

- Versioned program scope: allowed host/port/path/method/operation classes.
- Shared policy and global/per-host traffic admission for all target egress.
- Owned-account registry, fresh user/role/tenant/owner observations, session generation.
- Case/workflow state, task lease/revision, deterministic proposal-compilation kernel.
- Real execution/HTTP receipts, immutable raw evidence, portable evidence bundle.
- Separate validator capability, meaningful assertions/negative controls, checker-admitted reports.
- Endpoint×actor×tenant×risk×state coverage and honest incomplete results.
- Run-wide cost reservation/reconciliation and resume invalidation.
- Project-local file confinement, safe RAG, versioned skills.
- Baseline/RAG/Skill+RAG experiment conditions and reporting.

Keep the domain core independent of terminal UI. A future TUI/backend must not alter evidence/actor/policy contracts. A generic multi-backend framework is unnecessary initially: start with OMP and expose only the used run/events/cancel/tool-dispatch interface.

## 5. Proposed target architecture

This is a **proposed architecture, not an implemented product diagram**.

```mermaid
flowchart TD
    CLI["Our CLI: run / resume / validate / report"] --> CTRL["Run controller and deterministic case kernel"]
    CTRL --> ENGINE["Pinned OMP SDK backend"]
    ENGINE --> TOOLS["Role-based host-owned tools"]
    ENGINE --> BUDGET["LLM attempt admission and usage ledger"]
    BUDGET --> LLM["Selected model provider"]
    TOOLS --> POLICY["Scope / RPS / actor broker"]
    POLICY --> TARGET["Permitted target or local fixture"]
    POLICY --> EVID["Raw exchange and execution receipt store"]
    TOOLS --> RAG["Read-only safe RAG and versioned skill catalog"]
    EVID --> CHECK["Independent checker and negative controls"]
    CHECK --> ACCEPT["Canonical finding admission and report"]
    CTRL --> CASES["Lease / revision / coverage / resume state"]
```

**Separate trust boundaries:** LLM traffic and target-testing traffic have different policies. Actor/broker/evidence files must not be exposed as a shared workspace mutable by an agent shell. Optional shells/scanners require OS/network enforcement outside their container; a URL-searching command regex is insufficient.

## 6. First five implementation tasks and dependencies

These are **planned tasks**, and their acceptance criteria were **not executed at this decision point**. This section does not claim an existing CLI or completed security harness.

| Task | Changes/components | Measurable acceptance |
|---|---|---|
| **1 — Controlled SDK host and RunConfig** | Project-local agent/session/artifact directories, explicit model/knowledge/tool profile, simple CLI/run identity | Active registry contains only allowed tools; no ambient skill/MCP/config leakage; profiles differ only in knowledge access; typed partial/failed process outcomes |
| **2 — Mandatory execution/resource limits** | Target policy/RPS broker, file confinement, model-attempt ledger; separate OS sandbox for any generic shell | Zero successful forbidden target/project-external actions through enabled paths; parallel calls share rate/cost rules; policy loss causes no direct fallback |
| **3 — Actor-bound cases/workflows** | Registry, observed role/tenant/owner, credential generation, lease/revision/state kernel | A→A, B→B, B→A and required anonymous controls stay distinct; stale/wrong actors fail; invalid revisions cannot alter state |
| **4 — Durable evidence and safe resume** | HTTP/execution receipts, immutable manifest/hash, recipe/setup/state prerequisites, uncertain-side-effect reconciliation | Portable evidence survives sandbox loss; interrupted state is consistent; no blind replay after lost acknowledgement; fresh auth/state required |
| **5 — Checker, admission, measurement** | Separate validator, versioned assertions/controls, accepted-evidence-only reports, typed coverage/experiments | Text/HTTP200/file presence/script PASS alone never establishes acceptance; vulnerable/fixed outcomes differ; incomplete proof/case gaps explicit; token/request/cost certainty reconciles |

**Dependency rationale:** task1 establishes the host boundary. Real target/model pilots must wait for task2. Task3 identifies the actor; task4 binds that execution to retained proof. Without those records, task5 would merely add another `validated=true` flag. Broker/ledger components can be developed in parallel under one contract; a stub gate must not be presented as complete before its data producers exist.

## 7. Why not write the entire runtime now?

**Risk:** provider authentication/streaming/schema differences, retries/cancellation, interrupted tools, context/compaction, persistence, helper accounting, and dependency upkeep can displace the research contribution.

**Scientific distinction:** owning a runtime does not establish improved verified vulnerability discovery. The intended contributions concern method selection, correct actors, real evidence, false-positive rejection, and generalization; those layers can be explicitly owned above an existing engine.

**When to revisit option C:** if a narrow integration acceptance experiment shows that:

- An unavoidable tool/helper/write path cannot be disabled through supported SDK surfaces.
- Critical policy/receipt/usage events cannot be captured reliably and fully, even through an external broker.
- Deterministic model/tool/knowledge profiles or required resume/cancellation contracts cannot be maintained.
- Fixing those failures requires a large continuing private-API-dependent fork.

First consider the public lower-level `pi-agent-core`/`pi-ai` or a small upstream change. Do not automatically rebuild the entire provider/session ecosystem.

## 8. When an extension is appropriate

- Short operator-assisted tools/report viewing inside the OMP TUI.
- Domain policy and canonical evidence already enforced by a separate trusted broker/host.
- Other capabilities and knowledge sources can be explicitly pinned.

An extension may then be a second UI. The scientific experiment and evidence-admission authority should not depend exclusively on TUI/extension state.

## 9. Honest decision status

- **Research outcome:** optionB recommended; implementation/final security-harness approval did not exist at this historical point.
- **Source evidence:** SDK/RPC/host tools/restriction/admission/session APIs inspected in source.
- **Unverified:** exact SDK-host configuration, provider/helper accounting, and OS egress/write confinement had not been tested end to end.
- **Preserved boundary:** new review/decision documents use neutral project language; historical metadata in earlier reports was not rewritten.
- **Then-current focus:** bulk ingestion deferred; `research/deferred-ingestion/` was an inactive preparation archive, without production migration/ingestion.
- **Operational exception:** a deferred subtask's project-external temporary-file violation and problematic cleanup are recorded in `.state/operation-incident.json`. New harness sources/reports are local. This does not claim retrospective full confinement compliance or complete rollback.
