# OMP — source review of harness integration surfaces

## Conclusion

**Recommendation [INFERENCE]: use the OMP engine under our thin CLI/security-research control layer; do not treat its general-purpose TUI as a security harness.** This is an engineering choice based on existing APIs and required domain boundaries, not a performance benchmark.

- Source: `research/harnesses/oh-my-pi`.
- Commit: `0b5c27ab24719c86a5986b95ee55f4e75bc1aaa0`.
- Package metadata version: `18.12.6`.
- Work type: local source/document review. This snapshot was not installed/imported/built/tested; no target/model calls were made.
- The first OMP research agent failed with a provider-capacity error and produced no result. The main session completed this review by reading sources directly; the failed task was not counted as evidence.

## Evidence classes

- **K — Behavior verified in source:** control/API visible at the stated source boundary.
- **T — Design/operational gap:** an additional component required for the intended black-box contract, not a confirmed target vulnerability.
- **A — Open, unverified question:** requires runtime, dependency, or experiment evidence.

## 1. What does OMP provide?

OMP is general agent infrastructure for model/provider access, tool loops, event streams, session/history, context/compaction, skill/extension loading, and multiple interaction surfaces. These are not the domain model for IDOR/BOLA/BFLA or multi-account business logic.

**K:** the same engine supports TUI, print/headless, embedded SDK, RPC, and ACP. Despite the README's Node/TypeScript wording, the inspected SDK/package engine requires **Bun >=1.3.14**; do not assume a Node-only integration. References: `README.md:498-554`; `docs/sdk.md:3-17`; `packages/coding-agent/package.json` (`main/exports/engines`).

**K:** the package root exports `createAgentSession`, `SessionManager`, `ModelRegistry`, `discoverAuthStorage`, and lower-level APIs. The narrow `/sdk` subpath does not export all of them; for example, the three storage/model classes require package-root imports. References: `docs/sdk.md:19-35`, `packages/coding-agent/src/sdk.ts`.

**T:** provider/conversation/session identities do not establish the target application's user/role/tenant. Our layer must implement target actors, object ownership, and negative controls.

## 2. Exact source matrix

Paths below are relative to the OMP snapshot root.

| ID | Class | Mechanism/source | Black-box implication |
|---|---|---|---|
| O01 | K | `docs/sdk.md:62-78`; `sdk.ts:758-776` | Omit-to-discover defaults may load global/project skills, rules, context, extensions, and MCPs. Reproducible experiments need explicit inputs. |
| O02 | K | `CreateAgentSessionOptions`, `sdk.ts:648-684,758-808,838-839` | Prompt, explicit skills/rules/context, customTools, MCP/LSP, and custom AgentRegistry are controllable. |
| O03 | K | `sdk.ts:802-808,3546-3559,4235-4247` | `toolNames` alone is not an allowlist. Use `restrictToolNames:true` and additionally `allowRestrictedCustomTools:true` for SDK custom tools. |
| O04 | K | `sdk.ts:2533-2542,2598-2602,2779-2790` | Restricted sessions disable Eval preludes, ambient MCP, and new ambient extension discovery; prepared hooks can be attached separately. |
| O05 | K | `sdk.ts:3546-3575` | SDK custom tools become real registry entries, suitable for role-specific host-owned tools. |
| O06 | K | `extensibility/extensions/runner.ts:1945-1992` | `tool_call` handler errors/timeouts block execution: actual pre-execution enforcement, not just prompting. |
| O07 | K | `runner.ts:1609-1695,2171-2204` | `before_provider_request` is not equally fail-closed: without an explicit fallback, error/timeout returns undefined and retains the payload. Throwing there is not reliable financial admission. |
| O08 | K | `docs/hooks.md:157-167`; `sdk.ts:2533-2542` | Direct browser/computer bridge calls in unrestricted Eval do not create separate AgentTool events. Hooks do not necessarily observe every nested network action; restricted profiles can disable the prelude path. |
| O09 | K | `agent/src/agent.ts:1180-1199,1920-1930`; `agent-loop.ts:1380-1424` | Awaited `addBeforeModelCall` can stop normal-loop dispatch. Install the initial gate before the run; first installation mid-flight applies to a subsequent run. |
| O10 | K | `session/agent-session.ts:842-845`; `agent/src/types.ts:401-409` | Session exposes its Agent and host pre-model admission. This does not prove automatic accounting for every helper/provider-internal retry. |
| O11 | K | `session/session-manager.ts:3412-3423,3465-3489,3558-3588` | Messages, off-transcript usage, and compaction have separate journal entries, providing a concrete persistence foundation. |
| O12 | K | `extensibility/skills.ts:289-340,370-406,595-600` | Skill loading can be disabled and source/include/ignore policies applied; ordering is deterministic. Loading policy does not establish methodological correctness. |
| O13 | K | `sdk.ts:674-675,890-918`; `docs/sdk.md:280-301` | Deadline, model fallback preferences, auto-title, and disposal APIs exist. Pin defaults explicitly for deterministic experiments. |
| O14 | K | `modes/rpc/rpc-mode.ts:2181-2185`; `host-tools.ts:177-186` | An RPC owner advertises tools and executes them in an external process through tool-call/result channels; target policy must still bind those processes. |
| O15 | K | `sdk/python/omp-rpc/src/omp_rpc/client.py:1023-1045,1524-1637` | Python host registration, parameter decoding, unknown-tool rejection, and result/error delivery permit a Python HTTP/RAG/validator broker. |
| O16 | K | `docs/rpc.md:36-79`; Python RPC README `:136-175` | v2 negotiation/chunk reassembly and prompt-result/yield/settled are distinct; a yielded prompt does not mean all background work finished. |
| O17 | K | `main.ts:1702-1705`; `sdk.ts:4235-4247` | Stock CLI forwards `--tools` to toolNames; this is not equivalent to SDK restricted-session policy. |
| O18 | K | `sdk.ts:4462-4478`; `session-manager.ts:3465-3489` | Provider concurrency wrappers and purpose-labelled usage exist. Concurrency, token usage, and hard USD reservation are different contracts. |

Links: [SDK options][sdk], [restricted selection][tools], [tool gate][tool-gate], [provider event][provider-hook], [core model gate][model-gate], [Python host tools][python-tools].

## 3. Extension, SDK, and RPC are different trust surfaces

### Extension

- **K:** `pi.registerTool` and `pi.on` extend an existing session and receive pre/post tool events (`docs/extensions.md:21-44,114-133`).
- **T:** integrating with a general user environment requires extra isolation against unrelated extensions, MCPs, skills, context files, and devices.
- **T:** a shell-command regex does not constrain subprocess/raw-socket/persistent-service/other host-bridge traffic.
- **Recommendation:** useful for TUI/debugging, but the authoritative research/evidence store should not be only an extension transcript.

### Our SDK host

- **K:** the host selects explicit model/settings/sessionManager/AgentRegistry, restricted tool sets, and implementations.
- **Recommendation:** the most direct initial backend control surface. Domain policy/actor/evidence requirements belong inside each execute callback, not in an assumption that some handler will run.
- **T:** same-process host-owned tools may still have broad network/filesystem privileges. A separate broker/OS boundary is necessary; an SDK is not itself a sandbox.

### Our RPC host

- **K:** an owner process can use Python/Rust/Go; a typed Python client and host-tool/URI protocol exist.
- **Recommendation:** a real alternative for Python-heavy controls. Preserve framing, cancellation, event correlation, process exit, and settled-state semantics rather than manually reproducing the protocol.
- **T:** stock `omp --mode rpc --tools ...` does not enable every SDK restriction automatically. Hard profiles need a controlled SDK host or another source-verified startup/integration path.
- **A:** the combined runtime behavior of fully restricted custom tools and host-tool refresh/revival was not executed in this source-only review.

## 4. Critical budget distinction

**K:** tool-call errors/timeouts fail closed. **K:** before-provider payload errors behave differently. **K:** the agent-loop pre-model callback is a separate awaited API that can stop a call.

**T:** do not merge these into 'a hook guarantees the budget'. Normal-loop accounting is a starting point; compaction, memory/embeddings, cache warming, helpers, advisors, and provider retries require separate coverage. Do not claim exact dollar deviations without provider invoices.

**Expected addition:** a host-run reservation/settlement ledger, purpose/certainty per physical paid attempt, atomic admission before dispatch, and unknown-cost handling that never invents zero. Existing OMP usage events are ledger inputs, not the entire spending cap.

**Measurable acceptance:** if remaining budget cannot cover two parallel reservations, dispatch only admissible calls. Track main/summary/helper/retry paths separately. A payload-event failure must not silently disable policy. These checks were not presented as implemented/tested at this historical review point.

## 5. Memory, RAG, and skill integration

- **K:** file-backed SessionManager supports history/resume/fork; compaction adds entries. This does not imply lossless active context or byte-exact retention of every HTTP exchange.
- **T:** keep authoritative raw evidence separate from sessions. Sessions should reference candidates, validation runs, and artifacts.
- **K:** pass explicit `skills`, `rules`, `contextFiles`, and template lists. Disable skills for baseline, grant only retrieval in RAG, and pin the skill catalog for Skill+RAG.
- **T:** the existing database had source-level `v_rag_safe_sources`; do not assume an implemented document-level safe-retrieval view. A deferred migration draft is not the active schema.
- **Recommendation:** host-owned read-only RAG with mandatory SQL document/holdout/provenance filters. Raw sources/memory cannot become policy/system authority; reviewed/versioned skills cannot change outbound permissions or actor correctness.

## 6. Responsibilities retained by our layer

These are **T — design/operational implementation tasks**, not vulnerabilities in OMP for being a general coding agent:

1. Program policy, global/per-host traffic admission, and OS/network boundaries preventing non-tool egress.
2. Test actors, credential generation, role/tenant observations, object ownership.
3. Deterministic compiler and lease/revision separating model proposals from committed state.
4. Host-recorded requests/responses, execution receipts, append-only/sealed evidence.
5. Separate validator capability, semantic assertions, negative controls, checker-only admission.
6. Endpoint/method × actor/tenant/owner × risk × workflow-state coverage; distinct completed/partial/blocked/failed outcomes.
7. Run-level cost admission and resumed auth/target-state invalidation.
8. Project confinement for every enabled write path; a generic shell instruction is insufficient.

## 7. Review limitations

- SDK/protocol and selected loop/extension/session/skill code were inspected; not every provider, Rust module, or dependency was audited.
- Unsafe/FFI correctness, actual OS isolation, provider invoices, packet capture, and installed-binary behavior were not measured.
- RPC subprocess separation is not target-account or filesystem/network confinement.
- Host configuration and final execution boundaries determine authority, not model text or role names.
- MIT metadata is a useful reuse starting point; preserve notices/licenses of distributed third-party components separately.

[sdk]: https://github.com/can1357/oh-my-pi/blob/0b5c27ab24719c86a5986b95ee55f4e75bc1aaa0/packages/coding-agent/src/sdk.ts#L648-L808
[tools]: https://github.com/can1357/oh-my-pi/blob/0b5c27ab24719c86a5986b95ee55f4e75bc1aaa0/packages/coding-agent/src/sdk.ts#L3546-L3575
[tool-gate]: https://github.com/can1357/oh-my-pi/blob/0b5c27ab24719c86a5986b95ee55f4e75bc1aaa0/packages/coding-agent/src/extensibility/extensions/runner.ts#L1945-L1992
[provider-hook]: https://github.com/can1357/oh-my-pi/blob/0b5c27ab24719c86a5986b95ee55f4e75bc1aaa0/packages/coding-agent/src/extensibility/extensions/runner.ts#L2171-L2204
[model-gate]: https://github.com/can1357/oh-my-pi/blob/0b5c27ab24719c86a5986b95ee55f4e75bc1aaa0/packages/agent/src/agent-loop.ts#L1380-L1424
[python-tools]: https://github.com/can1357/oh-my-pi/blob/0b5c27ab24719c86a5986b95ee55f4e75bc1aaa0/sdk/python/omp-rpc/src/omp_rpc/client.py#L1023-L1045
