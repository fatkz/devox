# Controlled security research harness

A project-local Bun/TypeScript harness with pinned OMP SDK **18.12.6**. The native interactive workbench is being integrated; it is not yet an accepted replacement for normal OMP or a completed Stage-2 experiment. This implementation leaves the installed OMP settings, credentials and registrations untouched. Project state, private authentication and evidence remain separate from writable workspaces. The approved Linux VM supplies contained execution; its explicitly provisioned OS browser dependency is recorded below. The GPU plan remains suspended.

The historical combined **offline** verification passed **769 tests, 0 failures, 6,451 assertions** across 68 of 71 then-available test files; the three genuine HTTP files (`boundaries`, `denial-evidence`, `integrity`) were explicitly excluded. This is not current interactive-system acceptance or instrumented coverage. [Historical verification](../.state/harness/verification/continuation-fixes-offline.json), [status and evidence](IMPLEMENTATION_STATUS.md), [delivery boundaries](DELIVERY.md). The **743 / 0 / 6,390** result is the [pre-fix historical checkpoint](../.state/harness/verification/recovered-source-full-final.json); the earlier **665 / 0 / 5,624** result is also [historical](../.state/harness/verification/verification_f68cf505a36745e59454aeec5a2d565d/result.json). Scripted SDK fixtures do not measure live LLM discovery performance.

## Getting started

From the project root:

```sh
bun harness/src/cli.ts --help
bun harness/src/cli.ts doctor
bun harness/src/cli.ts inspect --config harness/examples/hackerone-rag.json
bun harness/src/cli.ts verify --mode offline
```

The example configuration does not provide a target, accounts, or a model server. `inspect` makes no network/model calls. Before a real run, the operator configures the target scope, owned-account identities, and model endpoint/budget. Secret values belong in the relevant `HARNESS_ACTOR_*` / `HARNESS_MODEL_*` environment variables, not configuration files or command-line arguments.

### Native workbench — development state

Contained services use the actual native session ID as their broker owner; their mirrored `AsyncJobManager` rows retain the native agent ID used by `wait` and owner-scoped job cancellation. These are distinct identities. Workspace root/generation/session checks and exact service-generation guards still constrain `proc://` access; services cannot persist or detach.

Contained service regressions use real POSIX advisory file locks through `/usr/bin/flock`, not a native lock primitive that fails under the admitted worker policy. They verify contention before stdin/cancellation and successful reacquisition only after actual exit or owner reaping. Native startup results and caller-scoped readiness events are both required; unsuccessful launches expose their actual bounded logs instead of parking on a future READY event. Socket isolation is unchanged.

Cancellation keeps confirmed OS-owner reaping: the stable workspace facade replaces only an explicitly cancelled capability, under the same live native journal and private grant, before that operation settles. Commands are never replayed. Owned `proc://` cancellation requires a non-error native acknowledgement; original IPC errors remain errors. Forced, signalled or nonzero SSH worker-owner finalization rejects cleanup even when the operation already became cancelled, retaining any genuine partial result as error evidence and preventing replacement. [Actual Mac→VM recovery](../.state/harness/verification/stage2-native-final-owner-recovery.json) and the real contained lifecycle regressions cover both outcomes; neither changes account, authentication, history or memory authority.

Read-only VM usage RPCs (`usage`, `stateOf`, `readRun`) reject their own expired caller without revoking unrelated acknowledged spending. Bounded late-read expectations retain payload and research-identity validation; corrupt, duplicate or unknown replies remain terminal. Mutating acknowledgements keep the strict 15-second terminal deadline and are never replayed. Unavailable status is displayed as unknown, not zero. [Protocol review](../.state/harness/verification/SolS9PreflightDispatch-final-read-review.json) and [real Linux regressions](../.state/harness/verification/stage2-native-deadline-regression-final.json) are separate from real-provider acceptance.

The process-owning CLI finalizes native resources on both successful and failed termination. An unconfirmed worker-owner teardown still exits **1**, never successful cleanup; [actual zero-provider transport-fault smoke](../.state/harness/verification/stage2-native-failed-owner-cli-exit.json). The reusable interactive host does not force process exit.

Context/attachment integration uses only explicitly declared workspace sources and exact app-private approved skill roots. A separate read-only contained worker supplies `workspace://<source-id>/<relative-path>` bytes; a Mac terminal-local filename is not silently treated as a VM attachment. Native skill invocation reads immutable admitted snapshots, while selected resource reads remain caller-scoped. Memory and managed skills are partitioned by workspace identity and a private epoch; clearing first retires all sessions/children using the epoch, then removes native memory and starts a fresh history/harvest namespace.

`/skills` opens the native operator selector; `/skills list`, `all`, `none`, `enable <name>` and `disable <name>` address only already-admitted sources. Choices are project-bound and pin original/delivered bytes; observed changes or missing sources cannot silently reactivate. Applying a choice retires incompatible child/helper authority and pending context approvals, refreshes the real native skill command catalogue, and persists the subset through reopen. It does not erase bytes already present in history. [Actual selector](../.state/harness/verification/interactive-native-skill-selection.json), [native selected/deselected command admission](../.state/harness/verification/interactive-native-skill-command-admission.json).

`/plan`, `/plan-review`, `/goal` and `/guided-goal` retain the actual native workflows. Plan mode restricts model exploration to read-only workspace/LSP access and the root's caller-scoped `local://` plan artifacts; planning children receive read-only mounts. Private plan read/write/hashline edit and `xd://propose` use the actual native snapshot store and review preparation, not a model-supplied acceptance flag. [Actual operator-authored plan bridge](../.state/harness/verification/interactive-native-plan-private-artifact-postfix.json) proves the transport, not model-generated planning or provider acceptance.

The attachment client and workspace worker must be deployed together at protocol **4**. Images and restored native request images require the actual selected model's image capability and exact-byte operator approval, including direct V2 compaction before an ordinary chat turn. Native URL publication remains hard-denied by live host admission. Video requires `/usr/bin/ffprobe` and `/usr/bin/ffmpeg` inside the admitted Linux image; missing binaries are setup errors, never a host executable or installation fallback. Six-frame contact sheets and native frame/time selectors upload only the approved PNG, not the raw video. Source videos are bounded to 128 MiB, previews to 4 MiB, decoded frames to 24 million pixels and each contained media operation to a 45-second internal deadline. Known-secret masking does not claim detection of arbitrary visual or encoded secrets; image previews still need explicit human approval. These are implementation contracts, not Gate-S or real-model acceptance claims.

```sh
./harness/devox workbench-doctor --config harness/configs/interactive-macos.json
./harness/devox chat-auth-status
./harness/devox chat-login
./harness/devox chat --config harness/configs/interactive-macos.json
./harness/devox chat --config harness/configs/interactive-macos.json --continue true
```

`chat` and authentication mutations require a real terminal; `workbench-doctor` and `chat-auth-status` are headless-safe. `chat-login` performs app-private Codex OAuth only: no target, tools, VM password or model inference. Complete the provider's browser login; never put provider tokens or the VM password in JSON, argv or a transcript. `chat` is also the no-argument default. `/harness` displays the current execution backend and shared usage; `!command` uses the admitted worker, not a local host shell.

The current development configs are `harness/configs/interactive-macos.json` (Mac TUI with the explicitly bound Linux SSH workspace) and `interactive-linux.json` (VM TUI with local Linux workers). Enroll the VM's verified public host key in the configured app-private `known_hosts`; native SSH prompts for its password. No active OMP authentication is copied. A Mac logical workspace path maps to the configured physical VM directory; this does not automatically synchronize another local project.

Fresh-profile defaults remain bounded; this operator's existing Codex campaign now has an explicitly approved cumulative **400 attempts / 12,000,000 tokens**, with the same **32,768 output reservation**. [Actual two-terminal authorization](../.state/harness/verification/stage2-model-grant-400-authorization.json) preserves both existing stores, every previous attempt and all unknown reservations; the earlier 250-call approval remains historical. The ordinary Mac launcher and the Linux companion authority configuration must both match the approved grant. `chat-grant-status` is read-only; `chat-grant-approve` requires exact old/new digests and a real-terminal confirmation. A new session never resets spending. Output limits are advisory, and subscription pricing remains unknown; native `S` and task `$` displays are catalogue-equivalent estimates, not measured bills.

The separately approved native output reservation is now **32,768 tokens**. The [actual same-ledger review](../.state/harness/verification/stage2-vm-output-reservation-after.json) preserves every original attempt byte and all 40 unreconciled reservations after the two observed output overruns; neither failed chat turn becomes a success. If `chat-grant-status` exposes an eligible `outputReview`, `chat-grant-approve --output-review <exact-snapshot-digest>` additionally requires `APPROVE <new-grant-digest> REVIEW <snapshot-digest>`. In-flight attempts, open research grants, input overruns, missing terminal usage or an insufficient new grant fail closed. This is not hot reload: retire and reopen both the UI and its VM authority with the approved configuration.

Actual native terminals execute user shell commands on both macOS→VM and Linux/SSH. [Native surface evidence](../.state/harness/verification/interactive-native-surface-evidence.json) also binds persistent Python output, a genuine `/new` namespace reset and [the project-owned resume command](../.state/harness/verification/interactive-native-owned-resume.json). Private OAuth is now separately enrolled on both machines. [Real Mac chat and VM tool execution](../.state/harness/verification/stage2-native-real-vm-tool.json), [Linux provider chat](../.state/harness/verification/stage2-linux-native-real-chat.json), and [real native history reopen, another provider reply and unforced `/quit` exit 0](../.state/harness/verification/stage2-native-real-resume-and-exit.json) are exercised. The process-owning CLI invokes the native finalizer only after strict host cleanup succeeds; the reusable host does not exit its caller. These receipts do not by themselves pass the remaining feature/research gates or constitute Stage-2 trials.

Use `./harness/devox` for the workbench: it selects the pinned Bun and sanitizes inherited preloads, working-directory configuration and ambient OMP/auth authority before Bun starts. `--bun /absolute/path/to/bun` selects an explicit installation and never falls back to `PATH`. `workbench-doctor` is read-only by default: no spending-account reopen, VM connection, provider login/refresh, target or inference. Exit 3 with `setup-unverified` is not a passed gate. `--probe-worker true` explicitly exercises contained VM components; `--verify-data true` checks the complete current data closure. Neither substitutes for actual provider acceptance.

Actual [Mac-to-VM semantic/media smoke](../.state/harness/verification/interactive-ssh-lsp-media-32704a7e639c.json) resolves TypeScript definitions/references, observes diagnostic 2322, approves a two-file rename, reloads and observes the real diagnostic again. It also generates a six-frame video contact sheet and verifies frame/time selection through the contained Linux source worker; all resources and the owned fixture close afterwards. [Media provisioning](../.state/harness/verification/interactive-vm-media-provisioning.json) records the explicit FFmpeg prerequisite and shared-library update. These are zero-provider engineering checks, not Stage-2 trials.

Native baseline, RAG, Skill+RAG and cancellation/resume use fresh restricted SDK sessions with one existing spending authority, actual owned HTTP/checker paths and portable usage exports. Origin/program-bound actor secrets are leased from an explicit owner-private `research-secrets.json`, not inherited from the launcher; `research-programs.json` registers the real targets and recipes. `/scope setup` reports exact private locations, `/scope propose <objective>` selects a registered program/profile, and approval/start/report remain operator-only. The owned-provider fixtures and [component receipts](../.state/harness/verification/interactive-native-components-current.json) are not real Codex discovery trials.

`/scope compare <registered-program-id> <repetitions> <objective>` reviews one controlled Baseline/RAG/Skill+RAG schedule in the private operator panel. `/scope compare-status [experiment-id]` verifies its current report; `/scope compare-cancel [experiment-id]` stops the owned operation. Every trial receives a fresh restricted native session and matching one-use approval under the same existing grant. The accepted P6 protocol was frozen after Gate S and executed two nine-trial comparisons; [results and limitations](../docs/development/STAGE2_RESULTS_REPORT.md).

### Coverage-led blackbox engagements

New research programs can declare a versioned `engagement` with operator-selected attack packs. The host—not untrusted model text—turns each functional target observation into bounded coverage units, routes relevant licensed/HackerOne evidence, and seals that route before a candidate is accepted. Non-Baseline candidates are rejected unless their exact observed unit completed the mandatory evidence route. Missing matches remain explicit; references never authorize traffic or prove findings.

```sh
./harness/devox attack-packs
./harness/devox inspect --config harness/examples/hackerone-rag.json
./harness/devox engagement-report --run <run-id>
```

Native operator controls:

```text
/engagement list
/engagement status [run-id]
/engagement summary [engagement-id]
/coverage [run-id]
/findings [run-id]
/report [run-id]
```

The engagement state machine is sealed with the run: authorization → reconnaissance → evidence routing → testing → validation → coverage → reporting. Confirmed findings require the existing independent checker. `unsupported`, `blocked`, `inconclusive`, and an absent candidate are unresolved coverage—not negatives. Cross-run summaries include only sealed chat-owned runs and deduplicate findings by a deterministic fingerprint.

The registry includes read-only and higher-impact packs for BOLA/BFLA/BOPLA, authentication/session/MFA, business logic/races, GraphQL/WebSocket, XSS/CSRF, SSRF, injection, upload, traversal, OAuth/SSO, cache/desync and rate/enumeration. Packs run only when the host has every required capability. Mutation, concurrency, OOB, WebSocket and upload packs therefore remain visibly blocked until a separate operator-approved broker adapter exists; prompt text cannot enable them.

Caller deadlines remain bounded even if an admitted transport producer acknowledges cancellation late; its unknown reservation stays held and its cleanup remains tracked. [Actual standalone late-producer smoke](../.state/harness/verification/interactive-native-deadline-postfix-smoke.json) and [real elapsed start-callback expiry](../.state/harness/verification/interactive-native-start-deadline-postfix-smoke.json) preserve both guarantees without dispatching a target after expiry.

The earlier [Linux component check](../.state/harness/verification/interactive-linux-contained-slices.log) passed **51 tests / 0 failures / 383 assertions** across worker isolation, native workspace tools, contained browser and MCP adapters. Its owned HTTP/stdio fixtures are not Stage-2 trials or whole-system Gate S. Browser execution uses the dedicated packaged ELF `/usr/lib/chromium/chromium-headless-shell`, version **154.0.8037.92-1** on the approved VM, not Chrome's host-socket profile service. Namespace/seccomp policy still denies socket creation and connect/bind/listen/accept; only connected Unix STREAM/SEQPACKET pairs serve child IPC. [Preserved startup failures and diagnosis](../.state/harness/verification/interactive-browser-bootstrap-diagnosis.json).

The [engagement-v2 release receipt](../.state/harness/verification/engagement-v2-release.json) records **1,086 Mac tests with 109 Linux-only skips** and **1,195 Linux tests**, zero failures, across 103 files; TypeScript passes on both. The integration runner uses a 30-second per-test watchdog; actual application deadlines, quota/seal/holdout checks and late-write assertions are unchanged. Earlier failures remain preserved. The actual native engagement smoke is separate from historical Stage-2 metrics.

The [current system acceptance record](../.state/harness/verification/interactive-system-acceptance-current.json) passes Gate S for the declared operator-owned scope. Actual S9 reached target, current H1/knowledge inputs, an independent confirmed checker result and same-journal sealed reopen. The [final release binding](../.state/harness/verification/interactive-native-release-sol32-final.json) covers the tested Mac/VM source/runtime/data pins. Report Gate R passes only for the bounded descriptive claims in [the Stage-2 report](../docs/development/STAGE2_RESULTS_REPORT.md); partial observations are not negatives and treatment efficacy is not established.

From `harness/`, `bun run check` verifies the native public TypeScript entrypoints with the pinned Bun 1.4.2 definitions, and `bun test --timeout 30000 ./test` runs the full integration suite. The runner watchdog accommodates real SQLite/SDK/contained-process startup; it does not change application time budgets. Genuine Linux worker tests never fall back to a Mac host executor. Runtime integrity, engineering tests, real provider acceptance and scientific evidence are separate checks.

The 400-report wave is closed: **902 total batches / 7,216 report-search pairs / zero uncommitted H1 intents**, with all eleven producer gates passing. The private bundle admits **6,713 reports / 19 methods** and is selected only by fresh approvals/plans; old runs preserve old pins. S9 verified one available reviewed-card read. The 18 P6 trials selected the same corpus/method treatment but consumed zero verified H1 report or method reads, so their one resolved observation cannot be attributed to private references. [Data and evaluation handoff](../docs/development/DATA_EXPANSION_HANDOFF.md). Cross-session guards still forbid new source work; paused GHSA reservations remain untouched.

The native controlled-research H1 tool publishes the same limits enforced by its reader: optional focus `overview`/`reproduction`/`impact`/`conditions`, optional integer `maxBytes` from 1,024 to 4,096 (default 3,072), and an omitted cursor on the first read. A continuation must copy an actual returned cursor for that report/section/focus; numeric `"0"` is not a reviewed-card cursor. Explicit non-strict provider tool metadata preserves optional arguments without weakening host validation, source membership, privacy, retrieval budgets or portable proof. [Wire contract](../.state/harness/verification/stage2-native-h1-tool-wire-contract.json).


## Local HackerOne references

The promoted raw snapshot contains **15,485 unique IDs, 131,043,928 source bytes and 140 batches**, in 10 groups from seven repositories. Of the primary CSV's 15,049 IDs, 14,985 are archived and 64 remain `not_downloaded`; another 500 archived IDs are outside that CSV. The 331 newly recovered records contain 201 source descriptions and 130 summaries only, not 331 complete reports. [Raw source handoff](../research/corpus/hackerone/RAW_DOWNLOADS.md), [pointer promotion](../.state/harness/verification/recovered-pointer-promotion.json). These are selected-source counts, not platform-wide completeness.

Mechanical planning/import from raw files into the private reader cache and interruption recovery are implemented:

```sh
bun harness/src/cli.ts h1-cache-plan --snapshot research/corpus/hackerone/raw-download-latest.json --cache research/corpus/hackerone --plans research/corpus/hackerone-ingest
bun harness/src/cli.ts h1-cache-import --ingest h1ingest_<id> --plans research/corpus/hackerone-ingest --batches 1 --body-access metadata-only
bun harness/src/cli.ts h1-search --query 630192
bun harness/src/cli.ts h1-read --report 630192 --section mirror_text_0 --focus reproduction --body-access private-reference
```

Use the actual `ingestId` returned by the plan. These commands process existing raw sources locally; they do not download new sources or start semantic interpretation. Recovery plan `h1ingest_907f4c1b133c483dbb5617f0e1f49be6` completed/resumed 15,485 rows: 331 imported, 15,154 reused, zero skipped/state updates. All 63,034 previous cache files remained byte-identical, and metadata-only denied body export for all 331 new IDs. [Import](../.state/harness/verification/recovered-cache-import.json), [resume](../.state/harness/verification/recovered-cache-resume.json), [post-check](../.state/harness/verification/recovered-cache-verification.json).

The reader labels JSON, converted Markdown and historical TXT separately. Five JSON repositories have closed path/pin contracts; the three new contracts require flat matching-ID JSON and literal `public:true`. A TXT `Summary` field is not relabeled as an original HackerOne description or official program summary. Missing-description markers and external-link-only sections remain visible. Metadata-only is the default; reading text requires explicit `private-reference` access. Unknown-rights H1 material is not transferred automatically into the shared DB or published skills.

Converted section eligibility is checked from the actual selected section, separately from its declared availability: empty, recognized-missing and pure external-link sections cannot verify as technical fragments, but may verify as metadata. Real prose, including converted `unconfirmed` content, remains eligible; a real summary cannot supply evidence for absent details. The same check runs in staging, admission rechecks and portable subset verification. JSON rules, private/metadata defaults, valid pins and legacy byte-proof behavior remain compatible.

The H1-exclusive RAG profile exposes four tools: `target_request`, `propose_finding`, `search_hackerone_reports`, and `read_hackerone_report`. Baseline receives only the first two. Reference access requires a real functional target observation, distinct from an identity request, in the same run/generation; a small card precedes the selected section. Call/serialized UTF8 byte budgets and duplicate suppression persist across resume. Archive drift stops retrieval. The selected original source and provenance are copied into run evidence. [Detailed H1 contract](HACKERONE.md).

Optional reviewed report/search cards enter this private path through explicit operator admission and an exact bundle SHA256 pin. [Reviewed-reference workflow](REVIEWED_REFERENCES.md) covers `staging-review`, `staging-admit` and `hackerone.reviewedBundle`. Default format 1 excludes methods; explicit `staging-admit --methods ...` produces format 2 with source-bound private methods and inspectable skill artifacts. [Private method guide](PRIVATE_METHODS.md) covers `hackerone.methodIds`, lazy Skill+RAG and protocol 3. Raw/card/method reads share the existing gates, budgets, deduplication and holdout. This continuation did not inspect, interpret, review or admit actual-corpus output; the external semantic agent's active progress was not rechecked.

For operator inspection, use `h1-reviewed-preview --config <configured-run.json>` with exactly one of `--query "search terms"`, `--report <report-id>` or `--method <selected-method-id>`. The [preview guide](REVIEWED_REFERENCES.md#operator-preview) explains limits and compact output. Method views require configured Skill+RAG selection; every source report must pass scope/revision checks. Preview creates no model call, target request or run and needs no model/actor credentials. Baseline does not open the archive. This local inspection grants no research tool authority.

## Target research and evidence

```sh
bun harness/src/cli.ts run --config harness/examples/hackerone-rag.json
bun harness/src/cli.ts validate --config harness/examples/owned-api.json
bun harness/src/cli.ts report --run run_<id>
bun harness/src/cli.ts coverage --run run_<id>
bun harness/src/cli.ts resume --run run_<id>
```

`run` uses the explicitly configured model; `validate` executes operator-authored recipes without a model. The model can make GET/HEAD target observations and propose candidates. A candidate is accepted only after the independent checker validates positive/negative controls, actor/tenant binding, and actual receipts. A candidate without a matching checker recipe remains `partial`.

Compatible model configs may select `"api": "chat-completions"` (the default) or `"api": "responses"` and may pin the provider's output-token field with `"tokenLimitField": "max_tokens"`, `"max_completion_tokens"` or `"max_output_tokens"`. `reasoningEffort` accepts `low`, `medium` or `high` and is sealed in `omp_session_ready`. OpenAI `gpt-5.6-sol` rejects function tools plus high reasoning on Chat Completions, so the verified platform configuration uses `"api": "responses"`, `"reasoningEffort": "high"` and `"tokenLimitField": "max_output_tokens"`. The host still owns one fixed endpoint and one physical attempt per admitted request; it does not fall back across APIs or token fields.

Scope/DNS pinning, shared traffic and target quotas, session lifecycle, model reservations, workflow/state, and controlled reset limits share the host layer. Research has no shell or generic scanner. Ordinary HTTP requests retain redirect rejection; an explicitly enabled contained browser requires new broker admission for every redirect and subresource. These controls do not establish exhaustive security testing.

HTTP/tool receipts, `evidence-manifest.json`, and event/record seals under `harness/runs/` are rechecked by `report`. `evidence/h1-sources/` preserves each selected complete original JSON/MD/TXT source; the model receives only the budgeted excerpt. Local hash links are not digital signatures, wire captures, or remote model-weight attestations.

Closing a run checkpoints and truncates WAL state, then returns `run.sqlite` to delete-journal mode when SQLite can acquire the exclusive transition lock. A sealed run with no concurrent reader is therefore self-contained and reportable after copying only its declared run tree. If another verifier holds a read snapshot, close preserves the WAL sidecars instead of turning a completed run into a cleanup failure. Regressions cover both the self-contained path (including sidecar deletion) and the active-reader fallback.

For sealed v2 runs, `report` now requires exactly one `http_receipt` event per stored HTTP receipt and rejects missing, duplicate or orphan events. Receipt ID/run identity, role, phase, status, error, `bodySha256` and canonical actor must agree. Legacy v1 retains its weaker assurance; these local consistency checks are not signatures or live-wire evidence.

## Portable reference assurance

New raw-reference runs bind protocol 1; reviewed-card runs bind protocol 2; configured private method IDs bind protocol 3. `report.h1ReferenceEvidence` exposes separate verified raw/card/method counts. Views are reconstructed from preserved source spans, copied approval bytes, original/selected record membership proofs and exact private skill bytes where applicable. Verification needs neither the current cache nor original staging/bundle directories. Legacy runs keep their assurance; removing or changing a bound marker is rejected. [Reference-evidence guide](H1_REFERENCE_EVIDENCE.md), [private methods](PRIVATE_METHODS.md).

The continuation fixes have [154 passing focused tests / 0 failures / 1,031 assertions](../.state/harness/verification/continuation-fixes-focused.json) across 10 files, a [ready actual CLI doctor](../.state/harness/verification/continuation-fixes-doctor.json), and [before/after input bindings](../.state/harness/verification/continuation-fixes-input-binding.json).

Actual post-fix CLI smoke also passed. The [HTTP smoke](../.state/harness/verification/continuation-http-postfix-smoke.json) accepted the intact sealed report and rejected a coherently resealed receipt contradicting its unchanged event. The [converted-content smoke](../.state/harness/verification/continuation-content-postfix-smoke.json) rejected missing technical content, preserved valid prose/`unconfirmed` method previews and metadata-only staging, denied metadata-only admission, and verified two portable subsets after original fixture/config/check/bundle cleanup. These were synthetic/injected controls with no external network, real target/model/GPU run or actual-corpus review/admission.

The [final release manifest](../.state/harness/verification/recovered-source-release-final.json) binds focused/combined/doctor evidence, source hashes, frozen inputs, both passed post-fix CLI smokes and the explicitly authorized agent-model settings exception. The three earlier CLI/SDK smoke records below remain **historical, pre-fix** evidence rather than rerun results.

This is byte assurance only: `sourceSemanticsVerified:false`, `currentUpstreamStateVerified:false`, `findingProof:false`. Host-recorded public/index/collection metadata is not independent upstream attestation. The [real-cache TXT protocol smoke](../.state/harness/verification/h1-reference-smoke-current.json) completed with 4 scripted model callbacks, 1 verified available read, both seals true and 0 accepted findings/network calls/actual model inference/semantic processing.

The [reviewed-reference CLI and pinned-SDK smoke](../.state/harness/verification/h1-reviewed-smoke-current.json) completed with 4 scripted callbacks, 1 verified derived read and both seals true, including portable verification after removing the original staging and bundle. Credential-free preview search/read and baseline without archive access also passed. It used synthetic staging only: no actual model inference, network calls, real-corpus extraction or admission. The earlier **658 / 0 / 5,535** admission result is a [historical checkpoint](../.state/harness/verification/reviewed-admission-checkpoint.json).

The [private-method CLI/SDK three-arm smoke](../.state/harness/verification/h1-private-method-smoke-current.json) completed with 2/4/4 scripted callbacks, three injected target observations, RAG card-only versus Skill+RAG method-only retrieval and all seals true. Credential-free method preview and portable reports after original-directory removal passed. Shared SQL creation, actual inference/network calls, accepted findings and actual-corpus interpretation/admission were zero.

## Optional shared run deadline

Add this opt-in field to a version-1 RunConfig:

```json
{"timeBudget": {"schemaVersion": 1, "maxSeconds": 300, "cleanupSeconds": 0}}
```

`maxSeconds` is an integer from 1 to 86400; `cleanupSeconds` is an integer from 0 to 60 and defaults to 0. Extra cleanup time requires an explicit operator-owned loopback `labReset`. Without `timeBudget`, existing behavior remains unchanged. The same durable budget covers model/target/session admission, shared-RPS waits, validation and reset; resume retains the original deadline. Injected clock/transport callbacks are host-only test seams, not RunConfig capabilities.

Authorized after-cleanup uses remaining main time plus the explicit extension, bounded by the original main deadline plus `cleanupSeconds`. It permits only configured validator cleanup/state/identity paths, with no model, researcher or unrelated-case work. Unknown provider usage stays reserved. This is an asynchronous/admission deadline: it does not preempt synchronous parsing or evidence sealing. Client cancellation does not prove cancellation of a remote mutation; ambiguous effects still require reconciliation. [Deadline guide](TIME_BUDGET.md).

Derived session-plan/session-check configurations preserve the configured main time allowance and force `cleanupSeconds:0` when reset authority is removed. They cannot inherit a cleanup extension for another mode.

## Staging validation and SARIF

```sh
bun harness/src/cli.ts staging-schema
bun harness/src/cli.ts staging-check --directory research/corpus/hackerone/semantic-staging/v1
bun harness/src/cli.ts staging-review --validation <result.json> --reviewer <reviewer-id> --decision approve --note "Reference to the actual review"
bun harness/src/cli.ts staging-admit --validation <result.json> --review <review.json>
bun harness/src/cli.ts export-sarif --run run_<id>
```

[Staging validation](STAGING.md) checks another AI's output mechanically. The [last recorded production check](../.state/harness/verification/reviewed-production-staging-status.json) historically returned `not-ready`/exit 3 with zero records; it was not rerun in this continuation. Current external semantic-agent progress is unknown, not a fresh zero-record finding. No actual staging output was inspected or admitted here. Operator approval, explicit private-reference admission and configuration pinning are separate steps. Review does not authenticate a human reviewer or establish semantic correctness, source reuse rights or skill activation.

[SARIF export](SARIF.md) writes only verified accepted cases outside the sealed run. An actual CLI export produced 1 accepted result; repeating it reused identical output. This does not establish a live benchmark or that zero results would mean no vulnerabilities. Time-budget diagnostics in SARIF/provenance are limited to policy/binding/clock-source labels and whitelisted stop/failure codes; raw error text is excluded.

## Knowledge pilot and follow-up

The shared SQL pilot, gated by license/provenance/holdout checks, contains **13 documents, 13 extractions, and 4 published methods**; human verification is not claimed. These counts are separate from the 15,485 private H1 references. [Real-source pilot](../RAPOR_GERCEK_KAYNAK_PILOTU.md).

Semantic interpretation of the new H1 archive is assigned to another AI. The [handoff prompt](../docs/development/prompts/HACKERONE_CURATION_PROMPT.md) defines the private `semantic-staging/v1` producer contract. Mechanical schemas and validation exist; new semantic output is not automatically loaded into research runs or published.

Current live HTTP/lab verification requires an environment permitting loopback listeners; a real model experiment requires explicit endpoint/credentials/budget. The earlier `EPERM` result is not a success, and paid model or GPU work is not started automatically. [Next work](DEVELOPMENT_SEQUENCE.md).

## Controlled browser research

`"browser": {"schemaVersion": 1}` explicitly grants `browser_target`, a fresh contained navigate-and-snapshot tool. All HTTP requests, subresources and redirect hops use the existing broker's target scope, DNS pinning, owned actor, shared traffic admission, total-request cap and time window. Blocked traffic retains a denial receipt, not an invented HTTP403. Raw browser bodies have separate byte/hash provenance; ordinary JSON and HEAD405 observations retain their existing semantics.

Browser output is bounded untrusted data, not a finding. The model receives no checker recipes, labels, private challenge, CDP or validator callback. The XSS checker creates fresh private positive/probe/fixed/negative browser sessions and observes a unique JavaScript-created DOM element through the existing isolated-world serializer. Reflection and page-defined `eval`/`JSON.stringify` cannot substitute for that witness. Unsupported transports, redacted byte provenance, truncated DOM, cancellation or incomplete shutdown remain partial/inconclusive.

Portable reports recheck operation/event hashes, actual HTTP/actor/delivery links, case leases and every saved browser verdict, including unsuccessful results. These are sealed local host observations, not signatures, wire captures or remote attestation. Existing JSON receipts, failed runs and old seals are not rewritten.

On the admitted Linux Chromium backend:

```sh
cd harness
bun examples/web-owned-lab.ts vulnerable
bun examples/web-owned-lab.ts fixed
bun examples/web-owned-lab.ts reflected
```

These are real owned HTTP/Chromium engineering fixtures, not model discovery trials or Gate-S completion. The parent-selected Mac-to-VM execution context supplies `browser: {spawnWorker, workspace, signal}`; reuse its declared logical workspace while each browser still receives a fresh private profile and read-only workspace mount. Never fall back to an uncontained local browser.

## Conversational controlled research

Only `propose_research` enters the workbench model registry. Program cards disclose scope and ceilings, not actor credentials, checker recipes, private witnesses or corpus bodies. Proposal creation cannot approve, start traffic or create a run. A separate real operator dialog approves the exact configuration digest, including model, private profile/account binding, treatment, source pins and budgets. `start` durably consumes that approval once and links the run before dispatch. Status, cancellation, resume and verified reports are operator-only controls; do not feed checker results or witnesses back into chat messages or memory.

Native research uses the same installed Codex gateway and account/VM usage authority. Immutable run sublimits never reset the shared grant or mint a child grant. A fresh native session receives a private owner lease, pinned OAuth account pool and restricted research registry, without workbench history, memory, shell, filesystem access or spawning. Both model backends share `researchToolNames(config)`, so an approved contained browser is retained rather than silently omitted. Its parent-selected backend and cancellation signal enter only through host execution context.

Real authority records are exported to `evidence/model-usage/generation-N.json` and bound into the event/file/record seals. Native runs keep their local model-attempt table empty. Portable report verification checks those exports and execution-time reservation/terminal links, never a mutable live join or settled mirror. Missing exports retain unknown usage and cannot complete successfully. Subscription pricing stays unknown; native output reservations remain admission bounds, not provider-enforced hard caps.

Cancellation reaches broker and browser DNS/RPS/identity/lifecycle/socket waits and the native prompt. It does not replay reset mutations after cancellation. Explicit resume retains configuration, input pins, approval linkage and cumulative usage. Historical scripted configurations remain `execution: offline-fixture`. The accepted native path generated and executed two configured-model P6 plans only after Gate S; all 18 runs are sealed, but 17 are partial, so final comparative efficacy and unconditional rates are withheld.
