# Continuation review: runtime and offline control evidence

**Historical review:** the original review and reproduction below are preserved unchanged. The later implemented resolution and executed post-fix evidence are recorded in the final section.

26 October 2026. Focused source review against the 743-test offline checkpoint. One concrete offline integrity defect was reproduced; no implementation fix was made before the requested handoff. This is not a complete security certification or a fresh full-suite result.

## Confirmed defect: HTTP receipt changes can detach from the original event

[report.ts:192](src/report.ts:192) checks receipt-row/file/body-manifest agreement, but does not compare those receipts with the original `http_receipt` events emitted by [store.ts:106](src/store.ts:106). Those events already contain the receipt ID, role, phase, status, error, body hash and actor. The tool-receipt path performs an event-to-content binding; the ordinary HTTP path does not.

The [bounded synthetic reproduction](../.state/harness/verification/continuation-http-event-repro.ts) uses the actual `HttpBroker`, numeric loopback authorization and an injected transport returning only `{"original":true}`. After finishing the run, it changes the synthetic response bytes, receipt file and DB payload, then calls `store.seal()`. It leaves the entire original event chain unchanged. `verifyRun()` still returns both `eventSealVerified: true` and `recordsSealVerified: true`, although the event and receipt body hashes differ.

[Recorded result](../.state/harness/verification/continuation-controls-repro.json): reproduction exit code **0**; event body hash `6d245f89d84e8d1dfc9dc22db417b500630901b858d5a2869af44dba6e01fa39`; changed receipt body hash `ade28c2eab6633df7592c0b64addae0f4c6b3ad6779a14e97a65559a25075ac0`. The synthetic run and its dedicated traffic-policy rows were removed afterward.

Minimal next fix: for sealed runs, require a unique matching `http_receipt` event for each HTTP receipt and compare every field that the event records. Reject missing, duplicate, orphaned or contradictory links. A future full receipt-content digest could bind additional fields, with an explicit compatibility policy; it is not required to close this reproduced mismatch. Add a regression retaining the original event chain while changing/resealing the synthetic body and receipt.

This requires local ability to edit and reseal artifacts; it is not a demonstrated remote target exploit. Ordinary file tampering without updating the manifest is already rejected. Local hashes are not signatures, but a verifier should still reject contradictions between its own sealed records and original events.

## Scope checked and remaining limits

Source inspection covered [broker.ts](src/broker.ts), [policy.ts](src/policy.ts), [controller.ts](src/controller.ts), [store.ts](src/store.ts), [lease.ts](src/lease.ts), [time-budget.ts](src/time-budget.ts), [checker.ts](src/checker.ts), [workflow.ts](src/workflow.ts), [session.ts](src/session.ts), [model-ledger.ts](src/model-ledger.ts), [target-state.ts](src/target-state.ts) and the relevant report/tests. The checked runtime paths retain destination authorization and pinned dispatch, shared traffic/run quota admission, fresh identity with credential-tag comparison, abort-aware time windows and narrowly scoped cleanup, unresolved-mutation leases and fresh session state on resume. These are source observations, not newly exercised coverage of every branch.

Only the HTTP event-linkage reproduction was executed. No additional defect was established in this bounded review; other semantic-proof reconstruction questions were not promoted to confirmed findings. The full suite was not repeated. No active OMP/global configuration, credentials, GPU, model, real target, actual report body, semantic staging or user-managed interpretation input was accessed or changed. The reproduction made **0 network requests / 0 model calls** and used only synthetic response data.

## Resolved after the original handoff

The HTTP event-linkage defect above is fixed for sealed v2 runs. `report` now requires exactly one `http_receipt` event per stored HTTP receipt, rejects missing/duplicate/orphan events, and compares receipt ID/run identity, role, phase, status, error, `bodySha256` and canonical actor. Legacy v1 retains its weaker assurance; this does not add signatures, bind fields absent from the original event, or establish live-wire authenticity.

The actual [post-fix HTTP CLI smoke](../.state/harness/verification/continuation-http-postfix-smoke.json) passed: the intact report exited 0 with both seals true; a coherent response-body/DB/file/manifest reseal preserving the original event chain was rejected by the CLI with exit 1 and `HTTP receipt/event mismatch`. It used one injected broker call and zero external network/model calls. Run and program-traffic cleanup were verified. The original [reproduction result](../.state/harness/verification/continuation-controls-repro.json) remains historical evidence and was not overwritten.

Across both continuation fixes, 26 permanent regression cases were added. [Focused verification](../.state/harness/verification/continuation-fixes-focused.json) passed **154 / 0 / 1,031 assertions** across 10 files, exit 0. [Current combined offline verification](../.state/harness/verification/continuation-fixes-offline.json) passed **769 / 0 / 6,451 assertions**, 68 of 71 files, `verification_4867cb4cf6854dd88c9035ac75e9846d`. The three genuine HTTP files (`boundaries`, `denial-evidence`, `integrity`) remain excluded. The earlier 743-test result and full-mode `EPERM` evidence are historical, not new live-wire success; full mode was not rerun.

The actual CLI [doctor](../.state/harness/verification/continuation-fixes-doctor.json) is ready. [Input bindings](../.state/harness/verification/continuation-fixes-input-binding.json) confirm source/tests/helpers/package/lock stability before/after verification and unchanged frozen prompt/raw pointer/snapshot. No real report-body inspection, semantic review/admission, actual target/model/GPU run or current production-staging check occurred. The external semantic agent's active progress is unknown; prior zero-record staging evidence was not refreshed.

The original no-global-change statement describes the historical review only. A later explicit user request narrowly authorized global `task.agentModelOverrides`, setting all nine agent types to `openai-codex/gpt-6-astra:max`. The first two task and two reviewer attempts had failed before edits with fal provider `403 TOP_UP`; Astra continuation work followed. No credentials, provider configuration, skills, session/Chrome changes or restart occurred, and this assistant-runtime selection is separate from harness model experiments.

The [final release manifest](../.state/harness/verification/recovered-source-release-final.json) binds focused/combined/doctor evidence, source hashes, frozen inputs, the passed HTTP and converted-content post-fix CLI smokes, and the authorized agent-model settings exception. Synthetic admission used for those controls is separate from actual-corpus review/admission, which was not performed. Throwaway post-fix smoke drivers were removed; the original historical repro scripts and JSON evidence remain.
