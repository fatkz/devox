# Durable run time budget

The optional `timeBudget` contract bounds work admission and asynchronous waits across the model host, target broker, sessions, shared traffic admission, validator, selected-state checks, and controlled lab reset. It does not change the active OMP installation or grant tools. Without this option, existing configuration, timeout, registry, and metadata behavior remains unchanged.

```json
"timeBudget": {
  "schemaVersion": 1,
  "maxSeconds": 60,
  "cleanupSeconds": 0
}
```

`maxSeconds` is an integer from1 to86,400. `cleanupSeconds` is an integer from0 to60 and defaults to0; a positive extension requires an explicit operator-owned loopback `labReset` contract. Unknown fields, fractional values, coerced strings/booleans, and unsupported schema versions are rejected before execution.

Inspect an example without contacting anything:

```sh
bun harness/src/cli.ts inspect --config harness/examples/time-budget-owned-api.json
```

## Clock and persistence contract

The first budget binding records a fixed absolute main deadline and remaining allowance in the run store. In-process accounting conservatively charges the maximum of anchored wall-clock and monotonic elapsed time, avoiding repeated rounding extensions. Resume deducts observed wall-clock downtime from the stored remainder and never renews the original deadline or increases its saved allowance.

Observed clock regression/invalid clock data fails closed and is retained. These are host-clock observations, not trusted external time attestation. An unobserved clock change across process loss cannot be proved from local state alone. Existing reset-enabled resume restrictions remain in force; an interrupted cleanup intent cannot be replayed as a new grant.

Budget state, binding, typed stop and cleanup events are covered by the run's event/record seals. `report` exposes policy, bound state, clock source, and controller/cleanup stop diagnostics. Injected test clocks are explicitly marked host-test overrides and cannot attest a configured-model experiment. Clock injection exists only in the host execution context, never in RunConfig or model tools.

## Dispatch, waiting, and accounting

- Expired work is rejected before login/refresh/identity/probe/model dispatch.
- DNS/authorization waits and RPS sleeps are interruptible. SQLite traffic initialization and admission waits cap `busy_timeout` to the remaining guarded allowance; legacy calls retain their previous behavior.
- Scope, fresh identity, credential tags, global/per-host RPS and request quotas remain enforced. A time allowance does not bypass any of them.
- Target/provider timeouts are clamped to remaining time and use linked cancellation. Detecting shared expiry cancels sibling windows in the same work/cleanup scope.
- Responses already observed after expiry remain evidence with an ineligible error; they are not silently converted to successful validator proof.
- Known provider usage from a successful observed response settles before surfacing expiry. Unknown usage/timeout remains held/unreconciled. A blocked or cancelled attempt is never labelled free merely because execution stopped.
- Host tool callbacks check before and after work; late reference/target output is not forwarded into a subsequent model request or accepted finding.

JavaScript cannot preempt synchronous parsing, evidence hashing/sealing, or an arbitrary blocking host callback. This is not a hard real-time process-kill guarantee. Caller cancellation also does not prove that a remote server cancelled or reversed a mutation. Existing mutation intent/reconciliation rules remain authoritative; never blindly replay a lost acknowledgement.

## Explicit cleanup extension

After normal work or a work failure, the controller may enter the separately recorded cleanup scope. Its absolute hard deadline is the original main deadline plus the explicitly configured cleanup extension; it can use remaining main time plus that extension. Zero extension adds no time after expiry.

The grant is private to the controller's async context, once-only, generation-bound, and validator-only. It permits exact configured after-reset/verification/selected-state requests and the identity/login/refresh operations needed for their configured actors. It does not permit researcher/model work, unrelated cases/paths, arbitrary mutations, or logout. All ordinary quota/RPS/scope/identity controls remain active. Disposed main-window timers cannot cancel an authorized cleanup scope.

Cleanup failure is recorded separately, including normal-path after-reset expiry. It does not trigger another reset attempt. Even successful configured reset/selected-state observations do not establish atomic or universal remote restoration, especially after an uncertain mutation.

## Results and verification

Unexecuted cases remain unknown/not-attempted. They do not become false negatives, true negatives, completed coverage, or a clean security verdict. Already confirmed earlier observations retain their original evidence; a failed overall run does not establish current target safety.

Deterministic helper, actual broker/policy, pinned SDK scripted-provider and actual recipe-controller tests cover expiry, persistence/resume, rollback, shared cancellation, guarded SQLite/RPS waits, known/unknown usage, bounded cleanup, no late sealed-store writes, and default compatibility. Tests use injected transports/clocks and local SQLite fixtures; no live target, provider, GPU or paid inference is required.

The design follows the separate wall/working-limit concerns observed in [Inspect AI research](../research/harnesses/EVALUATION_DESIGN_REVIEW_2026-10-26.md); it is an independent implementation, not a copied runtime or transferred benchmark claim.
