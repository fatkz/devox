# Time-budget integration review

26 October 2026. Read-only AI review of the controller, configuration, report/store, shared budget helper, and OMP integration. No source changes, target/model/provider calls, installs, or new test executions were performed for this review. The reviewer previously implemented the broker/policy integration; this is an additional review of the other modules, not independent certification of the whole harness.

## Outcome

Two concrete issues were reported and corrected by their source owners. No additional dispatch, proof-acceptance, usage-accounting, or default-compatibility blocker was found within this focused review. Targeted post-fix evidence is listed below; the current combined verification result is maintained separately in [.state/harness/verification/time-budget-final.json](.state/harness/verification/time-budget-final.json).

### 1. Normal-path cleanup failure was classified as work failure — fixed

**Original path:** the controller marked the after-reset attempt, called `withCleanup(resetAndObserve)` inside its main `try`, then classified every caught error as `work`. If the normal after-reset or after-state observation exceeded cleanup time, helper state correctly recorded cleanup exhaustion while controller stop/failure fields identified work; cleanup-specific failure fields could remain empty. The attempted flag correctly prevented another reset, so this was a diagnostic phase mismatch rather than a dispatch bypass.

**Reproduction:** allow the actual offline fixture's case validation to finish, then advance its fake clock beyond the main-plus-cleanup deadline only during the second `/__lab/reset` response or its after-state GET. Inspect helper `stop.scope`, controller stop phase, cleanup failure fields, and reset count.

**Correction inspected:** [controller `execute`](harness/src/controller.ts) now tracks `inNormalCleanup`, sets it before entering the normal cleanup scope, classifies failures as cleanup there, and records `cleanup_failure`. It retains the attempted flag and does not retry cleanup. Overall run failure remains explicit. The owner reported **10 controller tests passed / 0 failed / 121 assertions**; the added [controller regression](harness/test/time-budget-controller.test.ts) checks cleanup phase, typed failure, failed final status, and no retry. This reviewer read the regression source and did not rerun it.

### 2. Observed shared exhaustion did not cancel sibling windows promptly — fixed

**Original path:** `#remaining` persisted exhaustion and threw, but other active windows retained their original timers/signals. With a forward wall-clock correction observed through another budget guard, a pending cooperative transport could stay open until its original timer or its own next check. New admissions still failed; the problem was prompt cancellation of already-pending work.

**Reproduction:** create two active work windows, move the fake wall clock past the shared deadline without equivalent monotonic elapsed time, then check one window or call `assertWork`. Before the fix, the sibling signal remained live. A second case first records a work stop, enters the authorized cleanup scope, and exhausts one of two cleanup windows.

**Correction inspected:** [helper `RunTimeBudget.#stop`](harness/src/time-budget.ts) broadcasts exhaustion to every window in the same work/cleanup scope. Broadcast runs even if a first durable stop already exists; the first stop/event remains recorded once. A scope-specific reentrancy guard prevents abort listeners reentering checks from recursively rebroadcasting. Entering cleanup still aborts/disposes old work windows, and cleanup remains private and narrowly authorized.

The [post-fix core/broker log](.state/harness/verification/time-budget-broadcast-final.log) records **34 passed / 0 failed / 232 assertions**, including both new [shared-window regressions](harness/test/time-budget.test.ts). This reviewer read that log rather than executing another suite.

## Contracts checked

- **Configuration/defaults:** only the versioned `timeBudget` fields are recognized: main1..86400 seconds, cleanup0..60 seconds, with an explicit loopback lab-reset contract required for extra cleanup time. Absence leaves budget metadata/report fields absent. Clock injection is a host-only execution-context seam and is tagged as injected evidence; it is not a model or RunConfig callback.
- **Admission and cleanup:** controller guards preparation, model work, and checker admission. Broker guards authorization/DNS, RPS/SQLite waits, session setup, identity, and physical dispatch. Cleanup closes normal work, is attempted once, and permits only exact configured validator after-reset/state requests with corresponding identity/login/refresh routes. It does not bypass scope, quota, RPS, or fresh identity; logout/researcher/general probes receive no extension.
- **Resume and clocks:** the helper preserves the original absolute deadline and conservatively charges maximum anchored wall/monotonic elapsed time. Resume deducts recorded downtime instead of refreshing allowance. Clock faults are durable; interrupted cleanup cannot regain its private grant. Reset-enabled runs still reject blind reset replay on resume.
- **Observed results and usage:** already-observed late HTTP responses remain persisted but erroneous/ineligible. Successful provider responses with observed usage settle the ledger before the final deadline check. Responses arriving only after an abort are not adopted later; unknown/unreconciled attempts retain reservations and are not recorded as free.
- **Evidence/reporting:** store summaries and v2 seals retain policy state and typed failure fields. Report verification checks budget binding before each generation's target/model admission. A failed zero-dispatch initialization can remain explicitly unbound; it cannot justify a budgeted admission. Injected clocks/transports are disclosed, and legacy assurance is not promoted. Existing credential/body/header suppression remains separate from timing logic.
- **Shutdown:** helper timers stop before terminal sealing, and late ignored transport/provider continuations cannot append framework records. This does not reverse a request already accepted by a remote server.

## Review limits

This is a bounded source review with owner-provided regression evidence, not a security certificate, live HTTP/LLM benchmark, or independent time attestation. AbortSignal cancellation is cooperative; synchronous filesystem/SQLite work and final evidence sealing do not provide hard real-time preemption. SQLite lock waits are capped by remaining allowance, with a post-wait guard before dispatch. The deadline feature does not add new tools, target authorization, semantic report interpretation, paid-model execution, or GPU work.
