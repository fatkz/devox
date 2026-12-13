# Focused time-budget broker review

Date: 26 October 2026. Initial read-only scope: `harness/src/broker.ts`, `policy.ts`, the controller cleanup integration and their deadline fixtures. The reviewer authored the shared helper, so this is a fresh review of the broker/policy integration, not independent certification of that helper. An explicitly authorized follow-up fixed the shared-window finding in the helper and added two deterministic tests. No real HTTP/model calls, GPU work or installed OMP changes occurred.

## Findings

1. **Fixed in source; new targeted regression pending:** normal-path reset-after/state-after failures were classified as work failures. The normal `withCleanup(resetAndObserve)` call was inside a catch that always recorded phase `work`, even when the helper recorded cleanup exhaustion. Root added `inNormalCleanup`, cleanup-phase classification and explicit `cleanup_failure` recording. `resetAfterAttempted` still prevents fallback replay. The integration owner is adding a targeted regression; this review did not rerun it.

2. **Fixed and regression-tested — shared-window cancellation:** exhaustion observed by one window previously left sibling pending windows on their older timers. The helper now synchronously aborts every window in the matching scope. It broadcasts cleanup exhaustion even if the first durable stop was work exhaustion, while preserving that first stop/event exactly once. Reentrant abort-listener checks are guarded. Two new deterministic tests cover a forward fake-clock jump cancelling sibling work immediately, and later cleanup exhaustion cancelling both cleanup windows after an existing work stop without reopening the grant. Previously disposed work timers remain unable to stop authorized cleanup.

## Verified integration boundaries

- Shared-traffic SQLite startup and acquisition refresh `busy_timeout` from the remaining budget before DDL/transaction lock waits. Guards after blocking/awaited work prevent a late admission from becoming a physical target dispatch. These are dispatch-admission controls, not remote arrival-time guarantees.
- Authorization/DNS, RPS waiting, fresh identity and credential rechecks precede target quota/physical dispatch. The physical transport receives the remaining timeout and abort signal. A response already observed after expiry is retained with an ineligible deadline error.
- Losing DNS/transport promises cannot continue receipt-writing logic. Lifecycle handling awaits the bounded inner send so blocked session transitions finish before the outer typed deadline error; a late response cannot install credentials.
- Cleanup authority is private to the helper's async context: exact configured validator reset/state requests, associated identity checks and configured login/refresh routes only. Researcher/model work, unrelated phases/actors and logout receive no extension. Normal target quotas and shared RPS remain active.
- Controller closes/disposes the helper before sealing. Timers and unobserved late transport results do not authorize post-seal record changes. The corrected cancellation issue concerned prompt cancellation of other pending windows after shared exhaustion, not a new dispatch or evidence acceptance bypass.

Follow-up core + broker verification: **34 passed, 0 failures, 232 assertions**, recorded in `.state/harness/verification/time-budget-broadcast-final.log`. The normal-path cleanup-report regression is owned by the integration workstream and is not included in this count. No further concrete blocker was found within this focused review. It does not establish hard real-time execution, remote clock attestation, live network behavior or model discovery quality; the final common verification result is reported separately.
