# Research and implementation record

26 October 2026. Work follows primary source/pin/license → local gap → small independent implementation → negative control/regression → executed evidence. Reading source does not reproduce another project's benchmark results. This is a durable work queue, not a continuously running external service or scheduler.

| Reviewed design | Decision this iteration | Implementation/evidence |
|---|---|---|
| Shannon canonical reporting/fingerprints/SARIF | Independently implemented export using only verified accepted results | `harness/src/sarif.ts`, `harness/test/sarif.test.ts`; original runs unchanged, query/body/header text excluded |
| AgentDojo separate predicate outcomes | Separated staging schema/source/reference/review/activation statuses | `harness/src/h1-staging*.ts`; mechanically valid does not mean reviewed/activated |
| Inspect AI wall-clock/working limits | Implemented an opt-in shared run deadline with fixed resume and restricted cleanup | `harness/src/time-budget.ts` plus controller/broker/SDK integration; deterministic offline deadline fixtures. [Guide](../../harness/TIME_BUDGET.md), [563/0/4,744 deadline checkpoint](../../.state/harness/verification/time-budget-final.json) |
| CyberGym content-addressed verifier/cached results | Preserve fresh-proof distinctions; no blind replay added | A verifier response does not necessarily mean fresh execution; existing receipt/generation/state controls remain |
| Strix report fields/proxy exchange binding | Preserve our strict receipt/checker gate | Tolerant recording during remote proxy failure is not accepted evidence |
| Cyber-AutoAgent output/retry design | UI events do not replace durable receipts; no automatic retry added | Each physical model attempt needs a reservation; general shell/plugin tools remain disabled |
| LangGraph persisted control flow / interrupts | No graph runtime or automatic node replay adopted | Existing mutation intent, reconciliation and fresh identity gates remain authoritative; checkpoint recovery does not establish exactly-once target effects |
| OpenHands confirmation / sandbox lifecycle | No generic executor, approval loop or Docker capability adopted | Existing all-path broker/checker and exact deadline/cleanup authority remain; cancellation/teardown is not target rollback or evidence acceptance |

The queue covers **eight primary repositories**. The current independent portable-reference implementation adds byte reconstruction, not source meaning or a new runtime dependency. Combined offline verification is **586 passed / 0 failed / 4,899 assertions**: [current record](../../.state/harness/verification/reference-evidence-final.json). [Reference-evidence guide](../../harness/H1_REFERENCE_EVIDENCE.md).

Detailed sources, pins, licenses, and function links:

- [Strix / Shannon / Cyber-AutoAgent](COMPARISON_2026-10-26.md)
- [Inspect AI / AgentDojo / CyberGym](EVALUATION_DESIGN_REVIEW_2026-10-26.md)
- [LangGraph / OpenHands Software Agent SDK](RECOVERY_AND_SANDBOX_REVIEW_2026-10-26.md)

The second document records the original deadline acceptance criteria; these are now implemented and covered by offline fixtures. The deadline is an asynchronous/admission control, not synchronous parsing/sealing preemption or remote-mutation cancellation. Its optional version-1 configuration bounds main work to 1..86400 seconds and cleanup to 0..60/default 0; extra cleanup requires explicit `labReset`, uses only remaining main time plus the extension before the original main deadline plus that extension, and authorizes exact validator paths only. Model/researcher/other-case cleanup work is denied. Unknown usage stays held and injected clocks remain test seams, not RunConfig authority. No new success rate or method-superiority conclusion can be produced without explicit model budget, real HTTP access, and ground truth. Research does not change active OMP, global provider/skill settings, or raw reports. H1 semantic extraction belongs to the other AI's staging task.
