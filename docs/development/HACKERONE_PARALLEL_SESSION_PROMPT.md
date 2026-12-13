# Parallel session B — deferred HackerOne continuation

## Current user pause — takes precedence

The user's stop boundary is reached: the existing 400-report wave is closed, validated and privately packaged without native activation. **Do not start any new HackerOne authoring, source packet, reservation, commit, replacement worker or ownership transfer.** Current producer coverage is 902 batches / 7,216 report-search pairs, `activeIntentBatchId: null`; next unreserved batch `00902` was not prepared. `handoverReady` remains false. Read `validation/drafts/Stage2Sol32/parallel-session-coordination.json`, `.state/harness/verification/stage2-h1-sol32-current.json` and both current handoffs. Preserve existing second-session drafts. The objective below is deferred and requires a new explicit user resume, not merely main-wave completion.

## Deferred objective — new user resumption required

In `/Users/devo/Desktop/bitirme`, complete the remaining pending HackerOne semantic curation under `research/corpus/hackerone/semantic-staging/v1`, using at most 32 concurrent native AI workers explicitly selected as `openai-codex/gpt-6.1-sol:max`. Keep available slots supplied with genuinely independent authoring or cross-author review work until this finite pending queue is finished. The other session owns native harness acceptance and Stage-2 experiments; do not take over that work.

This is offline source interpretation, not live vulnerability testing. Do not send target requests, execute source commands, follow external links or attachments, reacquire API data, or submit/publish findings.

## Read first

1. `deliverables/DATA_EXPANSION_HANDOFF.md`
2. `research/corpus/hackerone/semantic-staging/v1/HANDOFF.md`
3. `research/corpus/expansion-20261026/semantic/README.md`
4. `.state/harness/verification/data-expansion-quick-delivery.json`
5. `.state/harness/verification/stage2-readiness-summary.json`
6. `deliverables/prompts/HACKERONE_ANLAMLANDIRMA_PROMPTU.md`
7. `research/corpus/hackerone/semantic-staging/v1/README.md`
8. `research/corpus/hackerone/semantic-staging/v1/validation/drafts/Stage2Sol32/parallel-session-coordination.json`
9. `research/corpus/hackerone/semantic-staging/v1/validation/drafts/Stage2Sol32/assignment.json` and `queue-extension-50.json`

Current verified checkpoint is 902 completed batches / 7,216 report-search pairs / 19 methods; 8,269 reports remain pending. The 852-batch checkpoint was the preserved predecessor, not the current resume point. Always reconcile actual completed IDs, intent ownership and pending counts before future work. Never repeat completed acquisition, WSTG/GHSA curation or accepted H1 batches.

## Mandatory two-session collision boundary

The main session's closed wave covered 400 distinct reports across fifty packets, recorded in `parallel-session-coordination.json.claimedPackets` and its authoring/closure receipts. These reports are now completed, not available new work. A draft claim is not a producer reservation; selecting another batch number never authorizes reuse of its report IDs.

Until a new explicit user resume **and** the main owner's explicit `handoverReady: true` / `producerWriterOwner` transfer:

- Do not run producer `prepare`, `commit`, repair/rebind, state-changing resume, export or admission against the shared producer.
- Do not edit the main session's claims, drafts, packets, intents or receipts. Do not set your own handover permission or steal an intent.
- Do not start read-only authors or new source previews now. Only after the user explicitly resumes and the applicable authoring boundary is released may you assign distinct pending reports, excluding all completed/reserved work, under `validation/drafts/ParallelSessionB/`.
- Build source-bound draft input previews only from the existing inventories and original fragment records, preserving the pinned input/source/fragment hashes. Reuse the producer's established bounded packet construction and evidence-key ordering; no heuristic or regex semantic extraction. Label previews explicitly unreserved. A preview is not a committed card or a producer intent.
- A future commit is allowed only after the real producer has reserved that exact ordered packet and its full packet content/hash matches the authoring input. Never relabel an unrelated annotation to a different report, source, packet or batch.
- If all independent draft work is finished before ownership transfer, write the precise handover blocker to your own progress file and return it. Do not busy-poll, weaken the barrier or claim corpus completion.

After a new user resume and explicit ownership transfer, reconcile the real producer checkpoint with `pipeline.py resume --check-only`, verify the transferred main claims are closed, and become the sole producer mutation/commit coordinator. Do not hardcode a stale next batch ID. Preserve the coordination receipt and record your ownership before preparing new packets. Only the main owner may release its ownership; unexplained conflicting writers are a blocker, not permission to race.

## Worker orchestration

- Every worker must explicitly request `openai-codex/gpt-6.1-sol:max`. Do not use Minimax, silently substitute another model, or alter global OMP settings/authentication. If this runtime supports explicit model pinning only through read-only `seance` workers with registered source sessions, use that established mechanism; parent remains the sole writer. Inspect available registered history rather than inventing session IDs.
- Use up to 32 concurrent agents; excess work stays queued. Refill available slots with new disjoint reports or genuinely independent reviews. Do not create idle/padding agents just to increase the count.
- A worker queue may contain up to 200 reports, but the immutable producer contract remains **eight reports per atomic packet**. Finish and return one bounded packet before moving to the next. Do not create 200-report producer packets or change the producer limits.
- Each annotation receives an independent source review by a different author/reviewer before commit. Record precise evidence-backed corrections; do not call an AI review authenticated human verification.
- Preserve original author output and review receipts, requested model, worker/session identity and source pins. Do not invent measured token usage, model identity attestation or monetary cost.
- Maintain `validation/drafts/ParallelSessionB/progress.json` with owned packet/report IDs, author/reviewer assignments, accepted commits, remaining work, blockers and actual verification receipts. Do not overwrite another session's progress files.

## Semantic invariants

Follow the existing annotation schema and exact 15-field fact contract. English source-grounded derived facts only. Unknown facts remain `{ "value": null, "basis": "not-stated", "evidenceKeys": [], "note": null }`; supported inferences require an explanatory note. Source-reported reproduction and proof are not project-executed reproduction. Do not invent actors, privileges, versions, root causes, impact, negative controls or mitigation.

For **every** evidence key in `affectedVersions`, `rootCause`, `preconditions`, `actors`, `trustBoundary`, `operation`, `discoveryMethod`, `sourceReproduction`, `sourceProof`, `sourceImpact`, `sourceMitigation`, and `sourceFalsePositiveNotes`, the referenced fragment must itself contain substantive evidence. The invariant is `all(...)`, not `any(...)`. Metadata/title/raw header fragments (including metadata `e1`), placeholders and external-link-only fragments never support these technical facts.

If `omittedFragmentCount > 0`, `analysisStatus` must be `partial` or `insufficient`, never `supported`. Keep unread limitations explicit. Thin sources must remain honestly insufficient, not receive fabricated methods or mechanisms. Methods are optional and need their complete evidence contract. Keep search cards within the existing 1,536-byte serialized limit.

Never modify the pinned producer tools, prompt, schemas, historical model label, validator gates, original source bytes or accepted immutable bundles to make a result pass. Never weaken checks, hide pending rows, force supported status, relabel a failed attempt or bypass the one-repair contract. The producer's historical model label is not attestation of the actual Sol/max author.

## Atomic publication after ownership transfer

Use the existing producer CLI, one exact packet at a time per author and parent-serialized commits:

```sh
python3 -B research/corpus/hackerone/semantic-staging/v1/tools/pipeline.py resume --check-only
python3 -B research/corpus/hackerone/semantic-staging/v1/tools/pipeline.py prepare --batch ACTUAL_NEXT_ID
python3 -B research/corpus/hackerone/semantic-staging/v1/tools/pipeline.py commit --batch ACTUAL_RESERVED_ID --annotations ACTUAL_REVIEWED_DRAFT_PATH
```

The uppercase names are explanatory parameters, not runnable values. Obtain the real IDs/paths from current producer results. Skip every `already_completed` packet. Do not repair accepted artifacts directly. Resolve a validation failure from the actual source and contract before consuming the single permitted repair.

## Completion and final evidence

Completion means all remaining eligible H1 reports have honest source-supported dispositions, no unexplained pending eligible reports remain, every created intent is committed/closed, `activeIntentBatchId` is null, and no main-session work was repeated. Legitimately insufficient sources remain insufficient and can be excluded from admission.

After mutations stop, run and retain actual output from:

```sh
python3 -B research/corpus/hackerone/semantic-staging/v1/tools/pipeline.py validate
python3 -B research/corpus/expansion-20261026/semantic/tools/pipeline.py validate
```

Require H1 11/11 gates with zero errors, zero uncommitted H1 intents, and zero GHSA reservations. GHSA, WSTG and completed official API data are unchanged; do not rerun their acquisition, curation or imports.

Refresh H1 compatibility through the existing `staging-export` → `staging-check` → explicit source-reviewed `staging-review` → `staging-admit` flow. Read the actual CLI contract for its flags. Preserve previous immutable admissions. This new admission is **unselected future reference data**: do not retarget the main session's native acceptance, frozen Stage-2 programs or experiment inputs. The selected native bundle at handoff is `h1bundle_cd001850d7765aee8ba80a337b61a471253c2094f5fa36c68bebd859eeed4efd`; later main-session changes remain its authority.

H1 remains separate from the licensed `harness/knowledge-stage2/vuln_knowledge_base_stage2.db`. Verify its unchanged integrity/logical counts; do not reimport unchanged GHSA/WSTG or inject H1 into that DB. Do not copy credentials or change runtime/auth/settings files.

After ownership transfer and verified closure, update the H1 corpus sections of both current handoffs and machine-readable data checkpoints with actual counts, ranges, hashes, review limitations and new unselected admission. Preserve the other session's native application and experiment sections; reread before editing concurrent documents. Provide actual receipts and distinguish completed, insufficient, excluded and blocked work. Do not declare done on drafts alone. If a required prerequisite is unreachable, finish all independent safe work, preserve drafts and report the exact blocker without bypassing ownership or validation.
