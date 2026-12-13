# Harness publication and method loading review — 25 October 2026

## Result

The identified gaps in pilot publication and the non-human-verified `reviewed` loading path were fixed. The exact artifacts of three methods were actually published after independent AI source/content review. No open blocking finding remained in the reviewed code diff; new full HTTP/SDK verification could not be completed because this session prohibited loopback listening.

| Finding severity | Found | Fixed | Open |
|---|---:|---:|---:|
| Critical / high | 0 | 0 | 0 |
| Medium | 4 | 4 | 0 |
| Low | 2 | 2 | 0 |

Decision: accept the narrow pilot publication/catalog path; this does not certify the whole harness runtime or real LLM discovery success. The final offline regression had **48 passed, 0 failures**; the full attempt had **52 passed, 30 loopback startup errors**. Two later tests are included in the final offline run; these results are not combined into a single run.

## Basis and changed area

The working root is not a Git repository (`git status` exit 128). Commit/blame/previous security-commit investigation was unavailable; older chat history was not consulted. Initial bytes and SHA-256 hashes are in the [.state baseline record](.state/harness/verification/review-20261025/baseline.json); the actual unified diff is in [change.diff](.state/harness/verification/review-20261025/change.diff).

| File | Added / removed lines | Change risk |
|---|---:|---|
| `harness/src/pilot.ts` | +109 / -202 | High: publication acceptance boundary |
| `harness/src/skill-review.ts` | +110 / -0 | High: content and review binding |
| `harness/src/knowledge.ts` | +5 / -1 | High: method loading boundary |
| `harness/src/smoke.ts` | +31 / -5 | Medium: experiment verification semantics |
| `harness/test/pilot.test.ts` | +125 / -1 | Regression |
| `harness/test/knowledge.test.ts` | +2 / -5 | Regression |

The review focused on four changed production files and two test files within an application of 20 source files and eight test files; `commands`, `controller`, `paths`, the existing schema and method corpus were read for context. Changing a high-risk gate in code does not mean the discovered defect has high-severity remote exploitability.

## Trust boundary and invariants

The model has no SQL, general file or shell authority. These scenarios require local curator/importer changes, stale review or concurrent editing. A malicious local user able to change the review record, DB and all files together can reproduce these hash bindings; no digital signature or OS sandbox assurance is provided.

Reviewed invariants: only the exact current release is published; the reviewer saw the exact content used; supporting source/item/document lineage passes current license/holdout gates; human verification is not fabricated; file errors do not produce loadable status; experiment records describe behavior actually observed.

## Findings and fixes

### F1 — Medium: release digest and full method set were not enforced

Initially, `pilot.ts:837` only matched the stored review digest against the supplied argument, without computing the digest from canonical content. Because `:864` iterated the current DB rows, deleting a pilot row could still return successful publication with two methods.

Local scenario: store a different releaseDigest with correct per-skill hashes, or remove the BFLA row, then call `pilot-publish`. The result misrepresented release identity/completeness. Two new regressions failed against the old code. Current `pilot.ts:852` requires the recomputed release and complete artifact set; `:831` checks every expected DB row and the exact pilot set.

### F2 — Medium: partial field checks and the validation/promotion interval

Initially, `pilot.ts:877` did not compare title/CWE/vuln fields, and `:899` did not compare extraction fields other than root_cause. The supporting ID list did not have to match the canonical method. After validation, the DB was closed and reopened around `:964` for promotion.

Local scenarios: change discovery_method while preserving root cause; replace a method's supporting ID with another safe extraction; change raw_content without changing its claimed hash; insert a curator change between the two connections. An unreviewed method or incorrect provenance could be published.

Current `pilotExpectedRows` (`pilot.ts:805`) derives every used field and the pinned document bytes. `assertPilotRows` checks them, the item/URL/holdout chain and the shared knowledge admission gate. `publishPilotSkills` performs validation, file/binding recording and conditional status update within the same `BEGIN IMMEDIATE`; exactly one row must be affected. Related content/lineage regressions passed. No separate-process promotion race test was performed; the transaction boundary also relies on source review.

### F3 — Medium: non-human reviewed loading trusted status alone

Initially, `knowledge.ts:704–753` generated an independent-review statement when status and a safe supporting extraction existed, without any full-content review record. A later-modified title/proof or artifact could also load silently.

Current `skill-review.ts:48` computes a full skill/extraction/source/item/document snapshot hash. The DB-adjacent `.skill-reviews.json` binds reviewer, reviewId, release, artifact and review-record hashes. `assertRecordedSkillReview` (`:102`) compares these bindings and published file bytes on every non-human load. `knowledge.ts:694` uses a single read snapshot. Regressions passed for missing records, later row/proof changes, artifact changes and review revocation.

The human tier retains the existing operator `verified_by_human/status` contract; no AI byte binding is claimed for that path. All three flags in the actual pilot are zero, and human loading was rejected.

### F4 — Medium: method content made claims beyond its support

Old extraction metadata claimed human authorship/no language model use; BOLA/BFLA guards treated 401/403 as unconditional elimination. The ASVS procedure omitted the new/existing session condition of 8.2.4, although that requirement was listed in its verification field. BOLA's two-account technique was described as mandatory despite being conditional in the source.

AI-assisted manual curation was stated explicitly; the host-owned account pair and status-independent data/state witness policy were separated from source claims; ASVS 8.2.4 was added. Every artifact carries the exact `extraction_spec_sha256` and `corpus_manifest_sha256`, so a change to a non-rendered extraction field also requires new approval. The old release was not approved.

The independent reviewer read three pinned sources, two licenses, 24 fragments, full extraction records and three new artifacts, and computed the digests independently. The main agent recorded the decision in [reviews.json](research/corpus/harness-pilot/reviews/reviews.json) using the identity supplied by the reviewer. This is AI review, not human verification.

### F5 — Low: smoke could appear successful through missing information

Initially, smoke did not require the search tool to be absent in baseline, and counted retrieval proposals as actual successful retrieval. Skill+RAG could run with an empty skill list.

Current `smoke.ts:10`, `:25`, `:28`, `:54`, `:63` require an explicit skill list, an exact profile-specific tool set, method context actually delivered, an equivalent control digest and a successful durable RAG receipt. The actual SDK/HTTP attempt stopped before opening the fixture listener in the current sandbox. This final smoke change passed source review; a successful dynamic run remains pending.

### F6 — Low: a pre-COMMIT file could be interpreted as publication

A publication JSON file written earlier could remain even if COMMIT failed. The record in `pilot.ts:892` was changed to `harness-knowledge-pilot-publication-intent` and `prepared_at`; committed DB status + runtime binding are authoritative. An orphaned intent is not publication evidence. The independent reviewer reread and closed this final fix; the loading gate remains closed on file/status mismatch.

## Tests and actual execution evidence

| Run | Actual result | Evidence |
|---|---|---|
| Eight new boundary checks, before fixes | 33 passed, 8 failed; eight exposed behaviors reproduced | [failing-before.log](.state/harness/verification/review-20261025/failing-before.log) |
| Full suite attempt | 52 passed, 30 listener startup errors | [regression.log](.state/harness/verification/review-20261025/regression.log) |
| Final offline suite; 24 pilot + 23 knowledge + 1 process-contention | 48 passed, 0 failures; 164 assertions | [offline-regression.log](.state/harness/verification/review-20261025/offline-regression.log) |
| Actual CLI inspect / knowledge / pilot-publish | All three exited 0 | [CLI records](.state/harness/verification/review-20261025/cli-checks.json), [publication-result.json](.state/harness/verification/review-20261025/publication-result.json) |
| RAG and three skill loads through the actual DB | Baseline retrieval rejected; RAG retrieved an actual extraction; reviewed loaded three methods; human tier rejected | [delivery-verification.json](.state/harness/verification/review-20261025/delivery-verification.json) |
| Three-profile actual CLI/SDK smoke | Exit 1 while opening the listener; no new successful experiment | [smoke-attempt.stderr](.state/harness/verification/review-20261025/smoke-attempt.stderr) |
| Independent Python socket check | `bind(127.0.0.1,0)` EPERM | [loopback-preflight.json](.state/harness/verification/review-20261025/loopback-preflight.json) |

Two more tests were added after the full attempt and passed in the final offline run. No combined current full-suite success is claimed. Source-line coverage percentage was not measured. All malformed registry possibilities and the malicious-local-writer model were not exhaustively tested.

## Impact area

Direct production call sites were counted; test calls were excluded.

| Function | Production call sites | Traced flow |
|---|---:|---|
| `publishPilotSkills` | 1 | CLI → publication |
| `assertPilotRows` | 2 | Import / publication → shared exact-content + policy gate |
| `skillContentDigest` | 2 | Publisher binding / reader recheck |
| `assertRecordedSkillReview` | 1 | Knowledge render → non-human reviewed |
| `skillContext` | 1 | Research controller → OMP system context |
| `runSmoke` | 1 | CLI → local fixture experiment record |

Old ad hoc checks were replaced with full-content checks + shared SQL admission. The model's target, actor, checker and cost authority were not expanded; the SDK package/version and installed OMP were unchanged. The DB schema was unchanged; a local review-binding sidecar was added.

## Delivery and open work

Release `ca5fbb87c2019f1ce341f6603160ed8f74388e744a533d5c6f33eff099454407` was actually published; all extraction human flags are zero. Source/catalog counts were unchanged: 380 / 2.639 / 3 documents / 3 extractions / 3 skills. FTS matches; quick_check is `ok`.

A consistent SQLite backup preceded the draft revision: `deliverables/backups/vuln_knowledge_base.pre-reviewed-drafts.1792950492068.db`, SHA-256 `150d0134926701611baf1ddf043e387afac01a6912f836b31d1fe515ab01efe7`. The [one-time revision record](.state/harness/verification/review-20261025/draft-revision.json) documents that no data was overwritten without an exact match to the existing snapshot.

The current full suite, lab matrix and three-profile smoke must be run in an environment that permits loopback listening; commands are in the [implementation contract](harness/UYGULAMA_DURUMU.md). Google/Colab H100 notebook/runtime/API access remains a separate unmet prerequisite. No GPU, paid-model, bulk-ingestion or email action occurred.

## Method and trust boundary

The risk/call-area/adversarial-scenario/evidence approach from [differential-review SKILL.md](/Users/devo/.agents/skills/differential-review/SKILL.md) was used. The main agent ran the actual tests and DB/CLI operations; a separate reviewer assessed method sources, exact bytes and the code diff read-only. The entire runtime and dependencies outside this scope were not fully audited; Git history was unavailable; network/GPU prerequisites were not met. Confidence is high for the reviewed publication/content path; no dynamic assurance is claimed for HTTP/SDK flows that could not be repeated in this session.
