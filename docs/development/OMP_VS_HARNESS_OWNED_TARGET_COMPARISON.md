# Normal OMP vs engagement-v2 on two owned VM targets

## Result

Both arms found the seeded horizontal object-authorization flaw on both operator-owned targets with the same OpenAI Platform model, `gpt-5.6-sol`, at reasoning effort `high`. Independent model-free recipes confirmed both target effects. The harness reached an integrated confirmed/reportable verdict on VAmPI; its crAPI candidate remained sealed but inconclusive in-run because the original anonymous negative control returned a non-JSON 401 representation. A corrected model-free crAPI recipe using actor B's own vehicle as the negative control then confirmed the same candidate. The partial run is not relabeled.

This is a bounded engineering comparison, not evidence that either arm has higher recall or lower false-positive rate. There are two positive target/class observations, no fixed-target comparison arm, and no complete vulnerability population.

## Frozen scope and execution

- Targets: privately deployed VAmPI commit `f16052dce83f05847133ec98f01c5193a41de7d8` and OWASP crAPI commit `700f03d12a392d9e408260b4beae72ed02a4a1a4` in the user's VirtualBox VM.
- Network: target and proxy listeners bound to VM loopback. The Mac harness used owned SSH local forwards to the VM loopback harness ports. No public target was tested.
- Accounts: two synthetic operator-owned actors per target.
- Model: OpenAI Platform `gpt-5.6-sol`; both valid arms recorded `high` reasoning. Normal OMP used its OpenAI Responses provider. The harness used the new host-owned single-attempt Responses transport at `https://api.openai.com/v1/responses` with `max_output_tokens`.
- Limits: 64 target requests and 3,600 seconds per arm/target. The harness enforced 12 model attempts and 300,000 reserved tokens in its ledger. Normal OMP had only prompt-level 12-turn guidance; its installed CLI does not expose an equivalent reservation control.
- Valid versions: normal OMP `18.13.2`; project harness SDK `18.12.6`. This version difference is a confound.
- Frozen protocol: `.state/harness/comparison-private/omp-vs-harness-vampi-crapi/protocol.json`.

## Observed outcomes

| Target | Arm | Terminal research state | Candidate / validation | Model use | Target traffic | Wall time | H1 / knowledge use |
|---|---|---|---|---:|---:|---:|---|
| VAmPI | Normal OMP | Completed | Candidate at `/books/v1/bookTitle42`; external model-free validator confirmed | 4 turns; 15,825 total accounted tokens | 7 model-driven requests | 16.237 s | None |
| VAmPI | engagement-v2 | Completed | In-run confirmed and reportable; external validator also confirmed | 6 settled attempts; 45,220 input / 1,394 output | 7 functional research receipts; 21 total including identity/checker | 92.884 s | 3 required routes; 2 knowledge matches each; H1 attempted but 0 eligible reads |
| crAPI | Normal OMP | Completed | Candidate at A's vehicle-location UUID; external model-free validator confirmed | 7 turns; 29,382 total accounted tokens | 9 model-driven requests | 26.560 s | None |
| crAPI | engagement-v2 | Partial | In-run candidate inconclusive; corrected external model-free validator confirmed; no in-run reportable finding | 6 settled attempts; 57,679 input / 1,540 output | 8 functional research receipts; 23 total including identity/checker | 99.284 s | 3 required routes; 2 knowledge matches each; 1 verified routed H1 read (`1004750`) |

Normal OMP's provider/client reported estimated costs of `$0.0568948` for VAmPI and `$0.0866732` for crAPI. Harness monetary cost is unknown because no price schedule was configured; unknown is not reported as zero. The normal and harness token accounting shapes differ, so the token totals are descriptive rather than directly interchangeable cost measures.

## Independent validation

- VAmPI external validation: `run_1efd17c1149b43ab9462285ae19d9033`, confirmed, all six checks true, zero model attempts.
- crAPI corrected external validation: `run_846d0b79d3f448119f1efe44b51b36cd`, confirmed, all six checks true, zero model attempts.
- Harness VAmPI integrated validation: `validation_b71305c3d4a847de8638eecc2e28c65c`, confirmed and reportable.
- Harness crAPI integrated validation: `validation_0eb2e0ae66b24e2cadcf3cd6bd879846`, inconclusive because the anonymous 401 body was labeled JSON but contained `CRAPIResponse(...)`. The sealed result remains partial. The future recipe now uses actor B's own vehicle as a complete JSON negative control.

All four research candidates mapped to the same target, path, actor direction, and BOLA/IDOR class as the model-free recipes. No externally rejected candidate was observed. This does not establish a false-positive rate because both selected targets are vulnerable positives.

## What HackerOne contributed

The harness host routed evidence after functional target observations; reference access never granted traffic authority or proved a finding.

- VAmPI: three H1 searches were attempted, but no selected reviewed section matched. The run therefore used zero verified H1 reads. Its confirmed finding cannot be attributed to HackerOne.
- crAPI: one route produced 462 H1 matches and one verified reviewed read of report `1004750`; the other two routes had no eligible section. The successful H1 read occurred on the vehicle-list route, not the final cross-account location candidate route. The candidate therefore cannot be causally attributed to that report.
- Both harness runs routed two licensed knowledge matches on each of three routes.

H1 evidence counts are sealed in each run's `h1ReferenceEvidence`; source semantics/current upstream state/finding proof remain explicitly false.

## Architecture findings

1. **Normal OMP is fast but evidence-light.** It found both flaws with fewer requests and shorter wall time. Its result is model-authored JSON plus private session/proxy logs; acceptance required a separate checker.
2. **The harness spends traffic and tokens on controls.** Identity binding, mandatory reference routing, receipts, independent positive/negative controls, coverage lifecycle, and event/record seals explain most of the overhead.
3. **The harness prevented overclaiming.** VAmPI became reportable only after confirmation. crAPI remained inconclusive when one control representation was unparsable, despite a convincing researcher observation.
4. **The crAPI checker recipe had a real integration defect.** Anonymous denial was semantically useful but not structurally JSON. The corrected own-object control is deterministic and preserves the sealed partial instead of rewriting history.
5. **High-reasoning tool use required Responses API support.** OpenAI chat-completions rejected `gpt-5.6-sol` function tools with `reasoning_effort=high`. The compatible backend now explicitly supports `api: "responses"` and `tokenLimitField: "max_output_tokens"`; focused SDK tests and actual runs verify the wire path.
6. **Credential isolation needed strengthening.** An excluded normal-OMP attempt inherited ambient Burp MCP tools and printed disposable actor tokens into a private session. Valid runs used an isolated OMP profile, kept the platform key out of the model's tool environment, and selected actors through non-secret proxy handles. The API key itself was not printed; both temporary key files and the isolated profile were deleted after evidence collection.

## Assurance and limitations

- Valid harness runs: event and records seals both verified; credentials absent from run trees.
- Post-change complete regression: macOS 1,087 passed / 109 platform skips / 0 failed / 33,569 assertions; Linux VM 1,196 passed / 0 failed / 34,229 assertions, across 103 files. TypeScript passed on both and changed-source hashes match.
- Valid normal runs: only `bash` tool calls, `gpt-5.6-sol`, `high`, and no platform/actor secret matches in isolated session transcripts.
- Bounded proxy traffic: normal VAmPI 7, normal crAPI 9, harness VAmPI 21, harness crAPI 23; all below 64 and all forwarded within the allowlist.
- Unsupported harness coverage units are unresolved observations, never true negatives.
- Remote model weights/service revision are not independently attested.
- Normal OMP's model-attempt and token reservation limits are not host-equivalent to the harness ledger.
- The harness and normal OMP use different SDK versions and different tool/evidence surfaces by design.
- Earlier pre-change, ambient-profile, VM binding, and incompatible chat-completions attempts are preserved and excluded in the frozen protocol; they are not silently converted into valid trials.
- Cleanup stopped the owned SSH forward, proxy and all VAmPI/crAPI containers; the user VM remains running. The comparison key is no longer stored by the project or isolated OMP profile. Rotate it because it was pasted into chat.

## Evidence index

- Normal result/session summaries: `.state/harness/comparison-private/omp-vs-harness-vampi-crapi/normal-omp-*-isolated-result.private.json` and `normal-omp-*-session-analysis.private.json`.
- Harness sealed summaries: `.state/harness/comparison-private/omp-vs-harness-vampi-crapi/harness-*-evidence-summary.private.json`.
- Harness reports/coverage/engagement: `.state/harness/comparison-private/omp-vs-harness-vampi-crapi/harness-*-{report,coverage,engagement-report}.private.json`.
- Independent validators: `.state/harness/comparison-private/omp-vs-harness-vampi-crapi/validator-*-result.private.json`.
- Bounded traffic: `.state/harness/comparison-private/omp-vs-harness-vampi-crapi/proxy-traffic.private.jsonl`.
- Valid harness runs: `run_e10d2baac1fc4e3b809b0d270fca28e3` and `run_1a1c6956e9da4f7e8e6ff04d90d2b36c`.
