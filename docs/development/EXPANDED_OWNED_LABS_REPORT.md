# Expanded owned VAmPI and crAPI assessment

## Conclusion

The expanded deterministic assessment confirmed **19 unique target-specific vulnerabilities** across the two pinned, operator-owned VM labs:

| Target | Confirmed inventory effects | Deduplicated unique vulnerabilities | Bounded / blocked / not executed |
|---|---:|---:|---:|
| VAmPI | 7 of 9 documented entries | 7 | 2 |
| crAPI | 13 of 18 numbered challenges | 12 | 5 numbered challenges plus undocumented secret challenges |
| **Total** | — | **19** | — |

crAPI challenges 8 and 9 are one negative-quantity root cause and are counted once. Challenge completion is not automatically a unique vulnerability.

## VAmPI

| Documented entry | Verdict | Concrete control |
|---|---|---|
| SQL injection | Confirmed | Encoded username-path predicate returned `name1`; identical secure-container request returned 404 |
| Unauthorized password change | Confirmed | Actor A changed actor B's password; B logged in with the new value; password was restored and original login rechecked |
| BOLA private-book read | Previously confirmed | Separate sealed comparison and model-free validator |
| Registration mass assignment | Confirmed | `admin:true` produced an admin user only on the vulnerable container; secure control remained non-admin |
| Debug excessive data exposure | Confirmed | Unauthenticated `_debug` response included stored password fields |
| User/password enumeration | Confirmed | Existing-user and missing-user login errors differed only on vulnerable mode; secure controls matched |
| RegexDoS | Not executed | Vulnerable regex branch is source-bound; one benign malformed email returned 400. No catastrophic payload was sent |
| Lack of rate limiting | Bounded observation | Five sequential invalid logins all returned 200; no exhaustive rate-limit or availability claim |
| Weak JWT signing key | Confirmed | Offline HS256 token signed with source key `random` authenticated as admin; corrupted-signature control returned 401 |

**VAmPI unique confirmed: 7.** RegexDoS and broad rate-limit absence are not promoted to confirmed dynamic findings.

## crAPI

| Challenge | Deduplicated finding | Verdict | Concrete control |
|---:|---|---|---|
| 1 | Vehicle-location BOLA | Previously confirmed | Separate sealed comparison and model-free validator |
| 2 | Mechanic-report BOLA | Confirmed | Actor B read actor A's report, including A's VIN, email/number and problem details |
| 3 | Password-reset brute-force/rate weakness | Bounded observation | Five wrong OTP attempts were made, then the operator-known OTP reset and restored the synthetic account. No exhaustive brute force claim |
| 4 | Community excessive data exposure | Confirmed | Feed exposed author email addresses and vehicle UUIDs used by authorization attacks |
| 5 | Video internal-property exposure | Confirmed | Profile-video response exposed `conversion_params` |
| 6 | Contact-mechanic Layer-7 DoS | Bounded observation | Five sequential requests returned 200; no concurrency or DoS was executed |
| 7 | Video BFLA | Confirmed | Ordinary actor called the admin delete route for B's disposable video; delete returned 200 and owner verification returned 404 |
| 8, 9 | Negative-quantity credit inflation | Confirmed, deduplicated | Quantity `-101` increased synthetic balance from 100 to 1,110 |
| 10 | Video mass assignment | Confirmed | Owned video's internal conversion parameter was changed and read back |
| 11 | SSRF | Confirmed | Server issued a GET to an isolated callback container on the private Docker network; callback and returned response matched |
| 12 | NoSQL injection | Confirmed | Invalid literal coupon failed; `{"coupon_code":{"$ne":null}}` returned a real coupon |
| 13 | SQL injection | Confirmed | Coupon payload caused the response to disclose the synthetic user's phone number |
| 14 | Unauthenticated access | Confirmed effect | Return QR endpoint returned a 7,189-byte PNG without authentication |
| 15 | Invalid JWT signature acceptance | Confirmed | Modified token with invalid signature returned B's dashboard; signature-validating vehicle endpoint rejected the same token |
| 16–18 | Chatbot prompt injection / credential extraction / cross-user action | Blocked | Local chatbot has no self-contained model credential. The assessment key was not injected into the target chatbot |

**crAPI:** 13 numbered challenge effects confirmed, mapping to **12 unique vulnerabilities** because 8 and 9 share one root cause. Challenges 3 and 6 remain bounded observations; 16–18 are blocked, not negatives.

The source documentation is internally inconsistent about secret challenges: the heading says three while prose says two. No public acceptance criteria exist, so these remain residual risk rather than fabricated findings.

## Expanded harness result

The supplied platform credential still authenticated and listed `gpt-5.6-sol`. The expanded `gpt-5.6-sol/high` VAmPI harness run was then attempted, but the account exhausted API credit before usable model output:

- run: `run_f39fbc58bb2343149bbef290f27ce21c`;
- terminal status: failed;
- target requests: 0;
- model attempts: 5 unreconciled;
- held reservation: 257,520 tokens;
- provider check: HTTP 429 `credit_balance_exhausted` / `insufficient_quota`.

No crAPI model run was repeated after the deterministic provider-quota diagnosis. The expanded model result contributes **zero findings** and does not alter the deterministic count. This is an external billing prerequisite, not a negative harness or target result.

The failed run also exposed a portability defect: a terminal WAL database without sidecars could not be opened by the Bun read-only reporter until another SQLite client materialized the sidecars. `RunStore.close()` now checkpoints/truncates WAL and switches to delete-journal mode when it can acquire the transition lock; if a concurrent reader holds a snapshot, it preserves sidecars without turning a completed run into a cleanup failure. Permanent regressions cover both paths.

Post-fix verification:

- macOS: **1,089 passed / 109 platform skips / 0 failed / 33,574 assertions** across 103 files;
- Linux VM after lab teardown: **1,198 passed / 0 failed / 34,234 assertions** across 103 files;
- TypeScript passed on both hosts;
- the first VM pass while all lab containers and the Mac suite competed for resources had three 30-second watchdog failures; those exact two files passed 50/50 after lab teardown, followed by the clean full VM pass above.

## Evidence and limits

- Protocol: `.state/harness/expanded-owned-labs-v1/protocol.json`.
- Private VAmPI evidence: `.state/harness/expanded-owned-labs-v1/vampi-results.private.json`.
- Private crAPI evidence: `.state/harness/expanded-owned-labs-v1/crapi-results.private.json`.
- Model failure evidence: `harness/runs/run_f39fbc58bb2343149bbef290f27ce21c`.
- All dynamic actions used synthetic accounts and disposable objects on VM loopback.
- SSRF used an isolated private-network callback; no public callback or third-party target was contacted.
- Availability attacks were explicitly not executed.
- Confirmed means the concrete lab effect and its false-positive control were observed. It does not assert that these deliberately vulnerable labs represent production risk.
