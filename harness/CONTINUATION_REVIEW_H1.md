# H1 continuation review

**Historical review:** the original review, source-line references and reproduction below are preserved unchanged. The later implemented resolution and executed post-fix evidence are recorded in the final section.

Fresh scope: `NOTLAR.md` section 38, current staging/admission/private-method and portable-proof source, and synthetic controls. Review stopped for the requested immediate handoff. No implementation changes were made. The current prompt, raw pointer/snapshot, real corpus, active semantic workspace, active OMP, GPU and global configuration were untouched.

## Confirmed: absent converted content can become an admitted method

An owned synthetic Markdown source containing only a title and the exact existing “no program summary” / “no vulnerability information” markers was accepted as follows:

1. The producer sets source/card `contentAvailability` to `unconfirmed` and supplies a `converted_details` fragment covering the heading and recognized missing-content marker.
2. A non-null technical `rootCause` fact and method source mechanism cite that fragment.
3. Mechanical staging returns `valid` without issues; explicit synthetic operator approval admits one method; its private read returns `available`.

Reproduce with the fixed, synthetic-only script:

```sh
/Users/devo/.bun/bin/bun .state/harness/verification/continuation-md-unconfirmed-repro.ts
```

[Repro script](../.state/harness/verification/continuation-md-unconfirmed-repro.ts), [recorded result](../.state/harness/verification/continuation-md-unconfirmed-result.json). Confirmed fields: `validationStatus:valid`, `validationIssues:[]`, `admittedMethods:1`, `readStatus:available`. The fixture and synthetic admission package were removed in `finally`; no real report was read, no actual semantic inventory was touched, and model/target calls were zero.

Relevant control path:

- [Converted ranges](src/h1-staging-source.ts), lines 84–85, 119–122 and 144: `markdown()` retains a `converted_details` range even when it resolves the actual details to an empty/missing marker. `checkFragment()` accepts a nonempty span in that range; the `unconfirmed` label does not trigger the positive-content checks in `describeSource()`.
- [Staging graph](src/h1-staging.ts), lines 139–148 and 156: technical-fact and method checks exclude metadata/private/external availability, but do not reject this `unconfirmed` marker-only evidence.
- [Admission](src/h1-reviewed-bundle.ts), lines 114 and 191: `bodySource()` excludes JSON `unconfirmed` but permits converted `unconfirmed`; the non-metadata/nonzero fragment checks then count the marker as body evidence.

This is a **mechanical content-eligibility false positive**, not a demonstrated bypass of operator approval, Merkle roots, scope, model tools or target authorization. The operator declaration and byte proofs still exist; they cannot make an explicitly absent source section content-bearing.

## Next fix and acceptance checks

Do not let a recognized empty/missing converted section satisfy the body-evidence gate. Track/validate actual content eligibility separately from the heading-plus-marker range, and do not treat `unconfirmed` alone as permission to assert content-bearing support. Keep staging, admission and portable fragment checks consistent. A blanket `unconfirmed` denial could close this repro, but section-level eligibility should also prevent citing a missing details range when another summary section is present.

Required focused controls: this exact fixture must fail source/staging/admission before an available method is delivered; valid converted prose remains admissible; metadata and explicit missing-content accounting remain readable as metadata; private flags, old pinned packages and legacy byte-proof behavior remain compatible. No semantic interpretation or new execution capability is needed to enforce this mechanical distinction.

## Bounded confidence

No additional concrete stale-pin or record-membership substitution defect was confirmed before handoff. This was not an exhaustive review or a fresh full-suite run. The confirmed reproduction above is the actionable checkpoint; broader real-model, live-wire and actual-corpus semantic claims remain outside it.

## Resolved after the original handoff

The converted-content eligibility defect above is fixed by classifying the actual selected section separately from its heading/marker range and declared availability. Empty, recognized-missing and pure external-link sections cannot verify as technical fragments; they may still verify as metadata. Real prose including converted `unconfirmed` content remains eligible. A real summary does not validate absent details. The same check runs in staging, admission rechecks and portable subset verification. JSON/private/metadata rules, valid pins and legacy byte-proof behavior remain compatible; no semantic correctness or new execution authority is inferred.

The actual [post-fix converted-content CLI smoke](../.state/harness/verification/continuation-content-postfix-smoke.json) passed with five staging controls. Marker-only and real-summary/missing-details cases failed with `fragment_proof`/exit 2, and both CLI review attempts failed with exit 1. Valid prose with `description_present` and `unconfirmed` passed staging and actual CLI method previews after genuine synthetic API admission. Missing-content metadata passed staging but API admission rejected it. Two portable subsets verified after original fixture/config/check/bundle cleanup. The original [reproduction result](../.state/harness/verification/continuation-md-unconfirmed-result.json) remains historical and was not overwritten.

Across both continuation fixes, 26 permanent regression cases were added. [Focused verification](../.state/harness/verification/continuation-fixes-focused.json) passed **154 / 0 / 1,031 assertions** across 10 files, exit 0. [Current combined offline verification](../.state/harness/verification/continuation-fixes-offline.json) passed **769 / 0 / 6,451 assertions**, 68 of 71 files, `verification_4867cb4cf6854dd88c9035ac75e9846d`. The three genuine HTTP files (`boundaries`, `denial-evidence`, `integrity`) remain excluded; 743-test and full-mode `EPERM` records remain historical, not current live-wire success. The actual CLI [doctor](../.state/harness/verification/continuation-fixes-doctor.json) is ready, and [input bindings](../.state/harness/verification/continuation-fixes-input-binding.json) preserve source/tests/helpers/package/lock and frozen prompt/raw pointer/snapshot.

The separate [HTTP CLI smoke](../.state/harness/verification/continuation-http-postfix-smoke.json) verifies sealed v2 one-to-one receipt/event reconciliation: the intact report succeeds, while a coherently resealed receipt contradicting unchanged original events fails. Missing/duplicate/orphan events and ID/run identity, role, phase, status, error, `bodySha256` and canonical-actor mismatches are rejected; legacy v1 keeps its weaker assurance.

This continuation did not inspect real report bodies or actual staging output, perform semantic review/admission, rerun full mode, or execute a real target/model/GPU experiment. Active external semantic-agent progress is unknown; earlier zero-record/`not-ready` staging evidence was not rechecked. The original no-global-change statement describes only the historical review: the user's later explicit request changed global `task.agentModelOverrides` for all nine agent types to `openai-codex/gpt-6-astra:max`. No credentials/provider configuration/skills/session/Chrome changes or restart occurred. This assistant-runtime override is separate from harness model experiments.

The [final release manifest](../.state/harness/verification/recovered-source-release-final.json) binds focused/combined/doctor evidence, source hashes, frozen inputs, both passed post-fix CLI smokes and the authorized agent-model settings exception. The synthetic API admissions above do not imply any actual-corpus review/admission. Throwaway post-fix smoke drivers were removed; the original historical repro scripts and JSON evidence remain.
