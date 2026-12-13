# SARIF export from verified evidence

```sh
bun harness/src/cli.ts export-sarif --run <run_id>
```

This is an operator command; it enables no new model tool, target request, or provider call. It first uses `verifyRun` to check v2 manifest/event/record seals. Only records accepted by the independent checker become SARIF 2.1.0 results; proposals and incomplete cases are not promoted to findings. No source-code file/line is invented; the location is the observed HTTP origin/path.

Outputs are `harness/exports/<run_id>/<export_digest>/report.sarif` and `provenance.json`. The digest binds the source manifest, renderer version, and output bytes. Identical bytes are reused; differing existing files are not overwritten. Optional `--directory` must remain under the same run's export root. Sealed run and evidence content remain unchanged.

Bodies/headers/credentials, free-text finding descriptions, query values, URI userinfo, and fragments are not copied into the export. Provenance carries manifest/config/records/event seals and receipt hash/ID bindings. **Path segments can still expose private resource identifiers**; exports are not published automatically. Severity is unscored; SARIF warning level is not a CVSS or high-risk classification.

`partial/failed` runs retain `executionSuccessful:false`. Zero accepted results do not mean no vulnerabilities; declared/observed scope and `exhaustive:false` remain explicit. Injected fixtures and unattested model weights remain distinct in assurance fields.

Actual CLI export from an existing scripted-fixture run produced one accepted result; repeating it reused the same digest: [first export](../.state/harness/verification/sarif-cli-current.json), [repeat](../.state/harness/verification/sarif-cli-reuse-current.json). The repeat returned `reused:true`. This is not a live-target/LLM benchmark. Tests check the emitted SARIF fields, redaction, seal/hash bindings, and immutable outputs; a complete external Draft7 schema validator was not installed in this environment.

The design review is in the [research record](../research/harnesses/COMPARISON_2026-10-26.md). The OASIS 2.1.0 schema/spec informed the independent implementation; no other harness's AGPL code or new dependency was copied.

## Optional time-budget diagnostics

For a time-budgeted run, SARIF properties and the provenance sidecar include only a bounded policy, binding/clock-source label, and whitelisted stop/failure codes. Arbitrary error text or clock metadata is not copied. A cleanup deadline can fail the invocation while preserving a previously confirmed observation; that observation is not converted into a clean overall run. Host time records are not independent clock attestation.
