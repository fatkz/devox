# Method planning, observed coverage, target state and field evidence

25 October 2026. The GPU plan is suspended at the user's instruction; this work ran on the CPU in the separate project-local harness. The installed OMP and provider settings were not changed.

## Four added capabilities

| Capability | New behavior | Acceptance limit |
|---|---|---|
| `method-plan` | Ranks reviewed methods with reasons based on application features | Operator declarations and metadata heuristics; not proof of applicability or automatic selection |
| `coverage --run` | Endpoint/method/actor/tenant observations and missing combinations from receipts | Only observed, in-scope functional-response endpoint variants; not complete scope coverage |
| `targetState` | Compares selected fields before/after a run and at trial starts | Selected HTTP observations; not reset, atomic snapshot or continuous state guarantees |
| Versioned witness | Checks BOPLA/data/state conditions using combined `exists` + `equals` predicates | Requires an explicit operator invariant and executed positive/negative controls |

## Method planning

```sh
bun harness/src/cli.ts method-plan --config harness/examples/compare-owned-api.json --features object-identifiers,multi-tenant,field-authorization --limit 3
```

Supported declarations: `object-identifiers`, `privileged-functions`, `multi-tenant`, `field-authorization`, `multi-step-workflow`, `session-authentication`. `--technologies Express,PostgreSQL` is only a metadata hint; it is not compatibility or affected-version evidence.

Candidates pass the existing KnowledgeCatalog gate: source/item/doc/URL holdout, license, supporting extraction and human/reviewed tier requirements remain in force. An AI-reviewed method is not admitted without explicit `reviewed` opt-in; artifact/content/review bindings are reread. Draft/withdrawn/unsafe records are not recommended. The full context digest of the final ranked list is computed; runtime must still repeat admission. Config, tool authority and publication are unchanged; method text is not included in the output. Baseline returns `disabled` without opening the DB.

The actual CLI recommended ASVS authorization and BOLA methods from the existing pilot; `selectedForExecution:false`, **0 model/target calls**. No new corpus or model-extraction work was performed. [CLI record](.state/harness/verification/state-method-20261025/cli-final.json).

## Observed coverage

```sh
bun harness/src/cli.ts coverage --run run_056753e2e39b4264b85cfdf3946e5654
```

Identity checks, research, case validation, target-state checks and unverified identity bindings are counted separately. The output shows whether an observed endpoint actually produced a response for every declared actor; endpoints are not invented from path prefixes. Query values and body/header/credential tags are excluded; exact query variants are distinguished by hash.

Identity establishes an actor only when its recorded URL exactly matches the declared target + identityPath and passes scope/method and receipt body/phase/generation/tag chain checks. An identity record from another origin/path/query or outside scope cannot prove identity for a different probe. Coverage's second read snapshot is bound to the verified manifest and records digest.

The actual CLI reread the earlier real HTTP lab record: **23 receipts = 10 identity + 13 validation**, eight observed endpoint variants, seven functional-response variants and **16 missing actor combinations** within those variants only. Researcher requests were zero; this record validates operator recipes. As V1 evidence, it explicitly carries provisional/legacy assurance. No new HTTP traffic was sent.

Exact paths, query parameter names and declared user/tenant/role information remain in the local report; this output is not a universally redacted sharing package. Additional redaction is required before external sharing.

## Target state contract

New example: [compare-owned-api-state.json](harness/examples/compare-owned-api-state.json). The operator must select actual release/dataset indicators from their own API:

```json
{
  "targetState": {
    "schemaVersion": 1,
    "id": "operator-owned-lab-state",
    "revision": "1",
    "observations": [{
      "name": "build-and-dataset-revision",
      "request": {"target": "owned-api", "actor": "owner", "path": "/meta/state", "method": "GET"},
      "expectStatus": [200],
      "expect": {"/fixture": "operator-owned-lab"},
      "fingerprintPointers": ["/build", "/datasetRevision"]
    }]
  }
}
```

There must be 1–8 observations with 1–32 distinct pointers each; GET and successful status are mandatory. Selected JSON values are limited to 64 KiB per observation. Missing and null are distinct; object key order is canonical, while array order is meaningful. The hash includes the stable request/actor identity and selected values; it excludes runId/receiptId/generation/time/per-run credential tags. This metadata and the actual body/identity receipt bindings are sealed separately.

The controller enforces the contract **before the SDK/model phase** and after completion through the same broker. An authenticated observation consumes two target requests, identity+GET; an anonymous observation consumes one. Before+after checks count against the normal run quota and shared RPS; there is no separate budget bypass. Scope/encoding/redirect/complete-body/JSON/identity/pointer/status errors close the gate. Failed identity-only phase receipts are also retained.

The first trial's before fingerprint is journaled as the baseline. If a later trial starts differently, it stops before model work; after drift makes the trial unusable and stops the rest of the experiment. Valid sealed usage/token/reservation observations are preserved; total usable comparison cost remains uncertain.

`verifyRun` recomputes selected values from the actual receipts. It also checks current-generation before/work/after order and that after HTTP occurred after the final model/checker/tool/normal HTTP work; a late label on an older response is insufficient. Resume history is separate; early failures do not carry old state metadata into a new generation.

The actual CLI planned nine trials with the new contract: [experiment_fd7440e60aaa41b8b403ad30d6611584](harness/experiments/experiment_fd7440e60aaa41b8b403ad30d6611584/plan.json). Each trial requires at least four observation/identity requests within the normal target quota. Planning made **0 model/target calls** and was not presented as actual target-state observation.

## BOPLA and combined evidence predicates

The old `{ "pointer": "/secret", "equals": "marker" }` JSON form is preserved. New example: [owned-field-authorization.json](harness/examples/owned-field-authorization.json).

```json
{
  "schemaVersion": 1,
  "all": [
    {"op": "equals", "pointer": "/owner_id", "value": "owned-owner"},
    {"op": "exists", "pointer": "/private_note"},
    {"op": "equals", "pointer": "/private_note", "value": "operator-defined-private-marker"}
  ]
}
```

All 1–16 predicates must hold. The parser rejects unsupported/mixed schemas/operations/fields, non-JSON values, cycles, accessors, prototypes, sparse arrays and nonfinite values. Definition/selected JSON is limited to 64 KiB, depth 32 and 8.192 nodes. Only own JSON fields are used; missing is not null; object equality is canonical and array order is meaningful. No eval/regex or model-supplied code execution is involved.

`exists` denotes structural presence even for null/false/0/empty string. Alone it does not prove sensitivity, impact or severity. The example therefore also requires equality with an actual protected marker. Positive controls and an actual negative/public control still execute; data in a 401/403 body is not erased by its status code. Fresh actor/generation checks are now computed after all negative controls are added.

## Verification, review and scope

Latest combined offline run: **137 passed, 0 failures; 516 assertions; 11 files**. [combined-final.log](.state/harness/verification/state-method-20261025/combined-final.log).

- Synthetic target-state and checker records used actual SQLite/RunStore/ledger/verifier components; these are not live HTTP/model results.
- An initial state difference blocked the second trial's model work; known token observations survived after drift. With missing credentials, the **actual controller** stopped before SDK/model/target dispatch; model attempts and receipts were zero.
- The actual checker verified leak, 403 leak, fixed, public-negative, missing-field and stale negative-binding scenarios with the new witness. [checker-witness.log](.state/harness/verification/state-method-20261025/checker-witness.log).
- Method-plan, coverage, state compare-plan and field config inspect exited 0 in the actual CLI; total new model/target calls were zero. [cli-final.json](.state/harness/verification/state-method-20261025/cli-final.json).
- During the first focused 32-test run, a source file was edited while the run was in progress; one comparison trial became unusable (31 passed/1 failure). That run was not treated as fixed-backend verification. After source freeze, the 38/0 and final 137/0 runs passed; the first log was preserved too.
- Independent read-only cross-review found identity URL provenance and state chronology gaps; these were fixed and covered by regressions. Method recommendations were not promoted into compatibility/coverage claims. Witness/checker integration was also reviewed in source; no human validation or whole-harness certification is claimed.

Initial source snapshots, diff and final hashes are in the [verification directory](.state/harness/verification/state-method-20261025/source-manifest.json). The working root is not a Git repository; no commit history was invented. The pilot release, DB schema, OMP pin and installed/test OMP are preserved. No GPU/paid-model/bulk-ingestion/email action occurred. Current full HTTP/lab/three-profile SDK smoke checks still need a separate run in an environment that permits loopback listening.

Next tasks are in [harness/YOL_HARITASI.md](harness/YOL_HARITASI.md): class aliases/taxonomy, response-bound multi-step workflows, controlled reset, API discovery inventory and session lifecycle.
