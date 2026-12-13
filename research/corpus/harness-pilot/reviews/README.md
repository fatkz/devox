# Independent review records for the harness knowledge pilot

`publishPilotSkills(reviewDigest, reviewer)` publishes the pilot's draft skills
as loadable artifacts only when a review record in `reviews.json` proves that
an independent reviewer examined the exact bytes that will be published.

## How a release is reviewed

1. From the project root, import a new pilot once with `bun harness/src/cli.ts pilot`.
   For an existing pilot, `bun harness/src/cli.ts pilot-artifacts` regenerates review artifacts without another DB import. It writes the canonical artifacts
   to `research/corpus/harness-pilot/artifacts/` and records their digests in
   `research/corpus/harness-pilot/artifacts/artifacts.manifest.json`.
   The `releaseDigest` in that manifest is the digest of the whole release.
2. Read every `artifacts/<skill-slug>.SKILL.md` file and the citations in its
   `## Provenance` block. Each cited fragment id resolves in
   `research/corpus/harness-pilot/fragments/fragments.json`, where the exact
   line span and its SHA-256 are recorded.
3. Write a review record into `reviews.json`:

```json
{
  "schema_version": 1,
  "kind": "harness-knowledge-pilot-reviews",
  "reviews": [
    {
      "reviewId": "rev-0001",
      "reviewer": "<reviewer identity>",
      "decidedAt": "2026-10-25",
      "releaseDigest": "<releaseDigest from artifacts.manifest.json>",
      "skills": [
        { "skillSlug": "pilot-bola-object-authorization", "artifactDigest": "<per-skill digest>" }
      ],
      "note": "what was checked and what was found"
    }
  ]
}
```

4. Publish: `publishPilotSkills(releaseDigest, reviewer)`.

## What the gates check

- the release digest matches a recorded review by that reviewer;
- the stored draft row still equals the curated draft;
- every supporting extraction exists, still matches the curated text, and its
  source, document, licence and quarantine state satisfy the same rules the
  knowledge reader applies;
- every per-skill artifact digest equals the digest of the bytes the function
  is about to write;
- a release is published as a whole: one failing skill refuses the release.

The supplied release digest is recomputed from the exact complete artifact
set. Every artifact also binds the full extraction specification and pinned
corpus manifest, including fields not printed in the method procedure.
Validation, file/binding writes and promotion share one SQLite immediate
transaction. The audit JSON is a pre-COMMIT publication intent; only committed
catalog status plus the runtime review binding establish loadability.

The non-human `reviewed` tier also requires the database-adjacent
`<database>.skill-reviews.json`. It verifies the exact skill, extraction and
source/item/document snapshot, current review record and published artifact
bytes under one read snapshot. A changed or revoked record refuses loading.
These local hashes are not signatures against a malicious local writer.

## Current decision

Three methods were independently AI-reviewed and published under release
`ca5fbb87c2019f1ce341f6603160ed8f74388e744a533d5c6f33eff099454407`.
The older `4875642b...` release was not approved. The reviewer required and
rechecked AI-assisted authorship wording, conditional two-account source
context, ASVS 8.2.4 at both session boundaries, and status-independent
protected-data/state semantics labelled as host policy. The primary agent
recorded the read-only reviewer's decision in `reviews.json`; it is not a
human-verification claim. Runtime/test coverage limits are in
`harness/UYGULAMA_DURUMU.md` from the project root.

## What publication does not claim

Publication sets `omp_skills.status` to `published` and writes
`harness/skills/<slug>/SKILL.md`. It does **not** set
`knowledge_extractions.verified_by_human`; that stays `0`, because no human
verified the extraction text itself. The knowledge reader therefore still
refuses these skills under its default `human` tier, and serves them only
under the explicit `reviewed` tier, where the emitted context states
`provenance.human_verified: false` and
`provenance.review_basis: independent-review-without-human-verification`.
