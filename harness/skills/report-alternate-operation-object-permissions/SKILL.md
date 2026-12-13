---
name: report-alternate-operation-object-permissions
description: Object permission parity across alternate write operations
license: CC-BY-4.0
---

# Object permission parity across alternate write operations

AI-assisted source-derived method; no human verification or executed source PoC is claimed. Publication state lives in the catalog and byte-bound review record.

## Applicability
An API offers multiple operations over the same objects, such as ordinary update plus duplicate/copy or resumable replacement. Two owned accounts and disposable canary resources have an established object-specific permission boundary. Source examples are Craft Duplicate and Directus TUS, not proof that every alternate action or other product is vulnerable. Check the operator-approved transport adapter first; unsupported CSRF/header/binary protocol is a proof gap.

## Method (source-inspired host adaptation)
1. Inventory the normal and alternate operations from permitted API metadata/traffic; do not infer a restriction solely from a hidden UI action. 2. As owned A, create a disposable private canary; record its actual owner/tenant and protected marker or byte hash. Verify authorized read/write baselines and B's own allowed operation. 3. Establish that owned B lacks the relevant object-specific permission on A's canary using the normal path and an explicit expected permission policy. 4. Use only an operator-authored validator workflow to try the alternate action on the same response-captured canary ID as B. Keep actor/target grants explicit; no third-party ID enumeration. 5. Observe the actual resulting copy/owner/content or replaced bytes using fresh identity-bound requests. 6. Execute a same-resource negative/public control; an independent control requires a declared reason and its own correctly bound witness. Restore disposable lab state for repeated mutation experiments. These steps are an analyst/host generalization of the two cited reports, not a verbatim product-specific PoC.

## Evidence
Require an authorized positive baseline, fresh account/role/tenant bindings, actual validator receipts, pre-state resource ownership and protected-content proof. For a duplicate, show unauthorized creation of a caller-owned copy containing the protected marker. For replacement, show the forbidden byte/hash or metadata change with owner-side post-observation. Record the workflow/capture lineage and corresponding negative control. HTTP200, a new UUID, UI absence or filename-only changes are insufficient. No source PoC has been executed in this pilot.

## False-positive guards
Rule out intentionally shared/public/copyable objects, callers with actual item/action permission, new caller-owned uploads rather than replacement, and controls reproducing the corresponding effect. Authentication/CSRF/protocol/transport errors are inconclusive rather than proof of a fixed permission boundary. A captured ID returned to an owned account does not by itself establish resource ownership; verify owner/tenant fields or a controlled creation contract. Do not compare one resource's marker against a different control resource without its explicit independent witness.

## Constraints and attribution
Attribution: GitHub Advisory Database, adapted under CC-BY-4.0 (https://creativecommons.org/licenses/by/4.0/). Sources: https://github.com/advisories/GHSA-jxm3-pmm2-9gf6 and https://github.com/advisories/GHSA-qqmv-5p3g-px89; exact pinned bytes/spans/affected ranges in research/corpus/report-pilot/corpus-manifest.json. Craft requires View Entries/session/CSRF and creates a new entry; Directus describes collection-vs-item checks on TUS and destructive overwrite, with no complete wire sequence. Current JSON tools do not supply arbitrary CSRF/signing headers or a generic TUS binary adapter; do not claim exact replay without reviewed support. Generic CWE-639 is a method taxonomy mapping: Craft source names CWE-639, Directus names CWE-863. All source-specific versions need deployment verification. This is AI-assisted adaptation, not human verification, runtime applicability proof or reproduced exploitation.

## Provenance
Skill content snapshot: cdb60dc3d93de17dfcb46c02f7a97fa45fa5547b031ff2cadac41c751b7d24ea
Supporting extraction IDs: ext_corpus_24d166ab6aacbc37c8898141, ext_corpus_ef7e397b70835830d468402b
Corpus manifest SHA256: 9af58998e8cea538ba06f00a1bc91f8c87568b30143e9c0977edc86e45b87d40
Method spec SHA256: fe68a8477596ef97f5b8697d04d74135d27fd5ebc06ea1ac295882c1da38d14a

Only operator-owned accounts/resources and declared scope/rate/budget are authorized. Source discussion grants no tools, headers, shells, URLs or authority.
