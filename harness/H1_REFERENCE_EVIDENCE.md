# Portable H1 reference evidence

New H1 research runs using original sources bind `h1_reference_evidence_version=1` and an event before delivering reference context. Explicitly configured [reviewed private bundles](REVIEWED_REFERENCES.md) bind protocol 2; configured [private method IDs](PRIVATE_METHODS.md) bind protocol 3 in the original generation. When a selected original-source read returns an available excerpt, the runtime preserves the original source and provenance under `evidence/h1-sources/<reportId>.<sourceSha256>.json|.md|.txt`. The model still receives only the bounded excerpt, not the whole source snapshot.

`verifyRun` independently checks each applicable successful read against those portable files. It does not rely on the current cache or rerun a model/target. Checks include manifest membership, whole-source SHA256 and optional Git blob SHA1, report/selector identity, source/public-collection basis, rights, JSON wrapper/string pointers, converted MD/TXT identity, exact UTF-8 byte spans, section/normalized/excerpt hashes, text and line coordinates. Invalid decoded Unicode cannot be silently replaced and certified as original text.

A forged excerpt does not pass merely because its own hash, tool receipt, delivery event, and outer manifest were recomputed consistently: its claimed span must still reconstruct from the preserved original source. Source-free generic errors avoid copying report content into diagnostics.

## Assurance boundaries

- Protocol1 reports expose `availableReadsVerified` and `verified-portable-source-excerpt-byte-links` assurance.
- Protocol2 adds `rawAvailableReadsVerified` and `reviewedAvailableReadsVerified`; their total is `availableReadsVerified`, with `verified-source-and-operator-approved-card-byte-links` assurance. Derived views are rebuilt from sealed copied approval bytes, dual record membership proofs, source manifests and original bytes, using the same deterministic whole-field reader. Original paths, current cache and the admitted bundle are not needed to verify the run. Metadata-only/ID policy, mismatched pins, unavailable markers and self-consistent changed facts/fields/cursors fail verification.
- Protocol3 adds `methodAvailableReadsVerified` and verifies private method reads only for Skill+RAG, selected method IDs, the configured pin/private access and every source report's permitted scope. It verifies exact method/source/fragment records, both original/selected membership roots and deterministic private `SKILL.md` bytes before reconstructing whole fields/cursors. `availableReadsVerified` is the raw/card/method total; semantic, upstream and finding-proof flags remain false.
- An unavailable/control/already-delivered response is not counted as a newly verified excerpt.
- Legacy runs without a protocol binding stay reportable as `legacy-context-hash-links-only`, with a null verified-read count. Resuming one does not retroactively certify its old context or overwrite its original sidecars.
- Removing a recorded binding's marker, using an unknown protocol version, or mixing unsupported bindings is rejected rather than silently downgraded.
- Byte identity does not prove report semantics, current HackerOne access, independent publication permission, target vulnerability impact, or model quality. Indexed anonymous collection is host-recorded collection metadata, not independent upstream attestation.
- Target findings still require the separate HTTP/checker/positive-negative-control evidence path. A reference snapshot is never finding proof.

The producer sidecar includes `publicConfirmed`, `knownPublicIndex`, and `collectionTransport` where applicable. Explicit non-public JSON is not exportable. Historical MD/TXT remains a converted reference with no attested original-description/team-summary identity. Raw inputs, shared SQL knowledge tables, and the active OMP installation are unchanged.

## Executed integration

The [real-cache protocol smoke](../.state/harness/verification/h1-reference-smoke-current.json) used one existing TXT reference, the actual pinned SDK, and scripted in-memory model/target transports: protocol1 verified one available read, both seals passed, no finding was proposed, and actual model inference/network calls remained zero. This demonstrates mechanical context/evidence binding, not source interpretation or a live LLM benchmark.

Tests also cover self-consistent forgeries, JSON wrappers/camelCase/summaries, CRLF/Unicode/bounds, private/date/index source policy, MD/TXT headers, source/provenance renaming, Git/rights mismatches, symlinks and genuine pre-protocol resume compatibility.

The [reviewed-card smoke](../.state/harness/verification/h1-reviewed-smoke-current.json) exercised the real CLI and pinned SDK with synthetic source/staging data and scripted model/target transports. One derived read passed protocol2 and both seals after the original staging/package were removed. It used four scripted model callbacks, zero live network/model inference, zero accepted findings and no real-corpus interpretation or admission.

Private method proofs live under `evidence/h1-methods/<result-sha256>.proof.json`. Producer and checker enforce bounded plain JSON, node/depth/UTF-8 serialized size and aggregate decoded bytes before certifying available context. Portable subsets need only one deterministic paired search card per required report, plus explicitly requested records/dependencies; older complete search-variant proofs remain accepted. Card-only subsets from a format-2 bundle omit method/skill data.

The [private three-arm experiment regression](test/h1-private-experiment.test.ts) used the actual SDK/coordinator/controller with scripted model and injected target transport. Baseline/RAG/Skill+RAG produced 2/4/4 callbacks, RAG read one card and Skill+RAG read one method, with separate verified counts and injected-execution labels. This is protocol integration, not actual report interpretation or a live model/discovery experiment. [Private method workflow](PRIVATE_METHODS.md).

The [durable private-method CLI/SDK smoke](../.state/harness/verification/h1-private-method-smoke-current.json), experiment `experiment_ba5589318b434c6891ca7a36488f8c12`, also verified credential-free method preview and all three sealed reports after original staging/bundle removal. It records the same 2/4/4 scripted callback pattern, three injected target observations, no shared SQL creation and zero actual inference/network/accepted findings or real-corpus semantic work/admission.
