# Bounded real-report pilot

25 October 2026. This pilot shows that the harness connects actual source bytes, curation, RAG and reviewed method loading beyond a reference inventory. The vulnerabilities described in the sources were not reproduced with this harness; model discovery performance was not measured. The user's current priority from this point is HackerOne only.

## Data actually acquired

| Source | New complete files | Source/license binding |
| --- | ---: | --- |
| GitHub Advisory Database (`SRC-0020`) | 8 advisory JSON | CC-BY-4.0, commit `dbe4ccda1196a32f340ac2d8bfd1200ee6a9d438` |
| GitHub SecurityLab (`SRC-0021`) | 2 repository README files | MIT within the relevant repository namespace only; commit `c63e6adecf23cd5b23d3df72d32d7c7b41b747ff` |
| HackerOne Hacktivity (`SRC-0027`) | **0** | 4 metadata records; neither report bodies nor report-level reuse rights were established |

The ten actual files total **48,842 bytes**. Canonical commit URLs, SHA256, Git blob SHA1, license and scope README snapshots are in the [acquisition record](research/corpus/report-pilot/acquisition-ghsa.json). The GHSA files cover Next.js, 9Router, Craft CMS, Mailpit, i18next, RustFS, Directus and samlify; the repository READMEs cover polkit and libssh. Escaped `details` inside JSON remain bound to the original file's actual line ranges; no line numbers were invented for decoded Markdown.

**34 original line fragments and 10 extractions** are in the [manifest](research/corpus/report-pilot/corpus-manifest.json). The [independent AI source review](research/corpus/report-pilot/review-corpus.json) approved the exact file SHA256 `9af58998e8cea538ba06f00a1bc91f8c87568b30143e9c0977edc86e45b87d40`. Root causes, versions, preconditions or PoCs absent from the source were not added; narrative/metadata differences such as RustFS and limitations outside HTTP were retained explicitly. This is not human verification; PoCs were not executed and linked external write-ups were not treated as downloaded.

## Actual database and method results

`corpus-plan`/`corpus-import` accepts only bounded project-local files; it defaults to dry-run and uses the shared source/item/document/URL/license/holdout gate, a backup before apply, and a single transaction/FTS update. It does not migrate the schema or publish skills automatically. [Import result](research/corpus/report-pilot/import-result.json): 12 new items, 2 reused items, 10 new documents, 10 new extractions and 4 metadata-only records. The subsequent plan required no new inserts. Backup SHA256: `3f2551b90af171dd47b1fb5df9b83de6b74c60973163d9039949f3e4594ad6a0`.

The current read-only count is **380 sources / 2,651 items / 13 raw documents / 13 extractions / 4 published skills**. The previous 3 OWASP documents and methods remain; the Phase-1 CSV/JSON snapshot of 2,636 items is historical. All 13 extraction human flags are 0; the default human tier and explicit reviewed opt-in are separate gates. The [actual Craft RAG result](research/corpus/report-pilot/rag-duplicate.json) retains its source/extraction binding; general RAG does not serve raw text.

**`skl_report_alternate_object_permissions_v1`** was published from the Craft duplicate and Directus alternate-operation sources: [SKILL.md](harness/skills/report-alternate-operation-object-permissions/SKILL.md). This is a host/analyst adaptation with owned canaries and independent controls, not an exact CVE replay. The [AI review record](research/corpus/report-pilot/method-reviews.json) binds release `52f0acdf59baa793388f29da426addc71b7fbcd7a66ae7b5a5ed91e0847d256b` and artifact SHA256 `33aa772530805d72944a0f99f36dfe12a4def0689736c39948e25523f0af4b75` to exact bytes. The [actual runtime loading check](research/corpus/report-pilot/method-context-verification.json) returned loaded=true/humanVerified=false. No global OMP skill was installed.

## HackerOne and the next development step

The canonical pages for known reports 4082665, 3994056, 3896507 and 4053546 returned only a JavaScript shell. The alternative JSON attempt recorded a DNS/access error; no unobserved 403 was reported. The result was **4 metadata records / 0 complete reports / 0 H1 extractions or skills**. Titles are existing catalog metadata, not verification of report bodies. [Access/terms record](research/corpus/report-pilot/hackerone/acquisition-hackerone.json). No login, GraphQL or access-wall bypass was attempted; the user's browser profile was unchanged.

The user's latest direction is to collect reports first. The complete CSV snapshot of `reddelexc/hackerone-reports` was acquired with **15,049 unique report IDs / 2,035,943 bytes**; commit `e5101f7125e8bde7b092281a4d84ed96322523eb`, Git blob `70db56288caa907ab8881c721d9988ed4db40ba1`. [Index provenance](research/corpus/hackerone/index-provenance.json). This is a complete file snapshot, not all HackerOne disclosures or report bodies. It was not added as content to the main database. The durable queue and actual acquisition come first, followed by the store/format and on-demand harness calls. Complete descriptions, summaries only, metadata, private/blocked states, JavaScript requirements and transport errors will remain separate. The intended flow searches compact cards after observing the target and reads only the relevant source/hash-bound section within budget; raw timelines/avatars/attachments will not fill the context and the same text will not be repeated. New CWE/other-source expansion waits. H1 bodies will not enter the shared licensed corpus or an automatically published method without established report-level reuse rights. This new data path is not yet presented as completed or as having acquired actual report bodies.

## Verification limits

The last completed combined offline suite was **275 passed, 0 failed, 1,486 assertions / 22 files**: [record](research/corpus/report-pilot/final-verification.json). New H1 development is outside that count. A nine-case injected protocol matrix with the actual SDK/host guards also passed; **0 network calls, no actual model inference**. The full-requested run remained environment-blocked/exit3 because the loopback listener returned EPERM; that is not live HTTP success. GPU work is paused; the active OMP, provider/skill settings and running session remain unchanged.
