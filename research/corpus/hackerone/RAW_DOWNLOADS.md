# Raw source handoff

26 October 2026 (Europe/Istanbul). The current archive contains **15,485 unique report IDs, 131,043,928 original source bytes and 140 verified batches**, in 10 source groups from seven repositories. Acquisition, format checks and cache ingestion are mechanical; no report interpretation or method extraction was performed.

| Source group | Format | Files | Source bytes | Batches |
|---|---|---:|---:|---:|
| `mirror` | JSON | 10,520 | 94,498,021 | 84 |
| `markdown-mirror` | Converted Markdown | 2,205 | 4,308,084 | 18 |
| `text-mirror` | Historical TXT | 1,155 | 1,832,829 | 10 |
| `additional-json-mirror` | JSON | 1,117 | 23,388,978 | 18 |
| `text-mirror-extra` | Historical TXT | 157 | 190,839 | 3 |
| `recovered-json-mirror` | JSON | 257 | 5,270,302 | 3 |
| `andyyswoo-json-mirror` | JSON | 5 | 127,541 | 1 |
| `tamilanmkv-json-mirror` | JSON | 54 | 1,164,427 | 1 |
| `recovered-json-mirror-extra` | JSON | 8 | 136,178 | 1 |
| `andyyswoo-json-mirror-extra` | JSON | 7 | 126,729 | 1 |

[Current pointer](raw-download-latest.json) → [immutable recovery snapshot](raw-download-recovery-final.json), SHA256 `69930173ae975b4d97a2cabf7920fe4a641b8b23216b4854131f75e8ea5d1657`. The promoted pointer has `proposed:false`, `actualLatestPointerUpdated:true` and SHA256 `2f0049b708109e0ddefa2d9051c4dd71383c3b9bb6b225617ae9022a3b366b05`. [Promotion evidence](../../../.state/harness/verification/recovered-pointer-promotion.json).

Of the primary CSV's 15,049 IDs, **14,985 are archived and 64 remain `not_downloaded`**: [current pending list](archive-pending-primary-after-recovery.json). Another **500 archived IDs are outside that CSV**: [outside-index list](archive-outside-primary-after-recovery.json). Neither the CSV nor these selected mirror trees establish a complete HackerOne platform inventory. Pending is not an inferred private/404/HTTP status.

## What the recovery contains

The five new groups add **331 disjoint IDs / 6,825,177 source bytes**: 316 from the prior pending frontier and 15 outside the primary index. Every new JSON has a mechanically verified matching ID, explicit top-level `public:true`, exact UTF-8 size, Git blob SHA1 and SHA256. New source field availability is **201 nonempty reporter-description fields and 130 summary-only records**; a source file or summary is not a complete original report, PoC, attachment set or current upstream-access proof.

The JSON source policy now permits five closed repository/path contracts: the existing `zzzteph/bugbounty-monitor` and `ramosslyz/hackerone_reports_downloader`, plus:

- `zeroc00I/AllVideoPocsFromHackerOne`: `jsonReports/<id>.json`, commit `effc44aeb80630e3300ee57a7389269fe78dc8dc`, tree `16af3ed629e3702e903f344b8b64c905c24fd95e`.
- `AndyYSWoo/CS269I-Cybersecurity`: `data/json/reports/<id>.json`, commit `5edc7581765bf6fb893eaf90acd66db57571de28`, tree `826f6cc314078869758482ca17d622c491b8fd24`.
- `tamilanmkv/HackeroneAllDIsclosedRepots`: `jsonReports/<id>.json`, commit `c361ca488e48bf7d43da6ea8e8fcbf3b7f1e6085`, tree `29087b03a7344fa5a174539fd969e9e2eeec4f46`.

The three new contracts accept only flat matching-ID JSON with literal `public:true`; wrappers or alias-only disclosure flags do not grant body access. Markdown/TXT retain their separate historical converted-source contracts.

Each new directory contains immutable acquisition, format, source-record, manifest and batch evidence. Examples: [257-record acquisition](recovered-json-mirror/acquisition-result.json), [its mechanical format contract](recovered-json-mirror/format-contract.json), [Andy main](andyyswoo-json-mirror/acquisition-result.json), [Tamil main](tamilanmkv-json-mirror/acquisition-result.json), [outside-index eight](recovered-json-mirror-extra/acquisition-result.json), [outside-index seven](andyyswoo-json-mirror-extra/acquisition-result.json).

## Raw format and cache integration

The JSONL `body` field is original source text. Frame records on **LF only** and parse JSON; `splitlines()` also splits literal Unicode separators inside data. Preserve original UTF-8, BOM/CRLF and escaped JSON semantics. Recovery report strings were transferred as `apply_patch` JSONL data or canonical Base64 data, never interpolated into executable shell text, and were never executed. [Transfer provenance](../../../.state/harness/verification/recovered-raw-transfer-provenance.json).

Actual cache plan `h1ingest_907f4c1b133c483dbb5617f0e1f49be6` completed and resumed **15,485 rows / 140 batches**: 331 imported, 15,154 reused, zero skipped/state updates. The cache now has **11,968 JSON and 3,517 converted records**. [Import](../../../.state/harness/verification/recovered-cache-import.json), [completed resume](../../../.state/harness/verification/recovered-cache-resume.json).

The post-check verified all **63,034 prior cache files byte-identical**, every new record's source/manifest/Git/public/rights links and metadata-only body denial for all 331 new IDs. [Verification](../../../.state/harness/verification/recovered-cache-verification.json). Cache ingestion made zero network/model calls and no semantic/staging/shared-SQL changes. Acquisition's source-network traffic is separate from that local ingestion result.

## Preserved history and limits

The original [15,154-record snapshot](raw-download-resume-final.json), SHA256 `2cf3da731279d608cb05467ab22a4598a0a56b1cf919e47c337a0c04bdcc3d66`, all prior source files and the [380-ID frontier](archive-pending-primary-after-resume.json) remain immutable. The [old pointer backup](raw-download-previous-2cf3da731279-pointer.json), [1,497-ID frontier](archive-pending-primary-final.json) and older acquisition evidence remain historical. Fields saying “pointer unchanged” or “not updated” inside immutable collection/proposal artifacts describe their creation time; the separate promotion record describes the later approved update.

All report reuse rights remain unestablished/private-reference-only. Default access is metadata-only; none of these rows becomes shared licensed SQL content or a published skill. Latest primary privacy/denial and source-revision checks remain enforced. Raw recovery did not perform report interpretation, target/PoC testing, model inference, GPU work or active OMP changes. The earlier [direct access attempt](resume-access-20261025T211655Z.json) recorded DNS failure and zero HackerOne HTTP requests, without inventing 403/private/404 status.
