# HackerOne source archive — historical acquisition checkpoint

This document preserves the earlier three-repository acquisition milestone. The current ten-group/seven-repository archive and promoted cache contain **15,485 IDs / 131,043,928 bytes / 140 batches**, with **64 primary-index IDs pending**: [RAW_DOWNLOADS.md](RAW_DOWNLOADS.md). The 331 recovered IDs comprise 201 source description fields and 130 summary-only records, not 331 complete original reports. [Recovery snapshot](raw-download-recovery-final.json), [promotion evidence](../../../.state/harness/verification/recovered-pointer-promotion.json). The historical counts below are not the current pending frontier.

26 October 2026 (Europe/Istanbul). Background acquisition completed all planned files from three selected public mirrors: **10,520 original JSON +2,205 converted Markdown +1,155 historical TXT =13,880 unique report IDs**. This does not establish a complete download of every HackerOne report.

| Source | Verified files | Content state |
| --- | ---: | --- |
| `zzzteph/bugbounty-monitor` |10,520 JSON |8,000 descriptions,2,520 summary-only |
| `ajaysenr/HackerOne-Disclosed-Reports` |2,205 Markdown |1,980 with text in the description section;225 program-summary-only |
| `aldaor/HackerOneReports` |1,155 TXT |1,155 source `Summary:` texts;2 external-link-only |

**57 Markdown description sections contain only text tokens starting with URLs.** This raw-pattern count is not URL-validity verification. The runtime's stricter URL-only classification is separate. Linked pages were not downloaded. The `No vulnerability information available` placeholder in 225 files was not counted as a description. JSON `public:true` is a mirror-snapshot field, not verification of current HackerOne access.

A TXT source `Summary:` can contain copied full-report Markdown or a short program description; it is not claimed to be an original HackerOne JSON field or a complete report. All TXT files had the same eight metadata headers and a canonical URL bound to the source ID. Dates/timezones and current public status were not inferred from those headers.

Each file was independently reverified against the pinned commit/tree manifest's path, UTF-8 byte count, and Git blob SHA1. **100,638,934 original source bytes** are retained in 84 JSON,18 Markdown, and 10 TXT durable batch files. No hash/size/ID mismatch or unresolved acquisition error remained. The initial `UNKNOWN` connector error cleared after one delayed retry of the same blob; no HTTP-status/rate-limit explanation was inferred.

- [Combined acquisition evidence](archive-acquisition-final.json)
- [JSON verification and batch hashes](mirror/final-verification.json)
- [Markdown verification and batch hashes](markdown-mirror/final-verification.json)
- [Markdown section/placeholder audit](markdown-mirror/content-availability.json)
- [TXT verification and batch hashes](text-mirror/final-verification.json)
- [TXT source format and two actual header examples](text-mirror/format-contract.json)
- [1,497 primary-index IDs awaiting a source at this checkpoint](archive-pending-primary-final.json)

At this checkpoint, **13,552 of the primary CSV snapshot's 15,049 IDs** were covered and **1,497 bodies remained pending**. These IDs were not individually measured as private,404, or blocked. Another 328 JSON-mirror IDs were outside the primary CSV; other Markdown/TXT IDs were not automatically expanded. The complete CSV itself does not guarantee all platform disclosures. The earlier [2,652-ID list](archive-pending-primary.json) remains a historical snapshot preceding TXT acquisition.

JSON commit: `dcdc54e3b851c6d8d30f2093aeb34be086391f63`; Markdown commit: `d2390fcddba94e9566326261ba2db40ee7b985af`; TXT commit: `1e71d1e9ac68e9adc923fe9bbd809aac776befe3`. These are secondary mirror sources; canonical report URLs and provenance remain preserved. Report-level reuse rights have not been established, so these files are private project-local references, not shared licensed knowledge-base content or automatically published skills.

The final gap search at this milestone was limited to three repositories. Beyond the TXT source, `InsiderPhD/hackerone-reports` contained metadata only, and `abid-lohan/dataset-hackerone` contained metadata/generated Hacktivity summaries; neither counted as an additional original-body source. [Source-review record](gap-lookup.json). No further source expansion occurred at that milestone.

No PoC, target test, authentication/access-barrier bypass, attachment/image/timeline acquisition, AI-generated skill/wordlist ingestion, GPU, or model inference was performed. Active OMP, provider settings, and the running session were unchanged. Raw acquisition and verified harness-cache ingestion are separate operations.
