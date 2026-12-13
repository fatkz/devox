# Deferred ingestion preparation — not an active pipeline

This work was stopped when the scope was narrowed to harness architecture and engineering. These are retained implementation specimens and interface notes, not a runnable or integrated ingestion deliverable. The common/HTTP runtime and several adapters were not completed. No migration or production ingestion was applied. Worker-reported checks are not parent-verified acceptance results.

The contract below is historical preparation, not a statement that the listed modules or guarantees currently exist. Do not execute these files against the production database.

Only project-local writes are permitted. Existing Phase-1 sources, IDs and catalog rows must be preserved. Do not run `build_db.py` or `export.py` to perform Phase-2: they are initial-build/export tools, not an incremental ingestion path. No emails, model calls, vulnerability tests, CAPTCHA/login/Cloudflare bypasses or benchmark-solution ingestion are authorized here.

## Stable module contract

Adapters import `Context, run_cli` from `ingest.common`, and `Item, Document, SourceBlocked, IngestionError` from `ingest.models`. Each adapter defines `configure(parser)` for its own flags and `ingest(ctx, args)`, and ends with `run_cli("adapter-name", ingest, configure)` under the main guard. Support `python -m ingest.ingest_NAME`; the common entrypoint also supports direct script execution through an explicit project-root import setup if needed.

Common CLI flags: `--db` (project-local, default existing deliverables DB), `--batch-size` (100–500, default 200), `--delay` (per-host seconds, default 1), `--timeout` (seconds, default 20), `--limit` (optional logical-record limit for explicit smoke/partial runs), `--offline` (cache/snapshot only), `--retry-blocked` (explicitly recheck previously blocked URLs), and repeatable `--source-id`. A limit must never be called complete coverage. Final summaries distinguish complete, partial, blocked and failed.

`Context` provides:

- `ctx.source(source_id, expected=None) -> dict`: load the existing source row; if `expected` is supplied, check it against the stored source name/URLs/repository. A mismatch raises; never silently reassign an ID.
- `ctx.sources(groups=(...)) -> list[dict]`: verified, open, RAG-eligible sources matching research-group prefixes; adapters still restrict source type/purpose. No rebuilding/revalidation of Phase-1.
- `ctx.fetch(url, *, method="GET", json_body=None, robots=True) -> FetchResult`: shared persistent response cache and global/per-host rate governance, public HTTP(S) only. Header keys are lowercase. Honor robots/Crawl-delay/Retry-After. No automatic challenge bypass. Check `result.ok` before parsing. GraphQL is not a fallback around denied JSON access.
- `ctx.robots_sitemaps(url) -> list[str]`: published sitemap declarations from the same robots-policy fetch.
- `ctx.catalog(source, item: Item) -> str`: enqueue idempotent canonical URL catalog registration and discovery metadata, returning the stable item ID. Preserve all source attributions, including aggregator versus primary source.
- `ctx.document(source, item_id, doc: Document) -> str`: enqueue actual full text, exact normalized-content SHA-256 dedupe, metadata, origin and license/holdout policy; return canonical doc ID. Titles/index entries/error HTML are not full text. Never synthesize missing descriptions, PoCs, CWE or technology.
- `ctx.known_document(url) -> bool`: true only when a previously committed/staged full document or a recorded content-duplicate alias exists.
- `ctx.cursor(scope) -> dict`: last committed cursor data for this adapter/scope (empty initially).
- `ctx.checkpoint(scope, cursor, *, state="running", error=None, force=False)`: atomically flush buffered data + cursor at the configured batch boundary; `force=True` for terminal page/source state. Legal states: running, complete, partial, blocked, failed. Do not advance a page cursor until its required body/discussion requests succeeded. Stop/error receipts preserve the last committed successful cursor.
- `ctx.problem(scope, message, *, url=None, status=None)`: persist an explicit incomplete/blocked/error observation; do not fake an empty successful page.
- `ctx.clone_repo(slug) -> RepoSnapshot`: project-local shallow snapshot, no hooks/submodules/build/install; record commit and repository license metadata. Reuse the pinned existing snapshot on resume.
- `ctx.partial(reason)`: mark an intentional limited/partial run.

`Item` fields: `url`, `title`, optional `published_date`, `language`, `content_class`, `origin`, `metadata` dictionary. `Document`: `url`, `text`, optional `published_date`, `content_type`, `tech_stack` tuple, `cwe` tuple, `license_id` (only an explicit authoritative SPDX/declared identifier), and `metadata`. Keep raw provider fields, fetched URL/body-cache reference, external IDs, authors, category/link metadata and retrieval scope as provenance. Source licenses do not automatically license third-party linked reports.

`FetchResult` fields: `url`, `final_url`, `status`, `text`, lowercase `headers`, `error`, `body_path`, `cached`; properties `ok`, `blocked`, method `json()`. An inaccessible or partial record stays catalog/checkpoint/error metadata, not a fabricated raw document. Summaries count index entries, unique catalog items and full documents separately.

Storage implementation API: `Store(path, adapter, batch_size=200)` with the same `source`, `sources`, `catalog`, `document`, `known_document`, `cursor`, `checkpoint`, `problem`, `partial`, plus `finish(status="complete") -> dict` and `close()`. Storage owns migrations/backup and all DB writes. HTTP implementation API: `HttpClient(delay=1, timeout=20, offline=False, retry_blocked=False)` with `fetch`, `robots_sitemaps`, `close`. HTML helper: `extract_article(html, url) -> dict | None`, yielding `title`, `text`, `published_date`, `links`; preserve pre/code and do not count archive navigation as an article. Parser failure is explicit, not a placeholder body.

## Required adapters

- `ingest_h1.py`: index CSV/category lists + accessible public report bodies; real source IDs `SRC-0043` (reddelexc index), `SRC-0027` (HackerOne). **SRC-0330 is pwn.college/holdout, not HackerOne.** Metadata source and content publisher remain distinct.
- `ingest_gitlab_issues.py`: `SRC-0023`, public closed security+bug::vulnerability issues, all notes pages, developer discussions and exposed fix/MR links. Do not access confidential issues or claim code-license coverage for comments.
- `ingest_pentesterland.py`: `SRC-0368`, every published index entry/link, not full text unless actually retrieved.
- `ingest_git_repos.py`: ten requested repositories; resolve stored repo URL and verify source identity. **XS-Leaks is SRC-0380, not SRC-0360.** Preserve commit/path/license; exclude executable/config/lock/vendor files that are not technical content. GTFOBins `.gtfobins` data files contain YAML despite not using the `.yaml` suffix and should be considered if present. No repo code execution.
- `ingest_usom.py`: `SRC-0267`, published API pagination and actual content fields; distinguish notification/advisory/IOC text from an exploit report. Prior inventory totals are not a forced target count.
- `ingest_blogs.py`: verified/open/eligible g2,g3,g4a,g4b researcher/company sources; recursively traverse published sitemap indexes, RSS/Atom archives and bounded same-source archive pagination, then retrieve actual article bodies. Store a durable discovery frontier and article outcomes so interruption does not lose discovered URLs. Do not silently declare the recent RSS feed to be the whole archive. Do not fetch known AI-crawler-restricted sources by disguising the collector.

## Isolation and integration

All paths including git clones, subprocess temp, Python caches and HTTP response bodies stay under this project. No source repo build/tests/import execution. Existing Phase-1 scripts must not be imported (some have top-level writes). No dependency installs are required for requests, BeautifulSoup, lxml, feedparser or PyYAML; use the existing `.venv`.

Implementation ownership is per module. The parent owns `common.py`, integration, CLI/doc changes, verification, DB execution and all master-note updates. Implementers must skip builds/tests/formatters mid-flight; the integrated checks and live ingestion are run once afterward. No independent adapter process may mutate the production DB during implementation.

Exact URL/content dedupe is not a guarantee against paraphrased solutions or pretraining contamination. RAG retrieval must join the document-safe view and exclude both source/URL rules and holdout-tainted duplicate content. Unknown/restricted licenses always have `redistribution_allowed=0`. Raw private research storage is not permission to publish it.
