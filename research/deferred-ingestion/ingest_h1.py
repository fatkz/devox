"""Phase-2 ingestion for HackerOne Hacktivity.

Two Phase-1 sources are involved and they are kept distinct:

``SRC-0043`` - ``reddelexc/hackerone-reports`` (third-party *discovery index*).
    A shallow snapshot of the repository is taken with :meth:`Context.clone_repo`
    and read locally: ``data.csv`` (the flat report index) and the
    ``docs/tops_100``, ``docs/tops_by_bug_type`` and ``docs/tops_by_program``
    markdown category lists.  Every entry is registered as a *catalog* item with
    its index provenance (program, upvotes, bounty, reporter chosen
    ``vuln_type``, category lists).  Index entries are metadata only - they are
    never stored as report bodies.

``SRC-0027`` - HackerOne Hacktivity (the *primary publisher*).
    The public ``https://hackerone.com/reports/<id>.json`` document of a
    disclosed report is fetched and stored as full text, but only when the
    program actually disclosed something.  HackerOne reports come in two
    flavours and the adapter keeps them apart:

    * ``visibility == "full"`` - the reporter's own description
      (``vulnerability_information``) is public.  This is the real report body.
    * ``visibility == "no-content"`` - the disclosure is *limited*: only the
      team/researcher summaries (or nothing at all) are public.  Whatever text
      exists is stored and flagged as ``limited_metadata``; nothing is padded
      or invented to make it look like a full report.

The public Hacktivity GraphQL endpoint is used for two things only, both
through queries taken verbatim from the live web client bundle
(``/assets/static/app-*.js``), and both through :meth:`Context.fetch`:

* ``HacktivitySearchQuery`` - the paginated public report index
  (``CompleteHacktivityReportIndex``).  It is *not* used as a fallback around a
  denied ``/reports/<id>.json`` response.
* ``GetCweQuery`` - the public weakness taxonomy, used to translate a report's
  internal ``weakness.id`` into an authoritative ``CWE-n`` identifier.
* ``FetchActivitiesByReportIdForRunAutomationModal`` - the public activity
  timeline of a single report, used as PoC/discussion evidence when enabled.

Usage::

    python -m ingest.ingest_h1                       # full run
    python -m ingest.ingest_h1 --index-only          # catalog stage only
    python -m ingest.ingest_h1 --reports-only        # body stage only
    python -m ingest.ingest_h1 --input data.csv      # local CSV fixture
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from pathlib import Path
from typing import Any, Iterable, Iterator

if __package__ in (None, ""):  # direct `python ingest/ingest_h1.py` execution
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ingest.common import Context, run_cli
from ingest.models import Document, IngestionError, Item, SourceBlocked

ADAPTER_NAME = "hackerone"

INDEX_SOURCE_ID = "SRC-0043"
INDEX_EXPECTED = "reddelexc/hackerone-reports"
INDEX_SLUG = "reddelexc/hackerone-reports"

PRIMARY_SOURCE_ID = "SRC-0027"
PRIMARY_EXPECTED = "hackerone.com/hacktivity"

REPORT_URL = "https://hackerone.com/reports/{report_id}"
REPORT_JSON_URL = "https://hackerone.com/reports/{report_id}.json"
GRAPHQL_URL = "https://hackerone.com/graphql"

INDEX_SCOPE = "h1-index"
BODY_SCOPE = "h1-bodies"
GRAPHQL_SCOPE = "h1-graphql-index"

CSV_NAME = "data.csv"
CSV_FIELDS = ("program", "title", "link", "upvotes", "bounty", "vuln_type")

LICENSE_NOTE = (
    "HackerOne content is proprietary (HackerOne General Terms / Community "
    "Member Terms / Disclosure Guidelines).  No open licence is declared for "
    "the report bodies, therefore redistribution is not permitted."
)

# --------------------------------------------------------------------------
# GraphQL queries - taken verbatim from the live HackerOne web client bundle
# (https://hackerone.com/assets/static/app-*.js) and verified against the
# public endpoint.  They are public read queries, not a workaround for a
# denied /reports/<id>.json response.
# --------------------------------------------------------------------------

HACKTIVITY_SEARCH_QUERY = """
query HacktivitySearchQuery(
  $queryString: String!
  $from: Int
  $size: Int
  $sort: SortInput!
  $reporterFilter: String
) {
  search(
    index: CompleteHacktivityReportIndex
    query_string: $queryString
    from: $from
    size: $size
    sort: $sort
    reporter_filter: $reporterFilter
  ) {
    __typename
    total_count
    nodes {
      __typename
      ... on HacktivityDocument {
        id
        _id
        reporter {
          id
          username
          name
        }
        cve_ids
        cwe
        severity_rating
        public
        report {
          id
          databaseId: _id
          title
          substate
          url
          disclosed_at
          report_generated_content {
            id
            hacktivity_summary
          }
        }
        votes
        team {
          id
          handle
          name
          url
          currency
        }
        total_awarded_amount
        submitted_at
        disclosed
      }
    }
  }
}
"""

WEAKNESS_TAXONOMY_QUERY = """
query GetCweQuery {
  weaknesses {
    nodes {
      id
      _id
      name
      external_id
    }
  }
}
"""

REPORT_ACTIVITIES_QUERY = """
query FetchActivitiesByReportIdForRunAutomationModal(
  $reportId: Int!
  $endCursor: String
) {
  report(id: $reportId) {
    id
    title
    activities(after: $endCursor, first: 50) {
      pageInfo {
        endCursor
        hasNextPage
      }
      nodes {
        __typename
        ... on ActivityInterface {
          _id
          created_at
          actor {
            ... on User {
              id
              username
            }
            ... on Team {
              id
              handle
            }
          }
        }
        ... on ReportActivityInterface {
          message
        }
      }
    }
  }
}
"""

# The public search index exposes at most 10 000 hits and answers with HTTP 500
# for `from >= 10000`.
GRAPHQL_MAX_WINDOW = 10000
GRAPHQL_MAX_PAGE_SIZE = 100

# --------------------------------------------------------------------------
# Index parsing
# --------------------------------------------------------------------------

_REPORT_LINK_RE = re.compile(r"^hackerone\.com/reports/(\d+)$")
_MD_LINE_RE = re.compile(
    r"^(?P<rank>\d+)\.\s*\[(?P<title>.*)\]"
    r"\((?P<url>https?://hackerone\.com/reports/(?P<report_id>\d+))"
    r"(?P<rest>.*)$"
)
_MD_TAIL_RE = re.compile(
    r"^\s*to\s+(?P<program>.*?)\s+-\s+"
    r"(?:(?P<upvotes>[\d,]+)\s+upvotes?,\s*\$(?P<bounty_a>[\d,]+)"
    r"|\$(?P<bounty_b>[\d,]+),\s*(?P<upvotes_b>[\d,]+)\s+upvotes?)"
)


def _to_int(value: str | None) -> int | None:
    if value is None:
        return None
    text = str(value).strip().replace(",", "")
    if not text:
        return None
    try:
        return int(float(text))
    except ValueError:
        return None


def _to_float(value: str | None) -> float | None:
    if value is None:
        return None
    text = str(value).strip().replace(",", "").replace("$", "")
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        return None


def _date_only(value: str | None) -> str | None:
    if not value:
        return None
    text = str(value).strip()
    return text[:10] if len(text) >= 10 else None


class IndexRecord:
    """One HackerOne report discovered through the reddelexc index."""

    __slots__ = (
        "report_id",
        "url",
        "title",
        "program",
        "upvotes",
        "bounty",
        "vuln_type",
        "csv_row",
        "categories",
        "category_ranks",
    )

    def __init__(self, report_id: str, url: str) -> None:
        self.report_id = report_id
        self.url = url
        self.title = ""
        self.program = ""
        self.upvotes: int | None = None
        self.bounty: float | None = None
        self.vuln_type = ""
        self.csv_row: int | None = None
        self.categories: list[str] = []
        self.category_ranks: dict[str, int] = {}

    @property
    def has_csv_row(self) -> bool:
        return self.csv_row is not None

    def merge_category(self, category: str, rank: int | None) -> None:
        if category not in self.categories:
            self.categories.append(category)
        if rank is not None:
            self.category_ranks.setdefault(category, rank)

    def as_provenance(self) -> dict[str, Any]:
        return {
            "program": self.program,
            "upvotes": self.upvotes,
            "bounty": self.bounty,
            "index_vuln_type": self.vuln_type or None,
            "csv_row": self.csv_row,
            "categories": list(self.categories),
            "category_ranks": dict(self.category_ranks),
        }


def parse_index_csv(path: Path) -> list[IndexRecord]:
    """Parse the repository ``data.csv`` into index records.

    The real columns are ``program,title,link,upvotes,bounty,vuln_type`` and
    ``link`` is stored without a scheme (``hackerone.com/reports/<id>``).
    """
    if not path.is_file():
        raise IngestionError(f"index CSV not found: {path}")
    records: list[IndexRecord] = []
    seen: set[str] = set()
    with path.open("r", newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise IngestionError(f"index CSV has no header: {path}")
        missing = [field for field in CSV_FIELDS if field not in reader.fieldnames]
        if missing:
            raise IngestionError(
                f"index CSV {path} misses expected columns {missing}; found {reader.fieldnames}"
            )
        for row_number, row in enumerate(reader, start=2):
            link = (row.get("link") or "").strip()
            match = _REPORT_LINK_RE.match(link)
            if not match:
                continue
            report_id = match.group(1)
            if report_id in seen:
                continue
            seen.add(report_id)
            record = IndexRecord(report_id, REPORT_URL.format(report_id=report_id))
            record.title = (row.get("title") or "").strip()
            record.program = (row.get("program") or "").strip()
            record.upvotes = _to_int(row.get("upvotes"))
            record.bounty = _to_float(row.get("bounty"))
            record.vuln_type = (row.get("vuln_type") or "").strip()
            record.csv_row = row_number
            records.append(record)
    return records


def parse_category_markdown(path: Path, category: str) -> list[tuple[str, str, int | None]]:
    """Parse one ``docs/tops_*`` markdown list.

    Lines look like::

        1. [Title](https://hackerone.com/reports/510152) to PayPal - 2687 upvotes, $20000
        2. [Title](https://hackerone.com/reports/1087489) to Shopify - $50000, 1591 upvotes

    Returns ``(report_id, title, rank)`` triples in file order.
    """
    entries: list[tuple[str, str, int | None]] = []
    if not path.is_file():
        return entries
    for line in path.read_text(encoding="utf-8").splitlines():
        match = _MD_LINE_RE.match(line.rstrip())
        if not match:
            continue
        entries.append((match.group("report_id"), match.group("title").strip(), int(match.group("rank"))))
    return entries


def category_files(docs_dir: Path, only: Iterable[str] | None = None) -> list[tuple[str, Path]]:
    """Return ``(category_name, path)`` for every markdown category list."""
    wanted = {name.casefold() for name in only} if only else None
    found: list[tuple[str, Path]] = []
    if not docs_dir.is_dir():
        return found
    for path in sorted(docs_dir.rglob("*.md")):
        rel = path.relative_to(docs_dir)
        group = rel.parts[0] if len(rel.parts) > 1 else "docs"
        name = path.stem
        if group == "tops_by_bug_type":
            category = f"bug_type:{name}"
        elif group == "tops_by_program":
            category = f"program:{name}"
        elif group == "tops_100":
            category = f"tops_100:{name}"
        else:
            category = f"{group}:{name}"
        if wanted is not None and category.casefold() not in wanted and name.casefold() not in wanted:
            continue
        found.append((category, path))
    return found


def _md_tail_facts(rest: str) -> dict[str, Any]:
    match = _MD_TAIL_RE.match(rest)
    if not match:
        return {}
    facts: dict[str, Any] = {}
    if match.group("program"):
        facts["program"] = match.group("program").strip()
    upvotes = _to_int(match.group("upvotes") or match.group("upvotes_b"))
    bounty = _to_float(match.group("bounty_a") or match.group("bounty_b"))
    if upvotes is not None:
        facts["upvotes"] = upvotes
    if bounty is not None:
        facts["bounty"] = bounty
    return facts


def merge_category_entries(
    records: dict[str, IndexRecord],
    entries: list[tuple[str, str, int | None]],
    category: str,
    rest_lookup: dict[str, str] | None = None,
) -> int:
    """Merge one category list into ``records``; returns the number of new reports."""
    added = 0
    for report_id, title, rank in entries:
        record = records.get(report_id)
        if record is None:
            record = IndexRecord(report_id, REPORT_URL.format(report_id=report_id))
            records[report_id] = record
            added += 1
        if title and not record.title:
            record.title = title
        record.merge_category(category, rank)
        if rest_lookup:
            facts = _md_tail_facts(rest_lookup.get(report_id, ""))
            if facts.get("program") and not record.program:
                record.program = facts["program"]
            if facts.get("upvotes") is not None and record.upvotes is None:
                record.upvotes = facts["upvotes"]
            if facts.get("bounty") is not None and record.bounty is None:
                record.bounty = facts["bounty"]
    return added


def category_rest_lookup(path: Path) -> dict[str, str]:
    """Map report id -> the trailing ``to <program> - ...`` part of its line."""
    lookup: dict[str, str] = {}
    if not path.is_file():
        return lookup
    for line in path.read_text(encoding="utf-8").splitlines():
        match = _MD_LINE_RE.match(line.rstrip())
        if match:
            lookup[match.group("report_id")] = match.group("rest")
    return lookup


# --------------------------------------------------------------------------
# Report JSON handling
# --------------------------------------------------------------------------


def _strip_bulky(value: Any) -> Any:
    """Drop base64 profile-picture blobs while keeping the other raw fields."""
    if isinstance(value, dict):
        return {
            key: _strip_bulky(item)
            for key, item in value.items()
            if key != "profile_picture_urls"
        }
    if isinstance(value, list):
        return [_strip_bulky(item) for item in value]
    return value


def disclosure_level(payload: dict[str, Any]) -> str:
    """Classify a report as full disclosure, limited metadata or empty."""
    if (payload.get("vulnerability_information") or "").strip():
        return "full_disclosure"
    for summary in payload.get("summaries") or []:
        if (summary.get("content") or "").strip():
            return "limited_metadata"
    return "no_public_content"


def extract_cwe(payload: dict[str, Any], taxonomy: dict[str, str]) -> tuple[str, ...]:
    """Translate ``weakness.id`` into authoritative ``CWE-n`` identifiers."""
    weakness = payload.get("weakness") or {}
    external = taxonomy.get(str(weakness.get("id")))
    if not external:
        return ()
    external = str(external).strip()
    if not external.casefold().startswith("cwe-"):
        return ()
    return (external.upper().replace("CWE-", "CWE-"),)


def extract_tech_stack(payload: dict[str, Any]) -> tuple[str, ...]:
    """Explicitly disclosed affected products (never inferred)."""
    found: list[str] = []

    def add(value: str | None) -> None:
        text = (value or "").strip()
        if not text:
            return
        if any(text.casefold() == existing.casefold() for existing in found):
            return
        found.append(text)

    scope = payload.get("structured_scope") or {}
    asset_type = str(scope.get("asset_type") or "").strip().upper()
    identifier = str(scope.get("asset_identifier") or "").strip()
    # Host/URL style assets are affected endpoints, not technologies.
    if identifier and asset_type and asset_type not in {
        "URL",
        "URL_PREFIX",
        "DOMAIN",
        "IP_ADDRESS",
        "IP",
        "CIDR",
        "API",
        "OTHER",
    }:
        add(identifier)
    team = payload.get("team") or {}
    profile = team.get("profile") or {}
    add(profile.get("name"))
    if not profile.get("name"):
        add(team.get("handle"))
    return tuple(found)


def _summary_sections(payload: dict[str, Any]) -> list[tuple[str, str]]:
    sections: list[tuple[str, str]] = []
    for summary in payload.get("summaries") or []:
        content = (summary.get("content") or "").strip()
        if not content:
            continue
        category = str(summary.get("category") or "summary").strip()
        sections.append((category, content))
    return sections


def build_document_text(
    payload: dict[str, Any],
    activities: list[dict[str, Any]] | None = None,
) -> str:
    """Assemble the stored text from the provider's own words only."""
    parts: list[str] = []
    title = str(payload.get("title") or "").strip()
    team = payload.get("team") or {}
    program = str((team.get("profile") or {}).get("name") or team.get("handle") or "").strip()
    severity = str(payload.get("severity_rating") or "").strip()
    weakness = str((payload.get("weakness") or {}).get("name") or "").strip()

    header = [f"# {title}" if title else "# HackerOne report"]
    meta_rows = [
        ("Report ID", str(payload.get("id") or "")),
        ("Program", program),
        ("Severity", severity),
        ("Weakness", weakness),
        ("Disclosed at", str(payload.get("disclosed_at") or "")),
    ]
    for label, value in meta_rows:
        if value:
            header.append(f"- {label}: {value}")
    parts.append("\n".join(header))

    description = (payload.get("vulnerability_information") or "").strip()
    if description:
        parts.append("## Disclosed description\n\n" + description)

    for category, content in _summary_sections(payload):
        title_part = "Team summary" if category == "team" else "Researcher summary"
        parts.append(f"## {title_part}\n\n{content}")

    if activities:
        lines = ["## Public activity timeline", ""]
        for activity in activities:
            message = (activity.get("message") or "").strip()
            if not message:
                continue
            when = activity.get("created_at") or ""
            actor = activity.get("actor") or ""
            kind = activity.get("__typename") or ""
            lines.append(f"### {when} {kind} - {actor}".rstrip(" -"))
            lines.append("")
            lines.append(message)
            lines.append("")
        if len(lines) > 2:
            parts.append("\n".join(lines).rstrip())

    return "\n\n".join(part for part in parts if part).strip() + "\n"


# --------------------------------------------------------------------------
# Adapter
# --------------------------------------------------------------------------


def configure(parser: argparse.ArgumentParser) -> None:
    """Register the adapter specific flags (common flags are added by run_cli)."""
    parser.add_argument(
        "--input",
        metavar="PATH",
        help=(
            "Local index fixture instead of cloning the repository: a data.csv "
            "file, or a directory that contains data.csv and docs/."
        ),
    )
    parser.add_argument(
        "--stage",
        choices=("all", "index", "reports"),
        default="all",
        help="Which stage to run: index (catalog), reports (full bodies) or all.",
    )
    parser.add_argument(
        "--index-only",
        action="store_true",
        help="Shortcut for --stage index: register index entries, fetch no bodies.",
    )
    parser.add_argument(
        "--reports-only",
        action="store_true",
        help="Shortcut for --stage reports: fetch bodies for already cataloged reports.",
    )
    parser.add_argument(
        "--category",
        action="append",
        default=None,
        metavar="NAME",
        help=(
            "Only read the given markdown category lists (e.g. TOPXSS, "
            "TOPMAILRU).  Repeatable; defaults to every list in the snapshot."
        ),
    )
    parser.add_argument(
        "--no-categories",
        action="store_true",
        help="Ignore the markdown category lists and use data.csv only.",
    )
    parser.add_argument(
        "--graphql-index",
        action="store_true",
        help=(
            "Additionally enumerate the public Hacktivity index through the "
            "verified HacktivitySearchQuery GraphQL query (paginated)."
        ),
    )
    parser.add_argument(
        "--max-graphql-pages",
        type=int,
        default=100,
        help="Safety cap for --graphql-index pages (100 nodes per page).",
    )
    parser.add_argument(
        "--activities",
        action="store_true",
        help=(
            "Also fetch the public activity timeline of every report through "
            "the verified activities GraphQL query and store it as evidence."
        ),
    )
    parser.add_argument(
        "--no-taxonomy",
        action="store_true",
        help="Do not load the public weakness taxonomy (CWE ids stay empty).",
    )


def _resolve_stage(args: argparse.Namespace) -> str:
    if args.index_only and args.reports_only:
        raise IngestionError("--index-only and --reports-only are mutually exclusive")
    if args.index_only:
        return "index"
    if args.reports_only:
        return "reports"
    return args.stage


def _local_index_paths(raw: str) -> tuple[Path, Path | None]:
    path = Path(raw).expanduser()
    if path.is_dir():
        csv_path = path / CSV_NAME
        docs = path / "docs"
        return csv_path, (docs if docs.is_dir() else None)
    return path, None


def _snapshot_paths(ctx: Context) -> tuple[Path, Path | None, str | None, str | None]:
    snapshot = ctx.clone_repo(INDEX_SLUG)
    root = Path(snapshot.path)
    csv_path = root / CSV_NAME
    docs = root / "docs"
    return csv_path, (docs if docs.is_dir() else None), snapshot.commit, snapshot.license_id


def _taxonomy_path() -> Path:
    from ingest.models import STATE

    return STATE / "h1_weakness_taxonomy.json"


def load_taxonomy(ctx: Context) -> dict[str, str]:
    """Map internal weakness id -> external id (``cwe-444`` / ``capec-597``)."""
    cache = _taxonomy_path()
    if cache.is_file():
        try:
            data = json.loads(cache.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {str(k): str(v) for k, v in data.items()}
        except (ValueError, OSError):
            pass
    result = ctx.fetch(GRAPHQL_URL, method="POST", json_body={"query": WEAKNESS_TAXONOMY_QUERY})
    if not result.ok:
        raise SourceBlocked(f"weakness taxonomy unavailable: {result.error or result.status}")
    payload = result.json()
    nodes = ((payload.get("data") or {}).get("weaknesses") or {}).get("nodes") or []
    mapping = {
        str(node.get("_id")): str(node.get("external_id"))
        for node in nodes
        if node.get("_id") is not None and node.get("external_id")
    }
    if mapping:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(mapping, ensure_ascii=False, indent=0), encoding="utf-8")
    return mapping


def _graphql(ctx: Context, query: str, variables: dict[str, Any]) -> dict[str, Any]:
    result = ctx.fetch(GRAPHQL_URL, method="POST", json_body={"query": query, "variables": variables})
    if not result.ok:
        raise SourceBlocked(f"GraphQL request failed: {result.error or result.status}")
    payload = result.json()
    if payload.get("errors"):
        messages = "; ".join(str(err.get("message")) for err in payload["errors"][:3])
        raise IngestionError(f"GraphQL error: {messages}")
    return payload


# --------------------------------------------------------------------------
# Stage 1 - catalog the index
# --------------------------------------------------------------------------


def _index_stage(
    ctx: Context,
    args: argparse.Namespace,
    source: dict[str, Any],
    csv_path: Path,
    docs_dir: Path | None,
    commit: str | None,
    license_id: str | None,
) -> tuple[list[IndexRecord], dict[str, Any]]:
    """Register every index entry as a catalog item.

    The category lists are parsed *before* the catalog registration so that a
    report is registered exactly once with its complete provenance (CSV row,
    program, upvotes, bounty, reporter chosen ``vuln_type`` and every category
    list it appears in).  A report that appears in several category lists is
    therefore never registered once per category.
    """
    scope = INDEX_SCOPE
    cursor = dict(ctx.cursor(scope) or {})
    done_categories = set(cursor.get("categories_done") or [])
    position = int(cursor.get("position") or 0)
    cataloged = int(cursor.get("cataloged") or 0)
    limit = args.limit

    csv_records = parse_index_csv(csv_path)
    csv_rows = len(csv_records)
    records: dict[str, IndexRecord] = {}
    ordered: list[IndexRecord] = []
    known_ids: set[str] = set()
    for record in csv_records:
        records[record.report_id] = record
        ordered.append(record)
        known_ids.add(record.report_id)

    files: list[tuple[str, Path]] = []
    if docs_dir is not None and not args.no_categories:
        files = category_files(docs_dir, args.category)

    # --- category lists (local parse, merged into the same record) ---------
    category_entries = 0
    for category, path in files:
        rel = str(path.relative_to(docs_dir)) if docs_dir else path.name
        entries = parse_category_markdown(path, category)
        category_entries += len(entries)
        if rel in done_categories:
            # already merged before a restart - merging is idempotent
            merge_category_entries(records, entries, category, category_rest_lookup(path))
            continue
        merge_category_entries(records, entries, category, category_rest_lookup(path))
        for report_id, _, _ in entries:
            record = records[report_id]
            if report_id not in known_ids:
                known_ids.add(report_id)
                ordered.append(record)
        done_categories.add(rel)
        ctx.checkpoint(
            scope,
            {
                "position": position,
                "cataloged": cataloged,
                "csv_rows": csv_rows,
                "categories_done": sorted(done_categories),
                "category_entries": category_entries,
            },
            state="running",
        )

    # --- catalog registration (one item per unique report) ----------------
    truncated = False
    for index in range(position, len(ordered)):
        if limit is not None and cataloged >= limit:
            truncated = True
            break
        record = ordered[index]
        item = Item(
            url=record.url,
            title=record.title or f"HackerOne report {record.report_id}",
            published_date=None,
            language="en",
            content_class="discovery_index",
            origin="phase2_index",
            metadata={
                "provider": "hackerone",
                "report_id": record.report_id,
                "metadata_source": "reddelexc/hackerone-reports (third-party index)",
                "content_publisher": "HackerOne Inc.",
                "index_repository": INDEX_SLUG,
                "index_commit": commit,
                "index_license": license_id,
                "index_file": CSV_NAME if record.has_csv_row else None,
                "retrieval_scope": "index_entry_only",
                "index_vuln_type": record.vuln_type or None,
                "program": record.program or None,
                "upvotes": record.upvotes,
                "bounty": record.bounty,
                "categories": list(record.categories),
                "category_ranks": dict(record.category_ranks),
                "csv_row": record.csv_row,
                "body_fetched": False,
            },
        )
        ctx.catalog(source, item)
        cataloged += 1
        position = index + 1
        if cataloged % max(1, args.batch_size) == 0:
            ctx.checkpoint(
                scope,
                {
                    "position": position,
                    "cataloged": cataloged,
                    "csv_rows": csv_rows,
                    "categories_done": sorted(done_categories),
                    "category_entries": category_entries,
                },
                state="running",
            )

    final_state = "partial" if truncated else "complete"
    ctx.checkpoint(
        scope,
        {
            "position": position,
            "cataloged": cataloged,
            "csv_rows": csv_rows,
            "categories_done": sorted(done_categories),
            "category_entries": category_entries,
            "category_lists": [
                str(path.relative_to(docs_dir)) if docs_dir else path.name for _, path in files
            ],
            "truncated": truncated,
        },
        state=final_state,
        force=True,
    )
    stats = {
        "csv_rows": csv_rows,
        "category_entries": category_entries,
        "category_lists": len(files),
        "unique_reports": len(records),
        "cataloged": cataloged,
        "truncated": truncated,
        "commit": commit,
    }
    return ordered, stats


# --------------------------------------------------------------------------
# Stage 2 - full report bodies
# --------------------------------------------------------------------------


def _fetch_activities(ctx: Context, report_id: str) -> list[dict[str, Any]]:
    activities: list[dict[str, Any]] = []
    cursor: str | None = None
    for _ in range(20):
        payload = _graphql(
            ctx,
            REPORT_ACTIVITIES_QUERY,
            {"reportId": int(report_id), "endCursor": cursor},
        )
        report = (payload.get("data") or {}).get("report") or {}
        connection = report.get("activities") or {}
        for node in connection.get("nodes") or []:
            message = (node.get("message") or "").strip()
            if not message:
                continue
            actor = node.get("actor") or {}
            who = actor.get("username") or actor.get("handle") or ""
            activities.append(
                {
                    "__typename": node.get("__typename"),
                    "created_at": node.get("created_at"),
                    "actor": who,
                    "message": message,
                }
            )
        page_info = connection.get("pageInfo") or {}
        if not page_info.get("hasNextPage"):
            break
        cursor = page_info.get("endCursor")
        if not cursor:
            break
    return activities


def _body_stage(
    ctx: Context,
    args: argparse.Namespace,
    source: dict[str, Any],
    records: list[IndexRecord],
    taxonomy: dict[str, str],
    extra_records: list[IndexRecord],
) -> dict[str, Any]:
    scope = BODY_SCOPE
    cursor_state = dict(ctx.cursor(scope) or {})
    position = int(cursor_state.get("position") or 0)
    counters = {
        "attempted": 0,
        "stored": 0,
        "full_disclosure": 0,
        "limited_metadata": 0,
        "no_public_content": 0,
        "already_known": 0,
        "not_found": 0,
        "failed": 0,
        "blocked": 0,
    }
    limit = args.limit
    blocked = False
    failed = False
    truncated = False

    # Counters of an interrupted run are restored so that the summary keeps
    # describing the whole scope, not only the current attempt.
    for key in list(counters):
        stored_value = cursor_state.get(key)
        if isinstance(stored_value, int):
            counters[key] = stored_value

    queue = list(records)
    seen = {record.report_id for record in queue}
    for record in extra_records:
        if record.report_id not in seen:
            queue.append(record)
            seen.add(record.report_id)

    total = len(queue)
    for index in range(position, total):
        if limit is not None and counters["attempted"] >= limit:
            truncated = True
            break
        record = queue[index]
        counters["attempted"] += 1
        # A committed body (or a recorded content duplicate) is never fetched
        # again: known_document() is the resume shortcut for full bodies.
        if ctx.known_document(record.url):
            counters["already_known"] += 1
            position = index + 1
            continue
        try:
            result = ctx.fetch(REPORT_JSON_URL.format(report_id=record.report_id))
        except SourceBlocked as exc:
            raise exc
        if not result.ok:
            if result.blocked:
                counters["blocked"] += 1
                ctx.problem(
                    scope,
                    f"report JSON access blocked: {result.error or result.status}",
                    url=REPORT_JSON_URL.format(report_id=record.report_id),
                    status=result.status,
                )
                blocked = True
                break
            if result.status == 404:
                counters["not_found"] += 1
                ctx.problem(
                    scope,
                    "report JSON not publicly available (HTTP 404)",
                    url=REPORT_JSON_URL.format(report_id=record.report_id),
                    status=404,
                )
                position = index + 1
                continue
            counters["failed"] += 1
            ctx.problem(
                scope,
                f"report JSON fetch failed: {result.error or result.status}",
                url=REPORT_JSON_URL.format(report_id=record.report_id),
                status=result.status,
            )
            failed = True
            break
        try:
            payload = result.json()
        except ValueError:
            counters["failed"] += 1
            ctx.problem(
                scope,
                "report JSON response could not be parsed as JSON",
                url=REPORT_JSON_URL.format(report_id=record.report_id),
                status=result.status,
            )
            position = index + 1
            continue
        if not isinstance(payload, dict):
            counters["failed"] += 1
            ctx.problem(
                scope,
                "report JSON response was not an object",
                url=REPORT_JSON_URL.format(report_id=record.report_id),
                status=result.status,
            )
            position = index + 1
            continue

        activities: list[dict[str, Any]] = []
        if args.activities:
            try:
                activities = _fetch_activities(ctx, record.report_id)
            except (SourceBlocked, IngestionError) as exc:
                ctx.problem(
                    scope,
                    f"activity timeline unavailable: {exc}",
                    url=GRAPHQL_URL,
                    status=None,
                )

        level = disclosure_level(payload)
        text = build_document_text(payload, activities)
        if level == "no_public_content" or not text.strip():
            counters["no_public_content"] += 1
            _catalog_primary(ctx, source, record, payload, level, result, activities)
            position = index + 1
            ctx.checkpoint(scope, {"position": position, "total": total, **counters}, state="running")
            continue

        cwe = extract_cwe(payload, taxonomy)
        tech = extract_tech_stack(payload)
        raw = _strip_bulky(
            {
                key: value
                for key, value in payload.items()
                if key not in ("vulnerability_information",)
            }
        )
        for summary in raw.get("summaries") or []:
            if isinstance(summary, dict):
                summary.pop("content", None)
        metadata = {
            "provider": "hackerone",
            "report_id": str(payload.get("id") or record.report_id),
            "global_id": payload.get("global_id"),
            "metadata_source": "HackerOne public report JSON",
            "content_publisher": "HackerOne Inc.",
            "retrieval_scope": "public_disclosed_report_json",
            "fetched_url": REPORT_JSON_URL.format(report_id=record.report_id),
            "fetched_status": result.status,
            "body_path": result.body_path,
            "disclosure_level": level,
            "visibility": payload.get("visibility"),
            "state": payload.get("state"),
            "substate": payload.get("substate"),
            "readable_substate": payload.get("readable_substate"),
            "severity_rating": payload.get("severity_rating"),
            "severity": payload.get("severity"),
            "weakness": payload.get("weakness"),
            "cwe": list(cwe),
            "cve_ids": payload.get("cve_ids") or [],
            "bounty_amount": payload.get("bounty_amount"),
            "formatted_bounty": payload.get("formatted_bounty"),
            "vote_count": payload.get("vote_count"),
            "disclosed_at": payload.get("disclosed_at"),
            "submitted_at": payload.get("submitted_at"),
            "created_at": payload.get("created_at"),
            "reporter": (payload.get("reporter") or {}).get("username"),
            "reporter_url": _absolute_hackerone((payload.get("reporter") or {}).get("url")),
            "program": ((payload.get("team") or {}).get("profile") or {}).get("name")
            or (payload.get("team") or {}).get("handle"),
            "program_handle": (payload.get("team") or {}).get("handle"),
            "program_url": _absolute_hackerone((payload.get("team") or {}).get("url")),
            "structured_scope": payload.get("structured_scope"),
            "attachments": payload.get("attachments") or [],
            "summary_categories": [s.get("category") for s in payload.get("summaries") or []],
            "has_reporter_description": bool((payload.get("vulnerability_information") or "").strip()),
            "has_code_block": "```" in (payload.get("vulnerability_information") or ""),
            "activities_count": len(activities),
            "index_provenance": record.as_provenance(),
            "license_note": LICENSE_NOTE,
            "raw_provider_fields": raw,
        }
        title = str(payload.get("title") or record.title or f"HackerOne report {record.report_id}")
        item = Item(
            url=record.url,
            title=title,
            published_date=_date_only(payload.get("disclosed_at")) or _date_only(payload.get("submitted_at")),
            language="en",
            content_class="real_world_report",
            origin="phase2_primary",
            metadata={
                "provider": "hackerone",
                "report_id": metadata["report_id"],
                "metadata_source": "HackerOne public report JSON",
                "content_publisher": "HackerOne Inc.",
                "retrieval_scope": "public_disclosed_report_json",
                "disclosure_level": level,
                "visibility": payload.get("visibility"),
                "severity_rating": payload.get("severity_rating"),
                "weakness": payload.get("weakness"),
                "cwe": list(cwe),
                "cve_ids": payload.get("cve_ids") or [],
                "disclosed_at": payload.get("disclosed_at"),
                "program": metadata["program"],
                "program_handle": metadata["program_handle"],
                "index_provenance": record.as_provenance(),
                "fetched_url": metadata["fetched_url"],
                "fetched_status": result.status,
                "body_path": result.body_path,
                "license_note": LICENSE_NOTE,
            },
        )
        item_id = ctx.catalog(source, item)
        document = Document(
            url=record.url,
            text=text,
            published_date=item.published_date,
            content_type="text/markdown",
            tech_stack=tech,
            cwe=cwe,
            license_id=None,
            metadata=metadata,
        )
        ctx.document(source, item_id, document)
        counters["stored"] += 1
        counters["full_disclosure" if level == "full_disclosure" else "limited_metadata"] += 1
        position = index + 1
        if counters["attempted"] % max(1, args.batch_size) == 0:
            ctx.checkpoint(scope, {"position": position, "total": total, **counters}, state="running")

    state = "blocked" if blocked else ("failed" if failed else ("partial" if truncated else "complete"))
    ctx.checkpoint(scope, {"position": position, "total": total, **counters}, state=state, force=True)
    counters["state"] = state
    counters["truncated"] = truncated
    counters["position"] = position
    counters["total"] = total
    return counters


def _absolute_hackerone(url: str | None) -> str | None:
    if not url:
        return None
    text = str(url)
    if text.startswith("http"):
        return text
    return "https://hackerone.com" + ("" if text.startswith("/") else "/") + text


def _catalog_primary(
    ctx: Context,
    source: dict[str, Any],
    record: IndexRecord,
    payload: dict[str, Any],
    level: str,
    result: Any,
    activities: list[dict[str, Any]],
) -> str:
    """Register a report that has no public body (limited/no disclosure)."""
    team = payload.get("team") or {}
    item = Item(
        url=record.url,
        title=str(payload.get("title") or record.title or f"HackerOne report {record.report_id}"),
        published_date=_date_only(payload.get("disclosed_at")) or _date_only(payload.get("submitted_at")),
        language="en",
        content_class="real_world_report",
        origin="phase2_primary",
        metadata={
            "provider": "hackerone",
            "report_id": str(payload.get("id") or record.report_id),
            "metadata_source": "HackerOne public report JSON",
            "content_publisher": "HackerOne Inc.",
            "retrieval_scope": "public_disclosed_report_json",
            "disclosure_level": level,
            "visibility": payload.get("visibility"),
            "severity_rating": payload.get("severity_rating"),
            "weakness": payload.get("weakness"),
            "cve_ids": payload.get("cve_ids") or [],
            "disclosed_at": payload.get("disclosed_at"),
            "program": (team.get("profile") or {}).get("name") or team.get("handle"),
            "program_handle": team.get("handle"),
            "summary_categories": [s.get("category") for s in payload.get("summaries") or []],
            "index_provenance": record.as_provenance(),
            "fetched_url": REPORT_JSON_URL.format(report_id=record.report_id),
            "fetched_status": getattr(result, "status", None),
            "body_path": getattr(result, "body_path", None),
            "activities_count": len(activities),
            "no_public_body": True,
            "license_note": LICENSE_NOTE,
        },
    )
    return ctx.catalog(source, item)


# --------------------------------------------------------------------------
# Stage 3 - optional public Hacktivity GraphQL index
# --------------------------------------------------------------------------


def _graphql_index_stage(
    ctx: Context, args: argparse.Namespace, source: dict[str, Any]
) -> tuple[dict[str, Any], list[IndexRecord]]:
    scope = GRAPHQL_SCOPE
    discovered: list[IndexRecord] = []
    cursor_state = dict(ctx.cursor(scope) or {})
    offset = int(cursor_state.get("from") or 0)
    pages = int(cursor_state.get("pages") or 0)
    total_count: int | None = cursor_state.get("total_count")
    cataloged = int(cursor_state.get("cataloged") or 0)
    limit = args.limit
    page_size = min(GRAPHQL_MAX_PAGE_SIZE, max(1, args.batch_size))
    max_pages = max(1, args.max_graphql_pages)
    truncated = False

    while pages < max_pages:
        if limit is not None and cataloged >= limit:
            truncated = True
            break
        if offset >= GRAPHQL_MAX_WINDOW:
            break
        payload = _graphql(
            ctx,
            HACKTIVITY_SEARCH_QUERY,
            {
                "queryString": "disclosed:true",
                "from": offset,
                "size": page_size,
                "sort": {"field": "disclosed_at", "direction": "DESC"},
            },
        )
        connection = (payload.get("data") or {}).get("search") or {}
        if total_count is None:
            total_count = connection.get("total_count")
        nodes = [node for node in (connection.get("nodes") or []) if node.get("__typename") == "HacktivityDocument"]
        if not nodes:
            break
        for node in nodes:
            report = node.get("report") or {}
            report_id = str(report.get("databaseId") or "").strip()
            url = report.get("url") or ""
            if not report_id or not url:
                continue
            if limit is not None and cataloged >= limit:
                truncated = True
                break
            team = node.get("team") or {}
            generated = (report.get("report_generated_content") or {}).get("hacktivity_summary")
            item = Item(
                url=url,
                title=str(report.get("title") or f"HackerOne report {report_id}"),
                published_date=_date_only(report.get("disclosed_at")) or _date_only(node.get("submitted_at")),
                language="en",
                content_class="real_world_report",
                origin="phase2_primary",
                metadata={
                    "provider": "hackerone",
                    "report_id": report_id,
                    "metadata_source": "HackerOne public Hacktivity GraphQL index",
                    "content_publisher": "HackerOne Inc.",
                    "retrieval_scope": "public_hacktivity_index_entry",
                    "disclosure_level": "index_entry_only",
                    "visibility": node.get("public"),
                    "disclosed": node.get("disclosed"),
                    "disclosed_at": report.get("disclosed_at"),
                    "submitted_at": node.get("submitted_at"),
                    "severity_rating": node.get("severity_rating"),
                    "weakness_name": node.get("cwe"),
                    "cve_ids": node.get("cve_ids") or [],
                    "vote_count": node.get("votes"),
                    "bounty_amount": node.get("total_awarded_amount"),
                    "program": team.get("name") or team.get("handle"),
                    "program_handle": team.get("handle"),
                    "reporter": (node.get("reporter") or {}).get("username"),
                    "substate": report.get("substate"),
                    "h1_generated_summary": generated,
                    "graphql_index_offset": offset,
                    "license_note": LICENSE_NOTE,
                },
            )
            ctx.catalog(source, item)
            cataloged += 1
            record = IndexRecord(report_id, url)
            record.title = str(report.get("title") or "")
            record.program = str(team.get("name") or team.get("handle") or "")
            record.vuln_type = str(node.get("cwe") or "")
            discovered.append(record)
        offset += page_size
        pages += 1
        ctx.checkpoint(
            scope,
            {"from": offset, "pages": pages, "total_count": total_count, "cataloged": cataloged},
            state="running",
        )
        if len(nodes) < page_size:
            break

    state = "partial" if truncated else "complete"
    ctx.checkpoint(
        scope,
        {"from": offset, "pages": pages, "total_count": total_count, "cataloged": cataloged, "truncated": truncated},
        state=state,
        force=True,
    )
    stats = {
        "pages": pages,
        "from": offset,
        "total_count": total_count,
        "cataloged": cataloged,
        "truncated": truncated,
        "index_window_cap": GRAPHQL_MAX_WINDOW,
    }
    return stats, discovered


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


def ingest(ctx: Context, args: argparse.Namespace) -> dict[str, Any]:
    stage = _resolve_stage(args)
    summary: dict[str, Any] = {"stage": stage, "adapter": ADAPTER_NAME}

    index_source = ctx.source(INDEX_SOURCE_ID, expected=INDEX_EXPECTED)
    primary_source = ctx.source(PRIMARY_SOURCE_ID, expected=PRIMARY_EXPECTED)
    summary["sources"] = {"index": INDEX_SOURCE_ID, "primary": PRIMARY_SOURCE_ID}

    commit: str | None = None
    license_id: str | None = None
    if args.input:
        csv_path, docs_dir = _local_index_paths(args.input)
        source_label = str(args.input)
    else:
        csv_path, docs_dir, commit, license_id = _snapshot_paths(ctx)
        source_label = INDEX_SLUG
    summary["index_source"] = source_label
    summary["index_commit"] = commit

    records: list[IndexRecord] = []
    if stage in ("all", "index"):
        records, index_stats = _index_stage(
            ctx, args, index_source, csv_path, docs_dir, commit, license_id
        )
        summary["index"] = index_stats
    else:
        # --reports-only: rebuild the record list from the index files without
        # registering new catalog entries.
        csv_records = parse_index_csv(csv_path)
        merged: dict[str, IndexRecord] = {r.report_id: r for r in csv_records}
        if docs_dir is not None and not args.no_categories:
            for category, path in category_files(docs_dir, args.category):
                entries = parse_category_markdown(path, category)
                merge_category_entries(merged, entries, category, category_rest_lookup(path))
        records = list(merged.values())
        summary["index"] = {
            "csv_rows": len(csv_records),
            "unique_reports": len(records),
            "skipped": "index catalog stage not requested",
        }

    extra_records: list[IndexRecord] = []
    if args.graphql_index:
        graphql_stats, discovered = _graphql_index_stage(ctx, args, primary_source)
        summary["graphql_index"] = graphql_stats
        extra_records = discovered

    if stage in ("all", "reports"):
        taxonomy: dict[str, str] = {}
        if not args.no_taxonomy:
            try:
                taxonomy = load_taxonomy(ctx)
            except (SourceBlocked, IngestionError, ValueError) as exc:
                ctx.problem(BODY_SCOPE, f"weakness taxonomy unavailable: {exc}", url=GRAPHQL_URL)
        summary["bodies"] = _body_stage(ctx, args, primary_source, records, taxonomy, extra_records)

    if args.limit is not None:
        ctx.partial(f"--limit {args.limit} applied: the run covers a subset only")
        summary["limited"] = True

    print(json.dumps(summary, ensure_ascii=False, indent=2, default=str))
    return summary


def main() -> None:
    run_cli(ADAPTER_NAME, ingest, configure)


if __name__ == "__main__":
    main()
