"""Phase-2 ingestion storage layer.

Owns every write against the vulnerability knowledge base SQLite file:

* additive migration management (``ingest/migrations/*.sql``) with a
  project-local SQLite backup taken *before* the first additive migration,
* the canonical-URL / content-hash dedupe rules,
* the catalog + raw-document registration with full provenance,
* holdout (evaluation contamination) tainting and the document-safe view,
* buffered, atomically committed writes with resumable checkpoints.

Design rules implemented here
-----------------------------
1. **Phase-1 rows are never deleted or renumbered.** Only additive columns are
   filled in; Phase-1 item/source ids keep their values.
2. **Idempotent registration.** A canonical URL maps to exactly one catalog
   item (re-using the Phase-1 ``item_id`` when the URL already exists). A raw
   document is identified by its exact canonical content hash *and* by its
   URL; alternate URLs / sources / licenses are kept as *aliases* so no
   provenance is lost.
3. **Buffered + atomic commits.** Records are buffered in memory and written in
   one transaction together with the cursor, every ``batch_size`` records
   (default 200, contract range 100-500) and on the final partial flush. No
   write transaction is ever held open across a network call - this module
   performs no network calls at all.
4. **Truthful state.** ``finish()`` reports the counters that are actually
   persisted, and downgrades ``complete`` to ``partial`` when problems or
   unresolved scopes exist.
5. **Conservative licensing.** Redistribution is only allowed for the exact
   authoritative identifiers listed in :data:`ALLOWED_REDISTRIBUTION`. A fuzzy
   substring of an ambiguous source string (``"MIT / Llama Community License"``)
   never grants redistribution.
6. **Holdout safety.** Holdout sources, holdout URL rules and exact-content
   mirrors of holdout documents are excluded by the ``v_documents_safe`` view.
   If *any* origin of a content hash is a holdout, the document is tainted and
   becomes non-retrievable.

Canonicalisation contract
-------------------------
``canonical_url`` lower-cases the scheme/host, drops default ports, removes the
fragment (except SPA hash routes such as ``#/route``) and removes *only*
well-known tracking query parameters. Functional query values and code
payloads carried in the query string are preserved byte for byte.

``content_hash`` normalises line endings (CRLF/CR -> LF) and outer whitespace
only; inner indentation (code blocks) is preserved byte for byte.

Direct script execution (``python ingest/storage.py``) works because the
project root is placed on ``sys.path`` before the ``ingest`` imports.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote_plus, urlsplit, urlunsplit

if not __package__:  # pragma: no cover - direct script execution bootstrap
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ingest.models import (  # noqa: E402  (path bootstrap must run first)
    STATE,
    Document,
    IngestionError,
    Item,
    project_path,
)

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

MIGRATION_ID = "002_ingestion"
MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
BASE_SCHEMA = Path(__file__).resolve().parents[1] / "deliverables" / "schema.sql"

MIN_BATCH_SIZE = 100
MAX_BATCH_SIZE = 500
DEFAULT_BATCH_SIZE = 200

#: Only these exact identifiers allow redistribution. Anything else (including
#: a substring of a longer, ambiguous license string) is treated as unknown.
ALLOWED_REDISTRIBUTION = frozenset(
    {
        "MIT",
        "Apache-2.0",
        "CC-BY-4.0",
        "CC-BY-SA-4.0",
        "CC0-1.0",
        "Public Domain",
    }
)

#: Human readable obligations kept with the license provenance.
LICENSE_OBLIGATIONS = {
    "MIT": "retain_copyright_and_license_notice",
    "Apache-2.0": "retain_copyright_license_and_notice_file",
    "CC-BY-4.0": "attribution_required",
    "CC-BY-SA-4.0": "attribution_and_share_alike_required",
    "CC0-1.0": "no_conditions",
    "Public Domain": "no_conditions",
}

#: Source types that are evaluation/training material by definition.
HOLDOUT_SOURCE_TYPES = frozenset({"agent_benchmark", "ctf_writeups", "training_lab"})

#: Source content classes that are evaluation/training material.
HOLDOUT_CONTENT_CLASSES = frozenset({"training_ctf"})

#: Query parameters that are pure tracking and may be dropped safely.
TRACKING_PARAMS = frozenset(
    {
        # Google / generic ad trackers
        "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
        "utm_id", "utm_name", "utm_cid", "utm_reader", "utm_viz_id",
        "utm_pubreferrer", "utm_swu", "utm_referrer", "utm_social",
        "utm_brand", "utm_social-type", "utm_creative", "utm_source_platform",
        "utm_creative_format",
        "gclid", "gclsrc", "dclid", "gbraid", "wbraid", "fbclid", "msclkid",
        "dmsclkid", "yclid", "twclid", "igshid", "li_fat_id", "ttclid",
        # analytics / session replay
        "_ga", "_gl", "_hsenc", "_hsmi", "hscmptracking", "__hssc", "__hstc",
        "__hsfp", "mkt_tok", "mc_cid", "mc_eid", "ml_subscriber",
        "ml_subscriber_hash", "ck_subscriber_id", "oly_anon_id", "oly_enc_id",
        "vero_conv", "vero_id", "s_kwcid", "ebx", "cmpid", "trk", "spm", "scm",
        "icid", "ncid", "sr_share", "ref_src", "ref_url", "campaign_id",
        "pk_campaign", "pk_kwd", "piwik_campaign", "piwik_kwd", "wt_zmc", "wt_mc",
        "ns_campaign", "ns_mchannel", "ns_source", "ns_linkname", "ns_fee",
        "ns_brand", "sfnsn", "sfnsn_email", "sfnsn_first", "sfnsn_last",
        "sfnsn_mid", "sfnsn_phone", "sfnsn_country", "sfnsn_city", "sfnsn_region",
        "at_medium", "at_campaign", "at_custom1", "at_custom2", "at_custom3",
        "at_custom4", "at_custom5", "at_custom6", "at_custom7", "at_custom8",
        "hsa_acc", "hsa_cam", "hsa_grp", "hsa_ad", "hsa_src", "hsa_tgt",
        "hsa_kw", "hsa_mt", "hsa_net", "hsa_ver",
    }
)

_ALTER_RE = re.compile(
    r"^ALTER\s+TABLE\s+[\"'`\[]?(?P<table>[A-Za-z0-9_]+)[\"'`\]]?\s+"
    r"ADD\s+COLUMN\s+[\"'`\[]?(?P<column>[A-Za-z0-9_]+)",
    re.IGNORECASE,
)

TERMINAL_STATES = ("complete", "partial", "blocked", "failed")
STOP_STATES = ("blocked", "failed")


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def _now() -> str:
    """UTC ISO-8601 timestamp with second resolution."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _json(value) -> str | None:
    if value is None:
        return None
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return json.dumps(str(value), ensure_ascii=False)


def _loads(value, default):
    if not value:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _split_sql_statements(sql: str) -> list[str]:
    """Split a SQL script into complete statements.

    ``sqlite3.complete_statement`` understands ``BEGIN ... END;`` trigger
    bodies, so triggers are not cut in half. Comment-only lines at statement
    boundaries are dropped; comments inside a statement are preserved.
    """
    statements: list[str] = []
    buffer = ""
    for line in sql.splitlines(keepends=True):
        if not buffer.strip() and line.strip().startswith("--"):
            continue
        buffer += line
        if sqlite3.complete_statement(buffer):
            statement = buffer.strip()
            if statement:
                statements.append(statement)
            buffer = ""
    tail = buffer.strip()
    if tail:
        statements.append(tail)
    return statements


def _column_names(conn: sqlite3.Connection, table: str) -> set[str]:
    try:
        rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    except sqlite3.DatabaseError:
        return set()
    return {row[1] for row in rows}


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


def _strip_tracking_params(query: str) -> str:
    """Drop well-known tracking parameters, keep everything else verbatim."""
    if not query:
        return ""
    kept: list[str] = []
    for segment in query.split("&"):
        if not segment:
            continue
        key = segment.split("=", 1)[0]
        name = unquote_plus(key).strip().lower()
        if name in TRACKING_PARAMS:
            continue
        kept.append(segment)
    return "&".join(kept)


def canonical_url(url: str) -> str:
    """Return the canonical form of a public URL.

    * scheme and host are lower-cased,
    * default ports (http:80 / https:443) are removed,
    * the fragment is removed, except SPA hash routes (``#/route``, ``#!route``)
      which are functionally distinct and therefore kept,
    * only well-known tracking query parameters are removed; functional query
      values and code payloads are preserved byte for byte,
    * the path is preserved as-is (case and percent-encoding matter for many
      hosts), an empty path becomes ``/``.

    Non web schemes (``mailto:``, ``git+ssh://``, ``git@host:path`` ...) are
    returned untouched because they carry meaning that must not be rewritten.
    """
    if url is None:
        raise ValueError("canonical_url() requires a URL string")
    raw = str(url).strip()
    if not raw:
        raise ValueError("canonical_url() requires a non-empty URL string")

    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw

    scheme = (parts.scheme or "").lower()
    if scheme and scheme not in ("http", "https"):
        return raw

    try:
        port = parts.port
    except ValueError:
        return raw

    host = (parts.hostname or "").lower()
    if host and ":" in host and not host.startswith("["):
        host = f"[{host}]"

    netloc = ""
    if parts.netloc:
        userinfo = ""
        if "@" in parts.netloc:
            userinfo = parts.netloc.rsplit("@", 1)[0] + "@"
        netloc = userinfo + host
        if port is not None and not (
            (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        ):
            netloc = f"{netloc}:{port}"

    path = parts.path
    if not path and netloc:
        path = "/"

    query = _strip_tracking_params(parts.query)

    fragment = parts.fragment or ""
    if fragment and not (fragment.startswith("/") or fragment.startswith("!")):
        fragment = ""
    # A SPA hash route ("#/route", "#!route") is functionally distinct and is
    # therefore kept; every other fragment is a client side anchor and is
    # removed.

    return urlunsplit((scheme, netloc, path, query, fragment))


def content_hash(text: str) -> str:
    """SHA-256 of the normalised document content.

    Only safe line endings (CRLF/CR -> LF) and outer whitespace are
    normalised. Inner indentation - i.e. code blocks - is preserved exactly.
    """
    if text is None:
        raise ValueError("content_hash() requires text")
    normalised = str(text).replace("\r\n", "\n").replace("\r", "\n").strip()
    return hashlib.sha256(normalised.encode("utf-8")).hexdigest()


def canonical_host_path(url: str) -> tuple[str, str]:
    """Return ``(host, path)`` of the canonical URL (host lower-cased)."""
    parts = urlsplit(canonical_url(url))
    host = (parts.hostname or "").lower()
    path = parts.path or "/"
    return host, path


# --------------------------------------------------------------------------
# Store
# --------------------------------------------------------------------------

class Store:
    """SQLite backed persistence for the Phase-2 ingestion pipeline."""

    #: Fields of a source row that may carry the expected identity token.
    IDENTITY_FIELDS = ("source_id", "name", "main_url", "archive_url", "git_repo_url")

    def __init__(self, path, adapter: str, batch_size: int = DEFAULT_BATCH_SIZE):
        self.path = project_path(path)
        self.adapter = str(adapter)
        try:
            requested = int(batch_size)
        except (TypeError, ValueError):
            requested = DEFAULT_BATCH_SIZE
        # The documented contract is 100-500 records per atomic commit; clamp
        # so an out-of-range caller can never violate the contract silently.
        self.batch_size = max(MIN_BATCH_SIZE, min(MAX_BATCH_SIZE, requested))
        self.batch_size_requested = requested

        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path), isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA busy_timeout = 30000")
        try:
            self.conn.execute("PRAGMA journal_mode = WAL")
        except sqlite3.DatabaseError:
            pass
        self.conn.execute("PRAGMA synchronous = NORMAL")

        self._closed = False
        self._run_id = ""
        self._started_at = _now()
        self._backup_path: str | None = None
        self._base_schema_created = False

        # buffers -----------------------------------------------------------
        self._catalog_buffer: list[dict] = []
        self._origin_buffer: list[dict] = []
        self._doc_buffer: dict[str, dict] = {}
        self._alias_buffer: list[dict] = []
        self._problem_buffer: list[dict] = []
        self._checkpoint_buffer: dict[str, dict] = {}
        self._pending_by_sha: dict[str, str] = {}
        self._pending_by_canon: dict[str, str] = {}
        self._pending_catalog: dict[str, str] = {}
        self._pending_item_ids: set[str] = set()
        self._committed_cursor: dict[str, dict] = {}
        self._pending_problems: dict[str, int] = {}
        self._partial_reasons: list[str] = []
        self._counters = {
            "catalog_registered": 0,
            "catalog_reused": 0,
            "catalog_new": 0,
            "documents_stored": 0,
            "document_aliases": 0,
            "problems": 0,
            "commits": 0,
        }

        self._prepare_database()
        self._start_run()
        self._load_cursors()

    # -- lifecycle ---------------------------------------------------------

    def _prepare_database(self) -> None:
        """Apply the additive migrations (with a backup first)."""
        fresh = not self.path.exists() or self.path.stat().st_size == 0
        if fresh or not _table_exists(self.conn, "sources"):
            self._create_base_schema()
            self._base_schema_created = True

        if not self._migration_applied(MIGRATION_ID):
            self._backup_database()
            self._apply_migration(MIGRATION_ID)

    def _create_base_schema(self) -> None:
        """Create the canonical Phase-1 schema for a brand new database file."""
        if not BASE_SCHEMA.exists():
            raise IngestionError(f"Base schema not found: {BASE_SCHEMA}")
        sql = BASE_SCHEMA.read_text(encoding="utf-8")
        for statement in _split_sql_statements(sql):
            try:
                self.conn.execute(statement)
            except sqlite3.DatabaseError as exc:  # pragma: no cover - defensive
                raise IngestionError(f"Base schema statement failed: {exc}") from exc

    def _backup_database(self) -> None:
        """Project-local backup of the database before the first additive migration."""
        backup_dir = project_path(STATE / "backups")
        backup_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        target = project_path(
            backup_dir / f"{self.path.stem}.pre-{MIGRATION_ID}.{stamp}.bak"
        )
        destination = sqlite3.connect(str(target))
        try:
            self.conn.backup(destination)
            destination.commit()
        finally:
            destination.close()
        self._backup_path = str(target)

    def _migration_applied(self, migration_id: str) -> bool:
        if not _table_exists(self.conn, "schema_migrations"):
            return False
        row = self.conn.execute(
            "SELECT 1 FROM schema_migrations WHERE migration_id = ?", (migration_id,)
        ).fetchone()
        return row is not None

    def _apply_migration(self, migration_id: str) -> None:
        path = MIGRATIONS_DIR / f"{migration_id}.sql"
        if not path.exists():
            raise IngestionError(f"Migration file not found: {path}")
        sql = path.read_text(encoding="utf-8")
        checksum = hashlib.sha256(sql.encode("utf-8")).hexdigest()
        applied_at = _now()

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            for statement in _split_sql_statements(sql):
                match = _ALTER_RE.match(statement)
                if match:
                    table = match.group("table")
                    column = match.group("column")
                    if column in _column_names(self.conn, table):
                        continue  # introspection-safe: column already present
                self.conn.execute(statement)
            self.conn.execute(
                "INSERT OR REPLACE INTO schema_migrations "
                "(migration_id, applied_at, checksum) VALUES (?, ?, ?)",
                (migration_id, applied_at, checksum),
            )
            self._backfill_canonical_urls()
            self._sync_holdout_rules()
            self._sync_catalog_fts()
            self.conn.execute("COMMIT")
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise

    # -- migration helpers -------------------------------------------------

    def _backfill_canonical_urls(self) -> None:
        """Fill the additive canonical URL columns of the Phase-1 rows.

        Phase-1 rows keep their id, title, url and every other column; only the
        new (initially NULL) columns are populated.
        """
        applied_at = _now()
        rows = self.conn.execute(
            "SELECT item_id, source_id, url, origin FROM catalog_items"
        ).fetchall()
        for row in rows:
            url = row["url"] or ""
            canonical = canonical_url(url) if url else None
            host, path = ("", "")
            if canonical:
                host, path = canonical_host_path(canonical)
            self.conn.execute(
                "UPDATE catalog_items SET canonical_url = ?, canonical_host = ?, "
                "canonical_path = ?, first_seen_at = COALESCE(first_seen_at, ?), "
                "last_seen_at = COALESCE(last_seen_at, ?) WHERE item_id = ?",
                (canonical, host, path, applied_at, applied_at, row["item_id"]),
            )
            self.conn.execute(
                "INSERT OR IGNORE INTO catalog_item_origins "
                "(item_id, source_id, url, canonical_url, role, origin_kind, "
                " discovered_at, discovery_metadata_json) "
                "VALUES (?, ?, ?, ?, 'phase1_primary', ?, ?, NULL)",
                (row["item_id"], row["source_id"], url, canonical, row["origin"], applied_at),
            )

        doc_rows = self.conn.execute("SELECT doc_id, url FROM raw_documents").fetchall()
        for row in doc_rows:
            url = row["url"] or ""
            if not url:
                continue
            canonical = canonical_url(url)
            host, path = canonical_host_path(canonical)
            self.conn.execute(
                "UPDATE raw_documents SET canonical_url = ?, canonical_host = ?, "
                "canonical_path = ?, first_seen_at = COALESCE(first_seen_at, ?), "
                "last_seen_at = COALESCE(last_seen_at, ?) WHERE doc_id = ?",
                (canonical, host, path, applied_at, applied_at, row["doc_id"]),
            )

    def _sync_holdout_rules(self) -> None:
        """Project eval_contamination_rules into the normalised URL rule table."""
        if not _table_exists(self.conn, "eval_contamination_rules"):
            return
        rows = self.conn.execute(
            "SELECT rule_id, source_id, source_name, rule_type, host_or_url_pattern, "
            "block_from_rag, block_from_skill_synthesis, reason FROM eval_contamination_rules"
        ).fetchall()
        for row in rows:
            pattern = row["host_or_url_pattern"] or ""
            canonical_pattern = canonical_url(pattern) if pattern else ""
            host, path = ("", "")
            if canonical_pattern:
                host, path = canonical_host_path(canonical_pattern)
            host_alt = host[4:] if host.startswith("www.") else ""
            self.conn.execute(
                "INSERT OR REPLACE INTO holdout_url_rules "
                "(rule_id, source_id, source_name, rule_type, pattern, canonical_pattern, "
                " host, host_alt, path_prefix, block_from_rag, block_from_skill_synthesis, reason) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    row["rule_id"], row["source_id"], row["source_name"],
                    row["rule_type"], pattern, canonical_pattern, host, host_alt, path,
                    row["block_from_rag"], row["block_from_skill_synthesis"], row["reason"],
                ),
            )

    def _sync_catalog_fts(self) -> None:
        """Keep the already populated catalog FTS index consistent.

        The Phase-1 index already holds one row per catalog item. It is only
        rebuilt when a real drift is detected, so populated rows are never
        duplicated.
        """
        if not _table_exists(self.conn, "catalog_items_fts"):
            return
        drift = self.conn.execute(
            "SELECT COUNT(*) FROM catalog_items c "
            "LEFT JOIN catalog_items_fts f ON f.rowid = c.rowid "
            "WHERE f.rowid IS NULL "
            "   OR COALESCE(f.item_id, '') IS NOT COALESCE(c.item_id, '') "
            "   OR COALESCE(f.source_id, '') IS NOT COALESCE(c.source_id, '') "
            "   OR COALESCE(f.source_name, '') IS NOT COALESCE(c.source_name, '') "
            "   OR COALESCE(f.title, '') IS NOT COALESCE(c.title, '') "
            "   OR COALESCE(f.url, '') IS NOT COALESCE(c.url, '')"
        ).fetchone()[0]
        orphans = self.conn.execute(
            "SELECT COUNT(*) FROM catalog_items_fts f "
            "LEFT JOIN catalog_items c ON c.rowid = f.rowid WHERE c.rowid IS NULL"
        ).fetchone()[0]
        if drift or orphans:
            self.conn.execute("DELETE FROM catalog_items_fts")
            self.conn.execute(
                "INSERT INTO catalog_items_fts(rowid, item_id, source_id, source_name, title, url) "
                "SELECT rowid, item_id, source_id, source_name, title, url FROM catalog_items"
            )

    # -- run bookkeeping ---------------------------------------------------

    def _start_run(self) -> None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self._run_id = f"{self.adapter}-{stamp}-{uuid.uuid4().hex[:8]}"
        notes = []
        if self._base_schema_created:
            notes.append("base schema created for a new database file")
        if self._backup_path:
            notes.append(f"pre-migration backup: {self._backup_path}")
        self.conn.execute(
            "INSERT INTO ingestion_runs "
            "(run_id, adapter, started_at, finished_at, status, db_path, batch_size, "
            " reason, counters_json, notes) "
            "VALUES (?, ?, ?, NULL, 'running', ?, ?, NULL, NULL, ?)",
            (
                self._run_id, self.adapter, self._started_at, str(self.path),
                self.batch_size, "; ".join(notes) if notes else None,
            ),
        )

    def _load_cursors(self) -> None:
        """Load the last committed successful cursor of every known scope."""
        rows = self.conn.execute(
            "SELECT scope, cursor_json, state, updated_at FROM ingestion_checkpoints "
            "WHERE adapter = ? ORDER BY updated_at ASC, rowid ASC",
            (self.adapter,),
        ).fetchall()
        for row in rows:
            scope = row["scope"]
            if row["state"] in STOP_STATES:
                continue
            self._committed_cursor[scope] = _loads(row["cursor_json"], {}) or {}

    # -- identity helpers --------------------------------------------------

    def _assert_identity(self, source: dict, expected) -> None:
        """Verify ``expected`` against the stored source row.

        ``expected`` is a single string. It must appear (case-insensitively) as a
        literal substring of the source id, name, main URL, archive URL or
        repository URL. A mismatch raises :class:`IngestionError` - an id is
        never silently reassigned.
        """
        if expected is None:
            return
        token = str(expected).strip()
        if not token:
            return
        folded = token.casefold()
        for field in self.IDENTITY_FIELDS:
            value = source.get(field) or ""
            if folded in str(value).casefold():
                return
        shown = {field: source.get(field) for field in self.IDENTITY_FIELDS}
        raise IngestionError(
            f"Source identity mismatch for {source.get('source_id')}: {token!r} "
            f"does not match the stored source ({shown})"
        )

    # -- public API --------------------------------------------------------

    def source(self, source_id: str, expected=None) -> dict:
        """Load an existing Phase-1 source row and verify its identity."""
        row = self.conn.execute(
            "SELECT * FROM sources WHERE source_id = ?", (str(source_id),)
        ).fetchone()
        if row is None:
            raise IngestionError(f"Unknown source id: {source_id!r}")
        data = dict(row)
        self._assert_identity(data, expected)
        return data

    def sources(self, groups=()) -> list[dict]:
        """Return verified, open, RAG-eligible sources of the requested groups.

        ``groups`` are research-group prefixes (``"g2"``, ``"g4a"``, ...);
        an empty tuple returns every verified/open/eligible source.
        """
        sql = (
            "SELECT * FROM sources WHERE COALESCE(is_rag_eligible, 0) = 1 "
            "AND access = 'open' AND verification_status LIKE 'verified%'"
        )
        params: list = []
        wanted = self._normalise_groups(groups)
        if wanted:
            clauses = []
            for group in wanted:
                clauses.append(
                    "(research_group = ? OR research_group LIKE ? ESCAPE '\\')"
                )
                params.append(group)
                params.append(group + "\\_%")
            sql += " AND (" + " OR ".join(clauses) + ")"
        sql += " ORDER BY source_id ASC"
        rows = self.conn.execute(sql, params).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _normalise_groups(groups) -> list[str]:
        if not groups:
            return []
        if isinstance(groups, str):
            groups = [groups]
        normalised: list[str] = []
        for group in groups:
            token = str(group).strip().lower()
            if not token:
                continue
            token = token.split("_", 1)[0]
            if token and token not in normalised:
                normalised.append(token)
        return normalised

    def holdout_rules(self) -> list[dict]:
        """Return the normalised holdout URL rules (provenance preserved)."""
        rows = self.conn.execute(
            "SELECT * FROM holdout_url_rules ORDER BY rule_id"
        ).fetchall()
        return [dict(row) for row in rows]

    # -- catalog -----------------------------------------------------------

    def catalog(self, source, item: Item) -> str:
        """Register a discovered item under its canonical URL (idempotent).

        Returns the stable catalog ``item_id``. An existing Phase-1 item for
        the same canonical URL is re-used (its id never changes) and the new
        source is recorded as an additional origin.
        """
        if not isinstance(item, Item):
            raise IngestionError("catalog() expects an Item instance")
        if not item.url:
            raise IngestionError("catalog() requires an item URL")
        source_id = self._source_id(source)
        source_name = self._source_name(source)

        canonical = canonical_url(item.url)
        host, path = canonical_host_path(canonical)
        now = _now()
        metadata = dict(item.metadata or {})
        origin_kind = item.origin or "phase2"

        existing = self._find_catalog_by_canonical(canonical)
        if existing is None and canonical in self._pending_catalog:
            existing = {
                "item_id": self._pending_catalog[canonical],
                "title": "",
                "published_date": "",
                "language": "",
                "content_class": "",
                "source_id": source_id,
                "first_seen_at": now,
                "metadata": {},
                "origins": [],
            }

        if existing is None:
            item_id = self._allocate_item_id()
            record = {
                "item_id": item_id,
                "source_id": source_id,
                "source_name": source_name,
                "title": item.title or "",
                "url": item.url,
                "published_date": item.published_date or "",
                "origin": origin_kind,
                "http_status": metadata.get("http_status"),
                "language": item.language or "",
                "content_class": item.content_class or "",
                "is_eval_holdout": 1 if self._source_is_holdout(source_id) else 0,
                "canonical_url": canonical,
                "canonical_host": host,
                "canonical_path": path,
                "metadata": metadata,
                "first_seen_at": now,
                "last_seen_at": now,
            }
            self._catalog_buffer.append(record)
            self._pending_catalog[canonical] = item_id
            self._pending_item_ids.add(item_id)
            self._counters["catalog_registered"] += 1
            self._counters["catalog_new"] += 1
        else:
            item_id = existing["item_id"]
            record = {
                "item_id": item_id,
                "source_id": source_id,
                "source_name": source_name,
                "title": item.title or "",
                "url": item.url,
                "published_date": item.published_date or "",
                "origin": origin_kind,
                "http_status": metadata.get("http_status"),
                "language": item.language or "",
                "content_class": item.content_class or "",
                "is_eval_holdout": 1 if self._source_is_holdout(source_id) else 0,
                "canonical_url": canonical,
                "canonical_host": host,
                "canonical_path": path,
                "metadata": metadata,
                "first_seen_at": existing.get("first_seen_at") or now,
                "last_seen_at": now,
            }
            self._catalog_buffer.append(record)
            self._counters["catalog_registered"] += 1
            self._counters["catalog_reused"] += 1

        origins = list(existing.get("origins") or []) if existing else []
        origins.append(
            {
                "item_id": item_id,
                "source_id": source_id,
                "source_name": source_name,
                "url": item.url,
                "canonical_url": canonical,
                "origin": origin_kind,
                "role": "discovery",
                "run_id": self._run_id,
                "at": now,
            }
        )
        record["metadata"] = self._merge_catalog_metadata(
            existing.get("metadata") if existing else {}, metadata, origins, canonical
        )
        self._origin_buffer.append(
            {
                "item_id": item_id,
                "source_id": source_id,
                "url": item.url,
                "canonical_url": canonical,
                "role": "discovery",
                "origin_kind": origin_kind,
                "discovered_at": now,
                "metadata": metadata,
                "run_id": self._run_id,
            }
        )
        # Phase-1 siblings that share this canonical URL stay reachable as
        # origins of the owning item (no Phase-1 row is deleted or renumbered).
        for sibling_id in (existing.get("sibling_ids") or []) if existing else []:
            sibling = self.conn.execute(
                "SELECT url, source_id FROM catalog_items WHERE item_id = ?", (sibling_id,)
            ).fetchone()
            if sibling is None:
                continue
            self._origin_buffer.append(
                {
                    "item_id": item_id,
                    "source_id": sibling["source_id"],
                    "url": sibling["url"],
                    "canonical_url": canonical,
                    "role": "phase1_sibling",
                    "origin_kind": "phase1",
                    "discovered_at": now,
                    "metadata": {"phase1_item_id": sibling_id},
                    "run_id": self._run_id,
                }
            )
        self._maybe_flush()
        return item_id

    # -- documents ---------------------------------------------------------

    def document(self, source, item_id, doc: Document) -> str:
        """Register the *actual* full text of a report.

        Dedupe is exact: an identical canonical content hash re-uses the stored
        document and records the new URL/source/license as an alias, so no
        provenance is lost. If any origin of the content is a holdout, the
        document is tainted and becomes non-retrievable.
        """
        if not isinstance(doc, Document):
            raise IngestionError("document() expects a Document instance")
        text = doc.text or ""
        if not text.strip():
            raise IngestionError(
                f"document() refuses to store empty content for {doc.url!r}; "
                "titles, index entries and error pages are not full text"
            )
        if not doc.url:
            raise IngestionError("document() requires a document URL")

        source_id = self._source_id(source)
        source_name = self._source_name(source)
        canonical = canonical_url(doc.url)
        host, path = canonical_host_path(canonical)
        sha = content_hash(text)
        now = _now()

        holdout, holdout_reason = self._holdout_state(source_id, item_id, canonical)
        license_info = self._resolve_license(doc)
        metadata = dict(doc.metadata or {})
        provenance = {
            "source_id": source_id,
            "source_name": source_name,
            "item_id": item_id,
            "url": doc.url,
            "canonical_url": canonical,
            "fetched_url": metadata.get("fetched_url") or metadata.get("final_url") or doc.url,
            "body_cache_path": metadata.get("body_cache_path") or metadata.get("body_path"),
            "retrieval_scope": metadata.get("retrieval_scope") or "full_text",
            "content_hash_algorithm": "sha256-normalised",
            "canonical_sha256": sha,
            "license": license_info,
            "holdout": {"is_holdout": 1 if holdout else 0, "reason": holdout_reason},
        }
        stored_metadata = self._merge_metadata(metadata, provenance)

        fields = {
            "doc_id": "",
            "item_id": item_id,
            "source_id": source_id,
            "url": doc.url,
            "canonical_url": canonical,
            "canonical_host": host,
            "canonical_path": path,
            "canonical_sha256": sha,
            "title": metadata.get("title") or self._catalog_title(item_id) or "",
            "published_date": doc.published_date or "",
            "fetched_at": metadata.get("fetched_at") or now,
            "tech_stack_csv": "; ".join(doc.tech_stack or ()),
            "cwe_csv": "; ".join(doc.cwe or ()),
            "raw_content": text,
            "license_snapshot": license_info["license_snapshot"],
            "redistribution_allowed": license_info["redistribution_allowed"],
            "content_class": metadata.get("content_class") or "",
            "content_type": doc.content_type or "text/plain",
            "language": metadata.get("language") or "",
            "metadata_json": _json(stored_metadata),
            "license_id": license_info["license_id"],
            "license_origin": license_info["license_origin"],
            "license_obligation": license_info["license_obligation"],
            "retrieval_scope": metadata.get("retrieval_scope") or "full_text",
            "is_holdout": 1 if holdout else 0,
            "holdout_reason": holdout_reason,
            "first_seen_at": now,
            "last_seen_at": now,
        }

        # --- locate an existing document (pending buffer first, then the DB) ---
        # Identity of a raw document is its exact canonical content hash. The
        # URL is a *property* of an origin, not of the document: two different
        # URLs carrying byte-identical content are the same document and are
        # linked as aliases.
        base_id = self._pending_by_sha.get(sha)
        base = self._doc_buffer.get(base_id) if base_id else None
        if base is None:
            row = self.conn.execute(
                "SELECT doc_id, first_seen_at, is_holdout, canonical_sha256, "
                "url, canonical_url FROM raw_documents WHERE canonical_sha256 = ? LIMIT 1",
                (sha,),
            ).fetchone()
            if row is not None:
                base = {
                    "doc_id": row["doc_id"],
                    "pending": False,
                    "first_seen_at": row["first_seen_at"],
                    "fields": {},
                    "is_holdout": row["is_holdout"],
                    "holdout_reason": None,
                    "primary_url": row["url"],
                    "primary_canonical_url": row["canonical_url"],
                }
                base_id = row["doc_id"]
        if base is None:
            # The same URL may already carry a *different* content hash. The
            # stored document is immutable (Phase-2 never overwrites a fetched
            # body), so the new content becomes its own document and the URL is
            # shared through the alias table.
            row = self.conn.execute(
                "SELECT doc_id, first_seen_at, is_holdout, canonical_sha256, "
                "url, canonical_url FROM raw_documents "
                "WHERE canonical_url = ? OR url = ? ORDER BY rowid LIMIT 1",
                (canonical, doc.url),
            ).fetchone()
            if row is not None:
                base = {
                    "doc_id": row["doc_id"],
                    "pending": False,
                    "first_seen_at": row["first_seen_at"],
                    "fields": {},
                    "is_holdout": row["is_holdout"],
                    "holdout_reason": None,
                    "primary_url": row["url"],
                    "primary_canonical_url": row["canonical_url"],
                    "url_conflict": row["canonical_sha256"] != sha,
                }
                base_id = row["doc_id"]

        if base is None:
            doc_id = f"DOC-{sha[:16]}"
            fields["doc_id"] = doc_id
            record = {
                "doc_id": doc_id,
                "pending": True,
                "first_seen_at": now,
                "fields": fields,
                "is_holdout": 1 if holdout else 0,
                "holdout_reason": holdout_reason,
                "primary_url": doc.url,
                "primary_canonical_url": canonical,
            }
            self._doc_buffer[doc_id] = record
            self._pending_by_sha[sha] = doc_id
            self._pending_by_canon[canonical] = doc_id
            self._counters["documents_stored"] += 1
        else:
            doc_id = base["doc_id"]
            record = base
            already_holdout = bool(base.get("is_holdout"))
            if already_holdout or holdout:
                # taint is sticky: if any origin is a holdout the document can
                # never become retrievable again
                record["is_holdout"] = 1
                reason = holdout_reason or base.get("holdout_reason")
                record["holdout_reason"] = reason
                record.setdefault("fields", {})["is_holdout"] = 1
                record["fields"]["holdout_reason"] = reason
            if record.get("pending"):
                # the row is not committed yet: fill in the missing provenance
                record["fields"].setdefault("first_seen_at", record.get("first_seen_at") or now)
            elif not record.get("url_conflict"):
                # the stored body is authoritative; only provenance is refreshed
                pass
            self._pending_by_sha.setdefault(sha, doc_id)
            self._pending_by_canon.setdefault(canonical, doc_id)
            self._counters["document_aliases"] += 1

        # every origin (including the primary one) is recorded as an alias so
        # URL / source / license / holdout provenance is never lost
        self._alias_buffer.append(
            {
                "doc_id": doc_id,
                "url": doc.url,
                "canonical_url": canonical,
                "canonical_sha256": sha,
                "source_id": source_id,
                "source_name": source_name,
                "item_id": item_id,
                "license_id": license_info["license_id"],
                "license_origin": license_info["license_origin"],
                "license_snapshot": license_info["license_snapshot"],
                "is_holdout": 1 if (holdout or record.get("is_holdout")) else 0,
                "holdout_reason": holdout_reason or record.get("holdout_reason"),
                "discovered_at": now,
                "metadata": stored_metadata,
                "run_id": self._run_id,
                "is_primary": base is None,
            }
        )

        self._maybe_flush()
        return doc_id

    def known_document(self, url: str) -> bool:
        """True when a full document (or a content-duplicate alias) exists."""
        if not url:
            return False
        canonical = canonical_url(url)
        if canonical in self._pending_by_canon:
            return True
        row = self.conn.execute(
            "SELECT 1 FROM raw_documents WHERE url = ? OR canonical_url = ? LIMIT 1",
            (url, canonical),
        ).fetchone()
        if row is not None:
            return True
        row = self.conn.execute(
            "SELECT 1 FROM document_aliases WHERE url = ? OR canonical_url = ? LIMIT 1",
            (url, canonical),
        ).fetchone()
        return row is not None

    def known_url(self, url: str) -> bool:
        """True when the URL was already observed (document or catalog entry)."""
        if not url:
            return False
        canonical = canonical_url(url)
        if canonical in self._pending_by_canon:
            return True
        row = self.conn.execute(
            "SELECT 1 FROM raw_documents WHERE url = ? OR canonical_url = ? LIMIT 1",
            (url, canonical),
        ).fetchone()
        if row is not None:
            return True
        row = self.conn.execute(
            "SELECT 1 FROM catalog_items WHERE url = ? OR canonical_url = ? LIMIT 1",
            (url, canonical),
        ).fetchone()
        if row is not None:
            return True
        row = self.conn.execute(
            "SELECT 1 FROM document_aliases WHERE url = ? OR canonical_url = ? LIMIT 1",
            (url, canonical),
        ).fetchone()
        return row is not None

    # -- checkpoints -------------------------------------------------------

    def cursor(self, scope: str) -> dict:
        """Last committed cursor of ``scope`` (empty when nothing is committed)."""
        return dict(self._committed_cursor.get(str(scope)) or {})

    def checkpoint(self, scope: str, cursor, *, state: str = "running",
                   error=None, force: bool = False) -> None:
        """Record a checkpoint and flush the buffer at the batch boundary.

        ``force=True`` flushes immediately (terminal page/source state).

        * A stop receipt (``blocked``/``failed``) preserves the last committed
          successful cursor - it never claims progress that did not happen.
        * A scope with problems recorded since its last checkpoint does not
          advance the cursor either; the state is downgraded to ``partial`` and
          the reason is stored.
        * Everything else advances the cursor atomically together with the
          buffered records.
        """
        if state not in ("running",) + TERMINAL_STATES:
            raise IngestionError(f"Illegal checkpoint state: {state!r}")
        scope_key = str(scope)
        now = _now()
        payload = dict(cursor or {})
        pending_problems = self._pending_problems.get(scope_key, 0)

        effective_state = state
        stored_cursor = payload
        note = error
        if state in STOP_STATES:
            stored_cursor = dict(self._committed_cursor.get(scope_key) or {})
            note = error or f"scope {scope_key} stopped in state {state}"
        elif pending_problems:
            stored_cursor = dict(self._committed_cursor.get(scope_key) or {})
            effective_state = "partial"
            note = error or (
                f"cursor not advanced: {pending_problems} unresolved problem(s) "
                f"recorded for scope {scope_key}"
            )

        self._checkpoint_buffer[scope_key] = {
            "scope": scope_key,
            "cursor": stored_cursor,
            "state": effective_state,
            "error": note,
            "updated_at": now,
            "advance": effective_state not in STOP_STATES and not pending_problems,
        }
        if force:
            self._flush()
        else:
            self._maybe_flush()

    def problem(self, scope: str, message: str, *, url=None, status=None) -> None:
        """Persist an explicit incomplete/blocked/error observation."""
        now = _now()
        scope_key = str(scope) if scope is not None else None
        self._problem_buffer.append(
            {
                "scope": scope_key,
                "message": str(message),
                "url": url,
                "status": status,
                "created_at": now,
            }
        )
        self._counters["problems"] += 1
        if scope_key is not None:
            self._pending_problems[scope_key] = self._pending_problems.get(scope_key, 0) + 1
        self._maybe_flush()

    def partial(self, reason: str) -> None:
        """Mark the run as an intentionally limited/partial run."""
        text = str(reason)
        if text and text not in self._partial_reasons:
            self._partial_reasons.append(text)

    # -- finish ------------------------------------------------------------

    def finish(self, status: str = "complete") -> dict:
        """Flush everything, persist the truthful counters and return a summary."""
        if self._closed:
            raise IngestionError("finish() called on a closed Store")
        if status not in ("running",) + TERMINAL_STATES:
            raise IngestionError(f"Illegal run status: {status!r}")

        self._flush()

        unresolved = self._count(
            "SELECT COUNT(*) FROM ingestion_problems WHERE run_id = ?", self._run_id
        )
        checkpoint_rows = [
            dict(row)
            for row in self.conn.execute(
                "SELECT scope, state, error, updated_at, cursor_json FROM ingestion_checkpoints "
                "WHERE run_id = ? ORDER BY scope",
                (self._run_id,),
            )
        ]
        non_complete = [
            row for row in checkpoint_rows if row["state"] in ("partial", "blocked", "failed")
        ]
        still_running = [row for row in checkpoint_rows if row["state"] == "running"]

        effective = status
        reasons = list(self._partial_reasons)
        if effective == "complete" and (unresolved or non_complete or reasons):
            effective = "partial"
            if unresolved:
                reasons.append(f"{unresolved} problem(s) recorded")
            if non_complete:
                reasons.append(
                    "checkpoints not in state complete: "
                    + ", ".join(f"{row['scope']}={row['state']}" for row in non_complete[:10])
                )

        counters = dict(self._counters)
        counters.update(
            {
                "problems_recorded": unresolved,
                "partial_reasons": reasons,
                "scopes_still_running": len(still_running),
                "total_sources": self._scalar("SELECT COUNT(*) FROM sources"),
                "total_catalog_items": self._scalar("SELECT COUNT(*) FROM catalog_items"),
                "total_raw_documents": self._scalar("SELECT COUNT(*) FROM raw_documents"),
                "total_document_aliases": self._scalar("SELECT COUNT(*) FROM document_aliases"),
                "total_safe_documents": self._scalar("SELECT COUNT(*) FROM v_documents_safe"),
                "run_catalog_items": self._count(
                    "SELECT COUNT(*) FROM catalog_items WHERE last_run_id = ?", self._run_id
                ),
                "run_documents": self._count(
                    "SELECT COUNT(*) FROM raw_documents WHERE first_run_id = ?", self._run_id
                ),
            }
        )

        finished_at = _now()
        self.conn.execute(
            "UPDATE ingestion_runs SET finished_at = ?, status = ?, reason = ?, "
            "counters_json = ? WHERE run_id = ?",
            (
                finished_at, effective,
                "; ".join(reasons) if reasons else None,
                _json(counters), self._run_id,
            ),
        )

        summary = {
            "run_id": self._run_id,
            "adapter": self.adapter,
            "status": effective,
            "requested_status": status,
            "started_at": self._started_at,
            "finished_at": finished_at,
            "db_path": str(self.path),
            "batch_size": self.batch_size,
            "backup_path": self._backup_path,
            "counters": counters,
            "problems": unresolved,
            "partial_reasons": reasons,
            "checkpoints": [
                {
                    "scope": row["scope"],
                    "state": row["state"],
                    "error": row["error"],
                    "updated_at": row["updated_at"],
                    "cursor": _loads(row["cursor_json"], {}),
                }
                for row in checkpoint_rows
            ],
        }
        return summary

    def close(self) -> None:
        """Flush the remaining buffer and close the database connection."""
        if self._closed:
            return
        try:
            self._flush()
            row = self.conn.execute(
                "SELECT status FROM ingestion_runs WHERE run_id = ?", (self._run_id,)
            ).fetchone()
            if row is not None and row["status"] == "running":
                self.conn.execute(
                    "UPDATE ingestion_runs SET finished_at = ?, status = 'failed', "
                    "reason = 'run closed without finish()' WHERE run_id = ?",
                    (_now(), self._run_id),
                )
        finally:
            self._closed = True
            try:
                self.conn.close()
            except sqlite3.DatabaseError:
                pass

    # -- internals ---------------------------------------------------------

    def _scalar(self, sql: str, *params) -> int:
        row = self.conn.execute(sql, params).fetchone()
        return int(row[0]) if row and row[0] is not None else 0

    def _count(self, sql: str, *params) -> int:
        """``_scalar`` with a single positional parameter."""
        row = self.conn.execute(sql, params).fetchone()
        return int(row[0]) if row and row[0] is not None else 0

    @staticmethod
    def _source_id(source) -> str | None:
        if isinstance(source, dict):
            return source.get("source_id")
        return str(source) if source is not None else None

    @staticmethod
    def _source_name(source) -> str:
        if isinstance(source, dict):
            return source.get("name") or ""
        return ""

    def _find_catalog_by_canonical(self, canonical: str) -> dict | None:
        """Find the catalog item that owns ``canonical``.

        Phase-1 may contain several rows whose URLs differ only by a tracking
        parameter or a fragment (they share one canonical URL). Those rows are
        never deleted or merged - the earliest one owns the canonical URL and
        the siblings are recorded as additional origins so the provenance of
        every Phase-1 row stays reachable.
        """
        rows = self.conn.execute(
            "SELECT item_id, url, title, published_date, language, content_class, "
            "source_id, source_name, first_seen_at, discovery_metadata_json "
            "FROM catalog_items WHERE canonical_url = ? ORDER BY rowid ASC",
            (canonical,),
        ).fetchall()
        if not rows:
            row = self.conn.execute(
                "SELECT item_id, url, title, published_date, language, content_class, "
                "source_id, source_name, first_seen_at, discovery_metadata_json "
                "FROM catalog_items WHERE url = ? ORDER BY rowid ASC LIMIT 1",
                (canonical,),
            ).fetchone()
            rows = [row] if row is not None else []
        if not rows:
            return None

        data = dict(rows[0])
        data["metadata"] = _loads(data.pop("discovery_metadata_json", None), {}) or {}
        origins = list(data["metadata"].get("origins") or [])
        known = {(o.get("item_id"), o.get("url")) for o in origins if isinstance(o, dict)}
        for sibling in rows[1:]:
            key = (sibling["item_id"], sibling["url"])
            if key in known:
                continue
            known.add(key)
            origins.append(
                {
                    "item_id": sibling["item_id"],
                    "source_id": sibling["source_id"],
                    "source_name": sibling["source_name"],
                    "url": sibling["url"],
                    "canonical_url": canonical,
                    "origin": "phase1_sibling",
                    "role": "alias",
                    "at": sibling["first_seen_at"],
                }
            )
        data["origins"] = origins
        data["sibling_ids"] = [sibling["item_id"] for sibling in rows[1:]]
        return data

    def _allocate_item_id(self) -> str:
        row = self.conn.execute(
            "SELECT MAX(CAST(SUBSTR(item_id, 5) AS INTEGER)) FROM catalog_items "
            "WHERE item_id LIKE 'ITM-%'"
        ).fetchone()
        highest = int(row[0] or 0)
        candidate = highest + 1
        while True:
            candidate_id = f"ITM-{candidate:05d}"
            if candidate_id not in self._pending_item_ids and not self.conn.execute(
                "SELECT 1 FROM catalog_items WHERE item_id = ?", (candidate_id,)
            ).fetchone():
                return candidate_id
            candidate += 1

    def _catalog_title(self, item_id) -> str:
        if not item_id:
            return ""
        row = self.conn.execute(
            "SELECT title FROM catalog_items WHERE item_id = ?", (item_id,)
        ).fetchone()
        return (row["title"] if row else "") or ""

    def _source_is_holdout(self, source_id) -> bool:
        if not source_id:
            return False
        row = self.conn.execute(
            "SELECT source_type, content_class, is_rag_eligible FROM sources WHERE source_id = ?",
            (source_id,),
        ).fetchone()
        if row is None:
            return False
        if not row["is_rag_eligible"]:
            return True
        if (row["source_type"] or "") in HOLDOUT_SOURCE_TYPES:
            return True
        if (row["content_class"] or "") in HOLDOUT_CONTENT_CLASSES:
            return True
        rule = self.conn.execute(
            "SELECT 1 FROM holdout_url_rules WHERE source_id = ? AND block_from_rag = 1 LIMIT 1",
            (source_id,),
        ).fetchone()
        return rule is not None

    def _holdout_state(self, source_id, item_id, canonical: str) -> tuple[bool, str | None]:
        if self._source_is_holdout(source_id):
            return True, "source is an evaluation/training holdout"
        if item_id:
            row = self.conn.execute(
                "SELECT is_eval_holdout FROM catalog_items WHERE item_id = ?", (item_id,)
            ).fetchone()
            if row is not None and row["is_eval_holdout"]:
                return True, "catalog item is flagged as evaluation holdout"
        host, path = canonical_host_path(canonical)
        if host:
            rule = self.conn.execute(
                "SELECT rule_id, source_id, source_name, reason FROM holdout_url_rules "
                "WHERE block_from_rag = 1 "
                "  AND (host = ? OR (host_alt <> '' AND host_alt = ?)) "
                "  AND substr(?, 1, length(path_prefix)) = path_prefix "
                "ORDER BY rule_id LIMIT 1",
                (host, host[4:] if host.startswith("www.") else "", path),
            ).fetchone()
            if rule is not None:
                return True, (
                    f"holdout url rule #{rule['rule_id']} ({rule['source_name']}): {rule['reason']}"
                )
        return False, None

    def _resolve_license(self, doc: Document) -> dict:
        """Conservative license resolution.

        Only an exact authoritative identifier grants redistribution. A license
        string that merely *contains* an allowed identifier inside a longer,
        ambiguous expression is treated as unknown.
        """
        declared = (doc.license_id or "").strip()
        origin = "document.license_id" if declared else "unknown"
        snapshot = declared
        if not declared:
            metadata = doc.metadata or {}
            for key in ("license_id", "license", "spdx_id", "license_spdx"):
                value = metadata.get(key)
                if isinstance(value, str) and value.strip():
                    declared = value.strip()
                    snapshot = value
                    origin = f"metadata.{key}"
                    break
        if not declared:
            return {
                "license_id": None,
                "license_origin": "unknown",
                "license_snapshot": "",
                "license_obligation": "unknown",
                "redistribution_allowed": 0,
            }
        allowed = declared in ALLOWED_REDISTRIBUTION
        return {
            "license_id": declared,
            "license_origin": origin,
            "license_snapshot": snapshot,
            "license_obligation": LICENSE_OBLIGATIONS.get(declared, "unknown"),
            "redistribution_allowed": 1 if allowed else 0,
        }

    @staticmethod
    def _merge_metadata(base: dict, extra: dict) -> dict:
        merged = dict(base or {})
        merged.update(extra or {})
        return merged

    @staticmethod
    def _merge_catalog_metadata(base: dict, extra: dict, origins: list, canonical: str) -> dict:
        merged = dict(base or {})
        merged.update(extra or {})
        merged["origins"] = origins
        merged["canonical_url"] = canonical
        return merged

    # -- buffering / flushing ----------------------------------------------

    def _pending_count(self) -> int:
        """Number of *logical* records waiting to be committed.

        Origin rows and alias rows are provenance children of their catalog /
        document record, so they are not counted separately: the batch size
        therefore reflects the number of catalog items, documents and problems,
        which is what the ingestion contract counts.
        """
        return (
            len(self._catalog_buffer)
            + len(self._doc_buffer)
            + len(self._problem_buffer)
        )

    def _maybe_flush(self) -> bool:
        if self._pending_count() >= self.batch_size:
            return self._flush()
        return False

    def _flush(self) -> bool:
        if self._pending_count() == 0 and not self._checkpoint_buffer:
            return False
        conn = self.conn
        conn.execute("BEGIN IMMEDIATE")
        try:
            self._flush_catalog()
            self._flush_documents()
            self._flush_aliases()
            self._flush_problems()
            self._flush_checkpoints()
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.DatabaseError:
                pass
            # the committed cursor must not advance when the transaction failed
            raise
        # only now are the cursor / problem bookkeeping durable
        for checkpoint in self._checkpoint_buffer.values():
            if checkpoint.get("advance"):
                self._committed_cursor[checkpoint["scope"]] = dict(checkpoint["cursor"] or {})
            self._pending_problems.pop(checkpoint["scope"], None)
        self._catalog_buffer.clear()
        self._origin_buffer.clear()
        self._doc_buffer.clear()
        self._alias_buffer.clear()
        self._problem_buffer.clear()
        self._checkpoint_buffer.clear()
        self._pending_by_sha.clear()
        self._pending_by_canon.clear()
        self._pending_catalog.clear()
        self._pending_item_ids.clear()
        self._counters["commits"] += 1
        return True

    def _flush_catalog(self) -> None:
        for record in self._catalog_buffer:
            item_id = record["item_id"]
            existing = self.conn.execute(
                "SELECT item_id, title, published_date, language, content_class "
                "FROM catalog_items WHERE item_id = ?",
                (item_id,),
            ).fetchone()
            if existing is not None:
                # Phase-1 row: keep every Phase-1 value, only fill empty fields
                # and refresh the additive provenance columns.
                title = existing["title"] or record["title"]
                published = existing["published_date"] or record["published_date"]
                language = existing["language"] or record["language"]
                content_class = existing["content_class"] or record["content_class"]
                self.conn.execute(
                    "UPDATE catalog_items SET title = ?, published_date = ?, language = ?, "
                    "content_class = ?, canonical_url = ?, canonical_host = ?, canonical_path = ?, "
                    "discovery_metadata_json = ?, last_seen_at = ?, last_run_id = ? "
                    "WHERE item_id = ?",
                    (
                        title, published, language, content_class,
                        record["canonical_url"], record["canonical_host"], record["canonical_path"],
                        _json(record["metadata"]), record["last_seen_at"], self._run_id, item_id,
                    ),
                )
                continue

            self.conn.execute(
                "INSERT INTO catalog_items (item_id, source_id, source_name, title, url, "
                "published_date, origin, http_status, language, content_class, is_eval_holdout, "
                "canonical_url, canonical_host, canonical_path, discovery_metadata_json, "
                "first_seen_at, last_seen_at, first_run_id, last_run_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    item_id, record["source_id"], record["source_name"], record["title"],
                    record["url"], record["published_date"], record["origin"],
                    record["http_status"], record["language"], record["content_class"],
                    record["is_eval_holdout"], record["canonical_url"], record["canonical_host"],
                    record["canonical_path"], _json(record["metadata"]), record["first_seen_at"],
                    record["last_seen_at"], self._run_id, self._run_id,
                ),
            )

        for origin in self._origin_buffer:
            self.conn.execute(
                "INSERT OR IGNORE INTO catalog_item_origins (item_id, source_id, url, "
                "canonical_url, role, origin_kind, discovered_at, discovery_metadata_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    origin["item_id"], origin["source_id"], origin["url"],
                    origin["canonical_url"], origin["role"], origin["origin_kind"],
                    origin["discovered_at"], _json(origin.get("metadata")),
                ),
            )

    #: Column order of the ``raw_documents`` insert (Phase-1 columns first,
    #: then the additive Phase-2 columns).
    RAW_DOCUMENT_COLUMNS = (
        "doc_id", "item_id", "source_id", "url", "canonical_sha256", "published_date",
        "fetched_at", "tech_stack_csv", "cwe_csv", "raw_content", "license_snapshot",
        "redistribution_allowed", "canonical_url", "canonical_host", "canonical_path",
        "title", "content_class", "content_type", "language", "metadata_json",
        "license_id", "license_origin", "license_obligation", "retrieval_scope",
        "is_holdout", "holdout_reason", "first_seen_at", "last_seen_at",
        "first_run_id", "last_run_id",
    )

    def _flush_documents(self) -> None:
        columns = ", ".join(self.RAW_DOCUMENT_COLUMNS)
        placeholders = ", ".join("?" * len(self.RAW_DOCUMENT_COLUMNS))
        # URLs already occupied inside this very buffer (same URL, two contents)
        used_urls: set[str] = set()
        for doc_id, record in self._doc_buffer.items():
            fields = record["fields"]
            existing = self.conn.execute(
                "SELECT doc_id FROM raw_documents WHERE doc_id = ?", (doc_id,)
            ).fetchone()
            if existing is None:
                # ``raw_documents.url`` is UNIQUE. If another document already
                # occupies that exact URL (same URL, different content) the new
                # document keeps its own identity and the URL is shared through
                # the alias table instead of overwriting the stored body.
                url = fields.get("url")
                conflict = self.conn.execute(
                    "SELECT doc_id FROM raw_documents WHERE url = ?", (url,)
                ).fetchone()
                if conflict is not None or url in used_urls:
                    fields["url"] = self._free_url(
                        url, conflict["doc_id"] if conflict else None, used_urls
                    )
                    fields["canonical_url"] = canonical_url(fields["url"])
                    host, path = canonical_host_path(fields["canonical_url"])
                    fields["canonical_host"] = host
                    fields["canonical_path"] = path
                used_urls.add(fields.get("url"))
                values = []
                for column in self.RAW_DOCUMENT_COLUMNS:
                    if column == "doc_id":
                        values.append(doc_id)
                    elif column in ("first_run_id", "last_run_id"):
                        values.append(self._run_id)
                    else:
                        values.append(fields.get(column))
                self.conn.execute(
                    f"INSERT INTO raw_documents ({columns}) VALUES ({placeholders})",
                    values,
                )
                continue

            updates = record.get("fields") or {}
            allowed = (
                "item_id", "source_id", "url", "canonical_sha256", "published_date", "fetched_at",
                "tech_stack_csv", "cwe_csv", "raw_content", "license_snapshot",
                "redistribution_allowed", "canonical_url", "canonical_host", "canonical_path",
                "title", "content_class", "content_type", "language", "metadata_json",
                "license_id", "license_origin", "license_obligation", "retrieval_scope",
                "is_holdout", "holdout_reason", "last_seen_at", "last_run_id",
            )
            pairs = [(key, updates[key]) for key in allowed if key in updates]
            if not pairs:
                continue
            assignments = ", ".join(f"{key} = ?" for key, _ in pairs)
            params = [value for _, value in pairs] + [doc_id]
            self.conn.execute(
                f"UPDATE raw_documents SET {assignments} WHERE doc_id = ?", params
            )

    def _free_url(self, url: str, taken_doc_id: str | None,
                  used_urls: set[str] | None = None) -> str:
        """Return a URL variant that is not occupied by another document.

        The stored body of an already fetched URL is immutable, so a second
        document that happens to carry the same URL keeps a distinct, still
        resolvable URL. The original URL stays recorded in ``document_aliases``.
        """
        base = url or ""
        parts = urlsplit(base)
        used = used_urls or set()
        suffix = 1
        candidate = base
        while True:
            clash = self.conn.execute(
                "SELECT doc_id FROM raw_documents WHERE url = ?", (candidate,)
            ).fetchone()
            free = clash is None or (taken_doc_id and clash["doc_id"] == taken_doc_id)
            if free and candidate not in used:
                return candidate
            marker = f"/content-{uuid.uuid4().hex[:8]}"
            candidate = urlunsplit(
                (parts.scheme, parts.netloc, parts.path, parts.query, marker)
            )
            suffix += 1
            if suffix > 5:  # pragma: no cover - defensive
                return candidate

    def _flush_aliases(self) -> None:
        for alias in self._alias_buffer:
            self.conn.execute(
                "INSERT OR IGNORE INTO document_aliases (doc_id, url, canonical_url, "
                "canonical_sha256, source_id, source_name, item_id, license_id, license_origin, "
                "license_snapshot, is_holdout, holdout_reason, discovered_at, metadata_json, "
                "first_run_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    alias["doc_id"], alias["url"], alias["canonical_url"],
                    alias.get("canonical_sha256"), alias["source_id"], alias.get("source_name"),
                    alias["item_id"], alias["license_id"], alias["license_origin"],
                    alias["license_snapshot"], alias["is_holdout"], alias["holdout_reason"],
                    alias["discovered_at"], _json(alias.get("metadata")), self._run_id,
                ),
            )

    def _flush_problems(self) -> None:
        for problem in self._problem_buffer:
            self.conn.execute(
                "INSERT INTO ingestion_problems (run_id, adapter, scope, message, url, status, "
                "created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    self._run_id, self.adapter, problem["scope"], problem["message"],
                    problem["url"], problem["status"], problem["created_at"],
                ),
            )

    def _flush_checkpoints(self) -> None:
        for checkpoint in self._checkpoint_buffer.values():
            self.conn.execute(
                "INSERT OR REPLACE INTO ingestion_checkpoints (run_id, adapter, scope, "
                "cursor_json, state, error, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    self._run_id, self.adapter, checkpoint["scope"],
                    _json(checkpoint["cursor"]), checkpoint["state"], checkpoint["error"],
                    checkpoint["updated_at"],
                ),
            )

    # -- context manager ---------------------------------------------------

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
