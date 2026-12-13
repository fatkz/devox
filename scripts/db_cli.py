#!/usr/bin/env python3
"""CLI & Query SDK for the Vulnerability Research Knowledge Base (vuln_knowledge_base.db).

Usage examples:
  .venv/bin/python db_cli.py stats
  .venv/bin/python db_cli.py top30
  .venv/bin/python db_cli.py search "request smuggling"
  .venv/bin/python db_cli.py search-items "OAuth"
  .venv/bin/python db_cli.py by-lang tr
  .venv/bin/python db_cli.py rag-safe --vuln-class ssrf
  .venv/bin/python db_cli.py holdouts
  .venv/bin/python db_cli.py sql "SELECT source_id, name, license FROM sources WHERE git_repo_url != '' LIMIT 10"
"""
import argparse
import json
import os
import sqlite3
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(ROOT, "deliverables", "vuln_knowledge_base.db")


def get_conn(db_path=DEFAULT_DB):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def cmd_stats(conn):
    out = {
        "total_independent_sources": conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0],
        "total_catalog_items": conn.execute("SELECT COUNT(*) FROM catalog_items").fetchone()[0],
        "rag_safe_sources": conn.execute("SELECT COUNT(*) FROM v_rag_safe_sources").fetchone()[0],
        "eval_holdout_sources": conn.execute("SELECT COUNT(*) FROM v_eval_holdout_sources").fetchone()[0],
        "by_verification_status": [dict(r) for r in conn.execute(
            "SELECT verification_status, COUNT(*) AS count FROM sources GROUP BY verification_status ORDER BY count DESC"
        )],
        "by_source_type": [dict(r) for r in conn.execute("SELECT * FROM v_stats_by_type")],
        "by_content_class": [dict(r) for r in conn.execute(
            "SELECT content_class, COUNT(*) AS count FROM sources GROUP BY content_class ORDER BY count DESC"
        )],
        "by_language": [dict(r) for r in conn.execute("SELECT * FROM v_stats_by_language")],
        "by_collection_difficulty": [dict(r) for r in conn.execute(
            "SELECT collection_difficulty, COUNT(*) AS count FROM sources GROUP BY collection_difficulty ORDER BY count DESC"
        )],
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))


def cmd_top30(conn):
    rows = [dict(r) for r in conn.execute("SELECT * FROM v_top30_sources")]
    for r in rows:
        print(f"#{r['priority_rank']:02d} [{r['source_id']}] {r['name']} ({r['source_type']} | score={r['priority_score']})")
        print(f"    URL: {r['archive_url'] or r['main_url']}")
        print(f"    Gerekçe: {r['top30_justification']}\n")


def cmd_search(conn, query, limit=15):
    sql = """
    SELECT s.source_id, s.name, s.source_type, s.content_class, s.languages_csv,
           s.is_rag_eligible, s.main_url, ROUND(bm25(sources_fts), 3) AS bm25_score
    FROM sources_fts
    JOIN sources s ON s.source_id = sources_fts.source_id
    WHERE sources_fts MATCH ?
    ORDER BY bm25(sources_fts)
    LIMIT ?
    """
    rows = [dict(r) for r in conn.execute(sql, (query, limit))]
    print(json.dumps(rows, ensure_ascii=False, indent=2))


def cmd_search_items(conn, query, rag_only=False, limit=20):
    sql = """
    SELECT c.item_id, c.source_id, c.source_name, c.title, c.url, c.published_date,
           c.is_eval_holdout, ROUND(bm25(catalog_items_fts), 3) AS bm25_score
    FROM catalog_items_fts
    JOIN catalog_items c ON c.item_id = catalog_items_fts.item_id
    WHERE catalog_items_fts MATCH ?
    """ + (" AND c.is_eval_holdout = 0 " if rag_only else "") + """
    ORDER BY bm25(catalog_items_fts)
    LIMIT ?
    """
    rows = [dict(r) for r in conn.execute(sql, (query, limit))]
    print(json.dumps(rows, ensure_ascii=False, indent=2))


def cmd_by_lang(conn, lang):
    sql = """
    SELECT s.source_id, s.name, s.source_type, s.content_class, s.languages_csv,
           s.verification_status, s.main_url, s.archive_url
    FROM source_languages sl
    JOIN sources s ON s.source_id = sl.source_id
    WHERE sl.lang_code = ?
    ORDER BY s.priority_score DESC
    """
    rows = [dict(r) for r in conn.execute(sql, (lang,))]
    print(json.dumps(rows, ensure_ascii=False, indent=2))


def cmd_rag_safe(conn, vuln_class=None):
    if vuln_class:
        sql = """
        SELECT s.source_id, s.name, s.source_type, s.content_class, s.vuln_classes_csv, s.collection_method, s.archive_url
        FROM v_rag_safe_sources s
        JOIN source_vuln_classes vc ON vc.source_id = s.source_id
        WHERE vc.vuln_class LIKE ?
        """
        rows = [dict(r) for r in conn.execute(sql, (f"%{vuln_class.lower()}%",))]
    else:
        rows = [dict(r) for r in conn.execute("SELECT * FROM v_rag_safe_sources")]
    print(json.dumps(rows, ensure_ascii=False, indent=2))


def cmd_holdouts(conn):
    rows = [dict(r) for r in conn.execute("SELECT * FROM eval_contamination_rules ORDER BY rule_id")]
    print(json.dumps(rows, ensure_ascii=False, indent=2))


def main():
    ap = argparse.ArgumentParser(description="Vulnerability Research Knowledge Base CLI")
    ap.add_argument("--db", default=DEFAULT_DB, help="Path to SQLite database")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("stats")
    sub.add_parser("top30")
    p_s = sub.add_parser("search")
    p_s.add_argument("query")
    p_si = sub.add_parser("search-items")
    p_si.add_argument("query")
    p_si.add_argument("--rag-only", action="store_true")
    p_l = sub.add_parser("by-lang")
    p_l.add_argument("lang")
    p_r = sub.add_parser("rag-safe")
    p_r.add_argument("--vuln-class", default=None)
    sub.add_parser("holdouts")
    p_q = sub.add_parser("sql")
    p_q.add_argument("query")

    args = ap.parse_args()
    conn = get_conn(args.db)
    if args.cmd == "stats":
        cmd_stats(conn)
    elif args.cmd == "top30":
        cmd_top30(conn)
    elif args.cmd == "search":
        cmd_search(conn, args.query)
    elif args.cmd == "search-items":
        cmd_search_items(conn, args.query, args.rag_only)
    elif args.cmd == "by-lang":
        cmd_by_lang(conn, args.lang)
    elif args.cmd == "rag-safe":
        cmd_rag_safe(conn, args.vuln_class)
    elif args.cmd == "holdouts":
        cmd_holdouts(conn)
    elif args.cmd == "sql":
        rows = [dict(r) for r in conn.execute(args.query)]
        print(json.dumps(rows, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
