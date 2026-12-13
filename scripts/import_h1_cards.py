#!/usr/bin/env python3
"""Import curated H1 semantic-staging cards into the RAG knowledge DB.

Joins h1.report_card (facts) + h1.search_card (title/keywords/preconditions) by
reportId and writes one catalog_item + raw_document + knowledge_extraction per
report under the HackerOne source (SRC-0027), then rebuilds the FTS indexes so
`devox knowledge` / RAG retrieval actually surface HackerOne reports.

Runs on a COPY; the caller swaps it in after verification.
"""
import glob, json, os, sqlite3, sys, time

SS = "research/corpus/hackerone/semantic-staging/v1/cards"
SRC = "SRC-0027"
SRC_NAME = "HackerOne Hacktivity (disclosed reports)"
DB = sys.argv[1] if len(sys.argv) > 1 else "/tmp/h1-import.db"

def fact(facts, key):
    v = (facts or {}).get(key) or {}
    return (v.get("value") or "").strip() if isinstance(v, dict) else ""

# ---- load cards, join by reportId ----
reports = {}
n_lines = 0
for path in glob.glob(f"{SS}/**/*.jsonl", recursive=True) + glob.glob(f"{SS}/*.jsonl"):
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                c = json.loads(line)
            except Exception:
                continue
            n_lines += 1
            rid = str(c.get("reportId") or "")
            if not rid:
                continue
            r = reports.setdefault(rid, {})
            if c.get("recordType") == "h1.report_card":
                r["facts"] = c.get("facts") or {}
                r["limitations"] = c.get("limitations") or []
                r["analysisStatus"] = c.get("analysisStatus")
            elif c.get("recordType") == "h1.search_card":
                r["title"] = c.get("title") or ""
                r["headline"] = c.get("headline") or ""
                r["keywords"] = c.get("keywords") or []
                r["preconditions"] = c.get("preconditions") or []

print(f"read {n_lines} card records -> {len(reports)} distinct reports")

# ---- write into DB ----
con = sqlite3.connect(DB)
cur = con.cursor()
now = time.strftime("%Y-%m-%dT%H:%M:%SZ")
ci = rd = ke = 0
for rid, r in reports.items():
    facts = r.get("facts") or {}
    title = (r.get("title") or r.get("headline") or f"HackerOne report {rid}")[:500]
    url = f"https://hackerone.com/reports/{rid}"
    kw = r.get("keywords") or []
    pre = r.get("preconditions") or []
    tech = fact(facts, "affectedComponent")
    vers = fact(facts, "affectedVersions")
    root = fact(facts, "rootCause")
    disc = fact(facts, "discoveryMethod") or fact(facts, "operation")
    vclass = fact(facts, "vulnClass") or (kw[0] if kw else "")
    prec = fact(facts, "preconditions") or "; ".join(pre)
    # searchable body for FTS/RAG
    body = "\n".join(filter(None, [title, r.get("headline") or "",
        "Keywords: " + ", ".join(kw) if kw else "",
        "Affected: " + tech if tech else "", "Versions: " + vers if vers else "",
        "Root cause: " + root if root else "", "Discovery: " + disc if disc else "",
        "Preconditions: " + prec if prec else "",
        "Limitations: " + "; ".join(r.get("limitations") or [])]))
    iid, did, eid = f"h1_{rid}", f"h1doc_{rid}", f"h1ext_{rid}"
    cur.execute("INSERT OR REPLACE INTO catalog_items(item_id,source_id,source_name,title,url,origin,content_class,is_eval_holdout) VALUES(?,?,?,?,?,?,?,0)",
                (iid, SRC, SRC_NAME, title, url, "hackerone", "disclosed-report")); ci += 1
    cur.execute("INSERT INTO catalog_items_fts(item_id,source_id,source_name,title,url) VALUES(?,?,?,?,?)",
                (iid, SRC, SRC_NAME, title, url))
    cur.execute("INSERT OR REPLACE INTO raw_documents(doc_id,item_id,source_id,url,raw_content,redistribution_allowed) VALUES(?,?,?,?,?,0)",
                (did, iid, SRC, url, body)); rd += 1
    cur.execute("""INSERT OR REPLACE INTO knowledge_extractions
        (extraction_id,doc_id,item_id,source_id,cwe_id,vuln_class,target_technology,affected_versions,root_cause,preconditions,discovery_method,verification_proof,false_positive_conditions,bypass_technique,bypass_validity_constraints,extractor_model,verified_by_human,created_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,?)""",
        (eid, did, iid, SRC, "", vclass, tech, vers, root, prec, disc, r.get("headline") or "", "", "", "", "h1-semantic-staging-v1", now)); ke += 1
    cur.execute("INSERT INTO extractions_fts(extraction_id,vuln_class,root_cause,preconditions,discovery_method,false_positive_conditions,bypass_technique) VALUES(?,?,?,?,?,?,?)",
                (eid, vclass, root, prec, disc, "", ""))

con.commit()
print(f"inserted catalog_items={ci} raw_documents={rd} knowledge_extractions={ke}")

# ---- FTS rows were inserted inline (standalone FTS, no external content) ----
con.commit()

# ---- verify ----
print("total catalog_items:", cur.execute("SELECT COUNT(*) FROM catalog_items").fetchone()[0])
print("H1 catalog_items:", cur.execute("SELECT COUNT(*) FROM catalog_items WHERE source_id=?", (SRC,)).fetchone()[0])
print("H1 extractions:", cur.execute("SELECT COUNT(*) FROM knowledge_extractions WHERE source_id=?", (SRC,)).fetchone()[0])
con.close()
