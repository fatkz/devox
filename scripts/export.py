#!/usr/bin/env python3
"""Export enriched sources to final CSV/JSON deliverables + derived fields + stats."""
import csv
import json
import os
import re
from collections import Counter

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.environ.get("OUT_DIR", os.path.join(ROOT, "out"))
DELIV = os.path.join(ROOT, "deliverables")
os.makedirs(DELIV, exist_ok=True)

src = json.load(open(os.path.join(OUT, "sources_enriched.json")))
items = json.load(open(os.path.join(OUT, "items_catalog.json")))


def j(x):
    if isinstance(x, list):
        return "; ".join(str(i) for i in x)
    return "" if x is None else str(x)


def collection(s):
    e = s["live_checks"]
    ma = s.get("machine_access") or {}
    st = s.get("source_type", "")
    rob = e.get("robots", {})
    blocked_all = "/" in (rob.get("generic_disallow") or [])
    main_arch = (s.get("main_url") or "") + " " + (s.get("archive_url") or "")
    is_git_primary = ("github.com" in main_arch or "gitlab.com" in main_arch or "googlesource.com" in main_arch
                      or st in ("github_repository", "academic_dataset", "agent_benchmark", "wiki_knowledge_base")
                      and bool(e.get("github", {}).get("full_name") or ma.get("git")))
    if s.get("access") in ("account_required", "paid"):
        return "Manual review / access permission required (account/paywall must not be bypassed)", "high"
    if is_git_primary and (e.get("github", {}).get("full_name") or ma.get("git")):
        return "Git clone (shallow) + Markdown/JSON/YAML parsing; git pull for incremental updates", "low"
    if e.get("huggingface", {}).get("id"):
        return "Hugging Face datasets API / Parquet download", "low"
    if ma.get("api") and "api.github.com" not in ma.get("api", ""):
        m = "Official REST/GraphQL API" + (" + incremental tracking via RSS" if (ma.get("rss") or e.get("feed", {}).get("feed_url")) else "")
        return m, "low"
    if e.get("bot_challenge") or s.get("verification") == "unreachable":
        return "Manual review; automated access is blocked by bot protection (must not be bypassed) — permission/export request recommended", "high"
    if blocked_all:
        return "robots.txt restricts the entire site — manual selection or publisher permission", "high"
    if st in ("conference_archive", "academic_paper"):
        return "Directory page + PDF/slide download (selective, manual curation)", "medium"
    if ma.get("rss") or e.get("feed", {}).get("feed_url"):
        extra = " + auxiliary Git repository" if (e.get("github", {}).get("full_name") or ma.get("git")) else ""
        return f"discovery via RSS/Atom + individual fetch of article HTML{extra}", "low-medium"
    if e.get("github", {}).get("full_name") or ma.get("git"):
        return "Git repository + individual HTML fetch of web archive pages", "low-medium"
    if ma.get("sitemap") or rob.get("sitemaps"):
        return "URL discovery via sitemap.xml + HTML fetch", "medium"
    return "URL discovery via pagination on HTML archive pages + individual HTML fetch", "medium"


def lic_known(s):
    l = (s.get("license") or "").lower()
    return bool(l) and "unknown" not in l and "none/unspecified" not in l and "noassertion" not in l and l != "none"


def score(s):
    q = {"high": 3, "medium": 2, "low": 1}.get(s.get("quality"), 1)
    acc = 2 if s.get("access") == "open" else 0
    e = s["live_checks"]
    ma = s.get("machine_access") or {}
    has_real_api = bool(ma.get("api") and "api.github.com" not in ma.get("api", ""))
    auto = 2 if (e.get("github", {}).get("full_name") or e.get("huggingface", {}).get("id") or has_real_api) \
        else (1.5 if (e.get("feed", {}).get("feed_url") or ma.get("rss")) else 0.5)
    if e.get("bot_challenge"):
        auto = 0
    lic = 1.5 if lic_known(s) else 0
    vol = 0
    ve = (s.get("volume_estimate") or "").lower()
    m = re.findall(r"[\d][\d,\.]*\s*[kKmM]?", s.get("volume_estimate") or "")
    nums = []
    for t in m:
        t = t.strip().replace(",", "").replace(".", "") if re.match(r"^\d+\.\d{3}$", t.strip()) else t.strip().replace(",", "")
        mult = 1000 if t.lower().endswith("k") else 1_000_000 if t.lower().endswith("m") else 1
        try:
            nums.append(float(t.rstrip("kKmM")) * mult)
        except ValueError:
            pass
    if any(w in ve for w in ("million", "tens of thousands")):
        nums.append(20000)
    elif any(w in ve for w in ("thousands",)):
        nums.append(3000)
    elif any(w in ve for w in ("hundreds",)):
        nums.append(400)
    if nums:
        n = max(nums)
        vol = 2.5 if n >= 2000 else 2.0 if n >= 300 else 1.5 if n >= 50 else 0.5
    rw = 1.5 if s.get("content_class") in ("real_world_report", "advisory_db", "academic_dataset", "methodology_guide", "mixed") else 0
    dn = (s.get("duplication_note") or "").lower()
    is_mirror = s.get("duplication_risk") == "high" and any(w in dn for w in ("mirror", "translation", "relayed", "nvd"))
    dup_pen = -1.5 if is_mirror else (0.5 if s.get("duplication_risk") == "low" else 0)
    ver = 1 if s.get("verification_status", "").startswith("verified") else 0
    return round(q * 2 + acc + auto + lic + vol + rw + dup_pen + ver, 2)


COLS = ["source_id", "name", "main_url", "archive_url", "source_type", "publisher", "language", "country_region",
        "topics", "vuln_classes", "content_class",
        "sample_1_title", "sample_1_url", "sample_2_title", "sample_2_url", "sample_3_title", "sample_3_url",
        "last_updated", "volume_estimate", "volume_basis", "content_format", "access",
        "api", "rss_atom", "sitemap", "git", "download", "collection_features", "rate_limits", "license",
        "robots_txt", "ai_crawlers_blocked_in_robots", "collection_method", "collection_difficulty",
        "quality", "quality_reason", "duplication_risk", "duplication_note",
        "http_main", "http_archive", "bot_challenge_detected", "feed_latest_item", "github_pushed_at", "github_stars",
        "researcher_verification", "verification_status", "verification_date", "priority_score",
        "discovered_via", "notes", "research_group"]

rows = []
for s in src:
    e = s["live_checks"]
    ma = s.get("machine_access") or {}
    # Strict verification status reconciliation: never count search_only or unreachable as fully verified
    if s.get("verification") == "unreachable" or s.get("access") == "unreachable":
        s["verification_status"] = "unverified"
    elif s.get("verification") == "search_only":
        s["verification_status"] = "partially verified (seen only via search/metadata; full content not opened due to bot/SPA block)"
    elif s.get("verification") == "verified_opened" and ma.get("api") and "gitlab.com/api/v4" in ma.get("api", ""):
        s["verification_status"] = "verified"
        e["bot_challenge"] = False
    cm, cd = collection(s)
    s["collection_method"], s["collection_difficulty"] = cm, cd
    s["priority_score"] = score(s)
    smp = (s.get("samples") or []) + [{}] * 3
    rob = e.get("robots", {})
    sitemap = ma.get("sitemap") or "; ".join(rob.get("sitemaps") or [])
    r = {
        "source_id": s["source_id"], "name": s.get("name"), "main_url": s.get("main_url"), "archive_url": s.get("archive_url"),
        "source_type": s.get("source_type"), "publisher": s.get("publisher"), "language": j(s.get("language")),
        "country_region": s.get("country_region", ""), "topics": j(s.get("topics")), "vuln_classes": j(s.get("vuln_classes")),
        "content_class": s.get("content_class"),
        "sample_1_title": smp[0].get("title", ""), "sample_1_url": smp[0].get("url", ""),
        "sample_2_title": smp[1].get("title", ""), "sample_2_url": smp[1].get("url", ""),
        "sample_3_title": smp[2].get("title", ""), "sample_3_url": smp[2].get("url", ""),
        "last_updated": s.get("last_updated_best"), "volume_estimate": s.get("volume_estimate"),
        "volume_basis": s.get("volume_basis"), "content_format": s.get("content_format"), "access": s.get("access"),
        "api": ma.get("api", ""), "rss_atom": ma.get("rss", ""), "sitemap": sitemap, "git": ma.get("git", "") or
        (("https://github.com/" + e["github"]["full_name"]) if e.get("github", {}).get("full_name") else ""),
        "download": ma.get("download", ""), "collection_features": s.get("collection_features"),
        "rate_limits": s.get("rate_limits"), "license": s.get("license"),
        "robots_txt": rob.get("summary", ""), "ai_crawlers_blocked_in_robots": j(sorted(set(rob.get("ai_bots_blocked") or []))),
        "collection_method": cm, "collection_difficulty": cd,
        "quality": s.get("quality"), "quality_reason": s.get("quality_reason"),
        "duplication_risk": s.get("duplication_risk"), "duplication_note": s.get("duplication_note"),
        "http_main": e.get("main_http"), "http_archive": e.get("archive_http"), "bot_challenge_detected": e.get("bot_challenge"),
        "feed_latest_item": e.get("feed", {}).get("feed_latest", ""), "github_pushed_at": e.get("github", {}).get("pushed_at", ""),
        "github_stars": e.get("github", {}).get("stars", ""),
        "researcher_verification": s.get("verification"), "verification_status": s.get("verification_status"),
        "verification_date": s.get("verification_date"), "priority_score": s["priority_score"],
        "discovered_via": s.get("discovered_via"), "notes": s.get("notes"),
        "research_group": s.get("_group") + ("" if not s.get("_also_in_groups") else " (+" + ",".join(s["_also_in_groups"]) + ")"),
    }
    rows.append(r)

with open(os.path.join(DELIV, "sources_inventory.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=COLS)
    w.writeheader()
    w.writerows(rows)

clean = []
for s in src:
    d = {k: v for k, v in s.items() if not k.startswith("_")}
    d["research_group"] = s.get("_group")
    d["live_checks"] = {k: v for k, v in s["live_checks"].items() if k != "feed_items"}
    clean.append(d)
json.dump({"generated": src[0]["verification_date"] if src else "", "count": len(clean), "sources": clean},
          open(os.path.join(DELIV, "sources_inventory.json"), "w"), ensure_ascii=False, indent=1)

IC = ["item_id", "source_id", "source_name", "title", "url", "date", "origin", "http_status", "language", "content_class"]
for i, it in enumerate(items, 1):
    it["item_id"] = f"ITM-{i:05d}"
with open(os.path.join(DELIV, "items_catalog.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=IC)
    w.writeheader()
    w.writerows([{k: it.get(k, "") for k in IC} for it in items])
json.dump(items, open(os.path.join(DELIV, "items_catalog.json"), "w"), ensure_ascii=False, indent=1)

# ---- stats
st = {}
st["total"] = len(rows)
st["verification_status"] = Counter(r["verification_status"] for r in rows)
st["source_type"] = Counter(r["source_type"] for r in rows)
st["content_class"] = Counter(r["content_class"] for r in rows)
lang = Counter()
for s in src:
    for l in s.get("language") or []:
        lang[l] += 1
st["language"] = lang
st["access"] = Counter(r["access"] for r in rows)
st["quality"] = Counter(r["quality"] for r in rows)
st["difficulty"] = Counter(r["collection_difficulty"] for r in rows)
st["has_rss"] = sum(1 for r in rows if r["rss_atom"])
st["has_git"] = sum(1 for r in rows if r["git"])
st["has_api"] = sum(1 for r in rows if r["api"])
st["license_known"] = sum(1 for s in src if lic_known(s))
st["bot_challenge"] = sum(1 for r in rows if r["bot_challenge_detected"])
st["ai_block"] = sum(1 for r in rows if r["ai_crawlers_blocked_in_robots"])
st["items"] = len(items)
st["items_origin"] = Counter(i["origin"] for i in items)
st["dup_risk"] = Counter(r["duplication_risk"] for r in rows)
top = sorted(rows, key=lambda r: -r["priority_score"])[:60]
with open(os.path.join(OUT, "stats.txt"), "w") as f:
    for k, v in st.items():
        f.write(f"{k}: {dict(v) if isinstance(v, Counter) else v}\n")
    f.write("\nTOP60 by score:\n")
    for r in top:
        f.write(f"{r['priority_score']}\t{r['source_id']}\t{r['name']}\t{r['source_type']}\t{r['content_class']}\t{r['access']}\t{r['license']}\t{r['collection_difficulty']}\n")
print(open(os.path.join(OUT, "stats.txt")).read()[:3000])
