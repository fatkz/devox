#!/usr/bin/env python3
"""Merge candidate source files, deduplicate, and enrich with live checks.

Live checks (polite, a few requests per host):
  * HTTP status/final URL/title of main_url and archive_url
  * robots.txt (status, generic Disallow rules, Crawl-delay, Sitemap lines, AI-crawler rules)
  * RSS/Atom feed discovery + parsing (latest item date, sample items -> item catalog)
  * GitHub repo metadata via `gh api` (pushed_at, license, stars, archived)
  * Hugging Face dataset metadata via public API
  * HTTP status of sample item URLs supplied by researchers

Outputs (in ./out):
  sources_enriched.json, sources.csv, items_catalog.json, items_catalog.csv, merge_report.txt
"""
import csv
import glob
import json
import os
import re
import subprocess
import sys
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import feedparser
import requests
from bs4 import BeautifulSoup

ROOT = os.path.dirname(os.path.abspath(__file__))
OUT = os.environ.get("OUT_DIR", os.path.join(ROOT, "out"))
CACHE = os.path.join(ROOT, "cache")
os.makedirs(OUT, exist_ok=True)
os.makedirs(CACHE, exist_ok=True)

UA = "Mozilla/5.0 (compatible; academic-source-inventory/0.1; university thesis research)"
TIMEOUT = 8
TODAY = datetime.now(timezone.utc).strftime("%Y-%m-%d")
AI_BOTS = ["GPTBot", "ClaudeBot", "anthropic-ai", "CCBot", "Google-Extended", "PerplexityBot", "Bytespider"]
FEED_PATHS = ["/feed", "/rss.xml", "/atom.xml", "/index.xml", "/feed.xml", "/rss"]

host_locks = defaultdict(threading.Lock)
session = requests.Session()
session.headers.update({"User-Agent": UA, "Accept-Language": "en,tr;q=0.8,*;q=0.5"})


def cache_get(key):
    p = os.path.join(CACHE, re.sub(r"[^A-Za-z0-9]+", "_", key)[:180] + ".json")
    if os.path.exists(p):
        with open(p) as f:
            return json.load(f)
    return None


def cache_put(key, val):
    p = os.path.join(CACHE, re.sub(r"[^A-Za-z0-9]+", "_", key)[:180] + ".json")
    with open(p, "w") as f:
        json.dump(val, f)


def fetch(url, want_body=True):
    """GET with per-host serialization and a small delay. Returns dict."""
    if not url or not url.startswith("http"):
        return {"url": url, "status": None, "error": "no-url"}
    c = cache_get("GET " + url)
    if c is not None:
        return c
    host = urlparse(url).netloc
    with host_locks[host]:
        time.sleep(0.2)
        try:
            r = session.get(url, timeout=TIMEOUT, allow_redirects=True)
            body = r.text[:600000] if want_body else ""
            res = {"url": url, "status": r.status_code, "final_url": r.url,
                   "ctype": r.headers.get("content-type", ""),
                   "last_modified": r.headers.get("last-modified", ""),
                   "body": body, "server": r.headers.get("server", ""),
                   "cf": "cf-ray" in r.headers or "__cf_chl" in body[:5000] or "Just a moment" in body[:3000]}
        except Exception as e:  # noqa
            res = {"url": url, "status": None, "error": type(e).__name__ + ": " + str(e)[:150]}
    cache_put("GET " + url, res)
    return res


def page_title(body):
    try:
        s = BeautifulSoup(body, "lxml")
        t = s.title.string if s.title and s.title.string else ""
        return re.sub(r"\s+", " ", t).strip()[:200]
    except Exception:
        return ""


def parse_robots(base):
    u = urlparse(base)
    rurl = f"{u.scheme}://{u.netloc}/robots.txt"
    r = fetch(rurl)
    out = {"robots_url": rurl, "robots_status": r.get("status"), "generic_disallow": [], "crawl_delay": "",
           "sitemaps": [], "ai_bots_blocked": [], "summary": ""}
    if r.get("status") != 200 or "<html" in (r.get("body") or "")[:500].lower():
        out["summary"] = f"robots.txt missing/unreachable (HTTP {r.get('status')})"
        return out
    groups, cur_agents, last_was_agent = [], [], False
    for raw in r["body"].splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        k, v = [x.strip() for x in line.split(":", 1)]
        k = k.lower()
        if k == "user-agent":
            if not last_was_agent:
                cur_agents = []
                groups.append((cur_agents, []))
            cur_agents.append(v)
            last_was_agent = True
            continue
        last_was_agent = False
        if k == "sitemap":
            out["sitemaps"].append(v)
            continue
        if groups:
            groups[-1][1].append((k, v))
    for agents, rules in groups:
        al = [a.lower() for a in agents]
        if "*" in al:
            for k, v in rules:
                if k == "disallow" and v:
                    out["generic_disallow"].append(v)
                if k == "crawl-delay":
                    out["crawl_delay"] = v
        for bot in AI_BOTS:
            if bot.lower() in al and any(k == "disallow" and v == "/" for k, v in rules):
                out["ai_bots_blocked"].append(bot)
    gd = out["generic_disallow"]
    full_block = "/" in gd
    out["summary"] = ("ENTIRE SITE blocked for *; " if full_block else "") + \
        f"{len(gd)} Disallow rules for *" + \
        (f", Crawl-delay={out['crawl_delay']}" if out["crawl_delay"] else "") + \
        (f", sitemap={len(out['sitemaps'])}" if out["sitemaps"] else "") + \
        (f", AI-bots blocked: {','.join(sorted(set(out['ai_bots_blocked'])))}" if out["ai_bots_blocked"] else "")
    out["generic_disallow"] = gd[:15]
    out["sitemaps"] = out["sitemaps"][:5]
    return out


def find_feed(src, main_res, arch_res):
    cands = []
    ma = src.get("machine_access") or {}
    if ma.get("rss"):
        cands += [x.strip() for x in re.split(r"[ ,;|]+", ma["rss"]) if x.strip().startswith("http")]
    for res in (arch_res, main_res):
        body = (res or {}).get("body") or ""
        if not body:
            continue
        try:
            s = BeautifulSoup(body, "lxml")
            for l in s.find_all("link", rel=lambda x: x and "alternate" in x):
                t = (l.get("type") or "").lower()
                if "rss" in t or "atom" in t:
                    cands.append(urljoin(res.get("final_url") or res["url"], l.get("href")))
        except Exception:
            pass
    tried = set()
    for c in cands[:4]:
        if c in tried:
            continue
        tried.add(c)
        f = try_feed(c)
        if f:
            return f
    # fallback common paths on the archive host (max 3 tries) only for blog-like sources
    if src.get("source_type") in ("individual_researcher_blog", "security_firm_research", "vendor_research_blog",
                                  "newsletter", "cve_analysis", "vdp_disclosure_archive", "vendor_advisory_archive"):
        base = (arch_res or {}).get("final_url") or (main_res or {}).get("final_url") or src.get("main_url")
        if base:
            u = urlparse(base)
            prefixes = [f"{u.scheme}://{u.netloc}"]
            for pth in FEED_PATHS[:3]:
                c = prefixes[0] + pth
                if c in tried:
                    continue
                tried.add(c)
                f = try_feed(c)
                if f:
                    return f
    return None


def try_feed(url):
    r = fetch(url)
    if r.get("status") != 200 or not r.get("body"):
        return None
    d = feedparser.parse(r["body"])
    if not d.entries:
        return None
    items, dates = [], []
    for e in d.entries[:40]:
        dt = ""
        for k in ("published_parsed", "updated_parsed"):
            if e.get(k):
                dt = time.strftime("%Y-%m-%d", e[k])
                break
        if dt:
            dates.append(dt)
        items.append({"title": re.sub(r"\s+", " ", e.get("title", "")).strip()[:250],
                      "url": e.get("link", ""), "date": dt})
    return {"feed_url": url, "feed_entries": len(d.entries), "feed_latest": max(dates) if dates else "",
            "feed_oldest_in_window": min(dates) if dates else "", "items": items}


def gh_repo(url):
    m = re.match(r"https?://github\.com/([^/]+)/([^/#?]+)", url or "")
    if not m:
        return None
    owner, repo = m.group(1), m.group(2).removesuffix(".git")
    if owner in ("orgs", "topics", "advisories", "search", "sponsors", "features"):
        return None
    key = f"gh {owner}/{repo}"
    c = cache_get(key)
    if c is not None:
        return c
    try:
        p = subprocess.run(["gh", "api", f"repos/{owner}/{repo}"], capture_output=True, text=True, timeout=30)
        j = json.loads(p.stdout) if p.returncode == 0 else {}
    except Exception:
        j = {}
    res = None
    if j.get("full_name"):
        res = {"full_name": j["full_name"], "pushed_at": (j.get("pushed_at") or "")[:10],
               "license": (j.get("license") or {}).get("spdx_id") or "none/unspecified",
               "stars": j.get("stargazers_count"), "size_kb": j.get("size"), "archived": j.get("archived"),
               "description": (j.get("description") or "")[:200], "default_branch": j.get("default_branch")}
    else:
        res = {"error": "not found or API error"}
    cache_put(key, res)
    return res


def hf_dataset(url):
    m = re.match(r"https?://huggingface\.co/datasets/([^/]+/[^/#?]+)", url or "")
    if not m:
        return None
    r = fetch(f"https://huggingface.co/api/datasets/{m.group(1)}")
    try:
        j = json.loads(r.get("body") or "{}")
    except Exception:
        return {"error": "parse"}
    lic = [t.split(":", 1)[1] for t in j.get("tags", []) if t.startswith("license:")]
    return {"id": j.get("id"), "lastModified": (j.get("lastModified") or "")[:10], "license": ",".join(lic) or "unknown",
            "downloads": j.get("downloads"), "gated": j.get("gated")}


def canon(url):
    if not url:
        return ""
    u = urlparse(url.strip().lower())
    host = u.netloc.removeprefix("www.")
    path = u.path.rstrip("/")
    if host == "github.com":
        parts = path.split("/")
        path = "/".join(parts[:3])
    elif host == "huggingface.co":
        path = "/".join(path.split("/")[:4])
    elif host in ("medium.com", "substack.com", "gitlab.com", "x.com", "twitter.com", "youtube.com", "sites.google.com"):
        path = "/".join(path.split("/")[:2])
    return host + path


def load_candidates():
    allc = []
    for fp in sorted(glob.glob(os.path.join(os.environ.get("CAND_DIR", os.path.join(ROOT, "candidates")), "*.json"))):
        g = os.path.basename(fp)[:-5]
        try:
            data = json.load(open(fp))
        except Exception as e:
            print("BAD JSON", fp, e, file=sys.stderr)
            continue
        for d in data:
            d["_group"] = g
            allc.append(d)
    return allc


def dedupe(cands):
    seen, out, dups = {}, [], []
    for c in cands:
        k = canon(c.get("archive_url") or "") or canon(c.get("main_url") or "")
        k2 = canon(c.get("main_url") or "")
        hit = seen.get(k) or seen.get(k2)
        if hit is not None:
            prev = out[hit]
            dups.append((c.get("name"), c["_group"], prev.get("name"), prev["_group"]))
            # merge samples
            urls = {s.get("url") for s in prev.get("samples", [])}
            for s in c.get("samples", []):
                if s.get("url") not in urls and len(prev["samples"]) < 5:
                    prev["samples"].append(s)
            prev.setdefault("_also_in_groups", []).append(c["_group"])
            continue
        c.setdefault("samples", [])
        out.append(c)
        seen[k] = len(out) - 1
        if k2:
            seen.setdefault(k2, len(out) - 1)
    return out, dups


def enrich(src):
    main = fetch(src.get("main_url"))
    arch = fetch(src.get("archive_url")) if src.get("archive_url") and src.get("archive_url") != src.get("main_url") else main
    e = {}
    e["main_http"] = main.get("status")
    e["main_final_url"] = main.get("final_url", "")
    e["main_title"] = page_title(main.get("body") or "")
    e["archive_http"] = arch.get("status")
    e["archive_title"] = page_title(arch.get("body") or "")
    e["bot_challenge"] = bool(main.get("cf") and main.get("status") in (403, 503)) or bool(arch.get("cf") and arch.get("status") in (403, 503))
    e["http_last_modified"] = arch.get("last_modified") or main.get("last_modified") or ""
    base = main.get("final_url") or src.get("main_url")
    e["robots"] = parse_robots(base) if base else {}
    feed = find_feed(src, main, arch)
    e["feed"] = {k: v for k, v in (feed or {}).items() if k != "items"} if feed else {}
    e["feed_items"] = (feed or {}).get("items", [])[:15]
    gh = None
    for u in (src.get("archive_url"), src.get("main_url"), (src.get("machine_access") or {}).get("git")):
        gh = gh_repo(u)
        if gh:
            break
    e["github"] = gh or {}
    hf = None
    for u in (src.get("archive_url"), src.get("main_url"), (src.get("machine_access") or {}).get("download")):
        hf = hf_dataset(u)
        if hf:
            break
    e["huggingface"] = hf or {}
    sv = []
    for s in (src.get("samples") or [])[:3]:
        r = fetch(s.get("url"), want_body=True)
        sv.append({"url": s.get("url"), "http": r.get("status"), "title_seen": page_title(r.get("body") or "")[:150]})
    e["sample_checks"] = sv
    return e


def status_of(src, e):
    ok = lambda x: x is not None and 200 <= x < 400  # noqa
    live = ok(e["main_http"]) or ok(e["archive_http"]) or bool(e.get("github", {}).get("full_name"))
    samples_ok = sum(1 for s in e["sample_checks"] if ok(s["http"]))
    agent = src.get("verification", "")
    if live and (samples_ok >= 1 or e.get("feed_items") or e.get("github", {}).get("full_name")
                 or e.get("huggingface", {}).get("id")):
        return "verified"
    if live:
        return "partially verified (site live, sample content not automatically verified)"
    if agent == "verified_opened" or (e["bot_challenge"]):
        return "partially verified (bot protection / automated access blocked; researcher saw it via manual/search)"
    return "unverified"


def best_date(src, e):
    cands = []
    for d in (src.get("last_updated"), e.get("feed", {}).get("feed_latest"), e.get("github", {}).get("pushed_at"),
              e.get("huggingface", {}).get("lastModified")):
        if d and re.match(r"^\d{4}", str(d)):
            cands.append(str(d))
    return max(cands) if cands else "unknown"


def main():
    cands = load_candidates()
    srcs, dups = dedupe(cands)
    print(f"candidates={len(cands)} unique={len(srcs)} dups={len(dups)}", flush=True)
    with ThreadPoolExecutor(max_workers=40) as ex:
        enr = list(ex.map(enrich, srcs))
    rows, items = [], []
    order = {"g1": 1, "g2": 2, "g3": 3, "g4": 4, "g5": 5, "g6": 6}
    pairs = sorted(zip(srcs, enr), key=lambda p: (p[0]["_group"], (p[0].get("name") or "").lower()))
    for i, (s, e) in enumerate(pairs, 1):
        sid = f"SRC-{i:04d}"
        s["source_id"] = sid
        s["live_checks"] = e
        s["verification_status"] = status_of(s, e)
        s["verification_date"] = TODAY
        s["last_updated_best"] = best_date(s, e)
        if e.get("github", {}).get("license") and (not s.get("license") or s.get("license") == "unknown"):
            s["license"] = "GitHub: " + e["github"]["license"]
        if e.get("huggingface", {}).get("license") and (not s.get("license") or s.get("license") == "unknown"):
            s["license"] = "HF: " + e["huggingface"]["license"]
        if e.get("feed", {}).get("feed_url"):
            s.setdefault("machine_access", {})
            if not s["machine_access"].get("rss"):
                s["machine_access"]["rss"] = e["feed"]["feed_url"]
        seen_urls = set()
        for smp in s.get("samples", []):
            if smp.get("url") and smp["url"] not in seen_urls:
                seen_urls.add(smp["url"])
                chk = next((c for c in e["sample_checks"] if c["url"] == smp["url"]), {})
                items.append({"source_id": sid, "source_name": s.get("name"), "title": smp.get("title", ""),
                              "url": smp["url"], "date": smp.get("date", ""), "origin": "researcher_sample",
                              "http_status": chk.get("http", ""), "language": ",".join(s.get("language", [])),
                              "content_class": s.get("content_class", "")})
        for it in e.get("feed_items", []):
            if it.get("url") and it["url"] not in seen_urls:
                seen_urls.add(it["url"])
                items.append({"source_id": sid, "source_name": s.get("name"), "title": it["title"], "url": it["url"],
                              "date": it.get("date", ""), "origin": "rss_atom_feed", "http_status": "",
                              "language": ",".join(s.get("language", [])), "content_class": s.get("content_class", "")})
        rows.append(s)
    json.dump(rows, open(os.path.join(OUT, "sources_enriched.json"), "w"), ensure_ascii=False, indent=1)
    json.dump(items, open(os.path.join(OUT, "items_catalog.json"), "w"), ensure_ascii=False, indent=1)
    with open(os.path.join(OUT, "merge_report.txt"), "w") as f:
        f.write(f"candidates={len(cands)} unique={len(srcs)} dups={len(dups)}\n")
        for d in dups:
            f.write(f"DUP: {d[0]} ({d[1]}) == {d[2]} ({d[3]})\n")
    print("items:", len(items))


if __name__ == "__main__":
    main()
