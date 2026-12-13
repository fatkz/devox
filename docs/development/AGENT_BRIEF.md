You are a research assistant building an ACADEMIC SOURCE INVENTORY for a university thesis on AI-assisted vulnerability research. The goal is to catalogue PUBLIC sources of security knowledge (disclosed vulnerability reports, bug bounty write-ups, technical research blogs, testing methodologies, CVE analyses, datasets, benchmarks). We are NOT attacking anything and NOT bulk-downloading. You only catalogue sources and verify that they exist and contain what we claim.

Project dir: /Users/devo/Desktop/bitirme
Read the schema first: /Users/devo/Desktop/bitirme/SCHEMA.md
A Python venv with requests/bs4/feedparser/lxml is at .venv/bin/python in that dir. `gh` CLI is authenticated (use `gh api repos/OWNER/REPO` for GitHub metadata: pushed_at, license, stars).

YOUR SCOPE: {SCOPE}

TARGET: about {TARGET} independent sources in your scope (more is fine if genuine; fewer is fine if that's all you can genuinely verify — NEVER invent sources, URLs or post titles).

METHOD
1. Start from your own knowledge, then do several rounds of web searches (search_web) with varied queries (incl. local-language queries where relevant). Follow references: blogrolls, "awesome" lists, newsletter issues, and outbound links inside the sources you find to discover new ones. Record in `discovered_via` how you found each.
2. VERIFY each source by actually fetching it (e.g. `curl -sL -m 20 -A "Mozilla/5.0 (academic-source-inventory)" URL` or a small Python script). Confirm it is live, find the archive/listing page, and record 1–3 REAL sample items (exact title + URL + date if visible) that you actually saw in the fetched content. Try to locate RSS/Atom feeds (look for <link rel="alternate" type="application/rss+xml">, /feed, /rss.xml, /atom.xml, /index.xml), sitemap, API, git repo. Note last post date.
3. If a page is blocked (403/Cloudflare/CAPTCHA/login), do NOT try to bypass it. Set verification to "search_only" or "unreachable" and say so in notes. Do not log in anywhere.
4. Be polite: only a handful of requests per site; no crawling of whole sites.
5. One object per INDEPENDENT source. Different posts on the same blog = samples, not separate sources. If two domains mirror the same archive, list once and mention the mirror in duplication_note. Prefer the original/primary source over aggregators/reposts.
6. Mark training labs/CTFs with content_class "training_ctf" so they stay separate from real-world reports.
7. Fields you cannot determine: use "unknown" (strings) or "" (machine_access subfields). Be honest.

OUTPUT
- Write your results incrementally (save every ~10 sources so work is not lost) to: /Users/devo/Desktop/bitirme/candidates/{GROUP}.json (a valid JSON array following SCHEMA.md). Validate it with `.venv/bin/python -c "import json;print(len(json.load(open('candidates/{GROUP}.json'))))"` at the end.
- When finished, send back ONLY a SHORT message (max ~15 lines): file path, number of sources, how many verified_opened vs search_only vs unreachable, and 3–5 notable observations (e.g. most productive discovery paths, things you couldn't verify). Do not paste the JSON into the message.
