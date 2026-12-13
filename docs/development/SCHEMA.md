# Candidate source schema (for research subagents)

Each research group writes ONE file: `candidates/<group>.json` — a JSON array of objects.
One object = one INDEPENDENT source/archive (a blog, a platform's disclosure archive, a repo, a dataset).
Do NOT list individual posts of the same blog as separate sources; put them in `samples`.

```json
{
  "name": "PortSwigger Research",
  "main_url": "https://portswigger.net/research",
  "archive_url": "https://portswigger.net/research/articles",
  "source_type": "security_firm_research",
  "publisher": "PortSwigger",
  "language": ["en"],
  "country_region": "UK",
  "topics": ["web", "http", "cache"],
  "vuln_classes": ["request smuggling", "web cache poisoning", "SSTI"],
  "content_class": "methodology_guide",
  "samples": [
    {"title": "HTTP/1.1 must die: the desync endgame", "url": "https://portswigger.net/research/http1-must-die", "date": "2025-08-06", "verified": true}
  ],
  "last_updated": "2025-10-01",
  "volume_estimate": "~150 articles",
  "volume_basis": "count of entries on archive page",
  "content_format": "full_text",
  "access": "open",
  "machine_access": {"api": "", "rss": "https://portswigger.net/research/rss", "sitemap": "", "git": "", "download": ""},
  "collection_features": "single archive page; static HTML",
  "rate_limits": "not documented",
  "license": "unknown",
  "quality": "high",
  "quality_reason": "original primary research, root cause + PoC methodology",
  "duplication_risk": "medium",
  "duplication_note": "widely re-blogged / summarized by newsletters",
  "discovered_via": "own knowledge / link from X / search query Y",
  "verification": "verified_opened",
  "notes": ""
}
```

## Enumerations
- `source_type`: bug_bounty_platform | vdp_disclosure_archive | vendor_advisory_archive | vendor_research_blog | security_firm_research | individual_researcher_blog | github_repository | vulnerability_database | cve_analysis | academic_dataset | academic_paper | agent_benchmark | conference_archive | ctf_writeups | training_lab | newsletter | community_index | wiki_knowledge_base
- `content_class`: real_world_report | methodology_guide | academic_dataset | training_ctf | discovery_index | advisory_db | mixed
- `content_format`: full_text | summary | links_only | mixed
- `access`: open | account_required | paid | unreachable
- `quality`: high | medium | low
- `duplication_risk`: low | medium | high
- `verification`: verified_opened (you fetched the page and saw real content) | search_only (only saw search snippet) | unreachable
- dates: `YYYY-MM-DD`, `YYYY-MM`, `YYYY`, or `unknown`
- language: ISO 639-1 codes (en, tr, zh, ja, ko, ru, de, fr, es, pt, fa, vi, ...)
