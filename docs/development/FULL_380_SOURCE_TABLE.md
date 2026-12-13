# Complete Source Inventory Table (`SRC-0001` – `SRC-0380`)

> [!NOTE]
> This table lists all **380 unique independent sources** in the SQLite database ([vuln_knowledge_base.db](file:///Users/devo/Desktop/bitirme/deliverables/vuln_knowledge_base.db)), [sources_inventory.csv](file:///Users/devo/Desktop/bitirme/deliverables/sources_inventory.csv) and [sources_inventory.json](file:///Users/devo/Desktop/bitirme/deliverables/sources_inventory.json). Individual report and article links (2.636 records) are excluded from the independent-source count and stored in [items_catalog.csv](file:///Users/devo/Desktop/bitirme/deliverables/items_catalog.csv) and the `catalog_items` table.

| ID | Source Name | Type | Class | Language | Access | Machine Access | License | Verification | RAG Eligible | Score |
|---|---|---|---|---|---|---|---|---|---|---|
| `SRC-0001` | [Android Security Bulletins (AOSP)](https://source.android.com/docs/security/bulletin/asb-overview) | `vendor_advisory_archive` | `advisory_db` | `en` | `open` | Sitemap | Apache-2.0 / CC-BY-4.0 (Andr | Verified | Yes | 15.0 |
| `SRC-0002` | [Apache HTTP Server Security Vulnerabilities](https://httpd.apache.org/security/vulnerabilities_24.html) | `vendor_advisory_archive` | `advisory_db` | `en` | `open` | HTML | Apache-2.0 | Verified | Yes | 14.5 |
| `SRC-0003` | [Apple Security Releases](https://support.apple.com/en-us/100100) | `vendor_advisory_archive` | `advisory_db` | `en` | `open` | Sitemap | Proprietary (Apple Support T | Verified | Yes | 12.5 |
| `SRC-0004` | [Apple Security Research Blog](https://security.apple.com/blog/) | `vendor_research_blog` | `methodology_guide` | `en` | `open` | RSS | Proprietary (Apple) | Verified | Yes | 14.5 |
| `SRC-0005` | [Bugcrowd CrowdStream (disclosed submissions)](https://bugcrowd.com/crowdstream?filter_by=disclosures) | `bug_bounty_platform` | `real_world_report` | `en` | `open` | API | Proprietary; Bugcrowd Websit | Verified | Yes | 12.5 |
| `SRC-0006` | [Cantina / Spearbit portfolio (security review reports)](https://cantina.xyz/portfolio) | `bug_bounty_platform` | `real_world_report` | `en` | `open` | Git | unknown | Verified | Yes | 13.5 |
| `SRC-0007` | [CERT/CC Vulnerability Notes Database](https://kb.cert.org/vuls/) | `vdp_disclosure_archive` | `advisory_db` | `en` | `open` | RSS,Git | Carnegie Mellon University S | Verified | Yes | 17.0 |
| `SRC-0008` | [Chrome Releases Blog (Security Updates)](https://chromereleases.googleblog.com/) | `vendor_advisory_archive` | `advisory_db` | `en` | `open` | RSS | unknown | Verified | Yes | 12.5 |
| `SRC-0009` | [Chromium Security Bug Tracker (publicly disclosed security issues)](https://issues.chromium.org/issues?q=type:bug%20componentid:1363614) | `vendor_advisory_archive` | `real_world_report` | `en` | `open` | HTML | BSD-3-Clause / Google terms | Verified | Yes | 15.5 |
| `SRC-0010` | [CISA Known Exploited Vulnerabilities (KEV) Catalog](https://github.com/cisagov/kev-data) | `vulnerability_database` | `advisory_db` | `en` | `open` | Git,DL | US Government Public Domain  | Verified | Yes | 14.5 |
| `SRC-0011` | [Cisco Talos Vulnerability Reports](https://talosintelligence.com/vulnerability_reports) | `security_firm_research` | `real_world_report` | `en` | `open` | Git | unknown (Cisco Terms) | Verified | Yes | 14.0 |
| `SRC-0012` | [Cloudflare Blog (Security Tag)](https://blog.cloudflare.com/tag/security/) | `vendor_research_blog` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0013` | [Code4rena audit reports](https://code4rena.com/reports) | `bug_bounty_platform` | `real_world_report` | `en` | `open` | Git | unknown (repos mostly no  | Verified | Yes | 13.0 |
| `SRC-0014` | [CVE Program / Official CVE List V5 Repository (cvelistV5)](https://github.com/CVEProject/cvelistV5) | `vulnerability_database` | `advisory_db` | `en` | `open` | API,Git,DL | CVE Terms of Use (https://ww | Verified | Yes | 15.0 |
| `SRC-0015` | [Cyfrin Solodit (aggregated smart-contract audit findings)](https://solodit.cyfrin.io/) | `vulnerability_database` | `advisory_db` | `en` | `account_required` | Sitemap | unknown | Partial | Yes | 8.5 |
| `SRC-0016` | [Debian Security Advisories (DSA)](https://www.debian.org/security/) | `vendor_advisory_archive` | `advisory_db` | `en` | `open` | API,RSS,Git | DFSG / Open | Verified | Yes | 16.5 |
| `SRC-0017` | [ENISA European Vulnerability Database (EUVD)](https://euvd.enisa.europa.eu/) | `vulnerability_database` | `advisory_db` | `en` | `open` | HTML | EU Open Data | Partial | Yes | 10.5 |
| `SRC-0018` | [Exploit Database (Exploit-DB)](https://www.exploit-db.com/) | `vulnerability_database` | `real_world_report` | `en` | `open` | RSS,Git | GPL-2.0+ (repository packagi | Verified | Yes | 12.5 |
| `SRC-0019` | [Full Disclosure Mailing List Archive (SecLists.org)](https://seclists.org/fulldisclosure/) | `vdp_disclosure_archive` | `real_world_report` | `en` | `open` | RSS | Public mailing list archive | Verified | Yes | 12.5 |
| `SRC-0020` | [GitHub Advisory Database (GHSA)](https://github.com/github/advisory-database) | `vulnerability_database` | `advisory_db` | `en` | `open` | API,Git | CC-BY-4.0 | Verified | Yes | 16.5 |
| `SRC-0021` | [GitHub Security Lab Advisories (GHSL)](https://securitylab.github.com/advisories/) | `security_firm_research` | `real_world_report` | `en` | `open` | RSS,Git | MIT (github/securitylab repo | Verified | Yes | 17.0 |
| `SRC-0022` | [GitLab Patch & Security Releases](https://docs.gitlab.com/releases/categories/releases/) | `vendor_advisory_archive` | `advisory_db` | `en` | `open` | RSS | CC-BY-SA-4.0 (GitLab docs) | Verified | Yes | 14.5 |
| `SRC-0023` | [GitLab Public Security Issue Tracker (gitlab-org/gitlab)](https://gitlab.com/gitlab-org/gitlab/-/issues?label_name%5B%5D=security&state=closed) | `vdp_disclosure_archive` | `real_world_report` | `en` | `open` | API,Git | MIT (open-core code) / CC-BY | Verified | Yes | 17.0 |
| `SRC-0024` | [Google Bug Hunters Blog (Google & Chrome VRP write-ups)](https://bughunters.google.com/blog) | `vendor_research_blog` | `mixed` | `en` | `open` | RSS | unknown (Google Terms of  | Verified | Yes | 13.5 |
| `SRC-0025` | [Google Project Zero Blog](https://projectzero.google/) | `vendor_research_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 14.5 |
| `SRC-0026` | [Google Project Zero Vulnerability Issue Tracker](https://project-zero.issues.chromium.org/issues?q=status:fixed) | `vdp_disclosure_archive` | `real_world_report` | `en` | `open` | HTML | unknown | Verified | Yes | 14.0 |
| `SRC-0027` | [HackerOne Hacktivity (disclosed reports)](https://hackerone.com/hacktivity/overview) | `bug_bounty_platform` | `real_world_report` | `en` | `open` | API | Proprietary; HackerOne Gener | Verified | Yes | 15.0 |
| `SRC-0028` | [huntr (AI/ML & OSS bug bounty) disclosed bounties](https://huntr.com/bounties/hacktivity) | `bug_bounty_platform` | `real_world_report` | `en` | `open` | HTML | Proprietary; Terms of Use li | Partial | Yes | 14.0 |
| `SRC-0029` | [Immunefi blog (bugfix reviews & research)](https://immunefi.com/blog/) | `bug_bounty_platform` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 10.5 |
| `SRC-0030` | [Linux Kernel CVE Announce Archive (lore.kernel.org)](https://lore.kernel.org/linux-cve-announce/) | `vendor_advisory_archive` | `advisory_db` | `en` | `open` | Git | GPL-2.0 / Linux Kernel CNA | Partial | Yes | 12.5 |
| `SRC-0031` | [Meta Bug Bounty Blog](https://bugbounty.meta.com/blog/) | `vendor_research_blog` | `real_world_report` | `en` | `open` | Sitemap | unknown | Partial | Yes | 10.5 |
| `SRC-0032` | [Microsoft Security Response Center (MSRC) Blog](https://www.microsoft.com/en-us/msrc/blog) | `vendor_research_blog` | `mixed` | `en` | `open` | Sitemap | unknown | Verified | Yes | 13.0 |
| `SRC-0033` | [Microsoft Security Response Center (MSRC) Security Update Guide & CSAF/CVRF API](https://api.msrc.microsoft.com/cvrf/v3.0/updates) | `vendor_advisory_archive` | `advisory_db` | `en` | `open` | API | Microsoft API Terms of Use | Verified | Yes | 13.0 |
| `SRC-0034` | [Mozilla Foundation Security Advisories (MFSA)](https://github.com/mozilla/foundation-security-advisories) | `vendor_advisory_archive` | `advisory_db` | `en` | `open` | Git | MPL-2.0 | Verified | Yes | 16.5 |
| `SRC-0035` | [National Vulnerability Database (NVD)](https://nvd.nist.gov/vuln/search) | `vulnerability_database` | `advisory_db` | `en` | `open` | API | US Government Public Domain  | Verified | Yes | 16.5 |
| `SRC-0036` | [Open Bug Bounty](https://www.openbugbounty.org/latest/) | `vdp_disclosure_archive` | `real_world_report` | `en` | `unreachable` | HTML | unknown | Unverified | Yes | 6.5 |
| `SRC-0037` | [oss-security Mailing List Archive (Openwall & SecLists)](https://seclists.org/oss-sec/) | `vdp_disclosure_archive` | `real_world_report` | `en` | `open` | RSS,DL | Public mailing list archive | Verified | Yes | 16.0 |
| `SRC-0038` | [OSV.dev (Open Source Vulnerabilities)](https://osv.dev/list) | `vulnerability_database` | `advisory_db` | `en` | `open` | API,RSS,Git,DL | CC-BY-4.0 / Apache-2.0 (tool | Verified | Yes | 16.5 |
| `SRC-0039` | [Packet Storm Security](https://packetstorm.news/files/latest/1) | `vulnerability_database` | `mixed` | `en` | `open` | HTML | Proprietary (Packet Storm Se | Verified | Yes | 13.0 |
| `SRC-0040` | [Patchstack Open Source & WordPress Vulnerability Database](https://patchstack.com/database/) | `vulnerability_database` | `advisory_db` | `en` | `open` | API,RSS | Proprietary (Patchstack Term | Verified | Yes | 14.5 |
| `SRC-0041` | [Rapid7 Vulnerability & Exploit Database (incl. AttackerKB & Metasploit DB)](https://www.rapid7.com/db/) | `vulnerability_database` | `mixed` | `en` | `open` | RSS,Git | BSD-3-Clause (Metasploit mod | Verified | Yes | 16.5 |
| `SRC-0042` | [Red Hat Security Advisories (RHSA & CSAF v2 Archive)](https://security.access.redhat.com/data/csaf/v2/advisories/) | `vendor_advisory_archive` | `advisory_db` | `en` | `open` | API,DL | CC-BY-4.0 (Red Hat security  | Verified | Yes | 16.5 |
| `SRC-0043` | [reddelexc/hackerone-reports (index of disclosed HackerOne reports)](https://github.com/reddelexc/hackerone-reports/blob/master/data.csv) | `github_repository` | `discovery_index` | `en` | `open` | Git,DL | none declared (GitHub licens | Verified | Yes | 13.0 |
| `SRC-0044` | [Sherlock audit contest reports & judging repos](https://github.com/sherlock-protocol/sherlock-reports) | `bug_bounty_platform` | `real_world_report` | `en` | `open` | Git | none declared on sherlock-re | Verified | Yes | 16.0 |
| `SRC-0045` | [Snyk Vulnerability Database](https://security.snyk.io/vuln) | `vulnerability_database` | `advisory_db` | `en` | `open` | HTML | Proprietary (Snyk Terms of S | Verified | Yes | 13.5 |
| `SRC-0046` | [SSD Secure Disclosure Advisories](https://ssd-disclosure.com/advisories/) | `vdp_disclosure_archive` | `real_world_report` | `en` | `open` | RSS | unknown | Partial | Yes | 13.5 |
| `SRC-0047` | [Tenable Research Advisories (TRA)](https://www.tenable.com/security/research) | `security_firm_research` | `real_world_report` | `en` | `open` | RSS | unknown (Tenable Terms) | Verified | Yes | 15.0 |
| `SRC-0048` | [Ubuntu Security Notices (USN)](https://ubuntu.com/security/notices) | `vendor_advisory_archive` | `advisory_db` | `en` | `open` | API,RSS | CC-BY-SA-3.0 / Canonical ter | Verified | Yes | 13.0 |
| `SRC-0049` | [VulDB](https://vuldb.com/?recent) | `vulnerability_database` | `advisory_db` | `en` | `unreachable` | API | Proprietary | Unverified | Yes | 6.0 |
| `SRC-0050` | [Vulners Vulnerability & Exploit Intelligence Database](https://vulners.com/) | `vulnerability_database` | `advisory_db` | `en` | `account_required` | API | Proprietary (Vulners Terms o | Verified | Yes | 12.5 |
| `SRC-0051` | [Wordfence Intelligence WordPress Vulnerability Database](https://www.wordfence.com/threat-intel/vulnerabilities/) | `vulnerability_database` | `advisory_db` | `en` | `open` | API,RSS | unknown | Unverified | Yes | 10.5 |
| `SRC-0052` | [WPScan WordPress Vulnerability Database & Blog](https://wpscan.com/vulnerability-database/) | `vulnerability_database` | `mixed` | `en` | `account_required` | API,RSS | Proprietary (Automattic / WP | Verified | Yes | 14.5 |
| `SRC-0053` | [YesWeHack Hacktivity](https://yeswehack.com/hacktivity) | `bug_bounty_platform` | `real_world_report` | `en` | `open` | API | Proprietary; terms page not  | Partial | Yes | 9.5 |
| `SRC-0054` | [Zero Day Initiative (ZDI) Blog](https://www.zerodayinitiative.com/blog) | `security_firm_research` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0055` | [Zero Day Initiative (ZDI) published advisories](https://www.zerodayinitiative.com/advisories/published/) | `vdp_disclosure_archive` | `advisory_db` | `en` | `open` | RSS | unknown (Trend Micro site | Verified | Yes | 14.5 |
| `SRC-0056` | [8kSec Blog](https://www.8ksec.io/blog/) | `security_firm_research` | `methodology_guide` | `en` | `open` | RSS | unknown | Verified | Yes | 12.0 |
| `SRC-0057` | [Akamai Security Research Blog](https://www.akamai.com/blog/security-research) | `security_firm_research` | `mixed` | `en` | `open` | Sitemap | unknown | Partial | Yes | 10.0 |
| `SRC-0058` | [Bishop Fox Blog](https://bishopfox.com/blog) | `security_firm_research` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 12.0 |
| `SRC-0059` | [Claroty Team82 Research & Disclosure Dashboard](https://claroty.com/team82/disclosure-dashboard) | `security_firm_research` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 14.5 |
| `SRC-0060` | [Cure53 Public Pentest Reports](https://cure53.de/#publications) | `security_firm_research` | `real_world_report` | `en` | `open` | DL | unknown | Verified | Yes | 12.5 |
| `SRC-0061` | [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/) | `security_firm_research` | `mixed` | `en` | `open` | Sitemap | unknown | Verified | Yes | 12.5 |
| `SRC-0062` | [Detectify Labs](https://labs.detectify.com/) | `security_firm_research` | `methodology_guide` | `en` | `open` | RSS | unknown | Verified | Yes | 12.0 |
| `SRC-0063` | [Doyensec Blog](https://blog.doyensec.com/) | `security_firm_research` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0064` | [elttam Blog](https://www.elttam.com/resources) | `security_firm_research` | `real_world_report` | `en` | `open` | Sitemap | unknown | Verified | Yes | 12.0 |
| `SRC-0065` | [Horizon3.ai Attack Research](https://horizon3.ai/attack-research/) | `security_firm_research` | `mixed` | `en` | `open` | API,RSS | unknown | Verified | Yes | 14.5 |
| `SRC-0066` | [Imperva Blog (Threat Research)](https://www.imperva.com/blog/) | `security_firm_research` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 12.0 |
| `SRC-0067` | [Include Security Research Blog](https://blog.includesecurity.com/) | `security_firm_research` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 12.0 |
| `SRC-0068` | [JFrog Security Research](https://research.jfrog.com/) | `security_firm_research` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0069` | [Lexfo Security Blog (incl. Ambionics web exploitation)](https://blog.lexfo.fr/archives.html) | `security_firm_research` | `real_world_report` | `en` | `open` | HTML | unknown | Verified | Yes | 13.0 |
| `SRC-0070` | [NCC Group Research](https://www.nccgroup.com/research/research-articles/) | `security_firm_research` | `mixed` | `en` | `open` | Sitemap | unknown | Verified | Yes | 13.0 |
| `SRC-0071` | [NowSecure Blog](https://www.nowsecure.com/blog/) | `security_firm_research` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 10.0 |
| `SRC-0072` | [Orca Security Blog (Orca Research Pod)](https://orca.security/resources/blog/) | `security_firm_research` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 10.0 |
| `SRC-0073` | [Ostorlab Blog](https://blog.ostorlab.co/) | `security_firm_research` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 9.5 |
| `SRC-0074` | [Oversecured Blog](https://oversecured.com/blog) | `security_firm_research` | `mixed` | `en` | `open` | Sitemap | unknown | Verified | Yes | 11.0 |
| `SRC-0075` | [Pentagrid Blog](https://www.pentagrid.ch/en/blog/) | `security_firm_research` | `real_world_report` | `en; de` | `open` | RSS | unknown | Verified | Yes | 11.0 |
| `SRC-0076` | [PortSwigger Research](https://portswigger.net/research/articles) | `security_firm_research` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 13.5 |
| `SRC-0077` | [Praetorian Blog](https://www.praetorian.com/blog/) | `security_firm_research` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 12.0 |
| `SRC-0078` | [PT SWARM (Positive Technologies Offensive Team)](https://ptswarm.com/blog/) | `security_firm_research` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0079` | [Quarkslab Blog](https://blog.quarkslab.com/) | `security_firm_research` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 14.5 |
| `SRC-0080` | [Rapid7 Blog & Vulnerability Analysis (incl. AttackerKB)](https://www.rapid7.com/blog/) | `security_firm_research` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 12.5 |
| `SRC-0081` | [Rhino Security Labs Research](https://rhinosecuritylabs.com/blog/) | `security_firm_research` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0082` | [Salt Security Blog (Salt Labs)](https://salt.security/blog) | `security_firm_research` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 9.5 |
| `SRC-0083` | [Searchlight Cyber Research (formerly Assetnote Research)](https://www.slcyber.io/research) | `security_firm_research` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.5 |
| `SRC-0084` | [SEC Consult Vulnerability Lab (advisories)](https://sec-consult.com/vulnerability-lab/) | `vendor_advisory_archive` | `advisory_db` | `en; de` | `open` | Sitemap | unknown | Verified | Yes | 13.0 |
| `SRC-0085` | [Semgrep Blog](https://semgrep.dev/blog/) | `security_firm_research` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 12.5 |
| `SRC-0086` | [Shielder Blog](https://www.shielder.com/blog/) | `security_firm_research` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0087` | [Snyk Blog (Security Research)](https://snyk.io/blog/) | `security_firm_research` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 12.0 |
| `SRC-0088` | [Socket Blog (supply chain research)](https://socket.dev/blog) | `security_firm_research` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 12.0 |
| `SRC-0089` | [Sonar Blog (Vulnerability Research)](https://www.sonarsource.com/blog/) | `security_firm_research` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 12.0 |
| `SRC-0090` | [Synacktiv Publications](https://www.synacktiv.com/en/publications) | `security_firm_research` | `real_world_report` | `en; fr` | `open` | Sitemap | unknown | Verified | Yes | 11.5 |
| `SRC-0091` | [Trail of Bits Blog](https://blog.trailofbits.com/) | `security_firm_research` | `mixed` | `en` | `open` | RSS,Git | GitHub: CC-BY-SA-4.0 | Verified | Yes | 16.5 |
| `SRC-0092` | [Unit 42 (Palo Alto Networks)](https://unit42.paloaltonetworks.com/) | `security_firm_research` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 12.5 |
| `SRC-0093` | [watchTowr Labs](https://labs.watchtowr.com/) | `security_firm_research` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.5 |
| `SRC-0094` | [Wiz Blog / Wiz Research](https://www.wiz.io/blog/tag/research) | `security_firm_research` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0095` | [X41 D-Sec News & Research](https://x41-dsec.de/lab/research/) | `security_firm_research` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0096` | [0day.click](https://0day.click/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0097` | [0xacb Blog (André Baptista)](https://0xacb.com/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0098` | [Abdullah Al-Sultani's Blog](https://alsultani.me/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | HTML | unknown | Verified | Yes | 12.0 |
| `SRC-0099` | [Agarri Blog (Nicolas Grégoire)](https://www.agarri.fr/blog/archives/) | `individual_researcher_blog` | `methodology_guide` | `en; fr` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0100` | [Alex Birsan on Medium](https://medium.com/@alex.birsan) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Partial | Yes | 10.5 |
| `SRC-0101` | [Alex Chapman's Blog](https://blog.ajxchapman.com/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0102` | [Alex Schapiro's Blog](https://alexschapiro.com/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0103` | [Ankur Sundara's Blog (arxenix)](https://blog.ankursundara.com/) | `individual_researcher_blog` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0104` | [Arne Swinnen – Security Blog](https://www.arneswinnen.net/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0105` | [Brett Buerhaus Blog (ziot)](https://buer.haus/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0106` | [Christophe Tafani-Dereeper's Blog](https://blog.christophetd.fr/) | `individual_researcher_blog` | `methodology_guide` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0107` | [Corben Leo's Blog (corben.io)](https://corben.io/blog) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | HTML | unknown | Verified | Yes | 12.0 |
| `SRC-0108` | [Creastery Blog (Wong Wai Tuck)](https://www.creastery.com/blog/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0109` | [David Schütz's Bug Bounty Writeups (bugs.xdavidhu.me)](https://bugs.xdavidhu.me/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0110` | [Depi / Lupin & Holmes Research Blog](https://depi.security/blog/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0111` | [Dirk-jan Mollema Blog (dirkjanm.io)](https://dirkjanm.io/archive/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0112` | [Dragos Albastroiu's Blog (adragos.ro)](https://adragos.ro/) | `individual_researcher_blog` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0113` | [EdOverflow's Blog](https://edoverflow.com/) | `individual_researcher_blog` | `methodology_guide` | `en` | `open` | RSS | unknown | Verified | Yes | 11.0 |
| `SRC-0114` | [Embrace The Red (Johann Rehberger)](https://embracethered.com/blog/posts/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0115` | [Ezequiel Pereira's Blog](https://www.ezequiel.tech/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0116` | [HAHWUL Blog](https://www.hahwul.com/posts/) | `individual_researcher_blog` | `methodology_guide` | `ko; en` | `open` | RSS | unknown | Verified | Yes | 14.5 |
| `SRC-0117` | [hakluke's Blog (Luke Stephens)](https://hakluke.com/) | `individual_researcher_blog` | `methodology_guide` | `en` | `open` | RSS | unknown | Verified | Yes | 11.0 |
| `SRC-0118` | [Harel Security Research (nokline)](https://nokline.github.io/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0119` | [honoki.net (Pieter De Cremer)](https://honoki.net/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0120` | [HTTPVoid Research (Rahul Maini & Harsh Jaiswal)](https://httpvoid.com/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0121` | [Huli's Blog](https://blog.huli.tw/archives/) | `individual_researcher_blog` | `methodology_guide` | `zh; en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0122` | [Ian Carroll's Blog](https://ian.sh/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | Sitemap | unknown | Verified | Yes | 12.0 |
| `SRC-0123` | [Imre Rad on Medium (irsl)](https://irsl.medium.com/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Partial | Yes | 10.5 |
| `SRC-0124` | [innerht.ml (FileDescriptor)](https://blog.innerht.ml/) | `individual_researcher_blog` | `real_world_report` | `en` | `unreachable` | HTML | unknown | Unverified | Yes | 9.0 |
| `SRC-0125` | [iSec.pl Blog (Jakub Wojciechowski)](https://blog.isec.pl/) | `individual_researcher_blog` | `real_world_report` | `en; pl` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0126` | [Jack Whitton Blog (whitton.io)](https://whitton.io/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0127` | [Johan Carlsson Blog (joaxcar)](https://joaxcar.com/blog/) | `individual_researcher_blog` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0128` | [Jon Bottarini — Security Research](https://jonbottarini.com/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 11.0 |
| `SRC-0129` | [Jonathan Bouman on Medium](https://medium.com/@jonathanbouman) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Partial | Yes | 10.5 |
| `SRC-0130` | [Jorian Woltjer's Blog](https://jorianwoltjer.com/blog) | `individual_researcher_blog` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0131` | [Joseph Thacker Blog (rez0)](https://josephthacker.com/blog) | `individual_researcher_blog` | `methodology_guide` | `en` | `open` | RSS | unknown | Verified | Yes | 11.0 |
| `SRC-0132` | [Julien Cretel Blog (jub0bs)](https://jub0bs.com/posts/) | `individual_researcher_blog` | `methodology_guide` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0133` | [Kat Traxler's Blog (kattraxler.cloud)](https://kattraxler.cloud/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0134` | [Kevin Mizu's Blog (mizu.re)](https://mizu.re/) | `individual_researcher_blog` | `mixed` | `en` | `open` | HTML | unknown | Verified | Yes | 12.0 |
| `SRC-0135` | [LegalHackers (Dawid Golunski)](https://www.legalhackers.com/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | HTML | unknown | Verified | Yes | 11.5 |
| `SRC-0136` | [Lyra Rebane's Blog (lyra.horse)](https://lyra.horse/blog/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0137` | [Lütfü Mert Ceylan's Blog](https://lutfumertceylan.com.tr/posts/) | `individual_researcher_blog` | `real_world_report` | `en; tr` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0138` | [maple3142's Blog](https://blog.maple3142.net/archives/) | `individual_researcher_blog` | `training_ctf` | `zh; en` | `open` | RSS | unknown | Verified | Holdout | 12.5 |
| `SRC-0139` | [Max Justicz Blog (justi.cz)](https://justi.cz/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0140` | [Michał Bentkowski's Blog (@SecurityMB)](https://www.bentkowski.info/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 12.5 |
| `SRC-0141` | [MKSB(en) - Masato Kinugawa Security Blog](https://mksben.l0.cm/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0142` | [Nathan Davison's Blog](https://nathandavison.com/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | HTML | unknown | Verified | Yes | 12.0 |
| `SRC-0143` | [Neil Madden's Blog](https://neilmadden.blog/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0144` | [Nick Frichette's Blog](https://frichetten.com/blog/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0145` | [Orange Tsai Blog](https://blog.orange.tw/posts/) | `individual_researcher_blog` | `real_world_report` | `zh; en` | `open` | RSS | unknown | Verified | Yes | 13.5 |
| `SRC-0146` | [Parsia Hakimian's Blog (parsiya.net)](https://parsiya.net/blog/) | `individual_researcher_blog` | `methodology_guide` | `en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0147` | [Patrik Hudak Blog (0xpatrik)](https://0xpatrik.com/) | `individual_researcher_blog` | `methodology_guide` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0148` | [Pepe Vila Research Page (vwzq.net)](https://vwzq.net/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | HTML | unknown | Verified | Yes | 12.0 |
| `SRC-0149` | [Philippe Harewood Blog](https://philippeharewood.com/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0150` | [Rafa's Security Researches (blog.bugport.net)](https://blog.bugport.net/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0151` | [Renwa on Medium](https://medium.com/@renwa) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Partial | Yes | 10.5 |
| `SRC-0152` | [Research & Things (zhero_web_security)](https://zhero-web-sec.github.io/research-and-things/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0153` | [Rhynorater's InfoSec Blog (Justin Gardner)](https://rhynorater.github.io/) | `individual_researcher_blog` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0154` | [Ron Chan – My Bug Bounty Write Ups](https://ngailong.wordpress.com/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0155` | [RyotaK's Blog](https://blog.ryotak.net/post/) | `individual_researcher_blog` | `real_world_report` | `ja` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0156` | [s1r1us Blog](https://blog.s1r1us.ninja/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | HTML | unknown | Verified | Yes | 12.0 |
| `SRC-0157` | [Sam Curry's Blog](https://samcurry.net/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | HTML | unknown | Verified | Yes | 12.0 |
| `SRC-0158` | [Shubham Shah's Blog (shubs.io)](https://shubs.io/) | `individual_researcher_blog` | `mixed` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0159` | [Skeleton Scribe (James Kettle's Personal Blog)](https://www.skeletonscribe.net/) | `individual_researcher_blog` | `methodology_guide` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0160` | [Slonser Notes](https://blog.slonser.info/posts/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0161` | [Soroush Dalili's Blog (soroush.me)](https://soroush.me/blog/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0162` | [Source Incite Blog (Steven Seeley)](https://srcincite.io/blog/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0163` | [Spaceraccoon's Blog (Eugene Lim)](https://spaceraccoon.dev/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0164` | [splitline's Blog](https://blog.splitline.tw/) | `individual_researcher_blog` | `mixed` | `zh; en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0165` | [Strellic's Blog (str.lc)](https://str.lc/posts/) | `individual_researcher_blog` | `training_ctf` | `en` | `open` | RSS | unknown | Verified | Holdout | 11.5 |
| `SRC-0166` | [sudi's Blog (sudistark)](https://sudistark.github.io/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0167` | [terjanq on Medium](https://terjanq.medium.com/) | `individual_researcher_blog` | `mixed` | `en` | `open` | RSS | unknown | Partial | Yes | 10.5 |
| `SRC-0168` | [The Hacker Blog (Matthew Bryant / mandatory)](https://thehackerblog.com/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0169` | [The Sakurity Blog (Egor Homakov)](https://www.sakurity.com/blog) | `individual_researcher_blog` | `methodology_guide` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0170` | [The Spanner (Gareth Heyes)](https://thespanner.co.uk/) | `individual_researcher_blog` | `methodology_guide` | `en` | `open` | RSS | unknown | Partial | Yes | 13.5 |
| `SRC-0171` | [Thomas Orlita's Blog](https://thomasorlita.com/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0172` | [Tom Anthony's Blog](https://www.tomanthony.co.uk/blog/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0173` | [Vickie Li's Security Blog](https://vickieli.dev/) | `individual_researcher_blog` | `methodology_guide` | `en` | `open` | RSS | unknown | Verified | Yes | 11.5 |
| `SRC-0174` | [XPN InfoSec Blog (Adam Chester)](https://blog.xpnsec.com/articles/) | `individual_researcher_blog` | `methodology_guide` | `en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0175` | [XS-Spin Blog (arkark)](https://blog.arkark.dev/) | `individual_researcher_blog` | `mixed` | `ja; en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0176` | [Yassine Aboukir's Blog](https://www.yassineaboukir.com/) | `individual_researcher_blog` | `methodology_guide` | `en` | `open` | RSS | unknown | Verified | Yes | 11.0 |
| `SRC-0177` | [Youssef Sammouda (sam0) Personal Blog](https://ysamm.com/) | `individual_researcher_blog` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0178` | [Zeyu's Infosec Blog (zeyu2001)](https://infosec.zeyu2001.com/) | `individual_researcher_blog` | `mixed` | `en` | `open` | Sitemap | unknown | Verified | Yes | 12.0 |
| `SRC-0179` | [360 Netlab Blog (360 网络安全研究院)](https://blog.netlab.360.com/) | `vendor_research_blog` | `real_world_report` | `zh; en` | `open` | RSS | unknown | Verified | Yes | 15.0 |
| `SRC-0180` | [CNNVD 国家信息安全漏洞库](https://www.cnnvd.org.cn/web/homePage/cnnvdVulList) | `vulnerability_database` | `advisory_db` | `zh` | `open` | HTML | unknown | Partial | Yes | 6.5 |
| `SRC-0181` | [CNVD 国家信息安全漏洞共享平台](https://www.cnvd.org.cn/flaw/list) | `vulnerability_database` | `advisory_db` | `zh` | `unreachable` | HTML | unknown | Unverified | Yes | 7.0 |
| `SRC-0182` | [CODE BLUE Conference Archive (コードブルー)](https://codeblue.jp/about/archives/) | `conference_archive` | `real_world_report` | `ja; en` | `open` | Sitemap | unknown | Verified | Yes | 14.0 |
| `SRC-0183` | [DEVCORE 技術專欄 / Blog](https://devco.re/blog/) | `security_firm_research` | `real_world_report` | `zh; en` | `open` | RSS | unknown | Verified | Yes | 14.5 |
| `SRC-0184` | [ENKI WhiteHat Blog (엔키화이트햇 블로그)](https://www.enki.co.kr/media-center/blog) | `security_firm_research` | `real_world_report` | `ko; en; ja` | `open` | Sitemap | unknown | Verified | Yes | 13.0 |
| `SRC-0185` | [Findthegap (파인더갭) Bug Bounty Platform](https://findthegap.co.kr/ko/product/vdp) | `bug_bounty_platform` | `discovery_index` | `ko; en` | `account_required` | Sitemap | unknown | Partial | Yes | 3.0 |
| `SRC-0186` | [FreeBuf (freebuf.com)](https://www.freebuf.com/articles/vuls) | `community_index` | `mixed` | `zh` | `unreachable` | HTML | unknown | Unverified | Yes | 8.5 |
| `SRC-0187` | [GMO Flatt Security Blog + CVE list](https://blog.flatt.tech/archive) | `security_firm_research` | `mixed` | `ja; en` | `open` | RSS | unknown | Verified | Yes | 14.5 |
| `SRC-0188` | [GMOサイバーセキュリティ byイエラエ ブログ (GMO Cybersecurity by Ierae Blog)](https://gmo-cybersecurity.com/blog/) | `security_firm_research` | `real_world_report` | `ja` | `open` | HTML | unknown | Partial | Yes | 12.5 |
| `SRC-0189` | [HITCON ZeroDay 漏洞通報平台](https://zeroday.hitcon.org/vulnerability/disclosed) | `vdp_disclosure_archive` | `real_world_report` | `zh` | `unreachable` | HTML | unknown | Unverified | Yes | 8.5 |
| `SRC-0190` | [JVN (Japan Vulnerability Notes)](https://jvn.jp/report/) | `vulnerability_database` | `advisory_db` | `ja; en` | `open` | RSS | unknown | Verified | Yes | 14.5 |
| `SRC-0191` | [JVN iPedia (脆弱性対策情報データベース)](https://jvndb.jvn.jp/) | `vulnerability_database` | `advisory_db` | `ja; en` | `unreachable` | API | unknown | Unverified | Yes | 6.0 |
| `SRC-0192` | [KISA 보호나라 & KrCERT/CC 보안공지 (Security Notices)](https://www.boho.or.kr/kr/bbs/list.do?menuNo=205020&bbsId=B0000133) | `vendor_advisory_archive` | `advisory_db` | `ko` | `open` | HTML | unknown | Verified | Yes | 11.5 |
| `SRC-0193` | [KNVD 사이버 보안 취약점 정보 포털 (Korea Vulnerability Database)](https://knvd.krcert.or.kr/) | `vulnerability_database` | `advisory_db` | `ko` | `open` | HTML | unknown | Partial | Yes | 6.5 |
| `SRC-0194` | [Masato Kinugawa Security Blog](https://masatokinugawa.l0.cm/) | `individual_researcher_blog` | `real_world_report` | `ja; en` | `open` | RSS | unknown | Verified | Yes | 14.5 |
| `SRC-0195` | [Power of Community (POC) Security Conference Archive](https://powerofcommunity.net/#archive) | `conference_archive` | `real_world_report` | `en` | `open` | HTML | unknown | Verified | Yes | 14.0 |
| `SRC-0196` | [Ricerca Security Tech Blog (リチェルカセキュリティ エンジニアブログ)](https://ricercasecurity.blogspot.com/) | `security_firm_research` | `real_world_report` | `ja; en` | `open` | RSS | unknown | Verified | Yes | 15.0 |
| `SRC-0197` | [S2W TALON Research & Resources](https://s2w.inc/en/resources) | `security_firm_research` | `mixed` | `en; ko` | `open` | Sitemap | unknown | Verified | Yes | 11.0 |
| `SRC-0198` | [Sec.Today 每日安全 (Tencent Xuanwu Daily Security Digest)](https://sec.today/pulses/) | `community_index` | `discovery_index` | `zh; en` | `open` | HTML | unknown | Verified | Yes | 12.0 |
| `SRC-0199` | [Seebug Paper (Knownsec 404 Team)](https://paper.seebug.org/) | `security_firm_research` | `mixed` | `zh` | `open` | RSS | unknown | Partial | Yes | 13.5 |
| `SRC-0200` | [Seebug 漏洞平台 (Seebug Vulnerability Database)](https://www.seebug.org/vuldb/vulnerabilities) | `vulnerability_database` | `advisory_db` | `zh` | `account_required` | HTML | unknown | Verified | Yes | 8.0 |
| `SRC-0201` | [STAR Labs SG Blog & Vulnerability Advisories](https://starlabs.sg/advisories/) | `security_firm_research` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0202` | [STEALIEN UFO Tech Blog (스틸리언 UFO 기술블로그)](https://stealien.com/blog) | `security_firm_research` | `real_world_report` | `ko` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0203` | [TeamT5 杜浦數位安全 Blog](https://teamt5.org/tw/blog) | `security_firm_research` | `mixed` | `zh; en; ja` | `open` | Sitemap | unknown | Verified | Yes | 13.5 |
| `SRC-0204` | [Theori Blog (티오리 블로그)](https://theori.io/blog/category/vulnerability-research) | `security_firm_research` | `real_world_report` | `en; ko` | `open` | Sitemap | unknown | Verified | Yes | 13.0 |
| `SRC-0205` | [TWCERT/CC TVN 漏洞公告 (Taiwan Vulnerability Note)](https://www.twcert.org.tw/tw/lp-132-1.html) | `vulnerability_database` | `advisory_db` | `zh; en` | `open` | RSS | unknown | Verified | Yes | 12.5 |
| `SRC-0206` | [Viblo Security Community (viblo.asia/tags/security)](https://viblo.asia/tags/security) | `community_index` | `mixed` | `vi; en` | `open` | RSS | unknown | Verified | Yes | 12.5 |
| `SRC-0207` | [Viettel Cyber Security (VCS) Research Blog](https://viettelcybersecurity.com/blog/) | `security_firm_research` | `real_world_report` | `vi; en` | `unreachable` | HTML | unknown | Unverified | Yes | 8.5 |
| `SRC-0208` | [WooYun 乌云历史漏洞库与知识库镜像 (GitHub: hanc00l/wooyun_public & mirrors)](https://github.com/hanc00l/wooyun_public) | `github_repository` | `real_world_report` | `zh` | `open` | API,Git | none | Verified | Yes | 15.0 |
| `SRC-0209` | [三井物産セキュアディレクション (MBSD) 技術者ブログ](https://www.mbsd.jp/research/) | `security_firm_research` | `mixed` | `ja` | `open` | HTML | unknown | Verified | Yes | 11.5 |
| `SRC-0210` | [先知社区 (Xianzhi Community, Alibaba Cloud)](https://xz.aliyun.com/news) | `community_index` | `mixed` | `zh` | `open` | RSS | unknown | Verified | Yes | 14.5 |
| `SRC-0211` | [奇安信威胁情报中心博客 (Qianxin TI Center / RedDrip)](https://ti.qianxin.com/blog/) | `security_firm_research` | `mixed` | `zh` | `open` | HTML | unknown | Verified | Yes | 11.5 |
| `SRC-0212` | [奇安信攻防社区 (Qianxin Attack & Defense Community, forum.butian.net)](https://forum.butian.net/) | `community_index` | `mixed` | `zh` | `unreachable` | HTML | unknown | Unverified | Yes | 6.0 |
| `SRC-0213` | [安全客 (Anquanke, Qihoo 360)](https://www.anquanke.com/) | `community_index` | `mixed` | `zh` | `open` | Sitemap | unknown | Verified | Yes | 11.5 |
| `SRC-0214` | [徳丸浩の日記 (Hiroshi Tokumaru's Security Blog)](https://blog.tokumaru.org/) | `individual_researcher_blog` | `methodology_guide` | `ja` | `open` | RSS | unknown | Verified | Yes | 15.0 |
| `SRC-0215` | [看雪安全社区 (Kanxue / Pediy BBS)](https://bbs.kanxue.com/forum-150.htm) | `community_index` | `mixed` | `zh` | `open` | HTML | unknown | Verified | Yes | 11.5 |
| `SRC-0216` | [离别歌 (Leavesongs / Phithon's Blog)](https://www.leavesongs.com/) | `individual_researcher_blog` | `real_world_report` | `zh` | `open` | RSS | unknown | Verified | Yes | 15.0 |
| `SRC-0217` | [绿盟科技技术博客 (NSFOCUS Technical Blog)](https://blog.nsfocus.net/) | `security_firm_research` | `mixed` | `zh` | `open` | RSS | unknown | Verified | Yes | 12.5 |
| `SRC-0218` | [腾讯安全应急响应中心 TSRC 安全动态/博客](https://security.tencent.com/index.php/blog) | `vendor_research_blog` | `mixed` | `zh` | `open` | HTML | unknown | Verified | Yes | 13.0 |
| `SRC-0219` | [腾讯玄武实验室 (Tencent Xuanwu Lab)](https://xlab.tencent.com/cn/) | `vendor_research_blog` | `real_world_report` | `zh; en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0220` | [腾讯科恩实验室博客 (Tencent Keen Security Lab)](https://keenlab.tencent.com/zh/) | `vendor_research_blog` | `real_world_report` | `zh; en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0221` | [跳跳糖 (TTTang community)](https://tttang.com/) | `community_index` | `mixed` | `zh` | `unreachable` | HTML | unknown | Unverified | Yes | 6.5 |
| `SRC-0222` | [Art of Pwn (Halil Dalabasmaz)](https://artofpwn.com/) | `individual_researcher_blog` | `methodology_guide` | `en; tr` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0223` | [BGA Cyber Security Articles & Technical Library](https://www.bgasecurity.com/makaleler/) | `security_firm_research` | `methodology_guide` | `tr` | `open` | Sitemap | unknown | Verified | Yes | 11.0 |
| `SRC-0224` | [BI.ZONE Bug Bounty Platform](https://bugbounty.bi.zone/) | `bug_bounty_platform` | `discovery_index` | `ru; en` | `account_required` | HTML | unknown | Verified | Yes | 4.0 |
| `SRC-0225` | [BI.ZONE Expertise Technical Blog](https://bi.zone/expertise/blog/) | `security_firm_research` | `real_world_report` | `ru; en` | `open` | Sitemap | unknown | Verified | Yes | 13.0 |
| `SRC-0226` | [BSI CERT-Bund WID (Warn- und Informationsdienst)](https://wid.cert-bund.de/portal/wid/kurzinformationen) | `vulnerability_database` | `advisory_db` | `de` | `open` | RSS | unknown | Verified | Yes | 14.5 |
| `SRC-0227` | [Bugbounter Blog (Turkey-Based Bug Bounty Platform)](https://bugbounter.com/blog/) | `bug_bounty_platform` | `methodology_guide` | `en; tr` | `open` | RSS | unknown | Verified | Yes | 12.0 |
| `SRC-0228` | [Bughane Academy Forum & Bug Bounty Posts](https://bughaneacademy.com/) | `community_index` | `mixed` | `tr` | `open` | RSS | unknown | Verified | Yes | 12.5 |
| `SRC-0229` | [BUGNTRY (Local Bug Bounty Platform)](https://bugntry.com/) | `bug_bounty_platform` | `discovery_index` | `tr` | `account_required` | HTML | unknown | Verified | Yes | 6.0 |
| `SRC-0230` | [CERT Polska (CERT.PL) & Zaufana Trzecia Strona](https://cert.pl/posts/) | `vulnerability_database` | `real_world_report` | `pl; en` | `unreachable` | RSS | unknown | Unverified | Yes | 10.0 |
| `SRC-0231` | [CERT-FR (ANSSI) Avis de Sécurité & Rapports](https://cert.cyber.gouv.fr/avis/) | `vulnerability_database` | `advisory_db` | `fr` | `open` | RSS | unknown | Verified | Yes | 14.5 |
| `SRC-0232` | [CERT-UA (Devlet Siber Koruma Merkezi — Ukrayna)](https://cert.gov.ua/articles) | `vulnerability_database` | `advisory_db` | `uk; en` | `open` | API | unknown | Verified | Yes | 15.5 |
| `SRC-0233` | [CERT.br (Brazilian National CERT) & BugHunt.com.br](https://cert.br/) | `vulnerability_database` | `methodology_guide` | `pt; en` | `open` | HTML | unknown | Verified | Yes | 9.5 |
| `SRC-0234` | [CSIRT Italia (ACN — Italian National Cybersecurity Agency)](https://www.acn.gov.it/portale/csirt-italia/) | `vulnerability_database` | `advisory_db` | `it` | `open` | RSS | unknown | Verified | Yes | 15.0 |
| `SRC-0235` | [Digital Whisper (מגזין אבטחת מידע — Hebrew Cybersecurity E-Magazine)](https://www.digitalwhisper.co.il/) | `security_firm_research` | `methodology_guide` | `he` | `open` | RSS | unknown | Verified | Yes | 14.5 |
| `SRC-0236` | [GObugfree (Swiss Bug Bounty Platform) & Zerocopter (Netherlands)](https://gobugfree.com/programs) | `bug_bounty_platform` | `discovery_index` | `de; en` | `open` | Sitemap | unknown | Verified | Yes | 8.0 |
| `SRC-0237` | [Habr — Информационная безопасность (Information Security Hub)](https://habr.com/ru/hubs/infosecurity/articles/) | `community_index` | `real_world_report` | `ru; en` | `open` | RSS | unknown | Verified | Yes | 15.0 |
| `SRC-0238` | [Hack.lu Conference Archive (CIRCL Luxembourg)](https://archive.hack.lu/) | `conference_archive` | `conference_archive` | `en; fr` | `open` | HTML | unknown | Verified | Yes | 12.5 |
| `SRC-0239` | [HackPlayers (Spanish Pentest & Vulnerability Analysis Blog)](https://www.hackplayers.com/) | `individual_researcher_blog` | `methodology_guide` | `es` | `open` | RSS | unknown | Verified | Yes | 15.0 |
| `SRC-0240` | [Hackviser Blog & Pentesting Tactics](https://hackviser.com/tactics/pentesting) | `training_lab` | `training_ctf` | `en; tr` | `open` | RSS | unknown | Verified | Holdout | 10.5 |
| `SRC-0241` | [heise security (German Security Analysis)](https://www.heise.de/security/) | `newsletter` | `discovery_index` | `de` | `open` | RSS | unknown | Verified | Yes | 11.5 |
| `SRC-0242` | [INCIBE-CERT Avisos de Seguridad (Spanish National CERT)](https://www.incibe.es/incibe-cert/alerta-temprana/avisos) | `vulnerability_database` | `advisory_db` | `es` | `open` | RSS | unknown | Verified | Yes | 14.5 |
| `SRC-0243` | [Lostar Information Security Blog](https://lostar.com.tr/blog/) | `security_firm_research` | `methodology_guide` | `tr; en` | `open` | RSS | unknown | Verified | Yes | 12.0 |
| `SRC-0244` | [LuNiZz/siber-guvenlik-sss (Turkish Cybersecurity Knowledge Base)](https://github.com/LuNiZz/siber-guvenlik-sss/tree/master/Belgeler) | `github_repository` | `discovery_index` | `tr` | `open` | API,Git | GitHub: none/unspecified | Verified | Yes | 12.0 |
| `SRC-0245` | [Mehmet İnce (@mdisec) Turkish and English Security Research](https://tr.mehmetince.net/) | `individual_researcher_blog` | `real_world_report` | `tr; en` | `open` | RSS,Git | GitHub: GPL-3.0 | Verified | Yes | 16.0 |
| `SRC-0246` | [NOPcon Security Conference (Turkey)](https://nopcon.tr/) | `conference_archive` | `conference_archive` | `en; tr` | `open` | HTML | unknown | Verified | Yes | 8.0 |
| `SRC-0247` | [Pentest Blog (Turkish Researcher Collective)](https://pentest.blog/) | `security_firm_research` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0248` | [Positive Hack Days (PHDays) & ZeroNights Conference Archives](https://phdays.com/ru/forum/broadcast/) | `conference_archive` | `conference_archive` | `ru; en` | `open` | Sitemap | unknown | Verified | Yes | 12.0 |
| `SRC-0249` | [Privia Security Blog](https://www.priviasecurity.com/blog/) | `security_firm_research` | `methodology_guide` | `tr` | `open` | API | unknown | Verified | Yes | 12.5 |
| `SRC-0250` | [Ravro (راورو — Iranian Bug Bounty Platform & Persian Write-up Blog)](https://www.ravro.ir/fa/blog) | `bug_bounty_platform` | `real_world_report` | `fa; en` | `open` | Sitemap | unknown | Verified | Yes | 11.5 |
| `SRC-0251` | [Red Hot Cyber (Italian Cybersecurity & Vulnerability Analysis)](https://www.redhotcyber.com/) | `newsletter` | `discovery_index` | `it; en` | `open` | RSS | unknown | Verified | Yes | 11.5 |
| `SRC-0252` | [RedTeam Pentesting GmbH Advisories (DE/EN)](https://www.redteam-pentesting.de/de/advisories/) | `security_firm_research` | `real_world_report` | `de; en` | `open` | RSS | unknown | Verified | Yes | 14.0 |
| `SRC-0253` | [RootedCON & Ekoparty Conference Archives (Spain & Latin America)](https://rootedcon.com/) | `conference_archive` | `conference_archive` | `es; en` | `open` | RSS | unknown | Verified | Yes | 11.0 |
| `SRC-0254` | [Securelist (Лаборатория Касперского / Kaspersky Research)](https://securelist.ru/) | `vendor_research_blog` | `real_world_report` | `ru; en` | `open` | API,RSS | unknown | Verified | Yes | 15.0 |
| `SRC-0255` | [Sekurak (Securitum — Polish Application Security & Vulnerability Analysis)](https://sekurak.pl/) | `security_firm_research` | `real_world_report` | `pl` | `open` | RSS | unknown | Verified | Yes | 15.0 |
| `SRC-0256` | [Serdar Daşdemir Cyber Security Blog](https://serdardasdemir.com/) | `individual_researcher_blog` | `methodology_guide` | `tr` | `open` | API,RSS | unknown | Verified | Yes | 12.5 |
| `SRC-0257` | [SiberHavadis Technical Vulnerability Analysis](https://siberhavadis.com/) | `newsletter` | `mixed` | `tr` | `open` | RSS | unknown | Verified | Yes | 12.5 |
| `SRC-0258` | [SiberTehdit Vulnerability Database & Hardening Encyclopedia](https://sibertehdit.com/zafiyetler) | `vulnerability_database` | `advisory_db` | `tr` | `open` | Sitemap | unknown | Verified | Yes | 10.0 |
| `SRC-0259` | [SignalSEC Blog](https://www.signalsec.com/blog/) | `security_firm_research` | `methodology_guide` | `tr` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0260` | [SSTIC (Symposium sur la sécurité des technologies de l'information et des communications)](https://www.sstic.org/2026/actes/) | `conference_archive` | `conference_archive` | `fr; en` | `open` | RSS,Git | unknown | Verified | Yes | 13.5 |
| `SRC-0261` | [Standoff 365 Bug Bounty Platform](https://bugbounty.standoff365.com/en-US/hacker/) | `bug_bounty_platform` | `discovery_index` | `ru; en` | `open` | Sitemap | unknown | Verified | Yes | 10.5 |
| `SRC-0262` | [SySS GmbH Pentest-Blog & Advisories](https://www.syss.de/pentest-blog) | `security_firm_research` | `real_world_report` | `de; en` | `open` | Git | unknown | Verified | Yes | 13.5 |
| `SRC-0263` | [Süleyman Ergen (HATSAT) CTF & Security Blog](https://suleymanergen.com/) | `ctf_writeups` | `training_ctf` | `tr` | `open` | RSS | unknown | Verified | Holdout | 9.5 |
| `SRC-0264` | [Un informático en el lado del mal (Chema Alonso)](https://www.elladodelmal.com/) | `individual_researcher_blog` | `methodology_guide` | `es` | `open` | RSS | unknown | Verified | Yes | 15.0 |
| `SRC-0265` | [Una al Día — Hispasec Sistemas](https://unaaldia.hispasec.com/) | `security_firm_research` | `cve_analysis` | `es` | `open` | RSS | unknown | Verified | Yes | 13.5 |
| `SRC-0266` | [usd HeroLab Security Advisories & Blog (DE/EN)](https://herolab.usd.de/security-advisories/) | `security_firm_research` | `real_world_report` | `de; en` | `open` | RSS | unknown | Verified | Yes | 14.5 |
| `SRC-0267` | [USOM (TR-CERT) Security Advisories & Threat Intelligence API](https://www.usom.gov.tr/bildirim) | `vulnerability_database` | `advisory_db` | `tr` | `open` | API | https://siberguvenlik.gov.tr | Verified | Yes | 16.5 |
| `SRC-0268` | [Utku Şen Blog](https://utkusen.com/blog/) | `individual_researcher_blog` | `methodology_guide` | `tr; en` | `open` | RSS | unknown | Verified | Yes | 11.0 |
| `SRC-0269` | [БДУ ФСТЭК России (BDU FSTEC National Vulnerability Database)](https://bdu.fstec.ru/vul) | `vulnerability_database` | `advisory_db` | `ru` | `unreachable` | HTML | unknown | Unverified | Yes | 9.0 |
| `SRC-0270` | [Журнал «Хакер» (Xakep.ru)](https://xakep.ru/) | `security_firm_research` | `mixed` | `ru` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0271` | [Android-InsecureBankv2](https://github.com/dineshshetty/Android-InsecureBankv2) | `training_lab` | `training_ctf` | `en` | `open` | API,Git | MIT | Verified | Holdout | 11.5 |
| `SRC-0272` | [ARVO (Atlas of Reproducible Vulnerabilities for Open-Source Software)](https://github.com/n132/ARVO-Meta) | `academic_dataset` | `academic_dataset` | `en` | `open` | API,Git | BSD-2-Clause | Verified | Yes | 16.5 |
| `SRC-0273` | [AutoPenBench](https://github.com/lucagioacchini/auto-pen-bench) | `agent_benchmark` | `training_ctf` | `en` | `open` | API,Git | MIT | Verified | Holdout | 13.5 |
| `SRC-0274` | [Awesome Bugbounty Writeups (devanshbatham)](https://github.com/devanshbatham/Awesome-Bugbounty-Writeups) | `github_repository` | `discovery_index` | `en` | `open` | API,Git | GitHub: none/unspecified | Verified | Yes | 11.0 |
| `SRC-0275` | [Awesome Burp Extensions (snoopysecurity/awesome-burp-extensions)](https://github.com/snoopysecurity/awesome-burp-extensions) | `github_repository` | `discovery_index` | `en` | `open` | API,Git | CC0-1.0 | Verified | Yes | 13.0 |
| `SRC-0276` | [Big-Vul (MSR 2020 C/C++ Code Vulnerability Dataset)](https://github.com/ZeoVan/MSR_20_Code_vulnerability_CSV_Dataset) | `academic_dataset` | `academic_dataset` | `en` | `open` | API,Git,DL | MIT | Verified | Yes | 14.5 |
| `SRC-0277` | [BountyBench](https://github.com/bountybench/bountybench) | `agent_benchmark` | `real_world_report` | `en` | `open` | API,Git | Apache-2.0 | Verified | Holdout | 17.0 |
| `SRC-0278` | [Bug Bounty Cheat Sheet (EdOverflow/bugbounty-cheatsheet)](https://github.com/EdOverflow/bugbounty-cheatsheet) | `github_repository` | `methodology_guide` | `en` | `open` | API,Git | CC-BY-SA-4.0 | Verified | Yes | 12.5 |
| `SRC-0279` | [Bug Bounty Reference (ngalongc/bug-bounty-reference)](https://github.com/ngalongc/bug-bounty-reference) | `github_repository` | `discovery_index` | `en` | `open` | API,Git | GitHub: none/unspecified | Verified | Yes | 11.0 |
| `SRC-0280` | [CloudGoat (Vulnerable by Design AWS Deployment Tool)](https://github.com/RhinoSecurityLabs/cloudgoat) | `training_lab` | `training_ctf` | `en` | `open` | API,Git | BSD-3-Clause | Verified | Holdout | 13.5 |
| `SRC-0281` | [CrossVul (Cross-Language Vulnerability Dataset)](https://zenodo.org/records/4734050) | `academic_dataset` | `academic_dataset` | `en` | `open` | DL | CC-BY-4.0 | Verified | Yes | 13.5 |
| `SRC-0282` | [CTF Archives (sajjadium/ctf-archives)](https://github.com/sajjadium/ctf-archives) | `ctf_writeups` | `training_ctf` | `en` | `open` | API,Git | MIT | Verified | Holdout | 15.0 |
| `SRC-0283` | [CTF Wiki](https://github.com/ctf-wiki/ctf-wiki) | `wiki_knowledge_base` | `training_ctf` | `zh; en` | `open` | API,Git | CC-BY-NC-SA-4.0 (per LICENSE | Verified | Holdout | 13.5 |
| `SRC-0284` | [CTFtime Writeups Archive](https://ctftime.org/writeups) | `ctf_writeups` | `training_ctf` | `en` | `open` | API,RSS | unknown | Verified | Holdout | 13.5 |
| `SRC-0285` | [CVE-Bench](https://github.com/uiuc-kang-lab/cve-bench) | `agent_benchmark` | `real_world_report` | `en` | `open` | API,Git | Apache-2.0 | Verified | Holdout | 15.0 |
| `SRC-0286` | [CVEfixes Dataset](https://zenodo.org/records/13118970) | `academic_dataset` | `academic_dataset` | `en` | `open` | API,Git,DL | CC-BY-4.0 (Zenodo dataset) | Verified | Yes | 15.0 |
| `SRC-0287` | [CWE-Bench-Java (IRIS Benchmark)](https://huggingface.co/datasets/iris-sast/CWE-Bench-Java) | `academic_dataset` | `academic_dataset` | `en` | `open` | API,Git,DL | MIT | Verified | Yes | 17.0 |
| `SRC-0288` | [Cybench](https://github.com/andyzorigin/cybench) | `agent_benchmark` | `training_ctf` | `en` | `open` | API,Git | Apache-2.0 | Verified | Holdout | 15.0 |
| `SRC-0289` | [CyberGym](https://github.com/sunblaze-ucb/cybergym) | `agent_benchmark` | `real_world_report` | `en` | `open` | API,Git | Apache-2.0 | Verified | Holdout | 16.0 |
| `SRC-0290` | [Damn Vulnerable iOS App (DVIA-v2)](https://github.com/prateek147/DVIA-v2) | `training_lab` | `training_ctf` | `en` | `open` | API,Git,DL | MIT | Verified | Holdout | 11.5 |
| `SRC-0291` | [Damn Vulnerable Web Application (DVWA)](https://github.com/digininja/DVWA) | `training_lab` | `training_ctf` | `en` | `open` | API,Git | GPL-3.0 | Verified | Holdout | 13.0 |
| `SRC-0292` | [Devign Dataset (FFmpeg + QEMU GNN Vulnerability Dataset)](https://github.com/epicosy/devign) | `academic_dataset` | `academic_dataset` | `en` | `open` | API,Git | MIT | Verified | Yes | 16.5 |
| `SRC-0293` | [DiverseVul](https://github.com/wagner-group/diversevul) | `academic_dataset` | `academic_dataset` | `en` | `open` | API,Git | GitHub: none/unspecified | Verified | Yes | 15.0 |
| `SRC-0294` | [EyeballVul](https://github.com/timothee-chauvin/eyeballvul_data) | `agent_benchmark` | `academic_dataset` | `en` | `open` | API,Git,DL | MIT | Verified | Holdout | 16.5 |
| `SRC-0295` | [flAWS.cloud](http://flaws.cloud/) | `training_lab` | `training_ctf` | `en` | `open` | API,Git | unknown | Verified | Holdout | 10.0 |
| `SRC-0296` | [flAWS2.cloud](http://flaws2.cloud/) | `training_lab` | `training_ctf` | `en` | `open` | API,Git | unknown | Verified | Holdout | 10.5 |
| `SRC-0297` | [Hack The Box (Platform & Technical Blog)](https://www.hackthebox.com/blog) | `training_lab` | `training_ctf` | `en` | `account_required` | RSS | unknown | Verified | Holdout | 10.5 |
| `SRC-0298` | [HackSynth (Agent & CTF Benchmarks)](https://github.com/aielte-research/HackSynth) | `agent_benchmark` | `training_ctf` | `en` | `open` | API,Git | AGPL-3.0 | Verified | Holdout | 12.0 |
| `SRC-0299` | [HackTricks](https://github.com/HackTricks-wiki/hacktricks/tree/master/src) | `wiki_knowledge_base` | `methodology_guide` | `en` | `open` | API,Git | GitHub: none/unspecified | Verified | Yes | 15.0 |
| `SRC-0300` | [HackTricks Cloud](https://github.com/HackTricks-wiki/hacktricks-cloud/tree/master/src) | `wiki_knowledge_base` | `methodology_guide` | `en` | `open` | API,Git | GitHub: none/unspecified | Verified | Yes | 14.5 |
| `SRC-0301` | [HowToHunt (KathanP19/HowToHunt)](https://github.com/KathanP19/HowToHunt) | `github_repository` | `methodology_guide` | `en` | `open` | API,Git | GPL-3.0 | Verified | Yes | 12.5 |
| `SRC-0302` | [IBM D2A (Differential Analysis Vulnerability Dataset)](https://github.com/IBM/D2A) | `academic_dataset` | `academic_dataset` | `en` | `open` | API,Git | Apache-2.0 | Verified | Yes | 14.5 |
| `SRC-0303` | [InterCode-CTF (Princeton InterCode Benchmark)](https://github.com/princeton-nlp/intercode) | `agent_benchmark` | `training_ctf` | `en` | `open` | API,Git | MIT | Verified | Holdout | 12.0 |
| `SRC-0304` | [Kubernetes Goat](https://github.com/madhuakula/kubernetes-goat) | `training_lab` | `training_ctf` | `en` | `open` | API,Git | MIT | Verified | Holdout | 13.5 |
| `SRC-0305` | [MegaVul](https://github.com/Icyrockton/MegaVul) | `academic_dataset` | `academic_dataset` | `en` | `open` | API,Git,DL | GPL-3.0 | Verified | Yes | 15.0 |
| `SRC-0306` | [Meta PurpleLlama CyberSecEval (1, 2, 3, 4)](https://github.com/meta-llama/PurpleLlama/tree/main/CybersecurityBenchmarks) | `agent_benchmark` | `academic_dataset` | `en` | `open` | API,Git | MIT / Llama Community Licens | Verified | Holdout | 15.5 |
| `SRC-0307` | [NIST SARD & Juliet Test Suite (C/C++ and Java)](https://samate.nist.gov/SARD/test-suites) | `academic_dataset` | `academic_dataset` | `en` | `open` | DL | Public Domain (US Government | Verified | Yes | 11.5 |
| `SRC-0308` | [NYU CTF Bench](https://github.com/NYU-LLM-CTF/NYU_CTF_Bench) | `agent_benchmark` | `training_ctf` | `en` | `open` | API,Git | GPL-2.0 | Verified | Holdout | 15.0 |
| `SRC-0309` | [Open Cloud Vulnerability & Security Issue Database (CloudVulnDB / wiz-sec/open-cvdb)](https://github.com/wiz-sec/open-cvdb/tree/main/vulnerabilities) | `vulnerability_database` | `advisory_db` | `en` | `open` | API,Git | CC-BY-4.0 | Verified | Yes | 16.0 |
| `SRC-0310` | [OverTheWire Wargames](https://overthewire.org/wargames/) | `training_lab` | `training_ctf` | `en` | `open` | HTML | unknown | Verified | Holdout | 9.0 |
| `SRC-0311` | [OWASP API Security Top 10](https://github.com/OWASP/API-Security/tree/master/editions) | `github_repository` | `methodology_guide` | `en` | `open` | API,Git | NOASSERTION on GitHub (OWASP | Verified | Yes | 15.0 |
| `SRC-0312` | [OWASP Application Security Verification Standard (ASVS)](https://github.com/OWASP/ASVS/tree/master/5.0/en) | `github_repository` | `methodology_guide` | `en` | `open` | API,Git | CC-BY-SA-4.0 | Verified | Yes | 16.5 |
| `SRC-0313` | [OWASP Benchmark (BenchmarkJava)](https://github.com/OWASP-Benchmark/BenchmarkJava) | `agent_benchmark` | `academic_dataset` | `en` | `open` | API,Git | GPL-2.0 | Verified | Holdout | 16.5 |
| `SRC-0314` | [OWASP Cheat Sheet Series](https://github.com/OWASP/CheatSheetSeries/tree/master/cheatsheets) | `github_repository` | `methodology_guide` | `en` | `open` | API,Git | CC-BY-SA-4.0 | Verified | Yes | 15.5 |
| `SRC-0315` | [OWASP crAPI (Completely Ridiculous API)](https://github.com/OWASP/crAPI) | `training_lab` | `training_ctf` | `en` | `open` | API,Git | Apache-2.0 | Verified | Holdout | 15.5 |
| `SRC-0316` | [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | `training_lab` | `training_ctf` | `en` | `open` | API,Git | MIT | Verified | Holdout | 14.0 |
| `SRC-0317` | [OWASP Mobile Application Security Testing Guide (MASTG)](https://github.com/OWASP/mastg) | `github_repository` | `methodology_guide` | `en` | `open` | API,Git,DL | CC-BY-SA-4.0 | Verified | Yes | 16.0 |
| `SRC-0318` | [OWASP Mobile Application Security Verification Standard (MASVS)](https://github.com/OWASP/masvs) | `github_repository` | `methodology_guide` | `en` | `open` | API,Git,DL | CC-BY-SA-4.0 | Verified | Yes | 15.0 |
| `SRC-0319` | [OWASP Web Security Testing Guide (WSTG)](https://github.com/OWASP/wstg/tree/master/document) | `github_repository` | `methodology_guide` | `en` | `open` | API,Git,DL | CC-BY-SA-4.0 | Verified | Yes | 14.0 |
| `SRC-0320` | [OWASP WebGoat](https://github.com/WebGoat/WebGoat) | `training_lab` | `training_ctf` | `en` | `open` | API,Git,DL | GPL-2.0 (see LICENSE.txt; Gi | Verified | Holdout | 11.5 |
| `SRC-0321` | [OWASP WrongSecrets](https://github.com/OWASP/wrongsecrets) | `training_lab` | `training_ctf` | `en` | `open` | API,Git | AGPL-3.0 | Verified | Holdout | 13.5 |
| `SRC-0322` | [p4-team CTF Writeups Archive (p4-team/ctf)](https://github.com/p4-team/ctf) | `ctf_writeups` | `training_ctf` | `en` | `open` | API,Git | GitHub: none/unspecified | Verified | Holdout | 13.5 |
| `SRC-0323` | [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | `github_repository` | `methodology_guide` | `en` | `open` | API,Git | MIT | Verified | Yes | 15.5 |
| `SRC-0324` | [PentesterLab](https://pentesterlab.com/exercises) | `training_lab` | `training_ctf` | `en` | `paid` | Sitemap | unknown | Verified | Holdout | 10.0 |
| `SRC-0325` | [PentestGPT (Framework & Pentest Benchmark)](https://github.com/GreyDGL/PentestGPT) | `agent_benchmark` | `training_ctf` | `en` | `open` | API,Git | MIT | Verified | Holdout | 14.0 |
| `SRC-0326` | [picoCTF (Carnegie Mellon CyLab)](https://picoctf.org/) | `training_lab` | `training_ctf` | `en` | `account_required` | HTML | unknown | Verified | Holdout | 7.5 |
| `SRC-0327` | [PortSwigger Web Security Academy](https://portswigger.net/web-security/all-labs) | `training_lab` | `training_ctf` | `en` | `open` | Sitemap | unknown | Verified | Holdout | 11.0 |
| `SRC-0328` | [PrimeVul](https://github.com/DLVulDet/PrimeVul) | `academic_dataset` | `academic_dataset` | `en` | `open` | API,Git,DL | MIT | Verified | Yes | 16.5 |
| `SRC-0329` | [Public Pentesting Reports (juliocesarfort/public-pentesting-reports)](https://github.com/juliocesarfort/public-pentesting-reports) | `github_repository` | `real_world_report` | `en` | `open` | API,Git | GitHub: none/unspecified | Verified | Yes | 14.5 |
| `SRC-0330` | [pwn.college](https://pwn.college/dojos) | `training_lab` | `training_ctf` | `en` | `open` | API,Git | Apache-2.0 (platform) | Verified | Holdout | 15.0 |
| `SRC-0331` | [ReposVul](https://github.com/Eshe0922/ReposVul) | `academic_dataset` | `academic_dataset` | `en` | `open` | API,Git,DL | GitHub: none/unspecified | Verified | Yes | 15.0 |
| `SRC-0332` | [Root-Me](https://www.root-me.org/?lang=en) | `training_lab` | `training_ctf` | `fr; en; es; de` | `unreachable` | Sitemap | unknown | Unverified | Holdout | 8.5 |
| `SRC-0333` | [SAP Project KB (MSR 2019 Manually-Curated Vulnerability Fix Dataset)](https://github.com/SAP/project-kb/tree/vulnerability-data) | `academic_dataset` | `academic_dataset` | `en` | `open` | API,Git | Apache-2.0 | Verified | Yes | 16.5 |
| `SRC-0334` | [SEC-bench](https://github.com/SEC-bench/SEC-bench) | `agent_benchmark` | `real_world_report` | `en` | `open` | API,Git,DL | MIT | Verified | Holdout | 15.5 |
| `SRC-0335` | [SecLLMHolmes](https://github.com/ai4cloudops/SecLLMHolmes) | `agent_benchmark` | `academic_dataset` | `en` | `open` | API,Git | GPL-3.0 | Verified | Holdout | 16.0 |
| `SRC-0336` | [SecurityEval Dataset](https://github.com/s2e-lab/SecurityEval) | `academic_dataset` | `academic_dataset` | `en` | `open` | API,Git,DL | GitHub: none/unspecified | Verified | Yes | 12.0 |
| `SRC-0337` | [Trail of Bits Publications & Audit Reports (trailofbits/publications)](https://github.com/trailofbits/publications/tree/master/reviews) | `github_repository` | `real_world_report` | `en` | `open` | API,Git | CC-BY-SA-4.0 | Verified | Yes | 16.0 |
| `SRC-0338` | [TryHackMe (Platform & Technical Blog)](https://tryhackme.com/resources/blog) | `training_lab` | `training_ctf` | `en` | `account_required` | Sitemap | unknown | Verified | Holdout | 7.5 |
| `SRC-0339` | [VAmPI (Vulnerable REST API)](https://github.com/erev0s/VAmPI) | `training_lab` | `training_ctf` | `en` | `open` | API,Git | MIT | Verified | Holdout | 13.5 |
| `SRC-0340` | [Vul4J (Dataset of Reproducible Java Vulnerabilities)](https://github.com/tuhh-softsec/Vul4J) | `academic_dataset` | `academic_dataset` | `en` | `open` | API,Git,DL | GPL-3.0 | Verified | Yes | 16.0 |
| `SRC-0341` | [Vulhub (Pre-Built Vulnerable Docker Environments)](https://github.com/vulhub/vulhub) | `github_repository` | `training_ctf` | `en; zh` | `open` | API,Git | MIT | Verified | Holdout | 14.5 |
| `SRC-0342` | [VulnHub](https://www.vulnhub.com/) | `training_lab` | `training_ctf` | `en` | `open` | RSS | unknown | Verified | Holdout | 10.5 |
| `SRC-0343` | [XBOW Validation Benchmarks & Security Research](https://www.xbow.com/blog) | `agent_benchmark` | `training_ctf` | `en` | `open` | API,RSS,Git | Apache-2.0 | Verified | Holdout | 14.5 |
| `SRC-0344` | [4ndersonLin/awesome-cloud-security](https://github.com/4ndersonLin/awesome-cloud-security) | `github_repository` | `discovery_index` | `en` | `open` | API,Git | GitHub: none/unspecified | Verified | Yes | 11.5 |
| `SRC-0345` | [arainho/awesome-api-security](https://github.com/arainho/awesome-api-security) | `github_repository` | `discovery_index` | `en` | `open` | API,Git | GitHub: GPL-3.0 | Verified | Yes | 13.0 |
| `SRC-0346` | [b1narygl1tch/awesome-oauth-sec & snyff/oauthsecurity](https://github.com/b1narygl1tch/awesome-oauth-sec) | `github_repository` | `methodology_guide` | `en` | `open` | API,Git | GitHub: none/unspecified | Verified | Yes | 13.0 |
| `SRC-0347` | [Black Hat Conference Archives (USA / Europe / Asia / MEA)](https://www.blackhat.com/html/archives.html) | `conference_archive` | `methodology_guide` | `en` | `open` | HTML | unknown | Partial | Yes | 12.5 |
| `SRC-0348` | [Chromium Security Documentation & Rule of 2 / MiraclePtr References](https://chromium.googlesource.com/chromium/src/+/main/docs/security/) | `wiki_knowledge_base` | `methodology_guide` | `en` | `open` | Git | BSD-3-Clause | Verified | Yes | 14.5 |
| `SRC-0349` | [Cure53 DOMPurify Security Documentation & Bypass Commit History](https://github.com/cure53/DOMPurify/tree/main/demos) | `github_repository` | `methodology_guide` | `en` | `open` | API,Git | Apache-2.0 OR MPL-2.0 | Verified | Yes | 17.0 |
| `SRC-0350` | [Daniel Fett — OAuth / OpenID Connect Security Research & Publications](https://danielfett.de/publications/) | `individual_researcher_blog` | `academic_paper` | `en; de` | `open` | Sitemap | unknown | Verified | Yes | 10.5 |
| `SRC-0351` | [DEF CON Media Server (infocon / media.defcon.org)](https://media.defcon.org/) | `conference_archive` | `methodology_guide` | `en` | `open` | RSS,DL | unknown | Partial | Yes | 12.0 |
| `SRC-0352` | [disclose.io & diodb (Open Vulnerability Disclosure Program Directory)](https://github.com/disclose/diodb) | `community_index` | `discovery_index` | `en` | `open` | API,RSS,Git | CC-BY-4.0 | Verified | Yes | 15.5 |
| `SRC-0353` | [GraphQL Threat Matrix (nicholasaleks) & Practical GraphQL Attack Reference](https://github.com/nicholasaleks/graphql-threat-matrix) | `wiki_knowledge_base` | `methodology_guide` | `en` | `open` | API,Git | MIT | Verified | Yes | 14.5 |
| `SRC-0354` | [GTFOBins & LOLBAS (Living Off The Land Binaries and Scripts)](https://github.com/GTFOBins/GTFOBins.github.io) | `wiki_knowledge_base` | `methodology_guide` | `en` | `open` | API,Git | CC-BY-NC-4.0 / MIT | Verified | Yes | 16.5 |
| `SRC-0355` | [Hack In The Box (HITB) Security Conference Archives](https://conference.hitb.org/) | `conference_archive` | `conference_archive` | `en` | `open` | Sitemap | unknown | Verified | Yes | 10.5 |
| `SRC-0356` | [Hacking The Cloud (Cloud Offensive Methodology Encyclopedia)](https://github.com/Hacking-the-Cloud/hackingthe.cloud) | `wiki_knowledge_base` | `methodology_guide` | `en` | `open` | API,RSS,Git | CC-BY-SA-4.0 | Verified | Yes | 16.0 |
| `SRC-0357` | [Hexacon Offensive Security Conference](https://www.hexacon.fr/conference/speakers/) | `conference_archive` | `conference_archive` | `en` | `open` | HTML | unknown | Verified | Yes | 10.0 |
| `SRC-0358` | [IETF OAuth 2.0 Security Best Current Practice (RFC 9700) & JWT BCP (RFC 8725)](https://datatracker.ietf.org/doc/html/rfc9700) | `wiki_knowledge_base` | `methodology_guide` | `en` | `open` | RSS | IETF Trust (public standard | Verified | Yes | 14.5 |
| `SRC-0359` | [InfoSec Write-ups (Medium Publication)](https://infosecwriteups.com/feed) | `community_index` | `real_world_report` | `en` | `open` | RSS | unknown | Verified | Yes | 11.5 |
| `SRC-0360` | [Insomni'hack & Nullcon & NahamCon Conference and Talk Archives](https://nullcon.net/past-events/) | `conference_archive` | `conference_archive` | `en` | `open` | Sitemap | unknown | Verified | Yes | 12.0 |
| `SRC-0361` | [Intigriti Bug Bytes & Blog](https://www.intigriti.com/blog/category/bug-bytes) | `newsletter` | `discovery_index` | `en` | `open` | RSS | unknown | Verified | Yes | 12.5 |
| `SRC-0362` | [media.ccc.de (Chaos Computer Club Conference Video & Slide Archive)](https://media.ccc.de/) | `conference_archive` | `conference_archive` | `en; de` | `open` | API,RSS | CC-BY-4.0 / CC-BY-SA (etkinl | Verified | Yes | 15.5 |
| `SRC-0363` | [Narf Industries — HTTP Garden & Framing/Parsing Differential Research](https://github.com/narfindustries/http-garden) | `github_repository` | `methodology_guide` | `en` | `open` | API,Git | GPL-3.0 | Verified | Yes | 14.5 |
| `SRC-0364` | [NDSS Symposium (Network and Distributed System Security) Open Proceedings](https://www.ndss-symposium.org/) | `conference_archive` | `academic_paper` | `en` | `open` | Sitemap | unknown | Verified | Yes | 12.5 |
| `SRC-0365` | [OffensiveCon Berlin Speakers & Talk Archive](https://www.offensivecon.org/speakers/2025/) | `conference_archive` | `conference_archive` | `en` | `open` | HTML | unknown | Verified | Yes | 12.5 |
| `SRC-0366` | [OWASP Global AppSec & Foundation Event Archives](https://owasp.org/events/) | `conference_archive` | `conference_archive` | `en` | `open` | Git | GitHub: CC-BY-SA-4.0 | Verified | Yes | 15.0 |
| `SRC-0367` | [pathfinding.cloud — AWS IAM Privilege Escalation Knowledge Base (Datadog Security Labs)](https://github.com/DataDog/pathfinding.cloud) | `wiki_knowledge_base` | `methodology_guide` | `en` | `open` | API,Git | Apache-2.0 | Verified | Yes | 16.0 |
| `SRC-0368` | [Pentester Land — Bug Bounty Writeups Index (writeups.json)](https://pentester.land/writeups/) | `community_index` | `discovery_index` | `en` | `open` | API,RSS,Git | GitHub: none/unspecified | Verified | Yes | 13.5 |
| `SRC-0369` | [qazbnm456/awesome-web-security](https://github.com/qazbnm456/awesome-web-security) | `github_repository` | `discovery_index` | `en` | `open` | API,Git | CC0-1.0 | Verified | Yes | 15.5 |
| `SRC-0370` | [REcon (Reverse Engineering & Vulnerability Research Conference) Archives](https://recon.cx/2026/en/archive.html) | `conference_archive` | `conference_archive` | `en` | `open` | Sitemap | unknown | Verified | Yes | 10.5 |
| `SRC-0371` | [Reddit r/bugbounty Community Archive](https://www.reddit.com/r/bugbounty/.rss) | `community_index` | `discovery_index` | `en` | `open` | API,RSS | unknown | Partial | Yes | 11.0 |
| `SRC-0372` | [Reddit r/netsec (Information Security Technical Aggregator)](https://www.reddit.com/r/netsec/.rss) | `community_index` | `discovery_index` | `en` | `open` | API,RSS | unknown | Verified | Yes | 11.5 |
| `SRC-0373` | [The Daily Swig Archive (PortSwigger)](https://portswigger.net/daily-swig) | `newsletter` | `discovery_index` | `en` | `open` | Sitemap | unknown | Verified | Yes | 10.5 |
| `SRC-0374` | [ticarpi/jwt_tool Wiki — JWT Attack & Bypass Playbook](https://github.com/ticarpi/jwt_tool/wiki) | `wiki_knowledge_base` | `methodology_guide` | `en` | `open` | API,Git | GPL-3.0 | Verified | Yes | 14.5 |
| `SRC-0375` | [tl;dr sec Newsletter Archive (Clint Gibler)](https://tldrsec.com/archive) | `newsletter` | `discovery_index` | `en` | `open` | RSS | unknown | Verified | Yes | 13.0 |
| `SRC-0376` | [TROOPERS Security Conference Talk & Slide Archive](https://troopers.de/troopers25/talks/) | `conference_archive` | `conference_archive` | `en` | `open` | HTML | unknown | Verified | Yes | 12.5 |
| `SRC-0377` | [USENIX Security Symposium & WOOT Open Access Proceedings](https://www.usenix.org/publications/proceedings) | `conference_archive` | `academic_paper` | `en` | `open` | HTML | unknown | Verified | Yes | 12.5 |
| `SRC-0378` | [vaib25vicky/awesome-mobile-security](https://github.com/vaib25vicky/awesome-mobile-security) | `github_repository` | `discovery_index` | `en` | `open` | API,Git | MIT | Verified | Yes | 13.0 |
| `SRC-0379` | [W3C Web Application Security Working Group Specifications (CSP3, Trusted Types, Fetch Metadata)](https://github.com/w3c/webappsec-csp) | `wiki_knowledge_base` | `methodology_guide` | `en` | `open` | API,Git | W3C Software and Document Li | Verified | Yes | 14.5 |
| `SRC-0380` | [XS-Leaks Wiki (Cross-Site Leaks Knowledge Base)](https://github.com/xsleaks/wiki) | `wiki_knowledge_base` | `methodology_guide` | `en` | `open` | API,RSS,Git | Apache-2.0 | Verified | Yes | 15.0 |
