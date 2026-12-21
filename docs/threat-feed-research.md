# Threat-feed licence research

Research date: **2026-12-19**. This document is a report only. It is not legal advice, does not add any feed, and does not change application behaviour. Licence and terms statements below were taken only from upstream project pages, upstream repository files, upstream data headers, or upstream-operated documentation. Blogs, third-party aggregators, search snippets, and forum posts were not used as the basis for a licence classification.

## Scope, method, and engine constraints

SEC-35 context checked in `crates/snm-app/src/main.rs`: the only automatic Security-tab feed is **Phishing.Database active domains** (MIT, bundled starter snapshot). The automatic/bundling licence allowlist is MIT, Apache-2.0, BSD, ISC, Zlib, CC0, and public domain. Copyleft/attribution-like feeds are user-selected downloads only and are never bundled. The current restricted-source list includes Feodo/abuse.ch, OpenPhish, Phishunt, and malware-filter aggregates.

The current upstream Phishing.Database baseline was retrieved only as a comparison point, not counted as one of the 24 candidates below: `https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt` had 393,366 domain entries / 11,048,678 bytes, last commit retrieval evidence dated 2026-12-18, and its upstream MIT licence is at `https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/LICENSE` (retrieved 2026-12-19, SPDX `MIT`). It fits the current 500,000-domain cap but is already close to it.

Relevant implementation constraints used for the technical-fit assessments:

- The parser accepts plain domains, IPs, CIDRs, IP:port rows, hosts-file rows, simple Adblock rows such as `||example.test^`, and extracts the authority from one URL per line. It does **not** parse CSV, JSON, XML, RPZ, Suricata/Snort rules, or MISP event objects as structured formats.
- Downloads are capped at 50 MiB in the application.
- Enforcement synchronization caps are 100,000 numeric threat firewall indicators, 500,000 threat domains, and 24 MiB of domain bytes (`crates/snm-core/src/lib.rs`). Windows WFP enforcement is additionally capped at 8,192 numeric threat indicators (`crates/snm-fw/src/windows_plan.rs`). macOS pf has a separate 256-port cap for IP:port tables (`crates/snm-fw/src/macos.rs`).
- Domain matching uses a compressed finite-state index, but hundreds of thousands of rows still materially affect load time, memory, refresh cost, and platform behaviour. Large numeric IP lists are especially problematic on Windows because of the 8,192-entry cap.
- The MISP default feed catalogue was used only as a discovery mechanism. Every licence below was re-established from the candidate upstream itself; catalogue licence metadata was not relied on.

Classification meanings from SEC-39:

- **A** — permissive; can be recommended or bundled.
- **B** — attribution, share-alike, or copyleft; user-selected only, never bundled.
- **C** — non-commercial, unclear, or restricted; manual URL only or not used.

Counts are exact output of the retrieval commands unless described as approximate. Because live feeds change, counts are point-in-time evidence, not guarantees.

## Summary table

| Candidate | Class | Size / entries measured | Update frequency evidence | Recommended action |
|---|---:|---:|---|---|
| URLhaus | C | Not measurable without Auth-Key; legacy export 410, authenticated placeholder 401 | Database dumps generated every 5 minutes; 30/90-day windows | Do not integrate or bundle; current terms are not permissive/commercially clear |
| ThreatFox | C | Not measurable without Auth-Key; legacy export 410, authenticated placeholder 401 | Exports generated every 5 minutes; IOCs expire after 6 months | Do not integrate or bundle; current terms are not permissive/commercially clear |
| Feodo Tracker | A | Recommended 5 IPs / 566 bytes; aggressive 7,607 IPs / 116,026 bytes | Header last updated 2026-03-04, therefore stale at research date | Licence re-classification candidate, but do not recommend operationally while stale |
| OpenPhish Community | C | 300 URLs / 14,264 bytes | Community feed every 12 hours | Do not use in product; personal/academic/non-commercial only |
| Phishunt | A | 864 URLs / 35,435 bytes | Hourly; observed Last-Modified 2026-12-19 14:58 UTC | Licence re-classification candidate; optional user-selected use only because data is heuristic suspicion |
| PhishTank | C | 41,467 verified online rows; 7,966,204 uncompressed CSV bytes / 1,280,375 bytes bzip2 | Downloadable database hourly | Do not use until current Cisco terms are retrievable and licence applicability is resolved |
| Spamhaus DROP | B | 1,763 IPv4 CIDR rows / 48,995 bytes; 91 IPv6 rows / 2,799 bytes | Re-evaluated daily; fetch no more than hourly | User-selected direct download only, with attribution; never bundle without explicit redistribution clearance |
| FireHOL `firehol_level1` | C | 4,621 CIDR rows / 73,622 bytes, covering about 611,238,465 addresses | README says updated every minute | Do not use; unresolved constituent licences and includes RFC1918/bogon ranges dangerous for this product |
| Blocklist.de `all.txt` | C | 26,070 IPs / 377,390 bytes | Generated every 30 minutes; last 48 hours only | Manual URL only at most; no upstream licence grant found and exceeds Windows cap |
| CINS Army | A | Exactly 15,000 IPs / 213,228 bytes | Continuously generated; Last-Modified observed 2026-12-19 15:04 UTC | Optional user-selected direct download; do not bundle unless owner accepts the custom broad-use wording as redistribution permission |
| Emerging Threats compromised IPs | C | 1,821 IPs / 25,965 bytes | Related rules header says daily or better; file Last-Modified 2026-12-18 22:14 UTC | Do not use; licence for the plain IP file is unresolved |
| Snort/Talos testing IP blocklist | C | Raw data not retrieved; download redirects to click-through terms | Not established | Do not use; testing-only, proprietary, no redistribution/derivatives |
| DigitalSide Threat-Intel | A | URLs 36,995 / 1,237,690 bytes; IPs 21,669 / 311,875 bytes; domains 133 / 3,220 bytes | Lists are 7-day retention but generated 2024-10-18; project appears stale | Licence permissive, but do not recommend because data is stale and primary endpoint timed out |
| HaGeZi Threat Intelligence Feeds | B | Mini 126,001 entries / 2,691,709 bytes; medium 301,403 / 6,187,701; full 868,127 / 17,982,514 | Header expires after 8 hours; observed modified 2026-12-19 07:37-07:41 UTC | User-selected mini/medium only; never bundle; full exceeds domain cap |
| OISD | B | Big 218,682 entries / 4,926,576 bytes; small 69,422 / 1,561,308 bytes | Header `Expires: 1 hours`; observed modified 2026-12-19 | User-selected only, never bundle; broad ad/tracking aggregate rather than a focused threat feed |
| 1Hosts Lite | B | Domains 202,954 / 4,933,386 bytes; hosts 202,968 / 6,557,314 bytes | Header last modified 2026-09-03; irregular/stale at research date | User-selected only, never bundle; low priority for security because broad aggregate is stale |
| ThreatView community feeds | C | IP 17,019 / 252,913 bytes; domains 563,928 / 10,992,479 bytes; URLs 1,316 / 43,020 bytes | Most feeds daily 23:00 UTC; OSINT feed hourly | Do not use; no actual licence text found and domain feed exceeds cap/contains questionable entries |
| Bambenek OSINT feeds | C | High-confidence DGA CSV 616,046 rows / 82,227,864 bytes; master high-confidence C2 endpoints returned 401 | DGA feed generated 2026-12-19 00:40 UTC | Do not use; non-commercial/share-alike licence and commercial use requires contract |
| CIRCL MISP OSINT feed | B | Manifest 1,681 events / 1,428,771 bytes; directory about 1,691 JSON files / 876 MiB total | Daily; directory modified 2026-12-19 04:40-04:49 | Licence is CC-BY but current parser cannot use it; do not integrate without a MISP parser and owner CC-BY decision |
| Botvrij.eu | C | IP list 47 entries / 4,432 bytes; domain raw 15; URL raw 9 | Volunteer project, no fixed schedule; entries older than about 6 months removed | Manual URL only at most; no-resale restriction and maintainer advises alerting rather than blocking |
| CERT-PL Warning List | A | 131,835 active domains / 2,789,609 bytes | Maintained 24/7; Adblock header expires in 1 hour; entries time-limited to 6 months | Best new permissive domain-feed candidate; optional user-selected or potential future bundled candidate after owner decision |
| IPsum | A | Main 150,874 rows / 2,451,715 bytes; level3 21,163; level4 10,213; level5 4,290 | Daily; repository commit observed 2026-12-19 02:05 UTC | Optional user-selected level5+ only; main file parser-incompatible and high levels needed for confidence/Windows fit |
| Ransomwhere | B | 11,186 address records / 5,575,290 bytes JSON | Export is live API, but latest `createdAt` observed 2024-10-29 | Not a network-blocking fit; at most research/context use with attribution |
| Tor bulk exit list | A | 1,348 IPs / 19,177 bytes | Approximately hourly consensus cadence; Last-Modified 2026-12-19 14:51 UTC | Good informational/context candidate; never present as a threat or block by default |

## Per-candidate evidence

### 1. URLhaus

- Maintainer: abuse.ch AG in collaboration with Spamhaus Technology Limited.
- Project page: `https://urlhaus.abuse.ch/`; data/API documentation: `https://urlhaus.abuse.ch/api/`; current authenticated export pattern documented as `https://urlhaus-api.abuse.ch/v2/files/exports/YOUR-AUTH-KEY-HERE/recent.csv`.
- Lists/format: malware URLs; database dumps in CSV/JSON, RPZ, host-file, plain-text URL list, MISP events, IDS rules. Structured CSV/JSON/MISP/RPZ/rules are not parser-compatible; the plain-text one-URL-per-line export would be partly usable because the parser extracts URL authorities.
- Size/update: exact current size could not be retrieved because authentication is required. Documentation retrieved 2026-12-19 says full dumps contain active malware URLs or URLs added in the past 90 days, recent dumps cover 30 days, and dumps are generated every 5 minutes with a request not to fetch more often than every 5 minutes.
- Data licence: no SPDX licence established. The abuse.ch Terms of Use at `https://abuse.ch/terms-of-use/` (retrieved 2026-12-19; effective 2025-11-04, updated 2026-10-21) provide free access only for not-for-profit purposes subject to query/export volume limits; commercial or for-profit use may require a paid Spamhaus subscription.
- Terms of use: same upstream terms page `https://abuse.ch/terms-of-use/` (retrieved 2026-12-19). It requires authenticated access, permits abuse.ch/Spamhaus to revoke access for fair-use violations, prohibits high-volume harvesting outside the provided mechanisms, does not grant redistribution, and prohibits artificial-intelligence training without written consent.
- Redistribution/automation/commercial/attribution: no redistribution or bundling right found; free Auth-Key required; commercial use may require paid subscription; no attribution-based redistribution permission found.
- Aggregate status: crowd-sourced abuse.ch/Spamhaus platform rather than a simple republished aggregate; upstream input terms not separately licensable by users.
- Quality: URLhaus warns that its country/ASN/TLD feeds are not intended for blocking; the RPZ/host subsets use recency windows to reduce false positives. Overlaps conceptually with Phishing.Database but is malware-URL focused.
- Technical fit: authenticated plain-text/host formats could be parsed, but licensing is disqualifying. Numeric entries depend on resolved hosts rather than the feed format itself.
- Retrieval failures/notes: legacy `https://urlhaus.abuse.ch/downloads/csv/` and `csv_recent/` returned HTTP 410 stating that exports have required an Auth-Key since 2026-10-21; the documented placeholder authenticated URL returned HTTP 401 `Invalid auth token`. No account or secret was created.
- **Class: C.**

### 2. ThreatFox

- Maintainer: abuse.ch AG in collaboration with Spamhaus Technology Limited.
- Project page: `https://threatfox.abuse.ch/`; export documentation: `https://threatfox.abuse.ch/export/`; example authenticated export pattern `https://threatfox-api.abuse.ch/v2/files/exports/YOUR-AUTH-KEY-HERE/full.csv.zip`.
- Lists/format: malware IOCs including payload-delivery and botnet C2 domains/IPs; host-file, JSON, CSV, RPZ, Suricata, and MISP exports. Host-file format is parser-compatible; CSV/JSON/RPZ/Suricata/MISP are not currently compatible.
- Size/update: exact current size could not be retrieved because authentication is required. Export page retrieved 2026-12-19 says IOCs older than 6 months expire and host/RPZ/Suricata exports cover the past 6 months and are generated every 5 minutes.
- Data licence: no SPDX licence established. `https://abuse.ch/terms-of-use/` (retrieved 2026-12-19) covers ThreatFox and limits free access to not-for-profit use under fair-use/query/export limits; commercial use may require a paid subscription.
- Terms of use: same upstream page `https://abuse.ch/terms-of-use/` (retrieved 2026-12-19), including authentication, fair-use revocation, no high-volume harvesting outside intended exports, no explicit redistribution right, and no artificial-intelligence training without written consent.
- Redistribution/automation/commercial/attribution: no bundling/redistribution right found; Auth-Key required; commercial use may require payment; no attribution-based redistribution permission found.
- Aggregate status: crowd-sourced/platform data with contributor submissions; users do not receive independent rights in submitted content beyond the platform terms.
- Quality: explicit 6-month expiry is a strong false-positive control because cloud IP ownership changes quickly. Overlaps with botnet/C2 feeds such as Feodo and DigitalSide.
- Technical fit: host-file export technically fits, but licensing and authentication do not.
- Retrieval failures/notes: legacy `https://threatfox.abuse.ch/downloads/full.csv` returned HTTP 410 stating exports have required an Auth-Key since 2026-10-21; the documented placeholder authenticated URL returned HTTP 401. No account or secret was created.
- **Class: C.**

### 3. Feodo Tracker

- Maintainer: abuse.ch AG / Feodo Tracker.
- Project page: `https://feodotracker.abuse.ch/`; data URLs: `https://feodotracker.abuse.ch/downloads/ipblocklist.txt` and `https://feodotracker.abuse.ch/downloads/ipblocklist_aggressive.txt`.
- Lists/format: botnet C2 IP addresses, one per line. Parser-compatible.
- Size/update measured 2026-12-19: recommended list 5 data IPs / 566 total bytes; aggressive list 7,607 data IPs / 116,026 total bytes. Both headers said `Last updated: 2026-03-04 14:28:39 UTC`, so the feed was stale at the research date.
- Data licence: `CC0`, SPDX `CC0-1.0`. The abuse.ch Terms of Use section 3.4 at `https://abuse.ch/terms-of-use/` (retrieved 2026-12-19) states: “Feodo Tracker, SSL Blacklist and YARAify are all currently free to use without limitations according to Creative Commons principles (CC0) for both commercial and non-commercial purposes.”
- Terms of use: the same section/page `https://abuse.ch/terms-of-use/` (retrieved 2026-12-19) says the data is served as-is, best effort, and abuse.ch is not liable for false positives or damage.
- Redistribution/automation/commercial/attribution: CC0 text permits commercial use and redistribution in principle; no rate limit was found on the blocklist page/header; no attribution requirement in section 3.4.
- Aggregate status: abuse.ch platform data rather than a third-party blocklist aggregate.
- Quality: C2 focus is highly relevant, but the observed 9-month staleness makes the current operational value poor. Aggressive mode can include lower-confidence entries. It overlaps ThreatFox and historical botnet trackers.
- Technical fit: plain IP rows parse directly. Even the aggressive list is below the Windows 8,192 numeric cap (7,607 entries) and far below the global 100,000 cap.
- Retrieval failures/notes: none for the two plain-text feeds.
- **Class: A** for licence, with a strong operational caveat: re-classification is a recommendation only and the feed should not be recommended while the last-update timestamp remains stale.

### 4. OpenPhish Community Phishing Feed

- Maintainer: OpenPhish.
- Project page: `https://openphish.com/`; data URL: `https://openphish.com/feed.txt`; upstream community-feed README: `https://raw.githubusercontent.com/openphish/public_feed/main/README.md`.
- Lists/format: phishing URLs, one per line. Parser extracts URL authorities, so technically readable.
- Size/update measured 2026-12-19: 300 URLs / 14,264 bytes. Community feed documentation says it is updated every 12 hours.
- Data licence: no SPDX licence established. The upstream community-feed README at `https://raw.githubusercontent.com/openphish/public_feed/main/README.md` (retrieved 2026-12-19) states “Non-commercial use only” and points to `https://openphish.com/terms.html` (retrieved 2026-12-19).
- Terms of use: `https://openphish.com/terms.html` (retrieved 2026-12-19) says services are provided solely for personal use or academic/independent/personal research that does not support an organization's business operations. It prohibits commercial purposes including security operations, threat intelligence, detection, enrichment, product development, automation, and customer protection without prior written consent.
- Redistribution/automation/commercial/attribution: terms prohibit licensing, selling, transferring, distributing, disclosing, creating derivative works, or making any portion available to third parties except with written permission. No bundling or commercial use.
- Aggregate status: vendor-generated phishing intelligence, not a republished public-feed aggregate.
- Quality: small, focused phishing feed; false-positive policy not found in retrieved terms. Overlaps Phishing.Database, PhishTank, Phishunt, and CERT-PL.
- Technical fit: format is easy and tiny, but licence is disqualifying.
- Retrieval failures/notes: no separate LICENSE/COPYING file was found in the upstream repository/page checked.
- **Class: C.**

### 5. Phishunt

- Maintainer: Daniel López / phishunt.io.
- Project page: `https://phishunt.io/`; feed page `https://phishunt.io/feed/`; data URL `https://phishunt.io/feed.txt`.
- Lists/format: active suspicious phishing URLs in TXT, JSON, CSV. TXT is one URL per line and parser-compatible through URL-authority extraction; JSON/CSV are not currently compatible.
- Size/update measured 2026-12-19: 864 URLs / 35,435 bytes; feed page said 864 active URLs, updated hourly; HTTP Last-Modified was 2026-12-19 14:58 UTC.
- Data licence: Creative Commons CC0 1.0, SPDX `CC0-1.0`. Terms section 7 at `https://phishunt.io/tos/` (retrieved 2026-12-19) says JSON, CSV, TXT feeds and API responses are released into the public domain under CC0 1.0; attribution is appreciated but not required.
- Terms of use: `https://phishunt.io/tos/` (retrieved 2026-12-19) permits any lawful purpose, prohibits misuse/circumvention/overloading, rate-limits API/feed endpoints to 10 requests per second per IP with burst 20, and stresses that entries are suspicion rather than verified accusations.
- Redistribution/automation/commercial/attribution: CC0 permits redistribution/commercial use; no authentication; attribution not required; automated access allowed within rate limits.
- Aggregate status: aggregate/enrichment pipeline. Upstream section 13 states that detection ingests public signals from OpenPhish, PhishTank, urlscan.io, Google Safe Browsing, TweetFeed, and Certificate Transparency logs. The feed exposes source flags/enrichment rather than merely re-serving those input lists, but this aggregation remains a legal/quality consideration because input licences differ.
- Quality: upstream explicitly warns that false positives and false negatives occur routinely and users must verify before acting. It has a false-positive correction path through GitHub issues/email. Overlaps OpenPhish, PhishTank, Phishing.Database, and CERT-PL.
- Technical fit: very small and technically easy. The correct product role would be optional user-selected blocking at most, preferably alert/enrichment rather than automatic high-confidence blocking.
- Retrieval failures/notes: none.
- **Class: A** licence-wise and a SEC-36 re-classification candidate. This does not by itself authorize changing the restricted-source list; the owner must decide.

### 6. PhishTank

- Maintainer: Cisco Talos Intelligence Group (historically OpenDNS).
- Project page: `https://phishtank.org/`; developer page `https://phishtank.org/developers.php`; data file `https://data.phishtank.com/data/online-valid.csv.bz2`.
- Lists/format: verified online phishing URLs in CSV/XML/JSON database dumps. The CSV is not parser-compatible.
- Size/update measured 2026-12-19: `online-valid.csv.bz2` was 1,280,375 compressed bytes, 7,966,204 uncompressed bytes, 41,467 data rows. Developer documentation says downloadable databases are updated hourly.
- Data licence: **unclear; no current SPDX established**. `https://phishtank.org/terms.php` (retrieved 2026-12-19) first says current Cisco terms are at the Cisco End User License Agreement link, then labels the following text “Archived Terms of Use”. The archived text contains a Creative Commons Attribution-ShareAlike 2.5 statement (`CC-BY-SA-2.5` if it were current), but because it is explicitly archived it was not treated as the current licence.
- Terms of use: same page `https://phishtank.org/terms.php` (retrieved 2026-12-19). The linked current Cisco EULA URL `https://www.cisco.com/c/en/us/about/legal/cloud-and-software/end_user_license_agreement.html` returned HTTP 403 from this workspace, so current terms could not be retrieved.
- Redistribution/automation/commercial/attribution: archived terms say data is available for commercial use without charge and appreciate but do not require a link; however their archived status makes this unreliable. Developer documentation says automated fetching should register for an application key, without which only a few downloads per day are allowed; registered users may make unlimited HTTP HEAD requests and files update hourly.
- Aggregate status: crowdsourced phishing reports operated by Cisco Talos.
- Quality: community verification and `online-valid` filtering are positive controls. Overlaps OpenPhish, Phishunt, Phishing.Database, and CERT-PL.
- Technical fit: count is moderate, but CSV requires a parser/preprocessor. If host extraction were implemented, domains would fit easily.
- Retrieval failures/notes: Cisco EULA page and Cisco General Terms PDF both returned HTTP 403. The archive licence was not used to overcome SEC-39.
- **Class: C** because the current licence/terms cannot be established from retrievable upstream text.

### 7. Spamhaus DROP / DROPv6

- Maintainer: The Spamhaus Project / Spamhaus Technology.
- Project page: `https://www.spamhaus.org/blocklists/do-not-route-or-peer/`; data URLs `https://www.spamhaus.org/drop/drop.txt`, `https://www.spamhaus.org/drop/dropv6.txt`, and JSON-lines equivalents such as `https://www.spamhaus.org/drop/drop_v4.json`.
- Lists/format: malicious or hijacked IPv4/IPv6 CIDR ranges plus SBL references. Plain text is parser-compatible because CIDRs are first tokens; JSON-lines is not currently parser-compatible.
- Size/update measured 2026-12-19: IPv4 DROP 1,763 entries / 48,995 bytes; DROPv6 91 entries / 2,799 bytes; JSON IPv4 1,764 lines / 107,715 bytes. EDROP text now says it has been merged into DROP and contains zero active rows. Project page says listings are re-evaluated daily and automated downloads must be at least one hour apart; once per day is enough in most cases.
- Data licence: no SPDX licence established. The upstream project page `https://www.spamhaus.org/blocklists/do-not-route-or-peer/` (retrieved 2026-12-19) says DROP is available at no cost regardless of size or business type; when used in a product, credit must be given to Spamhaus Project and the date and copyright text should remain with the file/data.
- Terms of use: `https://www.spamhaus.com/terms-of-use-for-free-dns-firewall-threat-feeds/` (retrieved 2026-12-19) says DROP content is protected by copyright/database right, no assignment or licence of IP rights is granted, the Spamhaus name must not be used in marketing/commercial materials, and the right to use may be revoked.
- Redistribution/automation/commercial/attribution: product use with credit is expressly contemplated on the project page, but the legal terms do not clearly grant snapshot redistribution. Therefore direct user-selected download only; no bundling. Maximum automated fetch once per hour. Attribution/credit is required for product use.
- Aggregate status: curated Spamhaus SBL subset, not a third-party aggregation in the FireHOL sense.
- Quality: upstream says IP space controlled by legitimate networks is never listed and false positives are extremely low. Entries are high-confidence “drop all traffic” networks and are re-evaluated daily. No overlap with domain phishing feeds; overlaps FireHOL because FireHOL incorporates Spamhaus DROP.
- Technical fit: excellent size and parser fit. 1,763 IPv4 CIDRs plus 91 IPv6 CIDRs fit global numeric and Windows caps. CIDR matching is linear in the current matcher, but this list is small enough to be reasonable.
- Retrieval failures/notes: none for project/data/terms pages. The terms tension above is substantive, not a retrieval failure.
- **Class: B** because attribution/product-use conditions apply and redistribution is not clear enough for bundling.

### 8. FireHOL blocklist-ipsets / `firehol_level1`

- Maintainer: FireHOL project / Costa Tsaousis; constituent list sources vary.
- Project page: `https://github.com/firehol/blocklist-ipsets` and `http://iplists.firehol.org/`; data URL `https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset`.
- Lists/format: IPv4/IPv6 IPsets/netsets; `firehol_level1` is a CIDR/netset plain-text aggregate. Parser-compatible.
- Size/update measured 2026-12-19: 4,621 non-comment CIDR rows / 73,622 bytes. Expanding the CIDRs covers approximately 611,238,465 IPv4 addresses. README describes updates every minute and composition from `dshield`, `feodo`, `fullbogons`, and `spamhaus_drop`.
- Data licence: no SPDX licence established for the aggregated data. The upstream README at `https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/README.md` (retrieved 2026-12-19) warns: “a few of these lists may have special licences attached. Before using them, please check their source site for any information regarding proper use.” No LICENSE/COPYING file was present at the repository root when checked.
- Terms of use: no aggregate terms page found beyond the upstream README `https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/README.md` (retrieved 2026-12-19); each constituent's source terms must be checked separately.
- Redistribution/automation/commercial/attribution: unresolved because constituent licences/terms differ. Git aggregation makes automated download easy, but that is not a licence grant.
- Aggregate status: explicitly an aggregate. `firehol_level1` includes dshield, Feodo, fullbogons, and Spamhaus DROP. Feodo is currently CC0, Spamhaus has custom attribution/terms, and fullbogons/dshield terms were not established in this research; aggregation does not change those upstream terms.
- Quality: **not suitable as a desktop outbound threat feed**. The measured file includes `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, documentation ranges, and other bogon/reserved space because `fullbogons` dominates it. That is useful for edge ingress filtering but would block local/private destinations in SpaceNetMon.
- Technical fit: only 4,621 CIDR rows, so Windows row count is not the issue; semantic fit is the issue. CIDRs are linear-scan matched and coverage is extremely broad.
- Retrieval failures/notes: none for GitHub raw files.
- **Class: C** because no single upstream licence covers the aggregate and constituent terms are unresolved.

### 9. Blocklist.de `all.txt`

- Maintainer: blocklist.de / Fraud/Abuse specialist volunteer service.
- Project/export page: `https://www.blocklist.de/en/export.html`; data URL `https://lists.blocklist.de/lists/all.txt`.
- Lists/format: IP addresses that attacked reporting servers in the last 48 hours, one per line. Parser-compatible.
- Size/update measured 2026-12-19: 26,070 IPs / 377,390 bytes. Export page says files are generated every 30 minutes and contain the last 48 hours; HTTP Last-Modified was 2026-12-19 15:06 UTC.
- Data licence: no SPDX licence or data redistribution licence found. Homepage/export information at `https://www.blocklist.de/` and `https://www.blocklist.de/en/export.html` (retrieved 2026-12-19) describes a free voluntary service but does not grant a clear data licence.
- Terms of use: `https://www.blocklist.de/en/terms.html` (retrieved 2026-12-19) is primarily privacy/report-processing text in German despite the English URL. It says reporter use is free except download of lists at excessive volume, explains report/log handling, and says export lists contain IPs from the last 48 hours. It does not grant redistribution/commercial rights.
- Redistribution/automation/commercial/attribution: no bundling/redistribution permission found. Automated download is plainly offered, but excessive-volume downloads may not be free. Commercial use not addressed clearly. Attribution not addressed clearly.
- Aggregate status: crowd-sourced reporter/fail2ban data rather than a licence-laundering aggregate; some report data is forwarded to stopforumspam/abuseipdb according to terms.
- Quality: short 48-hour expiry is good for false positives, but entries represent brute-force/attack sources rather than necessarily outbound C2. Using it to block outbound desktop connections can create irrelevant or false-positive blocking.
- Technical fit: plain IPs parse. 26,070 exceeds the Windows 8,192 numeric cap and would be partially unenforced there; it fits the global 100,000 cap.
- Retrieval failures/notes: none, but no licence page was found.
- **Class: C.**

### 10. CINS Army list

- Maintainer: Sentinel IPS / Collective Intelligence Network Security (CINS).
- Project page: `https://cinsscore.com/`; data URL `https://cinsscore.com/list/ci-badguys.txt` (HTTP also works).
- Lists/format: poor-reputation/attacking IP addresses, one per line. Parser-compatible.
- Size/update measured 2026-12-19: exactly 15,000 IPs / 213,228 bytes; HTTP Last-Modified 2026-12-19 15:04 UTC. Upstream says the algorithm was capped at 15,000 addresses in 2017; no explicit cadence was found, but the file is continuously/currently generated.
- Data licence: no SPDX identifier. The upstream project page `https://cinsscore.com/` (retrieved 2026-12-19) says: “The link below is provided as a simple text file, with which you can parse and use in any way you see fit,” and says network administrators are expected to use it in firewall blacklists and IDS/IPS signatures.
- Terms of use: no separate formal terms page found; the same upstream project page `https://cinsscore.com/` (retrieved 2026-12-19) is the operative permission/usage statement.
- Redistribution/automation/commercial/attribution: the broad “use in any way” wording appears commercial-use-compatible and does not require attribution, but it does not expressly use the words redistribute, copy, sublicense, or bundle. Direct user-selected download is low risk; bundling should wait for an owner decision.
- Aggregate status: derived from Sentinel IPS telemetry, not a third-party list aggregate.
- Quality: reputation scoring/capping details are opaque; false positives are described as very rare and contact is provided. Attack-source reputation is not identical to C2/outbound threat intelligence.
- Technical fit: plain IPs parse. 15,000 entries fit the global cap but exceed the Windows 8,192 cap, so Windows enforcement would be partial unless the user chooses a filtered subset.
- Retrieval failures/notes: none.
- **Class: A** for direct use/recommendation under the upstream broad-use permission, with the explicit caveat that the custom non-SPDX wording should be owner-reviewed before snapshot bundling.

### 11. Emerging Threats compromised IPs

- Maintainer: Emerging Threats / Proofpoint.
- Project/data endpoint: `https://rules.emergingthreats.net/blockrules/compromised-ips.txt`; related rules file `https://rules.emergingthreats.net/open/suricata/rules/compromised.rules`.
- Lists/format: compromised/hostile IP addresses, one per line. Parser-compatible.
- Size/update measured 2026-12-19: 1,821 IPs / 25,965 bytes; HTTP Last-Modified 2026-12-18 22:14 UTC. The related Suricata rules header says the underlying hostile/compromised-host lists are updated daily or better.
- Data licence: **unclear; no SPDX established for the plain IP file**. The related upstream Suricata rules file `https://rules.emergingthreats.net/open/suricata/rules/compromised.rules` (retrieved 2026-12-19) embeds a BSD-like copyright/redistribution notice, but the file examined was a Suricata rules artifact, not the plain `compromised-ips.txt` data file, and no evidence retrieved proves that the same licence applies to the plain blocklist.
- Terms of use: no separate retrievable upstream terms for `compromised-ips.txt` were found. `https://rules.emergingthreats.net/LICENSE` and `https://rules.emergingthreats.net/open/LICENSE` (both retrieved 2026-12-19) returned HTTP 404.
- Redistribution/automation/commercial/attribution: unresolved. A community forum statement was observed during research but was not used for classification because SEC-39 forbids forum-derived licence claims.
- Aggregate status: the rules header says sources include Daniel Gerzo's BruteForceBlocker and other sources. Constituent licences were not established.
- Quality: small and current; likely low volume. No expiry or false-positive policy found for the plain file.
- Technical fit: excellent size/parser fit and below Windows cap, but licence blocks use.
- Retrieval failures/notes: licence files returned 404 as above.
- **Class: C.**

### 12. Snort/Talos testing IP blocklist

- Maintainer: Cisco Talos / Cisco Systems.
- Project/download page: `https://www.snort.org/downloads/ip-block-list`; terms page `https://www.snort.org/downloads/ip-block-list/terms`.
- Lists/format: testing IP blocklist. Raw format could not be established because the download URL redirects to a click-through terms acceptance page.
- Size/update: not retrieved; no reliable count or cadence available from upstream without accepting the click-through agreement.
- Data licence: custom proprietary limited licence, no SPDX. `https://www.snort.org/downloads/ip-block-list/terms` (retrieved 2026-12-19) grants only a limited, non-exclusive, non-transferable, non-sublicensable right to download and use the list **to test IP blocking functionality**.
- Terms of use: `https://www.snort.org/downloads/ip-block-list/terms` (retrieved 2026-12-19) states the list is only part of the comprehensive Talos blocklist, is not adequate protection, is proprietary to Cisco, and prohibits transfer, sale, sublicensing, monetization, providing functionality to third parties, removing notices, reverse engineering, modification, or derivative works.
- Redistribution/automation/commercial/attribution: no redistribution, no derivative works, no production/commercial use right. Automation cannot be assumed because access is click-through.
- Aggregate status: Cisco/Talos proprietary intelligence.
- Quality: upstream itself says the testing list does not provide adequate protection.
- Technical fit: irrelevant because terms restrict use to testing; raw endpoint was not available.
- Retrieval failures/notes: `https://www.snort.org/downloads/ip-block-list` redirected to `/terms`; raw data was not downloaded.
- **Class: C.**

### 13. DigitalSide Threat-Intel

- Maintainer: Davide Baglieri / OSINT.DigitalSide.it.
- Project page: `https://github.com/davidonzo/Threat-Intel`; data mirror URLs `https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latesturls.txt`, `latestips.txt`, and `latestdomains.txt`; primary endpoint `https://osint.digitalside.it/Threat-Intel/lists/`.
- Lists/format: malware/compromised URLs, IPs, and domains in plain text; also MISP, STIX2, CSV, API, TAXII2. Plain text is parser-compatible (URLs through authority extraction); structured formats are not.
- Size/update measured 2026-12-19 from the GitHub mirror: URLs 36,995 entries / 1,237,690 bytes; IPs 21,669 / 311,875 bytes; domains 133 / 3,220 bytes. Header says generated 2024-10-18 09:07:30 and lists cover the last 7 days. GitHub latest commit observed 2024-10-18, so the data is stale.
- Data licence: MIT, SPDX `MIT`, in upstream `https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/LICENSE` (retrieved 2026-12-19). Note the file's copyright line says “Blackrock Digital LLC”, which does not obviously match the project maintainer; the licence file is nevertheless the upstream repository licence statement.
- Terms of use: no separate feed-specific terms page found. The upstream README `https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/README.md` (retrieved 2026-12-19) says the OSINT endpoint can be crawled for free and describes free sharing formats; samples are handled under separate restrictions not relevant to indicator lists.
- Redistribution/automation/commercial/attribution: MIT permits use/copy/modify/publish/distribute/sublicense/sell subject to preserving copyright/permission notice. No API key required for GitHub raw mirror. Attribution/preservation required for redistribution.
- Aggregate status: derived from personal malware-analysis lab plus OSINT/CLOSINT reports; README says applicable credits are granted. It is not a simple rehost of one upstream feed, but upstream input rights are not individually established.
- Quality: retention is only 7 days and data is stale by more than a year, so operational value is poor. Primary endpoint unreachable during research. IP list overlaps botnet/compromised-host sources; URL/domain list overlaps phishing/malware feeds.
- Technical fit: plain text fits parser. 21,669 IPs exceed Windows cap. URL count is moderate; extracting domains may increase domain memory but within cap.
- Retrieval failures/notes: `https://osint.digitalside.it/Threat-Intel/lists/latesturls.txt`, `latestdomains.txt`, and `latestips.txt` timed out repeatedly; GitHub raw mirror was reachable.
- **Class: A** licence-wise, but recommended action is **do not use operationally** unless upstream freshness and endpoint availability are re-established.

### 14. HaGeZi Threat Intelligence Feeds (TIF)

- Maintainer: HaGeZi.
- Project page: `https://github.com/hagezi/dns-blocklists`; representative data URLs `https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt`, `tif.medium.txt`, and `tif.txt`.
- Lists/format: malware, cryptojacking, scam, spam, phishing, and C2 domains in Adblock syntax (`||domain^`). The current parser handles these simple rows.
- Size/update measured 2026-12-19: mini 126,001 entries / 2,691,709 bytes; medium 301,403 / 6,187,701 bytes; full 868,127 / 17,982,514 bytes. Headers say `Expires: 8 hours`; full last modified 2026-12-19 07:37 UTC, medium 07:40, mini 07:41.
- Data licence: GPL v3, SPDX `GPL-3.0-only` (upstream labels it GPL-3.0), exact file `https://raw.githubusercontent.com/hagezi/dns-blocklists/main/LICENSE` (retrieved 2026-12-19).
- Terms of use/disclaimer: `https://github.com/hagezi/dns-blocklists/blob/main/README.md#disclaimer` (retrieved 2026-12-19). It says lists are a free personal/community project with no guarantee of availability; redistribution/licensing is GPL-3.0; a copy must accompany redistribution; inputs come from third parties with their own licences/terms; GPL covers the lists as published there but does not grant rights in upstream data itself.
- Redistribution/automation/commercial/attribution: GPL redistribution/modification is possible only under GPL conditions, but upstream explicitly does not clear constituent input rights. User-selected direct downloads only; never bundle. Automated downloads are technically straightforward, but availability/fair use is not guaranteed.
- Aggregate status: large aggregate. Upstream `sources.md` retrieved 2026-12-19 lists many TIF inputs with mixed annotations including Unlicense, CC0, MIT, Apache-2.0, GPL, CC-BY-4.0, CC-BY-SA-4.0, custom CERT-PL terms, and other custom licences. These source annotations were not treated as independent licence proof for each input.
- Quality: upstream warns full list is huge/memory-heavy; medium/mini are intended for constrained consumers. Dead entries are pruned and false positives are a maintained concern, but manual review remains needed.
- Technical fit: full exceeds the 500,000-domain engine cap (868k), so it cannot be fully represented. Medium and mini fit the domain cap and 24 MiB domain-byte budget but still impose substantial memory/startup cost. No numeric Windows concern because these are domains.
- Retrieval failures/notes: none.
- **Class: B**; user-selected mini/medium only, never bundled.

### 15. OISD

- Maintainer: Stephan van Ruth / sjhgvr.
- Project page: `https://oisd.nl/`; data URLs `https://big.oisd.nl` and `https://small.oisd.nl`.
- Lists/format: broad domain blocklist in Adblock Plus syntax (`||domain^`), covering ads/tracking/malware-like unwanted domains rather than only threats. Parser handles simple rows.
- Size/update measured 2026-12-19: big 218,682 entries / 4,926,576 bytes, header modified 2026-12-19 14:08 UTC; small 69,422 / 1,561,308 bytes, modified 10:09 UTC. Headers say `Expires: 1 hours`.
- Data licence: GPL v3, SPDX `GPL-3.0-only`, exact upstream file `https://raw.githubusercontent.com/sjhgvr/oisd/main/LICENSE` (retrieved 2026-12-19). Feed headers point to `https://github.com/sjhgvr/oisd/blob/main/LICENSE`.
- Terms of use: no separate feed terms page found beyond upstream project pages/headers at `https://oisd.nl/` (retrieved 2026-12-19); the GPL licence is the operative licence statement.
- Redistribution/automation/commercial/attribution: GPL permits use/redistribution under GPL conditions, but copyleft means user-selected only and never bundled under this project's policy. No API key/rate terms found.
- Aggregate status: yes. `https://oisd.nl/includedlists/big` (retrieved 2026-12-19) shows many upstream adblock/privacy/security lists and per-source used/dead counts. Upstream licences are heterogeneous and were not individually re-verified.
- Quality: OISD emphasizes “Block. Don't break” and false-positive reporting, but because it is a broad ad/tracking list it overlaps the existing adblock feature more than the Security-tab threat-feed use case. It can block non-threat privacy/annoyance domains.
- Technical fit: both big and small fit the 500k domain cap and 24 MiB domain budget; big still costs significant memory/startup work. No Windows numeric-set issue.
- Retrieval failures/notes: initial byte-range requests returned HTTP 416 because endpoints do not satisfy the attempted range form; full GET retrieval succeeded.
- **Class: B.**

### 16. 1Hosts Lite

- Maintainer: badmojr / 1Hosts contributors.
- Project page: `https://github.com/badmojr/1Hosts`; data URLs `https://raw.githubusercontent.com/badmojr/1Hosts/master/Lite/domains.txt`, `Lite/hosts.txt`, and `Lite/adblock.txt`.
- Lists/format: broad ad/tracking/malware domain blocklist in domains, hosts, and Adblock formats. `domains.txt` and hosts format are parser-compatible; simple Adblock rows are partly compatible.
- Size/update measured 2026-12-19: `domains.txt` 202,954 rules / 4,933,386 bytes; `hosts.txt` 202,968 non-comment rows / 6,557,314 bytes; `adblock.txt` 102,259 rules / 2,347,853 bytes. Header last modified 2026-09-03; GitHub commit for `Lite/domains.txt` observed 2026-09-03. This was about 3.5 months stale at research date.
- Data licence: Mozilla Public License 2.0, SPDX `MPL-2.0`, exact upstream file `https://raw.githubusercontent.com/badmojr/1Hosts/master/LICENSE` (retrieved 2026-12-19).
- Terms of use: no separate feed-specific terms page found; upstream project page `https://github.com/badmojr/1Hosts` and licence file (retrieved 2026-12-19) are the operative upstream statements.
- Redistribution/automation/commercial/attribution: MPL permits use/redistribution under MPL file-level copyleft/notice/source conditions; user-selected only and never bundled under project policy. No API key or rate terms found.
- Aggregate status: yes. Upstream credits/assets file `https://badmojr.github.io/1Hosts/-data/lists/assets.txt` (retrieved 2026-12-19) lists many inputs, including OpenPhish, legacy URLhaus, Botvrij, numerous hosts/adblock lists, and other sources. Those input licences are heterogeneous and some are restricted; aggregation does not remove those restrictions.
- Quality: broad ad/tracking/annoyance list rather than focused threat intelligence; currently stale. Overlaps adblock lists and OISD/HaGeZi more than the current Phishing.Database feed.
- Technical fit: Lite fits the domain cap and byte budget, but it is large enough to have noticeable memory/startup impact. No Windows numeric-set concern.
- Retrieval failures/notes: none.
- **Class: B** because MPL is copyleft; low recommended priority because it is broad, aggregate, and stale.

### 17. ThreatView community feeds

- Maintainer: Threatview.io.
- Project/feed page: `https://threatview.io/feeds`; representative data URLs `https://threatview.io/Downloads/IP-High-Confidence-Feed.txt`, `DOMAIN-High-Confidence-Feed.txt`, `URL-High-Confidence-Feed.txt`, and `High-Confidence-CobaltStrike-C2-Feeds.txt`.
- Lists/format: IP, domain, URL, hash, and Cobalt Strike C2 text/CSV-like feeds. Plain IP/domain/URL files are partly parser-compatible; Cobalt Strike CSV rows are not reliably compatible.
- Size/update measured 2026-12-19: IP high confidence 17,019 entries / 252,913 bytes; domain high confidence 563,928 entries / 10,992,479 bytes; URL high confidence 1,316 entries / 43,020 bytes; Cobalt Strike feed 23 data rows / 3,236 bytes. Feed page says most community feeds are generated every 24 hours at 23:00 UTC and OSINT feed hourly.
- Data licence: no SPDX licence or actual licence text found. The upstream feed page `https://threatview.io/feeds` (retrieved 2026-12-19) says “Open-access community feeds forever free,” but “free” is not a copyright/data licence. Homepage structured data used a self-referential `license` value of `https://threatview.io/#feeds`, which does not state licence terms.
- Terms of use: no separate terms found. `https://threatview.io/terms` and `/privacy` returned HTTP 404 on 2026-12-19. The feed page (retrieved 2026-12-19) contains only an operational disclaimer: datasets are best effort, false positives cannot be zero, and teams should test before production blocking.
- Redistribution/automation/commercial/attribution: “forever free” suggests access cost rather than redistribution rights. No bundling, commercial redistribution, attribution, or automated-download licence terms found.
- Aggregate status: upstream describes curated/verified OSINT research nodes, telemetry, and community chatter; constituent source licences are not identified clearly.
- Quality: high-confidence claims are not matched by observed data hygiene. Examples in the retrieved IP feed include `0.0.0.2`, `0.0.7.4`, `0.1.0.0`, `0.6.3.0`, and `1.0.0.0`; the domain feed includes an unusual long `ip6.arpa` row. These entries require validation before blocking.
- Technical fit: IP feed exceeds Windows cap; domain feed exceeds the 500,000-domain cap even though bytes fit. URL feed is small. Licensing and quality both block use.
- Retrieval failures/notes: `/terms` and `/privacy` 404 as above.
- **Class: C.**

### 18. Bambenek OSINT feeds

- Maintainer: John Bambenek / Bambenek Consulting.
- Project/feed index: `https://faf.bambenekconsulting.com/feeds/`; representative data URL `https://faf.bambenekconsulting.com/feeds/dga-feed-high.csv`; licence `https://osint.bambenekconsulting.com/license.txt`.
- Lists/format: DGA domains and C2 IP/domain feeds. High-confidence DGA feed is CSV with domain, description, date, reference. Current parser cannot parse this CSV. Master/plain text variants exist but high-confidence master endpoints tested were authenticated.
- Size/update measured 2026-12-19: high-confidence DGA CSV 616,046 data rows / 82,227,864 bytes, generated 2026-12-19 00:40 UTC. High-confidence C2 master endpoints `https://faf.bambenekconsulting.com/feeds/dga/c2-ipmasterlist-high.txt` and `c2-dommasterlist-high.txt` returned HTTP 401 Unauthorized.
- Data licence: Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International, SPDX `CC-BY-NC-SA-4.0`, exact upstream licence `https://osint.bambenekconsulting.com/license.txt` (retrieved 2026-12-19).
- Terms of use: `https://osint.bambenekconsulting.com/license.txt` (retrieved 2026-12-19) says feeds are free for non-commercial use, attribution required, and commercial uses including redistribution/derivative works in a commercial offering, MSP/MSSP customer protection, or use by for-profit entities require a commercial license/support contract.
- Redistribution/automation/commercial/attribution: attribution and share-alike required; no commercial use or commercial redistribution without contract. Some feeds are moving behind authentication/API; master endpoints already returned 401.
- Aggregate status: vendor research-generated OSINT/DGA feed, not a simple rehost of public lists.
- Quality: family-specific pages mark some false-positive risk; high-confidence variants reduce but do not eliminate risk. DGA domains are time-windowed (-2 to +3 days), which is useful for ephemeral algorithmic domains.
- Technical fit: 82 MiB exceeds the app's 50 MiB download cap even before parsing; CSV incompatible; 616k rows would also exceed the 500k domain cap if every row were extracted. Not suitable without a specialized smaller feed and licence.
- Retrieval failures/notes: high-confidence C2 master endpoints returned 401 as above.
- **Class: C.**

### 19. CIRCL MISP OSINT feed

- Maintainer: CIRCL / Luxembourg House of Cybersecurity.
- Project/open-data evidence page: `https://circl.lu/projects/organisations/misp/`; data directory `https://www.circl.lu/doc/misp/feed-osint/`; manifest `https://www.circl.lu/doc/misp/feed-osint/manifest.json`.
- Lists/format: daily MISP JSON events containing varied threat-intelligence objects/attributes. Not compatible with the existing plain text/domain/IP parser.
- Size/update measured 2026-12-19: manifest 1,681 events / 1,428,771 bytes. Directory listing contained about 1,691 UUID JSON files with approximate displayed sizes totaling about 876 MiB; most files modified 2026-12-19 04:40-04:49. Official metadata says update frequency daily.
- Data licence: Creative Commons Attribution 4.0, SPDX `CC-BY-4.0`. CIRCL's upstream open-data page `https://circl.lu/projects/organisations/misp/` (retrieved 2026-12-19) labels “Daily Threat Indicators / CIRCL MISP OSINT Feed” as format JSON, licence CC-BY-4.0, publisher circl.lu, update frequency daily.
- Terms of use: no additional feed-specific terms page found; the same upstream CIRCL page `https://circl.lu/projects/organisations/misp/` (retrieved 2026-12-19) is the operative statement. CC-BY requires attribution and preservation of licence/notice information when sharing.
- Redistribution/automation/commercial/attribution: commercial use and redistribution are allowed under CC-BY attribution/notice terms; no API key for static files; rate limit not found. Attribution required.
- Aggregate status: OSINT collection containing reports/indicators from many public sources and contributing organizations. Constituent provenance is event-specific; CC-BY is CIRCL's stated licence for the feed, but upstream input rights are not independently cleared here.
- Quality: rich contextual threat intelligence but includes old events and mixed indicator types. No simple expiry model visible from manifest alone. False-positive policy not found in retrieved metadata.
- Technical fit: poor. MISP JSON parsing, attribute filtering, de-duplication, expiration, and confidence handling would be required. Downloading the whole static corpus is far beyond the 50 MiB app cap and includes hundreds of MiB.
- Retrieval failures/notes: none.
- **Class: B** because CC-BY attribution applies; not recommended for current parser/product without a separate design.

### 20. Botvrij.eu

- Maintainer: cudeso.be / Koen Van Impe volunteer project.
- Project page: `https://botvrij.eu/`; representative data URLs `https://www.botvrij.eu/data/ioclist.ip-dst`, `https://www.botvrij.eu/data/ioclist.domain.raw`, `https://www.botvrij.eu/data/ioclist.url.raw`.
- Lists/format: IPs, domains, hostnames, URLs, hashes, filenames, email senders, registry keys. `.raw` files are one indicator per line; non-raw files include report titles after `#` comments, which the parser strips.
- Size/update measured 2026-12-19: destination-IP list 47 data entries / 4,432 bytes; domain raw 15 entries; URL raw 9 entries; hostname raw empty. Upstream says entries older than about six months are removed, new indicators are added when relevant threat reports are published, and there is no fixed schedule because it is a volunteer project.
- Data licence: no SPDX licence. Upstream FAQ/project page `https://botvrij.eu/` (retrieved 2026-12-19) says data is free for private and commercial use, use at your own risk, and “you may not resell it, on its own or as part of a larger package.”
- Terms of use: same upstream page `https://botvrij.eu/` (retrieved 2026-12-19). It repeats that use is at your own risk and that indicators should be checked for fit before action.
- Redistribution/automation/commercial/attribution: commercial use is allowed, but resale alone or as part of a larger package is prohibited. Whether no-cost bundling in an open-source product is “resell as part of a larger package” is ambiguous enough that no snapshot should be bundled. No API key/rate limit found. Attribution not expressly required.
- Aggregate status: indicators extracted from public threat reports/blogs/PDFs. Each entry names its report in non-raw files; upstream report rights are not individually audited.
- Quality: upstream explicitly advises against blocking solely on these lists because attackers may have moved on and addresses may be reassigned; use for alerting/investigation. Six-month expiry helps but does not solve reassignment risk.
- Technical fit: tiny and parser-compatible, but currently sparse. Not a good automatic blocking source.
- Retrieval failures/notes: none.
- **Class: C** because the no-resale/custom package restriction is a redistribution restriction and bundling meaning is unclear.

### 21. CERT-PL Warning List

- Maintainer: CERT Polska / NASK-PIB (CSIRT NASK).
- Project page: `https://cert.pl/en/warning-list/`; data URL `https://hole.cert.pl/domains/v2/domains.txt` (also TSV/JSON/XML/Adblock/hosts/MikroTik/RPZ variants).
- Lists/format: active dangerous/phishing domains targeting Polish users. `domains.txt` is one domain per line and directly parser-compatible; hosts format also works; Adblock rows include `$all` modifiers that the simple parser may not fully understand.
- Size/update measured 2026-12-19: 131,835 domains / 2,789,609 bytes; hosts variant 131,835 rows / 4,503,636 bytes. Project page says the list is maintained 24/7; Adblock header version observed 202612191500 and `Expires: 1 hours`; all formats are time-limited to the last 6 months.
- Data licence: custom permissive data usage permission, no SPDX. Upstream “Data usage policy” at `https://cert.pl/en/warning-list/` (retrieved 2026-12-19) says the Warning List may be used by any user for any purpose, including commercial purposes.
- Terms of use: same upstream page/section `https://cert.pl/en/warning-list/` (retrieved 2026-12-19): use and blocking decisions are at the user's own risk; no representation/warranty as to completeness, accuracy, or maliciousness; attribution is not required; if source is identified, attribution must not imply cooperation, endorsement, certification, or support; NASK/CERT names/logos must not be used misleadingly.
- Redistribution/automation/commercial/attribution: any purpose including commercial use; no attribution required; no API key/rate limit found; redistribution is not spelled out with the word “redistribution,” but the broad any-purpose permission is much clearer than most custom feeds. Owner should decide whether snapshot bundling is acceptable under that wording.
- Aggregate status: governmental/CSIRT-maintained warning list rather than a third-party feed aggregation.
- Quality: strong expiry model (domains removed after 6 months unless still dangerous and then re-added as new entries), legal/appeals process, and transparency log. Geographic focus is Poland, so overlap with global phishing feeds is partial. Upstream recommends blocking subdomains too.
- Technical fit: very good. 131,835 domains fit the 500k cap and 24 MiB domain-byte budget. Memory cost is meaningful but much lower than HaGeZi medium/full. No Windows numeric concern because entries are domains.
- Retrieval failures/notes: none.
- **Class: A.** This is the strongest new candidate found, subject to owner decision about operational overlap/false-positive appetite and whether broad wording is sufficient for a bundled snapshot.

### 22. IPsum

- Maintainer: stamparm / Miroslav Stampar.
- Project page: `https://github.com/stamparm/ipsum`; data URLs `https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt` and preprocessed `https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt` (also levels 2-8).
- Lists/format: suspicious/malicious IP addresses. Main file is `IP<TAB>number-of-lists`; level files are plain one-IP-per-line thresholded subsets.
- Size/update measured 2026-12-19: main file 150,874 data rows / 2,451,715 bytes, header last update 2026-12-19 03:00:04 +0100. Level counts: level2 44,202; level3 21,163 / 302,248 bytes; level4 10,213 / 146,388 bytes; level5 4,290 / 61,438 bytes; level6 1,456; level7 417; level8 91. GitHub commit observed 2026-12-19 02:05 UTC; README says automatic daily retrieval/push.
- Data licence: The Unlicense, SPDX `Unlicense`, exact upstream file `https://raw.githubusercontent.com/stamparm/ipsum/master/LICENSE` (retrieved 2026-12-19), dedicating the work to the public domain and permitting copying, modification, publication, use, sale, and distribution for any purpose.
- Terms of use: no separate terms page found; upstream README `https://raw.githubusercontent.com/stamparm/ipsum/master/README.md` (retrieved 2026-12-19) describes intended use and confidence thresholds.
- Redistribution/automation/commercial/attribution: Unlicense permits commercial use/redistribution without attribution. No API key/rate limit beyond GitHub raw hosting norms.
- Aggregate status: yes, based on 30+ publicly available suspicious/malicious IP lists. The upstream input list licences are not enumerated or individually established in the repo; aggregation does not erase any upstream terms. This is a bundling caveat even though the repo licence itself is permissive.
- Quality: occurrence count is a useful confidence signal; upstream itself recommends thresholding and describes use for inbound auto-banning. It is not specifically outbound C2 intelligence. Higher levels lower volume/false positives but also coverage.
- Technical fit: **main file is not correctly consumed by the current parser** because the parser treats rows beginning with an IP plus another token as hosts-file rows and parses the second token as the host; the occurrence-count number is not a valid indicator. Plain `levels/N.txt` files parse correctly. Main rows would exceed the 100k numeric cap even if parsing were fixed. Level3/4 exceed the Windows 8,192 cap; level5 (4,290) fits Windows.
- Retrieval failures/notes: none.
- **Class: A** licence-wise, but recommended action is optional user-selected `levels/5.txt` or stricter only; do not bundle until upstream constituent terms are reviewed.

### 23. Ransomwhere

- Maintainer: Jack Cable / Ransomwhere.
- Project page: `https://ransomwhe.re/`; API/data URL `https://api.ransomwhe.re/export`; Zenodo dataset DOI `https://doi.org/10.5281/zenodo.13999026` / API record `https://zenodo.org/api/records/13999026`.
- Lists/format: ransomware payment cryptocurrency addresses, balances, transactions, families; JSON. It is not a network domain/IP/URL blocklist and is not parser-compatible.
- Size/update measured 2026-12-19: API export 11,186 address records / 5,575,290 bytes. Latest `createdAt` observed in export was 2024-10-29. Zenodo v1.1.0 record was created 2024-10-27 and contains `ransomwhere.json` size 5,572,091 bytes. Project page says reports become public 90 days after submission.
- Data licence: Creative Commons Attribution 4.0, SPDX `CC-BY-4.0`. Zenodo API record `https://zenodo.org/api/records/13999026` (retrieved 2026-12-19) reports licence id `cc-by-4.0` for “Ransomwhere: A Crowdsourced Ransomware Payment Dataset”.
- Terms of use: project page `https://ransomwhe.re/` (retrieved 2026-12-19) says all data is publicly available, submissions become public after 90 days, and users are asked to cite the dataset. Repository code licence does not substitute for the data licence.
- Redistribution/automation/commercial/attribution: CC-BY permits commercial use/redistribution with attribution/notice. Public API requires no authentication; no rate limit found. Attribution/citation required.
- Aggregate status: crowdsourced and validated ransomware-payment reports, not an aggregate of network blocklists.
- Quality: useful ransomware research context, but payment addresses are not network indicators and cannot drive firewall/DNS blocking. Data appears stale since late 2024. Overlap with network feeds is essentially nil.
- Technical fit: none for current engine. A new crypto-address/context feature would be needed; out of scope.
- Retrieval failures/notes: none.
- **Class: B** because CC-BY attribution applies; recommended only as possible future research/context, not blocking.

### 24. Tor bulk exit list

- Maintainer: The Tor Project.
- Project/documentation pages: `https://metrics.torproject.org/about.html`, `https://metrics.torproject.org/collector.html`, and `https://check.torproject.org/api/bulk`; data URL `https://check.torproject.org/torbulkexitlist`.
- Lists/format: currently observed Tor exit IP addresses, one per line. Parser-compatible. This is informational context, not a threat list.
- Size/update measured 2026-12-19: 1,348 IPs / 19,177 bytes; HTTP Last-Modified 2026-12-19 14:51:10 UTC. Tor consensus/data cadence is approximately hourly; Tor staff asked programmatic users not to poll more often than necessary because resources are limited.
- Data licence: CC0 no-copyright dedication, SPDX `CC0-1.0`, for Tor Metrics data. `https://metrics.torproject.org/about.html` (retrieved 2026-12-19) states that data on the site is freely available under CC0 and the Tor Project has waived copyright/related rights in the data. The CollecTor exit-list data is hosted under Tor Metrics. The check.torproject.org bulk endpoint is the convenient flat interface to the same exit measurement data.
- Terms of use: `https://check.torproject.org/api/bulk` (retrieved 2026-12-19) describes the bulk exporter and privacy rationale; Tor trademark use is separately regulated at `https://www.torproject.org/about/trademark/` (retrieved 2026-12-19). An official Tor staff mailing-list confirmation that the bulk exit list is covered by CC0 exists at `https://lists.torproject.org/mailman3/hyperkitty/list/network-health@lists.torproject.org/message/SVB7V746VICVYUWGWU46I3SO4SYW6UPS/` (retrieved 2026-12-19), but it was treated only as corroborating operational evidence, not the sole licence basis, because SEC-39 disallows forum-derived licence claims.
- Redistribution/automation/commercial/attribution: CC0 permits commercial use/redistribution without attribution for the Metrics/CollecTor data. Avoid Tor trademarks/logos. Poll no more than hourly; less frequent is preferable.
- Aggregate status: direct Tor network measurement data, not threat-feed aggregation.
- Quality: accurate for identifying Tor exits but **not maliciousness**. Blocking it by default would be a privacy harm and product-policy decision, not a security detection.
- Technical fit: excellent size/parser fit and far below Windows/global numeric caps. Appropriate only as informational context or explicit user-selected policy.
- Retrieval failures/notes: none.
- **Class: A** for the Metrics/CollecTor data licence, with the endpoint-coverage caveat documented above.

## Cross-candidate retrieval failures and network-limit notes

All retrieval attempts occurred on 2026-12-19 from the build workspace. The following could not be retrieved or were only partially reachable:

- abuse.ch URLhaus/ThreatFox legacy exports returned HTTP 410; documented authenticated placeholder URLs returned HTTP 401 because no Auth-Key was available. No attempt was made to create an account or use a secret.
- Cisco's current EULA page linked by PhishTank and the Cisco General Terms PDF both returned HTTP 403. Therefore no current Cisco licence claim is made.
- DigitalSide's primary `osint.digitalside.it` list endpoints timed out repeatedly; GitHub raw mirror files were reachable but stale.
- Bambenek high-confidence C2 master endpoints returned HTTP 401; the public high-confidence DGA CSV was reachable.
- Snort/Talos download URL redirected to click-through terms; raw list content was not retrieved.
- ThreatView `/terms` and `/privacy` returned HTTP 404.
- Emerging Threats `/LICENSE` and `/open/LICENSE` returned HTTP 404.
- OISD did not honor the initially attempted byte-range form (HTTP 416), but full GETs succeeded.
- CIRCL's full corpus was not downloaded; the directory listing itself was used to estimate count/size because downloading hundreds of MiB of event JSON was unnecessary and contrary to network restraint.

## High-level recommendations (not owner decisions)

1. **Best immediate candidate:** CERT-PL Warning List (class A) as an optional user-selected domain feed; possible future bundling only if the owner accepts the broad “any purpose” custom wording and adds appropriate upstream-notice handling.
2. **Best informational candidate:** Tor exit list (class A), but strictly as context/identity information, never as a threat verdict.
3. **Licence re-classification candidates:** Feodo Tracker is now upstream-CC0 but currently stale; Phishunt is now upstream-CC0 but heuristic/suspicion-based. Neither should be re-labelled or moved in code without an owner decision.
4. **Potentially useful class B feeds:** Spamhaus DROP for numeric CIDRs and HaGeZi TIF mini/medium for domains, both strictly user-selected direct downloads and never bundled. CIRCL/Ransomwhere are CC-BY but not technically suitable for the current parser/enforcement model.
5. **Do not use:** FireHOL `level1` in this product despite parser compatibility because it intentionally includes private/reserved/bogon space; ThreatView due absent licence and data-quality concerns; all non-commercial/unclear feeds marked C.
6. **Parser gaps matter:** license-compatible CIRCL, PhishTank, Bambenek, and Ransomwhere data cannot be used merely by adding a URL because they require structured CSV/JSON/MISP decoding and expiry/confidence logic.
7. **Windows cap matters:** many IP reputation lists exceed 8,192 numeric indicators. Candidates that fit Windows today include Tor, Spamhaus DROP, Feodo aggressive (barely), Emerging Threats (but class C), and IPsum level5+.

## Owner open questions required by SEC-43

1. **Are CC-BY attribution feeds acceptable in principle?** Today's automatic-feed licence allowlist does not include CC-BY, although the icon pack already uses CC-BY icons with attribution. This affects CIRCL MISP OSINT and Ransomwhere (both CC-BY-4.0), and potentially PhishTank only if its archived CC-BY-SA-2.5 statement is ever confirmed as current.
2. **Should any currently restricted source be re-classified?** In particular:
   - Feodo Tracker now has an upstream CC0 statement but is currently stale; should it remain restricted, become user-selectable, or remain untouched until freshness is restored?
   - Phishunt now has an explicit upstream CC0 data licence but is heuristic suspicion data with upstream-acknowledged false positives; should it remain restricted, become user-selectable, or be limited to alert/context use?
   - URLhaus/ThreatFox remain non-permissive under the 2026 abuse.ch terms and OpenPhish remains non-commercial/personal; no re-classification is recommended for those.
3. **Are custom permissive terms sufficient for bundling?** CERT-PL (“any purpose, including commercial”) and CINS (“use in any way you see fit”) are broad but non-SPDX custom permissions. The owner must decide whether they support only recommendation/direct download or also a bundled snapshot.
4. **Are attribution/custom copyleft feeds acceptable as visible suggestions?** Spamhaus DROP (custom credit terms), HaGeZi/OISD (GPL), and 1Hosts (MPL) can never be bundled under current policy, but the owner must decide whether user-selected suggestions are acceptable and what attribution UI/notice is required.
5. **What false-positive confidence standard is required before a feed may block rather than alert?** Phishunt, Botvrij, IPsum, and even some high-confidence feeds have materially different confidence/expiry semantics. A licence-compatible feed may still be unsuitable for automatic blocking.
