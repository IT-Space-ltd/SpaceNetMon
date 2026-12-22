# Security and network-tool catalog batches (CB01j, CB01k, CB01l) and TI-R

This specification is based on commit `8fe4a5e`. CB02 to CB06 and CB01a to CB01g are complete, so these batches build on the finished catalog program. It includes standard testing tools and leaves out credential-stealing, tunnelling and command-and-control tools.

The prefix `SEC-` is used because repository rows already refer to the older CAT numbers.

## 1. Shared rules for CB01j, CB01k and CB01l

SEC-01 All rules from the existing catalog program still apply: our own CC0 text, source `SRC-PROJECT`, one entry per program, platform `any` where it exists on several systems, unique entry names, unique `(id_type, value)` pairs, Windows `exe_name` ending in `.exe`, `exe_path` only for protected locations, no new icons, and the existing glyph-coverage test.

SEC-02 Extend, don't duplicate. The catalog already has entries for Avast, AVG, Bitdefender, ClamAV, CrowdStrike Falcon, ESET, Kaspersky, Malwarebytes, Microsoft Defender (3 parts), Norton 360, SentinelOne, Sophos, Nmap, Wireshark, tcpdump, mtr, iperf3, Tor and ngrok. For these, add the missing executables as new identifiers on the existing entry. Do not create a second entry for the same product.

SEC-03 Neutral, factual wording. Descriptions say what the program is and who uses it, with no verdicts and no advice. For dual-use tools, say both uses in one sentence. For example: “A network scanner used by administrators and security testers to find hosts and open ports. It is also used by attackers.” For security agents: “An endpoint security agent that reports to a management console chosen by the organisation.”

SEC-04 Forbidden words in these entries (the builder lint already blocks most): “safe”, “secure”, “malware”, “recommended”, “dangerous”, “hacking tool”, “trusted”. The phrase “used by attackers” is allowed only in the dual-use sentence above.

SEC-05 Categories: `security` for antivirus and endpoint agents, `logging` or `system-management` for monitoring agents (existing categories), `network-tools` for scanners and diagnostics. No new categories.

SEC-06 Scripts are not identifiable by name. Many security tools are scripts and appear as `python`, `perl` or `ruby` (for example sqlmap, nikto, enum4linux, Metasploit's msfconsole, Responder). Do not add entries for these. Add a tool only if it ships a native executable, a packaged app, or a Go or Rust binary. Record skipped script tools in the task report.

SEC-07 Generic names. For very short or common names (`nc`, `host`, `john`, `zap`, `agent`), the developer must check for collisions and make sure the entry text still reads correctly when the match is name-only. Report these in the task report.

SEC-08 Excluded by decision (do not add, even if asked by a batch list): credential-stealing tools (Mimikatz, LaZagne, Rubeus), tunnelling and command-and-control tools (Chisel, Ligolo, Cobalt Strike, Sliver, Empire), and reverse-proxy tools used mostly for exposing internal services (frp). If the developer thinks one belongs, list it in the report instead.

SEC-09 No behaviour change: the scorecard, firewall prompts, rules and defaults must not use these entries as inputs. A test already protects catalog-derived info from becoming a decision input; keep it passing.

SEC-10 Identifier verification (no guessing). Every executable name, path, bundle id and service name comes from a real installed copy or the vendor's official documentation. Where a platform's names cannot be verified, leave that platform out and list the product as “skipped” in the report. Vendor documentation pages for agents often list process names. The developer must record the source for each product in the task report.

SEC-11 `exe_path` only for protected locations (macOS system folders, `C:\Windows\System32`). Security agents install under Program Files or `/Library`, so they get no `exe_path`.

SEC-12 Platforms: each product gets identifiers for every platform where it exists and the names are verified (Windows `.exe`, macOS executable name and bundle id, Linux executable and `systemd_unit`).

SEC-13 Coverage tests: add rows to `catalog-sources/coverage-names.tsv`, at least one row per three new entries, covering each platform used. Add one negative row for each batch: for example a file with a vendor's executable name in a user folder resolves with name-only confidence, never with path-match wording.

SEC-14 Rebuild `catalog.sqlite` once at the end of each task. Update `catalog_version`. Growth per batch stays under 150 KB.

SEC-15 Each batch task report lists: sources used, OS versions checked, products skipped and why, identifiers added to existing entries, collisions resolved, and generic-name warnings (SEC-07).

SEC-16 Gates: run cargo fmt, the catalog builder, the coverage test, `cargo check --workspace`, the catalog and identify tests, `check-static.sh`. No full quality gate is needed per row. A close-out row (see section 6) runs it once at the end.

## 2. CB01j: antivirus and endpoint security vendors (about 60 entry changes)

About 40 new entries and about 20 existing entries extended.

SEC-17 Extend these existing entries with missing executables (verify each): Malwarebytes (tray and UI processes), Avast and AVG (extra services), Bitdefender (endpoint and GravityZone services), ESET (management agent), Kaspersky (UI and network agent), Norton (extra services), Sophos (UI and health services), SentinelOne (service host and UI; macOS and Linux daemons), CrowdStrike Falcon (container service; macOS falcond), Microsoft Defender (tray and security health pieces not yet listed).

SEC-18 New entries (names to verify, product level, not one per file):

| Group | Products |
|---|---|
| Enterprise endpoint security | Microsoft Defender for Endpoint (Windows MsSense, SenseIR, SenseNdr or similar; macOS and Linux wdavdaemon, mdatp), Palo Alto Cortex XDR, VMware Carbon Black, Trend Micro (Apex One and consumer), Trellix and McAfee, Broadcom Symantec Endpoint Protection, Cisco Secure Endpoint, Cybereason, Cylance (BlackBerry), Elastic Defend, Jamf Protect |
| Consumer and small-business | F-Secure, Avira, Webroot, G DATA, Panda (WatchGuard), Intego (macOS), McAfee consumer, Comodo, Dr.Web |
| Linux and server | ClamAV extras (clamonacc, clamav-milter), Sophos Linux, Bitdefender GravityZone Linux, ESET Linux (esets_daemon), Kaspersky Endpoint Security for Linux (kesl) |
| Agents tied to a management console | management and update agents of the vendors above where a separate process exists (for example Kaspersky klnagent, Trend tmbmsrv, Symantec ccSvcHst) |

SEC-19 Description pattern for agents: say what it does and that it reports to a console or cloud service that the organisation or the user configured. Do not name the vendor's server addresses. Domain information stays in the domain catalog.

SEC-20 Where a product has many processes, create one entry per product with all its executables as identifiers. Entries for a single helper are only added if that helper is what the user sees in connection lists.

SEC-21 Acceptance: all verified identifiers added, builder and coverage tests pass, report delivered, no duplicate entries.

## 3. CB01k: defender-side monitoring and logging tools (about 50 new entries)

SEC-22 Scope: programs that send logs, metrics or events to a collector, scan or monitor the network, or watch the system for intrusions. They often show up as outbound connections to a collector the owner configured.

SEC-23 Products (names to verify):

| Group | Products |
|---|---|
| Host and endpoint monitoring | Sysmon, Wazuh agent, OSSEC, osquery (osqueryd), Velociraptor, Falco, Tetragon, AIDE, Tripwire (already present, extend if needed), auditd (present) |
| Network detection | Suricata, Snort, Zeek, ntopng, darkstat, vnStat, Security Onion components (only if a distinct executable exists) |
| Log and metrics shippers | Elastic Agent, Filebeat, Winlogbeat, Metricbeat, Packetbeat, Auditbeat, Splunk (splunkd, universal forwarder), Graylog Sidecar, Fluent Bit, Fluentd, syslog-ng, Telegraf, Grafana Alloy or Agent, Datadog Agent, Zabbix agent, Nagios NRPE, Prometheus, node_exporter, Netdata, SNMP daemon, Microsoft Monitoring Agent, Azure Monitor Agent |
| Intrusion prevention and hardening | fail2ban, CrowdSec, Lynis, rkhunter, chkrootkit |
| Vulnerability scanning servers and agents | Nessus (nessusd), Greenbone and OpenVAS (gvmd, ospd-openvas) |

SEC-24 Description pattern: “Sends logs or metrics to a collector you configure.” / “Watches network traffic and raises alerts based on rules.” Say nothing about whether a product is good or necessary.

SEC-25 Datadog, Telegraf and similar agents use very generic names (`agent`, `telegraf`). Apply SEC-07: check collisions, and use the full product path or service name where the product defines one. If only a generic name is available, skip it.

SEC-26 Linux entries get `systemd_unit` identifiers where verified. Check whether user-level units match in the lookup (already a verify item from CB01e); if not, use `exe_name` only.

SEC-27 Acceptance: as SEC-21, plus the report lists which products only had generic names and were skipped.

## 4. CB01l: network and security-testing tools (about 60 new entries)

SEC-28 Scope: tools that open sockets or make connections and have a native executable (SEC-06).

SEC-29 Products (names to verify):

| Group | Products |
|---|---|
| Scanners and discovery | masscan, zmap, rustscan, hping3, arp-scan, nbtscan, fping, Zenmap, Advanced IP Scanner, Angry IP Scanner, Nuclei, Gobuster, ffuf, feroxbuster, Amass |
| Web testing and proxies | Burp Suite, OWASP ZAP, mitmproxy (mitmproxy, mitmdump, mitmweb), Charles, Fiddler, Proxyman |
| Password and wireless testing | John the Ripper, hashcat, aircrack-ng family, Kismet, Bettercap, Ettercap |
| Network utilities | netcat variants (nc, netcat), socat, dig, host, whois, openssl, smbclient, iperf (v2), nuttcp, ngrep, tcpflow, termshark, trippy, gping, nethogs, iftop, bmon, speedtest-cli |
| Windows admin tools | PsExec and PsExec64 (Sysinternals), Wireshark's Npcap component if it has its own process |
| Tunnelling (vendor-supported only) | cloudflared |

SEC-30 The dual-use sentence (SEC-03) is required for every entry in the scanners, web testing, password and wireless groups. Utilities (`dig`, `whois`, `openssl`) are described plainly.

SEC-31 PsExec gets neutral wording: “A Microsoft Sysinternals tool for running programs on other Windows computers over the network. Administrators use it; it is also used by attackers.”

SEC-32 Do not add the Metasploit framework scripts, sqlmap, nikto, enum4linux, Responder or other script tools (SEC-06). If a packaged app is the thing that runs (for example a Burp Suite launcher), verify which process name appears on each platform. Java apps may appear as `java`; if so, skip the platform and report it.

SEC-33 Existing system-tool entries (`curl`, `wget`, `ssh`, `nslookup`, `tcpdump`, `ncat`) are not duplicated.

SEC-34 Acceptance: as SEC-21, plus a report line for each tool that was skipped as a script or as a generic process name.

## 5. TI-R: threat feed research (report only)

Goal. Find additional threat feeds (domains, IP addresses, URLs) that the project can legally use, and report their licences before anything is added. No feed is added, no code changes and no app behaviour changes in this row.

SEC-35 Context in the code (`main.rs`): the only automatic feed is Phishing.Database (MIT, bundled snapshot). The permitted licences for automatic use or bundling are MIT, Apache-2.0, BSD, ISC, Zlib, CC0 and public domain. GPL and similar lists are allowed only as user-selected downloads and are never bundled. Feodo, abuse.ch, OpenPhish, Phishunt and the malware-filter aggregates are restricted to manual user-added URLs because their terms were audited as not permissive enough.

SEC-36 The developer re-checks the restricted sources too. The earlier audit may be out of date, so the current terms of abuse.ch (URLhaus, ThreatFox, Feodo), OpenPhish and Phishunt are recorded with date and link. Any change of classification is a recommendation only; it is the owner's decision.

SEC-37 Candidates to evaluate (the licences are not known; this is a list of sources to check, not a claim):

- IP reputation: FireHOL blocklist-ipsets (each list has its own licence), Blocklist.de, CINS Army list, Emerging Threats compromised IPs, Spamhaus DROP, Talos IP blacklist
- domain and URL lists: DigitalSide Threat-Intel, HaGeZi threat feeds, OISD, 1Hosts, ThreatView, Bambenek feeds
- open-source intelligence collections: the feeds in MISP's default feed catalogue (the catalogue is a way to find sources and their stated licences)
- ransomware-specific sources: any maintained command-and-control or payment-address trackers (for example Ransomwhere)
- informational lists that are not threats but useful as context: Tor exit node list

SEC-38 Per candidate, record:

- name, maintainer, URL of the data and of the project page
- what it lists (domains, IPs, CIDRs, URLs, hashes) and the format
- size, number of entries and update frequency
- the data licence and the terms of use as two separate lines, each with the exact link, the date retrieved and the SPDX identifier if there is one
- redistribution terms (may the project bundle a snapshot?), automated-download terms (rate limits, API keys, registration), commercial-use terms, attribution requirements
- whether the list is an aggregate and, if so, the licences of its upstream sources (aggregation does not change upstream terms)
- quality notes: entry expiry, false-positive policy, overlap with existing feeds

SEC-39 Classification per candidate:

- A permissive, can be recommended or bundled
- B attribution, share-alike or copyleft, user-selected only (never bundled)
- C non-commercial, unclear, or restricted, manual URL only or not used

If the licence cannot be established from the upstream project itself, the candidate is C by default. Do not take a licence claim from a blog, an aggregator or a forum.

SEC-40 Technical fit per candidate: can the existing list parsers read the format (domains, hosts files, IP or CIDR lists)? What are the entry counts and the expected memory impact on the million-domain engine and on the IP threat-indicator sets? Are the per-platform limits for IP sets a concern?

SEC-41 Network limits: the build workspace may not be able to reach some of these sites. If a page cannot be retrieved, write “could not retrieve” with the URL and what was tried. Do not fill the gap from memory.

SEC-42 Deliverable: `docs/threat-feed-research.md` with a summary table (candidate, class, size, update frequency, recommended action) followed by one section per candidate. Maximum 25 candidates.

SEC-43 Owner decisions the report must list as open questions: whether CC-BY (attribution) feeds are acceptable (today's automatic list does not include CC-BY, although the icon pack does use CC-BY icons with attribution), and whether to re-classify any currently restricted source.

SEC-44 Out of scope for this row: adding any feed, changing `RESTRICTED_FEED_MARKERS` or `PERMISSIVE_FEED_LICENSES`, downloading feeds at runtime, and legal advice (the report records terms; the owner decides).

SEC-45 Acceptance: the report exists, every licence claim has a link and date, every candidate has a class, and no source or app code changed.

## 6. Queue rows

| Row | Task |
|---|---|
| CB01j | Curated catalog batch: antivirus and endpoint security vendors (extend existing entries, add enterprise and Linux vendors) |
| CB01k | Curated catalog batch: defender-side monitoring and logging tools |
| CB01l | Curated catalog batch: network and security-testing tools |
| TI-R | Threat feed licence research, report only |
| CB07 | Close-out for CB01j to CB01l: docs and report update (`docs/catalog-final-report.md`, `catalog-contributing.md` rules from SEC-02 to SEC-08), size check, quality gates |

CB06 (docs, size, final gate) is already closed, so CB07 is a small new row at the end. TI-R can run at any time and does not touch the catalog. These rows are inserted before RL102.
