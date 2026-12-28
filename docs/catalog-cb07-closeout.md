# CB07 security and network catalog closeout

This document is the feature/2.0.0 closeout audit for the CB01j endpoint-security,
CB01k monitoring/logging, and CB01l network/security-testing catalog batches.
It preserves the 1.0.2 evidence instead of treating that work as missing, then
closes the remaining cross-batch audit gaps in what was then the current
schema-4 branch.

**Later schema note:** DT11 subsequently raised generated catalogs
additively to schema 5 and added global port metadata. This document remains
frozen CB07/schema-4 closeout evidence; current schema-5 counts and artifact
fingerprints are in `docs/catalog-port-metadata-report.md` and
`docs/catalog-final-report.md`.

**Boundary:** No trust verdicts or enforcement-input expansion. Catalog rows are
factual explanatory identity metadata. They do not prove signatures, safety, or
trustworthiness; they do not automatically allow, block, trust, or change
firewall/rule state. The pre-existing generic catalog identity-confidence input
to the local advisory Scorecard is unchanged and is not a verdict. Schema-3/4
additive expected-domain, install-location, background-class, dual-use,
blocking-effect, and domain-purpose facts remain explanatory only and are not
firewall or Scorecard decision inputs.

## Evidence map

The closeout evidence is deliberately layered:

| Layer | Evidence |
|---|---|
| immutable batch inputs | `.devin/task-inputs/catalog/cb01j/`, `cb01k/`, and `cb01l/` frozen row manifests with fixed SHA-256 checks |
| cumulative catalog consistency | `.devin/check-catalog-final.sh` exact normalized TSV/SQLite multisets, schema/checksum validation, and curated-core duplicate checks |
| batch reconciliation | `.devin/check-cb01j-catalog.sh`, `.devin/check-cb01k-catalog.sh`, and `.devin/check-cb01l-catalog.sh` |
| cross-batch closeout | `.devin/check-cb07-closeout.sh` |
| semantic reproducibility | `.devin/catalog-semantic-hash.py` snapshot/compare workflow |
| historical exhaustive evidence | `docs/catalog-final-report.md` plus the three batch reconciliation reports |
| threat-feed licence audit | `docs/threat-feed-research.md` and the runtime constants in `crates/snm-app/src/main.rs` |

The implementation phase may run only read-only shell/Python audit gates. The
catalog builder, workspace compile/tests, and release build are external
verification work and are not claimed as implementation-agent results here.

## Final corpus and additive counts

The exact final curated source corpus is **751 / 2,290 / 112 / 1,131**
(entries / non-alias identifiers / bounded process aliases / coverage rows).
The generated main SQLite artifact has **14,464 / 64,144** entries/identifiers;
the separate CC BY-SA artifact has 36 entries and 36 identifiers. At this
schema-4 closeout, the additive source and database counts are
**235 / 49 / 300 / 300** (expected-domain rows / install-location rows /
entry-profile rows / global domain-purpose rows).

Schema-4 artifact metadata after the final CB07 external verification rebuild:

| Artifact | Entries | Identifiers | Size | Embedded content SHA-256 | Semantic SHA-256 |
|---|---:|---:|---:|---|---|
| `catalog.sqlite` | 14,464 | 64,144 | 14,143,488 bytes | `85b0303f5ce4bdb0964207fecfc9f153a04abfb4486a69b581e81002b6d79bc0` | `d02d81b551d68ee2f757c75ad8ff520d37d437fc8090b343c2585bf5afb87a5a` |
| `catalog-ccbysa.sqlite` | 36 | 36 | 114,688 bytes | `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304` | `8625fd0b6eb2552c7cb39109acf16bce82cf1a68fa8b789634e7eab8bbbe87e9` |

Both artifacts are schema 4 and carry `catalog_version` `2026-12-22`. The file
bytes and build timestamps are artifact evidence only, not logical catalog
identity; see the reproducibility section below. The pre-rebuild implementation
baseline main artifact was 14,172,160 bytes with embedded checksum
`59ea4ccb0384d92d34fbfb2844c329e0b58666755454b01006b0f70a89101ed5`; the final
rebuild changed its size and embedded checksum while preserving the exact
semantic multiset. The CC BY-SA artifact stayed 114,688 bytes and retained the
same embedded checksum, although its file bytes also changed. The historical
schema-2 artifact hashes in `docs/catalog-final-report.md` remain 1.0.2 evidence
and are not the schema-4 closeout artifact hashes.

The historical schema-2 security-batch byte growth remains exactly 8,192 bytes
for CB01j, 90,112 bytes for CB01k, and 28,672 bytes for CB01l: 126,976 bytes
total, with each batch below its 150 KiB budget. The schema-4 closeout main
artifact is 315,392 bytes larger than the pre-CB01j schema-2 artifact because
that comparison also includes DT08-DT10 schema/additive growth; it must not be
misread as security-batch-only growth. Cumulative current growth is 684,032
bytes from the pre-CB01a batch baseline and 692,224 bytes from the pre-program
baseline, still below the 1 MiB cumulative catalog budget.

## Security/network batch reconciliation

HF102 already carried the complete released 1.0.2 CB01j/CB01k/CB01l catalog
corpus into feature/2.0.0. The feature-branch batch rows therefore correctly
added no duplicate rows. Their frozen manifests and current generated database
rows reconcile exactly:

| Batch | Scope | Entries | Identifiers | Assignment | Coverage |
|---|---|---:|---:|---|---:|
| CB01j | antivirus and endpoint-security vendors | 28 | 212 | 156 on new entries + 56 extending 9 existing entries | 49 (48 positive, 1 protected-path negative) |
| CB01k | defender-side monitoring, logging, and vulnerability tools | 45 | 219 | 219 on new entries + 0 extensions | 62 (61 positive, 1 protected-path negative) |
| CB01l | network and security-testing tools | 46 | 184 | 149 on new entries + 35 extending Wireshark | 71 (70 positive, 1 protected-path negative) |

Batch entry/identifier shapes are unchanged:

- CB01j entries: 12 cross-platform, 10 Windows, 3 macOS, 3 Linux; 27
  `security` and 1 `update`. Identifiers are 146 `exe_name`, 36
  `systemd_unit`, 14 `win_service`, 10 `bundle_id`, and 6 `launchd_label`.
- CB01k entries: 35 cross-platform, 8 Linux, 2 Windows; 19
  `system-management`, 16 `security`, and 10 `logging`. Identifiers are 104
  `exe_name`, 60 `systemd_unit`, 36 `win_service`, 16 `launchd_label`, and 3
  `bundle_id`.
- CB01l entries: 27 cross-platform, 13 Linux, 5 Windows, 1 macOS; all 46 are
  `network-tools`. Identifiers are 172 `exe_name`, 5 `bundle_id`, 2
  `win_service`, 2 protected `exe_path`, 2 `systemd_unit`, and 1
  `launchd_label`.

All new batch product rows are project-authored `SRC-PROJECT`/`CC0` metadata,
use HTTPS homepages, and add no icon references. CB01j and CB01k contain no
`exe_path` convenience identifiers. CB01l contains exactly the two protected
Npcap path rows documented in its reconciliation report. The exhaustive frozen
row membership, exact input hashes, platform/category/type distributions,
coverage-owner linkage, forbidden-verdict lint, and generated SQLite presence
are enforced by the three batch gates rather than restated only as prose.

## Source coverage and retrieval evidence

Curated process identity data is project-authored CC0. Coverage rows and
schema-3/4 additive TSV facts are project-authored regression/explanatory data
rather than externally retrieved snapshots, so they intentionally have no
third-party retrieval-date rows. Generated reference data is built only from
pinned snapshots recorded in `catalog-sources/source-retrieval.tsv`:

| Input/source | Retrieval date | License/notice artifact | Generated source rows |
|---|---:|---|---|
| project curated core entry/identifier/alias TSV snapshots | 2026-12-19 | project CC0 metadata | 751 entries; 2,402 identifiers including aliases |
| IANA service-names/port-numbers CSV | 2026-12-08 | `iana-CC0.txt` | 11,724 entries/identifiers |
| Microsoft Windows Server services markdown | 2026-12-08 | `microsoft-docs-CC-BY-4.0.txt` | 186 entries/identifiers |
| Microsoft Windows IoT services markdown | 2026-12-08 | `microsoft-docs-CC-BY-4.0.txt` | 249 entries/identifiers |
| v2fly domain-list-community zip | 2026-12-08 | `v2fly-domain-list-community-MIT.txt` | 1,554 entries; 49,583 identifiers |
| Wikipedia Windows components HTML | 2026-12-08 | `wikipedia-CC-BY-SA-4.0-attribution.txt` | 36 entries/identifiers in the separate CC BY-SA database |

Main-database source/license distribution is exactly 11,724 IANA CC0/public-domain
entries, 1,554 v2fly MIT entries, 751 project CC0 entries, and 435 Microsoft
Docs CC BY 4.0 entries. Every generated row also carries its exact source
attribution and source URL; the closeout gate freezes those attribution/source
combinations as well as the license files. Wikipedia CC BY-SA data is isolated in
`catalog-ccbysa.sqlite` with exactly 36 CC BY-SA 4.0 entries. The closeout gate
fails if that separation or license payload changes silently.

All 235 expected-domain rows, 49 install-location rows, 300 populated
background-class facts, 219 populated `if_blocked` facts, 8 populated dual-use
facts, and 300 global domain-purpose rows currently use `official-doc` source
evidence. No row uses unrecorded real-install evidence. Expected-domain rows
cover exactly 58 entries; the per-batch composition is
maintained in the DT09/DT10 reports, while the CB07 invariant is the exact row
totals above. Domain-purpose rows cover 298 suffixes. These additive facts
remain CC0 project-curated explanatory metadata.

## Redistribution and packaging license closeout

The redistributable catalog license payload is exactly:

- `crates/snm-app/assets/catalog-licenses/iana-CC0.txt`
- `crates/snm-app/assets/catalog-licenses/microsoft-docs-CC-BY-4.0.txt`
- `crates/snm-app/assets/catalog-licenses/v2fly-domain-list-community-MIT.txt`
- `crates/snm-app/assets/catalog-licenses/wikipedia-CC-BY-SA-4.0-attribution.txt`

The release workflow stages both SQLite artifacts and this license directory
for Windows, macOS, Linux, and FreeBSD packages. The Linux and FreeBSD install
scripts install both catalogs and copy the license payload when present. This
packaging behavior is additive and must not be weakened by future payload
changes. The closeout gate checks the exact license filenames, required legal
or attribution markers, release-workflow payload references, and installer
references.

## Builder reproducibility and checksums

CB07 introduces semantic multiset reproducibility evidence through
`.devin/catalog-semantic-hash.py`. The builder is not byte-for-byte reproducible
in the strong reproducible-build sense: SQLite file layout,
numeric row ids/insertion order, build timestamps, and page packing are
artifact-layout details; embedded checksum values can vary with row-id or
insertion-order layout even though they remain corruption-validation evidence.
Claiming byte equality would therefore be misleading. The honest closeout standard is:

1. snapshot the complete logical catalog row multiset before a rebuild;
2. rebuild with the pinned inputs;
3. compare the complete logical row multiset after the rebuild;
4. report byte equality separately as informational evidence.

The helper keys entries by complete owner-entry content, preserves SQL NULL and
storage-class distinctions in canonical cells, sorts all child rows, normalizes
related-entry references away from numeric row ids, includes schema version and
all catalog rows, and intentionally excludes build date, embedded checksum, file
bytes, and catalog-version artifact metadata. The current closeout semantic
fingerprints are fixed in the table above. Byte equality is welcome
but not required; semantic mismatch is a failure.

The external CB07 verification sequence ran this workflow around
`cargo run -p snm-app --bin catalog-builder` and then reran
`.devin/check-catalog-final.sh`; the passing result is recorded below.
Implementation-phase evidence did not claim that heavyweight external result
before it existed. The read-only closeout gate does assert the current semantic
fingerprints and exact schema/row counts so a silent input or artifact change
cannot pass unnoticed.

## Duplicate and conflict behavior

There are two different kinds of duplicates/conflicts, and they must not be
conflated:

1. **Curated-core ownership collisions** — forbidden. The final project TSV has
   zero unresolved normalized `(id_type, value)` collisions across entries.
   The closeout also found zero cross-entry collisions in the generated
   databases for `exe_name`, protected `exe_path`, `bundle_id`,
   `launchd_label`, `systemd_unit`, and bounded `process_alias` identifiers.
2. **Reference-data overlap** — expected and explicit. IANA ports, v2fly
   domains/suffixes, Microsoft generated service rows, and Wikipedia service
   rows are reference data in which the same network service or domain can
   legitimately have multiple factual descriptions. These rows do not establish
   exclusive product ownership.

Across both generated databases there are 344 distinct normalized Windows
service identifier keys. 183 keys are backed by more than one distinct catalog
entry. Their exact disjoint overlap classes are:

- **150 Microsoft generated self-overlap keys** — the same service appears in
  generated Windows Server and Windows IoT documentation snapshots; many rows
  also repeat inside the generated reference model. They are not curated-core
  ownership collisions.
- **23 Microsoft/Wikipedia overlap keys** — generated Microsoft reference rows
  and CC BY-SA Wikipedia rows describe the same Windows service names without
  any project-curated product row.
- **10 project-curated overlap keys** — `dnscache`, `edgeupdate`,
  `edgeupdatem`, `msdtc`, `msiserver`, `securityhealthservice`, `sgrmbroker`,
  `spooler`, `sppsvc`, and `trustedinstaller` overlap project curated rows with
  generated Microsoft rows, and in some cases Wikipedia rows.

Runtime behavior is deterministic rather than random: the single-result catalog
query orders local/generated operating-system service documentation before
project rows, then other reference sources, with entry id as a tie-breaker.
Consequently a generated Microsoft service description can win the single-row
lookup for those ten overlapping services. That is the existing deterministic
service-context precedence, not an unresolved duplicate or a trust decision.
The detail/enrichment path can call `lookup_service_identifier_all`, which
returns all matches across the main and CC BY-SA databases and can expose the
Wikipedia/project alternatives. No CB07 change altered this precedence or any
matching result.

Non-process reference overlaps are likewise descriptive rather than ownership
conflicts: v2fly domains/suffixes can appear under multiple generated entries,
and IANA port numbers/protocols can map to multiple service descriptions. They
are not candidate process owners and do not participate in the curated-core
collision rule.

## Exact skipped and unsourced items

No required batch application was silently dropped. The exact batch closeout
skips are evidence boundaries:

### CB01j endpoint-security skips

- Cybereason was wholly skipped because current authoritative process evidence
  was inaccessible after the LevelBlue transition.
- F-Secure consumer was wholly skipped because precise current evidence was
  customer-portal/community evidence rather than formal vendor documentation;
  WithSecure business/Linux products are separate catalogued products.
- McAfee consumer was wholly skipped because no current vendor-official
  process/bundle documentation or inspectable installed copy was available;
  Trellix business products are separate catalogued products.
- Avast/AVG `afwServ.exe` was omitted from both sibling products because one
  normalized filename could not distinguish them.
- Cisco `sfc.exe` was omitted because it is also a Windows system utility name.
- Symantec macOS, Kaspersky Network Agent macOS, WatchGuard Linux, Webroot
  macOS, Dr.Web consumer macOS/Linux desktop variants, Avira macOS and current
  primary Windows service processes, Carbon Black macOS details beyond
  `repcli`, Trellix Endpoint Security non-Windows variants, and ESET Management
  Agent Linux executable naming beyond the verified systemd unit remain
  unverified rather than guessed.
- Transient installers, kernel drivers, scripts, browser extensions, mobile
  apps, and update bootstrappers were not catalogued as endpoint identities.
- SentinelOne/Norton extensions and vendor-specific platform/helper names
  remain unverified exactly as documented in
  `docs/catalog-cb01j-reconciliation.md`.

### CB01k monitoring/logging skips

- `fail2ban` was wholly skipped as a Python/interpreter implementation.
- Fluentd was wholly skipped as a Ruby/interpreter implementation.
- `ospd-openvas` was wholly skipped as a Python project; native Greenbone and
  OpenVAS components are represented separately.
- Lynis, rkhunter, and chkrootkit were wholly skipped because their primary
  product entry points are shell/Perl orchestration rather than a singular
  persistent native daemon identity.
- Security Onion has no separate native orchestration identity suitable for
  process catalog attribution.
- Telegraf and Datadog direct process names were omitted as generic or
  agent-family names; verified service/systemd/launchd/bundle identities are
  used instead.
- Grafana Alloy bare `alloy` was omitted as a common collision-prone word;
  service/systemd/launchd and architecture-specific evidence is used instead.
- Several products remain Linux-only or lack verified Windows/macOS service
  rows; configurable service instances can fall outside documented defaults.
  The exhaustive platform matrix remains in
  `docs/catalog-cb01k-reconciliation.md`.

### CB01l network/security-testing skips

- Zenmap was skipped because the inspected Nmap package uses Python/script
  launchers rather than a native product executable.
- `ndiff` was skipped as a Python/batch script.
- speedtest-cli was skipped as a Python implementation.
- sqlmap, nikto, enum4linux, Metasploit/`msfconsole`, and Responder remain
  excluded as script/interpreter tools.
- Mimikatz, LaZagne, Rubeus, Chisel, Ligolo, Cobalt Strike, Sliver, Empire,
  and frp remain excluded by the explicit credential-theft/C2/tunnelling
  boundary and were not added.
- Burp Linux/Windows, ZAP macOS/Linux, Charles Linux, and Angry IP Scanner
  macOS/Linux script/Java launcher platforms were skipped beyond verified
  native launcher or bundle identities.
- Unverified John SSE2/AVX512F names, generic `iperf.exe`, generic
  `nuttcp.exe`, masscan Windows/macOS binary packaging, ZMap macOS packaging,
  hashcat macOS, and versioned OpenSSL Windows filenames were not invented.
- The generated ngrok cloud-entry mismatch remains a structural catalog-source
  limitation; a duplicate or misleading process entry was not created.

The wider pre-CB01j catalog skipped-item list remains in
`docs/catalog-final-report.md`; the three reconciliation reports contain the
per-product source URLs and package evidence. Absence of an identifier means
the evidence was insufficient or misleading, not that the vendor lacks that
platform. The closeout gate also asserts that the documented wholly skipped
interpreter/script and credential-theft/C2/tunnelling tool identities have not
reappeared as exact executable/path/service/process-alias keys.

## Threat-feed research consistency

`docs/threat-feed-research.md` is internally consistent with the current
implementation boundary:

- exactly 24 candidate sections and 24 summary rows;
- class distribution A=7, B=6, C=11 in both the summary and per-candidate
  class lines;
- dense retrieval-date and failure evidence for 2026-12-19;
- explicit “report only / not legal advice / no feed added / no behavior
  changed” language;
- explicit retrieval failures for abuse.ch authentication changes, Cisco 403s,
  DigitalSide timeouts, Bambenek 401s, Snort click-through terms, ThreatView
  404s, Emerging Threats 404s, OISD range behavior, and the intentionally
  incomplete CIRCL corpus download.

Runtime behavior remains unchanged: the automatic licence allowlist is MIT,
Apache-2.0, BSD, ISC, Zlib, CC0, and public domain. The only automatic
Security-tab recommendation is the MIT Phishing.Database active-domain feed
with its bundled snapshot. The restricted-source marker list still contains
Feodo/abuse.ch, OpenPhish, Phishunt, and malware-filter aggregate markers.

That restricted list is intentionally more conservative than some research
classifications. Feodo has an upstream CC0 statement but was stale at the
research date. Phishunt has an upstream CC0 data licence but is heuristic
suspicion data with acknowledged false positives. URLhaus/ThreatFox remain
non-permissive under the 2026 abuse.ch terms, and OpenPhish remains
non-commercial/personal. **Owner open questions remain open**: CC-BY principle,
Feodo/Phishunt reclassification, custom permissive bundling wording, visible
class-B suggestions and attribution, and the false-positive confidence standard
for blocking versus alerting. CB07 does not answer those questions, add feeds,
recommend feeds in code, or expand enforcement inputs.

## Final external verification result

External verification passed at `2026-12-22T08:37:33+01:00` with a cgroup
memory peak of 131 MiB. The exact passing sequence was:

- `cargo fmt --check` and `cargo check --workspace` (0.24 seconds);
- semantic snapshot of both generated artifacts;
- `cargo run -p snm-app --bin catalog-builder`, with licence check ok, schema
  output `before=3 after=4`, 14,464 entries, 64,144 identifiers, 235
  expected-domain rows, 49 install-location rows, 300 entry-profile rows, 300
  domain-purpose rows, and 36 CC BY-SA entries;
- semantic compare PASS: both complete logical row multisets were unchanged,
  with semantic hashes `d02d81b551d68ee2f757c75ad8ff520d37d437fc8090b343c2585bf5afb87a5a`
  and `8625fd0b6eb2552c7cb39109acf16bce82cf1a68fa8b789634e7eab8bbbe87e9`;
- byte-layout report: both SQLite file byte hashes differed after rebuild; the
  main embedded checksum changed, while the CC BY-SA embedded checksum stayed
  the same. This is the documented row-id/insertion-order/layout sensitivity,
  not a content change;
- `.devin/check-catalog-final.sh` PASS with matching embedded content
  checksums, exact TSV/SQLite multisets, zero normalized duplicate core
  identifiers, schema 4, main artifact size 14,143,488 bytes, embedded checksum
  `85b0303f5ce4bdb0964207fecfc9f153a04abfb4486a69b581e81002b6d79bc0`, growth of
  315,392 bytes since pre-CB01j, and cumulative growth of 684,032/692,224 bytes
  from the pre-CB01a/pre-program baselines;
- `.devin/check-cb07-closeout.sh` PASS, including the cumulative catalog gate,
  all three immutable batch gates, exact curated/additive counts, source
  coverage, license/packaging markers, semantic fingerprints, process-key
  collision behavior, exact Windows-service overlap classes, skipped-item
  documentation, and report-only threat-feed consistency.

The generic change-dependent harness correctly skipped full workspace tests,
the release build, and the Windows `snm-fw` cross-check because this row has no
Rust/Cargo source change. Those results are not claimed. Linux compile/builder
and read-only audit evidence only is claimed; there was no Windows/macOS
runtime validation, real platform service inventory, interactive catalog UI
validation, endpoint-product runtime test, GUI smoke, or enforcement behavior
validation.

## Closeout verification contract

A passing CB07 closeout requires, in order and without parallelism:

1. `cargo fmt --check` and workspace compile verification in the external
   harness;
2. a catalog semantic snapshot;
3. `cargo run -p snm-app --bin catalog-builder`;
4. semantic compare against that snapshot;
5. `.devin/check-catalog-final.sh`;
6. `.devin/check-cb07-closeout.sh`, which itself composes the cumulative and
   CB01j/CB01k/CB01l gates and the cross-cutting audit in this document.

Full workspace tests and release build behavior remain governed by the generic
`.devin/verify-task.sh` change-dependent rules. This row changes documentation
and audit automation only, so implementation-phase compile/test execution is
intentionally deferred. No Windows/macOS runtime validation, real platform
service inventory, interactive catalog UI validation, or enforcement behavior
is claimed by this closeout.
