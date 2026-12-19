# Offline catalog final coverage and verification report

This report summarizes the completed curated-catalog program that ended with
CB06. It is a local/offline catalog evidence report, not a claim that cataloged
software is trustworthy. Catalog and application-supplied metadata are
informational only and never drive automatic allow/block/trust decisions.

## Final catalog state

At the end of CB01g-2, before CB06 documentation/test/performance-harness changes:

| Measure | Value |
|---|---:|
| schema version | 2 |
| catalog version | 2026-12-19 |
| main SQLite entries | 14,345 |
| main SQLite identifiers | 63,529 |
| CC BY-SA SQLite entries / identifiers | 36 / 36 |
| combined SQLite entries / identifiers | 14,381 / 63,565 |
| curated core source entries | 632 |
| curated core non-alias identifiers | 1,675 |
| curated bounded process aliases | 112 |
| curated project identifiers including aliases | 1,787 |
| coverage regression rows | 949 |
| `catalog.sqlite` size | 13,828,096 bytes |
| `catalog-ccbysa.sqlite` size | 65,536 bytes |
| main embedded content SHA-256 | `16bfead7a8215ac0e94c748da84bc207cda73ab97c89ef8c75c349c477d35e35` |
| CC BY-SA embedded content SHA-256 | `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304` |

Three legacy mixed-case source entry keys (`com.apple.mDNSResponder`,
`NetworkManager`, and `ModemManager`) are stored lowercase-normalized by the
builder; the final static gate allows only those legacy exceptions and rejects
new mixed-case entry names.

Coverage-row platform distribution is 192 Linux, 332 macOS, 355 Windows, and
70 cross-platform rows. Curated core identifier types are 1,023 `exe_name`,
195 `bundle_id`, 146 protected `exe_path`, 137 `launchd_label`, 86
`systemd_unit`, 54 `domain_suffix`, and 34 `win_service` rows.

The pre-batch artifact after the CB02 matching/source cleanup was 13,459,456
bytes, so cumulative catalog-data growth across CB01a through CB01g-2 is
**368,640 bytes (360 KiB)**. Compared with the 13,451,264-byte artifact before
that cleanup, the whole catalog program delta is **376,832 bytes (368 KiB)**.
Both measurements are well under the 1 MiB budget. Intermediate batches sometimes
shrank because the SQLite file is rewritten and page packing changes; those
negative deltas are not treated as data loss without the independently checked
entry/identifier counts above.

## Entries and coverage added per batch

| Batch | Scope | New entries | Identifier/coverage evidence recorded |
|---|---|---:|---|
| CB01a | sync/backup, mail, password managers, endpoint security | 44 | 134 identifiers; 89 coverage rows |
| CB01b | network tools, VPNs, development tools, virtualization | 74 | 231 identifiers; 167 coverage rows |
| CB01c | productivity/office, Adobe, collaboration, media, games | 50 | 155 identifiers; 113 coverage rows |
| CB01d | platform utilities, remote access, browsers, update helpers | 51 | 148 identifiers; 96 coverage rows |
| CB01e | Linux desktop/network-visible system processes | 99 | 134 identifiers; 99 coverage rows |
| CB01f-1 | macOS networking/iCloud/update/diagnostic daemons | 31 | 132 identifier additions, 130 net after replacing two obsolete rows; 41 coverage rows |
| CB01f-2 | macOS Apple apps, sharing/enterprise, third-party updaters | 50 | 169 net identifiers; 140 coverage rows |
| CB01g-1 | Windows core OS, servicing, network tools | 40 | 110 identifiers plus 43 bounded aliases; 113 coverage rows |
| CB01g-2 | Windows apps, hardware-vendor software, update services | 14 | 47 identifiers; 31 coverage rows |
| **Total** | curated application/system batches | **453** | **889 batch coverage rows; 949 rows including the 60-row CB05 seed harness** |

These counts are batch counts, not claims that every identifier is unique to a
new entry: several batches deliberately augmented existing entries or reused an
existing entry where doing so was more accurate than duplication. Examples are
Edge Update, Outlook, Xbox, Steam, Adobe updater, Google Update, `sshd`, and the
pre-existing Linux Samba `smbd` ownership boundary.

## Collisions and narrow identity decisions

The final curated core source has **zero unresolved normalized
`(id_type, value)` collisions** in builder validation and finalize inspection.
Known deliberate decisions are:

- Apple `parsecd` does not own bare `exe_name parsecd` because the third-party
  Parsec entry already does; Apple receives only protected path/launchd
  evidence.
- Apple SMB uses protected `/usr/sbin/smbd` and `com.apple.smbd` rather than
  bare `smbd`, which remains owned by the pre-existing Linux Samba entry.
- The complete-catalog overlaps for the generated `SRC-MSDOCS`
  `edgeupdate`/`edgeupdatem` service rows are disclosed documentation overlaps,
  not unresolved curated-core ownership collisions.
- Generic vendor-chosen process names such as Rockstar `Launcher.exe` and WPS
  `wps`/`et`/`wpp` remain name-only evidence under the standard confidence
  caveat.

## Skipped applications, platforms, and unverified identities

No required batch application was silently dropped. The remaining skips are
identity-evidence boundaries rather than unreported omissions:

- CB01a: KeePass Linux/macOS Mono-hosted identity; Dashlane Windows/Linux
  standalone desktop processes; LastPass Windows/Linux desktop identities; and
  several non-Windows enterprise endpoint-agent identifiers for Kaspersky,
  Norton, Sophos, SentinelOne, ESET, Bitdefender, and Malwarebytes where
  applicable.
- CB01b: Cursor Linux, Surfshark Linux, ExpressVPN Windows GUI/service
  executables beyond `expressvpnctl.exe`, ProtonVPN Linux graphical/helper
  processes, VMware Fusion GUI bundle id, non-Linux libvirt identities,
  versioned Emacs Windows executables, and QEMU architectures beyond
  x86-64/aarch64. Script/interpreter package-manager rows identify launcher
  filenames only and do not claim complete child/interpreter attribution.
- CB01c: mpv and Kindle macOS identities; Joplin, Logseq, and ONLYOFFICE Linux
  self-updating AppImage identities; Webex Windows helpers beyond
  `CiscoCollabHost.exe`; Kindle remains Windows-only in scope.
- CB01d: Tor Browser Windows is absent because its real process is the shared
  `firefox.exe`; Tor Browser Linux `firefox.real` is catalogued but cannot be
  distinctly represented when the Firefox stem wins precedence. Sunshine macOS,
  generation-ambiguous NVIDIA Web Helper, current Store-packaged HP helper
  names, PowerToys module helpers beyond `PowerToys.exe`, and TigerVNC template
  units were omitted rather than guessed.
- CB01e: GNOME Weather was removed because installed execution is a `gjs`
  script/interpreter rather than a stable application executable in current
  production normalization; KIO protocol slaves are plugins inside verified
  worker hosts rather than standalone process identifiers; `WebKitWebProcess`
  is a renderer helper while `WebKitNetworkProcess` is included; SDDM and pure
  session/UI helpers without a verified network-visible role remain excluded.
- CB01f: Terminal, `ssh-agent`, and Screen Sharing session/menu UI helpers are
  not independently network-visible or would produce misleading process
  identity. `XprotectService` has no verified standalone launchd label, and
  some cloud/photo/store/assistant identifiers are documented as legacy or
  version-dependent rather than universal current-macOS facts.
- CB01g: unverified Copilot Store-app and MyASUS/Armoury Crate interface
  executables were omitted. Shared Dell TechHub/Client Management/remediation
  helpers were not treated as unique SupportAssist identity. WindowsApps-hosted
  inbox applications and vendor executables intentionally do not have strict
  path rules because legitimate install locations vary.

## Matching, binary-plist, and Windows evidence

Process matching now covers protected executable paths, macOS outer-bundle
identifiers, service identifiers, executable names, bounded aliases,
Flatpak/Snap package-derived aliases, and one narrow trailing-version fallback.
Nested helper paths resolve catalog identity to the outermost `.app`; this is
statically and fixture-tested, but no real macOS Chrome/Electron runtime helper
validation has been performed on this Linux host.

Binary plist support is implemented directly in `app_metadata.rs` with a bounded
parser rather than by adding the license-compatible but unnecessary `plist`
crate dependency. Binary plists have existed since macOS 10.4 and are common in
real application/system bundles, so skipping them would not have been honest.
The implementation host has no macOS application inventory, so there is still
**no measured installed-app binary-versus-XML prevalence count**; that count is
explicitly deferred to real macOS validation evidence. XML and binary plist
fixtures are covered by tests, including confinement and hostile-text handling.

The repository actually pins `windows-sys =0.101.0` rather than the older
requirement-text example `0.61.2`. Inspection of both versions established that
`GetFileVersionInfoSizeW`/`GetFileVersionInfoW` are under the
`Win32_Storage_FileSystem` feature. Windows version-resource extraction uses
that existing pinned crate/feature and no new dependency. Evidence is
fixture-level and compile-oriented only; no real Windows version-resource or
service-control runtime validation is claimed.

Windows catalog batch evidence used Microsoft binary/package metadata,
Microsoft Learn/service documentation, winget metadata, official vendor
installer/MSI/service-table evidence, and corroborating public installed-copy
observations. Winbindex version labels are index evidence, not live-system
proof. Protected Windows paths are path-shape evidence only; no signature
validation exists.

## CB06 size/performance budget evidence

CB06 adds focused production-path budget tests rather than weakening the
requirements into unmeasured prose. They are ignored in ordinary parallel test
runs and executed serially by the final quality gate so timing evidence is not
dependent on unrelated test-thread load. CB06 also converts the small fixed SQL
statements used by hot process-lookup cache misses to rusqlite's bounded
per-connection prepared-statement cache; this avoids reparsing identical query
shapes for every uncatalogued process without adding a dependency or changing
lookup ordering/matching semantics.

- `process_lookup_cache_misses_measure_below_one_millisecond` measures unique
  uncatalogued process identities through the production catalog-only body used
  after the UI process LRU misses on Linux: protected-path/platform gate,
  service-identifier, three distinct exact-name candidates, aliases,
  incompatible-alias, and version-fallback lookups. Catalog database pages
  and the fixed prepared statements are pre-warmed because the budget is an
  application-cache miss, not cold-disk startup I/O. Each identity receives
  one untimed identical lookup first; SQLite does not cache negative query
  results, so the timed call still executes the production queries while
  bypassing the application LRU. It prints p50, p95, and maximum timings. The
  regression gate asserts p95 under 1 ms and reports the maximum so finalize
  review cannot hide outliers.
- `linux_metadata_worker_cache_misses_measure_below_twenty_milliseconds_per_app`
  measures distinct Linux metadata-worker cache misses through
  `read_app_metadata_cached` after priming the shared desktop-entry scan,
  because that scan is a process-local one-time input shared with the icon
  pipeline rather than per-app metadata parsing. It prints p50, p95, and
  maximum timings. The regression gate asserts p95 under 20 ms per app where
  Linux measurement is meaningful and reports the maximum for review.
- The pre-existing CB03 warm-read test remains in place as supplementary
  evidence, but the CB06 cache-miss worker-path measurement is the relevant
  final budget test.

The implementation-phase agent was prohibited from executing `snm-app` tests,
so no timing numbers were fabricated before independent verification. The final
external CB06 gate executed both serial measurements on the Linux x86-64 host
recorded in `.devin/CB06-FINAL.md` with these results:

| Measurement | External CB06 result | Budget |
|---|---:|---:|
| process lookup cache miss samples / p50 / p95 / max / over-budget count | 160 / 137.14 µs / 151.47 µs / 169.348 µs / 0 | CAT-47 target < 1 ms; test asserts p95 < 1 ms |
| Linux metadata worker cache miss samples / p50 / p95 / max / over-budget count | 64 / 3.93376 ms / 5.05817 ms / 7.74068 ms / 0 | CAT-47 target < 20 ms/app; test asserts p95 < 20 ms |
| cumulative catalog growth | 368,640 bytes from pre-batch CB02 artifact; 376,832 bytes from pre-program artifact | < 1 MiB |

These are host-specific cache-miss measurements, not cold-start or cross-platform
promises. The process-lookup benchmark explicitly pre-warms catalog pages and
fixed prepared statements because it measures an application-level LRU miss;
the metadata benchmark is Linux-only and pre-warms only the shared desktop-entry
scan. Its probes are real empty executable files with no matching desktop entry;
that is deliberate because Linux per-application cost after the shared scan is
the indexed lookup/cache path, while positive XML/binary-plist and desktop-entry
parsing correctness is covered by fixtures rather than presented as Windows/macOS
runtime performance evidence.

## Verification scope and remaining platform caveats

CB06's independent verification passed at `2026-12-19T06:22:45+01:00` after
repair iterations. The successful `SNM_FINAL_GATE_ROW=CB06` run included
`cargo fmt --check`, `cargo check --workspace`, the complete workspace test run,
the catalog static consistency gate, both serial cache-miss budget tests,
Windows GNU cross-checks for `snm-fw`, `snm-daemon`, and `snm-app`, TLS
feature-on/feature-off daemon checks and focused tests, `cargo build --release`,
`.devin/quality-gate.sh` (static clippy, Memcheck leak, CPU/RSS, and security
gates), the 22-test Linux daemon namespace suite, firewall/DNS-bypass/LAN
namespace tests, the reduced-width Xvfb Scorecard GUI smoke, and the existing
scorecard/adblock benchmarks. Exact command results are in
`.devin/verification/CB06.log` and `.devin/CB06-FINAL.md`; this document is a
summary, not a substitute for those machine-generated artifacts.

The successful workspace aggregate was **757 passed, 0 failed, 8 ignored,
95 filtered out across 23 test targets**. The catalog static consistency gate
passed with exact normalized project TSV/SQLite entry/identifier/alias
multisets, matching schema-2 embedded content checksums, zero normalized core
identifier collisions, 632 curated core entries, 1,675 non-alias identifiers,
112 aliases, and 949 coverage rows. The release GUI was 47,883,640 bytes and
`spacenetmond` 6,550,696 bytes. Quality-gate summaries were static PASS, all
four leak-package runs PASS, security PASS, and CPU PASS at 3.17% average,
-2.07 percentage-point growth, 197,168 KiB peak RSS, and 0.42% RSS growth.
The daemon namespace suite passed 22/22; firewall namespace tests passed 3/3;
the DNS-bypass focused namespace test, LAN discovery namespace test, and Xvfb
Scorecard smoke all passed. The final cgroup peak was reported as exactly
4096 MiB.

The first verification attempts exposed real gate failures rather than being
hidden: Rust 1.99 clippy rejected several pre-existing/newly touched lint
forms in `app_metadata.rs`, `catalog.rs`, and `catalog_report.rs`, and those
lint-only expressions were modernized without changing semantics. A subsequent
CPU run failed at 13.47% average because first-run bundled-feed seeding also
launched an immediate upstream refresh. The repair treats the bundled offline
seed as the current feed timestamp and leaves upstream refreshes to the normal
hourly/daily/weekly scheduler instead of starting a second download burst in
the same startup path. The final CPU result above is the post-repair evidence;
no claim is made that this changes feed semantics beyond deferring that
same-startup refresh to the configured schedule. Finalize subsequently clarified
only the README/help wording for this already-verified behavior; no feed logic
changed after the successful heavyweight gate.

The cumulative catalog evidence remains Linux-host compile/test/static/builder
and SQLite inspection evidence unless a batch explicitly recorded real evidence
donated by platform inventory. The Xvfb smoke is automated Linux GUI evidence
for the Scorecard window only, not interactive catalog UI validation or tray
validation. No real Windows 10/11 `Get-Process`/`Win32_Service` inventory,
real macOS launchd/application runtime inventory, or Windows/macOS
enforcement/runtime validation is implied. Windows evidence is cross-compile,
fixture, package/documentation, and installer/metadata evidence only. Linux is
the only measured metadata-worker platform. Windows and macOS firewall/TLS
enforcement remain compile-checked/source-reviewed only within the boundaries
documented in `REQUIREMENTS.md` and `docs/platform-validation.md`.
