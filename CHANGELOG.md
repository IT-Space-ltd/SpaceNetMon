# Changelog

## 1.0.2 — 2026-12-19

### Added

- Added a Settings → About page with the application feature list and this embedded changelog.
- Expanded the offline application/service catalog with curated, project-written entries and verified identifiers for common browsers, network tools, VPN clients, development tools, virtualization software, productivity applications, chat clients, media applications, games, utilities, updaters, remote-access tools, Linux/macOS/Windows platform software, antivirus/endpoint-security products, defender-side monitoring/logging/vulnerability tools, and network/security-testing tools. The curated batch program added 572 entries and extended existing entries; the final main catalog database contains 14,464 entries and 64,144 identifiers.
- Added a local catalog coverage report, available with `spacenetmon --catalog-report` and exportable from Settings → Data & storage, showing retained local applications that have no offline catalog information. The report is generated locally and is never uploaded.
- Added display-only application metadata fallback for uncatalogued programs. When available, locally stored application metadata can be shown as “from the app itself” and explicitly marked as not verified; it is not used for trust, scoring, firewall, or rule decisions.
- Added `docs/threat-feed-research.md`, a report-only upstream licence/terms review of 24 candidate threat feeds (7 class A, 6 class B, and 11 class C). It adds no feed and changes no parser, runtime state, restricted/permissive-feed list, or blocking behavior; it is not legal advice, and owner decisions remain required before adopting or reclassifying any feed.
- Added catalog final-report/contributor documentation, checksum and size gates, coverage regression rows, collision checks, and durable rules for neutral security/network-tool wording and protected-path or generic-name boundaries.

### Fixed

- Fixed macOS desktop-notification initialization so the first notification no longer triggers the system “Where is use_default?” application lookup dialog. Installed `.app` bundles use the Space Net Monitor bundle identifier; non-bundle development or command-line runs use Finder directly as the notification fallback. This fix has not been runtime-verified on a real macOS installation in this environment.
- Improved offline catalog matching for application bundle identifiers, helper processes, versioned executable names, executable aliases, package aliases, platform-specific name casing, Linux user units, macOS launchd labels, Windows services, and protected system paths, while keeping user overrides ahead of catalog matches.
- Strengthened catalog validation and regression coverage so incorrect identifiers, malformed executable names, text-rule violations, broken lookup names, unprotected paths, and normalized ownership collisions are caught before release.
- Improved the Firewall overview protection-service-unavailable message. It now explains what is unavailable, reassures the user that normal network access is not affected, and offers the next action in a larger higher-contrast notice instead of showing a raw `cannot connect to spacenetmond` IPC error.
- Corrected high-rate packet-capture draining so bursts are processed up to a documented fairness bound instead of being capped by the old small batch/sleep loop. In Linux network-namespace replay the final result was exact at 24,000/24,000 packets and 3,312,000/3,312,000 bytes with zero kernel drops, versus 12,302/24,000 packets and 23,395 kernel drops for the reconstructed prior loop.

### Performance

- Replaced fixed idle polling with event or readiness waits in capture, daemon maintenance/shutdown, TLS explicit/transparent/forwarded/LAN accept loops, NFQUEUE prompt/block-log/threat/QUIC workers, mDNS waiting, disabled capture/flow control planes, and idle LAN-scan control flow where justified.
- Linux/schedstat measurements: capture-loop idle scheduling fell from 49.998 to 4.000 events/s; daemon maintenance/shutdown idle scheduling fell from 19.997 to 1.000 events/s; TLS-enabled no-client scheduling fell from 111.182 to 1.999 events/s; protection-enabled daemon scheduling fell from 995.700 to 4.222 events/s.
- Added wake-up regression evidence and budgets while preserving the existing CPU/RSS gates and documenting legitimate protocol, reconciliation, rendering, retry, and shutdown waits.
- Profiled GUI memory and reduced hidden/lazy state retention through shared GeoIP/threat-matcher state, bounded hidden row-model release, once-per-hide persistent row replacement, Linux `malloc_trim`, and deferred hidden detail/feed/GeoIP rendering. Linux/Xvfb software-renderer measurements reduced Scorecard RSS by 50,340 KiB, hidden-window RSS by 57,360 KiB, and hidden retained-over-startup memory by 53,892 KiB.
- Deferred race-safe blacklist/catalog startup indexing with honest loading state and kept a measured `snm-core` release `opt-level=3` override. Warm first paint improved from 1,879.1 ms to 584.4 ms and fresh first paint from 801.8 ms to 659.5 ms in the 393,142-row Linux/Xvfb comparison. Repeated one-million-domain means improved parse time from 412.086 ms to 203.270 ms, hit throughput from 665,207 to 1,076,768 lookups/s, and miss throughput from 1,238,620 to 2,171,404 lookups/s. Deferred startup work is not eliminated, compile measurements are mixed, and small binary-size costs are documented in the performance evidence.

### Platform and decision-boundary notes

- All performance measurements above are Linux host, Linux network-namespace, schedstat, or Xvfb evidence. They are not Windows or macOS runtime measurements, and no Windows/macOS enforcement runtime validation is implied.
- Catalog evidence is factual identity metadata rather than a trust verdict. Catalog entries never automatically allow, block, or trust a program or change firewall/rule state by themselves; generic catalog identity confidence is advisory Scorecard evidence only, and application-supplied fallback metadata remains display-only.
- FreeBSD support remains experimental, and unsigned CI binaries can trigger operating-system warnings as described in the README.

## 1.0.1 — 2026-12-17

### Fixed

- Fixed Scorecard sort, band, and needs-review controls so their selected state is applied immediately and retained by later scoring refreshes.
- Fixed manual Scorecard refresh on platforms where the windowing backend reports visibility unreliably, notably macOS.
- Release packages now install the offline application/service catalog databases and their license texts on Windows, macOS, Linux, and FreeBSD. In 1.0.0 these files were missing from packaged artifacts, which made application details report most applications as unknown.
- Row and icon rendering now uses a lightweight process-identity path instead of synchronously running platform helper commands such as `launchctl`, `codesign`, PowerShell, package-manager queries, or desktop-file scans for each newly seen process. Full local identity details are collected on a worker thread when the details panel is opened, so detail clicks do not wait for those helper commands.
- Updated application and daemon dependencies to current compatible releases, replaced the deprecated macOS Cocoa/block icon path with lower-level Objective-C runtime calls, and cleaned the first-party and vendored compiler warnings visible in the 1.0.0 macOS build.

## 1.0.0 — 2026-12-17

### Added

- First packaged release of Space Net Monitor, a local-first Rust/Slint network visibility and opt-in enforcement application.
- Live local TCP/UDP connection visibility, filtering, hierarchy, icons, charts, traffic history, CSV/JSON export, and reduced-width desktop UI support.
- Offline GeoIP/ASN enrichment, local threat-indicator matching, permissive offline icon/catalog assets, and privacy-preserving local-only storage.
- Network-interface inventory, LAN/neighbor/mDNS device discovery, offline OUI vendor labels, active LAN scanning only after explicit consent, and an interactive Network graph.
- Optional packet capture using the operating-system libpcap/Npcap runtime, with local process byte attribution and passive DNS/TLS/HTTP metadata correlation.
- Advisory local Scorecard with explainable factors, opt-in local learning, feedback suggestions, tray integration, and default-off notifications.
- Optional privileged daemon for adblock/personal DNS filtering, encrypted DNS upstreams, firewall rules, forwarding controls, and Linux TLS inspection. Daemon installation remains an explicit in-app action.
- Windows x86_64 installer, universal macOS DMG, Linux x86_64/aarch64 installer archive, experimental FreeBSD x86_64 archive, and published SHA-256 checksums.

### Platform notes

- Linux has the most complete runtime enforcement support. Windows and macOS compile and package the application and daemon, but several enforcement backends remain compile-checked or platform-limited.
- FreeBSD support is experimental: service integration, enforcement, and per-connection socket-table monitoring are not validated.
- CI-produced binaries are unsigned, so Windows SmartScreen and macOS Gatekeeper may show unsigned-application warnings.
