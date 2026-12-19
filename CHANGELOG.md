# Changelog

## 1.0.2 — Unreleased

### Added

- Added a Settings → About page with the application feature list and this embedded changelog.
- Expanded the offline application/service catalog with curated, project-written entries and verified identifiers for common browsers, network tools, VPN clients, development tools, virtualization software, productivity applications, chat clients, media applications, games, utilities, updaters, remote-access tools, and platform software.
- Added a local catalog coverage report, available with `spacenetmon --catalog-report` and exportable from Settings → Data & storage, showing retained local applications that have no offline catalog information. The report is generated locally and is never uploaded.
- Added display-only application metadata fallback for uncatalogued programs. When available, locally stored application metadata can be shown as “from the app itself” and explicitly marked as not verified; it is not used for trust, scoring, firewall, or rule decisions.

### Fixed

- Fixed macOS desktop-notification initialization so the first notification no longer triggers the system “Where is use_default?” application lookup dialog. Installed `.app` bundles use the Space Net Monitor bundle identifier; non-bundle development or command-line runs use Finder directly as the notification fallback.
- Improved offline catalog matching for application bundle identifiers, helper processes, versioned executable names, executable aliases, package aliases, and platform-specific name casing, while keeping user overrides ahead of catalog matches.
- Strengthened catalog validation and regression coverage so incorrect identifiers, malformed executable names, text-rule violations, and broken lookup names are caught before release.
- Improved the Firewall overview service-unavailable message. It now explains what is unavailable, reassures the user that normal network access is not affected, and offers the next action in a larger higher-contrast notice instead of showing a raw `cannot connect to spacenetmond` IPC error.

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
