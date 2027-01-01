# Changelog

## 2.0.4 — 2027-01-01

### Fixed

- Fixed owner-reported Settings → Scorecard and Settings → Adblock lists spacing and alignment defects. Scorecard notification toggles size to their full labels in the measured cases instead of ellipsizing; long disclosure and resolver paragraphs wrap with right-side panel margins, line spacing, and sentence-boundary paragraph separation; community-list license and description columns have explicit boundaries and padding; dynamic status lines wrap; and installed subscriptions are visually separated. Owner-approved wording was reflowed only, not reworded.
- Raised genuinely undersized Assistant review explanatory/meta text to the validated 13px caption role while leaving already-correct status text, body text, and dense chips unchanged. Linux Xvfb rendered-pixel comparisons matched the validated reference geometry for the fixed roles.

### Changed

- Refreshed compatible dependencies and minimum security-advisory fixes. Direct exact pins now include mdns-sd 0.23.1, zip 9.10.1, and tokio 1.55.0; compatible transitive maintenance updates include libc, maxminddb, notify-rust, rustix, smallvec, thiserror, and uuid; zbus/zvariant moved to the minimum versions needed for RUSTSEC-2026-0724/0740/0741. Slint remains pinned at the load-bearing 1.19.1 version, and the vendored systemicons/netstat2 forks are unchanged. This is dependency maintenance rather than an intended user-facing behavior change.
- Expanded development-time verification without adding runtime features: the Linux workspace suite passed 1,695 tests with zero failures, the repeatable coverage gate now enforces at least 85% function execution in every required scope, and 22 plain-language Gherkin-style scenarios cover firewall prompt decisions, Scorecard review decisions, Assistant review-card lifecycle, catalog lookup/display naming, settings persistence, adblock/threat decisions, and connection-detail honesty. Generated Slint UI coverage is measured separately and excluded from the product target as documented.

### Platform and validation notes

- The layout evidence is Linux Xvfb representative rendered-pixel geometry plus production-source regression coverage. It is not a full production-window screenshot and not Windows, macOS, or FreeBSD runtime validation.
- The dependency and coverage evidence is Linux compile/test/static supply-chain validation unless explicitly stated otherwise. No Windows, macOS, or FreeBSD runtime validation is claimed.

## 2.0.3 — 2026-12-31

### Added

- Expanded the offline application/service catalog to schema 6 with 15,109 entries and 65,721 identifiers. The catalog v3 series added 600 project-curated Windows/macOS/Linux process entries with 1,067 identifiers, 45 MIT-licensed winget-derived Windows process rows, 158 additional identifiers for pre-existing entries, 255 evidence-backed process aliases, 255 expected-domain facts, 254 Linux install-location hints, and 311 sourced process-profile rows, bringing the additive totals to 490 expected-domain facts, 303 install-location hints, 611 process profiles, 300 domain-purpose rows, 120 port-metadata rows, and 84 officially sourced publisher profiles. These rows are factual offline identity and explanatory metadata only: they are not signatures, trust verdicts, firewall inputs, automatic decisions, or proof that software is safe.
- Completed fixed-rule catalog-source licensing and evidence research before bulk import. Homebrew cask definitions (BSD-2-Clause), winget manifests (MIT), and Wikidata structured data (CC0) are usable sources; Flathub/AppStream metadata and Debian/Ubuntu package file-list indices are not usable for bulk copying, and no share-alike source qualified. The CAT10 Homebrew and Wikidata direct bulk lanes intentionally remain zero-row outcomes because they lack the required factual publisher/runtime-identifier evidence; the CC BY-SA artifact is unchanged.
- Added deterministic process-to-cloud-service catalog relations. The final primary builder output records 137 automatic `uses_domains` rows from exact-name or homepage/suffix evidence while preserving the three existing `hosted_by` rows. The deterministic Assistant uses linked service suffixes only as suppress-only evidence for the two expected-domain catalog cards PB-C01 and PB-C06; a linked destination never creates a finding and does not affect PB-T16/T17/T18 threat-card suppression, Scorecard scoring, firewall behavior, automatic rules, or defaults.
- Added schema-6 publisher-profile storage and validation with exact schema-shape and checksum coverage. Publisher profiles remain read-only explanatory metadata and intentionally have no user-interface, Scorecard, Assistant-card, firewall, or enforcement effect in this release.
- Release automation now publishes the primary offline catalog as `catalog-<version-date>.sqlite` together with `catalog-<version-date>.sqlite.sha256`, includes it in `SHA256SUMS.txt`, and documents the existing Settings → Data & storage → Import offline catalog path. Import validation continues to reject unknown schemas and embedded-checksum corruption before copying anything.

### Changed

- Linux protected-path catalog matching is constrained to documented system/package executable roots such as `/usr/bin`, `/usr/sbin`, `/usr/libexec`, `/usr/lib`, `/usr/games`, `/bin`, `/sbin`, `/lib`, `/lib64`, and `/libexec`; `/usr/local`, `/opt`, user, portable, temporary, snap, Flatpak, relative, and traversal paths are outside that protected-path evidence boundary. This is path-shape/package evidence, not signature or trust proof, although exact matches can exercise the pre-existing protected-path presentation and advisory Scorecard evidence path.
- Expanded the details panel's platform-keyed expected-location process table while preserving all 52 legacy Windows outcomes: Linux now covers 27 evidenced operating-system/service daemon names including NixOS, Guix, snap, and Flatpak roots; macOS covers 15 owner-listed Apple network daemons plus the pre-existing `sshd` rule; FreeBSD has a small base/ports daemon table. This remains a display-only unexpected-location warning input and does not add a Scorecard factor or weight.
- Documented the quarterly offline-catalog refresh cadence: pinned inputs and redistribution terms are reviewed, both catalog artifacts are rebuilt and gated, the UTC catalog version date is confirmed, and release automation can publish the resulting primary catalog for manual import. This is a maintenance procedure, not an automatic network updater.

### Fixed

- Reworked the toolbar Assistant review-count badge as a non-overlapping layout child with character-count width floors and additional text-measurement slack. The owner-reported 2.0.2 truncation could not be reproduced on Linux Xvfb and its exact macOS-specific root cause remains unproven, so this is a robust layout fix rather than a claimed exact root-cause repair; the badge no longer depends on overlapping sibling paint order or conditional container-width arithmetic.
- Aligned Settings, Assistant, and Firewall typography with the owner-validated role sizes without changing wording or adding platform-specific logic. Primary row/body/control/table text is 14px, ordinary secondary/status text is 13px, dense captions/chips are 12px, and tight containers and columns were widened instead of shrinking text. Evidence is Linux Xvfb plus source regression coverage; no macOS runtime validation is claimed.

### Platform and validation notes

- Catalog additions are offline source/document/package-evidence and Linux compile/unit/artifact validation. They are not runtime traffic validation, installation proof, or Windows/macOS/FreeBSD runtime validation.
- The release workflow catalog sidecar is download-integrity evidence when the user verifies it; it is not a signature or trust proof, and the separately licensed CC BY-SA description catalog remains bundled rather than published as the standalone replacement artifact.

## 2.0.2 — 2026-12-30

### Fixed

- Enlarged text further in exactly the three surfaces the owner flagged after 2.0.1 real-macOS testing: Settings, Assistant, and Firewall. Every font size below 13px in those views was raised one step (11px to 12px, 11.5px to 12.5px, 12px to 13px), matching the 13px size of the owner-validated comfortable rows. Other surfaces are unchanged.
- Fixed the toolbar Assistant review-count badge truncation for real: the 2.0.1 widening only made the pill wider without fixing the underlying clipping. The pill deliberately overlaps the Assistant button's right edge, but the container only reserved a flat 12px of extra width, so any pill wider than 17px extended past the container and was clipped regardless of font metrics. The container now sizes itself from the pill's actual right edge, making clipping structurally impossible at any digit count.
- Overview "Top services" rows now resolve real process icons instead of always showing generated letter tiles. The rows previously hardcoded a letter tile for every service, while the details inspector resolved real application icons for the same traffic — the divergence the owner reported on macOS. Each service row now reuses the icon of a representative connection's process (preferring one with a known executable), falling back to the letter tile when no process icon resolves. The fix is platform-uniform.
- macOS nested helper applications now resolve the outermost application bundle's icon. Helper executables such as `Vivaldi.app/.../Helpers/Vivaldi Helper.app/Contents/MacOS/Vivaldi Helper` live inside helper bundles that ship no icon of their own, producing blank generic icons; resolution now walks to the highest `.app` ancestor so helper traffic carries the parent application's real icon.

## 2.0.1 — 2026-12-28

### Fixed

- Raised the font-size floor across the Firewall, Scorecard, Settings, Assistant, Events, and network-graph surfaces after real-macOS runtime feedback showed body and secondary text rendering far below comfortable reading size while the Connections/Apps views were fine. Every in-app text size below 12px was raised toward the 12px floor that the owner-validated correct-sized views already use (tiny network-graph node micro-labels inside fixed pictogram badges were raised moderately instead), and the toolbar review-count badge is wider so multi-digit counts no longer clip. The change is platform-uniform — no macOS-specific logic — and slightly increases the same small texts on Linux and Windows as well.

## 2.0.0 — 2026-12-28

### Added

- Added macOS bundle metadata for the Utilities application category and the unchanged repository LICENSE copyright line, plus release/static version consistency checks covering the macOS `Info.plist`, application crate manifest, and Windows NSIS installer fallback version.
- Added a Settings → Adblock lists protection-service uninstall control for Linux, macOS, and Windows service installations. It uses the existing elevated `spacenetmond uninstall` implementation after explicit confirmation, removes service-owned DNS/firewall/TLS state and the copied daemon binary while surfacing recovery warnings, leaves the application/local database/settings/history in place, and keeps Windows/macOS runtime validation within the manual platform-validation kit.
- Added a deterministic local Assistant review for firewall, adblock, TLS, Scorecard, and network-inventory facts. Embedded owner-approved playbook cards provide fixed explanations, consequences, manual steps, evidence facts, confidence labels, and click-only navigation suggestions; the Assistant never applies a change by itself and has no chat, telemetry, cloud assistance, or network transfer path.
- Added 160 embedded owner-approved cards to the machine-checked coverage inventory: 136 implemented deterministic evaluator kinds and 24 original cards still deferred with exact missing facts. Catalog cards cover documented expected-domain, filename/install-folder, dual-use, remote-access, and security-program evidence; baseline and purpose cards use mature local normal-behaviour evidence or informational destination-purpose mappings. Protocol/Hygiene settings groups remain explicit no-op filters where evaluators are unavailable or deferred.
- Added Assistant sensitivity, finding-group filters, persistent dismissals, application mutes, feedback/coverage storage, restore/reset controls, and a default-on local normal-behaviour baseline with explicit maturity, retention, provenance, and 10 MiB logical-content bounds.
- Added Scorecard context lines for expected destinations, destination purpose, program type, install folder, and program-file change state. The lines are zero-point display evidence only and never alter scoring, suggestions, firewall decisions, automatic rules, or defaults.
- Added 30-day Scorecard history while learning is enabled: at most one local attention-score point per item per UTC day, small detail bars with band colors and a text trend, honest not-enough-history state, pruning, and clear/reset erasure.
- Added Scorecard application roll-ups with highest-band representation, `{n} to review`, seven-day `New` marking, deterministic `Newest` sorting, and a `New this week` filter.
- Added scoped Looks fine marks for an item, application, or destination with explicit expiry, Marks-list removal, item-first precedence, protection for active blocklist/malware-port evidence, and a strict boundary that only item decisions train the local suggestion model.
- Added the Scorecard unusualness breakdown for destination, port, network-owner, and hour-of-day contributions, with largest-remainder percentages and no change to values, weights, bands, preference features, or enforcement.
- Added read-only Scorecard/Assistant cross-links: exact item-subject findings produce a row badge and details action, while stale, invisible, missing-review, and review-off states are handled honestly.
- Added Scorecard CSV export for at most 1000 rows in the current filter, sort, and presentation order, with RFC 4180 quoting, ISO 8601 UTC times, formula-cell protection, fixed columns, local-only output, and no scoring or enforcement effect.
- Added Network graph evidence badges, on-demand hover cards, non-color-only offline/new/findings/threat/open-service marking, dashed blocked or pending-decision lines, traffic thickness semantics, and an in-graph legend.
- Added Network graph filters, search, online/findings/new/type/cluster controls, exact matched-device counts, and a synchronized Graph/List view whose nine columns sort deterministically and render at most 500 rows. Filters dim non-matching nodes without moving them or recomputing layout.
- Added bounded Network device details sections for Traffic (24 h), Services, History, and Findings, including explicit empty states, Show more controls, Assistant-case links, and honest limitations for forwarded-device counters and unavailable transition/address history.
- Added the expandable Internet node: bounded transient live off-LAN application cards and owner/country destination groups reuse existing Scorecard results without starting scoring, cannot be dragged or saved, and collapse restores the prior deterministic layout.
- Added explicit scale boundaries: the visible Scorecard table renders at most 1000 rows, hidden decoded row models are released, and the Network graph layout renders at most 500 nodes before separately bounded transient expansion cards.

### Changed

- Removed the former optional language-model experiment completely. Plain-language Assistant text is deterministic embedded playbook text; there is no helper inference executable, model runtime, model download/package, generated-text rewrite cache writer, tokenizer/candle dependency, or Assistant network path.
- Scorecard learning disclosure now states explicitly that normal-behaviour learning is local-only and that daily Scorecard history is written only while learning is enabled. Learning, history, feedback, marks, suggestions, and Assistant baseline data remain in the local SQLite database and are covered by their documented clear/reset controls.
- Network graph refreshes remain collector-driven and bounded rather than continuously animated. Layout computation is worker-thread work only for changed visible inputs, and hidden tabs do not run graph layout/update timers.
- Idle GUI collection/synchronization now uses exact delta identity caches rather than re-resolving unchanged socket/process rows. Linux socket-owner scans are amortized with conservative revalidation; collector, firewall-status, threat-sync, and DNS-bypass workers back off while hidden, wake immediately on visibility/policy signals, and use thread-local background priority where implemented: Linux per-thread nice +5 and macOS pthread Utility QoS (compile-prepared only, not macOS runtime-validated). Enabled Ask-mode firewall status remains at the existing two-second cadence because prompts can expire in as little as five seconds. Quiescent synchronization retains slow honest fallbacks because SQLite does not provide cross-process change notification. Unchanged rate text and pixel-identical chart bitmaps are no longer republished merely for each collector tick; visible content is unchanged. No daemon IPC shape, scoring, firewall decision, enforcement, or network-access behavior changed. A manual MacBook energy/CPU measurement kit is documented in `docs/macos-energy-measurement.md`; no macOS energy numbers are claimed yet.
- macOS worker QoS wiring now also covers the Scorecard worker with Utility QoS and the two reverse-DNS cache writer threads with Background QoS through a small macOS-only hook. These threads are semantically background-priority work, but the owner skipped the MAC05 before/after measurement; the energy benefit is unmeasured, non-macOS behavior is unchanged, and no runtime benefit is claimed.
- macOS packet capture now uses the explicit libpcap create/configure/activate sequence so each capture handle requests a 2 MiB capture buffer before activation, while Linux and Windows keep their existing `pcap_open_live` shape. The change is compile-probed and unit-covered but not runtime-measured on a real Mac; the owner explicitly skipped the before/after drop comparison, so no drop-rate improvement is claimed.

### Fixed

- Corrected score-history novelty ordering so same-day learning cannot erase first-contact novelty, preserved deterministic layout signatures when filters change only presentation, prevented stale transient Internet-expansion nodes from being rendered as physical inventory, and retained bounded hidden UI memory behavior across Scorecard/Network graph interactions.

### Evidence and platform boundaries

- Final QL08 release-gate measurements are recorded in `.devin/QL08-FINAL.md`: exactly 1000 rendered Scorecard rows used a 102.960 ms scoring worker pass and 5.164 ms warm-reopen Rust table-model rebuild with whole-process memory delta RSS 2200 KiB/anonymous 3972 KiB; exactly 500 Network graph nodes used 5.597 ms layout-worker time, 3.813 ms first populated model update, and one repeated 2.700 ms update with whole-process memory delta RSS 19588 KiB/anonymous 19216 KiB; total SQLite physical growth was 565248 bytes. Those measurements are Linux software-rendered Xvfb whole-process evidence with synthetic isolated scale data; they are not Windows, macOS, FreeBSD, physical-display, or heterogeneous-LAN runtime evidence.
- Linux remains the most completely validated runtime platform. Windows, macOS, and FreeBSD rows in this development branch do not imply new runtime validation unless a later numbered release note explicitly says so.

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
