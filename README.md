# Space Net Monitor

Space Net Monitor is a local-first, cross-platform network visibility and opt-in local enforcement application written in Rust. It uses a native Slint desktop interface — no browser, web UI, Python runtime, or cloud service.

Current release: **1.0.2**.

## Download and installation

Release artifacts are built by the GitHub Actions release workflow and published together with `SHA256SUMS.txt`. Verify the checksum before installing. The CI binaries are unsigned, so Windows SmartScreen and macOS Gatekeeper may show an unsigned-application warning.

### Windows

Download `NetMoninstall.exe` and run it. The NSIS installer installs the GUI and daemon payload under Program Files, creates Start Menu and Desktop shortcuts using the Space Net Monitor icon, and registers an uninstaller. It does **not** install or start the privileged daemon service automatically; open the app and use **Install service** only if you want the optional enforcement daemon. Windows enforcement support is platform-limited and not runtime-validated to the same depth as Linux.

### macOS

Download `spacenetmon-1.0.2-macos-universal.dmg`, open it, and drag `Space Net Monitor.app` onto the included `Applications` link. The DMG contains a universal2 Apple Silicon/Intel app bundle with the application icon, daemon payload, licenses, and notices. It does **not** install or start the daemon automatically; use **Install service** in the app if needed. Because the bundle is unsigned, the first launch may require right-click → Open or approval in System Settings depending on Gatekeeper policy.

### Linux

Download `spacenetmon-1.0.2-linux-universal.zip`, extract it, and run:

```sh
cd spacenetmon-extracted-directory
chmod +x install.sh
./install.sh
```

The installer selects the matching x86_64 or aarch64 binary, copies the GUI to `/usr/local/bin`, copies the daemon binary to `/usr/local/sbin`, installs the desktop entry and 512×512 application icon, and installs the systemd unit definition without enabling it. It may ask for sudo/root privileges. It does **not** start the daemon; use **Install service** in the app if you want optional enforcement. The portable binaries are built on Ubuntu 22.04 and expect glibc 2.35 or newer plus a normal Linux desktop with fontconfig/freetype, XKB, X11 or Wayland system libraries.

### FreeBSD

Download `spacenetmon-1.0.2-freebsd-x86_64.zip`, extract it, and run its `./install.sh`. This is an experimental FreeBSD x86_64 package using the same install-model boundary: the GUI and daemon binary are installed with desktop/icon integration where available, but service installation and firewall/DNS enforcement are not validated or supported there. FreeBSD also lacks the socket-table backend used for per-connection/process rows on Linux, Windows, and macOS, so the initial artifact is primarily an interface/traffic and UI evaluation build rather than a full network-monitor or enforcement release. If a minimal FreeBSD desktop cannot start the GUI, install the runtime libraries with `pkg install fontconfig libxkbcommon libxcb wayland dbus`.

### Building a release

The release workflow runs on a semantic version tag such as `v1.0.2` (`git tag v1.0.2 && git push origin v1.0.2`). It builds the Windows installer, universal macOS DMG, universal Linux zip, experimental FreeBSD zip, checksums, and then creates the GitHub release. Manual `workflow_dispatch` executions build and validate the same artifacts without publishing a release.

## Version 1.0 feature overview

- Live TCP/UDP socket monitoring on Linux, with a cross-platform collector abstraction for macOS and Windows
- Hierarchical connection grouping by application, domain, or country
- Process/executable normalization, helper-parent attribution, application icons, favorites, filtering, and dark/light themes
- Real-time download/upload chart with drag-to-zoom time filtering
- Persistent traffic-rate and connection-lifetime history with retention limits, JSON import/export, CSV reports, and cleanup controls
- Offline GeoIP/ASN enrichment using DB-IP Lite or compatible MMDB databases
- Local threat-indicator matching for domains, URLs, IP addresses, CIDR ranges, and IP:port pairs
- Recommended threat feeds (only permissively licensed sources load automatically; restricted feeds are manual user-added URLs after terms review), bundled offline first-use seeding with upstream refreshes on the configured automatic schedule plus manual URL-list updates, usage statistics, enable/disable controls, alert highlighting, and configurable notification categories and optional alert sounds
- Country-level offline world map, network-interface inventory, multi-interface selection with live per-interface rates, LAN endpoints, and passive neighbor/mDNS device inventory with offline IEEE OUI vendor labels plus confidence-scored kind guesses; optional consent-gated active LAN discovery uses bounded unprivileged probes only inside directly attached private ranges
- Interactive Network graph tab with deterministic worker-thread layout, pan/zoom/fit, draggable pinned nodes, device pictograms, local type-confidence labels, details actions, an optional current-traffic overlay whose width uses measured capture bytes when available and otherwise only connection-count evidence, and a default-off new-device notification plus Events row
- Optional packet capture through the operating-system libpcap/Npcap runtime, with explicit enablement, permission/status reporting, per-process byte attribution, passive DNS, plaintext HTTP metadata, TLS SNI hostname correlation, and protocol anomaly detection
- mDNS local device enrichment, configurable process aliases/interpreter/helper attribution, and system-service endpoint splitting
- Opt-in NetFlow v5/v9 and IPFIX UDP collection with persisted router-flow records and CSV export
- Hourly downsampled long-term traffic statistics retained independently of raw-history retention
- Tokenized filtering, live connection log, interactive chart hover inspection, clickable country-endpoint map details, small-resolution scrolling, tray/quick-activity panel, and native desktop notifications
- Advisory local Scorecard with explainable rule factors, opt-in behavior baselines, user feedback suggestions, an optional tray Review count, and default-off per-item notifications with a 24-hour cooldown
- Optional privileged `spacenetmond` daemon: adblock/personal DNS filtering on loopback, encrypted DNS-over-TLS and DNS-over-HTTPS/2 upstreams, and local firewall/TLS enforcement (see below)

## Version 1.0.2 patch notes

- Fixed macOS desktop-notification initialization so the first notification no longer triggers the system “Where is use_default?” application lookup dialog. When running as an installed `.app` bundle, notifications are associated with `com.spacenetmon.app` and can use the Space Net Monitor icon; non-bundle development or command-line runs use Finder as the notification fallback without searching for an application by name. This specific macOS behavior has not been runtime-verified on a real macOS installation in this environment.
- Improved the Firewall overview protection-service-unavailable message. It now explains what is unavailable, reassures the user that normal network access is not affected, and offers the next action in a larger higher-contrast notice instead of showing a raw `cannot connect to spacenetmond` IPC error.
- Added Settings → About with the application feature list and an embedded copy of the repository-root `CHANGELOG.md`.
- Improved offline catalog matching for bundle identifiers, helper processes, versioned executables, aliases, package names, platform-specific casing, Linux user units, macOS launchd labels, Windows services, and protected system paths. The curated offline catalog expanded across desktop applications, platform system software, antivirus/endpoint-security products, monitoring/logging/vulnerability tools, and network/security-testing tools; the final main database contains 14,464 entries and 64,144 identifiers. Catalog rows remain factual identity metadata and never automatically allow, block, or trust software; generic catalog identity confidence is advisory Scorecard evidence only.
- Added the local catalog coverage report (`spacenetmon --catalog-report`, also exportable from Settings → Data & storage) and display-only, explicitly unverified application metadata fallback for uncatalogued programs. Neither feature uploads local data or changes firewall/rule decisions.
- Added `docs/threat-feed-research.md`, a report-only licence/terms review of 24 candidate threat feeds. It adds no feed, changes no runtime behavior, and is not legal advice; adopting or reclassifying any feed remains an owner decision.
- Corrected high-rate packet-capture loss and replaced fixed polling with event or readiness waits in capture, daemon maintenance/shutdown, TLS listener accept loops, NFQUEUE workers, mDNS/control planes, and LAN-scan control flow where justified. Linux/network-namespace measurements include exact 24,000/24,000 high-rate capture packets with zero kernel drops, daemon idle scheduling reduced from 19.997 to 1.000 events/s, TLS-enabled no-client scheduling reduced from 111.182 to 1.999 events/s, and protection-enabled daemon scheduling reduced from 995.700 to 4.222 events/s.
- Reduced measured GUI memory retention by sharing GeoIP/threat-matcher state, releasing bounded hidden row models, and deferring hidden rendering. Linux/Xvfb software-renderer measurements reduced Scorecard RSS by 50,340 KiB and hidden-window RSS by 57,360 KiB.
- Deferred race-safe blacklist/catalog startup indexing with honest loading state and kept a measured `snm-core` release optimization override. Warm first paint improved from 1,879.1 ms to 584.4 ms in the 393,142-row Linux/Xvfb comparison; repeated one-million-domain parse and lookup benchmarks also improved. Deferred startup work is not eliminated, compile measurements are mixed, and the small binary-size costs are documented in repository evidence.

All performance numbers in these notes are Linux host, Linux network-namespace, schedstat, or Xvfb measurements. They are not Windows or macOS runtime measurements, and no Windows/macOS enforcement runtime validation is implied.

## Version 1.0.1 patch notes

- Fixed Scorecard sort, band, and needs-review controls so their selected state is applied immediately and retained by later scoring refreshes.
- Fixed manual Scorecard refresh on platforms where the windowing backend reports visibility unreliably, notably macOS.
- Release packages now install the offline application/service catalog databases and their license texts on Windows, macOS, Linux, and FreeBSD. In 1.0.0 these files were missing from packaged artifacts, which made application details report most apps as unknown.
- Row/icon rendering now uses a lightweight process-identity path instead of synchronously running platform helper commands such as `launchctl`, `codesign`, PowerShell, package-manager queries, or desktop-file scans for each newly seen process. Full local identity details are collected on a worker thread when the details panel is opened, so detail clicks do not wait for those helper commands.
- Updated application and daemon dependencies to current compatible releases, replaced the deprecated macOS Cocoa/block icon path with lower-level Objective-C runtime calls, and cleaned the first-party/vendored compiler warnings visible in the 1.0.0 macOS build.

## Privacy and accuracy boundary

All monitoring data is stored locally in SQLite under `~/.spacenetmon/` by default. GeoIP and ASN lookups are offline. Threat-feed downloads retrieve only indicator lists; connection data is never uploaded.

Packet capture is optional and disabled by default. When enabled and permitted by the operating system, it can attribute bytes to processes and observe passive DNS/TLS/plaintext HTTP metadata locally. Without capture permission, the application still accurately reports system-wide rates and socket lifetimes but does not invent per-process byte volumes. Active LAN discovery is also off by default, requires first-use consent, refuses public/non-local targets, and keeps scan evidence in the local database with configurable offline-device retention plus export/clear controls. Network-graph positions and device labels/overrides are also local-only. New-device notifications are optional and off by default: when enabled, the first inventory observed while it is on is a baseline, later first sightings write a local Events row, and passive graph plus Linux forwarded-path observations share one notifier-cooldown-deduplicated desktop notification rather than producing duplicate noise. The graph is a logical view of directly attached networks visible to this computer; it cannot infer physical wiring, switches, access-point topology, upstream router topology, or devices on other subnets, and device type labels are evidence-based guesses rather than proof of identity.

## Assistant review

The top-bar **Assistant** button opens a deterministic local review of firewall, adblock, TLS, Scorecard, and network-inventory facts already held by the application. Embedded playbook cards explain why a finding matters, list consequences and manual steps, show the supporting **What we saw** facts with a Low/Medium/High evidence-confidence label, offer at most three click-only suggested next steps with matching consequence lines, and can navigate to existing editors with deterministic prefill. Confidence never changes severity, ordering, dismissal, or card wording. When catalog identity is known and the destination exactly matches that entry's documented expected-domain suffix or a dot-boundary subdomain, the affected new-destination/network-owner/country threat cards are suppressed as an evaluator-only condition; unknown apps and nonmatching destinations still review normally. The Assistant never applies a change by itself; the editor's normal preview, Save, Apply, or safe-apply confirmation remains required. Keep/mute suggestions store only local suppression state after an explicit click.

Findings can be dismissed once, for 30 days, or always for that exact kind-plus-item key. **Mute for this app** instead stores a normalized local application key and hides exact-key findings across destinations; it is deterministic basename-based correlation, not signature-proof identity. Dismissed rows and app mutes can be restored in Settings → Assistant, where a Muted applications list also unmutes individual keys. Thumbs-up/down feedback and kind-only coverage counters are stored only in the local SQLite database; they are never uploaded and do not change enforcement or finding order.

Settings → Assistant also provides **Sensitivity** (Low/Normal/High), which multiplies only the centralized detection thresholds in `thresholds.rs` — Low ×2, High ×0.5 — and per-group finding checkboxes (Rules, Threats, DNS, Network, TLS, Catalog, Protocol, Baseline, Purpose, Hygiene) that filter evaluator emission without changing facts, severity ordering, enforcement, or approved card wording. At Low sensitivity the purely informational cards stay hidden. Default-on **Learn normal behaviour** keeps a separate local baseline for later deterministic findings: per-app first/last-seen and connection counts, at most 200 destinations with counts/last-seen, 14 days of hourly byte totals when already enabled capture evidence provides them, and executable file size/modification time. It is aggregated in the existing maintenance batch, adds no network/daemon polling or executable hashing, retains destinations for 30 days, and can be stopped or erased with **Clear learned data** in Settings → Assistant. Dismissals, app mutes, baselines, feedback, coverage, and first-seen state share the local 10 MiB bound described in `docs/assistant.md`. During the first deterministic-Assistant startup, obsolete generated-text cache rows are deleted and only the exact app-owned `<data dir>/models/flan-t5-small-v1/` directory is removed if present; unrelated files, settings, and unknown setting keys are left alone.

The former optional language-model experiment has been removed completely. There is no helper executable, inference runtime, model download/removal control, generated-text rewrite cache writer, or generated-output label. The deterministic review works without any model, telemetry, chat, cloud assistance service, or Assistant network transfer. Historical FLAN-T5 evaluation evidence is archived in `docs/archive/model-evaluation/` with the owner rejection decision.

## Scorecard advice, tray count, and notifications

The Scorecard is local advice, not a verdict and never an automatic block. It uses offline catalog/GeoIP/threat data, exact capture byte counts when available, and optional learned behavior stored only in the local database. Its regular-beaconing factor uses the bounded recent start-time rows; no Scorecard component performs network lookups.

When the Scorecard tray setting is enabled, completed scoring runs publish `Review: N`, counting both Review and High-attention rows, to the quick activity panel and to the Linux tray menu. The Linux menu also has `Open Scorecard tab`; the legacy XEmbed menu uses the same Scorecard entries as the modern StatusNotifier menu. Windows and macOS native tray menus are deliberately unchanged, so the quick activity panel is their only Scorecard tray count surface.

Scorecard notifications are off by default. When enabled, scoring may run periodically while the main window is hidden. The first completed run establishes the comparison baseline; after that, a row that first appears in, or escalates to, Review/High attention can produce advice-only notification text using the item key with a 24-hour cooldown. The same text is written to Events. Existing notification privacy still hides application/destination names when configured. Notifications do not include the learned factor-detail lines.

The optional Overview card was not added because the current Overview layout is a fixed traffic panel plus three balanced top-list columns; inserting another card would require redesigning that layout. Daemon-dependent stretch factors S13/S14/R04 remain inactive because the current adblock/firewall IPC does not expose honest 24-hour per-item evidence for them: adblock query entries have only bounded recent-memory retention, best-effort Linux client-process attribution, and resolver/application ambiguity; firewall status does not expose the UI's exact per-endpoint verdict evidence to the scoring worker; and explicit-user-rule allow attribution is not available as clean per-item input.

## Build and run

```sh
cargo run -p snm-app --bin spacenetmon
```

Run tests:

```sh
cargo test --workspace
```

Release build:

```sh
cargo build --release
```

The release profile is optimized for small size (`opt-level = "z"`, LTO, symbol stripping).

## Privileged enforcement daemon

The workspace contains the opt-in `spacenetmond` service. It provides versioned local IPC, an admin-only embedded policy database with audit entries, service installation, a loopback DNS filtering resolver, community list management, personal allow/block rules, and idempotent DNS recovery.

Encrypted DNS is available as an opt-in foundation with DNS-over-TLS and DNS-over-HTTPS/2, primary/secondary failover, certificate verification, local-name exceptions, a visible five-minute captive-portal mode, latency/failure status, and test controls. Plaintext fallback is disabled by default and is used only when explicitly enabled, for configured exceptions, or during captive-portal mode. Exceptions and captive-portal traffic prefer the plaintext DNS servers learned from the network before loopback DNS was applied.

The resolver can optionally serve DNS to a LAN, off by default. The operator must choose the exact interface address and client subnets; the daemon binds only that UDP/TCP endpoint, drops queries from other sources, never falls back to a wildcard listener, and disables the service through `--disable-all`. It shares the resolver's adblock/threat/exception/encrypted-DNS/captive-portal pipeline (adblock follows the adblock switch and threat answers follow the firewall switch), but it neither redirects other clients' port-53 traffic nor punches a hole through restrictive inbound firewall policy. Clients using their own encrypted DNS are outside DNS filtering. On Linux, newly observed forwarded-device addresses feed the same default-off New LAN device notification/Events path as Network graph inventory joins, correlated by local MAC/IP evidence so one device does not produce duplicate notification noise; IP/MAC identity is spoofable network-layer identity, not physical-device proof.

Forwarded-device firewall rules can quarantine or narrowly control other LAN clients through the daemon. Linux enforces IPv4/IPv6 MAC/IP identity in the nftables forward chain, follows DHCP/neighbor-address changes through dynamic per-rule address sets, supports source/destination/bidirectional scopes, optional service/interface/group/expiry constraints, hit counters, rollback, and daemon-side expiry. Device identity is still network-layer evidence rather than physical-device proof: shared, randomized, or spoofed MAC addresses and DHCP reuse are displayed as caveats instead of hidden. macOS pf has compile-checked support for IP-based device rules only (pf cannot match routed traffic by MAC); Windows WFP has compile-checked support for IP plus interface scopes only (forward layers do not expose MAC or transport-port conditions and userspace cannot express routed reject semantics). Unsupported forms are rejected explicitly rather than broadened.

On Linux the daemon already enforces firewall rules through an owned nftables table: outbound/inbound allow/block/reject rules with priorities and rule groups, interactive Ask prompts that hold outbound packets in NFQUEUE, per-application outbound TCP/UDP rules via userspace NFQUEUE attribution with executable/script hash pinning, kernel hit counters, rule lifetimes, forwarding zones with kernel per-zone counters and bounded recent forwarded-device top talkers, read-only inventory for external Docker/libvirt/LXD/Podman forwarding/NAT objects and flowtable offload warnings, and opt-in threat-indicator enforcement through aggregated nftables sets. Enabling Ask opens a bounded review of recent outbound destinations: nothing is preselected or allowed automatically, only ticked exact destination/port/protocol entries become narrow permanent allows, and application scope is used only after live process identity is revalidated. Firewall explanations use exact recorded rule/group, mode, input-policy, fallback, protected-essential, or synchronized-list evidence when it exists and explicitly say unknown/unavailable when it does not. Linux TLS inspection provides a local CA, an explicit CONNECT proxy, transparent IPv4/IPv6 TCP redirection, per-domain and per-application (executable/script-pinned) inspect/pass-through/block scope, forwarded-device inspection scoped to configured source addresses/CIDRs, and scoped QUIC/HTTP3 enforcement on UDP/443 that decrypts the public Initial ClientHello to apply the same domain scope per flow (unscoped HTTP/3 passes, unclassifiable Initials drop). The Windows WFP (`windows-wfp`) and macOS pf (`macos-pf`) backends compile and implement subsets of this in code but have not been runtime-validated; the exact supported/unsupported feature boundaries are in `REQUIREMENTS.md`, and neither backend is claimed as runtime-supported here. Forwarded-device TLS inspection is deliberately Linux-only: Windows needs a kernel-mode WFP callout driver for forwarding-path transparent redirection (SpaceNetMon does not install one), while macOS pf cannot enforce `mac=` pins or provide a public bounded original-destination lookup for redirected routed TCP. An opt-in DNS-bypass protection setting is enforced on Linux only while the daemon resolver provably owns system DNS: unmarked local traffic to remote TCP/UDP ports 53/853 is rejected, the daemon's own upstream sockets are exempted via a packet mark, a bounded bundled set of well-known public DoH endpoints is refused on port 443 (plus their bootstrap hostnames in the resolver), and narrow user destination exceptions are supported; `spacenetmond --disable-all` removes it and Windows/macOS store the setting unenforced. Kernel-level redirection of other clients' DNS to the local resolver remains later-phase work.

```sh
cargo build -p snm-daemon
sudo target/debug/spacenetmond install
target/debug/spacenetmond status
sudo target/debug/spacenetmond --disable-all
sudo target/debug/spacenetmond uninstall
```

`spacenetmond --disable-all` is the recovery entry point. It is safe to run repeatedly and is also the cleanup hook used before later firewall/DNS backends remove objects they own.

TLS inspection decrypts traffic between the local proxy and the inspected destination on behalf of the client. It is intended only for systems and networks that you own or administer, and for traffic whose users you are authorized to inspect — enable forwarded-device or transparent scope only for devices you are permitted to manage, and inform affected users where notification or consent is required by law or policy. The feature is off by default at runtime, applies only to explicitly scoped domains/applications, and keeps a visible per-connection state plus a tray indicator whenever it is active.

An optional LAN-facing explicit CONNECT proxy can share that inspected pipeline with other devices, but it is not transparent interception: every client must explicitly configure one of the displayed `interface IP:port` endpoints. The feature is off by default, requires a separate exposure acknowledgement, binds only exact selected private interface addresses (never `0.0.0.0` or `::`), rebinding or going inactive rather than widening when an interface address disappears, and accepts only configured private exact-IP/CIDR client sources before honoring CONNECT; use the narrowest source range that covers the managed clients. On Linux, owned nftables input rules additionally drop non-ACL TCP traffic to those exact endpoints as defense in depth without accepting authorized traffic around the normal firewall policy; Windows/macOS currently rely on the exact bind plus daemon ACL. LAN source identity is network scoping, not spoof-proof device identity, and remote clients never match local application-scoped TLS entries. Clients need the exported local CA in their own trust store only when inspected rather than passed-through/failed TLS is desired. The independent UDP/443 fallback option is also off by default; on Linux it installs owned nftables forward rules only for the configured proxy source ranges so QUIC falls back to TCP when this host is in those clients' forwarding path, while Windows/macOS currently store it unenforced with explicit status. No cloud service or remote management path is involved, and `--disable-all` removes the owned firewall artifacts.

TLS inspection is compiled into the default daemon build, including release builds, through the `tls-inspection` Cargo feature. A smaller daemon can be built with `cargo build -p snm-daemon --no-default-features`; that binary omits the local CA issuer, MITM proxy, and scoped QUIC classifier. It still keeps redirection cleanup for recovery from a feature-enabled build, reports TLS inspection as unavailable over IPC, rejects attempts to enable it, and the desktop UI disables the TLS controls instead of presenting dead buttons. Stored disabled configuration remains readable so re-enabling the feature in a future daemon build does not erase expert settings.

## Data location

- Linux/macOS: `~/.spacenetmon/spacenetmon.db`
- Override: set `SPACENETMON_DATA_DIR`

GeoIP MMDB files are stored beside the database. DB-IP Lite data requires attribution: “IP Geolocation by DB-IP, CC BY 4.0”.

If opt-in Scorecard learning is enabled, its compact local behavior rows are stored in the same SQLite database: application, destination hostname or network, port/protocol, offline country/ASN organisation, counts, times, recent start times, and byte totals only when packet capture measured them. Explicit Looks fine/Suspicious decisions store their item key, label, time, and local feature snapshot; the optional suggestion model stores only numeric weights, the decision count, and the training time. They never leave the computer. Settings → Scorecard → Clear learned data removes the learned rows, feedback decisions, and model state. For full cleanup after uninstalling or stopping the application, removing `spacenetmon.db` (or the whole `~/.spacenetmon/` data directory) deletes those learned rows together with the rest of the local application state.

Network-device inventory rows are stored in the same local SQLite database with bounded addresses/services/evidence. Offline-device retention defaults to 30 days and can be changed to 7, 30, or 90 days or keep-forever in Settings → Network graph; the same panel exports local JSON and clears retained device rows plus in-memory scan evidence. Graph positions remain in local settings. No hostname, MAC, open-port, SSDP, vendor, or device-identity data is uploaded. Removing `spacenetmon.db` or the whole data directory after uninstall/stopping the application deletes those retained device rows together with the rest of local application state.

## Application icons and offline catalog

Application icons are resolved locally only. Linux uses the active freedesktop icon theme on a background worker, including theme inheritance, scalable/size matching, hicolor/pixmaps and Flatpak/Snap/AppImage integration locations; rows initially show a deterministic fallback and update when the index is ready. Windows uses executable/Store-package resources where available, including best-effort process-path recovery for empty paths, and macOS resolves the enclosing `.app` bundle. Icons are loaded at approximately 64 px source size where available and downscaled by the UI for sharp standard and HiDPI rows. The default resolution order is installed platform icon, bundled catalog brand mark, category or process-type glyph, then a deterministic colored letter tile, so rows never use an empty image. Settings → Data & storage provides `Prefer built-in icons` for a uniform offline look and `Show brand logos` (default on); turning brand logos off hides third-party brand marks and uses glyphs only. Both settings persist and refresh rows immediately. Adblock, Firewall and connection rows also show small offline catalog/category glyphs resolved only at display time from local catalog/list data. `spacenetmon --icon-report` prints the real pack size, resolution-stage counts, cache use and fallback entries; Settings → Data & storage shows the same coverage summary. Brand marks are trademarks of their owners and are shown only to identify the software being run. No runtime icon lookup uses the network.

The bundled application/service catalog is an offline schema-5 SQLite database with validated bundled-icon ids, additive sourced explanatory-fact tables, and checksum coverage. Previously valid schema-1, schema-2, exact-shape schema-3, and exact-shape schema-4 catalog files remain readable in compatibility mode; files whose schema version and table shape disagree are rejected rather than silently migrated. The curated catalog is factual identification metadata, not a trust database: it does not verify signatures, does not decide whether software is safe, and never automatically allows, blocks, trusts, or treats a program as safe. Additive expected-domain, install-location, background-class, dual-use, blocking-effect, global domain-purpose, and port metadata facts are explanatory only and are not firewall or Scorecard decision inputs. Advertising, telemetry, and crash-report purpose tags are not block recommendations; update, authentication, CDN, and cloud-API purpose tags are not allow recommendations. Port metadata cleartext/internal flags describe documented baseline service transport and deployment locality only; they do not prove one connection's transport, create exposure verdicts, or identify malware. Generic catalog identity confidence is one input to the local advisory Scorecard, but it is not a verdict and never changes firewall or rule state by itself.

Process catalog lookup remains offline and is ordered from more specific to less specific evidence: user overrides, same-OS protected system executable paths, macOS outer `.app` bundle identifiers, collected operating-system service identifiers, executable names, bounded process aliases (including derivable Flatpak/Snap package names), and finally one version-stripped executable-name lookup. Nested macOS helpers resolve to the outermost `.app` for catalog identity, while icon extraction may still use the closest bundle resource. Version stripping is deliberately narrow (for example a trailing version such as `python3.12` can fall back to a less specific name only within the documented grammar). Protected-path matches are labelled as matching the protected system file path with no signature check; bundle, name, alias, package, and version-suffix matches remain labelled `name only; another program can imitate this name`.

When neither the catalog nor a user override explains an application, Space Net Monitor may read metadata supplied by the application itself: macOS `Info.plist` fields (XML and bounded binary plist parsing), Windows version resources, or Linux desktop-entry metadata. These reads are local file I/O on a bounded worker, never network lookups or helper-process execution. The resulting name/publisher/version/description/copyright/category hint is sanitized, length-capped, labelled “from the app itself”/not verified, and used only as display or report fallback evidence. It never overrides catalog or user data and never drives scorecard, firewall, trust, rule-suggestion, auto-allow, or default decisions. Platform availability is uneven: Linux desktop-entry reading has Linux host test evidence, while Windows resource and macOS plist behavior has fixture/compile evidence but remains platform-runtime-unvalidated until the manual Windows/macOS validation kit is executed.

`spacenetmon --catalog-report` prints a local tab-separated coverage report of applications recorded in the connection-activity database that have no catalog information, sorted by connection count. Its columns are application name, executable file name, platform, macOS bundle id, fallback metadata name/publisher when locally available, connection count, and last-seen time. Executable paths are omitted by default; adding `--include-paths` appends a path column with the user's exact home-directory prefix replaced by `~`. Settings → Data & storage shows the same coverage count and its `Export list…` action writes the no-paths TSV only where the user chooses. The report is generated entirely from the local database, catalog, user catalog, and local fallback metadata; nothing is uploaded or sent anywhere. Historical rows do not retain every live operating-system service identifier, so the report can only apply service evidence that was persisted or is derivable from the stored application/executable identity. See `docs/catalog-contributing.md` for the curated-entry verification and rebuild policy.

## Map and icon assets

- `crates/snm-app/assets/ne_110m_land.geojson` and `crates/snm-app/assets/country_centroids.tsv` are derived from public-domain Natural Earth data.
- `crates/snm-app/assets/tabs/*.svg` and `crates/snm-app/assets/network-graph/*.svg` are original project-generated vector icons and are covered by the repository MIT license.
- `crates/snm-app/assets/app-icon/` contains the original Space Net Monitor application icon as SVG/PNG plus Windows `.ico` and macOS `.icns` variants. `packaging/` contains the Linux desktop entry, macOS bundle metadata, and Windows resource script for installers or bundles.
- `crates/snm-app/assets/icons/icons.pack` is the reproducible permissive offline icon pack built from pinned Simple Icons/Tabler archives; see `crates/snm-app/assets/icons/NOTICES.md` for exact versions, licenses, attribution and the trademark boundary.
- `crates/snm-app/assets/oui/oui.pack` is the reproducible compact IEEE MA-L/MA-M/MA-S/IAB registry lookup pack used only for offline vendor labels; see `crates/snm-app/assets/oui/NOTICES.md` for snapshot hashes and the redistribution-terms review.
