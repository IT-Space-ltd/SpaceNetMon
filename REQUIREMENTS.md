# Space Net Monitor — Requirements & Roadmap

Cross-platform network visibility monitor inspired by Little Snitch and Sniffnet. **Rust-only native desktop application** using Slint. No web UI, browser shell, websocket architecture, Python runtime, or cloud dependency.

Targets: Linux, macOS, Windows. Single-user, tray-resident, privacy-first. Data stays local in SQLite.

## Hard constraints

1. **Rust application logic and native Slint desktop UI.** Interface declarations may use Slint's compiled UI language inside Rust sources; no JavaScript/web runtime.
2. **Never modify system-installed software.** No system package replacement or mandatory administrator installer.
3. **Low resources.** Small release binary, bounded caches, throttled persistence, no polling storms, near-zero avoidable work while minimized.
4. **SQLite persistence.** Settings, DNS cache, favorites, events, service database, blacklists, traffic-rate samples, and connection lifetimes.
5. **Graceful degradation.** Useful unprivileged socket-table monitoring; capture-only features must be clearly identified rather than guessed.
6. **Local-first privacy.** GeoIP/ASN lookup is offline. Threat-intelligence downloads must not contain or transmit local connection data.

## UX reference

Modeled on the useful parts of Little Snitch Network Monitor and Little Snitch for Linux, not on its web architecture:

- Dense hierarchical connection list with real application icons
- Grouping by application/domain/country
- Sorting by activity/name/connection count
- Instant filter-as-you-type
- Traffic diagram with drag-select zoom that filters lists to the selected period
- Data-volume and traffic-history visibility with honest capture limitations
- Tray/quick-activity presentation
- Muted palette, thin lines, restrained native-feeling interface
- Contextual help that explains what each screen represents

## Implemented

### Core monitoring and UX

- Rust + Slint desktop application shell
- Live TCP/UDP socket-table collection through `netstat2`, process information through `sysinfo`
- Refresh interval control, pause, listener visibility toggle, persistent filter/theme/window settings
- Connections, Apps, Favorites, Intelligence, Security, Events, and Settings screens
- Custom generated MIT-licensed tab icons and cohesive custom toolbar controls
- Collapsible hierarchical connection groups
- Group by application/domain/country
- Sort by activity/name/count
- Overview top apps/destinations/services
- Right-click contextual actions and cross-tab jump/filter behavior
- Details inspector overlay usable at reduced window sizes
- Small-resolution support through horizontal/vertical scrolling of the toolbar, tab strip, and tab canvas
- Tokenized filtering such as `app:firefox host:example.com port:443 proto:tcp lan:true`
- Contextual `?` help sidebar for every major screen
- Tray icon and quick activity panel

### Process and name attribution

- Executable normalization for truncated Linux process names
- Python/module/script normalization for interpreter-based services
- macOS `.app` bundle normalization
- Helper process attribution in the form `parent via helper` where available
- Forward-confirmed reverse DNS with positive/negative TTL caching
- Linux desktop-entry/icon lookup, reverse-DNS desktop IDs, bundled application icons, canonicalized process-name variants

### Intelligence and security

- Offline DB-IP Lite country and ASN download/update
- MMDB import for country/ASN databases
- Country and ASN columns
- Country grouping and country-level world map using public-domain Natural Earth data
- Threat-indicator import from file or URL
- Recommended threat feeds
- Domain, URL-host, IP, CIDR, and IP:port matching
- Red row highlighting, desktop alerts, and persistent event entries
- User-controlled notification categories for favorites, malware ports, and threat indicators, plus optional testable alert sound
- Manual and automatic URL-list updates (hourly/daily/weekly), replacing stale feed entries after successful downloads
- Indicator enable/disable controls, usage count, and last-used metadata
- Security statistics and understandable explanations
- Memory-capped live connection log plus persistent lifecycle, intelligence, security, settings, and alert events

### Statistics and persistence

- Smoothed download/upload chart with axes and legends
- Drag-select time-range zoom
- Zoom-aware filtering of applications, destinations, services, and connections by observed socket lifetime
- Minimum zoom span matching sampling resolution
- System-wide download/upload volume totals for the visible period
- Interactive chart hover inspection showing time, download, and upload rates
- Interface inventory and multi-select monitored adapters (all/none/custom union) for bandwidth sampling
- LAN endpoint identification and operating-system neighbor/ARP table inventory
- Five-second throttled persistence of traffic-rate samples and connection lifetimes
- Retention limits: 2 hours, 24 hours, 7 days, or 30 days
- JSON history export/import
- CSV report export for traffic samples, connection lifetimes, and events
- History cleanup and database-size visibility

## Phase 4 — capture mode (next major milestone)

1. ~~**Adapter selection**~~ — implemented for bandwidth sampling; capture should reuse the same setting.
2. **Capture backend** — platform-appropriate packet capture:
   - Linux: evaluate eBPF and/or libpcap
   - macOS: libpcap with explicit permission requirements
   - Windows: Npcap detection and setup guidance
3. Capture unlocks:
   - true per-process byte volumes
   - accurate passive DNS correlation
   - payload metadata/User-Agent extraction where lawful and visible
   - protocol/port mismatch and anomaly detection
   - activity-based rather than socket-lifetime-based historical filtering
4. Capture mode must remain optional; basic monitoring must keep working unprivileged.

## Phase 4 supporting features

- ~~Interface/network inventory, active LAN endpoint identification, per-interface live rates, and neighbor table~~ — implemented
- mDNS/ARP-based local device naming where platform permissions permit
- ~~Optional sound channel for notification categories~~ — implemented with a generated local alert tone and platform audio player fallback
- Configurable parent-chain and executable-normalization patterns

## Phase 5 — reports and flow integration

1. ~~CSV/JSON reports~~ — CSV report and JSON history export implemented, including chart-zoom-limited CSV reports
2. IPFIX/NetFlow collector input from routers and other devices
3. Long-term downsampled statistics beyond raw sample retention

## Little Snitch feature audit outcome

Ideas intentionally adopted as monitor-only features include hierarchical grouping, chart-synced time filtering, searchable connection metadata, live connection logging, chart hover inspection, blocklist usage metadata, automatic blocklist updates, menu-bar activity presentation, and clear permission/capability explanations.

Firewall/rule enforcement, silent mode, temporary allow/deny actions, encrypted DNS resolver control, cloud research assistance, cryptographic firewall identity, and automatic rule-profile switching remain non-goals for the current visibility-only application.

## Explicit non-goals for v1

- No firewall/blocking rule enforcement
- No web UI or remote access interface
- No cloud synchronization or remote telemetry
- No claims of hardening against a determined adversary; this is a visibility/privacy tool
- No fake precision: socket-table mode must not invent per-process byte volumes or exact passive-DNS attribution
