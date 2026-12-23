# Space Net Monitor — Requirements & Roadmap

Cross-platform network visibility monitor and opt-in local enforcement control center inspired by Little Snitch and Sniffnet. **Rust-only native desktop application** using Slint, plus an optional privileged `spacenetmond` helper daemon for DNS filtering, firewall enforcement, and TLS inspection. No web UI, browser shell, websocket architecture, Python runtime, or cloud dependency.

Targets: Linux, macOS, Windows. Single-user, tray-resident, privacy-first. Data stays local in SQLite and in the daemon's local policy database.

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
- Event-driven UI data wakeups rather than fixed fast polling; a ten-second housekeeping timer remains for coarse schedules/prompt expiry. When all windows are hidden, connection sampling backs off to at most once every ten seconds, full table/chart rendering is deferred until the window reopens, and persistent diffed window row models are released once at the hide transition then rebuilt from bounded logical state on reopen
- Disabled capture and NetFlow/IPFIX collector control planes block on condition-variable change notifications rather than rereading settings on a fixed timer; mDNS browse workers multiplex service events instead of try-receive polling, and active LAN discovery likewise waits for explicit work or the next configured scan deadline. Optional-feature error retry and active-protocol timing waits remain bounded and documented
- Connections, Apps, Favorites, Intelligence, Security, Events, and Settings screens
- Custom generated MIT-licensed tab icons and cohesive custom toolbar controls
- Collapsible hierarchical connection groups
- Group by application/domain/country
- Sort by activity/name/count
- Overview top apps/destinations/services
- Passive local network-device inventory from neighbour-table, gateway, interface, and mDNS evidence, with durable bounded local persistence
- Opt-in active LAN discovery gated by first-use consent, off by default, with per-interface scan switches, Scan now/Stop controls, bounded automatic intervals, unprivileged ICMP echo where the operating system permits it without raw sockets, short TCP connects to a bounded common-port list, and SSDP/UPnP M-SEARCH; targets are limited to directly attached RFC1918/ULA/link-local ranges at one /24-equivalent or less per interface, public/non-local ranges are refused, probe concurrency/rate are capped, and scan evidence remains local
- Offline IEEE OUI/MA-M/MA-S/IAB vendor lookup embedded in the application; locally administered/randomised MACs are labeled `Private address`, multicast or malformed addresses receive no vendor guess, and lookup performs no network access
- Deterministic local device-kind guesses with percentage confidence and an evidence reason, using gateway, mDNS service/model, hostname, meaningful vendor evidence, and opt-in active open-port observations; stored user kind/name overrides remain authoritative over automatic guesses
- Interactive Network graph tab with deterministic worker-thread layout, saved/draggable node positions, pan/zoom/fit, a 500-node cap, offline non-color-only marking, device pictograms from the permissive offline icon pack plus project originals, details actions, and an optional logical current-traffic overlay. Lines represent local visibility relationships rather than physical wiring
- Default-off new-device-joined notification and local Events rows. When enabled, the first inventory observed while it is on is a baseline; passive graph inventory and Linux forwarded-path observations share one bounded runtime correlation tracker plus notifier per-key cooldown so one device does not produce duplicate noisy notifications, and text states that IP/MAC identity is spoofable network-layer evidence rather than physical-device proof
- Right-click contextual actions and cross-tab jump/filter behavior
- Details inspector overlay usable at reduced window sizes
- Small-resolution support through horizontal/vertical scrolling of the toolbar, tab strip, and tab canvas
- Tokenized filtering such as `app:firefox host:example.com port:443 proto:tcp lan:true`
- Contextual `?` help sidebar for every major screen
- Stable row ordering during live refreshes so selection/context actions do not move under the pointer
- Selectable/copyable detail, event, status, and diagnostic text
- Tray icon and fixed-size quick activity panel

### Process and name attribution

- Executable normalization for truncated Linux process names
- Python/module/script normalization for interpreter-based services
- macOS `.app` bundle normalization
- Helper process attribution in the form `parent via helper` where available
- Process identity is split into a lightweight render/catalog path and a fully enriched detail path. Rows, icons, catalog matching, periodic refresh, and detail first paint do not synchronously invoke platform helper commands such as `launchctl`, `codesign`, PowerShell, `sc.exe`, package-manager queries, signature helpers, or desktop-file scans; full enrichment is collected on a bounded worker-thread path and merged back through distinct fast/enriched cache keys
- Forward-confirmed reverse DNS with positive/negative TTL caching
- Linux freedesktop icon-theme lookup on a background worker (inheritance, size/scalable matching, hicolor/pixmaps, Flatpak/Snap/AppImage integration), reverse-DNS desktop IDs, bundled application resources, Windows executable/Store-package and process-path fallback, macOS `.app` bundle icons, and deterministic non-empty letter/globe/system fallbacks
- Catalog-linked offline brand icons in the schema-5 local catalog, with the resolution order installed platform icon → bundled brand mark → category/process glyph → letter tile; persisted Settings controls can prefer built-in icons or hide third-party brand logos, and brand use is limited to identifying the software being run
- Windows, macOS, Linux, and FreeBSD packages install the offline application/service catalog databases and catalog license texts; runtime lookup includes executable-relative `assets`, macOS `Contents/Resources/catalog`, and Unix `../share/spacenetmon/catalog` locations before the development source-tree fallback and never uses a network lookup
- Local-only catalog coverage reporting through `spacenetmon --catalog-report` and Settings → Data & storage export; the TSV lists observed applications without catalog information, omits executable paths by default, can include them with the home directory redacted to `~`, and is never uploaded. For uncatalogued applications only, sanitized application-supplied metadata may fill the report metadata columns and details/prompt fallback text; it is explicitly unverified and never affects trust, scorecard, firewall, rule, auto-allow, or default decisions
- Metadata-derived information is informational only and never drives a decision: application-supplied fallback metadata and schema-3/4/5 additive catalog facts are not identity proofs, safety verdicts, scorecard inputs, firewall/rule inputs, automatic allows, or default actions; domain-purpose tags describe documented infrastructure only and are neither block nor allow recommendations; port metadata cleartext/internal flags describe baseline service transport and deployment locality only and are not connection proof, exposure verdicts, malware detection, or rule recommendations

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
- Local-only LAN device privacy controls: offline-device retention defaults to 30 days with 7/30/90-day or keep-forever settings, plus JSON export and clear controls
- Five-second throttled persistence of traffic-rate samples and connection lifetimes
- Retention limits: 2 hours, 24 hours, 7 days, or 30 days
- JSON history export/import
- CSV report export for traffic samples, connection lifetimes, and events
- History cleanup and database-size visibility

### Advisory scorecard and local learning

- Explainable Scorecard tab (tab id 10) with deterministic local rule scoring, shaped Low/Review/High-attention bands, stable row ordering, details integration, explicit Looks fine/Suspicious feedback, undo, Favorites integration, and a deterministic local preference suggestion that never changes the score or band
- Scoped Looks fine marks for this item, this app, or this destination with 30-day, 1-year, or never expiry; item feedback uses the existing item table and trains the preference model, app/destination marks use the additive `scorecard_marks` table, resolve in item → app → destination order, never train the model, are pruned after expiry, are erased by clear/reset, and are not applied when active blocklist or malware-port evidence is present. A Marks list shows active scoped marks and supports removal
- Opt-in local learning store for application/destination/port/country/ASN counts, times, bounded recent start times, and exact capture byte totals only when measured; learning is off by default, retention/cap/decay controls are implemented, and clear/reset controls are exposed in Settings
- Baseline novelty, unusualness, feedback factors, and regular-beaconing detection (S09) use only local data; missing inputs are reported as not checked rather than treated as safe. Unusualness details include a display-only weighted percentage breakdown by destination, port, network owner, and hour of day, largest-remainder rounded to 100 with components at or below 10% omitted from the summary line; the value, bonus, weights, bands, preference features, and firewall decisions are unchanged
- Scorecard details can show up to five zero-point context lines for expected destinations, destination purpose, program type, install folder, and program-file change state; unknown facts are omitted, the section is hidden when empty, and the display explicitly states that the lines do not change the score
- While learning is on, completed scoring runs store at most one daily attention score per item locally; details show up to 30 small score bars with band color plus a text trend line, fewer than three points show `Not enough history yet.`, rows older than 30 days are pruned, and Clear learned data or Reset suggestions erases the history without making it a scoring, firewall, automatic-rule, or default-decision input
- The Applications presentation rolls scored destinations up per application without changing scoring or enforcement: the row uses the highest band, displays the Review plus High-attention destination count as `{n} to review`, marks the application `New` when any destination first appeared within the inclusive seven-day window, and provides deterministic first-seen `Newest` sorting plus a `New this week` filter
- Optional `Review: N` publication (Review plus High-attention rows) after completed scoring runs to the TrayPanel and Linux modern/legacy tray menus, plus a Linux `Open Scorecard tab` command; Windows/macOS native tray menus remain unchanged and use the panel as the only tray count surface
- Default-off scorecard notifications for rows first appearing in or escalating to Review/High attention, using the item key with a 24-hour cooldown and writing the same advice-only text to Events; notification privacy still hides names when configured, and learned factor-detail lines are not written to Events
- When notifications are off, no scorecard scoring runs merely because the window is hidden; enabling notifications permits periodic hidden scoring so escalations can be detected
- S13/S14/R04 remain inactive because current daemon IPC does not expose honest 24-hour per-item evidence: adblock DNS entries are bounded recent memory with best-effort Linux-only client attribution and resolver/application ambiguity, the worker has no exact per-endpoint protection-verdict input, and explicit-user-rule allow attribution is unavailable; the optional Overview card was omitted because it does not fit the current fixed Overview layout without redesign

### Deterministic Assistant review

- Top-bar Assistant button and Review panel with deterministic local findings from already-held firewall, adblock, TLS, Scorecard, and network-inventory facts; reviews run on start/manual/state-change triggers at most once per minute, use no daemon polling or network access, merge related findings by subject, render embedded playbook explanations/consequences/steps verbatim, and display supporting evidence facts plus a Low/Medium/High confidence label without letting confidence alter severity, ordering, dismissal, or approved wording. Catalog expected-domain suffixes are copied only after scoring as Assistant evaluator metadata: an exact or dot-boundary subdomain match suppresses PB-T08/T16/T17/T18 for that known application, while unknown/listless apps and nonmatching destinations still evaluate; this never changes Scorecard factors, scores, enforcement, catalog data, or approved card text. The dual-use catalog card requires positive-only TCP outbound-initiation evidence (SYN_SENT observed during the row's continuous active lifetime) plus an off-computer endpoint; accepted inbound rows never count, already-established or SYN-missed rows conservatively do not fire, the bounded 4,096-row positive-evidence cache fails closed when full, and the remote-access card requires only an active off-computer connection without direction proof
- Scorecard cross-links use only the latest completed in-memory Assistant review: exact item-subject findings produce a `{n} findings` row badge with highest-severity text and an `Open in Assistant` details action targeting the merged case. Empty, missing-review, and review-off states hide the links; cases outside the existing 50-case presentation cap are reported honestly rather than fabricated. The links are read-only and have no scoring, enforcement, daemon, polling, timer, or network effect
- Suggested next step lists at most three deterministic click-only options from declared adjust actions plus keep/mute, each with its matching allowed/blocked consequence. Adjust buttons navigate to existing editors with playbook/fact-derived prefill only. The Assistant never saves or applies a change itself; immediate-apply or missing specialized editors are navigation-only and labelled honestly. When protected-path or offline-catalog category evidence is available and correlatable, operating-system/security apps never have restrictive choices first, and prior Scorecard decisions are disclosed and reflected in ordering
- Dismiss controls support this once, 30 days, and always for the exact stable kind-plus-item key. Once is consumed after a completed review no longer observes that occurrence. Mute for this app stores separate local normalized app-key state and deterministically suppresses exact-key app findings across destinations/later related findings; it is basename-based correlation rather than signature-proof identity and does not mutate firewall, catalog, Scorecard, or general settings. Persistent scopes and app mutes can be restored from Settings → Assistant, and the Muted applications list there unmutes individual keys. Thumbs-up/down feedback and kind-only coverage observations are local-only and never alter ordering or enforcement
- Settings category 7 Assistant provides Review on/off, Sensitivity Low/Normal/High multiplying only the centralized thresholds.rs detection thresholds (Low ×2, High ×0.5, inverse-direction thresholds scaling oppositely, evidence windows written into card wording/sample-size minimums/parser shapes fixed), finding-group checkboxes filtering evaluator emission only (an unchecked group stores no first-seen state or coverage), Low sensitivity hiding the approved informational cards, a Muted applications list with individual Unmute, default-on Learn normal behaviour, local-data status, restore, retention, confirmed clear-learned-data, and confirmed assistant-only reset. The baseline records local per-app first/last-seen and connection counts, at most 200 destinations with counts/last-seen, 14 days of hourly byte totals when capture evidence already exists, and executable file size/modified time; it is aggregated only in the existing maintenance batch, with no new polling or hashing. Baseline destinations age out after 30 days, baseline findings require at least 7 days plus 200 connections, feedback retention is 365 days, first-start cleanup removes obsolete generated-text cache rows plus only the exact app-owned model package directory, and assistant content including baselines and app mutes has a 10 MiB logical-content bound with residual legacy cache → oldest baseline → oldest feedback → derived coverage/first-seen state → least-persistent dismissals → oldest app-mute eviction order
- The Assistant has no telemetry, chat, cloud assistance, language-model runtime, helper process, model download, generated-text rewrite path, or Assistant network transfer. Plain-words text is deterministic embedded playbook card text. The FLAN-T5 evaluation was rejected by the owner for meaning/value and resource-cost reasons; evidence is archived in `docs/archive/model-evaluation/`, and details/limits are documented in `docs/assistant.md`
- Coverage closeout is machine-generated in `docs/assistant-coverage-report.md`: exactly 160 embedded owner-approved cards, 136 implemented deterministic evaluator kinds, and the 24 original cards still deferred with exact missing facts. `docs/assistant-fact-report.md` remains the original 44-card fact inventory and explanation; the Catalog group contains the five implemented owner-approved DT15 cards, the Baseline group contains PB-B03/PB-B04, and the Purpose group contains PB-U01/PB-U02/PB-U03; Protocol/Hygiene groups are not counted as implemented or deferred playbook coverage because their deterministic evaluators or required fact plumbing are not implemented in this build, or their rows are explicitly deferred
- Linux Xvfb Assistant budget evidence is committed in `docs/assistant-budgets.md`: populated panel-open pixel timings, whole-process memory/CPU caveats, baseline logical and physical store size, paused open/closed scheduler/CPU comparison, local coverage shape, retention/eviction contract, and continuous-work architecture. Target-aware dependency/license inventory is generated in `docs/assistant-dependencies.md`. These are Linux/static dependency measurements only and do not claim Windows/macOS/FreeBSD runtime validation

### Capture and flow integration now implemented

- Optional packet-capture backend using dynamically loaded operating-system libpcap/Npcap
- Clear capture-library, device, and permission status in Settings; unprivileged socket monitoring remains functional
- Captured download/upload byte attribution in application rows and application/connection details
- Capture-minute activity used to refine chart time-range filtering when attribution is available
- Passive DNS answer parsing with TTL-aware correlation taking precedence over reverse DNS
- Plaintext HTTP Host/User-Agent metadata extraction when visible in captured packets
- TLS ClientHello SNI extraction for exact per-connection hostname correlation
- Bounded TCP stream reconstruction so fragmented or reordered segments still yield TLS SNI, HTTP request headers, and length-framed DNS-over-TCP answers
- Capture anomaly detection for plaintext HTTP on TLS-associated ports, TLS on HTTP-associated ports, and DNS wire format on non-standard ports
- Configurable process aliases, custom interpreter normalization, and custom helper-process attribution rules
- Opt-in UDP NetFlow v5/v9 and IPFIX collector with template decoding, local flow-record persistence, status, recent-flow visibility, and CSV export
- Hourly downsampled long-term traffic statistics retained independently for about 400 days and included in CSV reports

## Phase 4 — capture mode implementation notes

- Capture uses the same interface selection as bandwidth sampling.
- Linux uses available libpcap shared objects; macOS uses the system libpcap; Windows uses Npcap's `wpcap.dll` when installed.
- Capture remains optional and permission-dependent. Basic monitoring continues unprivileged.
- Capture privilege is per-launch operating-system elevation: the same binary is respawned as a packet-only helper through pkexec (Linux), UAC `Start-Process -Verb RunAs` (Windows), or `osascript ... with administrator privileges` (macOS), and relays framed packets to the monitor over loopback. There is no persistent privilege packaging (no setcap, privileged helper service, or installer integration) yet.
- The capture loops drain all immediately available packets up to a documented fairness bound of 1024 packets per device per iteration (processed in 64-packet batches to bound lock hold) and wait only when idle: `poll` on the libpcap selectable descriptor on Unix (honoring `pcap_get_required_select_timeout`), `WaitForMultipleObjects` on Npcap capture events on Windows, and an explicit bounded 100 ms sleep only when neither mechanism exists. The active wait mode is shown in the capture status, and libpcap receive/drop/interface-drop counters are surfaced in Settings when the platform reports them; interface-drop can be zero on platforms that do not expose it.
- Remaining capture hardening: platform installation/privilege packaging and stronger attribution for ambiguous unconnected UDP sockets.

## Phase 4 supporting features

- ~~Interface/network inventory, active LAN endpoint identification, per-interface live rates, and neighbor table~~ — implemented
- ~~mDNS/ARP-based local device naming where platform permissions permit~~ — implemented
- ~~Optional sound channel for notification categories~~ — implemented with a generated local alert tone and platform audio player fallback
- ~~Configurable parent-chain and executable-normalization patterns~~ — implemented as alias/interpreter/helper settings

## Phase 5 — reports and flow integration

1. ~~CSV/JSON reports~~ — CSV report and JSON history export implemented, including chart-zoom-limited CSV reports
2. ~~IPFIX/NetFlow collector input from routers and other devices~~ — implemented as an opt-in UDP listener for NetFlow v5/v9 and template-based IPFIX
3. ~~Long-term downsampled statistics beyond raw sample retention~~ — implemented as hourly traffic buckets retained for about 400 days

## Control-center and long-term analysis additions

- Recommended threat-intelligence feeds are limited to permissively licensed sources: the MIT-licensed Phishing.Database active-domains list ships as a compressed first-run snapshot for offline use and refreshes from upstream on the configured schedule. abuse.ch Feodo, OpenPhish, Phishunt, and derived botnet/phishing aggregates are not loaded automatically because their upstream terms are not permissive enough for default use; such feeds remain manual user-added URL choices where the user is responsible for reviewing the source terms, and downloads contain indicator lists only
- Tray quick-activity panel follows the control-center model: live rate widgets, connection/threat/volume insight widgets, traffic chart, proportional per-application activity bars, and recent events in a fixed compact window
- Chart range selector (Live / 24h / 7d / 30d) renders long-term hourly average rates directly in the main traffic chart
- Interface selection filters socket rows across every tab using per-interface address ownership, while wildcard-bound listeners remain visible
- Threat-matched connections carry an inline red indicator dot in addition to row tinting
- Detail-panel values are selectable and every row has an explicit copy button

## Little Snitch feature audit outcome

Ideas intentionally adopted as monitor features include hierarchical grouping, chart-synced time filtering, searchable connection metadata, live connection logging, chart hover inspection, blocklist usage metadata, automatic blocklist updates, menu-bar activity presentation, and clear permission/capability explanations.

Firewall/rule enforcement, silent and interactive prompt modes, temporary allow/deny actions, and encrypted DNS resolver control were originally deferred but have since been implemented through the opt-in `spacenetmond` daemon described in the enforcement section below. Cloud research assistance, cryptographic/code-signature firewall identity, and automatic rule-profile switching remain non-goals.

## Enforcement daemon and platform status

The workspace now includes the opt-in privileged `spacenetmond` daemon. Enforcement is disabled by default, every backend reports its real capabilities, and unsupported rule forms are rejected explicitly rather than silently ignored.

Implemented through the daemon:

- Versioned, length-limited typed JSON IPC over Unix sockets/named pipes (no loopback TCP), an admin-only embedded policy database with audit entries, service install/uninstall, and the idempotent `--disable-all` recovery path
- Event-driven daemon maintenance and shutdown without a fixed fast polling loop or dedicated shutdown poller: DNS/TLS answer changes request a bounded roughly 100 ms follow-up burst for coalesced correlation work, while idle firewall/correlation maintenance falls back to about one second and system-DNS/LAN-DNS/DNS-bypass reconciliation remains on the slower cadence
- TLS explicit/transparent/forwarded and LAN listener accept loops wait on operating-system readiness instead of idle polling: Unix uses `poll` on the listener plus a shutdown pipe, Windows uses WSA listener/shutdown events, and shutdown is explicitly signaled rather than dependent on accidental client traffic. Unsupported platforms keep an explicit bounded fallback; Windows/macOS runtime behavior remains unvalidated as documented below
- Linux NFQUEUE prompt, block-log, threat-correlation, and scoped QUIC workers wait on the netlink queue descriptor plus an explicit shutdown pipe instead of sleep-polling an empty queue; QUIC uses a bounded wait only while an incomplete ClientHello flow has a real deadline. These workers are Linux-only enforcement paths
- Loopback DNS filtering resolver with system-DNS ownership/recovery on Linux, Windows, and macOS, community adblock lists, personal allow/block rules, and a query log
- Encrypted DNS-over-TLS and DNS-over-HTTPS/2 upstream forwarding with failover, plaintext-fallback controls, exceptions, and captive-portal handling
- Firewall rules engine: allow/block/reject/prompt actions, outbound/inbound directions, port ranges, host/CIDR/LAN destinations, user and interface scope, rule groups with a protected Essentials group, essential-DNS-upstream exceptions, forwarding zones/policies, and safe-apply confirmation with automatic rollback
- Opt-in threat enforcement synchronized from enabled indicators: numeric IP/CIDR/IP:port sets and canonical domain lists validated, bounded, and persisted by the daemon
- TLS inspection with a locally generated CA, an explicit CONNECT proxy, HTTP/1 and HTTP/2 metadata extraction, per-domain inspect/pass-through/block scope entries, never-intercept constraints, and upstream certificate validation through the platform verifier. The implementation is compiled by default through the daemon's `tls-inspection` Cargo feature, including release builds; `cargo build -p snm-daemon --no-default-features` produces a smaller daemon without the CA/proxy/QUIC classifier that reports TLS as unavailable, rejects enablement, disables the UI controls, and retains cleanup for artifacts left by a feature-enabled build

Enforced on Linux today:

- nftables backend renders the owned `inet spacenetmon` table for host output/input plus a forward chain; essential DNS upstreams and high-priority user rules keep precedence over normal rules and threat drops
- Interactive Ask mode holds outbound TCP/UDP packets in NFQUEUE while a GUI prompt collects allow/deny decisions with duration (once, until app exits, timed, until reboot, forever) and destination/port scope. Enabling Ask first opens a bounded review of recent outbound destinations; nothing is preselected or allowed automatically, ticked entries create only exact IP/port/protocol allows, live process identity is revalidated before application scope is used and stale application offers are skipped rather than broadened, and cancellation leaves the prior mode untouched without starting safe apply
- Firewall decision explanations use exact recorded evidence where available: rule decisions carry decision-time rule/group/action evidence, non-application Ask rules carry kernel packet-mark attribution, threat drops identify covering synchronized indicators/lists when the app can map them, mode/input-policy/fallback decisions are explicit, and missing or ambiguous evidence is shown as unknown rather than guessed from configuration. Ordinary successful allows still often lack exact per-connection kernel evidence
- Per-application outbound TCP/UDP rules use userspace NFQUEUE verdict attribution with canonical executable and interpreter-script inode/hash pinning
- Kernel hit counters for ordinary rules plus synchronous userspace hit attribution for per-application rules, persisted across daemon restarts
- Forwarding visibility uses kernel nftables accounting only: per-zone ingress/egress packet/byte counters plus recent forwarded-device top talkers stored in dynamic IPv4/IPv6 sets bounded at 1024 entries per family with a 15-minute idle timeout and a top-16 display. Daemon reads are normally ten seconds apart and never closer than five seconds even after a ruleset application resets the kernel objects; no packets are copied to userspace for accounting. Docker, libvirt, LXD, Podman, related container/firewall forwarding/NAT chains, and forward-referenced nftables flowtables are shown as a bounded read-only heuristic inventory, never managed or rewritten; referenced flowtables produce explicit warnings because offloaded forwarded flows can bypass userspace/NFQUEUE observability and enforcement after their initial packets. Windows/macOS do not implement these forwarding traffic counters
- Optional LAN-facing DNS service, off by default: the resolver binds only one explicitly configured interface address on UDP/TCP, answers only configured non-overlapping client subnets, validates interface/address assignment before binding and on a slow maintenance cadence, never falls back to a wildcard listener, and is disabled by `--disable-all`. It shares the daemon resolver's adblock/threat-domain/exception/encrypted-DNS/captive-portal pipeline, but does not redirect port 53, require forwarding or baseline firewall operation, or add an inbound firewall exception. Windows/macOS configuration is stored but runtime behavior is not validated
- Forwarded-device rules are daemon-owned persistent policy with source/destination/bidirectional MAC-or-IP identity, optional destination/service/interface/zone/group/expiry constraints, ordered shadow detection, platform-aware render preview, hit counters, safe-apply rollback, and daemon-side expiry. Linux enforces IPv4/IPv6 rules in the nftables forward chain and follows neighbor-table address changes for MAC `To`/`Both` rules through atomic dynamic per-rule address sets without reloading the chain. MAC `From` rules use link-layer source matching; MAC identity remains spoofable network-layer evidence, and randomized/shared-MAC/DHCP caveats are explicit rather than hidden. Namespace integration coverage exercises IPv4+IPv6 blocking while preserving another device, neighbor-address following, and safe-apply rollback
- New forwarded-device observations on Linux are diffed from the bounded kernel top-talker inventory after an initial baseline, surfaced once to the app, logged as events while the category is enabled, and correlated with Network graph inventory joins for the same default-off New LAN device notification category using the normal per-key notification cooldown; IP/MAC identity is explicitly described as spoofable network-layer identity rather than proof of a physical device
- Rule lifetimes `Once`, `UntilAppExits`, `UntilReboot`, and timed expirations; Windows/macOS reject the lifetimes they cannot honor instead of storing no-op rules
- Numeric threat indicators as aggregated nftables interval sets covering local outbound, inbound, and routed/forwarded traffic, with per-indicator hit attribution: threat drops render as fail-closed NFQUEUE verdicts and a daemon worker correlates queued packets back to covering synchronized indicators, emitting blocked-history events and per-indicator hit deltas that the app applies to feed-row usage metadata in batched transactions. Routed drops live in a dedicated jumped chain so explicit opt-in routed source exceptions (`network [| if=<interface>] [| mac=<on-link MAC>]`, bounded at 64 entries) can return before the verdicts — they skip only threat drops for forwarded traffic from the listed sources, never affect local outbound/inbound enforcement, and still reach the configured forwarding policy tail
- Transparent TLS redirection for local IPv4/IPv6 TCP plus configured forwarded source addresses/CIDRs through a dedicated prerouting chain; optional scoped QUIC/HTTP3 enforcement on UDP/443 that decrypts the Initial ClientHello, applies the TLS domain/application scope plus adblock/threat blocking per flow, and drops unclassifiable Initials fail-safe
- TLS application scope attributes accepted sockets to canonical executables, with optional exact interpreted-script narrowing and SHA-256 executable/script content pins. Linux uses running `/proc/<pid>/exe` inode identity for explicit CONNECT and transparent TCP flows; Windows/macOS implement explicit-CONNECT-only attribution in code, with on-disk-file rather than running-inode hashes, and remain compile-checked without runtime validation
- Optional LAN-facing explicit CONNECT proxy for other devices, off by default and active only while TLS inspection is enabled: exact interface/private-address bindings without wildcard fallback, bounded private exact-IP/CIDR source ACLs enforced before CONNECT plus Linux owned nftables exact-endpoint input drops as defense in depth, dynamic interface-loss inactive/rebind status, backward-compatible daemon/IPC configuration, aggregate unauthorized-rejection counters, and reuse of the existing CONNECT inspection/pass-through/block pipeline. Linux can independently reject forwarded UDP/443 only for those configured proxy source ranges so QUIC clients fall back to TCP when this host is in their forwarding path; the fallback is not HTTP/3 inspection and is cleaned up with the TLS nftables table
- Opt-in DNS-bypass protection, installed only while the daemon resolver is bound on loopback and system DNS is verified (resolvectl/resolv.conf) to point at it: unmarked local TCP/UDP to remote ports 53/853 is rejected, bounded user destination exceptions (≤32 canonical IP/CIDR entries) accept ports 53/853 first, TCP/UDP 443 to a bounded bundled set of well-known public DoH endpoints is refused, and the resolver additionally blocks those providers' bootstrap hostnames. The daemon exempts its own upstream sockets through a packet mark and keeps configured upstream accepts on non-blocked ports; enabled-but-unverified states stay stored-but-unenforced so the feature can never lock out client DNS, and `--disable-all`/table cleanup removes every artifact. Windows/macOS store the setting unenforced

Partial or path-scoped behavior, stated honestly:

- Active LAN discovery is a best-effort unprivileged scanner rather than a complete network census: firewalled/sleeping devices can miss every probe, ICMP evidence is IPv4-only and depends on operating-system ping-socket permission or the Windows ICMP helper API, TCP evidence covers only the bounded common-port list, SSDP depends on device advertisements, and type/open-port evidence is weak inference rather than identity proof. Scans never target public ranges, but RFC1918/ULA/link-local scope itself does not prove ownership; the consent UI requires the user to confirm that they administer the network

- Threat domain enforcement applies only on daemon-controlled paths: the filtering resolver when it is active for adblock/encrypted DNS, and TLS inspection for inspected SNI/HTTP host names. Direct-IP traffic, clients using other resolvers, uninspected protocols, and routed devices whose DNS does not pass through the daemon remain outside domain enforcement
- LAN DNS adblock content follows the adblock filtering switch and threat-domain answers follow the firewall master switch, exactly like the loopback resolver path. LAN clients that use their own encrypted DNS or another resolver bypass DNS filtering; the service's subnet ACL is source-address network control, not spoof-proof device authentication
- Hostname firewall rules use bounded DNS-answer and certificate-validated TLS correlations; a changed snapshot is pushed into the kernel ruleset synchronously before the triggering DNS response or validated TLS flow proceeds, with burst-coalesced reapplies under sustained churn finished by the observer-requested fast-maintenance burst or one-second fallback, and authoritative NXDOMAIN/NODATA answers evict stale correlations immediately. First connections for names resolved outside the daemon (other resolvers, bypassed loopback DNS), pass-through/uninspected TLS, and direct-IP traffic remain uncovered. Unauthenticated SNI/HTTP Host strings are never used as positive enforcement evidence
- QUIC/HTTP3 handling is a domain-scoped gate, not interception: nftables queues only long-header UDP/443 packets to an NFQUEUE worker that decrypts Initials with the public RFC 9001 initial keys, reassembles the ClientHello CRYPTO stream, and allows out-of-scope/never-intercepted flows while dropping Inspect/Block-scoped and adblock/threat-blocked SNIs. QUIC application data is never decrypted; unclassifiable Initials drop fail-safe and non-Linux platforms store the mode unenforced
- HTTP/2 blocking is per-stream: blocked requests are suppressed, answered with a forged 403, and later client frames on the stream are dropped with flow-control credit; unrelated streams on the same connection continue. After the first suppression, upstream-bound header blocks are re-encoded without dynamic-table references to preserve HPACK correctness; protocol or decoder failures while diverged close the connection fail-safe
- Forwarded-device TLS enrollment is source IP/CIDR scoped with optional Linux `if=<interface>`/`mac=<on-link MAC>` link-layer pins; it is still not DHCP/hostname identity and not spoof-proof, and pin misconfigurations surface only as status advisories
- The LAN explicit proxy is an explicit client-configuration alternative, not transparent forwarded-device interception. Its client identity remains source-network scoping and is not spoof-proof; remote clients never match local application-scoped TLS entries. Windows/macOS listener/configuration code has not been runtime-validated, their exact-bind/daemon-ACL listeners have no additional platform input-filter defense in this implementation, and their UDP/443 fallback setting is currently stored but unenforced because SpaceNetMon has no runtime-validated exact-source forwarded-packet firewall implementation on those platforms. The TLS-enabled daemon was cross-typechecked for Windows with the temporary MinGW toolchain; the macOS daemon cross-check remains toolchain-blocked before Rust type-checking by the ring C build, so macOS LAN-proxy correctness is source-reviewed rather than compile- or runtime-proven
- Linux per-application enforcement is userspace NFQUEUE attribution, not kernel cgroup enforcement; per-application Reject refuses connections by tearing down the exact attributed socket via inet_diag `SOCK_DESTROY` (unconnected UDP sockets are broader than the refused flow and keep silent-drop semantics), while ICMP/raw-socket attribution remains unsupported and is rejected explicitly
- DNS-bypass protection is best-effort, not comprehensive: the well-known DoH endpoint list covers only dedicated resolver addresses of major providers, other DoH endpoints are not blocked on port 443, and VPN tunnels, relays, or non-standard ports can still carry external DNS. It enforces host output only — routed devices are unaffected
- Windows/macOS TLS forwarded-device entries are stored and validated but explicitly reported as unenforced. This is an architectural boundary, not merely missing runtime validation: Windows forwarding-path transparent TCP redirection requires a kernel-mode WFP callout driver (user-mode WFP filters cannot modify/reinject forwarded packets) that SpaceNetMon does not install; macOS pf can express only the source/interface subset, not `mac=` link-layer pins, and redirected routed TCP has no public bounded original-destination lookup suitable for the low-resource proxy (the NAT lookup ioctl is private kernel API and per-connection `pfctl` state scraping is unsafe as an enforcement data path). Windows/macOS TLS application-scope entries are validated and have compile-checked explicit-CONNECT-only matching; transparent, forwarded-device, and unidentified processes never match, script narrowing fails closed when argv/cwd is unavailable, and no runtime validation has been performed

Compile-only / not runtime-validated:

- The Windows WFP backend (`windows-wfp`) compiles for `x86_64-pc-windows-gnu` and implements allow/block host filters, forwarding Drop, and bounded numeric threat enforcement in code; it has not been executed on Windows. WFP has no set object, so aggregated threat indicators become per-entry drop filters (local outbound/inbound at ALE layers, routed drops at IPFORWARD) bounded at 8192 aggregated entries with truncation reported in status; classification-drop net events provide compile-checked per-indicator hit attribution through a bounded 4096-event queue, with overflow/unresolved events reported and no pre-subscription/service-restart replay; routed source exceptions render as higher-weight IPFORWARD permits only while the forwarding tail accepts, `if=` pins match the ingress interface index, `mac=` pins are skipped fail-closed, and ALE drops are flow-scoped while IPFORWARD drops classify every routed packet. Outbound `Reject` rules are enforced as immediate socket-call refusals — an ALE block verdict fails the calling process's connect/send synchronously, identical to outbound Block and stronger than an on-wire RST. Ask mode/Prompt rules, inbound Reject, script-scoped rules, and `Once`/`UntilAppExits` lifetimes remain unsupported and are rejected at edit time (userspace WFP cannot hold packets like Linux NFQUEUE — prompting would require a kernel callout driver SpaceNetMon does not install — and cannot emit TCP resets/ICMP unreachable to remote peers). Executable `program_sha256` pins are verified against the on-disk binary at each apply; unverified pins leave the rule unenforced with a status warning rather than silently broadening to a path match (a binary swapped between applies is a documented TOCTOU gap). Rule hit counters remain unimplemented
- The macOS pf backend (`macos-pf`) renders anchored allow/block/reject rules with destination/user/interface scope, numeric threat enforcement via pf tables with unconditional per-entry kernel accounting (`ip:port` indicators as bounded per-port tables) and compile-checked per-entry hit attribution, routed threat exceptions for the source/interface subset, a forwarding policy boundary on `! self` destinations, and per-rule pf label hit counters feeding `Once` lifetimes; it is compile-checked for `x86_64-apple-darwin` with no macOS runtime validation (including `pfctl -s labels` parsing). Application scope, Ask prompts, `UntilAppExits`, and inbound Reject remain unsupported and are rejected explicitly
- Per-indicator threat-hit attribution is runtime-validated only on Linux, where it is bounded userspace NFQUEUE correlation rather than kernel per-element counters (nftables 1.0.x cannot count hits per set element at feed scale): hits attribute to the covering synchronized indicator(s) with first-packet-per-flow semantics, and queued packets still drop when the correlation worker is not bound. Windows implements compile-checked attribution by subscribing to WFP classification-drop net events before filter installation, correlating matched filter IDs plus event peer addresses/ports to all covering synchronized indicators where the tuple is exposed, bounding raw events at 4096 between status drains, reporting overflow/unresolved events, and never replaying drops from before daemon subscription/restart. macOS implements compile-checked attribution by rendering accounted pf tables and polling `pfctl -T show -v` per table entry at most once per two seconds with at most eight IP:port tables per round-robin cycle; the first per-indicator sample after startup/apply is a baseline, nested network rows are propagated back to covering-CIDR counts, but overlaps split across separate pf tables (notably network vs IP:port rows) cannot all be recovered, duplicate exact-IP/host-CIDR rows share one counter, and per-entry counters add linear kernel-memory overhead. Routed threat exceptions are enforced on Linux and partially on Windows and macOS (source/interface scope only); unpinned entries are source-address scope only and interface/MAC pin mistakes surface as status advisories

## Explicit non-goals

- No web UI or remote access interface
- No cloud synchronization or remote telemetry; local connection data is never uploaded
- No cloud research/assistance service for unknown or blocked connections
- The local Assistant is not a cloud assistance service: deterministic review runs on the device, uses local data only, has no model/download/inference path, and uploads nothing
- No cryptographic/code-signature application identity; Linux per-application identity uses userspace executable/script path and hash pinning
- No automatic rule-profile switching
- No claims of hardening against a determined adversary; this is a visibility/privacy tool with best-effort local enforcement
- No fake precision: socket-table mode must not invent per-process byte volumes or exact passive-DNS attribution, and enforcement status must not claim capabilities a backend does not implement
