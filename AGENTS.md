# Space Net Monitor — agent notes

## Project direction

- Rust-only native desktop application using Slint. No Python implementation, web UI, browser shell, websocket architecture, or cloud service.
- Application name: **Space Net Monitor**; binary/package: `spacenetmon`.
- Keep the release binary small and runtime resource use low. Do not add heavy dependencies without checking necessity and license.

## Build, run, verify

- GitHub pushes use the user-provided plaintext HTTPS credential in `~/.git-credentials` (never print it). `gh` is not authenticated and no persistent credential helper is configured; push with `git -c credential.helper=store push origin main`.

- Check: `cargo check --workspace`
- Test: `cargo test --workspace`
- Run: `cargo run -p snm-app --bin spacenetmon` (plain `cargo run` is ambiguous in the workspace)
- Rebuild offline catalog: `cargo run -p snm-app --bin catalog-builder`
- Release: `cargo build --release`
- `vendor/systemicons` is a deliberately stripped vendored fork of upstream 0.9.13 (no Linux/GTK module); keep it synced manually only if upstream ever changes. Advisory triage lives in `.cargo/audit.toml` and `deny.toml` `[advisories]` — add new ignores only with a precise justification.
- The app writes local state to `~/.spacenetmon/spacenetmon.db`; override with `SPACENETMON_DATA_DIR` for isolated tests.

## Autonomous task/quality automation

- `.devin/SpaceNetMon-Task.md` is the authoritative sequential remaining-requirements queue. Work one row per run and mutate rows only through `.devin/taskfile.sh`.
- Do not run independent builds/tests/checks or subagents in parallel. Heavyweight commands must use `.devin/run-capped.sh`; it fail-closed enforces `MemoryMax=4G`, serializes cargo/test environment variables, and keeps nested invocations inside the already-active cgroup instead of escaping into sibling scopes. Named agent scopes are automatically restarted only when the user journal proves cgroup OOM termination, with a bounded default of three memory restarts.
- Every task commit must include a detailed body describing all implementation changes, affected areas, exact verification, platform limitations, and remaining caveats. Commit and push each completed task.
- Quality gates are `.devin/check-static.sh` (SonarLint-equivalent clippy gate), `.devin/check-leaks.sh`, `.devin/check-cpu.sh`, `.devin/check-security.sh`, and `.devin/quality-gate.sh`; they are intentionally the final QL rows.
- `.devin/taskloop.sh` uses a headless Devin CLI when available, falling back to the binary bundled with Devin Desktop. Its default includes `--model swe-2-1-medium` so queued agents always use SWE-2.1 Medium, plus `--process-model in-process` so work cannot escape the memory-capped scope through the background daemon. `SNM_AGENT_CMD` may override the command prefix but must preserve sequential/in-process execution.

## Architecture

- `crates/snm-app/src/main.rs` — UI state, callbacks, rendering orchestration, zoom/history/help/settings logic
- `crates/snm-app/src/ui.rs` — Slint UI definitions, custom toolbar/tabs/details/cards/tray panel
- `crates/snm-app/src/theme.slint` — centralized IT-Space brand palette and dark/light semantic color mapping
- `crates/snm-app/src/controls.slint` — shared opaque application button/combo-box controls; use these instead of stock Slint buttons/combo boxes in the main UI
- `crates/snm-app/src/collector.rs` — socket/process/network collection, DNS validation/cache, process normalization
- `crates/snm-app/src/capture.rs` — optional dynamic libpcap/Npcap capture, byte attribution, passive DNS, TLS SNI/HTTP metadata with bounded per-flow TCP stream reconstruction, anomalies
- `crates/snm-app/src/flow.rs` — opt-in NetFlow v5/v9/IPFIX UDP collector
- `crates/snm-app/src/mdns.rs` — mDNS service discovery and LAN/device hostname enrichment
- `crates/snm-app/src/db.rs` — SQLite schema and persistence, including settings, services, events, blacklists, traffic samples, connection activity
- `crates/snm-app/src/security.rs` — indicator parsing and matching
- `crates/snm-app/src/geo.rs` — offline MMDB GeoIP/ASN download/import/lookup
- `crates/snm-app/src/map.rs` — public-domain Natural Earth map rendering
- `crates/snm-app/src/icons.rs` — cross-platform icon resolution and generated fallbacks
- `crates/snm-app/src/chart.rs` — software-rendered smoothed traffic chart and tray icon
- `crates/snm-app/src/tray.rs` — cross-platform tray backend abstraction (`ksni` on modern Linux, native `tray-icon` on Windows/macOS)
- `crates/snm-app/src/tray_x11.rs` — Linux-only legacy X11/XEmbed tray icon, dynamic X11 image updates, click forwarding, and raw input dismissal tracking
- `crates/snm-app/src/services.rs` — curated service/malware-port metadata
- `crates/snm-app/src/catalog.rs` — read-only offline catalog loading, checksum validation, matching, source metadata, and manual catalog import
- `crates/snm-app/src/userdb.rs` — local user notes/overrides/custom entries/cache schema and JSON import/export
- `crates/snm-app/src/identify.rs` — platform-specific process/service identity collection and local system descriptions
- `crates/snm-app/src/bin/catalog-builder.rs` — reproducible offline catalog build from licensed snapshots in `catalog-sources/`
- `crates/snm-app/assets/` — bundled public-domain map data, service database, generated SVG tab icons, tray image, compressed redistributable adblock/threat-feed snapshots (`adblock-lists/`, see its `NOTICES.md`)

Enforcement workspace crates:

- `crates/snm-core/` — shared versioned daemon/rule domain types; no OS calls
- `crates/snm-ipc/` — length-limited typed JSON IPC over Unix sockets/named pipes, using `interprocess` local sockets; no loopback TCP
- `crates/snm-dns/` — loopback filtering resolver, system-DNS ownership/recovery, plaintext upstream handling, and encrypted DNS-over-TLS / DNS-over-HTTPS/2 upstream forwarding with failover, exceptions and captive-portal state
- `crates/snm-fw/` — firewall backend trait, owned-object names and idempotent recovery boundary; nftables/NFQUEUE enforcement is implemented on Linux, while the Windows WFP and macOS pf backends are compile-checked but not runtime-validated
- `crates/snm-daemon/` — `spacenetmond`, privileged daemon, IPC authorization, admin-only `redb` policy database/audit, service install/uninstall, `--disable-all` recovery, Linux NFQUEUE outbound prompt holding (`firewall_prompt.rs`)

## Important behavior boundaries

- DNS-bypass protection is opt-in and gated: the port-53/853 rejects render only while the daemon resolver is bound on loopback AND system DNS is verified to point at it (`system_dns_points_to_loopback`); an enabled-but-unverified setting must stay stored-but-unenforced so client DNS can never be locked out. The daemon exempts its own upstream sockets via `DNS_BYPASS_UPSTREAM_MARK` (SO_MARK, armed when the opt-in is stored enabled) and keeps essential-upstream accepts on non-blocked ports. The bundled well-known DoH endpoint/domain lists are deliberately bounded — never claim comprehensive DoH blocking; VPNs/relays/non-standard ports still bypass. `--disable-all` must remove every artifact.
- Packet capture is optional and user-enabled. Unprivileged socket-table monitoring cannot provide exact per-process byte volumes; do not present estimates as exact.
- Reverse DNS is forward-confirmed and TTL-cached. Capture adds passive-DNS and exact TLS SNI/HTTP-host correlation.
- Zoom filtering uses capture-minute activity when available and otherwise observed socket lifetimes.
- GeoIP/ASN enrichment must remain offline; never send endpoint addresses to a lookup service.
- Threat feeds are downloaded as indicator lists only; local connection data must never be uploaded. Redistributable default feeds are seeded from compressed snapshots once for offline use, then refreshed upstream by source URL. Do not bundle restricted/redistribution-prohibited feed data.

## Style and compatibility

- Cross-platform target: Linux, macOS, Windows. Platform-specific behavior belongs behind small abstractions or `cfg` blocks.
- Keep UI text understandable and explicit about limitations.
- Slint layout dimensions are in physical pixels (`px`); test reduced window widths because fixed-width columns can overflow.
- Do not set `cross-axis-self-alignment` on the root of reusable Slint components; Slint rejects components that may be instantiated outside layouts. Center row controls with explicit wrappers/x/y positioning instead.
- Do not reintroduce Python residue or Python-specific instructions.

## Linux dock/app-icon matching (verified on Zorin OS 18 / GNOME Wayland)

- `slint::set_xdg_app_id` must be called after the first component exists but before the window is shown; at the start of `main` it silently fails because the Slint context does not exist yet.
- GNOME/GLib refuses to load a `.desktop` file whose `Exec` binary is not in PATH — the desktop file then does not resolve at all and the dock shows a generic fallback icon. For dev runs, symlink the binary into `~/.local/bin`; packaged installs are unaffected.
- After changing desktop files/icons, `touch` the desktop file so gnome-shell rescans; otherwise it serves the cached lookup failure.
- GNOME/Zorin StatusNotifier behavior is shell-controlled: `Activate` is only sent for a double left-click, while single left-click opens the shell menu or does nothing. This cannot be fixed through `ksni`/StatusNotifier. SpaceNetMon therefore uses tray backend selection `auto`/`modern`/`legacy` (`tray_backend` setting). Auto probes `_NET_SYSTEM_TRAY_S0` once at startup; when a legacy XEmbed host exists, it uses `tray_x11.rs`, giving direct left-click activation and an application-owned right-click menu. Windows/macOS always use the native `tray-icon` backend and are unaffected by this Linux decision.
- Wayland intentionally does not let applications choose absolute window coordinates. When the legacy XEmbed backend is active, the app removes `WAYLAND_DISPLAY` before Slint initialization so its windows use X11/XWayland; tray-adjacent positioning then works even inside a Wayland desktop session. The quick panel and menu are converted to override-redirect popup windows after creation so mutter cannot clamp them away from the panel. Raw XInput button/key events are only used to implement outside-click/Escape dismissal; input is never recorded or sent anywhere.

## Firewall prompt test

- The NFQUEUE integration test is environment-gated because it needs CAP_NET_ADMIN in an isolated namespace. After `cargo test -p snm-daemon --test ipc --no-run`, run the printed test binary as: `unshare -Urn env SNM_TEST_NETNS=1 target/debug/deps/ipc-<hash> netns_prompt_rule_holds_and_releases_outbound_tcp_packet --nocapture`.
- Linux per-application outbound TCP/UDP rules are enforced through userspace NFQUEUE attribution with executable/script inode-hash pinning. They are not pure kernel cgroup rules. Per-application Reject is implemented by tearing down the exact attributed socket through inet_diag `SOCK_DESTROY` (`crates/snm-daemon/src/inet_destroy.rs`, the `ss --kill` mechanism) after an exact-tuple kernel query confirms the socket — a killed SYN_SENT socket fails `connect()` immediately; unconnected UDP sockets are deliberately never destroyed because they are broader than the refused flow, so they keep silent-drop semantics. ICMP/raw-socket attribution remains unsupported and must be rejected explicitly rather than silently mis-enforced.

## TLS inspection compile-time feature

- `snm-daemon` has Cargo feature `tls-inspection`, enabled by default including release builds. `cargo build/check/test -p snm-daemon --no-default-features` is the feature-off configuration.
- Feature-off builds swap `crates/snm-daemon/src/tls.rs` for `tls_disabled.rs` and omit `tls_proxy.rs` plus the scoped QUIC classifier. They must still compile `tls_redirect.rs` cleanup/recovery so stale nftables artifacts from a feature-enabled binary can be removed; never silently enforce or inspect in that configuration.
- `TlsInspectionStatus.implementation_available` distinguishes feature-on/off daemons over IPC; missing values deserialize as true for backward compatibility with older always-compiled daemons. The Firewall UI disables TLS controls when false.

## TLS application-scope enforcement

- Linux application-scoped TLS entries are enforced for explicit CONNECT and transparent TCP flows by correlating the socket tuple with the local process executable (`/proc/<pid>/exe`). This is best-effort local-process attribution, not kernel per-application redirection: transparent nftables rules still redirect the whole configured port and the proxy passes nonmatching applications through.
- Windows/macOS application-scoped TLS entries are implemented only for explicit CONNECT proxy flows. Windows uses the documented owner-PID TCP table (`GetExtendedTcpTable`, through `netstat2`) plus `QueryFullProcessImageNameW`; macOS uses public libproc process/fd/socket inspection (`proc_listpids`, `proc_pidinfo`, `proc_pidfdinfo`, `proc_pidpath`) with bounded 65536-PID and 8192-fd-per-process scans. Socket/fd and argv/cwd lookup is permission dependent. Both implementations are compile-checked only — no Windows/macOS runtime validation exists — and neither creates transparent or forwarded-device TLS enforcement.
- Application scope values are exact canonical executable paths, optionally narrowed to an interpreted script (`executable | script` in the UI, `application_script` in config) and optional SHA-256 executable/script pins (`application_sha256`, `application_script_sha256`). Unidentified or forwarded-device processes do not match; `python -m`/`-c`-style invocations have no pinnable script identity. Windows/macOS argv/cwd collection is permission/platform dependent and script-pinned entries fail closed when either is unavailable. Linux executable hashes use the running `/proc/<pid>/exe` inode; Windows/macOS hashes read the current on-disk canonical file at connection time (a documented TOCTOU difference).

## TLS forwarded-device identity

- `forwarded_devices` entries are exact IPv4/IPv6 addresses or network-base CIDRs optionally pinned with `| if=<interface>` and/or `| mac=<aa:bb:cc:dd:ee:ff>` qualifiers (`parse_tls_forwarded_device_entry`). Entries sharing one pin pair collapse into a single nftables source set; pins render as `meta iifname`/`ether saddr` matches in the prerouting redirect, wildcard-listener input guard, and forwarded QUIC gate. The same normalized network cannot be enrolled twice even with different pins.
- Pins tighten the link-layer path but are still not spoof-proof device identity: a MAC pin on a multi-hop network matches the last-hop router, and MACs are spoofable on a shared segment. Linux TLS status only advises — unpinned address-only entries, pinned interfaces that do not exist, and MAC pins disagreeing with the live ARP/IPv6 neighbor table are reported without changing enforcement. Windows/macOS entries remain stored but unenforced.
- Netns coverage: `netns_forwarded_device_interface_and_mac_pins_are_enforced` (same `unshare -Urn env SNM_TEST_NETNS=1` harness as the prompt test).

## TLS QUIC/HTTP3 scoped gating

- `TlsQuicMode::Block` on Linux queues only *long-header* UDP/443 packets (`udp dport 443 @th,64,8 & 0xc0 == 0xc0`) to NFQUEUE 104. `crates/snm-daemon/src/quic.rs` decrypts client Initials with the public RFC 9001 initial keys (`rustls::quic::Suite::keys` from `TLS13_AES_128_GCM_SHA256`, keys derived from the packet DCID — no session secret needed), reassembles the CRYPTO stream across coalesced/multi-packet Initials, and classifies by the verified ClientHello SNI: Inspect/Block-scoped or adblock/threat-blocked → drop flow (TCP fallback); never-intercept/pass-through/out-of-scope → accept; unclassifiable → fail-safe drop.
- This is a domain-scoped gate, not HTTP/3 interception: application data is never decrypted, SNI is policy input only (never positive firewall evidence), and verdicts are cached per flow for ~300 s while undecided packets are held at most 300 ms.
- Fail-open (`bypass` queue flag) lets packets pass if no listener is bound and degrades to broad `udp dport 443 reject` when the classifier cannot start; fail-closed omits `bypass` and aborts TLS setup. Windows/macOS keep `Block` stored-but-unenforced.
- The netns integration coverage lives in `netns_scoped_quic_classification_allows_out_of_scope_and_blocks_scoped_sni` (same `unshare -Urn env SNM_TEST_NETNS=1` harness as the prompt test).

## Threat-hit attribution

- nftables 1.0.x cannot count hits per set element at feed scale (anonymous element counters rejected; named-counter maps need one kernel counter per element and have no map-lookup statement in the 1.0.9 grammar). Numeric threat drops therefore render as fail-closed `queue num 105/106/107` verdicts — the kernel still drops queued packets when no listener is bound (verified in `unshare -Urn`).
- `crates/snm-daemon/src/threat_hits.rs` binds the three direction queues (nonfatal on failure: attribution is lost, enforcement continues), correlates each queued packet to covering synchronized indicators (exact-IP map, longest-prefix CIDR tree, IP:port map), always verdicts Drop, emits bounded blocked-history events, and drains `(kind, canonical value)` deltas via `FirewallDaemonStatus.threat_indicator_hits` on status polls. The app maps canonical values to enabled feed rows with `security::threat_indicator_key` and batches usage updates via `Db::record_blacklist_indicator_uses`.
- Attribution caveats: covering-indicator (not exact-element) for overlapping CIDRs, first-packet-per-flow, queue depth 256 under burst. Windows/macOS attribution implementations exist in code but are compile-checked only, not runtime-validated.
- On Windows, `crates/snm-fw/src/windows_plan.rs` (host-independent, Linux-tested) plans numeric threat enforcement as bounded per-entry WFP filters — WFP has no set object — capped at `MAX_WINDOWS_THREAT_INDICATORS` (8192) aggregated entries with truncation reported in status. Weight bands mirror the nftables order: essentials > high-priority rules > outbound threat drops > normal rules, all user rules > inbound threat drops > services > policy, and forward exceptions > forward threat drops > forwarding policy. Exceptions render as IPFORWARD permits only while the forwarding tail accepts (a permit under the Drop policy would wrongly bypass it); `if=` pins match the ingress `INTERFACE_INDEX`, `mac=` pins are skipped fail-closed, and interface-resolution failures skip the permit instead of broadening it. `windows_rule_support` (also host-independent) is the shared edit-time/apply-time contract for user-rule forms: outbound `Reject` resolves to an ALE block (the strongest refusal userspace WFP can express — it fails the caller's socket call synchronously), while Prompt/Ask, inbound Reject, script scope, and Once/UntilAppExits fail explicitly; `program_sha256` pins are verified against the on-disk executable at apply time and unverified pins leave the rule unenforced with a status warning. Threat-hit attribution subscribes to WFP classification-drop net events before installing filters (`FwpmNetEventSubscribe0`), queues at most `MAX_WINDOWS_NET_EVENTS_QUEUED` (4096) raw events, correlates filterId owners plus event peer addresses/ports through the shared `ThreatIndicatorIndex` (all covering synchronized rows when the tuple is exposed), reports overflow/unresolved events, restores the persistent net-event collection setting only when it had to enable it through a separate non-dynamic options session, and never replays pre-subscription/service-restart drops.
- On macOS, `plan_macos_threat_enforcement` in `crates/snm-fw/src/macos.rs` (host-independent, Linux-tested) plans numeric threat enforcement as pf tables with unconditional per-entry kernel accounting (Apple's pf fork predates the OpenBSD `counters` table option — the keyword must not be rendered — and counts entries unconditionally) — canonical IP/CIDR rows deliberately stay unaggregated in `<snm_threat>` so per-entry accounting can map back to synchronized rows, while `ip:port` indicators go to per-port tables `<snm_tp_<port>>` capped at `MAX_MACOS_THREAT_IPPORT_PORTS` (256) with truncation reported. Outbound threat drops are unscoped (pf evaluates both legs of routed traffic, so they cover forwarded egress too) and sit between the high-priority and normal user-rule bands; inbound drops use `to self` and follow all user rules. All host rules/services/DNS upstreams scope with `from self`/`to self` so they never match routed legs. Every user-rule line carries `label "snm-rule-v1-<tag>"` in the shared `firewall_rule_counter_tag` namespace, harvested via `pfctl -a <anchor> -s labels` (`MacosPfFirewall::rule_label_counters` → `parse_pfctl_label_counters`) to feed hit counts and `Once` expiry. `macos_rule_support` is the edit-time contract: Prompt, `UntilAppExits`, and program/script/sha256 pins fail with precise reasons. Threat-hit attribution polls `pfctl -a <anchor> -t <table> -T show -v` at most once per two seconds with at most eight IP:port tables per round-robin cycle, baselines the first per-indicator sample after startup/apply, treats counter resets as suffix-only deltas, and reports pfctl failures in status. Nested pf network rows are propagated back to covering-CIDR counts, but overlaps split across separate pf tables (notably network vs IP:port rows) cannot all be recovered; duplicate exact-IP/host-CIDR synchronized rows canonicalize to one table entry and intentionally share its count. Per-entry counters add linear kernel-memory overhead. The whole backend is compile-checked for `x86_64-apple-darwin` but never executed on macOS.
- Routed threat drops live in the jumped regular chain `snm_threat_forward` (jumped from `chain forward`). `ThreatFirewallConfig.forward_exceptions` holds up to 64 opt-in `network [| if=<interface>] [| mac=<aa:bb:..:ff>]` routed-source entries (same grammar as TLS forwarded devices, parsed by `parse_threat_forward_exception` into the shared `ForwardedSourceEntry` type); each renders `[iifname/ether] ip|ip6 saddr NET counter return` before the queue verdicts so exceptions skip only threat drops, never affect local outbound/inbound enforcement, and still reach the forwarding policy tail. The app edits them via the `threat_forward_exceptions` setting (Threat-intelligence panel "Routed exceptions" field), the daemon reports the count in `FirewallDaemonStatus.threat_firewall_forward_exceptions`, and macOS enforces the source/interface subset as `pass in ... to ! self` rules while skipping `mac=` pins fail-closed.
- Namespace coverage: `netns_numeric_threat_indicators_enforce_outbound_drops` asserts exact-IPv4, IP:port, IPv6, and covering-CIDR hits, and `netns_routed_threat_forward_exceptions_bypass_only_configured_sources` asserts plain/if+mac-pinned exceptions pass, missing-interface and unconfigured sources still drop, and the Drop forwarding policy still terminates excepted sources (same `unshare -Urn env SNM_TEST_NETNS=1` harness as the prompt test).

## Firewall decision explanations

- `FirewallBlockedConnection.decision_kind`/`decision_subject` are the machine-readable taxonomy behind all user-visible firewall explanations; `decision_rule_action`/`decision_rule_group` capture decision-time rule metadata because current rule configuration may later be edited or deleted. Empty fields mean legacy/unavailable evidence. Keep these fields version-tolerant with serde defaults.
- Linux ordinary Block rules and non-application Ask rules receive stable packet marks (`FIREWALL_RULE_LOG_MARK_BASE`) so the NFQUEUE block/prompt workers can attribute exact kernel rule hits instead of inferring them from configuration. Per-application rules use the separate program-rule mark/queue path. Never reintroduce “most likely rule” matching as an explanation.
- `crates/snm-app/src/firewall_ui.rs::blocked_decision_explanation` is the shared wording path for blocked rows, connection details, context-menu explanations, recent decisions, notifications, and event text. Missing/ambiguous evidence must remain explicitly unknown/unavailable; ordinary successful allows often have no exact per-connection kernel evidence.
- Enabling Ask mode opens the bounded recent-connection offer review. Offers are never preselected or automatic, create only exact destination/port/protocol allows after manual selection, use application scope only when live process identity is revalidated, deduplicate covering enabled Allow rules, and must leave prior mode/safe-apply state explicit on cancellation or failure.

## LAN DNS service and forwarded-device notifications

- The optional LAN-facing DNS service (`LanDnsConfig`, off by default) shares the loopback resolver's adblock/threat-domain/exception/encrypted-DNS/captive-portal pipeline but binds independently: exactly one UDP+TCP endpoint `<listen_address>:<listen_port>`, only when the address is currently assigned to the named interface (getifaddrs revalidates on the daemon's slow maintenance cadence; interface loss closes the listener, return rebinds it — never a wildcard fallback). Disallowed client sources are silently dropped per-query by the compiled `LanDnsClientFilter` in both UDP and TCP workers. Static validation rejects empty fields, unspecified/loopback/multicast/link-local listen addresses, default-route or loopback subnets, listen/subnet family mismatch, and overlapping/duplicate subnets (max 32). `--disable-all`/recovery disables LAN DNS together with encrypted DNS; LAN-only mode never rewrites system DNS (`owns_system_dns` excludes it). Threat-domain blocking through LAN DNS remains gated on the firewall master switch like the loopback path. LAN DNS does not render any nftables redirect/input punch-through — a restrictive inbound policy still applies to it, which the UI states explicitly.
- New forwarded-device detection diffs the bounded nftables top-talker device keys (`observed_device_keys`, Linux-only) against a remembered set in `FirewallManager`: the first successful kernel sample is a baseline (no burst), later new keys become one-shot `ForwardedDeviceObservation` entries drained exactly once through `FirewallDaemonStatus.new_forwarded_devices`. The app's single firewall-status poll logs an Events entry per observation and raises the `notify_forwarded_device` category notification (default off) through the normal per-key cooldown `notify_private` path, with explicit text that IP/MAC identifiers are spoofable and not physical-device identity proof.
- Windows/macOS: LAN DNS configuration is stored but runtime-unvalidated (interface validation is Unix-only); forwarding traffic accounting and unknown-device detection are Linux-only and reported as unimplemented elsewhere.
- Namespace coverage: `netns_lan_dns_zones_and_forwarded_device_detection` (same `unshare -Urn env SNM_TEST_NETNS=1` harness as the prompt test) uses a client/router/upstream three-namespace veth topology with IPv4+IPv6 and covers API rejection of overlapping/default-route subnets, exact-address binding, unassigned-address inactive status, allowed/disallowed subnet enforcement over UDP+TCP, threat-blocked zero answers through the LAN listener, forwarding zone counters, one-shot new-device detection, established-flow survival across a Drop-policy change with new flows dropped, forwarded ICMPv6 acceptance, external flowtable offload warnings, LAN DNS independence from the firewall master switch, and disable-all recovery.
