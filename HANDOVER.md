# SpaceNetMon handover

## Current state

- Repo: `/home/szefi/Documents/Github/SpaceNetMon`
- Branch: `main`
- Remote: `https://github.com/IT-Space-ltd/SpaceNetMon.git`
- This handover was added in `c5d8594 docs: add autonomous hardening handover`; use `git log` for subsequent feature commits.
- Release GUI was most recently restarted as PID `2353474` from `./target/release/spacenetmon`; verify `pgrep` before relying on that PID.
- No running privileged `spacenetmond` process was observed in the last check. The GUI release restart does **not** update or restart an installed privileged daemon.

## Git/auth workflow

- Push with the existing plaintext Git credential store, without printing it:

```bash
git -c credential.helper=store push origin main
```

- Commit identity used in this session:

```bash
git -c user.name="Devin" -c user.email="158243242+devin-ai-integration[bot]@users.noreply.github.com" commit ...
```

- Do not use `/home/szefi/Documents/api-key.txt`; it is for another project and is not a valid GitHub token.

## Autonomous sequential task queue

`.devin/SpaceNetMon-Task.md` is the authoritative remaining-requirements queue. Use `.devin/taskloop.sh --once` or `--all`; it selects one row, generates a strict prompt, and invokes a command-line coding agent. There is no parallelism: one task at a time, serial cargo/test environment, and heavyweight commands must use `.devin/run-capped.sh`, which fail-closed enforces a user systemd cgroup `MemoryMax=4G`; nested invocations execute inside the already-active capped cgroup rather than escaping into sibling scopes. Agent scopes are named so journalctl can detect cgroup OOM termination; memory-killed agents are restarted automatically up to three times by default. Every task commit must have a detailed body listing implementation, files/areas, verification, platform limits, and remaining caveats; terse one-line task commits violate the queue contract. Quality gates are QL01-QL05 and must run after implementation rows. See `.devin/README.md` before modifying the workflow.

## Routine verification/release loop

Use this after each coherent increment:

```bash
cargo check --workspace
cargo test --workspace --no-fail-fast   # or targeted tests while iterating
cargo build --release
if pgrep -x spacenetmon >/dev/null; then pkill -x spacenetmon; sleep 1; fi
nohup ./target/release/spacenetmon >/tmp/spacenetmon-release.log 2>&1 &
```

Useful targeted checks:

```bash
cargo test -p snm-app
cargo test -p snm-daemon --no-fail-fast
cargo check -p snm-fw --target x86_64-pc-windows-gnu
```

Windows-target `cargo check -p snm-fw -p snm-core --target x86_64-pc-windows-gnu` passes. A fresh full `snm-daemon` Windows cross-check currently cannot compile the transitive `ring` build script because `x86_64-w64-mingw32-gcc`/MinGW headers are unavailable in this Linux container; do not claim fresh daemon Windows compile evidence until that toolchain exists.

## Recently completed work

### TLS parser hardening and compile-time feature gate (TL02)

- TLS-19: `tls_proxy.rs` now carries deterministic proptest regression coverage for the HTTP/1.1 stream parser, HTTP/2 frame/header-block/HPACK-adjacent filtering logic, and TLS ClientHello record parser. The bounded deterministic corpora cover arbitrary/mutated bytes, truncation, malformed lengths, invalid UTF-8, oversize heads/header blocks/handshakes, fragmented input, chunk/body boundaries, continuation mismatches, and repeated determinism/no-panic checks; deterministic tests additionally exhaust every nonempty two-record ClientHello fragmentation boundary.
- Wrong-hostname and expired upstream certificates are generated as otherwise valid leaves signed by a test CA and rejected by the real platform-verifier path. Transparent-flow tests prove both documented policies: fail-open uses the direct pass-through connection (proved by a plaintext marker that could not have traversed an intercepted TLS session) and fail-closed ends the flow without upstream data (EOF or TCP reset; a read timeout or forwarded bytes fail the test). A forced TLS 1.2 downgrade positive/negative pair proves certificate/hostname validation is still enforced at rustls's lowest supported upstream protocol version; TLS 1.0/1.1 are not implemented by rustls.
- P-08: `snm-daemon` now has a default-enabled `tls-inspection` Cargo feature. `--no-default-features` omits `tls.rs`'s real CA/proxy implementation, `tls_proxy.rs`, the scoped QUIC classifier, and the optional `rcgen`/`rustls-platform-verifier`/`hpack-patched` dependencies while keeping `tls_redirect.rs` cleanup/recovery compiled. The replacement `tls_disabled.rs` preserves stored disabled configuration, rejects enablement/export/rotation explicitly, reports `implementation_available=false`, and removes stale redirection artifacts when recoverable.
- `TlsInspectionStatus.implementation_available` is serialized over IPC with missing-field default `true` for backward compatibility with pre-feature-gate daemons. The Firewall/TLS panel disables its controls and explains the unavailable build when false; connection detail rows report the daemon-build limitation rather than a misleading off/not-inspected state.
- Verification for the completed row: `cargo fmt --check`, `cargo check --workspace`, 63/63 focused `tls_proxy` tests, feature-off `cargo check -p snm-daemon --no-default-features` plus 2/2 focused feature-off tests, 2/2 app connection-TLS tests, workspace tests 357 passed/0 failed/5 ignored with one test thread, `.devin/check-static.sh` PASS, `cargo check -p snm-fw -p snm-core --target x86_64-pc-windows-gnu`, and `cargo build --release` all passed; the release GUI was restarted as PID 2353474. A fresh full daemon Windows cross-check remains environmentally unavailable because the MinGW C toolchain/headers are absent.
- Small clippy/static-gate maintenance changes are included: a type alias for the DNS socket PID cache, a collapsible-if cleanup in firewall DNS-bypass refresh, and a DNS-coalescing test timing adjustment. QUIC/HTTP3 scope behavior and Linux TLS application/forwarded-device semantics were not changed.

### TLS inspection visibility and legal boundary (TL01)

- The daemon now records a bounded per-flow TLS decision history: `TlsProxyStats::record_flow` keeps the newest `MAX_TLS_FLOW_RECORDS` (512) `snm_core::TlsFlowDecision` entries (remote `ip:port`, host, port, inspected/blocked/passed-through state, detail, unix-ms time), updated in place when a flow's decision finalizes. `TlsInspectionStatus.recent_flows` ships the list over IPC so the app can correlate rows instead of guessing.
- The connection sidebar now reports real per-connection TLS state: recorded decisions win (matched by `remote` first, then normalized host+port); otherwise it states the true scope outcome — never-intercept pass-through, out-of-scope pass-through, in-inspect-scope with no recorded decision (explicit CONNECT only vs transparent-active variants), block-scope-with-no-decision, listener/unconnected sockets, and UDP rows (QUIC decisions are deliberately not recorded as flows because UDP socket-table rows carry no remote endpoint to correlate).
- The tray icon gets a top-left teal magnifier overlay plus "· TLS inspection on (scoped)" in the tooltip and the quick panel protection row whenever a running proxy reports enabled inspection — wired into both the Linux ksni backend and the native `tray-icon` backend. The badge marks the feature on, not every connection intercepted.
- A once-per-day durable `firewall` event is logged when the local CA enters its expiry-warning window; the stored TLS status is cleared when the daemon reports a status error so indicators cannot go stale.
- TLS-18 resource measurement is a real reproducible test (`tls_proxy_idle_budget_100_connections`, Linux-only /proc): a pure-proxy child process is measured externally while the parent hosts echo + 100 idle CONNECT tunnels — currently ~22.9 MB RSS delta and ~0.000 idle CPU fraction in a debug build, under the 30 MB / 0.5%-of-one-core budget. To reach that, `tunnel()` no longer blocks the per-connection handler thread: both copy directions run on detached 256 KiB-stack `tls-tunnel` threads so the handler's already-touched stack pages are freed instead of staying resident for each idle tunnel (~57 MB before).
- TLS-20: README states the legal boundary — inspection only on systems/networks the operator owns or administers, scoped forwarded/transparent enrollment only for devices they may manage, and informing affected users where required.

### Catalog surfacing in adblock/tray/notifications (CT02)

- Adblock query-log rows gained two display-time-resolved columns: "Known as" (queried domain → offline catalog display name + category, bounded `domain_catalog_cache`) and "Asked by" (asking application → catalog display name + category with the technical process name kept, or the raw process name; `· name only` marks name-only matches). Both columns are `—` when nothing is known; nothing is fabricated.
- The daemon records raw client facts only. `snm-dns` `QueryLogEntry` carries `client_addr`/`client_pid`/`client_process_name`/`client_exe`; on Linux the client socket is attributed through `/proc/net/{udp,udp6,tcp,tcp6}` socket-inode → `/proc/<pid>/fd` → `/proc/<pid>/exe` (`SCM_CREDENTIALS` does not exist on IP sockets). Resolution is lazy: `query_log_records(mode, result)` gates it so `BlockedOnly` (the default) resolves only for blocked queries and `Off` never resolves; a 3 s TTL 512-entry cache (including misses) bounds the `/proc` scans. Non-Linux records address only.
- Notifications (blocked flows, program-changed, waiting prompts, blocked-domain requester, connection-log/alert text) use `catalog_process_notification_label` → "Display Name (procname)"; tray quick-activity top-app rows already used catalog labels, and tray blocked rows now resolve process/domain display names the same display-time way.
- CAT-08: built-in "System updates"/"Time sync" rules are derived from a shared `snm_core::builtin_service_rule_seeds` table keyed by OS whose entries name their backing catalog service entry; the Firewall tab group rows expand `builtin_group_catalog_entries` into a `covers …` domain list, and a snm-app test keeps seed domains aligned with catalog identifiers. Seed v2 added `ports.ubuntu.com`/`dl.fedoraproject.org`, named the macOS Apple update seeds, and added new catalog entries `apple-update` + `ntp-pool` (rebuilt `assets/catalog*.sqlite`). Migration dedups on (group, destination, ports, protocol) so legacy positional ids do not duplicate renamed seeds.
- CAT-14: user notes/overrides already flowed into the prompt (`catalog_prompt_line_with_note`) and the rule list (`firewall_rule_user_annotation` "user catalog:" notes); `CatalogMatch.user_overridden` now flags override-sourced fields and prompt lines append "· name/details edited by you" so user edits are never presented as verified catalog provenance.
- CAT-12/CAT-13 hold: every catalog lookup happens in the GUI at display/notification time through session caches; the daemon ships raw facts only and no catalog path performs network I/O.

### Opt-in DNS-bypass protection (AB01)

- `DnsBypassConfig` (`snm-core`) is an opt-in, default-off firewall config carrying `enabled`, `block_public_doh` (default on), and ≤32 canonical destination `exceptions` (`MAX_DNS_BYPASS_EXCEPTIONS`). `WELL_KNOWN_DOH_ENDPOINTS` (128 dedicated-resolver IPs/CIDRs) and `WELL_KNOWN_DOH_DOMAINS` (28 bootstrap hostnames) are bounded bundled lists, documented as best-effort and never comprehensive.
- Linux renders the rules inside the existing `inet spacenetmon` output chain (`render_dns_bypass_firewall` in `crates/snm-fw/src/linux.rs`): established/related + `oifname lo` accepts stay first, essential-DNS upstream destination accepts on ports 53/853 are suppressed while enforcement is active, then `meta mark 0x53444e53` (`DNS_BYPASS_UPSTREAM_MARK`) accepts the daemon resolver's own upstream sockets, user exceptions accept `{tcp,udp} dport {53,853}` per destination, aggregated `snm_doh_ipv4/6` interval sets reject `{tcp,udp} dport 443`, and the tail rejects `tcp/udp dport {53,853}`. The whole section sits in the threat-drop band — after high-priority user rules, before normal-priority rules — so broad allows cannot shadow it. `reject` (not drop) fails clients fast so they fall over to loopback.
- Safety gate: the rejects render only while `dns_bypass_local_dns_ready` holds — `AdblockManager::resolver_running()` AND `snm_dns::system::system_dns_points_to_loopback()` (resolvectl status parse, /etc/resolv.conf fallback; false on non-Linux). `DaemonState::sync_dns_bypass_runtime` probes it on load, on SetAdblockEnabled/SetEncryptedDnsConfig/SetEncryptedDnsCaptivePortal/SetFirewallDnsBypass IPC, on the ~30 s maintenance cadence, and in `disable_all`; a transition re-renders the ruleset. An enabled-but-unverified opt-in stays stored-but-unenforced with an explicit status warning — the feature can never sever client DNS.
- The resolver marks its upstream sockets with SO_MARK while the opt-in is stored enabled (armed before the rejects can appear): `FilterRuntime::dns_bypass_upstream_mark`, `connect_tcp_upstream` (socket2 pre-connect mark) and `apply_upstream_mark` (UDP). DoT port-853 TCP connects are marked; DoH port-443 upstreams and plaintext upstreams are covered by the essential-upstream accepts plus the mark. `snm-dns` gained a Linux-only `socket2` dep.
- Resolver-side DoH blocking uses a third dedicated `doh_bypass_index` (pseudo-list `u32::MAX - 1`, origin `FilterRuleOrigin::DnsBypass`): blocked while enforcement renders, ordered after Personal allows but before Safety/subscription allows, so only an explicit user allow exempts a DoH bootstrap name; it stays active while adblock is paused and is emptied with enforcement. TLS block reasons label it "DNS-bypass".
- Daemon: `SetFirewallDnsBypass` IPC, `FirewallManager::{set_dns_bypass,set_local_dns_ready,dns_bypass_active,doh_bypass_*}` sync methods, `dns_bypass_{enabled,active,exceptions}` status fields, Linux warnings (bounded-list honesty + gated-off explanation), non-Linux stored-unenforced warning, `requires_safe_apply` includes the opt-in, and `disable_all` clears the mark/index and removes the table.
- App: `dns_bypass_{enabled,block_doh,exceptions}` DB settings, a resync worker (`start_dns_bypass_sync_worker`) mirroring the threat worker with last-sync recovery, controls in Settings → Adblock lists encrypted-DNS panel and Firewall → Encrypted DNS card, per-state status text, event log entries, and updated help/phase-boundary text.
- Windows/macOS: config is validated/persisted and reported stored-but-unenforced; no packet rules are claimed.
- Known caveats: host output only (routed devices unaffected); the DoH list covers dedicated resolver addresses of major providers only — other DoH endpoints, relays, VPNs, and non-standard ports still bypass; exceptions are destination-scoped, not per-application.

### Documentation alignment (DOC01)

- `REQUIREMENTS.md` no longer calls firewall enforcement a v1 non-goal. It now has an "Enforcement daemon and platform status" section distinguishing implemented Linux nftables/NFQUEUE/TLS enforcement, partial or path-scoped behavior (domain threat enforcement scope, hostname-correlation gaps, scoped Initial-classification QUIC gating, whole-connection HTTP/2 blocking, source-scoped forwarded devices, userspace per-application attribution), and compile-only unvalidated Windows WFP/macOS pf backends. Remaining non-goals are listed explicitly.
- `README.md` daemon section updated: firewall enforcement, Ask prompts, per-application rules, hit counters, threat sets, and TLS inspection are described as implemented on Linux; only kernel-level DNS-bypass redirection remains later-phase work.
- `AGENTS.md` snm-fw description updated to reflect Linux enforcement with compile-checked Windows/macOS backends.

### UI consistency and overview affordances

- Replaced stock Slint buttons/combo boxes in the main and firewall UIs with shared opaque `AppButton`/`AppComboBox` controls from `crates/snm-app/src/controls.slint`; interface and rule-choice popups use the opaque theme surface rather than translucent backgrounds.
- Toolbar/detail/table/firewall action controls now share the same control color tokens while preserving semantic text/border colors.
- Top-apps overview rows include resolved application icons. Top-destination rows and country map rows include country flags from the bundled sprite when offline GeoIP data is available.
- Details and contextual-help side panels use opaque surfaces; the Favorites row Remove button is explicitly centered in its fixed-height row.
- Fixed the Linux legacy tray right-click menu: raw XInput outside-click dismissal now hit-tests the actual registered popup window geometry before using the fallback rectangle. The previous fallback still described an obsolete 224x56 menu while the real popup is 292x486, so clicks inside most rows closed the menu before activation. Panel dismissal uses the same actual-window hit test. The legacy menu no longer relies on override-redirect focus-loss events, which are flaky under mutter/XWayland; outside clicks and Escape are handled through raw XInput instead. In-app Slint context menus explicitly close before invoking row actions. Verified with synthesized X11 input that both a table context-menu action and the tray “Open Firewall tab” row activate rather than merely dismissing the menu.

### UI/notification settings

- `aeb2b1b` reorganized Desktop notification settings into Delivery & privacy, Security alerts, Firewall, and Adblock & protection sections.
- `bcfedf3` equalized notification row widths by giving cards a common 320px base width before stretching; strengthened off-state switch visibility.
- `96d0ba6` replaced threat-indicator row action buttons with centered compact custom `TableActionButton` controls; Enable/Disable and Remove now have clear state/destructive coloring.

### TLS inspection correctness

- `c00a2b6` fixed the generated HTTP/1 403 response `Content-Length` (39, not 40).
- `78c87b0` hardened HTTP/1 request parsing:
  - duplicate/conflicting or malformed `Content-Length` stops metadata parsing instead of desynchronizing pipelined requests;
  - valid token methods containing punctuation such as `M-SEARCH` are accepted.
- `15bff29` shared token-method validation with HTTP/2 and rejects duplicate pseudo-headers instead of silently choosing the first.
- `606b459` exposes in TLS status that application-scoped and forwarded-device entries are stored but **not enforced**.
- `3f85e23` reused validated upstream TLS connections.
- `65b3f6e` enforced fail-closed behavior when no valid CA/leaf issuer exists.
- `b5dd8cb` implemented fail-open fallback for transparent upstream validation/connectivity failure while preserving unconsumed client bytes.
- `0284ed2` made CA expiration explicit using signed day arithmetic.
- `6de0c56` cleans stale TLS nftables redirection/QUIC controls on startup and uninstall.

### Linux TLS application-scope enforcement

- Application-scoped TLS entries are now enforced for locally attributed Linux TCP processes in both the explicit CONNECT proxy and transparent interception path. Linux attribution correlates the accepted socket tuple through the kernel socket table and `/proc/<pid>/exe`; canonical executable identity is passed through scope decisioning into leaf issuance. Unidentified processes do not match application scope.
- TLS application identity now reuses the firewall prompt process model: `TlsApplicationIdentity` carries the canonical interpreter executable plus the resolved canonical script path for recognized interpreters (python/node/ruby/perl/php/lua/deno/bun/pwsh; `-m`/`-c`/`-e`/`--eval` forms have no pinnable script identity and match only interpreter-only entries). Scope entries optionally carry `application_script` plus SHA-256 pins (`application_sha256`, `application_script_sha256`); the executable pin is hashed through `/proc/<pid>/exe` so it binds the running inode, and a changed or unhashable pinned program simply falls outside the entry — TLS has no re-prompt path. Script resolution and hashing only run when an enabled application entry requires them, so path-only configurations keep the previous cheap attribution.
- Leaf issuance independently rechecks application scope and never-intercept constraints before signing. Leaf cache keys include application identity when an application-scope entry is relevant, preventing a cert cached for one process context from being reused for another.
- Transparent redirection validation and Linux nftables port ranges now accept explicitly ported application scopes. nftables still redirects all local IPv4/IPv6 TCP traffic on those ports; the proxy then enforces per-process scope and passes nonmatching applications through. This is not kernel-level per-application redirection.
- The Firewall/TLS UI edits comma-separated inspected application executable paths on port 443, with `executable | script` syntax for script-pinned entries. Paths are canonicalized and must exist as files; content-hash pins remain expert daemon configuration only. Windows/macOS entries remain stored but explicitly unenforced pending platform process-attribution implementations.

### Linux dual-stack transparent TLS redirection

- Linux transparent TCP redirection now covers both IPv4 and IPv6. The inet-family nftables output chain has family-specific upstream-mark bypasses and redirects, and original-destination recovery uses `SO_ORIGINAL_DST` for IPv4 plus `IP6T_SO_ORIGINAL_DST` through `SOL_IPV6`, including IPv6 scope IDs.
- The loopback proxy listener now binds the same TCP port on both `127.0.0.1` and `::1`; listener shutdown waits for both accept loops. Transparent redirection is not partially enabled when the IPv6 loopback listener cannot be bound: fail-open mode keeps the explicit CONNECT proxy active and reports the transparent-specific failure, while independent QUIC/HTTP3 blocking can still be installed. Fail-closed configuration treats the missing dual-stack listener as a startup error.
- Namespace integration coverage verifies IPv4 and IPv6 non-TLS pass-through to the original destination, IPv6 application-scoped blocking through local process attribution, QUIC-only installation, and the no-partial-redirection behavior when the IPv6 listener port is occupied.


### Linux forwarded-device transparent TLS inspection

- `forwarded_devices` now means exact IPv4/IPv6 source addresses or network-base CIDRs, at most 64 entries, each optionally carrying `| if=<interface>` and/or `| mac=<aa:bb:cc:dd:ee:ff>` pins. Hostname entries, invalid prefixes, non-network-base CIDRs, invalid qualifier keys/values, and the same normalized network enrolled twice (even with different pins) are rejected. The Firewall/TLS UI edits comma-separated entries, canonicalizes them including pins, and continues to preserve unrelated expert TLS configuration.
- On Linux, when transparent redirection is active, forwarded traffic from those source addresses/networks is redirected in a dedicated nftables NAT prerouting chain for the explicitly bounded TLS scope ports. Entries sharing the same `if=`/`mac=` pin pair collapse into one rendered source set; the pins add `meta iifname`/`ether saddr` matches to the prerouting redirect, the wildcard-listener input guard, and the forwarded QUIC gate, so an identical source address arriving through the wrong link-layer path stays outside inspection. Because prerouting `redirect` rewrites to the inbound interface address rather than loopback, the proxy uses a separate ephemeral transparent-only wildcard listener for the required address families. The generated table includes an input guard so only configured sources can reach that ephemeral port, and the application layer independently closes any connection without NAT original-destination state, so the wildcard listener is not a direct CONNECT proxy.
- Forwarded interception supports the same domain/action/never-intercept/pass-through/HTTP metadata pipeline as local transparent interception. Forwarded flows deliberately cannot match application-scoped TLS entries because they are not locally attributable processes. Source entries remain network-layer scoping, not spoof-proof device identity: the interface/MAC pins tighten the link-layer path but a MAC pin on a multi-hop network matches the last-hop router, and the Linux status surface only advises — it reports unpinned address-only entries, pinned interfaces that do not currently exist, and MAC pins that disagree with the live ARP/IPv6 neighbor table without changing enforcement.
- If the required forwarding listener cannot be bound, forwarded-device redirection is not partially installed. Fail-open mode keeps local/explicit proxying active with an explicit diagnostic; fail-closed mode treats it as startup failure. Windows/macOS entries remain stored but explicitly unenforced.
- Source-scoped forwarded UDP/443 QUIC long-header packets are queued to the same scoped classifier when QUIC gating and forwarded-device inspection are active. It remains a domain-scoped first-flight gate, not HTTP/3 interception.
- Routed namespace integration coverage creates separate client/server network namespaces and verifies IPv4 and IPv6 forwarded non-TLS traffic pass through the proxy to the original destination, configured-source UDP/443 is rejected while an unconfigured source still reaches a UDP echo server, an unconfigured TCP source is not redirected, and the forwarded transparent-only listener does not answer direct CONNECT use.

### Firewall backend correctness/visibility

- `a7879f6` rejects invalid Windows hostname rules instead of leaving them dormant.
- `2e36a5c` added accurate macOS/Windows system policy projections in ruleset preview.
- `4fccdab` includes essential DNS upstreams in Linux ruleset preview.
- Earlier important fixes:
  - Windows backend reports `windows-wfp`, macOS `macos-pf`.
  - Windows receives full input policy; `Reject` is explicitly unsupported because WFP cannot emit TCP reset/ICMP unreachable at ALE layers.
  - Windows transaction abort/commit-failure paths clear rolled-back filter IDs.
  - Windows condition payload memory is boxed/stable while WFP copies it.
  - macOS rejects user-scoped non-TCP/UDP rules because pf user matching only applies to sockets.
  - Shared firewall rule precedence is encoded in Windows WFP weights and macOS pf rendering.

### Firewall hit counters

- Linux generated nftables user rules now carry stable hashed `snm-rule-v1-*` comments and anonymous counters. The daemon reads `nft --json list table inet spacenetmon` every ten seconds while active (accelerated to one second while ordinary `Once` rules are installed), aggregates DNS/LAN-expanded lines back to logical rules, handles counter resets across rule reapplication, persists the kernel-counter baseline atomically with hit metadata so daemon restarts do not replay old packets, throttles periodic hit-metadata persistence to at most about once per thirty seconds, and exposes hit counts/last-hit values in the firewall Rules table. Rule replacement/import/rollback cannot rewind monotonic hit metadata for a rule id.
- Per-application Linux rules cannot use the kernel counter alone because the NFQUEUE verdict may `NF_REPEAT` for a nonmatching executable. Their hits are instead counted only after exact userspace executable/script path and hash attribution; this covers outbound TCP/UDP only.
- Windows WFP and macOS pf hit counters remain unimplemented and are explicitly called out as backend limitations.
- Kernel counters count packet/rule matches, not unique application connections. nftables availability or external table destruction can make them best-effort rather than complete historical auditing.

### Threat-list numeric firewall and domain-path enforcement

- Threat-indicator enforcement is opt-in (`threat_firewall_enabled`, default off) in Settings → Threat intelligence. The GUI worker watches the blacklist revision and synchronizes a coherent enabled-row snapshot while holding the app database mutex; usage-count updates deliberately do not trigger resynchronization. A default-off install does not probe the daemon just to clear nothing, but once an enabled snapshot is accepted the app records that fact so a failed/disable-interrupted transition back to off is retried across restarts rather than leaving stale enforcement behind.
- Numeric `ip`, `cidr`, and `ip:port` indicators are kernel-firewall-enforced. They are canonicalized, deduplicated across sources, capped at 100,000 raw entries, and sent as one bounded full-replacement typed IPC snapshot. Enabled domain rows are canonicalized/deduplicated with a separate 500,000-row/24 MiB canonical-byte cap and are included in the same snapshot; rows accepted by the importer but rejected by the stricter enforcement canonicalizer are skipped rather than failing the whole feed. The daemon validates and persists the last accepted snapshot in its policy database, so enforcement survives GUI restart/closure until explicitly changed.
- Linux renders nftables named sets rather than one rule per indicator. Exact IPs and CIDRs are converted to host/network objects and aggregated with `ipnet::IpNet::aggregate` before rendering because nftables interval sets reject overlapping raw elements; aggregation preserves the same covered address union. IP:port indicators generate concatenated address+port sets matched for both TCP and UDP because the existing matcher is transport-agnostic.
- Numeric enforcement covers local outbound host traffic, new inbound host traffic, and routed/forwarded traffic, with the firewall's existing connection-tracking boundary: already-established connections can continue until they close. Essential DNS upstreams remain first for host output (existing behavior), high-priority host user rules are explicit local exceptions, and numeric threat drops then precede normal-priority host rules. Routed threat drops are installed independently of the separate forwarding accounting/policy feature; host rules do not apply to routed traffic, but explicit opt-in routed source exceptions now exist (FW02, below). Inbound threat drops follow explicit user inbound rules, so those rules remain inbound exceptions; established/related input is already accepted before them. Windows enforces a bounded subset via per-entry WFP drop filters (FW03, below) and macOS enforces via pf tables (FW05, below); both state their limits in UI/status warnings.
- Domain indicators use exact-name-plus-subdomains semantics, matching the application-side detector. The daemon compiles them into a threat-owned FST index independent of adblock subscriptions, so adblock reloads cannot erase them and pausing adblock does not disable threat enforcement. When the firewall master switch and threat enforcement are enabled, the shared resolver/TLS runtime blocks those names and matching CNAME targets on active daemon-controlled paths. Built-in safety and personal adblock allows are explicit exceptions; subscription exceptions do not weaken threat blocks. Disable/rollback state is reconciled in the daemon maintenance loop, and the namespace IPC test verifies that `TestDomain` reports a `ThreatIntel` block while enabled and returns to forwarded after the snapshot is cleared.
- Domain enforcement is deliberately path-scoped rather than a claim of universal hostname enforcement. The daemon does not start or take over system DNS solely because threat domains exist: the resolver must already be active for adblock or encrypted DNS, or TLS inspection must be active for inspected SNI/HTTP-host enforcement. Direct-IP connections, clients using other DNS resolvers, routed devices whose DNS does not pass through the daemon, non-inspected protocols, and hardcoded-IP traffic remain outside domain enforcement. Domain indicators are not rendered into kernel IP sets because DNS-answer correlation cannot reliably beat the first connection after a resolution.
- Hostname-scoped firewall rules now also receive short-lived address correlations from TLS inspection after the upstream certificate chain and hostname have validated. Plain SNI/HTTP Host strings are deliberately not enough evidence because they are attacker-controlled; pass-through-only TLS therefore does not create correlation. These observations use a five-minute bounded lifetime rather than pretending to know a DNS TTL. Changed snapshots are now applied synchronously before the triggering DNS response or validated TLS flow proceeds (see "Synchronous hostname correlation (DNS01)"), so the former first-connection race is closed for daemon-observed answers; bypassed resolvers and direct-IP traffic remain unfinished.
- The hit-counter reader now queries only the owned input/output chains rather than the whole table so periodic scans do not serialize large threat sets. Routed namespace coverage verifies malformed snapshot rejection, active status/counts, IPv4/IPv6 exact-address drops, IP:port drops, overlapping exact/CIDR input, forwarded IPv4 drops without activating the forwarding policy feature, clearing the synchronized sets, and renderer precedence.
- Per-indicator threat-hit attribution (FW01): nftables 1.0.x cannot count hits per set element at feed scale (verified empirically — anonymous element counters are rejected, and named-counter maps need one kernel counter object per element with no `expr map` lookup statement in the 1.0.9 grammar), so threat drop rules render as fail-closed `queue num 105/106/107` verdicts; the kernel still drops queued packets when no listener is bound, verified in `unshare -Urn`. `crates/snm-daemon/src/threat_hits.rs` binds the three direction queues (nonfatal on failure — attribution is lost but enforcement continues), correlates each queued packet to covering synchronized indicators through a userspace index (exact-IP hash map, longest-prefix CIDR B-tree, IP:port map), verdicts Drop, emits bounded blocked-history events, and accumulates `(kind, canonical value)` hit deltas drained through `FirewallDaemonStatus.threat_indicator_hits` on every status poll. The app maps canonical values back to enabled feed rows via `security::threat_indicator_key` over the full blacklist and batches `usage_count`/`last_used` updates in one transaction (`Db::record_blacklist_indicator_uses`). Caveats: covering-indicator rather than exact-element attribution for overlapping CIDRs, first-packet-per-flow attribution, queue depth 256 under burst, and no Windows/macOS equivalent.
- Routed threat source exceptions (FW02): routed drops now live in a dedicated jumped regular chain `snm_threat_forward` so `ThreatFirewallConfig.forward_exceptions` (≤64 `network [| if=<interface>] [| mac=<aa:bb:cc:dd:ee:ff>]` entries sharing the TLS forwarded-device grammar, parsed into the renamed shared `ForwardedSourceEntry` type) can render early `counter return` rules before the queue-107 verdicts. Exceptions skip only the threat drops — they cannot become terminal `accept`s that would bypass the configured forwarding Drop/Reject policy tail — and never affect local outbound/inbound enforcement. The app edits them via the `threat_forward_exceptions` setting ("Routed exceptions" field in the threat-intelligence panel), the threat-sync worker includes the setting in its resync key, the daemon reports the count via `FirewallDaemonStatus.threat_firewall_forward_exceptions`, and Linux status advisories flag unpinned/missing-interface/MAC-on-network misconfiguration. Windows enforces the exception subset described under FW03 below; macOS enforces the source/interface subset as `pass in ... to ! self` rules while skipping `mac=` pins fail-closed (FW05). Namespace coverage `netns_routed_threat_forward_exceptions_bypass_only_configured_sources` proves configured plain and `if=`+`mac=` pinned sources bypass only the threat drop while unconfigured and missing-interface-pinned sources still drop, and that an enabled Drop forwarding policy still terminates excepted sources.
- Windows WFP numeric threat enforcement (FW03): the daemon now passes `threat_firewall` to the Windows backend. `crates/snm-fw/src/windows_plan.rs` is a host-independent planner (unit-tested on Linux) that turns `ThreatFirewallConfig` into concrete filter descriptions — WFP has no set object, so aggregated indicators become one drop filter per direction (ALE connect = remote destination, ALE recv/accept = remote source, IPFORWARD = destination) plus IP:port peer/destination-port pairs, capped at `MAX_WINDOWS_THREAT_INDICATORS` = 8192 aggregated entries with truncation reported through `WindowsThreatDiagnostics` into daemon status warnings. Filter weight bands reproduce the Linux precedence: essentials > high-priority rules > outbound threat drops > normal rules outbound, and all user rules > inbound threat drops > services > input policy inbound; routed exception permits outrank forward threat drops. Deterministic RFC-4122-shaped `filterKey`s (FNV-1a) and a recorded filterId→owner map (`filter_hit_owners`, covering rule/policy/threat filters) provide the correlation substrate for a future WFP classification-net-event hit-attribution subscriber; no hit counters exist on WFP, so per-indicator attribution stays Linux-only. Routed exceptions render as IPFORWARD permit filters only while the forwarding tail accepts (rendering them under the Drop policy would wrongly bypass the policy drop; on Linux they are dead code there); `if=` pins resolve to the ingress `INTERFACE_INDEX`, `mac=` pins and unresolvable interfaces skip the permit fail-closed instead of broadening it. User-rule weights were re-tiered from a flat 1000+ band to priority bands (3M high / 1M normal) so threat drops sit in the right precedence slot. ALE layers classify per-flow like the Linux `ct state new` boundary, but IPFORWARD classifies every routed packet, so established forwarded flows are dropped on Windows too (stricter than Linux's established/related accept — fail-closed). The backend remains compile-checked only (`cargo check -p snm-fw --target x86_64-pc-windows-gnu`); no Windows runtime validation exists in this environment.
- Windows Ask/Reject/script-scope resolution (FW04): `windows_plan.rs` gained `windows_rule_support`, the host-independent contract shared between daemon edit-time validation and the WFP apply path. Outbound `Reject` rules are now enforced as `FWP_ACTION_BLOCK` at ALE connect layers — ALE classification runs inside the caller's connect/sendto call, so the block fails the socket call synchronously, which is the strongest refusal userspace WFP can express (no RST/ICMP needs to be emitted, and no packet reaches the wire). Inbound/Both `Reject`, Ask mode, `Prompt` rules, script scope (`program_script`/`program_script_sha256`), and `Once`/`UntilAppExits` lifetimes still fail explicitly — now at edit time (`FirewallManager::validate`) for enabled rules that would render, not only at apply. `program_sha256` pins were silently ignored before; `windows_program_pin_error` now verifies the on-disk executable hash at each apply, and an unverified pin leaves the rule unenforced with a `WindowsWfpFirewall::rule_warnings` status warning instead of silently broadening to a path match (apply-time check only, documented TOCTOU gap). `snm-fw` gained a `sha2` dependency for the host-independent hashing helper.
- macOS pf enforcement parity (FW05): `crates/snm-fw/src/macos.rs` grew the same host-independent plan/render split used by `windows_plan.rs`. `plan_macos_threat_enforcement` turns `ThreatFirewallConfig` into pf table definitions and verdict lines: pf tables hold addresses only, so aggregated IP/CIDR indicators render as `table <snm_threat> persist` while `ip:port` indicators render as per-port tables `<snm_tp_<port>>` bounded at `MAX_MACOS_THREAT_IPPORT_PORTS` = 256 distinct ports with truncation reported through `MacosApplyDiagnostics`. Because pf evaluates both legs of routed traffic, all host rules, inbound services, and essential-DNS upstream allows now scope with `from self`/`to self`; outbound threat drops stay unscoped so they also cover routed egress, while inbound drops use `to self`. Drop lines sit between the high-priority and normal user-rule bands outbound and after all user rules inbound, mirroring the Linux precedence. Routed source exceptions render `pass in quick [on iface] from NET to ! self keep state` only while the forwarding tail accepts (under Drop/Reject they are skipped fail-closed and reported), `if=` pins become `on <iface>` ingress matches, and `mac=` pins are skipped fail-closed because pf cannot match link-layer source addresses on routed traffic. The forwarding tail renders `block drop|return in quick all from any to ! self` labels `snm-fwd-drop`/`snm-fwd-reject` when enabled. Every user-rule line carries `label "snm-rule-v1-<tag>"` in the shared `firewall_rule_counter_tag` namespace; `MacosPfFirewall::rule_label_counters` harvests `pfctl -a <anchor> -s labels` via `parse_pfctl_label_counters` into the daemon's generalized kernel-counter path (now `any(linux, macos)` over a new `FirewallExecutor::kernel_rule_counters` trait method), feeding hit counts and `Once` expiry — `Once` is now allowed on macOS while `UntilAppExits` still fails. `macos_rule_support` is the edit/apply-time contract: Prompt, UntilAppExits, and program/script/sha256 pins fail with precise reasons. `render_pf_anchor` keeps its old signature for callers that only need host rules; `render_pf_anchor_full` returns `{text, diagnostics}` and is used by daemon apply/validate and the app preview (which notes that indicator values are not in the status payload). The anchor clear path now flushes tables too. Remaining caveats: per-indicator threat attribution is impossible (labels count per rule line — only aggregate `snm-threat-out`/`snm-threat-in` counters exist), zones are stored-unenforced and reported, and everything is compile-checked (`cargo check -p snm-fw --target x86_64-apple-darwin`) but never executed on macOS — including the `pfctl -s labels` parser and anchor/table lifecycle. The daemon's own cfg(macos) arms in `firewall.rs` are not compile-verifiable in this environment (`ring` needs a real Apple toolchain), so they were kept mechanical.

### Manual firewall rule lifetimes

- Linux manual `Once` rules are implemented. Expiry uses hits after a per-rule lifetime-adoption baseline, so changing an already-hit permanent rule to `Once` does not delete it before a new hit. Kernel-attributed ordinary rules expire after the first newly verified packet hit plus a one-second logging grace; the grace prevents the first blocked flow from losing exact attribution when the queue listener is removed. Per-application outbound TCP/UDP rules expire on the next daemon tick after exact userspace executable/script attribution because event and hit recording are synchronous. Expiry is near-real-time, not a hard single-packet or single-connection kernel guarantee.
- Linux manual `Until app exits` rules require exact program scope. The daemon scans `/proc` once per second while such rules exist and uses the same canonical executable/interpreter/script path and optional SHA-256 identity as enforcement. A rule remains installed when the application has never been seen; after a matching process is seen, the rule is removed when no matching process remains. Seen state is persisted in the firewall configuration wrapper, while running state is always rescanned, so daemon restarts do not treat PID reuse as application continuity.
- Windows rejects `Once`/`UntilAppExits` explicitly rather than storing silent no-op rules; macOS accepts `Once` (expiry is driven by pf label hit counters, compile-checked only) and still rejects `UntilAppExits`. The firewall editor and details rule dialog expose both choices; the editor validates that `Until app exits` has an application identity before IPC submission.
- Namespace integration coverage now verifies both kernel-hit `Once` expiry and natural exit of a hash-pinned Python script for `Until app exits`, in addition to unit coverage for baselines/process state. The explicit commands use `unshare -Urn env SNM_TEST_NETNS=1 target/debug/deps/ipc-<hash> <test-name> --nocapture` after `cargo test -p snm-daemon --test ipc --no-run`.

### HTTP/2 per-stream blocking (TLS02)

- `HttpStreamInspector` is now an active filter returning `InspectOutcome { forward, inject, close }` per input chunk instead of a passive observer; `copy_plaintext` takes a `CopyHook` (`Plain`/`Inspect`/`Splice`). HTTP/1 behavior is unchanged (whole-connection 403 + close).
- HTTP/2 request header blocks are buffered until END_HEADERS, decoded for inspection, then relayed verbatim while undiverged, re-encoded once a block was suppressed, or dropped when the stream is blocked. Blocked streams get a forged HEADERS `:status 403`+END_STREAM to the client; subsequent client DATA on them is dropped with injected connection- and stream-level WINDOW_UPDATE credit; RST_STREAM/WINDOW_UPDATE on them are dropped upstream, PRIORITY still forwards (legal on idle streams).
- Forged frames reach the client through an `Arc<Mutex<Vec<u8>>>` queue consumed by the upstream→client copy thread, which splices them only at `H2BoundaryTracker`-verified frame boundaries outside header-block sequences (it also flushes while idle via the existing 2 ms nonblocking-read spin).
- Post-divergence HPACK bridging uses `h2_encode_header_block`: static-table indexed or literal-without-indexing fields only, chunked into ≤16 KiB HEADERS+CONTINUATION frames, preserving END_STREAM and HEADERS priority fields and dropping padding. `H2_STATIC_TABLE` carries the correct RFC 7541 names (the vendored decoder table's index-15 name predates final RFC naming; decoding is unaffected but re-encoding needs the real name).

### Bounded TCP capture reassembly (CAP01)

- `capture.rs` now keeps a bounded per-flow TCP reassembly state (`TcpDirectionReassembly` per direction, ≤2048 flows, ≤16 KiB contiguous prefix, ≤16 buffered out-of-order segments/16 KiB, 300 s idle expiry, FIN/RST eviction). Metadata is extracted from the contiguous prefix rather than a single segment, so fragmented or reordered TLS ClientHello SNI, HTTP request headers (only parsed once the header terminator is present — no more mid-value truncation), and DNS-over-TCP answers still resolve.
- DNS-over-TCP responses are parsed from the reassembled length-framed stream on the `sport==53` direction, covering fragmentation and multiple messages per segment; consumed bytes are drained so long-lived DNS connections stay bounded. Unattributed or stream-untracked port-53 packets keep the previous single-segment parse.
- Out-of-order and mid-capture correctness: a direction's prefix is only declared unparseable when it is *anchored* by an observed SYN (so the prefix really is the stream start) or hits the 16 KiB cap; otherwise an earlier-arriving segment can still prepend. Byte attribution semantics are unchanged — wire bytes are counted per packet and no attribution is invented when no socket matches.
- Capture privilege is still per-launch OS elevation (pkexec/UAC/osascript respawning the same binary as a packet-only loopback relay helper); no persistent privilege packaging exists yet. Remaining CAP work: privilege packaging and stronger ambiguous unconnected-UDP attribution.

### Synchronous hostname correlation (DNS01)

- `FilterRuntime` now invokes a registered answer observer synchronously — outside the answer-cache lock — whenever recorded observations change the snapshot (`set_answer_observer`/`notify_answers_changed` in `crates/snm-dns/src/resolver.rs`; `record_batch` now reports whether the snapshot changed). The resolver records upstream A/AAAA answers before the response is sent to the client, and `record_validated_tls_answer` still runs only after upstream certificate/hostname validation, so a synchronous apply lands hostname rules in the kernel before the client's first connection after an answer instead of racing the 100 ms maintenance poll.
- `run_server_with_shutdown` registers the observer with a `Weak<Mutex<DaemonState>>` and uses `try_lock`: an uncontended callback snapshots and calls `firewall.update_dns_answers` on the recording thread; a contended one is skipped and covered by the existing 100 ms poll. This keeps resolver/TLS worker threads free of lock-ordering hazards — no record path blocks on daemon state.
- `FirewallManager::update_dns_answers` now coalesces: changed snapshots set `dns_apply_pending`, and enabled firewalls with hostname rules reapply at most once per `DNS_CORRELATION_APPLY_MIN_INTERVAL_MS` (100 ms); deferred snapshots stay pending for the next poll/observer call, and failed applies remain pending so they retry. Under hostile or pathological resolver churn this bounds `nft` respawn churn at the previous worst-case poll rate while removing the poll delay from the common path.
- Authoritative negative answers now evict stale correlations immediately instead of waiting for the original TTL: NXDOMAIN drops the name's whole entry; NODATA (NOERROR with no records of the queried family) drops only that family's addresses (`DnsAnswerCache::evict`, `AnswerFamily::{V4,V6}`). SERVFAIL and non-address query types never evict.
- Still uncovered and documented: clients resolving through other resolvers/bypassed loopback DNS, pass-through/never-intercepted TLS (no certificate validation exists on those paths), direct-IP traffic, and correlations recorded while another apply holds the state lock (deferred ≤ ~200 ms under sustained churn). Unauthenticated SNI/HTTP Host remains unusable as enforcement evidence.

### Dependency/security debt resolution (DEP01)

- `vendor/systemicons` is a stripped vendored copy of `systemicons` 0.9.13 (MIT): the Linux module and its `gtk`/`gio`/`glib` dependency stack were removed. Those dependencies were `cfg(target_os = "linux")`-gated *inside* systemicons while snm-app only enables the crate on Windows/macOS, so they were unreachable lockfile noise carrying the only unsound advisory (glib `VariantStrIter`, RUSTSEC-2024-0429). Windows/macOS code is upstream-derived; the vendored Windows path additionally fixes two deny-by-default `uninit_vec` issues (`Vec::with_capacity` + `set_len` → `vec![0u8; n]`), replaces `mem::transmute` ref→pointer casts with direct casts, and drops dead code. Cargo auto-includes the vendored crate as a workspace member.
- All direct `chrono` usage migrated to `time` (features `formatting`, `local-offset`, `macros`); format layouts and local/UTC semantics are preserved by tests. `time`'s `local-offset` carries the same latent localtime/env-mutation caveat chrono already had — the app's only runtime env mutations (`XDG_ACTIVATION_TOKEN`) are UI-thread and local-time formatting is unchanged in risk profile.
- `owned_ttf_parser` updated off the yanked 0.25.1 to 0.25.3 with `ab_glyph` 0.2.33 (0.25.1/0.25.0 were yanked because of an API break ab_glyph had to absorb).
- `.cargo/audit.toml` + `deny.toml` `[advisories].ignore` hold individually justified ignores for the eight remaining transitive-only unmaintained advisories (slint/zbus-5/netstat2 pinned; see "Known dependency/security debt"). `cargo audit --deny warnings` and `cargo deny check` now pass; lockfile shrank 749 → 716 crates.

### Static-analysis gate (QL01)

- `.devin/check-static.sh` enforces `cargo clippy --workspace --all-targets -- -D warnings` under run-capped and writes `.devin/STATIC.md`; SonarLint has no standalone local Rust CLI, so clippy-with-denied-warnings is the documented SonarLint-equivalent enforcement point. The gate passes with zero findings.
- The findings fixed to reach zero were all mechanical: `field_reassign_with_default` (struct update syntax), `too_many_arguments` (new `NftRenderRequest` and `MitmSpec` bundles replaced the `render_nftables_script_full_with_mode_*` wrapper chain), `result_large_err`/`large_enum_variant` (`Box<AdblockStatus>`, `Box<HttpStreamInspector>`, `Box<Http2StreamInspector>`), `type_complexity` (named aliases), `filter_next` → `find`, `collapsible_if` let-chains, `manual_is_multiple_of`, and `get().is_none()` → `!contains_key`. No suppressions were needed and no lint groups were disabled; all changes are behavior-preserving.
- Windows-target `cargo check -p snm-daemon` still emits pre-existing dead-code/unused-mut warnings for Linux-only transparent-TLS functions called only under `#[cfg(target_os = "linux")]`; these are rustc (not clippy) warnings on a non-gated target and were left as-is.

### Memory-leak gate (QL02)

- `.devin/check-leaks.sh` runs `cargo test -p {snm-core,snm-ipc,snm-dns,snm-fw} --lib -- --test-threads=1` under Valgrind Memcheck via run-capped (definite/indirect leaks fail with exit 99) and writes `.devin/LEAKS.md` including a durable findings/triage footer. The gate passes: zero definite/indirect leaks in all four packages.
- The one SpaceNetMon-owned leak found was in the snm-dns test `answer_observer_fires_only_when_the_snapshot_changes`: the observer `Arc` strongly captured its own `FilterRuntime` while the runtime owns the observer slot — an Arc cycle that leaked ~250 KB. The observer now uses `Arc::downgrade` on the answer cache, matching the daemon's existing `Weak`-on-state registration in `crates/snm-daemon/src/server.rs`. `FilterRuntime::set_answer_observer` documents that observers must not strongly capture runtime state.
- Residual noise is std/libtest-owned and identical across all four binaries (48 bytes "possibly lost" main-thread `ArcInner<thread::Inner>` inside libtest's mpmc context; 548 bytes "still reachable" `stack_overflow::thread_info` map + thread name registered at `lang_start`), so `.devin/valgrind.supp` deliberately remains empty.
- Memcheck serializes every guest thread onto one emulated CPU; the snm-dns loopback forwarding tests therefore use 5–10 s test timeouts and the gate serializes test threads. Those are harness tolerances, not product changes. `snm-daemon`/`snm-app` binaries stay out of the corpus because their daemon/GUI stacks do not fit the 4 GiB cap under Memcheck.

### CPU/resource gate (QL03)

- `.devin/check-cpu.sh` runs the release GUI under Xvfb for 30 s with an isolated `SPACENETMON_DATA_DIR`, samples `/proc` CPU ticks and RSS once per second, and fails on average CPU > 8%, first→second-half CPU growth > 3 points, or RSS growth > 10%. It now also gates RSS growth and detects the GUI PID by `/proc/<pid>/exe` equality because `pgrep -f` also matched the `xvfb-run`/`env` wrapper command lines. Result: PASS — 3.53% average, −1.60-point growth, −0.03% RSS growth (`.devin/CPU.md`).
- Fixed-idle-cost findings and fixes: the GUI 150 ms timer re-ran both update-schedule checks (two `get_setting` SQLite reads plus url-source scans) every tick; they now run at most once per 10 s — far below their hour/day granularity. `detect_events` re-queried `db.favorites()` and rebuilt the blacklist matcher (`state.blacklist_data`) on every collected snapshot even with zero new connection keys; it now prunes `known_keys` for vanished rows and returns early.
- Daemon side: the 100 ms maintenance loop cloned the entire DNS answer snapshot (`dns_answer_snapshot`) every tick; `FilterRuntime::dns_answer_revision`/`AdblockManager::dns_answer_revision` now expose the TTL-pruned revision so the poll clones only on change, and `FirewallManager::update_dns_answers` takes `Option<DnsAnswerSnapshot>` — `None` still advances deferred/coalesced reapplies. `refresh_other_ruleset` spawned `nft list ruleset` every 10 s forever even while disabled; the interval is now 10 s only while `active && enabled`, otherwise 60 s.

### Final sequential verification and release handover (QL05)

- Full final gate rerun on the completed tree, strictly sequential under run-capped: `cargo fmt --check` clean; `cargo check --workspace` clean; `cargo test --workspace --no-fail-fast` all pass (~313 tests, 0 failed, 5 ignored across 14 binaries); `cargo check -p snm-fw` and `-p snm-daemon --target x86_64-pc-windows-gnu` both pass (the daemon's Linux-only dead-code/unused-mut warnings on the Windows target remain the documented pre-existing set); `cargo build --release` clean.
- `.devin/quality-gate.sh` PASS: clippy `-D warnings` zero findings; Valgrind Memcheck zero definite/indirect leaks across snm-core/snm-ipc/snm-dns/snm-fw lib tests; CPU gate PASS at 5.83% average CPU (limit 8), −6.60-point first→second-half growth (limit 3), −0.96% RSS growth (limit 10); `cargo audit --deny warnings`, `cargo deny check`, and the secret-pattern scan all clean (rc=0).
- All 18 `netns_*` integration tests in `crates/snm-daemon/tests/ipc.rs` were run individually under `unshare -Urn env SNM_TEST_NETNS=1` and pass: QUIC-only install, IPv4/IPv6 transparent pass-through and application-scoped blocks, no-partial-redirection without the IPv6 listener, forwarded-device IPv4/IPv6 pass-through plus `if=`/`mac=` pin enforcement, NFQUEUE prompt hold/release, per-application Reject fast-connect failure, numeric threat outbound/forwarded drops, routed threat forward exceptions, exact rule attribution, `Once`/`UntilAppExits` lifetimes, program pin re-prompt, and scoped QUIC SNI classification.
- Release GUI smoke: `target/release/spacenetmon` restarted as PID 663761; startup log shows healthy legacy XEmbed tray backend selection.
- `REQUIREMENTS.md` needed no changes — DOC01's enforcement-platform-status section already reflects the final reality; all queue rows are done.

### Threat-feed license consistency (LC01)

- The automatic feed inventory is small and now runtime-gated: `RECOMMENDED_BLOCKLISTS` (Security-tab first-run bundled seed plus the Recommended button) contains only Phishing.Database active domains (MIT), and `ADBLOCK_DEFAULT_FEEDS` contains only StevenBlack unified hosts (MIT) and Phishing.Database (MIT). Every automatic load path (`on_load_recommended_security`, `seed_bundled_default_feeds`, the post-seed refresh list) now filters entries through `PERMISSIVE_FEED_LICENSES` (MIT/Apache-2.0/BSD/ISC/Zlib/CC0/public domain), so a non-permissive entry cannot be loaded automatically even if added to the tables later.
- `restricted_feed_marker` flags URLs from sources the audit named non-permissive (feodo/abuse.ch, openphish, phishunt, malware-filter/botnet-filter/phishing-filter/curbengh). Manually adding such a URL feed remains allowed — this governs defaults only — but now logs a security event and a status warning that the source's terms are not covered by the permissive default-feed policy and must be reviewed; existing user rows are untouched.
- Aligned documentation: `REQUIREMENTS.md` no longer claims Feodo/OpenPhish/Phishunt download automatically; the threat-intelligence import panel, community adblock caption, Security/Settings help rows, README, and `assets/adblock-lists/NOTICES.md` all state that manual feeds are user-responsibility downloads containing indicator lists only. The two curbengh-derived malware-filter entries in the opt-in suggested catalog stay because user-selected downloads are permitted; their license column already renders `upstream terms` in warning color and the new caption makes the review duty explicit.
- Focused regression test `automatic_feeds_use_only_permissively_licensed_sources` asserts every automatic feed carries a permissive license, no restricted source URL reappears in the default load, the marker helper recognizes a Feodo URL, and the bundled license texts ship in `assets/adblock-lists/`.

## Important architecture and limitations to reduce next

Priority should be given to reducing silent/major enforcement limitations rather than cosmetic work.

### TLS inspection

1. **Application scope is Linux-local and best-effort only.**
   - Linux explicit CONNECT and transparent TCP flows are attributed to the connecting process through socket-table/procfs correlation. Unidentified processes, forwarded-device flows, and processes whose sockets cannot be correlated do not match application scope.
   - The scope identity is the canonical interpreter executable plus optional exact script path and SHA-256 pins. Script pinning is pathname-based rather than inode-pinned (the script fd is not kept open), `python -m`/inline-command invocations have no pinnable script, and hash-pinned entries silently fall outside scope when content changes or cannot be read — there is no prompt path to re-authorize.
   - Windows/macOS entries are validated/preserved but explicitly reported as unenforced until platform attribution is implemented.

2. **Forwarded-device TLS inspection is Linux-only and still not spoof-proof identity.**
   - Exact IPv4/IPv6 addresses and network-base CIDRs are enforced for routed traffic when transparent redirection is active, optionally tightened by `| if=<interface>` and `| mac=<on-link MAC>` pins matched in the nftables prerouting/input/forward rules.
   - Pins constrain the link-layer path, not the device: a MAC pin on a multi-hop source network matches the immediate link-layer sender (the last-hop router), MACs can be spoofed on a shared segment, and there is still no DHCP/hostname identity. Linux TLS status reports unpinned entries, missing pinned interfaces, and ARP/neighbor-table MAC disagreements as advisories only.
   - Windows/macOS entries are validated/preserved but explicitly reported as unenforced.

3. **Transparent redirection remains limited to Linux TCP.**
   - IPv4 and IPv6 are redirected/recovered for local output plus configured forwarded sources.
   - It is not a generic all-device discovery/enrollment feature; routed sources must be configured explicitly.
   - If the IPv6 loopback listener cannot be bound, transparent mode is explicitly inactive rather than silently IPv4-only.

4. **QUIC/HTTP3 is a scoped first-flight gate, not interception.**
   - `TlsQuicMode::Block` queues only long-header UDP/443 packets (the client Initial flight) to an NFQUEUE worker that decrypts them with public-by-design RFC 9001 initial keys, reassembles the ClientHello CRYPTO stream across coalesced/multi-packet Initials, and applies the TLS domain/application scope plus adblock/threat blocking per verified SNI. Out-of-scope and never-intercepted flows are released and HTTP/3 keeps working; Inspect/Block-scoped SNIs drop so clients fall back to inspectable TCP.
   - Undecryptable, unsupported-version, malformed, or incomplete-hello Initials drop fail-safe (bounded 300 ms hold). Fail-open configuration renders the kernel `bypass` flag and degrades to legacy broad UDP/443 rejection when the classifier cannot start; fail-closed configuration treats a missing classifier as startup failure. Windows/macOS store the mode unenforced.
   - QUIC application data is never decrypted and there is no HTTP/3 proxy; custom QUIC ports remain outside the boundary.

5. **HTTP/2 blocking is per-stream after TLS02.**
   - Blocked request header blocks are suppressed before reaching upstream; the client gets a forged HEADERS `:status 403`+END_STREAM on that stream only. Suppressed DATA is compensated by injected connection- and stream-level WINDOW_UPDATE credit.
   - Suppression breaks client-encoder/upstream-decoder HPACK parity, so post-suppression header blocks are decoded and re-encoded with only static-table references and literal-without-indexing fields (the vendored `hpack_patched` table has an outdated index-15 name; `H2_STATIC_TABLE` in `tls_proxy.rs` carries the RFC 7541 names). Any protocol/decode failure while diverged closes the connection rather than risking upstream header misdecoding.
   - Forged frames and credit reach the client through a queue spliced by `H2BoundaryTracker` at RFC 7540-safe frame boundaries (never inside a HEADERS/PUSH_PROMISE+CONTINUATION sequence).

6. **TLS upstream validation is platform-native through rustls-platform-verifier.**
   - Keep it that way; do not weaken certificate verification.

### Windows firewall

- WFP backend compiles for `x86_64-pc-windows-gnu` but has not been runtime-validated on Windows.
- Ask mode and Prompt rules remain unsupported: prompting needs pended classification, which requires a kernel callout driver (userspace WFP filters cannot hold packets like Linux NFQUEUE) that SpaceNetMon does not install. Ask mode is now rejected at edit time.
- Outbound `Reject` rules are enforced as immediate socket-call refusals (an ALE block fails the caller's connect/send synchronously) — identical to outbound Block on Windows. Inbound Reject and the Reject input/forwarding policies remain unsupported because userspace filters cannot emit TCP resets/ICMP unreachable to remote peers.
- Script-scoped rules are unsupported: `ALE_APP_ID` covers only the process image executable. Executable `program_sha256` pins are honored by verifying the on-disk binary at each apply; unverified pins leave the rule unenforced with a status warning rather than silently broadening to a path match (apply-time check only — a binary swapped between applies is a documented TOCTOU gap).
- Unsupported rule forms are rejected by daemon edit-time validation via `snm_fw::windows_plan::windows_rule_support` (host-independent, Linux-tested), shared with the apply path.
- Forwarding Drop exists as broad WFP forward-layer block; zone counters/per-zone nuance are limited.
- Before changing byte-order logic: Microsoft documents `FWP_V4_ADDR_AND_MASK` as host order. Current `u32::from_be_bytes(ip.octets())` corresponds to the expected numeric host-order value (same shape as `ntohl`); do not “fix” it without verifying.

### macOS firewall

- pf anchor backend now renders numeric threat tables, a forwarding boundary, routed threat exceptions, and per-rule label hit counters, but remains compile-checked only (`x86_64-apple-darwin`); no real macOS runtime validation, including `pfctl -s labels` parsing.
- Per-application rules and Ask/prompt mode remain unsupported and are rejected via `macos_rule_support`.
- `UntilAppExits` remains unsupported; `Once` is accepted and expires through pf label counters.
- Anchor installation/activation and real pf state/table lifecycle need validation on macOS.

### Linux firewall

- Per-application outbound TCP/UDP enforcement is userspace NFQUEUE attribution with executable/script inode-hash pinning, not pure kernel cgroup enforcement.
- Per-application Reject destroys the exact attributed socket via inet_diag `SOCK_DESTROY` (`crates/snm-daemon/src/inet_destroy.rs`) after an exact-tuple kernel query; unconnected UDP sockets are never destroyed (broader than the refused flow) and keep silent-drop semantics. ICMP/raw-socket attribution remains unsupported and must continue to fail explicitly.

### Cross-cutting unfinished requirement areas

The app help text currently acknowledges these as unfinished:

- Windows firewall hit counters (Linux ordinary/per-application counters are implemented; macOS uses compile-checked pf label counters);
- Windows numeric threat-hit attribution and macOS per-indicator attribution (Linux NFQUEUE correlation only; macOS enforces via pf tables but labels cannot attribute per indicator);
- hostname correlation for non-daemon paths (bypassed resolvers, pass-through/uninspected TLS, direct-IP traffic);
- complete per-application kernel enforcement.

These are good next implementation candidates, but choose one coherent piece and preserve explicit unsupported behavior on platforms that cannot implement it.

## Known dependency/security debt

`cargo audit --deny warnings` and `cargo deny check` both pass as of DEP01. The earlier hickory-proto 0.25 advisories were resolved by the 0.26 migration (`hickory-proto`/`hickory-net` 0.26.4). The `glib 0.18.5` unsoundness and `proc-macro-error` warnings were eliminated by vendoring `systemicons` stripped of its Linux-only GTK stack — those dependencies could never compile into a SpaceNetMon artifact anyway (snm-app only enables systemicons on Windows/macOS). The yanked `owned_ttf_parser 0.25.1` was updated to 0.25.3 together with `ab_glyph` 0.2.33.

Remaining warnings are individually justified transitive-only "unmaintained" advisories with no released upstream fix today; they are ignored by ID with reasons in `.cargo/audit.toml` and `deny.toml` (`[advisories]`): `chrono` and `ttf-parser`/`pin-utils`/`bincode` via slint 1.19.1 (latest release; the two latter are build-time only), `zvariant`/`zbus_names`/`zvariant_derive` via the zbus 5.19 required by ksni/atspi/i-slint-backend-winit (zbus 6 consumers not yet released), and `paste` via netstat2's netlink-packet-utils 0.5.2. Re-run `cargo audit`/`cargo deny check` after any dependency refresh.

## UI conventions discovered

- Slint root minimum width is large (`min-width: 1280px`), but dense tables still need compact controls.
- `horizontal-stretch: 1` does not guarantee equal widths when children have different intrinsic text widths. Give equal base widths first, as done for `NotificationSwitch`.
- Do not reintroduce stock Slint `Button`/`ComboBox` in the main UI. Use `AppButton`/`AppComboBox` from `crates/snm-app/src/controls.slint` so controls and popup surfaces stay opaque and visually consistent.
- Semantic action buttons (`DetailActionButton`, `TableActionButton`, `FirewallActionButton`) share the same opaque control tokens but may use colored text/borders for Allow/Block/destructive meaning.
- `ToolbarSwitch` remains compact for toolbars; notification settings use the larger `NotificationSwitch`.
- Linux legacy tray popup dismissal must distinguish clicks inside the actual override-redirect popup window using its registered XID and translated window geometry. `query_pointer().child` is not reliable for this on mutter because an input-only guard window can be reported instead. Geometry-only fallback is fragile because popup dimensions and scaling can change.
- Do not set `cross-axis-self-alignment` on the root of a reusable Slint component: Slint rejects the component because it can also be instantiated outside a layout. Center fixed-height row controls with an explicit transparent wrapper and x/y centering instead.

## Important files

- `crates/snm-app/src/ui.rs` — main Slint UI and custom components.
- `crates/snm-app/src/controls.slint` — shared opaque application button/combo-box controls.
- `crates/snm-app/src/firewall_ui.rs` — firewall/TLS UI state and rendered ruleset previews.
- `crates/snm-core/src/lib.rs` — shared firewall/TLS types, validation, precedence.
- `crates/snm-daemon/src/tls.rs` — CA lifecycle, TLS manager, leaf issuance policy when the default `tls-inspection` feature is compiled.
- `crates/snm-daemon/src/tls_disabled.rs` — feature-off TLS manager: no CA/proxy enforcement, explicit unavailable status/errors, stale-redirection recovery.
- `crates/snm-daemon/src/tls_proxy.rs` — CONNECT proxy, transparent interception, MITM, HTTP/1 and HTTP/2 metadata inspection.
- `crates/snm-daemon/src/tls_redirect.rs` — Linux nftables transparent redirection/QUIC control.
- `crates/snm-daemon/src/quic.rs` — Linux scoped QUIC/HTTP3 NFQUEUE classifier: Initial decrypt via rustls initial keys, CRYPTO reassembly, SNI-scoped verdicts.
- `crates/snm-fw/src/windows.rs` — Windows WFP backend.
- `crates/snm-fw/src/macos.rs` — macOS pf backend.
- `crates/snm-fw/src/linux.rs` — Linux nftables/NFQUEUE-oriented backend.
- `AGENTS.md` — project-specific build/test/architecture rules; read it first in a new session.

## Suggested next-step ordering

1. Pick one major limitation, preferably complete hostname correlation or remaining TLS scope/platform limitations, and design platform honesty before coding.
2. Add a failing targeted test first.
3. Implement the smallest coherent vertical slice.
4. Run targeted tests, workspace check/test, platform cross-check where relevant.
5. Release-build, restart GUI, commit, push.
6. Do not claim runtime validation on Windows/macOS unless actually tested on those platforms.
