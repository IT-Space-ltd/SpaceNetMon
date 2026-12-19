# Devin autonomous task list — SpaceNetMon remaining requirements

This file is the sequential task queue for `.devin/taskloop.sh`. Each run picks the first row whose Status is `pending`, `in_progress`, `verify`, or `finalize`. Implementation/repair agents write code and set `verify`; the loop then runs external heavyweight verification after the agent exits; passing rows move to `finalize` for review, detailed commit, push, and `done`.

Status values: `pending` | `in_progress` | `verify` | `finalize` | `done` | `blocked` | `blocked-manual`

Rules for the agent working this file:

- Mark the row `in_progress` while implementing or repairing, `verify` when ready for external verification, and `done` only in the finalize phase after verification passes and the detailed commit is ready.
- Never fake completion. Use `blocked` plus a precise reason when genuinely impossible in the available environment.
- One task per agent run. After committing and pushing, stop.
- Do not execute independent builds/tests/checks in parallel. Use `.devin/run-capped.sh` for heavyweight commands; the memory ceiling is 4 GiB unless the user explicitly changes `SNM_MEMORY_LIMIT`.
- Never revert unrelated working-tree changes.
- Use `.devin/taskfile.sh` for row mutations; do not edit table rows directly.
- Append a one-line outcome to `.devin/WORKLOG.md` when a task completes or becomes blocked.
- The table is a summary. The authoritative scope lives in the matching `### <id>` section under `## Task details`.
- Commit subject must be concise. The commit body MUST describe everything done for the task: behavior changes, implementation details, files/areas changed, verification commands/results, platform limits, and remaining caveats. Vague one-line commit messages are forbidden.
- Push after every completed task with `git -c credential.helper=store push origin main`.
- Quality gates QL01-QL05 are intentionally last in the original queue. The TestMon continuation queue ends with QL06. Quality rows must not be marked done while unresolved requirement rows remain pending or in_progress. Rows blocked by unavailable platform hardware must carry exact evidence; `blocked-manual` means implementation artifacts/checklists are complete but runtime validation requires a human on the target platform.

| ID | Task | Status | Attempts | Notes |
|----|------|--------|----------|-------|
| DOC01 | Align requirements/roadmap documentation with implemented enforcement reality | done | 1 | REQUIREMENTS.md gained an enforcement platform-status section (Linux-enforced, path-scoped, compile-only Win/macOS, remaining non-goals); README daemon section and AGENTS.md snm-fw line realigned; verified cargo fmt --check and cargo check --workspace via run-capped |
| TLS01 | Strengthen Linux TLS application-scope identity for scripts and executable pinning | done | 2 | Linux TLS application scope now carries canonical interpreter executable plus optional exact script path and SHA-256 executable/script pins, reusing the firewall prompt identity model; executable / script UI syntax added; verified fmt, workspace check/tests, windows snm-fw check, release build |
| TLS02 | Implement correct HTTP/2 stream-level blocking semantics | done | 1 | HTTP/2 MITM blocking now per-stream: forged 403+END_STREAM only on blocked stream, HPACK bridging keeps connection alive; verified fmt, workspace check/tests, snm-fw windows check, release build, GUI restart PID 64070 |
| TLS03 | Reduce broad QUIC UDP/443 blocking or implement honest scoped HTTP/3 handling | done | 1 | Linux scoped QUIC/HTTP3 gate: long-header UDP/443 queued to NFQUEUE 104, Initials decrypted with public RFC 9001 keys, ClientHello reassembled and SNI-classified per TLS scope+adblock/threat; out-of-scope HTTP/3 passes, scoped SNIs drop to TCP fallback, unclassifiable Initials drop fail-safe; fail-open bypass+broad-reject degradation, fail-closed abort, non-Linux stored-unenforced; GUI PID 100563 |
| TLS04 | Improve forwarded-device identity beyond source IP/CIDR where possible | done | 2 | forwarded_devices entries accept / if=<iface> and / mac=<aa:bb:..:ff> pins enforced as nftables meta iifname/ether saddr matches across prerouting redirect, listener input guard, and forwarded QUIC gate; Linux status advisories for unpinned/missing-interface/ARP-mismatch; verified fmt, workspace check+tests, snm-fw windows check, release build, netns pin test, GUI PID 129572 |
| DNS01 | Reduce universal/first-connection hostname-correlation gaps | done | 1 | synchronous correlation observer applies changed DNS/TLS answer snapshots to the firewall before the triggering DNS response/validated TLS flow proceeds (try_lock on daemon state, 100ms poll fallback); correlation reapplies coalesce to 100ms via dns_apply_pending+not_before; NXDOMAIN/NODATA evict stale per-family/name correlations immediately; verified fmt, workspace check+tests, snm-fw+snm-dns+snm-daemon windows checks, release build, GUI restart PID 164409 |
| FW01 | Implement per-indicator threat-hit attribution | done | 1 | Done: per-indicator threat-hit attribution via bounded fail-closed NFQUEUE correlation on Linux (nftables 1.0.9 has no per-element counters, verified). Threat drops render as queue 105/106/107 verdicts; crates/snm-daemon/src/threat_hits.rs attributes queued packets to covering indicators and drains (kind,canonical) deltas via FirewallDaemonStatus.threat_indicator_hits; app batches usage_count/last_used updates per feed row. Verified: fmt, workspace check+tests incl. netns exact-IP/IP:port/IPv6/CIDR hits, snm-fw+snm-daemon windows checks, release build, GUI PID 298290. Caveats: covering-indicator/first-packet-per-flow semantics, queue depth 256; Windows/macOS remain unimplemented. |
| FW02 | Add safe routed/forwarded threat exceptions or device scoping | done | 2 | opt-in routed threat source exceptions: ThreatFirewallConfig.forward_exceptions (max 64 entries of network plus optional if=interface and mac=on-link-MAC pins, same grammar as TLS forwarded devices via renamed ForwardedSourceEntry/parse_threat_forward_exception); Linux renders jumped snm_threat_forward chain with counter-return exception lines before queue-107 verdicts so exceptions skip only routed threat drops, never local outbound/inbound enforcement or the forwarding policy tail; daemon status count plus Linux advisories (unpinned/missing-iface/network-MAC); non-Linux stored-unenforced; app threat_forward_exceptions setting, Routed exceptions UI field, sync-worker resync key. Verified: fmt, workspace check+tests, netns_routed_threat_forward_exceptions_bypass_only_configured_sources, snm-fw+snm-daemon windows checks, release build, GUI PID 364531. Caveat: dns_correlation coalesce test flaked once under load (>100ms gap), passes isolated - pre-existing DNS01 timing sensitivity. |
| FW03 | Complete Windows WFP enforcement parity that is implementable locally | done | 1 | Windows numeric threat enforcement implemented in code: daemon passes threat_firewall to the WFP backend; new host-independent crates/snm-fw/src/windows_plan.rs plans bounded per-entry drop filters (WFP has no set object) at ALE connect/recv-accept + IPFORWARD layers, capped at 8192 aggregated entries with truncation reported via WindowsThreatDiagnostics into status warnings; priority weight bands mirror nftables precedence; routed exceptions render IPFORWARD permits only while the tail accepts, if= pins map to ingress INTERFACE_INDEX, mac= pins/unresolvable interfaces skipped fail-closed; deterministic filterKeys + filterId->owner map recorded as net-event hit-attribution substrate (no counters on WFP); user-rule weights re-tiered 3M/1M bands; status/warnings/UI text updated. Verified: cargo fmt --check, cargo check --workspace, cargo test --workspace --no-fail-fast (all pass incl. 7 new windows_plan tests on Linux), cargo check -p snm-fw + -p snm-daemon --target x86_64-pc-windows-gnu (+--tests), cargo build --release, GUI PID 418428. Caveat: compile-checked only, no Windows runtime; per-indicator hit attribution remains Linux-only. |
| FW04 | Resolve Windows Ask/Reject/script-scope limitations explicitly | done | 1 | Windows Ask/Reject/script-scope resolved explicitly: outbound Reject enforced as ALE block (immediate socket-call refusal, identical to outbound Block - strongest userspace-WFP refuse); inbound Reject/Ask/Prompt/script-scope/Once/UntilAppExits rejected at edit time via new host-independent windows_rule_support shared by daemon validate and the apply path (prompting needs a kernel callout driver; userspace WFP cannot pend packets or emit RST/ICMP); program_sha256 pins no longer silently ignored - verified against on-disk executable each apply, unverified pins leave rule unenforced with WindowsWfpFirewall::rule_warnings status warning (documented apply-time TOCTOU); snm-fw gained sha2 dep; UI projection+docs updated. Verified: fmt, workspace check+tests (3 new windows_plan tests on Linux), snm-fw+snm-daemon windows checks, release build, GUI PID 433281. Caveat: compile-checked only, no Windows runtime. |
| FW05 | Complete macOS pf enforcement parity that is implementable locally | done | 1 | pf backend now renders numeric threat tables (ip:port bounded per-port tables, cap 256), forwarding boundary, routed exceptions, label hit counters + Once; compile-checked darwin, no macOS runtime validation |
| FW06 | Reduce Linux per-application enforcement limitations | done | 1 | per-application Reject now enforced on Linux: daemon tears down the exact attributed socket via inet_diag SOCK_DESTROY (ss --kill mechanism) after an exact-tuple kernel query + cookie pin — a killed SYN_SENT TCP socket fails connect() immediately instead of retransmitting into a timeout; unconnected UDP sockets deliberately not destroyed (broader than refused flow, silent-drop retained); ICMP/raw attribution remains explicitly rejected; new crates/snm-daemon/src/inet_destroy.rs, netlink-packet-* deps were already transitive via netstat2 (zero new tree entries); verified fmt, workspace check+tests, netns reject+prompt tests under unshare -Urn, snm-fw+snm-daemon windows checks, release build, GUI PID 551904 |
| CAP01 | Harden packet capture attribution and deployment | done | 1 | bounded TCP stream reassembly in capture.rs: per-flow TcpDirectionReassembly (<=2048 flows, <=16KiB contiguous prefix, <=16 OOO segments/16KiB buffered, 300s idle expiry, FIN/RST eviction) feeds only parsed directions; TLS SNI/HTTP metadata now extract only from a complete contiguous prefix (no mid-header truncation) and SYN-anchored dead decisions keep out-of-order/mid-capture streams recoverable; DNS-over-TCP parsed as a length-framed message stream on the sport==53 direction (fragmentation + multiple messages per segment) while unattributed/untracked packets keep the single-segment parse; byte accounting semantics unchanged (wire bytes only, nothing invented). Verified: cargo fmt --check, run-capped cargo check --workspace, cargo test -p snm-app capture (17 tests incl. fragmented/reordered/retransmitted/split-HTTP/split+multi DNS/RST/garbage-bound), cargo test --workspace --no-fail-fast all pass, release build, GUI restart PID 572198. snm-app windows check blocked by missing x86_64-w64-mingw32-gcc (pre-existing env limit; only snm-app changed). Remaining CAP work documented: privilege packaging + ambiguous unconnected-UDP attribution |
| DEP01 | Resolve dependency/security debt | done | 1 | dependency debt resolved: vendored systemicons stripped of its unreachable Linux/GTK stack (eliminates glib RUSTSEC-2024-0429 unsound + proc-macro-error + ~33 lockfile crates; win/mac code upstream-derived plus uninit_vec/transmute fixes verified under x86_64-pc-windows-gnu + x86_64-apple-darwin checks); owned_ttf_parser yanked 0.25.1->0.25.3 with ab_glyph 0.2.33; all direct chrono migrated to time crate (local/UTC semantics preserved, new format tests); ksni 0.3.9; remaining 8 unmaintained advisories are transitively pinned (slint 1.19.1/zbus 5.19/netstat2) and individually ignored with justifications in .cargo/audit.toml + deny.toml; cargo audit --deny warnings + cargo deny check pass, lock 749->716; verified fmt, workspace check+tests (313 pass), snm-fw+systemicons windows checks, release build, GUI PID 595005 |
| QL01 | Static-analysis/SonarLint-equivalent gate | done | 2 | check-static.sh PASS: cargo clippy --workspace --all-targets -D warnings is clean across all crates; prior interrupted attempt's fixes continued and verified - NftRenderRequest/MitmSpec arg bundles, Result/enum boxing, type aliases, find/let-chain/struct-update-syntax fixes; zero suppressions; verified fmt, workspace check+tests, snm-fw+snm-daemon windows checks (pre-existing Linux-only dead-code warnings on windows target documented), release build; no GUI restart needed (behavior-preserving) |
| QL02 | Memory-leak gate | done | 1 | check-leaks.sh PASS: zero definite/indirect leaks across snm-core/ipc/dns/fw lib tests under Valgrind via run-capped; fixed one SpaceNetMon-owned leak - snm-dns test observer Arc strongly captured its own FilterRuntime (runtime owns observer slot = Arc cycle leaking ~250KB), now uses Arc::downgrade on answer_cache matching daemon Weak registration, set_answer_observer doc warns against strong capture; residuals triaged as std/libtest-owned (48B possibly-lost thread::Inner, 548B still-reachable thread_info map) so valgrind.supp stays empty; gate now runs --test-threads=1 and snm-dns loopback tests use 5-10s timeouts because Memcheck serializes guest threads; verified fmt, cargo check --workspace, cargo test --workspace --no-fail-fast (1 pre-existing dns_correlation coalesce flake passes isolated), test-only change so no windows/release/GUI restart |
| QL03 | CPU/resource-leak gate | done | 2 | check-cpu.sh PASS: 3.53% avg CPU (limit 8), -1.60pp first->second-half growth (limit 3), -0.03% RSS growth (limit 10); gate now also bounds RSS growth and detects the GUI PID via /proc/exe equality (pgrep -f matched xvfb-run/env wrappers); idle-cost fixes: GUI 150ms timer schedule checks throttled to 10s (were 2 SQLite reads+url scan per tick), detect_events early-returns without favorites/blacklist queries when no new keys, daemon 100ms loop revision-gates DNS answer snapshot clones (new dns_answer_revision, update_dns_answers takes Option and still advances deferred applies on None), refresh_other_ruleset 10s->60s while not enforcing (was spawning nft list ruleset every 10s forever); verified fmt, workspace check+tests (313 pass), snm-fw+snm-daemon windows checks (pre-existing Linux-only dead-code warnings only), release build, CPU gate, GUI restart PID 652914 |
| QL04 | Security gate | done | 1 | check-security.sh PASS: cargo audit --deny warnings clean (zero vulnerabilities/unsound; 8 transitive unmaintained advisories individually justified in .cargo/audit.toml), cargo deny check advisories/bans/licenses/sources ok, secret-pattern scan clean. Resolved audit/deny divergence: bincode 2.0.1 is flagged unmaintained by cargo-audit (RUSTSEC-2025-0141 patched=[] covers all versions) but never matched by cargo-deny, so the ignore stays only in .cargo/audit.toml and the not-detected warning is gone; deny.toml now lints unmaintained=all to match audit's full-graph scope. SECURITY.md documents final state incl. informational duplicate-version warnings and Slint GPL/MPL option-ext license exceptions. Verified: gate rc=0, cargo fmt --check, cargo check --workspace; config/doc-only change so no tests/windows/release/GUI restart needed |
| QL05 | Final sequential verification and release handover | done | 1 | final gate PASS end-to-end: cargo fmt --check clean; run-capped cargo check --workspace clean; cargo test --workspace --no-fail-fast all pass (~313 tests, 0 failed, 5 ignored); cargo check -p snm-fw + -p snm-daemon --target x86_64-pc-windows-gnu pass (pre-existing Linux-only dead-code warnings only); cargo build --release clean; .devin/quality-gate.sh PASS (clippy -D warnings zero findings; valgrind zero definite/indirect leaks on 4 support crates; CPU gate 5.83% avg/-6.60pp growth/-0.96% RSS; audit --deny warnings + deny check + secret scan rc=0); all 18 netns_* ipc tests pass individually under unshare -Urn env SNM_TEST_NETNS=1; release GUI smoke restarted PID 663761 healthy legacy XEmbed tray; HANDOVER.md gained QL05 section + PID update; REQUIREMENTS.md already accurate (no change needed); all queue rows done |
| LC01 | Make threat-feed licenses consistent | done | 1 | Automatic feed inventory audited: RECOMMENDED_BLOCKLISTS = Phishing.Database active domains (MIT, bundled snapshot + upstream refresh, feeds Security-tab first-run seed and Recommended button); ADBLOCK_DEFAULT_FEEDS = StevenBlack unified hosts (MIT) + Phishing.Database (MIT); SUGGESTED_ADBLOCK_FEEDS = opt-in only (GPL-3.0/GPL-3.0-CC-BY-SA/MIT/upstream-terms rows, user clicks Add per row); manual URL/file imports user-initiated. All three automatic load paths now filter through PERMISSIVE_FEED_LICENSES so non-permissive entries can never load automatically; new restricted_feed_marker flags audited non-permissive sources (feodo/abuse.ch/openphish/phishunt/malware-filter/botnet-filter/phishing-filter/curbengh) and manual adds of matching URLs log a security event + status warning to review source terms (existing user rows untouched). Stale docs aligned: REQUIREMENTS.md Feodo/OpenPhish/Phishunt-auto-download claim replaced; threat-intel import panel, community adblock caption, Security/Settings help, README, NOTICES.md now state user-terms-responsibility + indicator-lists-only; AGENTS.md threat-feeds/ -> adblock-lists/ dir fix. New test automatic_feeds_use_only_permissively_licensed_sources. Verified: cargo fmt --check, run-capped cargo check --workspace, focused feed tests, cargo test --workspace --no-fail-fast (all pass except pre-existing dns_correlation coalesce flake - passes isolated, snm-app-only change), cargo build --release (45m under cap), GUI restart PID 1425792. Caveat: curbengh-derived malware-filter entries remain in the opt-in suggested catalog (user-selected downloads permitted; license column shows upstream terms warning). |
| CT01 | Merge TestMon catalog additions and rebuild catalog | done | 1 | Merge verified complete (originally merged in c55394f, pre-queue): all 122 addition entry names present in core-entries.tsv (176 SRC-PROJECT entries total, +122 vs 54-row baseline); redis-app description was corrected during that merge ('Exposed to the network' -> 'When exposed to the network'). Identifiers: 304 of 323 offered rows merged (399 project identifiers total): 303 verbatim + 1 corrected macOS exe_name EpicGamesLauncher-Mac-Shipping; 20 bare-name Windows exe_name rows deliberately dropped because builder validation requires the .exe form and every .exe twin is already present. Rebuilt assets/catalog.sqlite + catalog-ccbysa.sqlite via run-capped catalog-builder: 13889 entries, 62141 identifiers, sha256/build metadata regenerated, licence check ok; source-retrieval.tsv already records the 2026-12-09 merge date. Review TSV and build.py kept out of repo (.devin/task-inputs is gitignored; nothing bundled in assets). Verified: cargo fmt --check, run-capped cargo check --workspace, cargo test -p snm-app --bin catalog-builder (7 pass), cargo test -p snm-app catalog (10 pass incl. project_additions/domain-preference tests). Data-only change: no windows check, release build or GUI restart required. |
| AB01 | Implement opt-in DNS-bypass protection | done | 2 | opt-in DNS-bypass protection enforced on Linux behind a proven-local-resolver gate: DnsBypassConfig (enabled/block_public_doh/<=32 canonical destination exceptions) syncs via SetFirewallDnsBypass IPC; nftables output chain suppresses essential-upstream 53/853 accepts, accepts mark 0x53444e53 (SO_MARK on resolver upstream sockets incl. DoT-853 TCP) then exceptions on {53,853}, rejects TCP/UDP 443 to aggregated snm_doh_ipv4/6 sets (128 bundled dedicated-resolver IPs/CIDRs) and TCP/UDP {53,853}; resolver blocks 28 DoH bootstrap domains via dedicated doh_bypass_index (Personal allow only exception, immune to adblock pause); gate = resolver bound + resolvectl/resolv.conf verified loopback, reprobed on load/adblock/encrypted-DNS/captive-portal/bypass IPC + 30s cadence + disable-all; enabled-but-unverified stays stored-unenforced with warning, Windows/macOS stored-unenforced; GUI toggle+exceptions in Settings adblock panel and Firewall encrypted-DNS card, sync worker with last-sync recovery, ruleset preview + status warnings + help text; verified fmt, workspace check+tests (15 binaries 0 fail), snm-fw dns_bypass netns (real rejects/exception/mark-exempt/clear_all), ipc netns gate test under unshare -Urn, daemon gate unit test, windows check (pre-existing dead-code warnings only), release build, GUI PID 1481311. Caveats: host output only; DoH list bounded not comprehensive (VPN/relay/other endpoints still bypass); gate-open daemon path not exercised in shared-mount netns (would rewrite real /etc/resolv.conf) - covered by render+enforce+gate tests |
| CT02 | Surface catalog names in adblock/tray/notifications and finish catalog overrides | done | 3 | CAT-10/11/12/13/08/14 closed: adblock query-log rows gained display-time 'Known as' (queried domain -> catalog display name+category via bounded domain_catalog_cache) and 'Asked by' (client process -> catalog label keeping technical name, raw name fallback, '· name only' marks probable confidence) columns; snm-dns QueryLogEntry carries raw client_addr/pid/process_name/exe attributed on Linux through /proc/net socket-inode -> /proc/pid/fd -> /proc/pid/exe (SCM_CREDENTIALS absent on IP sockets), resolved lazily only when query_log_records will log the row (BlockedOnly default skips forwarded), bounded 3s/512-entry pid cache incl. misses; notifications (blocked flows, program-changed, prompts, blocked-domain requester), tray blocked rows and connection log use catalog_process_notification_label 'Display (proc)'; CAT-08 built-in System updates/Time sync rules derive from shared snm_core::builtin_service_rule_seeds table naming backing catalog entries, seed v2 added ports.ubuntu.com/dl.fedoraproject.org + named macOS Apple seeds + new apple-update/ntp-pool catalog entries (assets rebuilt), dedup migration on (group,destination,ports,protocol) covers legacy positional ids, Firewall tab groups show 'covers' domain expansion via builtin_group_catalog_entries; CAT-14 CatalogMatch.user_overridden flags override-sourced fields, prompt lines append '· name/details edited by you', rule list already showed 'user catalog:' notes; CAT-12/13 held - all lookups GUI-side at display time through session caches, daemon ships raw facts, zero network I/O; userdb gained open_in_memory test ctor. Verified: cargo fmt --check, run-capped cargo check --workspace, focused tests (4 snm-dns client, 13 snm-app catalog, 1 daemon seed-migration) all pass, cargo test --workspace --no-fail-fast 15 binaries 0 fail, cargo check -p snm-fw -p snm-dns -p snm-daemon --target x86_64-pc-windows-gnu (pre-existing Linux-only dead-code warnings only), cargo build --release, release GUI restart PID 1549993 healthy legacy XEmbed tray. Caveat: non-Linux query log records client address only (no /proc attribution). |
| TL01 | Make TLS inspection state visible and document legal boundary | done | 9 | TLS-15/16/18/20 implemented + TLS-08/09 verified: daemon records bounded (512) per-flow TlsFlowDecision history (remote ip:port / normalized host+port key, inspected/passed-through/blocked+detail) shipped via TlsInspectionStatus.recent_flows; connection sidebar TLS row replaced stale text with real state - recorded decisions win (remote then host+port match), else honest scope/platform statements (never-intercept, out-of-scope, in-scope-no-decision explicit-CONNECT vs transparent variants, block-scope-no-decision, listener/unconnected, UDP/QUIC-not-decrypted, status unavailable); tray gained teal magnifier badge top-left + "TLS inspection on (scoped)" tooltip/panel text on ksni + native tray-icon + legacy XEmbed (shared update_icon rgba path), set via tray::set_tray_tls_active from firewall_ui::tls_inspection_active; status cache cleared on daemon error so indicators never go stale; TLS-16 CA expiry: daemon status warning at <=30 days/expired, app logs once-per-day durable firewall event + notify_private notification (gated by notify_protection); TLS-18 real measurement test tls_proxy_idle_budget_100_connections (pure-proxy child process measured externally via /proc, parent hosts echo+100 idle CONNECT tunnels): ~22.9MB RSS delta, ~0.000 idle CPU fraction vs 30MB/0.5%-core budget, enabled by tunnel() moving both copy directions onto detached 256KiB-stack tls-tunnel threads so per-connection handler stacks free (was ~57MB); TLS-20 README legal note (own/administer only, inform affected users); TLS-08/09 evidence tests: transparent_never_intercept_passes_through_uninspected (verbatim hello tunnel), transparent_fail_closed_blocks_when_upstream_tls_validation_fails, connect_pass_through_records_remote_flow, flow_records_update_in_place_and_stay_bounded, 2 app connection_tls_text tests, tls_overlay test. Verified: cargo fmt --check, run-capped cargo check --workspace, cargo test -p snm-daemon tls_proxy (48 pass), cargo test -p snm-app connection_tls+tray, cargo test --workspace --no-fail-fast (all binaries 0 fail), cargo check -p snm-fw -p snm-core -p snm-daemon --target x86_64-pc-windows-gnu (pre-existing Linux-only dead-code warnings only), cargo build --release (7m52s under cap; prior attempt OOM-killed here), release GUI restart PID 1806687. Caveats: UDP/QUIC rows have no remote endpoint so deliberate non-recording stated; recent_flows is newest-512 bounded so old flows lose recorded state (scope text then applies); Windows/macOS unchanged stored-unenforced. |
| TL02 | Harden TLS parsing/security tests and feature-gate inspection | done | 12 | TLS-19+P-08 done: deterministic fixed-seed proptest regression coverage (96 ClientHello, 64+64 HTTP/1, 48 HTTP/2 cases) for truncation, malformed lengths, invalid UTF-8, oversize input, fragmentation/reordering and no-panic determinism; exhaustive two-record ClientHello fragmentation; wrong-host/expired certificate and forced TLS1.2 tests prove upstream validation, with fail-open direct pass-through and fail-closed flow termination evidence. snm-daemon tls-inspection feature is default-on including release; no-default builds omit CA/proxy/QUIC implementation, keep redirect recovery, reject enablement/export/rotation, report implementation_available=false, and disable/explain UI controls. Verified cargo fmt --check, cargo check --workspace, 63/63 tls_proxy tests, feature-off cargo check plus 2/2 focused feature-off tests, 2/2 app connection-TLS tests, workspace tests 357 passed/0 failed/5 ignored, check-static PASS, release build, GUI restart PID 2353474. cargo check -p snm-fw -p snm-core --target x86_64-pc-windows-gnu passed; full daemon windows cross-check is unavailable in this Linux container because x86_64-w64-mingw32-gcc/mingw headers are absent (pre-existing environment limitation). Windows/macOS TLS enforcement remains stored-unenforced. |
| FD01 | Finish forwarding flowtable warnings, virtual-interface visibility, and traffic counters | done | 3 | FWD-08/09/13+P-05/P-07 closed: Linux forward chain now renders named per-zone ingress/egress kernel counters plus bounded dynamic IPv4/IPv6 device sets (1024 entries/family, 15min idle expiry), keyed to zone-interface device addresses in both directions before the accept/drop decision; daemon reads only owned chain+sets normally every 10s and never closer than 5s even after apply, with sample_pending preventing stale post-reset data and no per-packet userspace accounting. UI shows exact counter provenance/reset cadence, per-zone traffic, top 16 talkers+expiry, tracked/full-set states. Unowned bounded nftables text is analyzed read-only for Docker/libvirt/LXD/Podman plus CNI/firewalld/ufw forwarding/NAT evidence; inventory stays clearly external/unmanaged, truncation warns, flowtable definitions are correlated with forward flow-add references and produce bypass warnings. Win/macOS remain honest unimplemented. Verified fmt/check-static PASS, run-capped workspace check, workspace tests 365 pass/0 fail/5 ignored incl live unshare client-router-server IPv4+IPv6 counter/dynamic-set test, snm-fw windows check, release build, GUI smoke PID 2458107. Caveats: heuristic bounded inventory can miss obfuscated rules; counters reset on atomic apply and count pre-decision packets; IP identity not spoof-proof. |
| FD02 | Add optional LAN DNS service, unknown-device notification, and namespace coverage | done | 2 | FWD-11/12/18 done: optional LAN DNS exact-interface/address UDP+TCP service off by default with subnet-only per-query ACL, no wildcard fallback/open resolver, shared adblock/threat/exception/encrypted-DNS/captive-portal pipeline, runtime interface revalidation, firewall-independent operation and disable-all recovery; one-shot new forwarded device observations/events/notifications with spoofability warning; Firewall UI/help/README/REQUIREMENTS/HANDOVER updated; router netns coverage added; fixed pre-existing Once block-log attribution race by skipping unused executable/script hashing in ordinary kernel block logs. Verified fmt --check, run-capped workspace check, focused snm-core/snm-dns/daemon tests, workspace tests 368 pass/0 fail/5 ignored, all 20 netns tests individually under unshare -Urn including client-router-upstream IPv4+IPv6 topology, snm-fw windows-gnu check, release build, GUI restart PID 2598920. Caveats: Windows/macOS config stored but runtime-unvalidated and forwarding/device detection Linux-only; sandbox has no reachable upstream resolver so end-to-end upstream plaintext recursion was not exercised. |
| FW07 | Complete firewall decision explanations and Ask-mode recent-application offers | done | 1 | FW-02/FW-25 done: exact recorded decision taxonomy shared across prompts, details, blocked rows, events and notifications; kernel marks exact ordinary Block/non-application Ask rules; threat/input-policy/mode/fallback/protected-essential evidence is explicit and unknown when missing or ambiguous. Ask mode now opens a bounded review of recent outbound destinations before activation; nothing is automatic/preselected, only ticked narrow IP/port/protocol allows are created, application scope requires revalidated live Linux process identity, covering allows deduplicate, cancellation creates nothing and starts no safe apply. FW-04 context rule creation regression-tested. Verified cargo fmt --check, run-capped cargo check --workspace, focused FW02/FW25/FW04 tests, RUST_TEST_THREADS=1 run-capped cargo test --workspace --no-fail-fast (377 pass, 0 fail, 5 ignored), check-static PASS, run-capped snm-fw windows-gnu check, run-capped release build, release GUI PID 2742157. Caveats: ordinary successful allows usually lack exact per-connection kernel evidence; direct kernel Reject verdicts without tuple logs stay unknown; Windows/macOS remain compile-only/stored-unenforced where applicable. |
| DNS02 | Verify and complete encrypted-DNS resolver test status | done | 1 | DNS-07 done: manual encrypted-DNS Test now uses the daemon resolver selection path (captive-portal/exception no-probe skips, configured failover, explicit plaintext fallback only, upstream bypass SO_MARK, bounded timeout, no config mutation); DoH upstream TCP sockets are marked before connect, fixing custom DoH port-853 bypass cutoff. Firewall and Settings show configured server/protocol/backups, last server/protocol/latency, failures/fallbacks, inactive/captive state, persistent test result, and updated help. Verified fmt --check, run-capped workspace check, focused app/dns/timeout/IPC tests, serial workspace tests 387 pass/0 fail/5 ignored, static PASS, snm-fw windows-gnu check, release build, release GUI PID 2813249. Caveats: public Cloudflare roundtrips remain ignored network-dependent tests; no Windows/macOS runtime claim. |
| AV01 | Audit notification inbound-service coexistence and group-format coverage | done | 1 | notification section 9 defaults/grouping/cooldown/redaction/hidden-name evidence added; IN-01..IN-08, NF-03/04, FW-12, P-02/03 regression coverage verified with focused tests; centralized import validation and bounded unique imported group names; fmt+workspace check pass, workspace serial tests 400 pass/0 fail/5 ignored, static PASS, snm-fw windows check pass, release build pass, GUI PID 2858083 |
| PL01 | Assess Windows/macOS per-indicator threat-hit attribution parity | done | 2 | Implemented compile-checked per-indicator threat-hit attribution on both platforms: Windows correlates WFP classification-drop net events (FwpmNetEventSubscribe0, per-open UUID session key, 4096-event bounded queue, overflow/unresolved warnings, no pre-subscription/restart replay) through the shared ThreatIndicatorIndex in snm-core; macOS polls unconditional per-entry pf table accounting via pfctl -T show -v in bounded 8-table round-robin slices with baseline/reset-suffix delta semantics and nested-CIDR propagation. Fixed macOS table syntax (no counters keyword - Apple pf fork predates it and counts entries unconditionally) and a WFP transaction-begin cleanup leak. Linux NFQUEUE attribution unchanged; 416/416 workspace tests pass, clippy clean, x86_64-pc-windows-gnu and x86_64-apple-darwin checks pass; both backends compile-checked only, no Windows/macOS runtime validation on this Linux host (manual validation steps in HANDOVER.md for WM02 kit). Release GUI restarted: PID 3058512 |
| PL02 | Assess Windows/macOS TLS application-scope enforcement parity | done | 1 | Implemented compile-checked explicit-CONNECT-only Windows/macOS TLS application attribution: Windows owner-PID TCP table plus process-image query; macOS bounded public libproc PID/fd/socket scan (65536 PID/8192 fd caps) plus proc_pidpath; shared exact tuple/path/script matching; fail-closed argv/cwd/script/hash dimensions and documented on-disk hash TOCTOU difference. Linux executable/script/running-inode semantics preserved; no transparent or forwarded-device Windows/macOS enforcement and no runtime validation claimed. Verified fmt, workspace check, focused identity/attribution tests, workspace tests 424 pass/0 fail/5 ignored, IPv4+IPv6 unshare netns application tests, feature-off check, static PASS, snm-fw x86_64-pc-windows-gnu+x86_64-apple-darwin checks, release build 5m01s, GUI PID 3130797. Full daemon cross-checks remain blocked by missing MinGW/Apple C toolchains for transitive ring. |
| PL03 | Assess Windows/macOS forwarded-device TLS enforcement parity | blocked | 1 | Blocked as architectural boundary after assessment: Windows forwarding-path transparent redirection requires a kernel-mode WFP callout driver for packet modification/reinjection; user-mode WFP filters cannot do this and SpaceNetMon installs no kernel driver. macOS pf cannot express mac= link-layer pins, and redirected routed TCP has no public bounded original-destination lookup (DIOCNATLOOK is private xnu API; per-connection pfctl state scraping is unsafe/heavy; NetworkExtension models local app flows, not routed forwarding). Partial source-only macOS enforcement was rejected rather than silently weakening pin semantics. Added host-independent TlsForwardedDevicePlatform status reasoning plus core/daemon regression tests; updated TLS UI help, phase-boundary help, README/REQUIREMENTS/AGENTS/HANDOVER. Linux behavior unchanged and no Windows/macOS runtime validation claimed. Verified fmt, workspace check, focused tests, workspace tests 425 pass/0 fail/5 ignored, snm-fw+snm-core windows+macos target checks, release build, GUI PID 3167926. |
| PF01 | Benchmark/tune adblock engine and remove fixed polling | done | 1 | Benchmarked deterministic unrestricted synthetic 1,000,000-domain fixture before optimization on Linux 7.0.0-44 x86_64, i5-12500T, 16051284 kB RAM, rustc 1.99.0: compile 2.667s, hit 656476/s p99 1.83us, miss 861326/s p99 1.227us, idle RSS 31684 KiB/HWM 332536 KiB, reload compile 2.643s, swap 9.396us, concurrent 669k/s worst 845us. After packed u64 metadata plus validated SNMFST01 mmap artifacts: compile 1.529s, artifact 15327867 bytes, idle RSS 3280 KiB/HWM 192620 KiB, hit 684727/s p99 1.701us, miss 827703/s p99 1.308us, reload compile 1.663s, critical swap 591ns, concurrent 709k/s worst 879us; packed memory mode idle RSS 18144 KiB justified mmap. Daemon compiles/reuses fingerprinted mmap artifacts with atomic rename/current+previous retention and fail-closed reload. RwLock whole-index Arc swap retained and no arc-swap dependency/verdict cache added because p99 is far below 50us and swap measured sub-us; cache invalidation risk unjustified. Security parser/matcher regression covers double-pipe domain caret form, underscores and original row priority; deterministic million-name reference cross-check, parser proptest and counting-allocator no-alloc lookup test pass. Fixed 150ms GUI drain removed: worker channels wake Slint event loop, 10s timer only for housekeeping, hidden windows skip model/chart rendering and collector sampling backs off to <=10s; daemon 100ms maintenance queue correlation is separate. Final verification: fmt PASS, run-capped workspace check PASS, workspace tests 432 pass/0 fail/5 ignored, static clippy PASS, snm-fw windows-gnu check PASS, release build PASS. check-cpu PASS avg 6.47%, first half 10.73%, second half 2.20%, growth -8.53pp, peak RSS 233276 KiB, RSS growth 2.37%. Final hidden Xvfb measurement after in-window Tray control unmapped window: visible 7.80%/5s then hidden 0.83%/60s, peak RSS 375396 KiB, per-thread 30s total 0.767%; no legacy tray host existed in Xvfb so no desktop tray-host claim. spacenetmon 38646264 bytes, spacenetmond 6355424 bytes; GUI PID 3324730. |
| WM01 | Verify Windows/macOS tray-menu parity already implemented | done | 1 | Already-done audit confirmed 1a72550 native Windows/macOS menu parity; added host-independent NATIVE_TRAY_MENU_ELEMENTS construction plus Linux-run tests covering full item order/disabled protection header/every shared TrayCommand mapping; fixed platform-honest tray cycles so Windows/macOS omit Ask and Windows omits inbound Reject while Linux/macOS semantics are preserved; verified fmt, workspace check, focused tray tests 7/7, workspace tests 436 pass/0 fail/5 ignored, snm-app windows-gnu check via temporary user-local MinGW, snm-fw windows check, clippy -D warnings, release build, Linux GUI PID 3368571; no Windows/macOS runtime validation claimed |
| WM02 | Produce Windows/macOS manual runtime-validation kit | blocked-manual | 1 | Manual validation kit complete in docs/platform-validation.md plus HANDOVER accuracy updates; it covers Windows/macOS service, firewall, unsupported-rule, safe-apply/disable-all, DNS/adblock/encrypted-DNS, threat, TLS, tray, notification, update-list, upgrade/downgrade, uninstall evidence and audited static watch items. Verified cargo fmt --check and cargo check --workspace through run-capped; docs-only change, no runtime tests applicable. blocked-manual because real Windows 11/macOS systems are unavailable from this Linux host; a human must execute the checklists before runtime support can be claimed. |
| SC01 | Add local opt-in scorecard learning storage | done | 1 | Implemented opt-in local scorecard storage foundation: four exact schema tables, sanitized app/destination keys, in-memory 60s/exit batched ingest beside connection-history persistence, capture-only nullable byte deltas, retention/prune/300k cap/hourly decay/clear primitives, disclosure text/README privacy note, and 20 focused DB-rule tests. No Scorecard UI, scoring, baseline model, feedback workflow, tray integration, daemon change, network use, dependency, or firewall action. Verified cargo fmt --check, run-capped workspace check, focused 20/20 tests, workspace tests 456 pass/0 fail/5 ignored, static clippy gate PASS, release build PASS; live database schema observed read-only and release GUI restarted PID 3523444. Linux only; no Windows/macOS runtime validation. Hour-of-day uses current local UTC offset rather than historical DST reconstruction. |
| SC02 | Implement deterministic advisory scorecard engine | done | 1 | Implemented deterministic pure scorecard rule engine: ItemContext/prefetch aggregation, catalog availability distinction, factors S01-S08/S10-S12/R01/R03 with weights/inactive reasons, exact S08 threshold, local halving, stable ordering/clamping/bands, baseline representation/learning gate/text helpers. No UI/worker/unusualness/R02/S09/S13/S14/R04/network/daemon/firewall/runtime wiring. Verified fmt, run-capped workspace check, focused 45 pass/1 ignored, workspace tests 481 pass/0 fail/6 ignored, clippy static PASS, release benchmark 10k in 17.852ms (<200ms), release build PASS; Linux only, no Windows/macOS runtime validation; GUI not restarted because engine is unused and no runtime behavior changed. |
| SC03 | Add Scorecard tab and operator workflow | done | 19 | Implemented Scorecard tab/workflow: tab id 10 with original icon, shaped band chips/words, sort/view/review controls, stable keyed 1000-row capped table, toolbar app/host/port/proto/band/score tokens, navigation/favorite/block-domain context actions, details/help integration, settings category 5 with array titles and honest learning/disclosure/clear/reset controls; crossbeam worker prefetches local catalog/geo/blocklist/baseline data off UI thread, propagates live first-seen spans, drops stale runs and stays inactive while hidden; scoring is explicitly rules-only. Final verification: external cargo fmt PASS, run-capped workspace check PASS, workspace tests 495 passed/0 failed/6 ignored, release build PASS, final clippy static PASS, CPU gate PASS 7.60 percent avg/238304 KiB peak RSS; Xvfb 1280x720 dark+light smoke showed live rows and score details without layout clipping. Post-verification inactive-label text correction passed fmt and run-capped cargo check -p snm-app --tests. Linux runtime only; no Windows/macOS runtime validation. Baseline unusualness, decisions/feedback, tray count and notifications remain SC04-SC06; tray/notify settings currently persist only. Pre-text-fix release spacenetmon 39284856 bytes (+592768 over SC02), spacenetmond unchanged. |
| XP01 | Implement opt-in cross-platform LAN explicit CONNECT proxy | done | 2 | LAN explicit CONNECT proxy completed: backward-compatible bounded lan_proxy config with exact private interface/address bindings (max 8), private canonical ACLs (max 64), acknowledgement, fail-closed corrupt migration; supervised exact-address listeners close/rebind without wildcard fallback, pre-CONNECT ACL, aggregate rejections, no local app-scope matching; Linux exact-endpoint nft input defense and exact-source forwarded UDP/443 fallback; UI/setup/help/docs/manual-validation kit updated. Verified implementation fmt/workspace+daemon/feature-off checks and focused tests; external XP01 log fmt PASS, workspace check PASS, workspace tests 503 pass/0 fail/6 ignored incl netns LAN proxy ACL/rebind/UDP fallback, snm-fw windows check PASS, release build PASS; finalize clippy static PASS after one lint-only needless-borrow fix; TLS-enabled Windows daemon cross-check PASS with temporary MinGW; macOS daemon cross-check remains blocked before Rust typecheck by ring Darwin C toolchain; release GUI Xvfb smoke PASS PID 4038655. Caveats: no Windows/macOS runtime validation and macOS LAN-proxy code is source-reviewed but not compile-proven; UDP fallback Linux-only, exact configured sources only, effective only when this host forwards their traffic; source-network identity is not spoof-proof. |
| SC04 | Add local baseline unusualness model | done | 3 | Implemented local baseline unusualness: plain-Rust Laplace-smoothed host/port/ASN/start-hour U with alpha 0.5, 0.4/0.2/0.2/0.2 weights and ASN-missing renormalisation; attention-only visible U01 round(0.15U) bonus max +15; mature-baseline S04-S08 activation; prior-UTC-day novelty baseline loading; table/details/per-app/header learning state plus help/settings text. External verification before non-substantive finalize edits: fmt PASS, run-capped workspace check PASS, workspace tests 511 pass/0 fail/6 ignored incl exact U arithmetic/boundaries/never-seen host/ASN renorm/start-hour/prune-decay/determinism/UI evidence, Windows snm-fw cross-check correctly skipped because no fw/core/daemon source changed, release build PASS 4m20s, cgroup peak 4096MiB. Final tree fmt+diff check PASS and clippy static PASS 26.05s. Caveats: Linux-host validation only, no Windows/macOS runtime validation; capture-dependent S08 and missing GeoIP stay explicit/inactive; suggestions/decisions/tray/notify remain SC05/SC06. |
| SC05 | Add scorecard feedback and preference suggestions | done | 4 | Implemented local scorecard feedback and suggestions: Looks fine/Suspicious/Undo/Watch UI and context actions, decision-time 16-feature snapshots, R02/R03 scoring, deterministic full-batch logistic regression (rate 0.1, L2 0.01, max 300 iterations, 1e-5 early stop), worker-only training/persistence/reuse/reset semantics, block-domain suspicious feedback, settings/help/README/HANDOVER privacy text, and focused model/store/factor/UI/domain regression tests. Suggestions never alter score or band; existing protection actions unchanged apart from the specified feedback side effect. Repair split Slint-independent application/domain code into the snm-app library target and compiles the giant Slint macro through separate snm-app-ui after the monolithic GUI test rustc hit 4.06GiB anonymous RSS in the 4GiB cgroup; runtime behavior unchanged. Final external verification: cargo fmt PASS, run-capped cargo check --workspace PASS, cargo test --workspace --no-fail-fast PASS with 529 passed/0 failed/7 ignored, Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed, cargo build --release PASS in 5m29s, cgroup peak 3718MiB. Finalize fixed one lint-only useless_vec warning; cargo fmt --check PASS and .devin/check-static.sh PASS (clippy warnings denied, 38.96s). Linux-host validation only; no Windows/macOS runtime validation claimed. Tray count publication and notifications remain SC06; reset suppresses retraining until feedback changes. |
| SC06 | Integrate scorecard with tray notifications and docs | done | 3 | Implemented scorecard tray/notification integration: conditional Review count (Review plus High attention) in TrayPanel and Linux modern/legacy menus, OpenScorecardTab pipeline to tab 10, Windows/macOS native menus unchanged; 24h per-item notification cooldown with first-run baseline suppression, transition-only advice text, verbatim Events entries, privacy-name hiding and hidden periodic scoring only when enabled; S09 beaconing from bounded local behaviour_starts; settings/help/README/REQUIREMENTS/AGENTS/HANDOVER docs plus honest S13/S14/R04 and omitted Overview-card decisions. External verification after repair: fmt PASS, run-capped workspace check PASS, workspace tests 539 pass/0 fail/6 ignored, Windows snm-fw cross-check correctly skipped because no fw/core/daemon source changed, release build PASS 4m42s, cgroup peak 4020MiB. Finalize fixed legacy X11 menu-height dismissal consistency; fmt and run-capped cargo check -p snm-app --bin PASS, static clippy PASS 1m08s. Windows GNU snm-app compile PASS in implementation; macOS app cross-check is blocked before Rust typecheck by ring host-cc Darwin flags/no macOS C toolchain. Pre-correction release spacenetmon 40654968 bytes (+2008704 over pre-SC01; isolated SC06 delta unavailable because SC04/SC05 sizes were not recorded). No new dependency/network use; full quality gate deferred to QL06; no Windows/macOS runtime or interactive tray-click validation. |
| IC01 | Build resilient application icon pipeline and non-empty fallbacks | done | 2 | Implemented local resilient icon chain: Linux background freedesktop theme/desktop-entry index with inheritance, size/scalable matching, hicolor/pixmaps, Flatpak/Snap/AppImage integration and nonblocking pending fallback/refresh; Windows PID path recovery plus Store package logo/exact-size extraction; macOS .app bundle identity/path; non-empty system/globe/letter fallbacks across all row builders. Cache keys use executable plus bundle/package/service identity where available, bounded 600-entry/estimated-5MiB LRU eviction, 10-minute negative entries, short pending entries; 64px sources downscaled for HiDPI. IC02/IC03 catalog/pack hook points exist but no brand/category coverage is claimed. Verification: implementation fmt, cargo check lib/tests, GUI clippy, 19 focused icon tests, Windows snm-app cross-check, synthetic macOS icon-module compile PASS; Linux smoke first lookup 0-1ms fallback then themed icons. External IC01 log fmt PASS, run-capped workspace check PASS, workspace tests 556 pass/0 fail/6 ignored, Windows snm-fw cross-check correctly skipped because no fw/core/daemon change, release build PASS 3m44s, cgroup peak 4096MiB; finalize .devin/check-static.sh PASS 1m06. Release spacenetmon 40724856 bytes. Caveats: no Windows/macOS runtime validation, Windows process/Store recovery best-effort permission dependent, macOS only synthetic compile evidence; leak/CPU/security gates deferred to quality rows. |
| IC02 | Build offline permissive icon pack and coverage report | done | 2 | Implemented offline permissive icon pack: reproducible deflate icons.pack 2431055 bytes with 3397 icons (30 Tabler MIT glyphs plus 3367 license-compatible Simple Icons brands), manifest/report/attribution/NOTICES, pinned SHA-256 inputs, deterministic size-drop rule, and --check-icons validation. Added validated lazy per-icon decode, offline category/process-type fallback, cache-key category hints, bounded coverage/fallback accounting, display-time-only category glyphs in Adblock/Firewall/connection rows, Settings Data and storage coverage, spacenetmon --icon-report, focused tests, and docs/help. License breakdown: Simple Icons Apache-2.0 49, BSD-3-Clause 5, CC-BY-2.5 1, CC-BY-3.0 4, CC-BY-4.0 19, CC0-1.0 3259, MIT 29, Unlicense 1; 105 copyleft/share-alike/noncommercial/no-derivatives/MPL/custom-license brands excluded, zero dropped for size. External verification: fmt PASS, run-capped workspace check PASS, workspace tests 565 passed/0 failed/6 ignored, Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed, release build PASS 4m40s, cgroup peak 4096MiB. Finalize target/release/icon-pack-builder --check-icons PASS byte-identical; spacenetmon --icon-report rc0 showed platform 18, bundled 37, letter fallback 131, pending 0, cache 186 entries at the 5.0MiB bound, platform index ready, and embedded/local-file-only inputs; release spacenetmon 43429496 bytes. Caveats: coverage is a bounded current-cache snapshot rather than lifetime census, one nonfatal unsupported python3.xpm image-format warning occurred on this Linux host, brand resolution/settings remain IC03, no Windows/macOS runtime validation, and leak/CPU/security gates remain quality-row work. |
| IC03 | Link catalog entries to bundled icons and add icon settings | done | 7 | Implemented schema-2 catalog icon column/assets and compatibility: rebuilt both catalogs, 13,892 entries/62,230 identifiers in catalog.sqlite, 179 SRC-PROJECT entries with 95 icon-mapped, 84 core entries deliberately unmapped where no exact permitted pack id exists or the match is ambiguous (for example Visual Studio Code and combined MySQL/MariaDB), 79 bounded process aliases, plus 350 exact v2fly brand mappings for 445 icon-mapped entries total. Added validated alias import, schema-1 compatibility/checksum tests, platform-brand-category-letter resolution, persisted prefer-built-in/show-brand settings with cache refresh, catalog brand icons in application/connection/favorite/Adblock/Firewall rows, VSCodium separation, and docs/help/HANDOVER updates. External IC03 verification PASS: fmt, run-capped workspace check, workspace tests 576 pass/0 fail/6 ignored, release build 4m59s, cgroup peak 4096MiB; Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed. Finalize target/release/catalog-builder rc0 regenerated both catalogs; independent Python SQLite inspection confirmed schema 2 and content checksums. Reduced-width 1280x700 Xvfb release smoke opened Settings/Data & storage Application icons in dark+light without clipping/crash (StatusNotifier fallback because no legacy tray host). Linux-only runtime evidence; no Windows/macOS runtime validation, leak/CPU/security gates remain dedicated quality rows. |
| NG01 | Add network device model and cross-platform neighbor readers | done | 4 | Implemented durable local network-device foundation: stable mac/ip ids, metadata/kind/confidence/user fields, this-computer/gateway/virtual-cluster evidence, bounded 512-row userdb network_device schema with additive migration, rekey cleanup, offline-transition persistence and migration/bounding/round-trip tests; Linux proc+ip neigh and IPv4/IPv6 route parsers, Windows GetIpNetTable2/GetIpForwardTable2, macOS routing-sysctl readers/fixtures; collector/main integrate passive neighbor+mDNS inventory and replace locale-dependent arp -a. External verification PASS: cargo fmt --check, run-capped workspace check, workspace tests 594 passed/0 failed/6 ignored, release build 4m34s, cgroup peak 4008MiB; earlier proc_net_arp fixture failures were corrected before the final PASS. Finalize exact-file scratch cross-checks PASS for x86_64-pc-windows-gnu and x86_64-apple-darwin, git diff --check PASS; release spacenetmon 43539320 bytes. Caveats: Linux-only runtime evidence, Windows/macOS compile-checked but not runtime-validated, Linux policy-routing/fwmark tables unsupported, vendor/OUI empty until NG02, graph UI/active scanning remain later rows, and static/leak/CPU/security gates remain dedicated quality rows. |
| NG02 | Add OUI vendor lookup and device classification | done | 2 | Implemented embedded IEEE MA-L/MA-M/MA-S/IAB SNMOUI01 pack: 59,370 entries, 635,782 compressed bytes, sha256 fe5d1281820aa240211a35481d3a7710f553ff559de93bd8df05a65590f049e9, pinned gzip sources/manifest, reproducible builder/checker, and redistribution review recording the Debian-preserved IEEE terms that copyright is not asserted and distribution is not restricted; no GPL vendor list. Private/randomised MACs display Private address; malformed/multicast addresses get no vendor. Added deterministic passive kind guesses with confidence/reasons from gateway, mDNS service/TXT-model/name, hostname, and meaningful vendor evidence; persisted bounded mdns_model/kind_reason; user kind/name overrides remain authoritative; bounded 512-device in-memory inventory feeds LAN rows without per-row database reads. External verification PASS: cargo fmt --check, run-capped cargo check --workspace, workspace tests 607 passed/0 failed/6 ignored, release build 4m34s, cgroup peak 4096MiB; Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed. Finalize target/release/oui-builder --check PASS byte-identical, IEEE redistribution text rechecked at the recorded URL, git diff --check PASS; release spacenetmon 44,222,328 bytes. Caveats: Linux-host unit/integration evidence only, no Windows/macOS runtime validation or full GUI smoke, active-port evidence remains NG03, graph/details remain NG04, vendor is registrant evidence rather than identity proof, mDNS model evidence depends on advertisements, and static/leak/CPU/security gates remain dedicated quality rows. |
| NG03 | Add passive and opt-in active LAN discovery | done | 5 | Implemented passive-first opt-in LAN discovery: first-use consent modal plus Settings Network controls/status, per-interface scan switches, manual Scan now/Stop and off/5/15/30/60-minute scheduling, offline retention/export/clear; bounded scanner accepts only directly attached RFC1918/IPv4-link-local/ULA/IPv6-link-local networks at one /24-equivalent or less per interface, refuses public/non-local targets, caps interfaces/targets/concurrency/rate/memory shape, uses unprivileged ICMPv4 echo where OS-permitted, short TCP connects to 22/80/443/445/548/631/9100/554, and interface-bound SSDP M-SEARCH; active evidence merges into inventory/classification/userdb persistence with fresh-evidence precedence. Final external verification round PASS: cargo fmt --check, run-capped workspace check, workspace tests 627 passed/0 failed/6 ignored, cargo check -p snm-fw --target x86_64-pc-windows-gnu, release build, and skip-safe Linux netns veth/TCP scanner test 1 passed in 16.92s; cgroup peak 3905MiB. Repair coverage fixed selection-before-cap ordering, netns-aware Unix getifaddrs enumeration, and daemon test SNM_DAEMON_STATE_DIR isolation. Caveats: Linux-host evidence only, Windows/macOS scanner runtime unvalidated, ICMPv6 unsupported, ICMPv4 depends on OS permission/helper, firewalled/sleeping devices can be missed, port/SSDP/type evidence is weak inference not identity proof, no real heterogeneous LAN or GUI smoke, same-namespace netns test is not cross-namespace ARP fidelity evidence. |
| FD03 | Implement forwarding device rules editor enforcement and safe apply | done | 7 | Implemented persistent daemon-owned forwarded-device rules: ordered MAC/IP from-to-both allow/drop/reject model with immutable snapshots, scope/interface/zone/group/expiry/audit/hit metadata, safe-apply rollback, daemon expiry, group synchronization, events, Linux nftables enforcement, neighbour-following dynamic MAC destination sets, platform-aware editor/preview/quarantine and graph/forwarded-flow/address/TLS entry points; macOS pf and Windows WFP subsets reject unsupported forms explicitly. Final external verification PASS: cargo fmt --check, run-capped cargo check --workspace, cargo test --workspace --no-fail-fast 657 passed/0 failed/6 ignored, cargo check -p snm-fw --target x86_64-pc-windows-gnu, cargo build --release, and .devin/test-forwarded-device-netns.sh 1 passed in 45.06s proving MAC drop IPv4+IPv6/second device unaffected/neighbour-IP following without chain reload; cgroup peak 2655MiB. Earlier rounds exposed and fixed a UI type mismatch, cross-family rendering failures, and namespace IPv6 baseline failure. Externally verified binaries: spacenetmon 45606648 bytes (+1021440 over NG03), spacenetmond 6585296 (+136432). Finalize bumped IPC protocol 10 to 11 for the new wire surface and corrected ordering documentation; heavyweight verification not rerun per finalize rule. Implementation-phase Windows daemon and apple snm-fw cross-checks were recorded with documented toolchains. Caveats: Linux runtime evidence only, no Windows/macOS runtime validation or real heterogeneous-LAN/post-FD03 GUI smoke; macOS is IP-only, Windows IP/interface-only with no MAC/ports/true reject; device identity is spoofable network evidence, management warnings heuristic, same-switch/alternate-path traffic outside scope; NG04 graph foundation is carried forward but NG04 remains in_progress; static/leak/CPU/security gates remain later rows. |
| NG04 | Add Network graph tab layout drawing settings and details | done | 7 | Done: Network graph tab id 11 with original icon/help/shared controls, offline-pack plus original device pictograms and non-color-only offline state, deterministic worker radial layout with persisted draggable pins/Auto/Fit/pan/zoom/500-node cap/viewport culling, hidden-tab no-work design, logical Internet/traffic overlay, NG-02 details actions, Settings Network graph category, and FD03 prefilled device-rule/quarantine integration. Final polish keeps actions visible-disabled with a direct forwarding-off hint and renders exact initial previews. External verification PASS after memory repair: initial workspace-test compile cgroup-OOM was traced to snm-app-ui dev-profile debuginfo plus incremental state, fixed with package-specific dev/test debug=0 incremental=false and documented in AGENTS/.devin README; final cargo fmt --check PASS, run-capped cargo check --workspace PASS 35.05s, workspace tests 658 passed/0 failed/6 ignored including layout determinism/bounds/cap/manual positions/hidden-tab/viewport-fit/offline/settings-index/forwarding-off regressions, release build PASS 7m12s; Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed; cgroup peak 4096MiB. Finalize release smoke without recompile PASS in isolated 1280x760 Xvfb with 1280x720 window dark+light: live host inventory produced 9 nodes/8 devices/8 online, Fit interactive, process healthy; dark gateway details click showed visible-disabled Create device rule/Quarantine plus exact forwarding-off hint. .devin/check-cpu.sh relevance documented but dedicated CPU/static/leak/security/quality rows were not run. Caveats: Linux-host runtime evidence only, no Windows/macOS runtime validation or controlled heterogeneous multi-subnet LAN test; graph lines are logical rather than physical topology, type/vendor/MAC evidence is not identity proof, traffic thickness uses exact capture bytes when present otherwise connection-count evidence, NG-14 notification delivery remains NG05 scope. |
| NG05 | Finish network graph notifications tests and documentation | done | 2 | Implemented NG-14 unified default-off new-device notification and Events delivery: bounded runtime NetworkDeviceJoinTracker correlates passive/active inventory joins with Linux FWD-12 forwarded observations, skips correlation while the category is off, uses the first inventory observed while enabled as baseline, synchronizes notify_network_devices and notify_forwarded_device as backward-compatible aliases, uses notify_private five-minute per-key cooldown, hidden-name and sound semantics, and states spoofable IP/MAC identity limits. Completed the NG-18 Windows parser gap through network/windows_shape.rs fixtures and made verify-task explicitly rerun the skip-safe LAN netns scanner for NG05. Updated Settings/help text, README, REQUIREMENTS, AGENTS, HANDOVER, and cleanup/privacy guidance. Source review: no added dependency, cloud/device-identity lookup, runtime icon network access, raw socket, passive-graph privileged daemon dependency, or correlation work while the category is off. External verification PASS: cargo fmt --check, run-capped cargo check --workspace 34.22s, workspace tests 672 passed/0 failed/6 ignored, release build 6m18s, LAN netns scanner 1 passed in 16.92s, cgroup peak 4096MiB; Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed. Finalize did not recompile: spacenetmon 45681912 bytes (+33536 over NG04), spacenetmond 6585296 unchanged; isolated 1280x760 Xvfb/1280x720-window release smoke stayed healthy, Network graph opened with live inventory, New device joined was off by default, the switch wrote both alias keys on/off together, and no new-device Events rows were written for pre-existing inventory after enablement; settled 30s graph-visible whole-app sample 6.30 percent CPU/335436 KiB peak RSS enabled versus 6.47 percent/335456 KiB after off, within live-host noise. git diff --check and bash syntax PASS. Caveats: Linux-host evidence only, no Windows/macOS runtime validation, correlation is runtime-only, forwarded detection is Linux-only, no real newly joining physical device or desktop-notification delivery outside Xvfb was exercised; static/leak/security/CPU quality gates remain dedicated ME/SL/QL rows. |
| ME01 | Optimize memory use after all feature work | done | 7 | Completed verified bounded memory pass across DNS/TLS/QUIC/capture/collector/NetFlow/catalog/identity/notification/scorecard/UI state plus startup feed allocation repair. External verification PASS 2026-12-17T04:38:22+01:00: fmt, workspace check, workspace tests 696 passed/0 failed/6 ignored, snm-fw windows-gnu check, release build 6m02s, check-leaks PASS zero definite/indirect leaks in snm-core/snm-ipc/snm-dns/snm-fw (real snm-dns observer Arc cycle fixed; residual Rust/libtest noise), check-cpu PASS. 30s Xvfb idle baseline vs final: avg CPU 7.37% -> 3.57% (-51.56%), peak RSS 210176 -> 204184 KiB (-2.85%), RSS growth 0.64% -> 0.07%. Matching no-recompile visible-tab smoke pre/post: Scorecard RSS 438440 -> 419368 KiB and hidden 438448 -> 419388 KiB; connections/apps/network graph also modestly lower, CPU samples noisy but Scorecard 48.76 -> 34.28 and hidden 2.43 -> 1.62 ticks/s. Binaries: spacenetmon 45681912 -> 45795576 bytes (+113664/+0.25%), spacenetmond 6585296 -> 6580840 bytes, icons.pack unchanged 2431055. Linux-only short Xvfb evidence; no Windows/macOS runtime validation, long soak, GUI/daemon Memcheck, saturated-connection/icon-cache stress, or static/security/quality-gate completion (deferred to SL/QL rows). Bounded capture/scorecard/UI histories are explicit tails; extreme flow churn can restart per-flow capture measurement windows and applications beyond the exact-counter cap are unmeasured. |
| SL01 | Rerun final SonarLint-equivalent static-analysis gate | done | 5 | Done: post-ME01 SonarLint-equivalent warning-fix pass completed with zero final denied clippy warnings and no added suppressions or disabled lint groups. Fixes covered type_complexity in catalog/icon-pack builder helpers, derivable_impls for IconLookupHints, collapsible_if in OUI ordering validation, temporary cloned one-element slices in capture/firewall/scorecard/daemon tests and forwarded-device UI wiring, manual_is_multiple_of in graph/scorecard/core tests, excessive f32 precision in the graph-angle test, needless_range_loop in the macOS sockaddr parser while preserving RTAX_MAX bounds/offset behavior, redundant Option combinators in numeric IP port parsing, contains_key assertions, and connection-activity double lookup while preserving bounded LruCache recency semantics. Final external verification PASS 2026-12-17T05:57:11+01:00: cargo fmt --check, run-capped cargo check --workspace, workspace tests 696 passed/0 failed/6 ignored, cargo check -p snm-fw --target x86_64-pc-windows-gnu, run-capped cargo build --release 4m38s, and .devin/check-static.sh PASS cargo clippy --workspace --all-targets -- -D warnings in 34.33s with STATIC.md recording PASS; final cgroup peak 4096MiB exactly at cap. Finalize git diff --check PASS. Caveats: Linux-host compile/test evidence only, snm-fw Windows result is compile-only not runtime validation, macOS parser change has workspace parser/unit coverage but no macOS runtime validation, and SL01 does not replace leak/CPU/security/final QL06 gates. |
| QL06 | Final continuation quality gate and release handover | done | 3 | Done: unconditional final continuation gate/handover completed. verify-task delegates QL06 to final-quality-gate.sh, which preflights all non-QL06 rows terminal with only PL03 architectural-boundary and WM02 manual-validation exceptions, then sequentially runs fmt, workspace check/tests, Windows snm-fw/snm-daemon/snm-app cross-checks, TLS feature on/off checks, release build, all quality gates, daemon/firewall/DNS-bypass/LAN namespace tests, reduced-width Scorecard release GUI smoke, scorecard/adblock benchmarks, artifact sizes, and QL06-FINAL.md. Added strict 22-test daemon netns runner, exact-title/viewable Xvfb GUI harness, LAN binary validation/evidence markers, CPU Xvfb cleanup hardening, and honest leak/security report caveats; repair fixed the XGetImage BadMatch harness lifecycle/window-selection failure without weakening screenshot checks. Final external verification PASS 2026-12-17T07:57:38+01:00 in 896s: workspace tests 696 passed/0 failed/6 ignored across 23 targets; clippy PASS, Valgrind 4 packages PASS with zero definite/indirect leaks, CPU PASS 4.37 percent avg/-3.67pp growth/205592 KiB peak/0.22 percent RSS growth, security PASS; 22/22 daemon netns, 3/3 firewall namespace, 1/1 DNS-bypass, LAN scanner PASS; 1280x720 Scorecard XTEST smoke PASS with content diff 0.2125; scorecard 10000 items in 19.657ms; adblock 300k acceptance parse 503.139ms/compile 383.157ms and synthetic 1m index compile 1.882s/artifact 15327867 bytes/hit p99 1.679us/miss p99 718ns. Artifacts: spacenetmon 45794168 bytes (+7147904 over pre-SC01), spacenetmond 6580840 (+225416), icons.pack 2431055. cgroup peak 4096MiB exactly at cap. Caveats: Linux runtime only, Windows compile-only, no Windows/macOS runtime validation; WM02 manual hardware validation and PL03 architectural boundary remain; Xvfb has no real desktop tray; LAN evidence is same-namespace veth/TCP not physical heterogeneous LAN or cross-namespace ARP; Memcheck excludes daemon/GUI and snm-dns has non-fatal unattributed possible/still-reachable retention; cargo audit rc0 included a crates.io yanked-check timeout; REQUIREMENTS needed no product-behavior edit. |
| CB05 | Coverage test harness builder lint and first 40 catalog test rows | done | 2 | Done: 60 coverage rows (5 Linux, 19 Windows, 24 cross-platform executable, 12 macOS bundle-id) validate exact TSV shape/platform/ownership and resolve expected display names through production catalog lookup in the non-UI snm-app library target; bundle-id rows use the existing production service-identifier fallback until CB02 implements process-order bundle matching. Builder lint now rejects summaries over 60 chars, descriptions over 240 chars or outside mechanical 1-2 terminal-punctuation-sentence shape, forbidden summary/description tokens safe secure malware recommended best easiest fastest intuitive leading powerful revolutionary seamless ultimate, empty/non-HTTPS homepages, categories outside the controlled existing-plus-CAT-36 vocabulary including other, and entries without primary identifiers; aliases do not count. Corrected microsoft-update overlong summary, sshd/openssh-client secure wording, msmpeng malware wording. No categories or icon mappings added. Schema remains 2; catalog.sqlite updated once, 13451264 bytes, checksum valid, catalog_version 2026-12-18. External verification PASS 2026-12-18T10:52:00+01:00: cargo fmt --check, cargo check --workspace 3m38s, cargo test --workspace --no-fail-fast aggregate 707 passed/0 failed/6 ignored across 23 targets including coverage and lint tests, cargo build --release 12m51s; cgroup peak exactly 4096MiB. Finalize static inspection: all 179 core source rows represented in DB and no current lint violations; builder compile/unit-tested but not rerun as another catalog rewrite. Linux compile/test evidence only; no GUI smoke or Windows/macOS runtime validation. CAT-42/43/44 helper/version/metadata/report coverage remains CB02/CB03/CB04 scope. |
| CB02 | Catalog matching bundle id helpers version suffix and package aliases | done | 3 | Done: CAT-05..CAT-13 process matching implemented with UI user override first, exact exe_path, macOS outermost bundle_id as name-only, legacy service identifiers retained for compatibility, exe_name, platform-scoped aliases plus Flatpak/Snap package candidates, then one literal [-_]?v?\d+(\.\d+)* version-stripped fallback with minimum length 3; Windows lowercase .exe ordering/casing behavior is preserved. Shared non-UI identify.rs owns XML plist and outermost .app derivation with a 512-entry LRU, while icon extraction still uses the closest bundle resources; the process catalog cache remains 2048-entry LRU and keys include exe_path. Builder lint enforces at most 2 aliases per entry. Curated aliases dropped 79->69: eight overflow names moved to exact identifiers (chromium-browser-stable, brave-browser-nightly, google-chrome-unstable, google chrome helper (renderer), python3.11-python3.14) and redundant bare wslservice/riotclientuxrender aliases removed; no unresolved collision remains. Schema-2 catalogs rebuilt once: catalog.sqlite 13,459,456 bytes, 13,892 entries, 62,228 identifiers, 69 aliases, max 2 per entry; catalog-ccbysa.sqlite 65,536 bytes, 36 entries/identifiers. The first verification round exposed obs32 numeric fallback bypassing Windows-only alias scoping; final code suppresses fallback only when the exact input is exclusively aliased on incompatible platforms. External verification PASS 2026-12-18T12:37:13+01:00: cargo fmt --check, cargo check --workspace 2.21s, cargo test --workspace --no-fail-fast aggregate 716 passed/0 failed/6 ignored across 23 targets including ordering, nested-helper confidence, version grammar, Python stem, package-alias, platform-casing, alias-cap, coverage and regression tests, cargo build --release 5m08s; cgroup peak exactly 4096MiB. Finalize SQLite count/metadata inspection and git diff --check PASS. Caveats: Linux-host compile/test evidence only, no GUI smoke, no real macOS Chrome/Electron helper validation, and no Windows/macOS runtime validation. Formal CAT-08 grammar/example tension is documented: real /usr/bin/python3.12 paths match python3 through file-stem exe_name lookup before fallback, while a bare python3.12 string follows the literal grammar and strips to python. |
| CB04 | Catalog coverage report command settings line and export | done | 2 | Done: CAT-26 through CAT-30 and CAT-44 implemented. spacenetmon --catalog-report prints a bounded local-only TSV from retained connection-activity app/executable groups with exact columns app_name, executable_file_name, platform, macos_bundle_id, metadata_name, metadata_publisher, connection_count, last_seen, sorted by connection count descending with deterministic name/path tie-breaks. Metadata columns remain honestly empty pending CB03. Paths are omitted by default; --include-paths appends executable_path and redacts only the exact home prefix to ~. Settings Data & storage shows the exact N of M apps seen have no catalog information line and Export list writes the same no-paths TSV to a user-selected local file; no telemetry, network access, or upload exists. Sample row shape: alpha process<TAB>alpha<TAB>linux<TAB><empty><TAB><empty><TAB><empty><TAB>3<TAB>2023-11-14 22:13:20 UTC. Shared non-UI production matching helpers preserve user-entry/exact-path/bundle/service-identifier/name/alias/package/version-fallback semantics; custom user entries count as information while plain display overrides do not. Focused tests cover TSV shape, filtering/sorting, path exclusion, home redaction, empty input/database, database grouping, user-entry semantics, and synthetic macOS bundle ids. External verification PASS 2026-12-18T14:12:31+01:00: cargo fmt --check, cargo check --workspace 31.98s, cargo test --workspace --no-fail-fast aggregate 723 passed/0 failed/6 ignored across 23 targets, cargo build --release 5m59s; cgroup peak exactly 4096MiB. Finalize documentation update and git diff --check PASS. Caveats: Linux-host compile/test evidence only, no interactive Settings export GUI smoke, synthetic XML-plist macOS fixture only, no Windows/macOS runtime validation, counts represent retained app/executable groups rather than installation-wide applications, and historical rows cannot reacquire OS service identifiers available only from a live pid. |
| CB03 | Local application metadata fallback worker UI and tests | done | 5 | Done: CAT-14 through CAT-25 and CAT-43 local metadata fallback implemented. Non-UI app_metadata.rs reads absolute-path-only confined macOS XML/binary Info.plist data, Windows version resources through existing windows-sys Win32_Storage_FileSystem, and Linux shared desktop-entry metadata; strict control/bidi stripping, whitespace collapse/length caps, controlled category mapping, 2048-entry path/mtime/size LRU, 256-path deduplicated worker, asynchronous detail/prompt refresh, report metadata columns, and exact non-verified wording are wired. Metadata is suppressed for catalog/custom-user information or user overrides and never feeds scorecard, firewall trust, rule suggestions, auto-allow, or defaults. No dependency added: plist is MIT-compatible but unnecessary; installed macOS binary/XML prevalence cannot be counted on this Linux host. External verification PASS 2026-12-18T16:38:25+01:00: cargo fmt --check, cargo check --workspace 2.04s, cargo test --workspace --no-fail-fast aggregate 743 passed/0 failed/6 ignored across 23 targets including fake XML/binary plist, fake version resource, desktop-entry, hostile 10000-character/control/bidi, cache/queue bound, exact wording, report display-only, scorecard-isolation, and Linux warm-read under-20-ms-per-app assertion tests, cargo build --release 6m05s; cgroup peak exactly 4096MiB. Finalize git diff --check PASS and HANDOVER updated. Caveats: Linux compile/test evidence only, no interactive GUI smoke, no Windows/macOS runtime validation, no real macOS inventory measurement, and the Windows API caller is registry-feature-inspected but not Windows-runtime validated. |
| CB01a | Curated catalog batch sync backup mail passwords security | done | 2 | Done: CB01a curated sync/backup/mail/password/security catalog batch completed with 44 project-authored CC0 entries, 134 verified platform identifiers, 89 coverage rows, and CAT-36 fallback mappings/tests using only existing glyphs. No final identifier collision exists. catalog.sqlite was rebuilt once as schema 2/version 2026-12-18 with 13,936 entries and 62,362 identifiers; size delta +36,864 bytes and independently recomputed sha256 0fd5629f09f1ce3d599bcdbc051f86d1240b0aab4d2a813284e05d1d0e7266db matches the embedded value. Detailed batch report and final external verification evidence are in the CB01a detail. External verification PASS 2026-12-18T18:23:04+01:00: cargo fmt --check, cargo check --workspace 2.69s, cargo test --workspace --no-fail-fast aggregate 743 passed/0 failed/6 ignored across 23 targets including production coverage-resolution and builder lint/schema/icon/collision coverage, cargo build --release 5m29s; cgroup peak exactly 4096MiB. Finalize read-only SQLite/source inspection and git diff --check PASS. Honest gaps remain omitted rather than guessed: KeePass non-Windows Mono identity, Dashlane Windows/Linux standalone process, LastPass Windows/Linux, and several enterprise non-Windows endpoint identifiers. Linux compile/test/static evidence only; no GUI smoke or Windows/macOS runtime validation claimed. |
| CB01b | Curated catalog batch network VPN development and virtualization | done | 2 | Done: CB01b curated network/VPN/development/virtualization catalog batch completed. Adds 74 project-authored CC0 entries (exact per-entry verified identifiers listed in the detail report), 231 verified identifiers (180 exe, 42 bundle, 7 launchd, 2 systemd), and 167 coverage rows; 53 entries use existing offline icon ids and 21 deliberately use empty-icon/category fallback because no icons may be added. Zero normalized core (id_type,value) collisions exist; v2fly same-brand domain entries remain separate and the pre-existing Linux tailscaled entry is unchanged. Evidence types: vendor/project documentation and repositories, Homebrew metadata, Scoop/installer/archive contents, package/snap/distribution data, and documented installed-copy evidence. catalog.sqlite rebuilt once as schema 2/version 2026-12-18 with 14,010 entries, 62,593 identifiers, 13,582,336 bytes (+86,016), checksum 8fa1bf2a7552a7da3ceac18d292b7c9c9cde686ec1cf018714246e5087ec25d7 matching embedded SHA-256; catalog-ccbysa regenerated valid at 65,536 bytes. External verification PASS 2026-12-18T19:31:18+01:00: fmt PASS, workspace check PASS 0.68s, workspace tests aggregate 743 passed/0 failed/6 ignored across 23 targets including production coverage and builder lint coverage, release build PASS 0.38s, Windows snm-fw cross-check correctly skipped because no fw/core/daemon source changed, cgroup peak 2006MiB. Finalize read-only SQLite/source inspection PASS. Honest gaps: Cursor Linux, Surfshark Linux, ExpressVPN Windows GUI/service beyond expressvpnctl.exe, ProtonVPN Linux graphical/helpers, VMware Fusion GUI bundle id, non-Linux libvirt, versioned Emacs Windows executables, QEMU architectures beyond x86-64/aarch64; npm/pip/yarn/Gradle/Maven runtime sockets can remain interpreter-owned. Linux compile/test/static evidence only; no GUI smoke or Windows/macOS runtime validation. |
| CB01c | Curated catalog batch productivity chat media and games | done | 3 | Done: CB01c curated productivity/chat/media/games catalog batch completed with 50 project-authored CC0 entries (Plex and Jellyfin split into distinct server/client entries), 155 verified identifiers (101 exe/45 bundle/6 launchd/3 systemd), and 113 coverage rows; exact per-entry identifiers are listed in the detail report. Evidence types: Homebrew casks, Scoop manifests, Debian/Arch file lists, official packaging/repositories, Flathub manifests, direct download inspection, vendor documentation, and installed-copy/version-resource observations. Zero final normalized core collisions; no existing entry deleted or reassigned. Schema-2 catalog version 2026-12-18 rebuilt once to 14,060 entries/62,748 identifiers; catalog.sqlite 13,574,144 bytes, -8,192 bytes from page packing despite +50 entries/+155 identifiers, checksum 1aec8df10fcd6a5ce37b7f1cd6c37849f8dbd667cb9eed8bb944d9b9c73e8209 matching embedded SHA-256; ccbysa regenerated valid. First external verification correctly caught seven coverage-row entry-key mistakes, repaired in coverage-names.tsv only without a second catalog rebuild. Final external verification PASS 2026-12-18T20:29:50+01:00: fmt PASS, workspace check PASS 0.66s, workspace tests aggregate 743 passed/0 failed/6 ignored across 23 targets including production coverage and builder lint coverage, release build PASS 0.47s, Windows snm-fw cross-check correctly skipped, cgroup peak 1972MiB. Finalize read-only SQLite/source inspection PASS. Honest gaps: mpv/Kindle macOS, unstable Joplin/Logseq/ONLYOFFICE Linux AppImage identities, Webex helpers beyond CiscoCollabHost.exe, selected server/macOS/helper identities omitted rather than guessed; generic vendor names remain name-only matches. Linux compile/test/static evidence only; no GUI smoke or Windows/macOS runtime validation. |
| CB01d | Curated catalog batch utilities updaters remote access and browsers | done | 2 | Done: CB01d curated OS utility/updater/remote-access/browser catalog batch completed with 51 project-authored CC0 entries covering every listed program, 148 verified identifiers (96 exe, 26 bundle, 18 launchd, 6 Windows service, 2 systemd), and 96 coverage rows; 20 existing icons used and 31 entries deliberately use category fallback. Zero normalized core identifier collisions; no existing entry deleted or reassigned, including separate nvidia-container. Evidence types and exact per-entry identifiers are in the detailed report: Homebrew metadata, Scoop/winget data, Ubuntu packages, direct archives/installers, vendor documentation, and corroborating installed-copy evidence. Schema-2 catalog final state rebuilt after final evidence review removed generation-ambiguous NVIDIA Web Helper: 14,111 entries, 62,896 identifiers, 13,651,968 bytes (+77,824), checksum ea670cf6ffed37049fdbd29e37431e64b4af083b0aa01de3495780b434d53e97 matching embedded SHA-256. External verification PASS 2026-12-18T21:36:59+01:00: fmt PASS, workspace check PASS 0.72s, workspace tests aggregate 743 passed/0 failed/6 ignored across 23 targets including production coverage and builder lint/schema/icon/collision coverage, release build PASS 0.37s, Windows snm-fw cross-check correctly skipped, cgroup peak 1724MiB. Finalize read-only TSV/SQLite inspection and git diff --check PASS. Honest gaps: Tor Browser Windows omitted because real firefox.exe collides with Firefox; Linux firefox.real is catalogued but cannot be coverage-tested due Firefox stem precedence; Sunshine macOS, generation-ambiguous NVIDIA Web Helper, current Store HP helper names, extra PowerToys module helpers, and TigerVNC template units omitted rather than guessed. Homebrew/interpreter-hosted sockets can remain child/interpreter-owned. Linux compile/test/static evidence only, no GUI smoke or Windows/macOS runtime validation. |
| CB01e | Curated Linux desktop network-visible system process batch | done | 2 | Done: CB01e Linux desktop/network-visible system-process catalog batch completed with 99 project-authored CC0 entries, 134 verified identifiers (111 exe/23 systemd units), and 99 coverage rows. Evidence came from Debian trixie/bookworm/bullseye Contents-amd64 package lists, the Arch gdm package file list, installed-copy inspection, and production-source inspection; Plasma 5/6, Tracker/LocalSearch, exact gsd names, epiphany/gdm/KIO/FreeRDP variants are represented. User-level systemd units are production-usable through cgroup leaf service identity and service-first catalog lookup, so only package-verified units were included. GNOME Weather was skipped because gjs interpreter identity is not normalized; plugin-only KIO slaves, WebKitWebProcess, SDDM, and pure UI helpers were excluded. The sole goa-identity-service collision was dropped in favor of existing goa-daemon. Schema-2 catalog rebuilt once to 14,210 entries/63,030 identifiers/13,705,216 bytes (+53,248), content checksum bc92dba2d40c6070547a62bac29de242340c621f2dac89847279a730bd98640f matching embedded SHA-256; ccbysa valid. External verification PASS 2026-12-18T22:33:09+01:00: fmt PASS, workspace check PASS 0.91s, workspace tests 743 passed/0 failed/6 ignored across 23 targets including coverage and builder lint, release build PASS 6m00s, Windows snm-fw cross-check correctly skipped, cgroup peak exactly 4096MiB. Finalize static source/SQLite inspection and git diff --check PASS. Linux compile/test/static evidence only; no GUI smoke, live application network-traffic validation, or Windows/macOS runtime validation. |
| CB01f-1 | Curated macOS networking account update daemon batch | done | 2 | Done: CB01f-1 macOS networking/iCloud/update-daemon batch completed with 31 new plus 15 augmented entries, 132 added identifiers (30 exe_name, 49 protected exe_path, 53 exact-case launchd_label; two obsolete mDNSResponder identifiers removed for net +130), and 41 coverage rows. Protected-path infrastructure added in snm-core: host-independent normalization, protected-only builder lint and negative tests, same-OS protected-input runtime matching, exact-case launchd/systemd lookup, and no-signature-check prompt/scorecard wording including the Protected system path match R01 title; CAT-69 sysinfo names are executable-path based so no truncated aliases were added, and CAT-71 caching was unnecessary because lookup remains once per identity. Catalog rebuilt once: schema 2 version 2026-12-18, 14,241 entries, 63,160 identifiers, catalog.sqlite 13,713,408 bytes (+8,192), embedded SHA c44fc2999c58429edf042ef0135a3fbc2642c5e44beff35786dd4b5b4f0a33a0 matching; ccbysa checksum 2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304 matching. External verification PASS 2026-12-19T00:37:27+01:00 before the final display-title-only correction: fmt PASS, workspace check PASS 33.02s, workspace tests aggregate 755 passed/0 failed/6 ignored across 23 targets including coverage/protected-path/case/negative/wording tests, snm-fw windows-gnu check PASS 41.00s compile-only, release build PASS 5m47s, cgroup peak exactly 4096MiB. Finalize lightweight cargo fmt --check and git diff --check PASS after the string-only correction; read-only inspection PASS for diff counts, SQLite metadata/checksums, exact normalized 1349-row TSV/SQLite multiset, zero core collisions, all 49 paths protected macOS. Caveats: Linux-host compile/test/static evidence only; no macOS runtime, real launchd lookup, GUI smoke, or Windows runtime validation. parsecd bare-name collision disclosed; XprotectService launchd label absent; legacy identifier versions documented. |
| CB01f-2 | Curated macOS Apple apps sharing enterprise helper batch | done | 2 | Done: CB01f-2 macOS Apple apps/sharing/enterprise/update-helper batch completed with 50 project-written CC0 entries (15 network-visible Apple apps, 32 Apple daemon/agent/tool entries, 3 third-party updater entries), 169 net identifiers, and 140 coverage rows. The batch reuses sshd, google-update, and adobe-creative-cloud rather than duplicating them; sshd was platform-corrected to any while four net macOS identifiers were added, and separate Zoom/Teams updater entries preserve the existing application entries. Evidence came from recorded real-Mac launchd/plist/bundle inventories, Apple/Microsoft/Google/Zoom/Adobe documentation or updater-bundle observations, and Homebrew cask metadata. Terminal, ssh-agent, ScreensharingAgent, and SSMenuAgent were deliberately skipped; bare smbd remains owned by the existing Linux Samba entry, so Apple SMB uses only protected /usr/sbin/smbd plus exact com.apple.smbd. All 32 new Apple daemon/tool exe_path rows are SIP-protected and no writable third-party path identifier was added. Catalog rebuilt once: schema 2 version 2026-12-19, 14,291 entries, 63,329 identifiers, catalog.sqlite 13,766,656 bytes (+53,248), embedded SHA b330d2a8876ebb4716df65dfa065bbf5770f6289389ffee4becf944a63546e1b matching; ccbysa checksum 2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304 matching. External verification PASS 2026-12-19T01:43:22+01:00: fmt PASS, workspace check PASS 2.48s, workspace tests aggregate 755 passed/0 failed/6 ignored across 23 targets including production coverage resolution and 17 catalog-builder lint/schema/icon/collision/protected-path tests, release build PASS 5m36s, Windows snm-fw cross-check correctly skipped, cgroup peak exactly 4096MiB. Finalize did not rerun heavyweight verification; read-only inspection PASS for exact diff counts, SQLite metadata/counts/checksums, exact normalized 578-entry and 1518-identifier TSV/SQLite multisets, zero collisions, 83 protected macOS paths, and git diff --check. Caveats: Linux-host compile/test/static evidence only; no macOS runtime execution, real launchd lookup, GUI smoke, or Windows runtime validation; legacy/version-dependent labels and collision boundaries are documented. |
| CB01g-1 | Curated Windows core servicing network tool batch | done | 2 | Done: CB01g-1 Windows core/servicing/network-tool catalog batch completed with 40 project-written CC0 entries, 110 core identifiers (41 lowercase exe_name rows, 62 protected exe_path rows, 7 verified win_service rows), 43 bounded aliases, and 113 positive/negative coverage rows; every listed program is represented by a new or explicitly reused entry and no required program was skipped. identify.rs generalizes the svchost-only unexpected-location protection into conservative evidence-backed Windows location rules while leaving user-tool copies such as curl outside the warning. Single catalog rebuild: schema 2/version 2026-12-19, 14,331 entries, 63,482 identifiers, catalog.sqlite 13,840,384 bytes (+73,728), file SHA 7a04503ed92e46be47eac3fc2fe0d171dd72b1cc927bfd1c171718072785ec46, embedded content SHA a77b651d01ab512b8396b74839b18bfc160b6f50d668f185586b6fd49bcdad36 matching; ccbysa content checksum unchanged. External verification PASS 2026-12-19T02:21:56+01:00: fmt PASS, workspace check PASS 2.60s, workspace tests aggregate 757 passed/0 failed/6 ignored across 23 targets including production coverage, user-folder svchost negative, Windows location tests, protected-path tests, and builder lint/schema/icon/collision tests, release build PASS 5m19s, Windows snm-fw cross-check correctly skipped, cgroup peak exactly 4096MiB. Finalize read-only inspection and git diff --check PASS; exact counts/checksums/TSV-SQLite protected-path equality confirmed without rerunning heavyweight verification. Caveats: Linux-host compile/test/static/builder/SQLite evidence plus Microsoft binary/package/documentation metadata only; no real Windows 10/11 runtime inventory, Get-Process/Win32_Service query, GUI smoke, or Windows/macOS runtime validation; protected-path identity is path-shape evidence without signature validation and version labels are not runtime proof. |
| CB01g-2 | Curated Windows apps vendor update-service batch | done | 4 | Done: CB01g-2 Windows apps/vendor/update-service batch completed with 14 project-written CC0 entries, 47 identifiers (30 lowercase exe_name, 16 win_service, 1 protected exe_path), and 31 coverage rows. Adds Windows Widgets, Phone Link, Xbox Game Bar, Feedback Hub, Copilot, Windows Security UI, Intel DSA, ASUS Armoury Crate/MyASUS, MSI Center, SteelSeries GG, Lenovo Vantage, Dell SupportAssist, and Mozilla Maintenance; augments Edge Update, Outlook, Xbox app, Steam, and Adobe updater entries and reuses already represented programs. Dell SupportAssist is narrowly evidenced from the official 5.3.0.3997 MSI/catalog chain; shared helpers omitted. identify.rs adds conservative unexpected-location rules/tests for mscopilot and sechealthui only. Catalog rebuilt once: schema 2/version 2026-12-19, 14,345 entries, 63,529 identifiers, 13,828,096 bytes (-12,288 page-packing delta), file SHA 25b7066a58224e98b411921e08304c3459ba7e8532888b5507bb5a0c40271851, embedded content SHA 16bfead7a8215ac0e94c748da84bc207cda73ab97c89ef8c75c349c477d35e35 matching; ccbysa checksum 2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304 matching. External verification PASS 2026-12-19T03:14:27+01:00: fmt PASS, workspace check PASS 0.73s, workspace tests aggregate 757 passed/0 failed/6 ignored across 23 targets including production coverage/location/builder lint, release build PASS 0.38s, Windows snm-fw cross-check correctly skipped, cgroup peak 2248MiB. Finalize read-only exact TSV/SQLite multiset inspection PASS for 632 entries/1,787 identifiers including 112 aliases, zero core collisions, 949 unique coverage rows; only full-catalog batch overlaps are generated SRC-MSDOCS edgeupdate/edgeupdatem. Caveats: Linux-host compile/test/static evidence plus binary/package/docs/corroborating installed-copy evidence only; no real Windows inventory/service query, GUI smoke, or Windows/macOS runtime validation; protected paths are unsigned path-shape evidence; Winbindex labels are index evidence; vendor mappings partly rely on public installed-copy evidence. |
| CB06 | Catalog documentation size performance and final quality gate | done | 5 | Done: CAT-46 through CAT-50 completed. Added docs/catalog-contributing.md and docs/catalog-final-report.md; README/REQUIREMENTS now state offline catalog matching, metadata fallback, coverage-report privacy, and that metadata never drives decisions. Added check-catalog-final.sh, CB06 mode in final-quality-gate/verify-task while preserving strict QL06 default, serial cache-miss budget tests, and bounded rusqlite prepared-statement reuse for hot fixed-shape catalog SQL without changing ordering/matching. Repair iterations fixed Rust 1.99 clippy findings in touched files and changed first-run bundled-feed seeding so it records the feed timestamp and uses the normal hourly/daily/weekly scheduler rather than launching an immediate upstream download burst; README/help text now states that first-refresh timing explicitly. External verification PASS 2026-12-19T06:22:45+01:00: complete generalized final gate; fmt/workspace check PASS; workspace tests 757 passed/0 failed/8 ignored/95 filtered across 23 targets; catalog static PASS with exact TSV/SQLite multisets, matching schema-2 checksums, zero collisions, 632 entries/1675 identifiers/112 aliases/949 coverage rows, growth 368640/376832 bytes under 1 MiB; process cache miss p50 137.14µs p95 151.47µs max 169.348µs zero over 1ms; Linux metadata worker p50 3.93376ms p95 5.05817ms max 7.74068ms zero over 20ms; Windows GNU snm-fw/snm-daemon/snm-app, TLS on/off, release build, static/leak/CPU/security, 22/22 daemon plus firewall/DNS/LAN namespace, Xvfb Scorecard smoke, and scorecard/adblock benchmarks all PASS; CPU 3.17 percent peak RSS 197168 KiB; spacenetmon 47883640 bytes; cgroup peak exactly 4096 MiB. Caveats: Linux runtime measurements only, Windows compile/fixture evidence only, no real Windows/macOS inventory/enforcement/runtime validation, Xvfb smoke is not interactive catalog/tray validation, protected-path/catalog metadata has no signature verification, and cargo deny still reports the disclosed stale paste ignore warning although security gate passed; the help-text-only finalize clarification was not part of the heavyweight binary under test. |
| PF02 | Capture loop correctness event waiting and high-rate test | done | 3 | Done: capture worker and privileged helper now drain immediately available packets to a documented 1024-packet/device fairness bound, process in 64-packet lock-bounded batches, and wait only when idle using poll on libpcap selectable fds/required timeouts on Unix, WaitForMultipleObjects on Npcap events on Windows, or an explicit 100ms fallback; active wait mode is visible, setnonblock failure is explicit, pcap receive/drop/interface-drop counters are surfaced when reported, and helper relay write failure aborts. Added drain unit tests, Linux capture_netns high-rate DNS/SNI test plus runner/verify wiring, standalone before/after loop measurement harness, HANDOVER/REQUIREMENTS/help updates. External verification PASS 2026-12-19T06:59:10+01:00: fmt PASS, workspace check PASS 0.79s, workspace tests aggregate 761 passed/0 failed/8 ignored/95 filtered, release build PASS 5m13s, capture netns PASS, cgroup peak 3910MiB. Finalize loop-transport measurement in fresh Linux unshare netns (i5-12500T, Linux 7.0.0-44, libpcap 1.10.4) reconstructed the exact pre-change read shape: before idle 0.135 percent CPU/49.998 sched/s, loaded drain 3102.7/s versus 7808.8/s sent, final 12302/24000 packets and 1697676/3312000 bytes with 23395 kernel drops; after idle 0.016 percent/4.000 sched/s, loaded drain 7752.7/s versus 7796.5/s sent, final exact 24000/24000 packets and 3312000/3312000 bytes with zero drops. Full app netns: idle 0.024 percent/4.000 sched/s, loaded 5.191 percent/21.000 sched/s and 7728.0 visible packets/s, final exact 2976000 bytes, 24000 UDP packets, 24000 DNS answers, SNI correlation, zero kernel/interface drops. Baseline is an exact-shape reconstruction measured during finalize rather than a pre-edit artifact. Caveats: Linux netns runtime evidence only; macOS poll path not runtime-validated; Windows event branch neither runtime-validated nor cross-target-compiled here; FreeBSD not runtime-validated; high-rate test covers normal capture rather than privileged-helper relay; counters are current-handle libpcap values and can reset on reopen; control changes still use a 250ms ceiling so idle is about 4 sched/s not zero. |
| PF03 | Daemon maintenance and shutdown wake-up elimination | done | 2 | Done: daemon maintenance now waits on the named snm-maintenance condition variable with generation-based DNS/TLS answer notifications, a 1s idle fallback, bounded 100ms fast maintenance ticks for 2s after changes, and unchanged 30s system-DNS/LAN-DNS/DNS-bypass reconciliation. The dedicated 100ms shutdown-waker thread is removed; shutdown uses a shared atomic flag plus stateful condvar wake, an empty local-IPC accept interruption, and a bounded shutdown-only 10x10ms listener wake retry. Unix SIGTERM/SIGINT uses signal-hook iterator on snm-signals and Windows service stop uses the same Shutdown trigger. Added focused scheduling/wait/shutdown unit tests, daemon_exits_gracefully_on_ipc_shutdown, PF03 netns runner, strict schedstat measurement harness, verify-task wiring, HANDOVER/REQUIREMENTS documentation. Pre-change baseline measured before edits: 19.997 sched/s over 10s, two unnamed daemon threads at 9.998/s each, 0 CPU jiffies. Implementation-phase cargo fmt --check, cargo check -p snm-daemon --tests, and Windows GNU snm-daemon cross-check PASS. External verification PASS 2026-12-19T07:45:54+01:00: fmt PASS, workspace check PASS 1.47s, workspace tests aggregate 767 passed/0 failed/8 ignored/95 filtered across 23 targets, Windows GNU snm-fw cross-check PASS 0.26s, release build PASS 52.42s, focused netns harness PASS 2/2 for Once kernel-hit and UntilAppExits expiry, post-change measurement PASS; cgroup peak 2494MiB. Post-change steady idle was exactly 1.000 sched/s (10 events/10s), all attributed to snm-maintenance, with 0 CPU-tick delta/0.000 percent low-resolution jiffies CPU; normal IPC shutdown exited within the harness 5s bound. Caveats: Linux schedstat/netns runtime evidence only, CPU accounting is jiffies-resolution rather than proof of literally zero work, Windows daemon service stop is compile-check/design evidence only, no Windows/macOS runtime validation, and the 1s fallback still performs required firewall/correlation maintenance rather than claiming a completely quiescent daemon. |
| PF04 | TLS proxy accept loops without idle polling | done | 2 | Done: TLS explicit/transparent/forwarded and LAN accept loops now wait on operating-system readiness instead of idle polling. Unix uses indefinite poll on each nonblocking listener plus a nonblocking close-on-exec shutdown pipe, with interrupted one-byte shutdown writes retried; Windows uses FD_ACCEPT/WSAEventSelect and WSAWaitForMultipleEvents on listener plus shutdown events, disarmed before close; unsupported platforms retain the explicit bounded 50ms fallback. Shutdown now triggers a lossless shared state and every listener wake before joins, with no proxy self-connect or accidental-client dependency; racing accepted streams close, LAN bindings stop independently, and the LAN supervisor keeps only its legitimate roughly 1s interface revalidation through one interruptible condvar wait. Added main/LAN no-client prompt-shutdown tests, updated direct loop tests, added measure-pf04-tls-idle.sh plus PF04 verification wiring and HANDOVER/REQUIREMENTS documentation. Pre-change Linux user/network-namespace measurement with loopback transparent IPv4/IPv6, forwarded IPv4/IPv6, and exact-address LAN listeners active: 1112 scheduler events/10s = 111.182/s aggregate, five accept threads about 20/s each, LAN supervisor about 10/s, snm-maintenance 1/s, CPU tick delta 0 / 0.000 percent low-resolution jiffies CPU. External verification PASS 2026-12-19T08:28:16+01:00: fmt PASS, workspace check PASS 41.29s, workspace tests aggregate 771 passed/0 failed/8 ignored/95 filtered across 23 targets, Windows GNU snm-fw cross-check PASS 0.49s, release build PASS 7m29s, TLS feature-on daemon check PASS 1.00s, feature-off check PASS 0.11s, feature-off focused unit and IPC tests PASS, Windows GNU daemon cross-check PASS 0.87s, TLS-enabled namespace measurement PASS, cgroup peak 3771MiB. Post-change same-host no-client measurement: 20 scheduler events/10s = 1.999/s aggregate, 10 events at 1.000/s in snm-maintenance plus 10 events at 1.000/s in snm-tls-lansv and zero steady-window accept-loop events, CPU tick delta 0 / 0.000 percent; normal IPC shutdown without client traffic exited within the harness 5s bound. Finalize-only Unix EINTR hardening passed cargo fmt --check, run-capped cargo check -p snm-daemon --tests in 1.13s, and focused no-client tests 2/2, but was not part of the externally measured release binary. Caveats: Linux schedstat/netns runtime evidence only and jiffies CPU is low resolution; macOS shares the Unix source path but was not compiled or run; Windows is cross-typechecked only with no runtime validation or runtime improvement claim; unsupported-platform polling remains outside the evented claim. |
| PF05 | Wake-up regression gate and remaining idle pollers | done | 2 | Done: wake-up regression gates and remaining idle-poller dispositions complete. check-cpu preserves CPU/RSS measurements and adds Linux per-task positive-delta schedstat steady-state rates plus thread attribution with GUI budget 48/s; measure-pf05-protection-idle starts a throwaway Linux netns protection daemon, proves all five NFQUEUE worker threads exist before measuring, enforces budget 8/s, and requires no-client IPC shutdown; verify/quality wiring and PF05-WAKEUPS report added. Linux prompt, outbound/inbound block-log, threat-correlation, and scoped QUIC NFQUEUE workers now wait on the netlink descriptor plus shutdown pipe instead of 5ms sleep polling, with QUIC pending-ClientHello deadlines and bounded error retries preserved. mDNS uses one flume Selector; disabled/no-selection capture and disabled flow collection block on change signals; enabled-but-idle LAN discovery waits for explicit work or the next scan deadline. Legitimate collector, firewall status/threat/DNS-bypass/adblock reconciliation, protocol retry, shutdown, handshake, and active capture waits are documented rather than rewritten. Baselines: protection-enabled daemon 995.700 sched/s with five about-198/s NFQUEUE workers; GUI steady-state 31.27/s and 38.53/s. External verification PASS 2026-12-19T09:30:37+01:00: fmt PASS, workspace check PASS 7.87s, workspace tests aggregate 776 passed/0 failed/8 ignored/95 filtered across 24 summaries, Windows GNU snm-fw compile check PASS 0.32s, release build PASS 6m37s, daemon TLS feature-on/off checks PASS, nfq_wait 3/3 PASS, PF05 gate PASS, cgroup peak 2834MiB. After: daemon 47 events/4.222 sched/s versus 995.700/s baseline, PASS under 8/s, 0 CPU ticks/0.000 percent low-resolution jiffies CPU, only legitimate snm-maintenance 3.234/s plus snm-tls-lansv 0.988/s attributed, no-client shutdown PASS; GUI steady-state 30.00/s PASS under 48/s, ordinary CPU/RSS gate PASS at 4.13 percent average CPU, 3.13 percent second-half CPU, 0.19 percent RSS growth. Caveats: Linux/Xvfb/netns runtime evidence only, no Windows/macOS runtime improvement or validation claimed, CPU is jiffies-resolution rather than proof of literally zero work, schedstat conservatively includes preemption during legitimate visible-window rendering/runtime work, and GUI totals cannot isolate every removed one-or-two-per-second poller exactly because legitimate/runtime threads dominate. |
| PF06 | GUI memory profile lazy tab data and renderer inventory | done | 2 | Done: measurement-driven GUI memory row completed. PF06-MEMORY.md documents method, smaps/static inventory, Massif ownership, renderer inventory, exact before/after tables, CPU/schedstat proxy, binary size and caveats; small warm baseline in .devin/pf06-baseline and repeatable measure/compare harnesses committed. Massif peak 418,841,168 heap bytes showed llvmpipe dominance plus duplicated GeoResolver/matcher; implemented shared Arc GeoResolver, revision-aware shared Arc BlacklistMatcher snapshots with Arc-str interning, bounded Scorecard row release/rebuild, once-per-hide persistent row-model replacement plus Linux malloc_trim, immediate hide/tab wakeups, hidden detail/feed/GeoIP render deferral. External verification PASS 2026-12-19T10:44:03+01:00: fmt PASS, workspace check 4.63s, tests aggregate 780 passed/0 failed/8 ignored/95 filtered across 24 summaries including focused sharing/snapshot/hidden-release tests, Windows snm-fw check correctly skipped because no firewall/core/daemon source changed, release build 4m58s, software/default renderer measurements and strict comparator PASS, cgroup peak 3895MiB. Binary 47,896,568 to 47,903,608 bytes (+7040). Software RSS deltas startup -3468, scorecard -50340, hidden -57360 KiB; hidden retained-over-startup delta -53892 KiB; scorecard-to-hidden drop 672 to 7692 KiB; default renderer scorecard -45584/hidden -64552 KiB; hidden CPU below 1 percent post-change. Caveats Linux/Xvfb only; FemtoVG retained for real GPU Linux/Windows/macOS; llvmpipe noise means no renderer default change or wake-up improvement claim; malloc_trim Linux-only although model replacement is portable; fixture 1000 input rows group to 114 visible scorecard rows so full-cap worst case is unmeasured; logical state/caches/small panel rows remain resident while hidden. A simultaneous UI/worker blacklist revision compile can still transiently duplicate memory, but permanent duplicate snapshots are removed. |
| PF07 | Measured release profile and startup deferral experiment | done | 2 | Done: measured release-profile/startup row completed. Kept snm-core-only release opt-level=3 plus explicit strip=true after verbose rustc proved package targets changed from opt-level=z to 3 and strip stayed symbols; codegen-units=1/fat LTO deferred unattempted because thin-LTO verification already peaks near 4GiB. Repeated alternating 1M-domain means: parse 412.086 to 203.270 ms, mapped compile 1.545 to 1.338 s, hit throughput 665207 to 1076768/s, miss 1238620 to 2171404/s, hit p99 1.762 to 1.143 us, reload concurrent lookups 686412 to 1156686/s; focused build 7251 ms/649789440 bytes to 7264 ms/704229376 bytes; filter_benchmark 664640 to 687320 bytes, snm-core rlib 4968460 to 6015468 bytes. Startup: 393k-row blacklist scan/matcher/feed-stat/hit-source index moved to a revision-checked named worker waiting for seed completion; seed publishes one final revision, additions revise atomically, security UI honestly says loading, bounded deferred connection/hit queues replay after install, catalog validation is background/honest with cache invalidation/manual-import race handling, GeoIP stays synchronous at measured 2-6 ms, and firewall catalog-service choices now refresh when deferred/manual catalog installs instead of retaining the empty loading catalog. External verification PASS 2026-12-19T11:40:41+01:00: fmt PASS, workspace check 34.60s, workspace tests aggregate 784 passed/0 failed/8 ignored/95 filtered across 24 summaries including startup-order/revision/catalog-loading tests, release build 6m43s, cgroup peak exactly 4096MiB; Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source file changed. Exact artifacts: spacenetmon 47903608 to 47990136 bytes (+86528), spacenetmond 6565720 to 6618152 (+52432), filter_benchmark 687320. External benchmarks: scorecard 10000 items 18.811 ms versus baseline evidence 23.786 ms; 300k acceptance parse 486.949315 ms/compile 416.861689 ms/hit p99 1.089us/miss p99 499ns; 1M external run parse 246.711443 ms, compile 1.602544818 s, hit 872936/s p99 1.499us, miss 1896009/s p99 527ns, reload concurrent 1118150/s. Compile evidence is honestly mixed because that external compile result exceeds both repeated post-change mean 1.338 s and repeated pre-change mean 1.545 s, while lookup/parse gains remain consistent. CPU gate PASS: baseline 7.57 percent avg/3.20 second-half/204604 KiB peak/31.80 sched-events-per-s versus after 3.40/3.47/191872 KiB/36.73/s; budget not tightened because repeated evidence does not support about 3 percent. Startup exact comparison with 393142 rows: fresh first paint 801.8 to 659.5 ms, seed finish 1751.7 to 2063.8 ms, 10s CPU 38.06 to 44.80 percent, RSS 335684 to 332812 KiB; warm first paint 1879.1 to 584.4 ms (-1294.8), CPU 30.76 to 34.21 percent, RSS 336140 to 332868 KiB. Benefit is first-paint latency, not eliminated work. Finalize-only firewall-picker repair passed cargo fmt --check, git diff --check, and static consistency assertions but was not part of the compiled external artifact because snm-app compilation is forbidden in the agent cgroup. Caveats: Linux/Xvfb/llvmpipe runtime evidence only; no Windows/macOS startup, CPU, RSS, renderer, or runtime validation/improvement claim. |
| CB01j | Curated catalog batch antivirus endpoint security vendors | done | 5 | Done: endpoint-security catalog batch completed. Added 28 product entries and extended 9 existing entries with 212 verified identifiers (146 exe/36 systemd/14 win service/10 bundle/6 launchd; 156 new-entry/56 extension; zero exe_path) plus 49 coverage rows; no duplicate product entries or normalized collisions and display-only boundary preserved. verify-task now explicitly runs builder, catalog-final consistency, production coverage, catalog/identify tests, workspace check, and check-static for CB01j-CB01l. External verification PASS 2026-12-19T13:06:39+01:00: fmt, builder 14373 entries/63741 identifiers licence ok, exact TSV/SQLite multisets/zero duplicate identifiers, workspace check 1.28s, coverage 1/1, catalog 28 pass/1 ignored, identify 6/6, clippy PASS, workspace tests 784 passed/0 failed/8 ignored/95 filtered across 24 summaries, Windows snm-fw compile PASS 1.02s, release build PASS 3m56s, cgroup peak exactly 4096MiB. Final artifact schema 2 version 2026-12-19 build 2026-12-19T12:00:39.740381541Z size 13836288 bytes (+8192, under 150KiB), embedded sha256 6ee0c370d36c66900d5019b87b79b6ff301a8206aae9c299cc621aa5423645a8, file sha256 706dc1d928589001c914f0fa5d288c47d8aeb359eeefe4dc5b79b8adc1cfc648; ccbysa 65536 bytes embedded sha256 2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304. Semantics-preserving compile/clippy repairs included because the gates exposed head-of-branch issues. Caveats: vendor documentation/package/installed-copy evidence rather than endpoint runtime testing; skipped/unverified products/platforms documented in detail; Linux compile/test/static evidence plus Windows compile-only; no GUI smoke, real Windows/macOS inventory, launchd/systemd runtime validation, or enforcement behavior change. |
| CB01k | Curated catalog batch defender monitoring logging tools | pending | 0 |  |
| CB01l | Curated catalog batch network security testing tools | pending | 0 |  |
| TI-R | Threat feed licence research report only | pending | 0 |  |
| CB07 | Catalog security batch closeout documentation size quality gates | pending | 0 |  |
| RL102 | Final 1.0.2 validation release notes tag release and merge | pending | 0 |  |

## Task details

### DOC01

Align `REQUIREMENTS.md` and any stale roadmap/non-goal language with the implemented product reality. Firewall/rule enforcement, adblock/encrypted DNS, TLS inspection, forwarded-device support, threat enforcement, hit counters, and rule lifetimes now exist in some form. The document must distinguish implemented Linux behavior, partial/path-scoped behavior, compile-only Windows/macOS support, and remaining non-goals. Preserve the original hard constraints: Rust-only native Slint, low resource use, local-first privacy, no cloud telemetry, and no fake precision.

Verification: documentation consistency review plus `cargo fmt --check` if Rust files are touched. Commit body must list every stale requirement changed and every newly documented limitation.

### TLS01

Strengthen Linux TLS application-scope identity. Today TLS application scope receives only the canonical `/proc/<pid>/exe` path, so interpreted programs are represented by the interpreter and scope entries cannot be pinned to a script or content identity. Reuse the firewall prompt process-identity model where practical: canonical executable/interpreter path, script path, and optional inode/content hash semantics. Implement the smallest compatible config/UI evolution that lets exact scripts be scoped without weakening existing exact executable behavior. Document any remaining inability to hash-pin TLS scope entries.

Verification: focused unit tests for interpreter/script matching and existing explicit/transparent attribution tests; workspace tests; Windows cross-check if core validation changes.

### TLS02

Implement correct HTTP/2 stream-level blocking. Current inspection can terminate the entire multiplexed connection after a forged response, which is fail-safe but disrupts unrelated streams. Design and implement per-stream reset/block behavior while preserving metadata parsing, HPACK state correctness, and fail-safe behavior when stream state is uncertain. If exact per-stream semantics are impossible without corrupting HPACK/connection state, implement the safest documented alternative and explain the boundary.

Verification: focused fragmented HTTP/2 tests covering multiplexed unaffected streams, blocked streams, malformed frames, and connection-state correctness; workspace tests.

### TLS03

Reduce broad QUIC blocking or implement scoped HTTP/3 handling. Current QUIC enforcement is broad UDP/443 blocking for the host/configured forwarded sources. Investigate whether meaningful per-domain HTTP/3 enforcement is feasible without implementing unsafe or misleading cryptography. Prefer a narrow coherent slice: clearer source/port scoping, connection-level accounting, or an explicit opt-in model. Do not claim HTTP/3 inspection unless implemented.

Verification: renderer/unit tests and namespace coverage for any nftables change; documentation if the conclusion is explicit non-support.

### TLS04

Improve forwarded-device identity. Exact IPv4/IPv6 addresses and network-base CIDRs are currently enforced but are not dynamic device identity and are spoofable. Design a small honest mechanism such as Linux interface plus source-address pinning, neighbor/MAC correlation where available, or explicit validation warnings. Implement what can be tested locally in Linux namespaces without promising spoof-proof identity. Preserve Windows/macOS explicit unimplemented behavior.

Verification: unit validation tests and Linux namespace tests for enforced identity/mismatch behavior where implemented; workspace tests.

### DNS01

Reduce hostname-correlation gaps. Current inputs are daemon resolver answers and short-lived certificate-validated TLS observations. Direct/bypassed DNS, pass-through TLS, direct IP traffic, and first-connection racing remain limitations. Implement one coherent improvement, such as synchronous validated-correlation application before upstream forwarding, bounded passive capture correlation integration, or safer negative/direct-IP handling. Do not use unauthenticated SNI/Host as positive firewall evidence and do not pretend universal correlation exists.

Verification: focused cache/expiry tests and, where applicable, namespace or integration tests showing a hostname rule uses the new correlation path.

### FW01

Implement per-indicator threat-hit attribution. Threat nftables sets currently enforce without connecting kernel hits back to individual enabled blacklist rows. Investigate nftables per-element counters or a bounded userspace correlation path. Attribute hits to kind/value/source rows where feasible, update usage metadata without write amplification, and avoid turning hundreds of thousands of indicators into individual rules. If per-element counters are unavailable or too expensive, implement the best honest bounded approximation and document it.

Verification: renderer/unit tests plus a Linux namespace test proving at least one exact IP and one IP:port hit increments correct indicator metadata without noisy full-table serialization.

### FW02

Add safe routed/forwarded threat exceptions or device scoping. Routed threat drops currently ignore host-rule exceptions and have no per-device exceptions. Design explicit opt-in semantics that cannot silently weaken threat blocking: for example configured forwarded-device exception entries, bounded source CIDR exceptions, or integration with existing forwarding zones. Keep default behavior unchanged and make UI/status text explicit.

Verification: renderer tests for precedence plus namespace tests proving configured exceptions bypass only intended routed sources while other sources remain dropped.

### FW03

Complete Windows WFP enforcement parity that is implementable in this Linux development environment. The backend cross-checks but is not runtime validated. Implement compile-verifiable missing pieces such as numeric threat set enforcement design, hit-counter metadata where WFP supports it, forwarding nuance, validation, serialization, and honest diagnostics. Do not claim runtime validation without Windows. If no suitable Windows runtime is available, split runtime validation into explicit blocked notes while still committing correct compile-time improvements.

Verification: `cargo check -p snm-fw --target x86_64-pc-windows-gnu`, Windows-focused unit tests that compile/run on Linux where possible, and workspace tests.

### FW04

Resolve Windows Ask/Reject/script-scope limitations explicitly. Research WFP capabilities from authoritative documentation/source already available where possible. Implement feasible alternatives, such as immediate block/reject semantics where supported, application identity improvements, or explicit admin setup guidance. Unsupported behavior must fail clearly rather than silently degrade. Do not pretend userspace WFP can hold packets like Linux NFQUEUE unless evidence proves otherwise.

Verification: Windows cross-target check and unit/compile tests. Runtime claims require actual Windows execution evidence; otherwise document as unavailable.

### FW05

Complete macOS pf enforcement parity that is implementable locally. Improve compile-oriented backend design for numeric threat enforcement, hit metadata, lifecycle validation, forwarding boundaries, and explicit unsupported application/Ask behavior. Do not claim runtime support without macOS execution evidence. Preserve stored user configuration across platforms.

Verification: macOS-oriented unit tests in `snm-fw`, workspace tests, and exact documentation of unvalidated runtime state.

### FW06

Reduce Linux per-application enforcement limitations. Existing TCP/UDP attribution is userspace NFQUEUE with executable/script inode-hash pinning. Investigate safe kernel/cgroup/eBPF integration or other exact attribution mechanisms already available without new heavy/system-modifying dependencies. Implement a coherent slice for per-application Reject or ICMP/raw-socket attribution only if exactness is preserved. Otherwise document why it is impossible/inappropriate and tighten explicit validation/tests.

Verification: focused NFQUEUE unit tests and existing namespace integration tests must pass; add namespace coverage for any newly supported protocol/action.

### CAP01

Harden packet capture attribution and deployment. Remaining requirements are platform installation/privilege packaging, more complete TCP stream reconstruction, and stronger attribution for ambiguous unconnected UDP sockets. Choose one coherent vertical slice first, favoring correctness and privacy. Do not invent byte attribution when capture attribution is unavailable.

Verification: focused capture parser/attribution tests using synthetic packets; workspace tests; document platform packaging status honestly.

### DEP01

Resolve dependency/security debt. Run cargo audit/deny and inspect current dependency tree. Prioritize exploitable/unsound issues over unmaintained warnings. The hickory-proto 0.26 migration is substantial because networking moved into hickory-net; treat it as a dedicated migration with resolver/encrypted-DNS tests, not a casual version bump. Also investigate glib unsoundness and replace or upgrade unmaintained crates where practical. Keep binary size and licensing constraints in mind.

Verification: cargo test workspace, focused DNS resolver/encrypted DNS tests, cargo audit/deny output improvement documented in commit body. If a remaining warning has no feasible fix, document exact justification.

### QL01

Static-analysis/SonarLint-equivalent gate. SonarLint has no standalone local Rust CLI in this environment. Run `.devin/check-static.sh`, which enforces clippy with warnings denied. Fix all actionable findings or add narrow, justified suppressions only where the warning is objectively wrong. Do not blanket-disable important lint groups. Record the result in `.devin/STATIC.md` and the worklog.

Verification: `.devin/check-static.sh` exits zero; workspace tests pass. The commit body must summarize categories fixed and suppressions retained.

### QL02

Memory-leak gate. Run `.devin/check-leaks.sh`. Investigate definite/indirect valgrind reports sequentially. Fix leaks owned by SpaceNetMon. Triage third-party/test-harness noise with narrow suppressions only when evidence proves ownership and reachability. Expand coverage beyond the default support-library corpus only if it remains sequential and below 4 GiB.

Verification: `.devin/check-leaks.sh` exits zero and `.devin/LEAKS.md` documents ownership/triage. Workspace tests pass.

### QL03

CPU/resource-leak gate. Run `.devin/check-cpu.sh`. Investigate idle CPU growth, excessive average CPU, memory growth, GUI refresh churn, daemon maintenance loops, and timer behavior. Fix causes rather than loosening thresholds unless a threshold is objectively inappropriate for live network monitoring. Keep the check sequential and capped.

Verification: `.devin/check-cpu.sh` exits zero, `.devin/CPU.md` documents the result, and release GUI smoke passes.

### QL04

Security gate. Run `.devin/check-security.sh`. Resolve cargo audit vulnerabilities/unsoundness warnings, cargo deny failures, license/source issues, and committed-secret scan findings. DEP01 should already have done most dependency work; this task verifies and finishes it. Do not hide findings with broad config exemptions.

Verification: `.devin/check-security.sh` exits zero and `.devin/SECURITY.md` documents the final state.

### QL05

Final sequential verification and release handover. After all requirement and quality rows are done or explicitly blocked with user-visible evidence, run the complete final gate in order: fmt, workspace check, workspace tests, Windows cross-check, release build, `.devin/quality-gate.sh`, relevant explicit namespace tests, and release GUI smoke. Update HANDOVER.md, REQUIREMENTS.md if needed, task notes, and WORKLOG. The final commit body must be a complete release-quality audit summary.

Verification: every command passes or any blocked item has exact evidence. Push the final detailed commit.

### LC01

Source package: `.devin/task-inputs/testmon/01-OPEN-REQUIREMENTS.md` section A and `.devin/task-inputs/testmon/02-QUEUE-ROWS.md` row LC01. Requirement IDs: L-0x and the Control-center threat-feed requirements in `.devin/task-inputs/testmon/04-REFERENCE-REQUIREMENTS-FULL.md`.

Audit the complete default/recommended threat-feed path before editing. Read `REQUIREMENTS.md`, the Security-tab recommended loader in `crates/snm-app/src/main.rs` (`on_load_recommended_security` and nearby feed metadata), bundled feed notices/seeding code, and all user-facing license text. List every feed loaded automatically and its license/terms in the commit body.

Required behavior:

- The automatic recommended load must contain only feeds whose license/terms permit redistribution or automatic use in this product.
- Feodo, OpenPhish and Phishunt were specifically named as non-permissive in the audit. Remove any such source from automatic recommended loading. They may remain manually user-addable only when the UI clearly states that the user is responsible for reviewing the source terms and that data is downloaded directly as indicator lists only.
- Do not silently delete existing user-enabled feed rows; this task governs defaults/recommendations. If migration is needed, make it explicit, reversible, and documented.
- Align `REQUIREMENTS.md`, README/help/UI text, feed notices, and tests so they no longer contradict each other.
- Preserve the local-first guarantee: indicator lists may be downloaded, but local connection data must never be uploaded.

Verification: add or update a focused test proving the first-run/recommended load list contains only permissive sources; run the standard task verification commands. The row Notes and commit body must include the final feed/license inventory.

### CT01

Source package: `.devin/task-inputs/testmon/catalog-additions/` and row CT01 in `.devin/task-inputs/testmon/02-QUEUE-ROWS.md`.

Merge the TestMon catalog additions into the real catalog sources:

- Append, never overwrite, `.devin/task-inputs/testmon/catalog-additions/core-entries.additions.tsv` (122 rows, 12 columns, no header) to `catalog-sources/core-entries.tsv`.
- Append `.devin/task-inputs/testmon/catalog-additions/core-identifiers.additions.tsv` (323 rows, 5 columns, no header) to `catalog-sources/core-identifiers.tsv`.
- Use `catalog-additions-review.tsv` only as a review aid; medium-confidence rows first. Drop or correct doubtful rows rather than importing questionable factual claims. Do not copy the review file into production catalog sources.
- All addition rows are `SRC-PROJECT` and CC0, written from general knowledge. No license file change should be needed, but update retrieval/source metadata and tests so provenance remains accurate.
- The authoring helper `build.py` remains only in the original external package at `/home/szefi/Documents/TestMon/devin-package/catalog-additions/build.py`; do not import or execute it as project tooling because it has hard-coded authoring-machine paths and this repository is Rust-only.
- `catalog-builder` rejects duplicate entry names. Seven additions already use an `-app` suffix because the plain names exist. Resolve exact duplicates deliberately; do not bypass validation.
- Rebuild `assets/catalog.sqlite` with `cargo run -p snm-app --bin catalog-builder`; update `catalog-sources/source-retrieval.tsv` or the actual current retrieval/license records used by the builder.

Acceptance: builder passes; catalog tests pass; entry and identifier counts rise by exactly the number of accepted unique merged rows; checksum/source metadata is regenerated consistently; no restricted text or review artifact is bundled. The commit body must state accepted/dropped counts and any rows corrected or excluded.

### AB01

Implement AD-08 DNS-bypass protection from `.devin/task-inputs/testmon/01-OPEN-REQUIREMENTS.md` section A and sections 6/7 of `.devin/task-inputs/testmon/04-REFERENCE-REQUIREMENTS-FULL.md`. Linux first; Windows/macOS must either use existing backends honestly or remain explicitly stored-but-unenforced.

Required behavior:

- Add an opt-in setting, off by default, with clear UI explanation and recovery warning.
- When enabled on Linux, block outbound TCP/UDP port 53 and TCP/UDP port 853 to non-local resolvers so clients cannot bypass the daemon resolver.
- Also block a bundled, license-clean list of well-known public DNS-over-HTTPS endpoints by IP/CIDR where practical and by domain in the daemon resolver. Keep the list bounded and documented; do not pretend it is comprehensive.
- Always permit the daemon's configured upstreams, loopback/local resolver traffic, captive-portal handling, and explicit user exceptions. Exceptions must be narrow and visible.
- Never break daemon recovery: `spacenetmond --disable-all` and safe-apply/rollback must remove or bypass these rules. Fail-closed behavior must not create an unrecoverable DNS lockout.
- Integrate with existing firewall/threat rule precedence rather than adding an unmanaged parallel ruleset. Keep essential system DNS behavior explicit.
- Update UI/help/HANDOVER/REQUIREMENTS with exact scope and bypasses.

Verification: focused unit/renderer tests plus Linux network-namespace tests proving normal daemon DNS works, direct external port 53/853 is blocked only when enabled, exceptions work, captive-portal/recovery behavior works, and `--disable-all` removes enforcement. Windows cross-target checks are required if shared firewall/core code changes. Do not claim Windows/macOS runtime enforcement without runtime evidence.

### CT02

Implement and verify CAT-08, CAT-10, CAT-11, CAT-12, CAT-13 and CAT-14 from `.devin/task-inputs/testmon/01-OPEN-REQUIREMENTS.md` section B and the full reference requirements. Items marked partial or verify-first must be closed only with concrete code/test evidence.

Required behavior:

- CAT-10: Adblock query-log rows show catalog display name and category when a confident local catalog match exists.
- CAT-11: tray/quick-activity text and notifications use catalog display names when available, while retaining technical process/host detail needed for disambiguation.
- CAT-12: perform catalog lookup at display/notification time only. Never add catalog lookups to DNS resolution, packet capture, or other hot enforcement paths. Cache per session/run where appropriate.
- CAT-13: no network access for catalog enrichment; use only the bundled/local catalog and user database.
- CAT-08: verify and complete built-in groups derived from catalog entries, especially system updates and time synchronization. The audit found only one reference in firewall code, so grep first and implement missing integration.
- CAT-14: verify and complete user notes/overrides in both the connection prompt and firewall rule list. Overrides must be visible and must not misrepresent verified catalog provenance.
- Preserve CAT-05/CAT-06 confidence wording: distinguish verified/exact, probable/name-only, and unknown matches. Never present low-confidence identity as certain.

Verification: focused tests for display-time lookup, cache behavior, confidence wording, built-in groups, and user overrides; UI smoke where practical; standard workspace verification. The commit body must state what already existed and what was newly implemented.

### TL01

Implement TLS visible-state and documentation requirements TLS-15, TLS-16, TLS-18 and TLS-20 from `.devin/task-inputs/testmon/01-OPEN-REQUIREMENTS.md` section E. TLS-08/09 are verify-first items: confirm pinning pass-through and upstream-validation tests and close them only with evidence.

Required behavior:

- Replace stale sidebar text such as "Not inspected; TLS inspection is a separate unfinished opt-in feature" with actual per-connection state. The sidebar/details must distinguish inspected by Space Net Monitor, pass-through, blocked, not TLS, not in scope, unsupported platform/path, and unknown/unavailable state.
- Add a tray-visible indication while TLS inspection is active. It must not imply that every connection is inspected; wording must remain scope-accurate.
- Verify whether CA expiry warning exists. If missing, warn at least 30 days before local CA expiry without causing noise or insecure behavior.
- Verify the TLS resource budget claim. Measure or add a focused reproducible measurement for idle CPU below 0.5% of one core and memory at or below 30 MB with 100 connections where feasible; if the exact environment cannot prove it, document the measurement boundary honestly.
- Add a README legal note: TLS inspection may be used only on systems/networks the user owns or administers, and affected users must be informed where required. Keep it factual and concise.
- Confirm existing pinning pass-through and upstream certificate validation tests; add missing tests rather than merely asserting support.

Verification: focused UI-state unit tests and integration tests where practical; workspace tests; release GUI smoke; exact measurement/evidence recorded in row Notes and commit body. No runtime claim for Windows/macOS beyond compile/static evidence.

### TL02

Implement TLS hardening requirements TLS-19 and P-08 from `.devin/task-inputs/testmon/01-OPEN-REQUIREMENTS.md` section E.

Required behavior:

- Add fuzz or property-based tests for HTTP/1.1 parsing, HTTP/2 frame/HPACK-adjacent parser behavior implemented by this project, and TLS ClientHello parsing. `cargo-fuzz` or `proptest` are acceptable when license-compatible; prefer the lightest dev-only approach that works within the Rust-only project and 4 GiB cap. Do not add heavy runtime dependencies.
- Cover truncation, malformed lengths, invalid UTF-8 where relevant, oversize inputs, fragmentation/reordering boundaries already implemented, and parser panics/hangs.
- Add downgrade, invalid-certificate, and expired-certificate tests. Tests must prove upstream validation failures are fail-closed or pass-through according to the documented policy, never silently intercepted.
- Add a Cargo feature gate for the TLS proxy/inspection implementation. Choose and document the default release behavior. The default build must keep working; feature-off builds must compile and omit/disable proxy code honestly rather than exposing dead UI controls.
- Keep QUIC/HTTP3 scope behavior and existing TLS application/forwarded-device semantics intact.

Verification: run focused fuzz/property tests for a bounded deterministic seed corpus (not indefinite fuzzing), all TLS tests, workspace tests, feature-on and feature-off cargo checks as applicable, release build, and standard static verification. Document exact fuzz/proptest command, cases, iterations/seeds, and feature-gate behavior in the commit body.

### FD01

Implement forwarding requirements FWD-08, FWD-09, FWD-13, P-05 and P-07 from `.devin/task-inputs/testmon/01-OPEN-REQUIREMENTS.md` section D.

Required behavior:

- FWD-09: detect Linux nftables flowtable offload configurations relevant to SpaceNetMon forwarding and warn that offloaded flows may bypass userspace/NFQUEUE observability or enforcement. Detection must be read-only and must not disable user networking configuration.
- FWD-08: show Docker, libvirt, LXD and Podman forwarding/nat rules in a read-only inventory where detectable. Do not manage or rewrite those rules. Clearly separate them from SpaceNetMon-owned rules.
- FWD-13: implement top talkers per forwarded device and per-zone counters using bounded storage/aggregation. Respect P-05 bounded storage and P-07 counter reads at 5 seconds or slower. Do not add per-packet userspace accounting that violates resource goals.
- Present counters/top talkers with exact provenance and limitations. If byte counters are unavailable for a path, display that explicitly rather than estimating.
- Keep implementation Linux-first and honest for other platforms.

Verification: renderer/parser/unit tests with representative nftables/libvirt/LXD/Podman data; namespace/integration coverage where practical; workspace tests; resource behavior documented. UI smoke if user-visible inventory/counters are added.

### FD02

Implement forwarding requirements FWD-11, FWD-12 and FWD-18 from `.devin/task-inputs/testmon/01-OPEN-REQUIREMENTS.md` section D.

Required behavior:

- FWD-11: optional serve-DNS-to-LAN mode, off by default. Listen only on the explicitly chosen LAN interface/address and answer only configured subnets. Never become an open resolver. Interactions with encrypted DNS, adblock filtering, threat blocking, exceptions and captive-portal state must be explicit.
- Validate overlapping/invalid subnets and interface changes. Failure to bind must produce a clear status rather than silently falling back to a broader listener.
- FWD-12: optional notification for a newly seen unknown forwarded/LAN device, with category setting and cooldown consistent with existing notification behavior. Do not treat IP/MAC identity as spoof-proof.
- FWD-18: extend namespace tests with a router namespace between client and upstream namespaces. Cover forwarding, zone behavior, ICMPv6, established traffic, flowtable detection/warning behavior where feasible, DNS-to-LAN restrictions, and unknown-device detection.
- Preserve `--disable-all` recovery and never require LAN DNS for baseline operation.

Verification: focused unit tests plus explicit `unshare`-based namespace integration tests; workspace tests; Windows/macOS behavior documented honestly. Commit body must state exact namespace topology tested and any pieces impossible in the sandbox.

### FW07

Implement or verify firewall decision-explanation requirements FW-02 and FW-25 from `.devin/task-inputs/testmon/01-OPEN-REQUIREMENTS.md` section C and reference sections 7.2, 7.4, 7.10 and 11.3. These rows were omitted from the supplied queue file and were added after user review.

Required behavior:

- Audit every user-visible decision explanation: connection prompt, connection details `Decided by`, Firewall blocked-row `Why?` expansion, Events entries, and any blocked-notification text. They must use the same decision taxonomy and, when evidence exists, name the exact rule, rule group, threat/adblock list, mode default, inbound policy, fallback decision, or protected-essential rule that decided the flow.
- Missing or ambiguous enforcement evidence must be displayed explicitly as unavailable/unknown. Never guess a rule or list.
- Implement FW-25: when the user enables Ask mode, offer a reviewable bounded set of recently seen applications/destinations for which allow rules can be created before or while Ask becomes effective. Nothing may be allowed automatically. Existing rules must be deduplicated, broad rules must require explicit scope confirmation, and cancellation must leave the prior enforcement state or the safe-apply state unmistakably clear.
- Recently seen entries without reliable process identity must not create application-scoped rules; destination-scoped proposals must be labelled as such.
- Preserve and regression-test FW-04 context-menu rule creation from Connections/Apps. Do not build a second conflicting action flow.

Verification: focused unit/UI-state tests for decision text consistency, prompt/event/blocked-row coverage, recent-application offer generation, deduplication, cancellation/safe-apply behavior, and no automatic allows. Run the standard sequential fmt/check/workspace-test/static sequence; run Windows cross-checks if core/firewall types change and release build if executable behavior changes.

### DNS02

Verify and complete DNS-07 from `.devin/task-inputs/testmon/01-OPEN-REQUIREMENTS.md` section C. A manual encrypted-DNS test action appears to exist (`adblock_encrypted_test` / Firewall `Test`), so this is verify-first rather than blind implementation.

Required behavior:

- Prove or implement a visible status surface containing current resolver/server, protocol, latency, failure state, and a Test button/result in the Firewall encrypted-DNS panel and any equivalent Settings surface.
- The manual test must exercise the configured daemon/encrypted-DNS path honestly, preserve the daemon upstream bypass mark where applicable, respect plaintext-fallback and captive-portal settings, time out boundedly, and never silently switch resolvers.
- Show latency and success/failure in understandable text. Do not claim DNS-over-QUIC support.
- If existing implementation already satisfies the requirement, add focused regression tests/evidence and close the row without unnecessary redesign.

Verification: focused unit tests for status/result formatting and timeout/error paths; integration evidence through the daemon IPC path where practical; standard sequential fmt/check/workspace-test/static sequence. Network-dependent tests must remain ignored/explicit rather than flaky.

### AV01

Audit and close the verification-only coverage gaps named in the `Not audited` part of `.devin/task-inputs/testmon/01-OPEN-REQUIREMENTS.md`. Search first; implement only genuine gaps. Do not redo features that already exist.

Required coverage:

- Notification section 9: one setting per category, correct defaults, grouping/cooldown behavior, no full URLs, optional hidden names, Events entries, and optional sound behavior. At minimum verify malware/phishing, ads summary, list-update failure, pause/resume, waiting prompt, timeout decision, inbound block, rollback, program-changed, encrypted-DNS outage, and protection-stopped categories.
- IN-01 through IN-08: input policies, service presets including KDE Connect, custom services, listening-socket allow actions, LAN default/Anyone confirmation, daemon-owned safe apply, SSH/remote-session warnings, and IPv4/IPv6 pairing.
- NF-03/NF-04 coexistence: read-only external table visibility and accurate warning that blocks in other tables remain final. Coordinate with FD01's forwarding inventory rather than duplicating it.
- FW-12: versioned JSON rule-group import/export, preview, disabled-on-import behavior, malformed-input rejection, and no overwrite of same-name groups.
- Confirm P-02/P-03 parser behavior only insofar as needed for regression evidence; deeper engine work belongs to PF01.

Verification: add or identify focused tests for each requirement ID and record exact evidence in Notes/commit body. Implement missing pieces only when small and coherent; otherwise document the precise remaining gap instead of broadening this row indefinitely. Standard sequential fmt/check/workspace-test/static sequence required.

### PL01

Assess and implement Windows/macOS per-indicator threat-hit attribution parity where platform-feasible. This requirement was explicitly open in `.devin/task-inputs/testmon/01-OPEN-REQUIREMENTS.md` section F but had no supplied queue row. Linux NFQUEUE attribution already exists; do not regress it.

Required behavior:

- Windows: investigate the existing WFP deterministic filter-key/filter-owner substrate and whether classification/drop net events can be subscribed to and correlated to synchronized threat indicators using user-mode Rust APIs available to this project. If implementable, wire bounded attribution through daemon status so the app can update per-indicator use counts honestly. Include truncation/overflow and service-restart behavior.
- macOS: investigate whether pf table/label/accounting state can attribute drops to individual synchronized indicators. If per-element attribution is not exposed by pf, document that as a hard platform boundary and keep status honest.
- Do not claim runtime validation from this Linux host. Compile-checked implementation must be clearly separated from validated behavior, and WM02's manual kit must mention exact validation steps if meaningful.
- If a platform cannot support the requirement without a kernel driver, entitlement, or unsupported private API, mark the row `blocked` only after committing precise evidence/documentation of that boundary.

Verification: host-independent planner/correlation unit tests, Windows cross-target checks where implementation exists, no Linux regression, standard sequential fmt/check/workspace-test/static sequence. Commit body must state exactly what is implemented, compile-checked, unavailable, or impossible.

### PL02

Assess and implement Windows/macOS TLS application-scope enforcement parity where platform-feasible. This requirement was explicitly open in `.devin/task-inputs/testmon/01-OPEN-REQUIREMENTS.md` section F but had no supplied queue row.

Required behavior:

- Preserve Linux executable/script identity and hash-pinning semantics exactly.
- Windows: investigate documented user-mode APIs for local TCP socket/process attribution or WFP application identity and implement compile-checked explicit-proxy/transparent-path matching only if it can be honest and bounded. Interpreted-script identity must not be weakened.
- macOS: investigate whether the current pf/userspace architecture can attribute local processes. If it cannot without a Network Extension entitlement or kernel/private APIs, document that hard boundary and keep application scope stored-but-unenforced with explicit UI/status text.
- Never silently fall back to destination-only enforcement when the user requested application scope.
- Do not claim runtime validation without real Windows/macOS execution. Update the manual validation kit only with meaningful checks.

Verification: focused identity/matching unit tests, compile checks for affected targets where possible, no Linux regression, standard sequential sequence. If fundamental platform capability is absent, commit precise evidence/documentation and mark `blocked` rather than faking support.

### PL03

Assess and implement Windows/macOS forwarded-device TLS enforcement parity where platform-feasible. This requirement was explicitly open in `.devin/task-inputs/testmon/01-OPEN-REQUIREMENTS.md` section F but had no supplied queue row.

Required behavior:

- Preserve Linux forwarded-device source/interface/MAC-pin semantics and the transparent-only listener security boundary.
- Windows: determine from authoritative API documentation whether user-mode WFP can perform transparent TCP redirection for routed/forwarded traffic. If a kernel callout/driver is required, do not add one; document the hard boundary and keep configuration stored-but-unenforced.
- macOS: evaluate whether the dedicated pf anchor can support routed/forwarded transparent redirection to the local proxy without weakening recovery or ownership boundaries. Implement compile-checked support only if the design is real and bounded.
- Keep direct-CONNECT misuse rejected, never-intercept/pass-through behavior intact, and QUIC behavior explicitly platform-scoped.
- Do not claim runtime validation without real hardware. If impossible or unsafe in the current architecture, commit evidence/documentation and mark `blocked` precisely.

Verification: design/capability evidence in commit notes, unit or renderer tests for any implemented planner, Windows/macOS compile checks where possible, no Linux regression, standard sequential sequence.

### PF01

Implement the performance task from `.devin/task-inputs/testmon/01-OPEN-REQUIREMENTS.md` section A and requirements 6.6, P-01, P-02 and P-04.

Benchmark before optimizing:

- Build or generate a reproducible approximately 1,000,000-domain adblock list fixture without downloading restricted data.
- Measure lookup latency distribution/throughput, memory use, reload/swap cost, and idle CPU before changing the engine.
- Evaluate the existing FST index and locking behavior. Add memory-mapped compiled lists, lock-free/atomic swap, or a verdict cache only if measurements justify the complexity. Do not add a dependency or cache merely because the requirement text mentions it.
- If caching is justified, define correctness around list updates, exceptions, threat/adblock changes, TTLs, memory bounds, and invalidation. A wrong cached verdict is worse than a slower lookup.
- Remove or reduce the fixed 150 ms polling in `crates/snm-app/src/main.rs`. Prefer event-driven wakeups where data sources allow; otherwise back off when the window is hidden and document why a timer remains.
- Preserve parser behavior for `||domain^`, underscore names and other existing cases; verify rather than regressing P-02/P-03.

Acceptance: row Notes and commit body contain before/after measurements, hardware/environment context, memory and idle CPU results, and a clear justification for each engine change or non-change. `.devin/check-cpu.sh` must remain clean. Standard workspace verification is required.

### WM01

Verify and finish Windows/macOS tray-menu parity from `.devin/task-inputs/testmon/01-OPEN-REQUIREMENTS.md` section F. This row is stale relative to the audit: commit `1a72550 feat(tray): extend native Windows and macOS menus` was created after the package audit and already implemented the native menu through the shared `TrayCommand` pipeline.

Therefore verify first rather than redoing:

- Inspect `crates/snm-app/src/tray.rs` and `crates/snm-app/src/main.rs` at current `main`.
- Confirm the Windows/macOS native menu contains protection state, quick activity, main window, Adblock on/off/pause/update, Firewall on/off/mode/inbound policy/pending connections, encrypted DNS, tab shortcuts, and both quit variants.
- Confirm labels are dynamic and actions flow through the same `TrayCommand` handling as Linux.
- Platform-impossible actions must be hidden, disabled, or honestly represented. Do not claim runtime behavior not validated on the target OS.
- If evidence is already complete, add any missing compile/unit evidence and close this row as already done with precise commit/test evidence. Implement only genuine remaining gaps.

Verification: `cargo check -p snm-app --target x86_64-pc-windows-gnu` and relevant tray/menu unit or compile tests. macOS runtime is unavailable in this Linux environment; do not claim it.

### WM02

Produce the Windows/macOS runtime validation kit required by `.devin/task-inputs/testmon/01-OPEN-REQUIREMENTS.md` section F and row WM02. Devin cannot perform real Windows 11 or macOS runtime validation from this Linux host.

Required deliverables:

- Add `docs/platform-validation.md` with separate step-by-step Windows 11 and macOS checklists.
- Cover service install/uninstall/start, firewall rule enforcement, unsupported Ask/Reject/script/lifetime behavior, safe-apply/recovery and `--disable-all`, DNS ownership/encrypted DNS behavior, adblock interactions, TLS stored/unenforced limitations, tray menu behavior, notifications, update-lists behavior, and upgrade/downgrade recovery.
- Include an expected-results table and exact evidence to collect: versions, commands, screenshots/logs where appropriate, pass/fail, and defect links.
- Provide helper scripts only where they are genuinely useful and license/platform appropriate. Do not add Python residue. Prefer documented shell/PowerShell commands or small Rust helpers already in the workspace.
- Ensure unsupported choices remain hidden or clearly labeled in UI/docs; do not imply that compile-checked WFP/pf code has been runtime-validated.
- Commit the kit and push it, then set this row to `blocked-manual` with a note stating that implementation artifacts are complete but a human must execute the checklists on real Windows 11 and macOS hardware.

Verification: documentation accuracy review against current code, workspace formatting/checks as applicable, and exact notes. `blocked-manual` is the intended terminal state after the kit is committed.

### SC01

Implement the scorecard data foundation. Read the complete authoritative specification in `.devin/task-inputs/testmon/03-SPEC-SCORECARD-ML.md`, especially sections 0-4 and 9-11. This row corresponds exactly to spec section 12 SC01.

Scope:

- Create `crates/snm-app/src/scorecard/` with the module layout specified in section 9, keeping the public surface small.
- Add the four idempotent SQLite tables shown in section 4: `behaviour_daily`, `behaviour_app_hour`, `behaviour_starts`, and `score_feedback`, using the exact semantic keys/columns unless a concrete existing-schema reason requires a documented deviation.
- Implement DB-01 through DB-10: learning off by default; explicit storage disclosure; in-memory ingest accumulator; one transaction at most every 60 seconds and on exit; retention setting; daily prune; 300,000-row hard cap; hourly decay; clear-learned-data function; exact bytes only from capture; no inclusion in history export; bound SQL only; nonfatal write failure behavior.
- Implement the ingest hook next to `record_connection_activity` without doing database writes per connection/cycle.
- Add settings keys and storage primitives needed by later rows, but no Scorecard UI yet.

Constraints: no new dependencies, no network use, no ML crates, no daemon changes, and no automatic firewall action. Names from the network must be sanitized per PV-03.

Verification: unit tests for every DB rule, including learning-off writes nothing, learning-on rows appear, pruning by days and row cap, clear behavior, byte NULL semantics, hostile SQL-like strings as bound parameters, and failure behavior. Run `cargo fmt --check`, `cargo check --workspace`, `cargo test --workspace`, and `.devin/check-static.sh` sequentially through the capped runner where appropriate. Commit body must settle/document the open choices it touches.

### SC02

Implement the deterministic advisory scorecard rule engine. Read `.devin/task-inputs/testmon/03-SPEC-SCORECARD-ML.md` sections 3, 5, 9, 10 and 11. This row corresponds exactly to SC02.

Scope:

- Implement `ItemContext`, factor registry, constants table, `score_item(&ItemContext) -> ScoreResult`, band calculation, and `scorecard/text.rs`.
- Implement factors S01-S08, S10-S12, R01 and R03 from the spec. R02 is deferred until decisions exist in SC05. Stretch factors S09, S13, S14 and R04 are not required here.
- Scoring must be pure and deterministic: no clock, randomness, database, network or other I/O inside factors/scoring.
- Missing data means a factor is inactive with a visible "Not checked: reason", never zero-risk. Inactive reasons must be represented in the result model even before UI exists.
- Hits are ordered by descending points then stable id. Local connections halve S04-S07 as specified. Clamp/band edges exactly as specified.
- Keep weights in one constants table. Use advice language only; never claim malicious/safe/clean/infected.
- No UI in this row.

Verification: each factor has fires/does-not-fire/inactive tests; stable ordering/tie-break, clamp, band edges, local halving and determinism tests; a `#[ignore]` release benchmark demonstrates scoring 10,000 items under 200 ms or documents exact hardware/result if not. Run the same required fmt/check/test/static sequence as SC01. No new dependencies.

### SC03

Implement the Scorecard user interface and worker. Read `.devin/task-inputs/testmon/03-SPEC-SCORECARD-ML.md` sections 7-11, especially UI-SC-01 through UI-SC-06, UI-SC-08, UI-SC-09, UI-SC-12, UI-SC-14 and UI-SC-15. This row corresponds exactly to SC03.

Scope:

- Add `crates/snm-app/src/scorecard_tab.slint`, an original MIT-licensed `assets/tabs/scorecard.svg`, tab id 10 between Firewall and Events, table rows, header cards, control row, details integration, settings category, help text, and worker-thread wiring.
- Follow existing tab/table/details/settings patterns. Use `AppButton`, `AppComboBox` and `ItSpaceTheme`; no stock Slint buttons. Do not create a second search box; reuse the toolbar filter.
- Before adding Settings category index 5, replace fragile title/subtitle ternary chains with array lookups so every category displays its correct title.
- Implement the worker thread using `crossbeam-channel`, pre-fetching catalog/geo/blocklist/baseline data once per run. No database/network/model work on the UI thread. Drop stale runs using a run counter. Do not run while hidden except when explicitly required for a visible details panel.
- Rules-only scoring is sufficient in this row because baseline learning activates in SC04. The UI must accurately say learning is off/unavailable rather than pretending baseline factors ran.
- Table rows are stable across refresh, capped at 1,000 rows, use band words plus shape not color alone, and support specified filter tokens.
- Details integration uses the existing `DetailsPanel` and existing protection action row unchanged; score details are an added section only. Decision buttons belong to SC05, not this row.

Verification: UI pure-function tests for row building/filter/settings/help/order; worker stale-result/hidden-tab tests; reduced-width light/dark smoke; score rows visible from live data; details visible from Scorecard/Connections/Apps as specified; `.devin/check-cpu.sh` remains clean; standard fmt/check/test/static sequence. Commit body must report layout verification and binary/runtime resource impact.

### XP01

Implement the user-requested opt-in cross-platform LAN explicit CONNECT proxy as the practical alternative to transparent forwarded-device TLS inspection. This row is intentionally queued immediately after SC03 because the user explicitly prioritized it. It must not weaken or contradict the PL03 boundary: transparent forwarded-device interception remains Linux-only; this feature is explicit proxying and must always be described that way.

Required behavior:

- Off by default. The existing loopback-only explicit proxy endpoint remains unchanged. Add separate LAN-facing CONNECT listener support inside the TLS-inspection daemon path; if TLS inspection itself is disabled, the LAN proxy is inactive.
- Persist a backward-compatible configuration in the daemon policy database/core IPC types: enablement, explicit port, selected interface/address bindings, allowed source entries, and UDP/443 fallback blocking. Unknown/old fields must migrate safely; invalid stored configuration must fail closed for the LAN listener, never fall back to wildcard exposure.
- Bind only exact selected private LAN interface addresses (RFC 1918, ULA, or link-local where supported). Never bind `0.0.0.0` or `::` for this feature. Refuse public interface addresses for the LAN proxy. Handle dynamic interface/address loss by explicit rebind/inactive status, not wildcard fallback. Keep binding count bounded.
- Allowed sources are exact IPv4/IPv6 addresses or network-base CIDRs, bounded in count, canonicalized, and private-range-only. Reject wildcard/unrestricted ACLs, hostnames, public ranges, invalid prefixes, and duplicates. Enabling the feature requires at least one valid allowed source plus an explicit UI confirmation explaining the exposure.
- Enforce the source ACL in the daemon before honoring CONNECT. Unauthorized peers must never be proxied; close or reject them without useful oracle behavior and expose only aggregate bounded rejection statistics. Binding to an exact interface address is required defense, not a substitute for ACL checks. Where practical, add platform firewall input restrictions as defense in depth, but do not make the feature depend on them.
- Reuse the existing CONNECT pipeline for allowed clients: destination parsing, domain scopes, never-intercept/pass-through/block decisions, adblock/threat blocking, CA generation/leaf signing, metadata, statistics, and bounded flow records. Do not create a second proxy implementation.
- LAN clients are forwarded devices, not local processes. Application-scoped TLS entries must not match them; domain scopes still apply. UI/help must state that device identity is only source-network scoping and is not spoof-proof.
- Optional UDP/443 fallback blocking is off by default and independently switchable. When enabled, block only forwarded UDP/443 traffic from the configured private proxy source ranges so clients fall back to TCP instead of silently bypassing the explicit proxy with QUIC. Linux must use bounded owned nftables rules with recovery through disable-all. Windows/macOS may implement compile-checked user-mode firewall/pf rendering only where a supported API truly exists; otherwise report stored-but-unenforced with exact platform reasoning. Never broaden this into blocking all LAN UDP/443 unless the user-selected sources actually cover that traffic.
- Firewall/TLS UI: shared controls only; off-by-default switch, explicit confirmation, interface/address selection, port validation, ACL editor, UDP/443 fallback control, endpoint display/copy affordance, listener status, unauthorized-rejection count, missing-interface/public-address errors, and concise client setup help. Warn that clients must explicitly configure the proxy and install/trust the local CA only if they want inspected rather than passed-through/failed TLS.
- Settings/help/README/REQUIREMENTS/HANDOVER must clearly distinguish explicit LAN proxying from transparent forwarded-device interception, document CA/proxy client setup at a high level, state that no cloud service is used, and document exact platform limitations.
- Security posture: no open proxy, no public binding, no unauthenticated wide subnet by default, no DNS/hostname identity, no remote/cloud management, no privileged system software modification beyond the existing daemon/firewall artifacts, and complete cleanup through disable-all/uninstall paths.

Verification:

- Core validation/canonicalization tests for private/public/wildcard/duplicate/malformed addresses, interface-binding validation, config migration/default serde behavior, and bounded counts.
- Proxy ACL tests proving authorized CONNECT reaches the existing pipeline and unauthorized peers are not proxied; include IPv4 and IPv6 where practical.
- Focused firewall renderer tests for exact-source UDP/443 fallback rules and cleanup. Linux namespace integration test for listener/ACL behavior and UDP fallback where practical.
- Sequential `cargo fmt --check`, run-capped `cargo check --workspace`, focused tests, run-capped `cargo test --workspace --no-fail-fast`, `.devin/check-static.sh`, relevant Windows/macOS cross-target checks, run-capped release build, and release GUI smoke.
- No Windows/macOS runtime validation may be claimed from this Linux host. Compile-only support and stored-unenforced UDP-fallback limitations must be explicit.

The commit body must describe the security model, exact listener binding/ACL behavior, UI/setup changes, UDP/443 fallback enforcement by platform, test counts, namespace evidence, resource impact, and all remaining caveats.

### SC04

Implement the local baseline and unusualness model. Read `.devin/task-inputs/testmon/03-SPEC-SCORECARD-ML.md` sections 6.1-6.3, 7, 10 and 11. This row corresponds exactly to SC04.

Scope:

- Implement `baseline.rs` and the unusualness part of `model.rs` in plain Rust numeric code. No ML crates, no unsafe code, no network, no threads inside the model.
- Build `Baseline` from `behaviour_daily` and `behaviour_app_hour` exactly as specified: days/connections, host/port/ASN/country counts, hour counts and daily transmit totals where exact capture bytes exist.
- Implement Learning state: no baseline factors and no unusualness until both at least 7 observed days and 50 total connections. Header/details must show exact progress such as "Learning: 3 of 7 days"; learning-off state must say scores use rules only.
- Implement Laplace-smoothed unusualness with alpha 0.5, weighted host/port/ASN/hour surprise, renormalization when ASN is unavailable, and start-hour semantics. Add the capped bonus `round(0.15 * U)` as a visible factor without exceeding +15.
- Activate baseline-dependent S04-S07 and large-upload S08 semantics once baseline exists. Missing capture/geo data remains inactive with explicit reasons.
- Details must expose underlying counts in words, such as prior sightings and port usage.

Verification: fixtures at exact learning boundaries; arithmetic tests with written expected unusualness calculation; never-seen host increases unusualness; missing ASN renormalizes; decay/prune interactions; deterministic repeated results. Run standard fmt/check/test/static sequence. Do not implement preference suggestions in this row.

### SC05

Implement user decisions and the preference model. Read `.devin/task-inputs/testmon/03-SPEC-SCORECARD-ML.md` sections 6.4, 8 and 11. This row corresponds exactly to SC05.

Scope:

- Activate the `score_feedback` store, decision buttons from UI-SC-07, context-menu entries from UI-SC-05, R02/R03 score factors, reset-suggestions behavior, and the Suggestion line.
- Implement the fixed 16-value feature vector and deterministic full-batch logistic regression exactly as specified: learning rate 0.1, L2 0.01, at most 300 iterations, zero initial weights, early stop below 1e-5 loss change.
- Train only with at least 30 decisions and at least 8 of each label. Otherwise display exact progress, never a fake suggestion.
- Store model JSON in setting `scorecard_model_v1` with version/count/timestamp/weights. Parse defensively; bad JSON is ignored and retrained. Retrain in the background when decision count changes.
- Suggestion wording must match the spec thresholds and always include the number of decisions. It must never change score or band. Only explicit R02/R03 decisions affect scoring as specified.
- Adding a destination to the blocklist from the panel also stores a suspicious decision when the spec requires it. Existing Allow, Block, Block domain, Create rule and Show rules behavior must remain unchanged.
- Implement reset learned suggestions without deleting decisions; Clear learned data deletes both as specified.

Verification: separable fixtures reach probability at least 0.9 and at most 0.1 in the correct directions; insufficient decisions/labels produce no model; identical input yields bit-identical weights; bad JSON ignored; suggestion/band independence tested; decision undo/display behavior tested; existing protection action regression tests. Run standard fmt/check/test/static sequence.

### SC06

Finish scorecard tray/notification integration and documentation. Read `.devin/task-inputs/testmon/03-SPEC-SCORECARD-ML.md` sections 8-13, especially UI-SC-10, UI-SC-11, optional UI-SC-13, privacy requirements and acceptance checklist. This row corresponds exactly to SC06.

Scope:

- Add `TrayCommand::OpenScorecardTab` and ensure it opens tab 10 through the existing command pipeline.
- Add the optional "Review: N" informational surface: TrayPanel row and Linux menu item only when the setting is enabled; update only after scoring runs and rebuild menus only when the count changes. Preserve Windows/macOS native menu behavior honestly according to current tray support.
- Add `Notifier::notify_with_cooldown` while preserving existing 300-second default callers. Scorecard notifications use item keys and a 24-hour cooldown, are off by default, and write matching Events entries through `Db::log_event` without leaking sensitive learned data.
- Implement optional Overview card only if it fits without redesigning Overview.
- Implement stretch factor S09 and daemon-dependent stretch factors S13/S14/R04 only if data can be supplied cleanly and honestly; otherwise leave them inactive with exact reasons and document the decision.
- Update `README.md`, `REQUIREMENTS.md`, `AGENTS.md` architecture/behavior notes, cleanup/uninstall documentation for learned data, and user-facing help.
- Re-check the final acceptance checklist in section 13. Report release binary size increase in the commit body.

Verification: tray panel/menu behavior tested or compile-evidenced per platform; notification cooldown and Events tests; docs consistency; no network use in scorecard; no new dependency; learning-off behavior verified; standard fmt/check/test/static sequence plus `.devin/quality-gate.sh` if practical in this row. Windows/macOS runtime claims remain prohibited without hardware evidence.

### IC01

Implement the resilient application-icon pipeline from `docs/icon-network-graph-requirements.md` Part 1. Read the complete file first; it is the authoritative specification. This row covers ICON-01 and ICON-03 through ICON-07.

Required behavior:

- Establish one resolution chain for every row: platform/installed icon, then catalog or bundled category glyph when available, then a deterministic letter tile. Never return an empty image.
- Linux: implement freedesktop icon-theme lookup with theme inheritance, size/scalable matching, hicolor and pixmaps, plus flatpak, snap and AppImage locations. Build the index on a background thread; rows must show the fallback first and swap in the real icon when ready instead of blocking the UI.
- Windows: resolve empty executable paths from process/service identity where possible and handle Store/UWP applications honestly. macOS: walk up to the enclosing `.app` bundle and use its icon. Compile-check what cannot be runtime-tested.
- Rework the cache: key by executable path plus bundle/service identity rather than only display name, bounded LRU eviction rather than clear-all, negative-entry lifetime of 10 minutes, memory cap 5 MB.
- Every row type with an `icon` property gets a non-empty image. Add a regression test that rejects `Image::default()` where an icon is expected. Country rows use a flag or globe glyph.
- HiDPI: load at twice displayed sizes (17/24/32 px) and let Slint scale down.
- Keep interfaces ready for the offline icon pack/catalog ids arriving in IC02/IC03; do not fake brand or category coverage in this row.

Verification: focused icon-cache/key/fallback/theme-parser tests, a row-builder non-empty-icon test, Linux smoke evidence including first-use UI nonblocking behavior, standard sequential fmt/check/workspace-test/static sequence, Windows cross-check where practical, release build because UI executable behavior changes. Report memory/cache bounds in the commit body.

### IC02

Implement the offline permissive icon pack and reporting requirements from `docs/icon-network-graph-requirements.md` Part 1. This row covers ICON-02 and ICON-08 through ICON-11.

Required behavior:

- Ship original or permissively licensed SVG glyphs for system service, daemon, browser, terminal/CLI, script, container, kernel, package manager and unknown, plus category glyphs for ads, tracker, update, time, cloud and local/domain/service rows.
- Build a pinned, reproducible offline icon pack at `assets/icons/icons.pack` from `icons-manifest.tsv`: icon id, source, upstream file, license. Include the full Simple Icons brand set if the compressed size budget permits, plus required Tabler or Lucide category/device glyphs. Verify licenses at the pinned upstream versions. No GPL or CC BY-SA icon themes.
- Use zstd or a permissive equivalent, lazy decode on demand through the bounded cache, and report the real compressed size. Soft budget is 5 MB; if exceeded, drop least-common brands first according to a documented deterministic rule.
- Write `assets/icons/NOTICES.md` with source/version/license text and the required trademark note. Runtime icon use must require no network access.
- Add small category glyphs to Adblock, Firewall and connection rows using display-time catalog/category lookup only; no daemon or DNS-path lookup.
- Add `--icon-report` and a Settings → Data & storage row showing resolution-stage counts and fallback entries. Use real coverage numbers to guide fixes.

Verification: manifest/license validation tests, pack round-trip/index/lazy-decode tests, corrupted-pack behavior, no-network runtime evidence by construction, UI row tests, standard sequential sequence and release build. Commit body must report pack size, icon counts by source/license, dropped brands if any, and exact coverage-report output.

### IC03

Implement catalog-linked icons and user icon preferences from `docs/icon-network-graph-requirements.md` Part 1. This row covers ICON-12 through ICON-14 and depends on CT01 plus IC01/IC02.

Required behavior:

- Add an `icon` column/icon id to `catalog-sources/core-entries.tsv` and the catalog-builder schema with an explicit schema-version migration/compatibility story. Rebuild catalog assets reproducibly.
- Map catalog entries, especially the 122 TestMon additions, to bundled brand icon ids where an icon exists. Add a bounded name-alias table so common process names map to the correct brand/catalog entry. Entries without an icon fall back to category glyph and then letter tile.
- Implement final resolution order: installed system icon, bundled brand mark through the catalog, category glyph, letter tile.
- Add Settings controls: `Prefer built-in icons` for a uniform look and `Show brand logos` (default on) to use glyphs only. Persist them and make row refresh behavior explicit.
- Brand marks identify only the software being run. Do not alter them or use them in the app icon, README banner or promotional material. Ensure the trademark note in `assets/icons/NOTICES.md` is accurate; do not present this as legal advice.

Verification: catalog-builder/schema tests, checksum/rebuild tests, alias/icon resolution tests, settings persistence and resolution-order tests, reduced-width UI smoke, standard sequential sequence and release build. Commit body must state schema version, icon-mapped entry counts, alias counts and any catalog entries intentionally left unmapped.

### NG01

Implement the network-device data foundation from `docs/icon-network-graph-requirements.md` Part 2. This row covers NG-02, NG-05 and NG-06.

Required behavior:

- Create the device model: stable id (MAC when stable, otherwise IP), IPv4/IPv6 addresses, MAC, vendor placeholder, hostname, mDNS name/services, interface, kind, confidence, first/last seen, online/offline, user label and user-chosen kind. Store durable user/device state in the user database with bounded migration-tested schema.
- Detect gateways from the routing table on Linux, Windows and macOS. Gateway is the graph hub; virtual interfaces such as Docker bridges, VPNs and tunnels form separate clusters. This computer is its own node.
- Replace locale-dependent `arp -a` text parsing: Linux netlink or `/proc/net/arp` plus `ip neigh` as appropriate; Windows `GetIpNetTable2`; macOS routing sysctl. Keep cross-platform code behind small abstractions and compile-check unavailable platforms.
- Reuse existing ARP/neighbour and mDNS data rather than duplicating collection. No active probing in this row.
- Preserve privacy: all data stays local; no cloud lookup.

Verification: parser/fixture tests for every supported input shape, database migration/bounding tests, gateway/interface classification tests, Windows cross-target compile checks where practical, standard sequential fmt/check/workspace-test/static sequence. Do not claim Windows/macOS runtime validation.

### NG02

Implement OUI lookup and device classification from `docs/icon-network-graph-requirements.md` Part 2. This row covers NG-07 and NG-08.

Required behavior:

- Build a compact sorted or FST OUI table from the IEEE public registry only after verifying and recording redistribution terms. Do not use GPL-licensed vendor lists. Ship required notices and a reproducible build/manifest.
- Locally administered/randomised MACs must display as private addresses with no vendor guess.
- Implement device-kind guesses for laptop, desktop, phone, tablet, TV, speaker, printer, router, switch/access point, NAS, camera, game console, smart-home/IoT, this computer and unknown using mDNS service/model strings, hostname patterns, vendor, and later active-port evidence. Every guess carries confidence and reason.
- User overrides for name/kind always win and are preserved in the user database.
- No cloud lookups and no per-row database reads in UI rendering; use bounded session caches.

Verification: OUI lookup tests including boundary/private MACs, classification table tests, override precedence tests, redistribution/license evidence, standard sequential sequence. Commit body must state OUI source/version/terms and compressed asset size.

### NG03

Implement passive and active LAN discovery from `docs/icon-network-graph-requirements.md` Part 2. This row covers NG-03, NG-04, NG-15 and NG-17.

Required behavior:

- Passive mode remains the default: neighbour table plus mDNS only.
- Active mode is opt-in and uses unprivileged probes only: ICMP echo where available without raw sockets, short TCP connects to a few common ports, and SSDP/UPnP M-SEARCH. No privileged daemon requirement.
- Active scanning is limited to directly attached private ranges (RFC1918, ULA, link-local), at most one /24 per interface, never public ranges. Property-test target validation.
- First-use consent screen, per-interface switch, stop button, off by default, and explicit warning to scan only networks the user owns or administers.
- Budgets: at most 64 probes in flight and 200 packets/second; a /24 sweep target about 30 seconds or less; memory at most 5 MB; no scan work while the tab is hidden when active mode is off.
- Privacy: local-only data, offline-device retention default 30 days with setting, export and clear controls.

Verification: property tests refusing public ranges, rate/concurrency tests, consent/settings persistence tests, Linux network-namespace scanner test where practical, standard sequential sequence. Document exact namespace topology and anything impossible in the sandbox.

### NG04

Implement the Network graph tab from `docs/icon-network-graph-requirements.md` Part 2. This row covers NG-01 and NG-09 through NG-13 plus NG-16.

Required behavior:

- Add a new `Network graph` tab with original `assets/tabs/network.svg`, taking the next free tab id rather than assuming 10 because Scorecard may already occupy it. Add help mapping and use shared `AppButton`/`AppComboBox` controls.
- Use device SVG icons from the permissive offline pack where available, completed with project-drawn originals so each kind visually resembles the device. IP above, name below; offline nodes dimmed and also marked by shape/text rather than color alone.
- Worker-thread deterministic radial or force layout, saved positions, draggable nodes, Auto layout and Fit buttons, maximum 500 nodes, pan/zoom, off-screen nodes not drawn.
- Draw with Slint elements, update at most once per second, no continuous animation and no timers while hidden.
- Optional overlay: lines from this computer to devices currently talked to, thickness from existing connection data, plus one Internet node behind the gateway.
- Node click opens the existing details panel with NG-02 fields and actions: rename, set type, copy IP/MAC, show connections, create forwarding rule when forwarding is on, forget device.
- Add Settings category `Network graph` at the next free index with discovery mode, scan interval, interfaces, retention and notifications. Fix any category title/subtitle ternary fall-through before adding it.
- Display honest limits: only visible directly attached networks, no physical wiring/switches/access points/other subnets, type guesses with confidence.

Verification: layout determinism and bounds tests, hidden-tab no-work tests, row/node drawing logic tests, settings indexing regression tests, reduced-width light/dark smoke, standard sequential sequence and `.devin/check-cpu.sh` relevance documented. Windows/macOS runtime claims remain prohibited.

#### Dependency note: FD03 device rules

The authoritative FWD-05 requirement is now queued as FD03 immediately before this row. FD03 owns the device-rule model, editor, enforcement, safe-apply integration, display, expiry, quarantine shortcut, and cross-platform backend honesty. When FD03 is done and this row resumes, complete the Network graph side of NG-13 by ensuring the node action opens the FD03 forward-rule editor with the selected device/interface/direction prefilled when forwarding is enabled, or is disabled with a direct hint when forwarding is off. Preserve the existing interrupted graph implementation; do not treat a forwarding-zone prefill as completion.

### NG05

Finish Network graph notification, tests and documentation from `docs/icon-network-graph-requirements.md` Part 2. This row covers NG-14 and NG-18 and closes integration gaps from NG01-NG04.

Required behavior:

- Optional new-device-joined notification and Events row, off by default, using the existing notifier cooldown semantics and tying consistently to FWD-12 unknown-device detection without duplicate noisy notifications.
- Complete the required test matrix: classification table, OUI lookup, randomised-MAC detection, scan-target validation property tests, layout determinism, parser tests for each OS input shape, and Linux network-namespace scanner coverage.
- Update README, REQUIREMENTS, AGENTS architecture notes, HANDOVER, cleanup/uninstall documentation for retained device data, and user-facing help/privacy text.
- Verify no cloud lookups, no network access for icons, no raw sockets, no privileged daemon dependency, and no work while hidden when passive/off.
- Re-measure CPU/memory impact and report release binary size change. Coordinate with the final QL06 gate rather than duplicating it wholesale.

Verification: focused notification/event/cooldown tests, complete NG-18 matrix, workspace tests, static gate, release build and GUI smoke. Commit body must include exact tests, resource numbers, limitations and remaining manual platform-validation needs.

### ME01

Perform the final memory-optimization pass after every functional requirement row through NG05 is complete. This is a measurement-led optimization task, not permission to weaken correctness, privacy, security, enforcement, diagnostics, or platform honesty. Measure first, optimize second, then measure the same workload again.

Scope:

- Establish a release-build baseline before editing: GUI idle RSS/peak/CPU with the window visible and hidden/minimized, icon-heavy connection/app rows, the Scorecard tab, and the Network graph tab where implemented; daemon RSS under a representative configuration if practical; GUI/daemon binary sizes and offline icon-pack size.
- Audit memory ownership and growth in the icon pipeline/pack, catalog and display-name caches, connection/app row models, DNS filter runtime and query-log attribution, firewall/nftables inventories and counters, TLS proxy/flow state, forwarding LAN-device state, scorecard baseline/model state, network-device database state, graph layout/drawing state, notifications, events, and persistence caches.
- Every cache, queue, history, index, layout cache, model snapshot, and notification backlog must have an explicit size/count/time bound plus eviction or retention behavior. Remove clear-all behavior where incremental LRU eviction is required.
- The offline icon pack must stay lazy-decoded through the bounded ICON-05 cache; never retain the whole decoded pack merely because it exists. Negative icon entries must expire. The Network graph must not do scan/layout/redraw work while hidden when active discovery is off, and inactive scan state must not grow without bound.
- Remove avoidable large clones, duplicate indexes, excessive preallocation, repeated image/string copies, unbounded event/backlog retention, Arc reference cycles, leaked threads/tasks, and stale per-flow/per-device state. Do not use unsafe code, do not make security-sensitive logic obscure, and do not micro-optimize at the expense of correctness.
- Keep SQLite persistence bounded by the configured retention. Safe compaction/vacuum may be considered only when it does not corrupt concurrent daemon/app access; otherwise document why it is not done.
- Preserve the 4 GiB automation/build memory cap. That cap is a build-environment constraint, not a target for application memory use.

Verification:

- Focused tests for cache/index bounds, LRU eviction, negative-entry expiry, graph/device retention, scorecard/model bounds, and any fixed Arc-cycle/thread/task leak.
- Sequential `cargo fmt --check`, `.devin/run-capped.sh cargo check --workspace`, focused tests, then `.devin/run-capped.sh cargo test --workspace --no-fail-fast`.
- `.devin/check-leaks.sh`; expand it only if the added coverage remains sequential and inside the memory cap.
- `.devin/check-cpu.sh` and, where practical, a longer steady-state RSS-growth measurement. Record before/after average CPU, peak RSS, first/second-half RSS, and growth.
- `.devin/run-capped.sh cargo build --release`; record GUI/daemon binary sizes and compressed icon-pack size.
- Release GUI smoke test, including hidden/minimized behavior and the icon/graph-heavy views affected by the optimization.

The commit body must include a measurement table with baseline and optimized numbers, exactly what was changed, what was intentionally not changed, test counts, leak/static-check results, binary/pack sizes, platform limitations, and remaining memory-use caveats. Do not claim an optimization without before/after evidence.

Additional build-memory requirement from the SC03 cgroup-OOM investigation: evaluate whether non-UI logic can be moved out of the monolithic `snm-app` GUI binary into one or more library targets so ordinary tests do not compile the complete Slint UI expansion. Do not perform a risky big-bang refactor merely for architecture aesthetics; if a split is implemented, preserve behavior exactly and measure the before/after test-build anonymous-memory peak. If the split is deferred, document the measured reason and the remaining build-memory risk honestly.

### SL01

Repeat the final SonarLint-equivalent static-analysis gate after ME01 and before QL06. This is a dedicated warning-fixing task, not merely a report generation task. SonarLint has no standalone local Rust CLI here, so the enforced equivalent remains clippy with warnings denied through `.devin/check-static.sh`.

Scope:

- Run `.devin/check-static.sh` first and investigate every warning/failure across the complete workspace, including code introduced by the scorecard, icon, catalog, network-graph, platform-parity, performance, and memory-optimization rows.
- Fix root causes idiomatically: dead code, needless clones/allocations, oversized error/result types, overly complex functions or arguments, incorrect trait/std API use, fragile pattern matching, redundant synchronization, and correctness lints. Do not silence warnings just to make the gate pass.
- Blanket or crate-level suppressions are forbidden. A narrowly scoped `allow` is acceptable only when clippy is demonstrably wrong or the pattern is intentionally required; it must carry a precise inline justification and be documented in the commit.
- Re-check platform-specific code honestly. Run relevant Windows cross-target checks for `snm-fw` and other affected crates where the installed toolchain supports them. Distinguish pre-existing platform-configuration warnings from warnings introduced by this work.
- If static-analysis coverage is genuinely missing for an important Rust pattern, improve the existing local gate or add focused tests/lints without adding a network service or heavyweight dependency.

Verification:

1. `cargo fmt --check`
2. `.devin/run-capped.sh cargo check --workspace`
3. Focused regression tests for every behavior-affecting fix
4. `.devin/run-capped.sh cargo test --workspace --no-fail-fast` when code behavior changed
5. `.devin/check-static.sh`, ending with zero denied warnings
6. Relevant Windows cross-target check(s)
7. `.devin/run-capped.sh cargo build --release` when executable behavior changed

The commit body must list the warning categories found, the fixes applied, exact final gate output/status, test counts, any narrowly justified suppressions, platform limitations, and confirmation that `.devin/STATIC.md` records the final PASS.

### QL06

Final continuation quality gate and release handover after LC01-WM02, the supplemental FW07/DNS02/AV01/PL01-PL03 rows, SC01-SC06 plus the prioritized XP01 LAN explicit-proxy row, IC01-NG05, ME01, and SL01. This repeats and extends the original QL05 final gate for the TestMon continuation. ME01 memory optimization and the SL01 SonarLint-equivalent static-analysis pass are mandatory prerequisite rows, not optional subsets of this final gate.

Before starting, inspect the queue. Do not mark this row done while any requirement row remains `pending` or `in_progress`. `blocked-manual` is acceptable only for WM02 because real Windows/macOS hardware is unavailable; its notes must contain exact evidence that the manual kit was committed.

Run sequentially, with no parallel independent checks and heavyweight commands through `.devin/run-capped.sh`:

1. `cargo fmt --check`
2. `cargo check --workspace`
3. `cargo test --workspace --no-fail-fast`
4. Relevant Windows cross-target checks, at least `snm-fw` and `snm-daemon`; include `snm-app` if tray/platform code changed and the environment supports it.
5. Feature-specific TLS feature-on/feature-off checks if TL02 added such a feature.
6. `cargo build --release`
7. `.devin/quality-gate.sh` (static/SonarLint-equivalent clippy, memory leaks, CPU/resource, security)
8. Relevant explicit Linux namespace integration tests under `unshare -Urn` for firewall, DNS bypass, forwarding, TLS and threat enforcement.
9. Release GUI smoke test, including reduced-width Scorecard layout if SC03 was implemented.
10. Any ignored benchmark needed for final performance evidence, documented separately from required tests.

Update `HANDOVER.md`, `REQUIREMENTS.md` if behavior/limitations changed, `.devin/WORKLOG.md`, and task notes. The final commit body must be a complete audit summary: every command/result, test counts, resource/CPU/memory/security results, benchmark numbers, release binary size change from before SC01 where practical, platform limitations, and all remaining caveats. Push with the established credential-helper command.

FD03 forwarding device rules are also a mandatory prerequisite requirement row because they are queued before NG04. Do not treat the final gate as complete while FD03 is pending, in progress, verify, or finalize.

### FD03

Implement the authoritative expanded FWD-05 device-rules requirement below. This supersedes every earlier shorter or narrower FWD-05 interpretation. This row is a prerequisite for completing NG04: the graph's create-forwarding-rule action cannot be finished with a forwarding-zone prefill.

## 1. Purpose

A device rule controls what one device on your network can reach through this computer. It applies only when this computer routes, shares or bridges traffic for that device. Traffic to and from this computer itself is handled by the normal app and inbound rules. Forwarding is off by default, and the Forwarding view is hidden until it is on (FWD-01).

## 2. Data model

Stored in the admin-only policy database, not the user database.

| Field | Detail |
|---|---|
| id | Stable rule id. |
| device_ref | Device id from the Network graph model (NG-02) plus a snapshot of MAC and last known IPs, so the rule survives if the device record is forgotten. |
| match_by | `mac` or `ip`, chosen at creation (see identity rules). |
| direction | `from` (default), `to`, `both`. |
| action | `allow`, `drop`, `reject`. |
| scope | Optional destination address or subnet, protocol (TCP, UDP, ICMP, any), port list or ranges. Empty means everything. |
| in_iface / out_iface or zone | Where the device was seen by default; the user may widen it to a zone. |
| group | Rule group. Device rules go in a "Devices" group by default. |
| expires | `never`, a timestamp, or `until_reboot`. |
| label | Device name at creation. Display only; renaming never changes the match. |
| created_by, created_at, note | For the audit log. |

## 3. Identity

- By MAC is preferred only when the device is on a directly attached layer-2 segment and has a stable MAC.
- A MAC rule matches from-traffic whatever the device's IP and for both IPv4 and IPv6, including IPv6 privacy addresses.
- MAC matching cannot be used if the MAC is locally administered/randomised, or if the device is behind another router, because then the MAC seen is the router's. In those cases the editor selects IP and explains why.
- By IP matches the device's current address or addresses. The UI warns that DHCP can give the address to another device. Offer "reserve this address in your router" as advice text only; the app does not change the router.
- Destination MAC is not available when traffic is forwarded toward a device, so `to` and `both` rules cannot rely on the MAC alone. For a MAC-identified device the daemon keeps a named set of that device's current IPv4 and IPv6 addresses, filled from the neighbour table, and the `to` rule matches that set. When the neighbour table changes, the set is updated without reloading the ruleset.

## 4. Evaluation order in the forward chain

1. Established and related traffic: accept.
2. Required ICMPv6 types (neighbour discovery, router advertisement, packet too big and the like): accept (FWD-06).
3. Device rules, in the order shown in the Rules list. First match wins. Within the list, allow rules that are more specific should sit above a broad drop; the editor shows a shadow warning if a rule can never match (the same check as the existing rules engine).
4. Zone and general forward rules (FWD-04).
5. Default forward policy (FWD-03, default accept).

## 5. Entry points and flow

- Network graph: click a device, then Create device rule in the existing action row (below the protection row).
- Forwarding view: a device row has the same button.
- Blocked view: a blocked forwarded flow offers Make a rule for this device.
- The existing forward-rule editor opens with device, identity, interface and direction filled in. The user picks action, scope, group and expiry.
- A preview shows the exact rule text, which devices or flows it affects, and a lockout warning if it could cut the management path (SSH, remote desktop, the GUI's own connection).
- Safe apply: the rule applies, a countdown (default 30 s) asks for confirmation, and the daemon rolls back automatically if the user does not confirm (IN-06, FWD-16).
- Quarantine shortcut: one button on a device creates a drop rule, direction both, scope everything, with an expiry picker (15 min, 1 h, 24 h, until I remove it). Default 1 hour. It still shows the preview.

## 6. Platform behaviour

- Linux uses nftables in the project table `inet spacenetmon`, forward chain. A from-rule by MAC is an `ether saddr` match plus the interface, for example (illustrative): `iifname "br0" ether saddr aa:bb:cc:dd:ee:ff drop`. A to-rule uses the device address set, for example `oifname "br0" ip daddr @dev_<id> drop`. Expiry uses element timeouts on sets, or a daemon timer that removes the rule.
- Windows uses the WFP forward layers, project provider and sublayer. Device rules are by IP address only because the forward layers do not match MAC addresses (Devin must verify this). Active only when routing or Internet Connection Sharing is on. Compile-checked only until validated on real hardware.
- macOS uses the project's own `pf` anchor. Device rules are by IP address only because pf has no MAC match (Devin must verify this). Do not modify anchors that Internet Sharing uses. Not runtime-validated.
- Where a platform cannot do something, the editor hides or disables that choice and says why, for example "MAC matching is not available on this system".

## 7. Display

- Rules list in the Forwarding view columns: label, direction, action, scope, interface or zone, group, expiry countdown, hits. Colour is not the only status marker.
- Device details panel has a "Rules for this device" section listing its rules with enable, disable and delete.
- Rule hit counters: the daemon reads counters at 5 s or slower (P-07).
- Events: creating, changing, expiring and rolling back a device rule are logged in the audit log and the Events tab.

## 8. Edge cases

- Device not seen for a long time: the rule stays; the device is shown as offline.
- Device record forgotten (NG-15): the rule stays and shows the stored label and MAC or IP.
- MAC appears on a different interface: the rule's interface is part of the match; the UI notes "seen on another interface" and offers to widen it.
- Two devices share an IP over time: an IP rule affects whoever holds the address. That is why the warning exists.
- IPv6: a MAC rule covers all the device's IPv6 addresses for from-traffic. An IP rule must list each address.
- Forwarding switched off: rules are kept but inactive, marked "inactive: forwarding is off".
- Conflict with other firewalls (ufw, firewalld, Docker): shown read-only with a warning, as in FWD-08. Device rules never edit other tables.
- Recovery: `--disable-all` removes all device rules' effect immediately.

## 9. Out of scope

NAT and port forwarding (FWD-07), domain-based matching for forwarded traffic, prompts for forwarded flows (FWD-12), router or switch configuration, and blocking a device at layer 2. This computer cannot stop a device from talking to others on the same switch.

## 10. Limits to state in the UI

A device rule can only control traffic that actually passes through this computer. If the device can reach the internet some other way (a different router, mobile data), this rule does not stop it.

## 11. Acceptance criteria

- A drop rule by MAC blocks the device's forwarded traffic on both IPv4 and IPv6 in a three-namespace test, while a second device is unaffected.
- A to-rule follows the device when its IP changes; neighbour-table update changes the set without reloading the ruleset.
- A rule that would cut the management path is flagged in the preview, and the safe-apply rollback removes it if unconfirmed.
- Expiry removes the rule at the right time and logs it.
- A randomised-MAC device cannot get a MAC rule; the editor falls back to IP and says why.
- Windows and macOS show only the choices they support.
- Idle cost: no extra timers when no device rules exist.

Items for Devin to verify before building: whether `ether saddr` matches reliably in the forward hook for the interfaces in use, MAC matching limits on WFP and pf, and how the existing `FirewallForwardedDeviceRow` and forward-rule editor can be reused.

Implementation boundaries and integration notes:

- Preserve the existing uncommitted NG04 Network graph implementation; it is paused dependent work, not unrelated debris. Do not revert it. You may modify its forwarding-rule callback/details integration because FWD-05.4 explicitly requires that entry point, but do not commit unrelated unfinished graph polish as though FD03 completed NG04.
- Reuse existing forwarding zones, rule-group/expiry/safe-apply/audit IPC patterns where they fit rather than inventing a second architecture. If an "existing forward-rule editor" does not actually exist yet, FD03 must create it; a zone editor is not a substitute.
- Device identity is network evidence, not proof of physical identity. Implement the MAC/IP selection, randomized-MAC explanation, DHCP-reassignment warning, interface-widening warning, direction semantics, and label/display behavior exactly and honestly.
- Linux enforcement must remain inside the owned nftables table/chain and preserve the exact evaluation order above. Windows/macOS code must be compile-checked where possible and explicitly labelled when routing/ICS/pf support cannot be runtime-validated in this Linux environment. Never claim untested cross-platform runtime enforcement.
- Safe-apply preview/rollback and management-path warnings are mandatory, not optional UI polish. Expiry removal must be daemon-enforced even if the GUI is closed. There must be no extra timers when no device rules exist.
- NAT/port forwarding, forwarded-flow prompting, domain matching, router/switch configuration, and layer-2 blocking remain out of scope. Do not silently weaken threat/adblock/TLS/input/output enforcement.
- Add focused validation/render/order/expiry/persistence tests and the required three-namespace blocked-vs-allowed device coverage where practical. Document exact platform limitations and test topology in README/HANDOVER and the commit body.

### CB05

Implement CAT-41 and CAT-45 from `.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md` first; read the whole file before editing because later rows depend on the same architecture.

Required scope:

- Create `catalog-sources/coverage-names.tsv` with the required columns and at least the first 40 verified rows. Rows must use identifiers already present in the existing catalog or identifiers added as part of this harness task; do not fabricate unverified rows merely to reach a count.
- Add a deterministic coverage test/harness proving every row resolves to the expected display name through the same catalog lookup logic used by production, without requiring the monolithic Slint UI test binary.
- Extend catalog-builder lint so build fails for summary over 60 chars, description over 240 chars or not 1-2 factual sentences, forbidden marketing/safety-verdict wording including safe/secure/malware/recommended, non-https homepage, unknown category, or an entry with no identifiers. Preserve all existing builder invariants.
- Keep schema 2 and do not rebuild `catalog.sqlite` repeatedly while iterating. If adding harness rows requires new entries/identifiers, rebuild once at the end and update the catalog version date.
- Do not implement CB02/CB03/CB04 runtime behavior in this row.

Verification: focused harness/builder lint tests plus the ordinary external fmt/check/workspace-test/release sequence. The final notes/commit must state row count, exact lint rules enforced, any existing entries that had to be corrected, and any categories/icon mappings added.

### CB02

Implement CAT-05 through CAT-13 from `.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md`; read the whole requirements file and CB05's harness first.

Required scope:

- Process lookup order must be user override, exact exe_path, macOS bundle_id, exe_name, process alias, then one version-stripped fallback. Preserve the exact existing confidence wording; bundle-id and version-stripped matches remain name-only confidence and never become verified identity.
- Move/reuse macOS bundle identity derivation in a shared non-UI module without breaking the load-bearing snm-app lib/UI split. Outermost `.app` resolution must handle nested helper app bundles such as Chrome/Electron helpers.
- Implement the exact CAT-08 suffix grammar `[-_]?v?\d+(\.\d+)*`, minimum resulting length 3, one fallback lookup only.
- Implement CAT-09 platform casing/name behavior without regressing existing entries.
- Implement Flatpak/Snap package-name alias candidates using existing alias storage only, bounded to at most two aliases per entry, with no new identifier type.
- Keep process catalog lookup cached and out of UI paint paths; preserve LRU bounds.
- Extend the CB05 coverage tests for helper-process, version-suffix, bundle-id-confidence, packaging-alias, ordering, and regression cases.

Verification: focused catalog lookup tests plus ordinary external verification. Notes/commit must distinguish Linux-host test evidence from unverified real macOS/Windows behavior and list any identifier collisions or spec interpretations.

### CB04

Implement CAT-26 through CAT-30 and CAT-44 from `.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md`; read the whole requirements file and the CB02/CB05 implementation first.

Required scope:

- Add `spacenetmon --catalog-report` with the exact tab-separated columns, sorted by connection count descending, generated only from local database/catalog/metadata inputs. Paths are excluded by default; `--include-paths` adds them with the home directory replaced by `~`.
- Add the Settings Data & storage line `N of M apps seen have no catalog information` and an `Export list…` action writing the same TSV to a user-selected location. It must never upload or send the report anywhere.
- Use the same no-match semantics as production catalog lookup. If metadata is not implemented yet, leave metadata columns empty honestly; do not pull CB03 forward unless needed for a coherent interface.
- Keep report generation bounded and local; no telemetry or network access.
- Add TSV shape, sorting, path-exclusion, home-redaction, empty-database, and UI/export logic tests where practical.

Verification: focused report tests plus ordinary external verification. Notes/commit must state exact columns, sample redacted output shape, and platform caveats.

### CB03

Implement CAT-14 through CAT-25 and CAT-43 from `.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md`; read the whole requirements file plus CB02/CB04 first.

Required scope:

- Add non-UI `crates/snm-app/src/app_metadata.rs` with `read_app_metadata(exe_path) -> Option<AppMetadata>` and the exact fields/origins specified.
- Use metadata only when there is no catalog match and no user override. It must never affect scorecard, firewall trust wording, rule suggestions, auto-allow, or defaults; add regression proof that scorecard output treats metadata as no catalog match.
- macOS XML plist support is required. Investigate real binary-plist prevalence and whether the `plist` crate is license/dependency acceptable before adding it; skipping binary plists is acceptable only with explicit evidence/reporting. Do not add a new crate without owner approval if the requirements make it mandatory.
- Windows version-resource support must first verify the needed feature for the pinned `windows-sys =0.61.2`; adding a feature to that existing crate is acceptable, adding a new crate is not without owner approval.
- Linux desktop metadata must reuse the desktop-entry index rather than spawning processes.
- Implement strict untrusted-text sanitization, category mapping, path/symlink confinement, file-size caps, bounded deduplicated worker queue (256), `(path,mtime,size)` LRU cache (2048), asynchronous row updates, exact UI wording, and the firewall prompt fallback line.
- Nothing read may leave the computer and no process may be spawned for metadata reads.

Verification: fake plist/version-resource/desktop-entry tests, hostile string tests, no-decision-input regression, cache/queue-bound tests, ordinary external verification, and performance evidence for metadata reads under 20 ms per app where measurable on Linux. Clearly separate compile-only Windows/macOS evidence from runtime validation.

### CB01a

Implement curated catalog batch CB01a from `.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md`: sync, backup, mail, password managers, and security products. Read all content rules CAT-31 through CAT-39 before editing.

Required scope:

- Cover the listed CB01a programs as thoroughly as possible, at most about 80 entries. Use one entry per app with platform `any` and per-platform identifiers in `core-identifiers.tsv`.
- Every identifier must be verified from an official source or installed-copy evidence such as vendor documentation, Homebrew casks, winget manifests, Debian/package file lists, or official installers. Development-time verification may consult those sources; the product itself must remain offline. Record skipped platforms/apps and exact collision resolutions in Notes/commit.
- Write project-authored factual text only; do not copy vendor/Wikipedia prose. Observe summary/description limits, forbidden wording, official https homepage, publisher, category vocabulary, CC0/SRC-PROJECT attribution, and no personal-firewall/connection-monitor competitors.
- Add the corresponding coverage-names rows. Use existing icon ids only when they already exist; do not add icons. Rebuild `catalog.sqlite` exactly once at the end with schema 2 and updated catalog version date.

Verification: catalog-builder lint, coverage harness, collision checks, ordinary external verification, catalog size delta under 1 MB across the whole program, and a batch report listing verified identifiers, skipped items, collisions, and official evidence types used.

#### Implementation batch report (2026-12-18)

Verified identifiers (`platform:type=value`; `exe` is `exe_name`, `bundle` is `bundle_id`, `service` is `win_service`, and `launchd` is `launchd_label`):

- `rclone`: `windows:exe=rclone.exe`; `any:exe=rclone`.
- `restic`: `windows:exe=restic.exe`; `any:exe=restic`.
- `borgbackup`: `windows:exe=borg.exe`; `any:exe=borg`.
- `duplicati`: `windows:exe=Duplicati.GUI.TrayIcon.exe`; `windows:exe=Duplicati.Server.exe`; `linux:exe=duplicati`; `linux:exe=duplicati-server`; `macos:bundle=com.duplicati.app`.
- `duplicacy`: `linux:exe=duplicacy`; `linux:exe=duplicacy_web_linux_x64_1.8.3`; `linux:exe=duplicacy_web_linux_arm64_1.8.3`; `linux:exe=duplicacy_web_linux_arm_1.8.3`; `windows:exe=duplicacy_web_win_x64_1.8.3.exe`; `windows:exe=duplicacy_web_win32_1.8.3.exe`; `windows:exe=DuplicacyGUI64.exe`; `macos:exe=duplicacy_web_osx_x64`; `macos:exe=duplicacy_web_osx_arm64`; `macos:bundle=com.duplicacy.web`.
- `kopia`: `windows:exe=KopiaUI.exe`; `windows:exe=kopia.exe`; `any:exe=kopia`; `macos:bundle=io.kopia.ui`.
- `resilio-sync`: `windows:exe=Resilio Sync.exe`; `linux:exe=rslsync`; `macos:bundle=com.resilio.Sync`.
- `megasync`: `windows:exe=MEGAsync.exe`; `linux:exe=megasync`; `macos:bundle=mega.mac`.
- `pcloud-drive`: `windows:exe=pCloud.exe`; `linux:exe=pcloud`; `macos:exe=pCloud Drive`; `macos:bundle=com.pcloud.pcloud.macos`.
- `backblaze`: `windows:exe=bztransmit.exe`; `windows:exe=bztransmit64.exe`; `windows:exe=bzserv.exe`; `windows:exe=bzbui.exe`; `macos:exe=bztransmit`; `macos:exe=bzserv`; `macos:exe=bzbmenu`.
- `icloud`: `windows:exe=iCloud.exe`; `macos:exe=bird`.
- `cryptomator`: `windows:exe=Cryptomator.exe`; `linux:exe=cryptomator`; `macos:bundle=org.cryptomator`.
- `veeam-agent`: `windows:exe=Veeam.EndPoint.Service.exe`; `windows:exe=Veeam.EndPoint.Manager.exe`; `windows:exe=VeeamAgent.exe`; `linux:exe=veeamservice`.
- `synology-drive`: `windows:exe=cloud-drive-ui.exe`; `linux:exe=cloud-drive-ui`; `linux:exe=synology-drive`; `macos:exe=cloud-drive-eventd`; `macos:bundle=com.synology.CloudStation`.
- `time-machine`: `macos:exe=backupd`; `macos:launchd=com.apple.backupd`.
- `em-client`: `windows:exe=emclient.exe`; `windows:exe=MailClient.exe`; `macos:bundle=com.emclient.mail.client`.
- `mailspring`: `windows:exe=mailspring.exe`; `linux:exe=mailspring`; `macos:bundle=com.mailspring.mailspring`.
- `evolution`: `linux:exe=evolution`.
- `postbox`: `windows:exe=postbox.exe`; `macos:bundle=com.postbox-inc.postbox`.
- `airmail`: `macos:bundle=it.bloop.airmail2`.
- `spark-mail`: `windows:exe=Spark Desktop.exe`; `macos:bundle=com.readdle.SparkDesktop`.
- `betterbird`: `windows:exe=betterbird.exe`; `any:exe=betterbird`; `macos:bundle=org.mozilla.betterbird`.
- `kmail`: `linux:exe=kmail`.
- `geary`: `linux:exe=geary`.
- `proton-mail`: `windows:exe=Proton Mail.exe`; `linux:exe=proton-mail`; `macos:bundle=ch.protonmail.desktop`.
- `proton-mail-bridge`: `windows:exe=proton-bridge.exe`; `linux:exe=protonmail-bridge`; `linux:exe=bridge-gui`; `macos:bundle=com.protonmail.bridge`.
- `1password`: `windows:exe=1Password.exe`; `linux:exe=1password`; `macos:bundle=com.1password.1password`.
- `bitwarden`: `windows:exe=Bitwarden.exe`; `linux:exe=bitwarden`; `macos:bundle=com.bitwarden.desktop`.
- `keepass`: `windows:exe=KeePass.exe`.
- `keepassxc`: `windows:exe=KeePassXC.exe`; `any:exe=keepassxc`; `macos:bundle=org.keepassxc.keepassxc`.
- `lastpass`: `macos:bundle=com.lastpass.lastpassmacdesktop`.
- `dashlane`: `macos:bundle=com.dashlane.dashlanephonefinal`.
- `proton-pass`: `windows:exe=Proton Pass.exe`; `linux:exe=proton-pass`; `macos:bundle=me.proton.pass.electron`.
- `malwarebytes`: `windows:exe=Malwarebytes.exe`; `windows:exe=mbamservice.exe`; `windows:service=MBAMService`; `macos:launchd=com.malwarebytes.mbam.frontend.agent`; `macos:launchd=com.malwarebytes.mbam.rtprotection.daemon`.
- `clamav`: `windows:exe=clamd.exe`; `windows:exe=clamscan.exe`; `windows:exe=freshclam.exe`; `any:exe=clamd`; `any:exe=clamscan`; `any:exe=freshclam`.
- `avast`: `windows:exe=AvastUI.exe`; `windows:exe=AvastSvc.exe`; `macos:launchd=com.avast.hub`.
- `avg-antivirus`: `windows:exe=AVGUI.exe`; `windows:exe=AVGSvc.exe`; `macos:launchd=com.avg.hub`.
- `kaspersky`: `windows:exe=avp.exe`; `windows:exe=avpsus.exe`.
- `norton-360`: `windows:exe=N360.exe`; `windows:exe=NortonSecurity.exe`.
- `bitdefender`: `windows:exe=bdagent.exe`; `windows:exe=bdservicehost.exe`; `windows:exe=vsserv.exe`; `macos:exe=BDLDaemon`.
- `eset`: `windows:exe=egui.exe`; `windows:exe=ekrn.exe`; `windows:service=ekrn`; `macos:bundle=com.eset.protection`.
- `sophos-endpoint`: `windows:exe=SEDService.exe`; `windows:exe=SSPService.exe`.
- `crowdstrike-falcon`: `windows:exe=CSFalconService.exe`; `windows:service=csagent`; `linux:exe=falcon-sensor`; `macos:bundle=com.crowdstrike.falcon.Agent`.
- `sentinelone`: `windows:exe=SentinelAgent.exe`; `windows:service=SentinelAgent`.

Skipped or omitted platforms/apps:

- No CB01a application was wholly skipped: all 44 required applications have at least one catalogued identifier.
- KeePass Linux/macOS: omitted because Mono-hosted execution does not provide a distinct stable KeePass executable identity equivalent to Windows `KeePass.exe`.
- Dashlane Windows/Linux: omitted because current desktop access is browser-extension based and no standalone desktop process was verified; the macOS companion application is catalogued.
- LastPass Windows/Linux: omitted because the legacy `LastPass.exe` evidence concerned a retired installer/application and the current MSIX evidence did not establish the observable runtime process identity strongly enough for this batch; no Linux desktop process was verified.
- Enterprise/security platform gaps left unverified rather than guessed: Kaspersky macOS/Linux, Norton macOS, Sophos macOS/Linux, SentinelOne macOS/Linux, ESET Linux, Bitdefender Linux, and Malwarebytes Linux where those product lines are applicable. Windows or macOS rows present in the TSV are the verified subset.
- Platform absences for single-platform or vendor-unsupported products are not treated as verification failures (for example Time Machine is macOS-only, Evolution/KMail/Geary are Linux desktop applications in this catalog, and Backblaze/iCloud have no desktop Linux client in scope).
- Duplicacy Web Edition Windows/Linux upstream executable filenames currently embed version `1.8.3`; those rows are exact current-installer identifiers rather than version-independent names.

Collision report:

- Final collision count is zero. All 134 normalized new `(id_type,value)` keys were absent from the pre-existing core TSV data and from the pre-rebuild bundled catalog. No existing entry or identifier was deleted or reassigned. Existing cloud/application entries with the same display brand in non-core sources (for example v2fly cloud-application rows) are not identifier collisions and were left unchanged.

Evidence types used:

- Vendor support/documentation/release notes and official project repositories; official downloads or installer contents, including hash-checked installer inspection where available; Homebrew casks/formulae; winget manifests; Debian/Arch/package file lists; Apple macOS manual/installed-system evidence and Apple application metadata; Microsoft Store/package metadata. For closed-source Windows components whose vendors do not publish process names, corroborating public installed-copy/version-resource observations were used as the available installed-copy evidence.

Implementation-local validation:

- Source-level builder-lint replication: 223 entries, 551 core identifiers, 149 coverage rows, zero errors. New-batch counts: 44 entries, 134 identifiers (101 exe, 24 bundle, 5 launchd, 4 Windows service), and 89 coverage rows.
- New identifier exact matches in the pre-existing catalog: zero. Coverage ownership scan and SQLite lookup simulation: zero errors across all 149 rows.
- The prebuilt catalog-builder completed once with schema 2 and catalog version 2026-12-18. The resulting catalog has 13,936 entries and 62,362 identifiers; embedded SHA-256 matches independent recomputation. `catalog.sqlite` is 13,496,320 bytes, a 36,864-byte delta from 13,459,456 bytes. `cargo fmt --check` passes.

Final external verification (2026-12-18):

- `.devin/verification/CB01a.log` ended PASS at 2026-12-18T18:23:04+01:00. `cargo fmt --check` passed; `cargo check --workspace` passed in 2.69s; `cargo test --workspace --no-fail-fast` passed with an aggregate 743 passed / 0 failed / 6 ignored across 23 test targets, including the production coverage-resolution harness and catalog-builder lint/schema/icon/collision unit coverage; and `cargo build --release` passed in 5m29s. The Windows `snm-fw` cross-check was correctly skipped because no firewall/core/daemon source changed. Cgroup memory peak was exactly 4096 MiB.
- Finalize read-only SQLite inspection independently confirmed 13,936 entries, 62,362 identifiers, schema 2, catalog version 2026-12-18, 13,496,320 bytes, and content checksum `0fd5629f09f1ce3d599bcdbc051f86d1240b0aab4d2a813284e05d1d0e7266db` matching the embedded SHA-256. Source inspection confirmed 44 well-formed new entry rows and no missing referenced bundled icons. `git diff --check` passes. Evidence remains Linux-host compile/test/static inspection only; no GUI smoke or Windows/macOS runtime validation is claimed.

Repository whitespace handling: `.gitattributes` declares `catalog-sources/*.tsv` end-of-line whitespace significant because an empty final TSV field is encoded by a terminal tab. With that declaration, `git diff --check` passes while still checking the remaining whitespace rules.

### CB01b

Implement curated catalog batch CB01b from `.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md`: network tools, VPNs, development tools, and virtualization. Obey the same CAT-31 through CAT-39 content, verification, collision, coverage-row, icon, single-rebuild, schema-2, and reporting requirements written in the CB01a detail section.

Cover the listed CB01b programs as thoroughly as possible at most about 80 entries. Verify identifiers from official/installed evidence; never guess. Add coverage rows and rebuild `catalog.sqlite` once at the end. Run catalog-builder lint, coverage tests, and ordinary external verification. Notes/commit must list verified entries, skipped platforms/apps, collisions, evidence types, and catalog size delta.

#### Implementation batch report (2026-12-18)

Verified identifiers (`platform:type=value`; `exe` is `exe_name`, `bundle` is `bundle_id`, `service` is `win_service`, `launchd` is `launchd_label`, and `systemd` is `systemd_unit`):

- `filezilla`: `windows:exe=filezilla.exe`; `linux:exe=filezilla`; `macos:bundle=org.filezilla-project.filezilla`.
- `winscp`: `windows:exe=WinSCP.exe`.
- `putty`: `windows:exe=putty.exe`; `windows:exe=plink.exe`; `windows:exe=pscp.exe`; `windows:exe=psftp.exe`; `windows:exe=pageant.exe`; `any:exe=putty`; `any:exe=plink`; `any:exe=pscp`; `any:exe=psftp`; `any:exe=pageant`; `windows:exe=puttygen.exe`; `any:exe=puttygen`.
- `cyberduck`: `windows:exe=Cyberduck.exe`; `macos:bundle=ch.sudo.cyberduck`.
- `transmit`: `macos:bundle=com.panic.Transmit`.
- `termius`: `windows:exe=Termius.exe`; `linux:exe=termius-app`; `macos:bundle=com.termius-dmg.mac`.
- `rsync`: `any:exe=rsync`; `any:exe=rsync-ssl`.
- `nmap`: `windows:exe=nmap.exe`; `windows:exe=ncat.exe`; `windows:exe=nping.exe`; `any:exe=nmap`; `any:exe=ncat`; `any:exe=nping`.
- `wireshark`: `windows:exe=Wireshark.exe`; `windows:exe=tshark.exe`; `windows:exe=dumpcap.exe`; `any:exe=wireshark`; `any:exe=tshark`; `any:exe=dumpcap`; `macos:bundle=org.wireshark.Wireshark`.
- `tcpdump`: `any:exe=tcpdump`.
- `mtr`: `any:exe=mtr`; `any:exe=mtr-packet`.
- `iperf3`: `windows:exe=iperf3.exe`; `any:exe=iperf3`.
- `aria2`: `windows:exe=aria2c.exe`; `any:exe=aria2c`.
- `yt-dlp`: `windows:exe=yt-dlp.exe`; `any:exe=yt-dlp`.
- `postman`: `windows:exe=Postman.exe`; `linux:exe=Postman`; `macos:bundle=com.postmanlabs.mac`.
- `insomnia`: `windows:exe=Insomnia.exe`; `linux:exe=insomnia`; `macos:bundle=com.insomnia.app`.
- `bruno`: `windows:exe=Bruno.exe`; `linux:exe=bruno`; `macos:bundle=com.usebruno.app`.
- `tor`: `windows:exe=tor.exe`; `any:exe=tor`.
- `tailscale`: `windows:exe=tailscale.exe`; `windows:exe=tailscale-ipn.exe`; `windows:exe=tailscaled.exe`; `any:exe=tailscale`; `macos:bundle=io.tailscale.ipn.macsys`.
- `zerotier`: `windows:exe=zerotier-one_x64.exe`; `any:exe=zerotier-one`; `any:exe=zerotier-cli`; `macos:bundle=com.zerotier.ZeroTier-One`; `macos:launchd=com.zerotier.one`.
- `cloudflare-warp`: `windows:exe=Cloudflare WARP.exe`; `windows:exe=warp-svc.exe`; `any:exe=warp-cli`; `linux:exe=warp-svc`; `linux:exe=warp-taskbar`; `macos:bundle=com.cloudflare.1dot1dot1dot1.macos`; `macos:launchd=com.cloudflare.1dot1dot1dot1.macos.warp.daemon`.
- `nordvpn`: `windows:exe=NordVPN.exe`; `windows:exe=nordvpn-service.exe`; `linux:exe=nordvpn`; `linux:exe=nordvpnd`; `macos:bundle=com.nordvpn.macos`; `macos:launchd=com.nordvpn.macos.helper`.
- `expressvpn`: `windows:exe=expressvpnctl.exe`; `linux:exe=expressvpnctl`; `macos:bundle=com.express.vpn`; `macos:launchd=com.express.vpn.daemon`.
- `protonvpn`: `windows:exe=ProtonVPN.exe`; `windows:exe=ProtonVPNService.exe`; `windows:exe=ProtonVPN.WireGuardService.exe`; `linux:exe=protonvpn`; `macos:bundle=ch.protonvpn.mac`.
- `mullvad-vpn`: `windows:exe=Mullvad VPN.exe`; `windows:exe=mullvad-daemon.exe`; `linux:exe=mullvad`; `linux:exe=mullvad-daemon`; `macos:bundle=net.mullvad.vpn`; `macos:launchd=net.mullvad.daemon`.
- `surfshark`: `windows:exe=Surfshark.exe`; `windows:exe=Surfshark.Service.exe`; `macos:bundle=com.surfshark.vpnclient.macos`; `macos:bundle=com.surfshark.vpnclient.macos.direct`.
- `private-internet-access`: `windows:exe=pia-client.exe`; `windows:exe=pia-service.exe`; `windows:exe=pia-wgservice.exe`; `linux:exe=pia-client`; `linux:exe=pia-daemon`; `linux:exe=piactl`; `macos:bundle=com.privateinternetaccess.vpn`; `macos:launchd=com.privateinternetaccess.vpn.daemon`.
- `windscribe`: `windows:exe=Windscribe.exe`; `windows:exe=WindscribeService.exe`; `windows:exe=windscribe-cli.exe`; `any:exe=windscribe`; `any:exe=windscribe-cli`; `macos:bundle=com.windscribe.gui.macos`.
- `intellij-idea`: `windows:exe=idea64.exe`; `macos:bundle=com.jetbrains.intellij`; `linux:exe=idea`.
- `webstorm`: `windows:exe=webstorm64.exe`; `macos:bundle=com.jetbrains.WebStorm`; `linux:exe=webstorm`.
- `pycharm`: `windows:exe=pycharm64.exe`; `macos:bundle=com.jetbrains.pycharm`; `linux:exe=pycharm`.
- `goland`: `windows:exe=goland64.exe`; `macos:bundle=com.jetbrains.goland`; `linux:exe=goland`.
- `phpstorm`: `windows:exe=phpstorm64.exe`; `macos:bundle=com.jetbrains.PhpStorm`; `linux:exe=phpstorm`.
- `rider`: `windows:exe=rider64.exe`; `macos:bundle=com.jetbrains.rider`; `linux:exe=rider`.
- `clion`: `windows:exe=clion64.exe`; `macos:bundle=com.jetbrains.CLion`; `linux:exe=clion`.
- `android-studio`: `windows:exe=studio64.exe`; `macos:bundle=com.google.android.studio`; `linux:exe=studio`.
- `xcode`: `macos:exe=Xcode`; `macos:bundle=com.apple.dt.Xcode`.
- `github-desktop`: `windows:exe=GitHubDesktop.exe`; `macos:bundle=com.github.GitHubClient`.
- `github-cli`: `windows:exe=gh.exe`; `any:exe=gh`.
- `gitkraken`: `windows:exe=gitkraken.exe`; `linux:exe=gitkraken`; `macos:bundle=com.axosoft.gitkraken`.
- `sourcetree`: `windows:exe=SourceTree.exe`; `macos:bundle=com.torusknot.SourceTreeNotMAS`.
- `cargo`: `windows:exe=cargo.exe`; `any:exe=cargo`.
- `rustup`: `windows:exe=rustup.exe`; `any:exe=rustup`.
- `go`: `windows:exe=go.exe`; `any:exe=go`.
- `deno`: `windows:exe=deno.exe`; `any:exe=deno`.
- `bun`: `windows:exe=bun.exe`; `any:exe=bun`.
- `npm`: `linux:exe=npm`.
- `pnpm`: `windows:exe=pnpm.exe`; `any:exe=pnpm`.
- `yarn`: `any:exe=yarn`.
- `pip`: `linux:exe=pip`; `linux:exe=pip3`.
- `gradle`: `any:exe=gradle`.
- `maven`: `any:exe=mvn`.
- `kubectl`: `windows:exe=kubectl.exe`; `any:exe=kubectl`.
- `helm`: `windows:exe=helm.exe`; `any:exe=helm`.
- `terraform`: `windows:exe=terraform.exe`; `any:exe=terraform`.
- `ansible`: `any:exe=ansible`; `any:exe=ansible-playbook`; `any:exe=ansible-galaxy`.
- `vagrant`: `windows:exe=vagrant.exe`; `any:exe=vagrant`.
- `podman`: `windows:exe=podman.exe`; `any:exe=podman`.
- `cursor`: `windows:exe=Cursor.exe`; `macos:bundle=com.todesktop.230313mzl4w4u92`.
- `zed`: `windows:exe=zed.exe`; `linux:exe=zed`; `macos:bundle=dev.zed.Zed`.
- `sublime-text`: `windows:exe=sublime_text.exe`; `linux:exe=sublime_text`; `macos:bundle=com.sublimetext.4`.
- `notepadplusplus`: `windows:exe=notepad++.exe`.
- `neovim`: `windows:exe=nvim.exe`; `any:exe=nvim`.
- `vim`: `windows:exe=vim.exe`; `windows:exe=gvim.exe`; `any:exe=vim`; `linux:exe=vim.basic`.
- `emacs`: `windows:exe=runemacs.exe`; `any:exe=emacs`; `macos:bundle=org.gnu.Emacs`.
- `coteditor`: `macos:bundle=com.coteditor.CotEditor`.
- `bbedit`: `macos:bundle=com.barebones.bbedit`.
- `virtualbox`: `windows:exe=VirtualBoxVM.exe`; `windows:exe=VBoxSVC.exe`; `windows:exe=VBoxHeadless.exe`; `any:exe=VirtualBoxVM`; `any:exe=VBoxSVC`; `any:exe=VBoxHeadless`; `macos:bundle=org.virtualbox.app.VirtualBox`.
- `vmware-workstation`: `windows:exe=vmware.exe`; `windows:exe=vmware-vmx.exe`; `linux:exe=vmware`; `linux:exe=vmware-vmx`; `macos:bundle=com.vmware.vmware-vmx`.
- `parallels-desktop`: `macos:bundle=com.parallels.desktop.console`.
- `utm`: `macos:bundle=com.utmapp.UTM`.
- `qemu`: `windows:exe=qemu-system-x86_64.exe`; `windows:exe=qemu-system-aarch64.exe`; `windows:exe=qemu-img.exe`; `any:exe=qemu-system-x86_64`; `any:exe=qemu-system-aarch64`; `any:exe=qemu-img`.
- `libvirt`: `linux:exe=libvirtd`; `linux:exe=virsh`; `linux:exe=virtqemud`; `linux:systemd=libvirtd.service`; `linux:systemd=virtqemud.service`.
- `multipass`: `windows:exe=multipass.exe`; `windows:exe=multipassd.exe`; `windows:exe=multipass.gui.exe`; `any:exe=multipass`; `any:exe=multipassd`; `macos:launchd=com.canonical.multipassd`; `macos:bundle=com.canonical.multipassGui`.

Coverage rows added: 167 representative rows across Windows, Linux, macOS, and cross-platform executable or bundle-id lookups. Each row resolves to the owning entry and expected display name in the post-build SQLite simulation.

Icon mappings: 53 of the 74 entries use already-present bundled brand icon ids. The remaining 21 entries intentionally have an empty icon field because the required brand id is not present in the pinned offline pack and CB01 forbids adding icons: aria2, BBEdit, Cargo, CotEditor, Cyberduck, GNU Emacs, iperf3, libvirt, Multipass, Neovim, Nmap, Parallels Desktop, PuTTY, rsync, rustup, tcpdump, Transmit, UTM, Windscribe, WinSCP, and yt-dlp. Terminal empty fields retain the significant trailing tab required by the TSV shape.

Skipped or omitted platforms/apps:

- No required CB01b application was wholly skipped: all 74 listed programs have an entry and at least one catalogued identifier.
- Vendor/platform absences are intentional rather than verification failures: WinSCP and Notepad++ are Windows desktop applications; Transmit, CotEditor, BBEdit, Xcode, Parallels Desktop and UTM are macOS applications in this catalog; Cyberduck, GitHub Desktop and Sourcetree have no official Linux desktop client in scope; Ansible has no native Windows control-node installation; and tcpdump/mtr have no native Windows desktop version in scope.
- Cursor Linux was omitted because the exact current installed executable/process identity inside the official Linux packages was not verified. Windows and macOS identifiers are catalogued. The macOS bundle id `com.todesktop.230313mzl4w4u92` is the stable ToDesktop-packaged Cursor identity documented in the official Cursor forum/documentation; the 2026 Grok Build install-location rename does not change that process/bundle evidence.
- Surfshark Linux process identities were omitted because they were not verified strongly enough. Windows executables and both official macOS direct-download/App Store bundle ids are catalogued.
- ExpressVPN Windows GUI/service executable names beyond the vendor-documented `expressvpnctl.exe` command-line controller were omitted rather than inferred from service display names.
- ProtonVPN Linux graphical/helper process names beyond the verified `protonvpn` command-line client were omitted.
- VMware Fusion's graphical application bundle id was not verified; only the Broadcom-documented macOS `com.vmware.vmware-vmx` virtual-machine bundle identity is catalogued in addition to Windows/Linux executable names.
- libvirt macOS/Windows client or daemon identities were not verified; the entry is limited to Linux executables and systemd units.
- Emacs versioned Windows executable names were omitted because the archive inspection needed to prove them did not complete; the verified cross-platform `emacs` name and Windows `runemacs.exe` are catalogued.
- QEMU emulator rows cover the verified x86-64 and aarch64 system emulator executable names plus `qemu-img`; other architecture-specific executable names were not enumerated or guessed.
- The legacy 32-bit Android Studio `studio.exe` launcher was omitted; current Windows evidence uses the native 64-bit `studio64.exe`, while Linux uses the documented `studio` native launcher.
- npm, pip, yarn, Gradle and Maven launcher rows are exact command-file names where verified, but script/interpreter-hosted execution means their runtime network sockets can still be owned by `node`, `python`, or `java` rather than by the launcher filename. Native Windows `.cmd` launchers were not falsely represented as `.exe` identifiers.
- The separate Tor Browser application is intentionally left to CB01d. This batch's `tor` entry is the Tor client/relay software.
- The pre-existing Linux-only `tailscaled` daemon entry remains unchanged. The new `tailscale` entry covers the cross-platform CLI/application identities and Windows daemon/GUI executables without reassigning the existing Linux daemon entry.
- JetBrains Toolbox itself, Xcode helper processes, and vendor crash/update helpers outside the named program list were not added.

Collision report:

- Final normalized `(id_type,value)` collision count is zero. The builder's duplicate-owner lint passed across all 782 core identifiers, and independent pre-build checks found no collision with either the pre-existing TSV data or the pre-rebuild bundled catalog.
- One internal draft entry-name duplication was corrected before writing the final data by using `mullvad-vpn` rather than `mullvad`; no existing entry was deleted or reassigned.
- Non-core v2fly cloud-application entries with the same display brand or entry key for `cursor`, `nordvpn`, and `tailscale` remain distinct domain-sourced entries. They are not executable/bundle identifier collisions, and catalog lookup ordering prefers the project process entry for process identifiers.
- `tailscaled` on Linux and `tailscaled.exe` on Windows are distinct normalized identifier values. No existing Tailscale daemon identifier was overwritten.

Evidence types used:

- Vendor support/documentation/release notes and official project repositories, including JetBrains' native-launcher documentation, ZeroTier Windows service documentation, Cloudflare WARP platform documentation, ExpressVPN command-line documentation, Surfshark Windows support documentation, Windscribe's public build configuration, Canonical Multipass documentation, Oracle VirtualBox documentation/source metadata, Broadcom VMware documentation, Apple's Xcode documentation/installed-report evidence, and the official Cursor forum/documentation.
- Homebrew cask metadata (`quit`, `uninstall`, `zap`, pkg and launchctl fields) for macOS bundle ids, launchd labels, app bundle names and installed helper paths; Homebrew formula/package metadata for Unix command executable names.
- Scoop manifests and official or vendor-linked Windows installer/archive inspection for executable names, including the PuTTY suite, Wireshark/Nmap utilities, JetBrains 64-bit native launchers, Android Studio `studio64.exe`, development tools, QEMU Windows executables and Multipass Windows executables.
- Snap Store/package metadata for Termius, distribution package file lists for Linux commands such as `vim.basic` and libvirt daemons, official download/package contents where installer evidence was available, and corroborating installed-copy/version-resource observations only where closed-source vendors do not publish process names directly.
- macOS bundle ids are name-only (`probable`) matches in production lookup by design; no signature or verified-identity claim is made.

Implementation-local validation:

- Source-level replication of the builder lint passed with zero errors for 297 core entries, 782 core identifiers and 316 coverage rows. New-batch source counts are 74 entries, 231 identifiers (180 `exe_name`, 42 `bundle_id`, 7 `launchd_label`, 2 `systemd_unit`) and 167 coverage rows.
- The prebuilt `target/debug/catalog-builder` was run exactly once after the TSV edits through `.devin/run-capped.sh`. It completed successfully with schema 2, `SRC-PROJECT core entries: 297`, `SRC-PROJECT icon-mapped core entries: 172`, and `build report: 14010 entries, 62593 identifiers`; the two remaining non-port entries without descriptions are pre-existing Microsoft Learn rows (`installservice` and `smsrouter`), not CB01b rows.
- `catalog.sqlite` grew from 13,496,320 to 13,582,336 bytes, a delta of +86,016 bytes. Entry count increased from 13,936 to 14,010 (+74) and identifier count from 62,362 to 62,593 (+231). Schema remains 2 and catalog version is 2026-12-18.
- Independent SQLite inspection recomputed the content checksum as `8fa1bf2a7552a7da3ceac18d292b7c9c9cde686ec1cf018714246e5087ec25d7`, exactly matching the embedded `sha256` value. A Python production-lookup simulation resolved all 316 coverage rows with zero errors, including all 167 new rows. The same single builder run necessarily regenerated `catalog-ccbysa.sqlite`.
- `cargo fmt --check` and `git diff --check` pass. No Rust source was changed. Heavyweight workspace check/test/build execution is intentionally deferred to external verification; this implementation evidence is Linux-host static/builder/SQLite validation only, with no GUI smoke or Windows/macOS runtime validation claimed.

Final external verification (2026-12-18):

- `.devin/verification/CB01b.log` ended PASS at 2026-12-18T19:31:18+01:00. `cargo fmt --check` passed; `cargo check --workspace` passed in 0.68s; `cargo test --workspace --no-fail-fast` passed with an aggregate 743 passed / 0 failed / 6 ignored across 23 test targets, including the production coverage-resolution harness and catalog-builder lint/schema/icon/collision unit coverage; and `cargo build --release` passed in 0.38s. The change-dependent Windows `snm-fw` cross-check was correctly skipped because no firewall/core/daemon source changed. Cgroup memory peak was 2006 MiB.
- Finalize read-only SQLite inspection independently confirmed 14,010 entries, 62,593 identifiers, schema 2, catalog version 2026-12-18, 13,582,336 bytes, and content checksum `8fa1bf2a7552a7da3ceac18d292b7c9c9cde686ec1cf018714246e5087ec25d7` matching the embedded SHA-256. Source inspection confirmed 74 unique well-formed new entries, 231 new identifiers (180 executable, 42 bundle-id, 7 launchd-label, 2 systemd-unit), 53 existing-icon mappings plus 21 deliberate empty icon fields, no entry lacking an identifier, no normalized core-identifier collision, no CAT-31/32 text-shape violation, and LF-only well-formed TSV rows. `catalog-ccbysa.sqlite` also remains schema 2/version 2026-12-18 at 65,536 bytes with its embedded checksum matching independent recomputation. Evidence remains Linux-host compile/test/static inspection only; no GUI smoke or Windows/macOS runtime validation is claimed.

### CB01c

Implement curated catalog batch CB01c from `.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md`: productivity, chat, media, and games. Obey the same CAT-31 through CAT-39 content, verification, collision, coverage-row, icon, single-rebuild, schema-2, and reporting requirements written in the CB01a detail section.

Cover the listed CB01c programs as thoroughly as possible at most about 80 entries. Verify identifiers from official/installed evidence; never guess. Add coverage rows and rebuild `catalog.sqlite` once at the end. Run catalog-builder lint, coverage tests, and ordinary external verification. Notes/commit must list verified entries, skipped platforms/apps, collisions, evidence types, and catalog size delta.

#### Implementation batch report (2026-12-18)

Verified identifiers (`platform:type=value`; `exe` is `exe_name`, `bundle` is `bundle_id`, `launchd` is `launchd_label`, and `systemd` is `systemd_unit`):

- `notion`: `windows:exe=Notion.exe`; `macos:bundle=notion.id`.
- `obsidian`: `windows:exe=Obsidian.exe`; `linux:exe=obsidian`; `macos:bundle=md.obsidian`.
- `evernote`: `windows:exe=Evernote.exe`; `macos:bundle=com.evernote.Evernote`.
- `joplin`: `windows:exe=Joplin.exe`; `macos:bundle=net.cozic.joplin-desktop`.
- `logseq`: `windows:exe=Logseq.exe`; `macos:bundle=com.logseq.logseq`.
- `zotero`: `windows:exe=zotero.exe`; `linux:exe=zotero`; `macos:bundle=org.zotero.zotero`.
- `libreoffice`: `windows:exe=soffice.exe`; `windows:exe=swriter.exe`; `windows:exe=scalc.exe`; `windows:exe=simpress.exe`; `windows:exe=sdraw.exe`; `windows:exe=smath.exe`; `windows:exe=sbase.exe`; `linux:exe=soffice`; `any:exe=soffice.bin`; `macos:bundle=org.libreoffice.script`.
- `onlyoffice`: `windows:exe=DesktopEditors.exe`; `macos:bundle=asc.onlyoffice.ONLYOFFICE`.
- `wps-office`: `windows:exe=wpsoffice.exe`; `windows:exe=wps.exe`; `windows:exe=et.exe`; `windows:exe=wpp.exe`; `windows:exe=wpspdf.exe`; `linux:exe=wps`; `linux:exe=et`; `linux:exe=wpp`; `linux:exe=wpspdf`; `macos:bundle=com.kingsoft.wpsoffice.mac.global`.
- `apple-pages`: `macos:bundle=com.apple.Pages`; `macos:bundle=com.apple.iWork.Pages`.
- `apple-numbers`: `macos:bundle=com.apple.Numbers`; `macos:bundle=com.apple.iWork.Numbers`.
- `apple-keynote`: `macos:bundle=com.apple.Keynote`; `macos:bundle=com.apple.iWork.Keynote`.
- `adobe-acrobat`: `windows:exe=Acrobat.exe`; `windows:exe=AcroRd32.exe`; `macos:bundle=com.adobe.Acrobat.Pro`; `macos:bundle=com.adobe.Reader`.
- `adobe-creative-cloud`: `windows:exe=Creative Cloud.exe`; `windows:exe=AdobeDesktopService.exe`; `windows:exe=CCXProcess.exe`; `windows:exe=CoreSync.exe`; `macos:bundle=com.adobe.acc.AdobeCreativeCloud`; `macos:launchd=com.adobe.AdobeDesktopService`; `macos:launchd=com.adobe.ccxprocess`.
- `figma`: `windows:exe=Figma.exe`; `macos:bundle=com.figma.Desktop`.
- `skype`: `windows:exe=Skype.exe`; `linux:exe=skypeforlinux`; `macos:bundle=com.skype.skype`.
- `webex`: `windows:exe=CiscoCollabHost.exe`; `macos:bundle=Cisco-Systems.Spark`.
- `element`: `windows:exe=Element.exe`; `linux:exe=element-desktop`; `macos:bundle=im.riot.app`.
- `viber`: `windows:exe=Viber.exe`; `macos:bundle=com.viber.osx`.
- `line`: `windows:exe=LINE.exe`; `macos:exe=LINE`; `macos:bundle=jp.naver.line.mac`.
- `wechat`: `windows:exe=WeChat.exe`; `windows:exe=Weixin.exe`; `macos:bundle=com.tencent.xinWeChat`.
- `mattermost`: `windows:exe=Mattermost.exe`; `linux:exe=mattermost-desktop`; `macos:bundle=Mattermost.Desktop`.
- `plex`: `windows:exe=Plex.exe`; `macos:exe=Plex`; `macos:bundle=tv.plex.desktop`.
- `plex-media-server`: `windows:exe=Plex Media Server.exe`; `linux:exe=Plex Media Server`; `linux:systemd=plexmediaserver.service`; `macos:bundle=com.plexapp.plexmediaserver`; `macos:launchd=com.plexapp.mediaserver`.
- `jellyfin-server`: `windows:exe=jellyfin.exe`; `any:exe=jellyfin`; `linux:systemd=jellyfin.service`.
- `jellyfin-media-player`: `windows:exe=JellyfinMediaPlayer.exe`; `linux:exe=jellyfinmediaplayer`; `macos:bundle=tv.jellyfin.player`.
- `kodi`: `windows:exe=kodi.exe`; `any:exe=kodi`; `macos:bundle=org.xbmc.kodi`.
- `emby-server`: `windows:exe=EmbyServer.exe`; `linux:exe=EmbyServer`; `linux:exe=emby-server`; `linux:systemd=emby-server.service`.
- `mpv`: `windows:exe=mpv.exe`; `linux:exe=mpv`.
- `handbrake`: `windows:exe=HandBrake.exe`; `windows:exe=HandBrakeCLI.exe`; `linux:exe=ghb`; `linux:exe=HandBrakeCLI`; `macos:bundle=fr.handbrake.HandBrake`.
- `audacity`: `windows:exe=Audacity.exe`; `windows:exe=Audacity4.exe`; `linux:exe=audacity`; `macos:bundle=org.audacityteam.audacity`.
- `gimp`: `windows:exe=gimp-3.2.exe`; `linux:exe=gimp`; `macos:bundle=org.gimp.gimp`.
- `inkscape`: `windows:exe=inkscape.exe`; `linux:exe=inkscape`; `macos:bundle=org.inkscape.Inkscape`.
- `blender`: `windows:exe=blender.exe`; `linux:exe=blender`; `macos:bundle=org.blenderfoundation.blender`.
- `krita`: `windows:exe=krita.exe`; `linux:exe=krita`; `macos:bundle=org.krita`.
- `davinci-resolve`: `windows:exe=Resolve.exe`; `linux:exe=resolve`; `macos:bundle=com.blackmagic-design.DaVinciResolve`.
- `calibre`: `windows:exe=calibre.exe`; `windows:exe=calibre-server.exe`; `linux:exe=calibre`; `any:exe=calibre-server`; `macos:bundle=net.kovidgoyal.calibre`.
- `kindle`: `windows:exe=Kindle.exe`.
- `tidal`: `windows:exe=TIDAL.exe`; `macos:bundle=com.tidal.desktop`.
- `deezer`: `windows:exe=Deezer.exe`; `macos:bundle=com.deezer.deezer-desktop`.
- `amazon-music`: `windows:exe=Amazon Music.exe`; `macos:bundle=com.amazon.music`.
- `gog-galaxy`: `windows:exe=GalaxyClient.exe`; `macos:bundle=com.gog.galaxy`; `macos:launchd=com.gog.galaxy.ClientService`; `macos:launchd=com.gog.galaxy.commservice`; `macos:launchd=com.gog.galaxy.autoLauncher`.
- `ubisoft-connect`: `windows:exe=upc.exe`; `windows:exe=UbisoftConnect.exe`; `windows:exe=UplayService.exe`.
- `minecraft-launcher`: `windows:exe=Minecraft.exe`; `linux:exe=minecraft-launcher`; `macos:bundle=com.mojang.minecraftlauncher`.
- `roblox`: `windows:exe=RobloxPlayerBeta.exe`; `windows:exe=RobloxPlayerLauncher.exe`; `macos:bundle=com.roblox.RobloxPlayer`.
- `heroic`: `windows:exe=Heroic.exe`; `linux:exe=heroic`; `macos:bundle=com.heroicgameslauncher.hgl`.
- `lutris`: `linux:exe=lutris`.
- `playnite`: `windows:exe=Playnite.DesktopApp.exe`.
- `xbox-app`: `windows:exe=Xbox.exe`.
- `rockstar-launcher`: `windows:exe=Launcher.exe`; `windows:exe=RockstarService.exe`.

Coverage rows added: 113 representative rows across Windows, Linux, macOS, and cross-platform executable or bundle-id lookups. Each row resolves to the owning entry and expected display name in the post-build SQLite simulation.

Icon mappings: 33 of the 50 entries use already-present bundled brand icon ids. The remaining 17 entries intentionally have an empty icon field because the required brand id is not present in the pinned offline pack and CB01 forbids adding icons: WPS Office, Pages, Numbers, Keynote, Adobe Acrobat, Adobe Creative Cloud, Skype, Webex, HandBrake, GIMP, Inkscape, calibre, Kindle, Amazon Music, Minecraft Launcher, Playnite, and the Xbox app. Terminal empty fields retain the significant trailing tab required by the TSV shape.

Skipped or omitted platforms/apps:

- No required CB01c application was wholly skipped: every listed program has an entry and at least one catalogued identifier. Plex and Jellyfin were each split into their distinct server and client programs because the servers and players are separate network-visible applications.
- Vendor/platform absences are intentional rather than verification failures: Kindle desktop, the Xbox app, Playnite, Ubisoft Connect and the Rockstar Games Launcher are Windows-only in scope; Lutris is a Linux-only application; Pages, Numbers and Keynote are macOS-only applications; Notion, Evernote, Figma, Viber, LINE, WeChat, TIDAL, Deezer and Amazon Music have no official Linux desktop client in scope; GOG Galaxy has no Linux client.
- mpv macOS was omitted: no Homebrew cask or other verifiable evidence for the macOS bundle/executable identity was found, and the mpv project distributes macOS only through third-party builds.
- Kindle macOS was omitted because the Mac App Store bundle identity could not be verified strongly enough and the retired non-store Kindle for Mac application is no longer distributed.
- Joplin Linux and Logseq Linux were omitted rather than guessed: both ship as self-updating AppImages whose runtime process names depend on the user-chosen AppImage filename, so no stable executable identity exists to catalog.
- Obsidian Linux (`obsidian`) and Heroic Linux (`heroic`) were catalogued because Flathub package manifests prove the real Electron binary names inside the distributed packages; the same binary names apply to the upstream AppImages.
- ONLYOFFICE Linux was omitted: the AppImage/runtime process name is not stable evidence, and no distribution package file list proving a stable installed binary name was verified.
- Webex Windows identifiers are limited to the installer-verified `CiscoCollabHost.exe` host executable; additional helper process names were not verified and were not guessed.
- Rockstar's `Launcher.exe` and WPS Office's `wps`/`et`/`wpp` names are inherently generic process names. They are catalogued because they are the vendor's real executable names; name-only matching confidence wording already discloses that another program can imitate a name. The Linux `et` name is also used by the unrelated Eternal Terminal program, which is not catalogued; WPS Office is far more prevalent on end-user desktops, and the collision risk is inherent to the vendor's naming.
- Adobe Acrobat's `AcroRd32.exe` covers the classic 32-bit Reader install while 64-bit unified Reader and paid Acrobat editions share `Acrobat.exe`, per Adobe community/documentation evidence.
- Skype is catalogued as a legacy application because Microsoft retired the service in May 2025; installations still appear on existing systems.
- Emby Server macOS, Plex Media Server macOS executable names, and Jellyfin Server macOS bundle identity were not catalogued where unverified; the Plex macOS server bundle id and launchd label come from cask evidence and the Jellyfin macOS server process is covered by the cross-platform `jellyfin` executable name.
- Kodi Linux `kodi-standalone` wrapper, LibreOffice macOS per-component executables, GIMP versioned Linux names beyond `gimp`, and game-store helper/updater processes outside the named program scope were not enumerated.

Collision report:

- Final normalized `(id_type,value)` collision count is zero. The builder's duplicate-owner lint passed across all 937 core identifiers, and independent pre-build replication found no collision with either the pre-existing TSV data or within the new rows.
- No existing entry was deleted or reassigned. No pre-existing identifier required resolution because all 155 new normalized keys were absent from the pre-existing core data.
- `Plex.exe` (client) and `Plex Media Server.exe` (server) are distinct normalized values on separate entries; the same separation applies to the Jellyfin server/player entries.

Evidence types used:

- Homebrew cask metadata (`app`, `binary`, `uninstall quit/launchctl/signal`, and `zap` preference-domain fields) for macOS bundle ids, launchd labels and executable evidence, covering Skype, Viber, WeChat, Mattermost, HandBrake, GIMP, Kodi, WPS Office, calibre, GOG Galaxy, Amazon Music, Roblox, Minecraft, Jellyfin, ONLYOFFICE and others.
- Scoop extras/games package manifests (`shortcuts` and `bin` fields) for Windows executable names, covering Notion, Obsidian, Joplin, Logseq, Zotero, LibreOffice, ONLYOFFICE, WPS Office, HandBrake, GIMP, TIDAL, Mattermost, Kodi, mpv, calibre, Element, Blender, Krita, Inkscape, Audacity, Webex, Jellyfin, Playnite, Figma, WeChat and Minecraft.
- Debian `Contents-amd64` and Arch Linux package file lists for Linux executable names, covering Zotero, LibreOffice, Element, Mattermost, Kodi, Emby, mpv, HandBrake, Audacity, GIMP, Inkscape, Blender, Krita and calibre; Arch package file lists also provided the Emby systemd unit name.
- Official project repositories and packaging sources: Jellyfin `jellyfin-packaging` Debian systemd unit and executable path, the Plex `plexmediaserver.service` unit content documented in the Plex forum (proving both `plexmediaserver.service` and `/usr/lib/plexmediaserver/Plex Media Server`), Heroic and Obsidian Flathub manifests proving the real Linux Electron binary names, the official Mojang `Minecraft.deb` contents (`/usr/bin/minecraft-launcher`), Jellyfin Media Player release/issue evidence for `JellyfinMediaPlayer.exe` and the Flathub `jellyfinmediaplayer` command, and the Element release build configuration for `im.riot.app`.
- Direct download inspection: the Plex macOS desktop zip `Info.plist` (bundle id `tv.plex.desktop`, executable `Plex`), and the DaVinci Resolve evidence from installer analysis sources for `Resolve.exe`/`com.blackmagic-design.DaVinciResolve`.
- Vendor documentation and corroborating installed-copy/version-resource observations where closed-source vendors do not publish process names directly: Adobe Acrobat/Reader executable split, WPS Office per-component executables on Windows and Linux, LINE macOS `Info.plist` (`jp.naver.line.mac`, executable `LINE`), Skype desktop detection documentation, Emby Server's official Windows portable instructions (`EmbyServer.exe`), and Ubisoft Connect/Rockstar version-resource evidence.
- macOS bundle ids are name-only (`probable`) matches in production lookup by design; no signature or verified-identity claim is made.

Implementation-local validation:

- Source-level replication of the builder lint passed with zero errors for the 347 core entries, 937 core identifiers and 429 coverage rows. New-batch source counts are 50 entries, 155 identifiers (101 `exe_name`, 45 `bundle_id`, 6 `launchd_label`, 3 `systemd_unit`) and 113 coverage rows.
- The prebuilt `target/release/catalog-builder` was run exactly once after the TSV edits. It completed successfully with schema 2, `SRC-PROJECT core entries: 347`, `SRC-PROJECT icon-mapped core entries: 205`, licence check ok, and `build report: 14060 entries, 62748 identifiers`. The two remaining non-port entries without descriptions are pre-existing Microsoft Learn rows, not CB01c rows.
- `catalog.sqlite` went from 13,582,336 to 13,574,144 bytes (-8,192 bytes despite growth in rows, because the builder rewrites the whole database and SQLite page packing changed). Entry count increased from 14,010 to 14,060 (+50) and identifier count from 62,593 to 62,748 (+155). Schema remains 2 and catalog version is 2026-12-18. The same single builder run necessarily regenerated `catalog-ccbysa.sqlite`.
- Independent SQLite inspection recomputed the content checksum as `1aec8df10fcd6a5ce37b7f1cd6c37849f8dbd667cb9eed8bb944d9b9c73e8209`, exactly matching the embedded `sha256` value. The coverage ownership escape and coverage-only repair are documented in the final verification section below; the final production coverage harness passes all 429 rows.
- No Rust source was changed. Heavyweight workspace check/test/build execution is intentionally deferred to external verification; this implementation evidence is Linux-host static/builder/SQLite validation only, with no GUI smoke or Windows/macOS runtime validation claimed.

#### Final external verification and finalize inspection (2026-12-18)

- The first external verification round correctly exposed a coverage-source ownership error rather than a catalog identifier error: seven new rows used display/process-style keys instead of the actual entry keys (`pages` → `apple-pages`, `numbers` → `apple-numbers`, `keynote` → `apple-keynote`, `acrobat-reader` → `adobe-acrobat`, `plexmediaserver` → `plex-media-server`, `jellyfin` → `jellyfin-server`, and `jellyfinmediaplayer` → `jellyfin-media-player`). The repair changed only `catalog-sources/coverage-names.tsv`; because the catalog entries and identifiers were already correct, the catalog was not rebuilt a second time. The focused pre-existing test binary then passed `coverage_names_resolve_through_production_catalog_lookup`.
- `.devin/verification/CB01c.log` ended PASS at 2026-12-18T20:29:50+01:00. `cargo fmt --check` passed; `cargo check --workspace` passed in 0.66s; `cargo test --workspace --no-fail-fast` passed with an aggregate 743 passed / 0 failed / 6 ignored across 23 test targets, including the production coverage-resolution harness and catalog-builder lint/schema/icon/collision unit coverage; and `cargo build --release` passed in 0.47s. The change-dependent Windows `snm-fw` cross-check was correctly skipped because no firewall/core/daemon source changed. Cgroup memory peak was 1972 MiB.
- Finalize read-only source inspection independently confirmed 50 unique well-formed new entries, 155 new identifiers (101 executable, 45 bundle-id, 6 launchd-label, 3 systemd-unit), 113 coverage rows, correct 13/5/4-column TSV shapes, 33 existing-icon mappings plus 17 deliberate empty-icon fallbacks with no missing referenced bundled icon, no entry lacking an identifier, and zero normalized core-identifier collisions across all 937 source identifiers. `git diff --check` passes.
- Finalize read-only SQLite inspection independently confirmed `catalog.sqlite` schema 2, catalog version 2026-12-18, 14,060 entries, 62,748 identifiers, 13,574,144 bytes, and recomputed checksum `1aec8df10fcd6a5ce37b7f1cd6c37849f8dbd667cb9eed8bb944d9b9c73e8209` matching the embedded SHA-256. `catalog-ccbysa.sqlite` also remains schema 2/version 2026-12-18 at 65,536 bytes with 36 entries/identifiers and recomputed checksum `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304` matching its embedded SHA-256. Evidence remains Linux-host compile/test/static inspection only; no GUI smoke or Windows/macOS runtime validation is claimed.

### CB01d

Implement curated catalog batch CB01d from `.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md`: OS utilities, updaters/background helpers, remote access, and browsers. Obey the same CAT-31 through CAT-39 content, verification, collision, coverage-row, icon, single-rebuild, schema-2, and reporting requirements written in the CB01a detail section.

Cover the listed CB01d programs as thoroughly as possible at most about 80 entries. Verify identifiers from official/installed evidence; never guess. Add coverage rows and rebuild `catalog.sqlite` once at the end. Run catalog-builder lint, coverage tests, and ordinary external verification. Notes/commit must list verified entries, skipped platforms/apps, collisions, evidence types, and catalog size delta.


#### Implementation batch report (2026-12-18)

Verified identifiers (`platform:type=value`; `exe` is `exe_name`, `bundle` is `bundle_id`, `service` is `win_service`, `launchd` is `launchd_label`, and `systemd` is `systemd_unit`):

- `keka`: `macos:exe=Keka`; `macos:bundle=com.aone.keka`.
- `the-unarchiver`: `macos:bundle=cx.c3.theunarchiver`.
- `alfred`: `macos:bundle=com.runningwithcrayons.Alfred`.
- `raycast`: `macos:bundle=com.raycast.macos`.
- `rectangle`: `macos:bundle=com.knollsoft.Rectangle`.
- `cleanmymac`: `macos:bundle=com.macpaw.CleanMyMac5`; `macos:launchd=com.macpaw.CleanMyMac5.HealthMonitor`; `macos:launchd=com.macpaw.CleanMyMac5.Menu`; `macos:launchd=com.macpaw.CleanMyMac5.Agent`.
- `bartender`: `macos:bundle=com.surteesstudios.Bartender`; `macos:launchd=com.surteesstudios.Bartender.BartenderInstallHelper`.
- `istat-menus`: `macos:bundle=com.bjango.istatmenus`; `macos:launchd=com.bjango.istatmenus.agent`; `macos:launchd=com.bjango.istatmenus.daemon`; `macos:launchd=com.bjango.istatmenus.installerhelper`; `macos:launchd=com.bjango.istatmenus.status`; `macos:launchd=com.bjango.istatmenusnotifications`.
- `homebrew`: `any:exe=brew`.
- `appcleaner`: `macos:bundle=net.freemacsoft.AppCleaner`; `macos:launchd=net.freemacsoft.AppCleaner-SmartDelete`.
- `karabiner-elements`: `macos:bundle=org.pqrs.Karabiner-Elements.Settings`; `macos:launchd=org.pqrs.service.agent.Karabiner-Console-User-Server-v3`; `macos:launchd=org.pqrs.service.agent.Karabiner-Core-Service-v3`.
- `bettertouchtool`: `macos:bundle=com.hegenberg.BetterTouchTool`.
- `7zip`: `windows:exe=7zFM.exe`; `windows:exe=7z.exe`; `windows:exe=7zG.exe`.
- `winrar`: `windows:exe=WinRAR.exe`; `windows:exe=Rar.exe`; `windows:exe=UnRAR.exe`.
- `everything`: `windows:exe=Everything.exe`.
- `powertoys`: `windows:exe=PowerToys.exe`.
- `process-explorer`: `windows:exe=procexp.exe`; `windows:exe=procexp64.exe`; `windows:exe=procexp64a.exe`.
- `treesize-free`: `windows:exe=TreeSizeFree.exe`.
- `ccleaner`: `windows:exe=CCleaner.exe`; `windows:exe=CCleaner64.exe`.
- `rufus`: `windows:exe=rufus.exe`; `windows:exe=rufus-4.16.exe`.
- `ventoy`: `windows:exe=Ventoy2Disk.exe`; `windows:exe=Ventoy2Disk_x64.exe`; `windows:exe=Ventoy2Disk_ARM64.exe`; `windows:exe=VentoyPlugson.exe`; `windows:exe=VentoyPlugson_x64.exe`.
- `autohotkey`: `windows:exe=AutoHotkey32.exe`; `windows:exe=AutoHotkey64.exe`; `windows:exe=AutohotkeyUX.exe`.
- `windows-terminal`: `windows:exe=WindowsTerminal.exe`; `windows:exe=wt.exe`.
- `timeshift`: `linux:exe=timeshift`; `linux:exe=timeshift-gtk`; `linux:exe=timeshift-launcher`.
- `flameshot`: `linux:exe=flameshot`; `windows:exe=flameshot.exe`; `macos:bundle=org.flameshot.flameshot`.
- `deluge`: `linux:exe=deluge`; `linux:exe=deluge-console`; `linux:exe=deluged`; `linux:exe=deluge-web`; `linux:systemd=deluged.service`; `linux:systemd=deluge-web.service`; `windows:exe=deluge.exe`; `windows:exe=deluged.exe`; `windows:exe=deluge-web.exe`; `macos:bundle=org.deluge`.
- `remmina`: `linux:exe=remmina`.
- `tigervnc`: `linux:exe=Xtigervnc`; `linux:exe=tigervncserver`; `linux:exe=xtigervncviewer`; `linux:exe=tigervncsession`; `macos:bundle=com.tigervnc.tigervnc`.
- `rustdesk`: `windows:exe=RustDesk.exe`; `linux:exe=rustdesk`; `macos:bundle=com.carriez.rustdesk`; `macos:launchd=com.carriez.RustDesk_service`; `macos:launchd=com.carriez.RustDesk_server`.
- `parsec`: `windows:exe=parsecd.exe`; `linux:exe=parsecd`; `macos:bundle=tv.parsec.www`.
- `moonlight`: `windows:exe=Moonlight.exe`; `linux:exe=moonlight`; `macos:bundle=com.moonlight-stream.Moonlight`.
- `sunshine`: `windows:exe=sunshine.exe`; `linux:exe=sunshine`.
- `input-leap`: `windows:exe=input-leap.exe`; `windows:exe=input-leapc.exe`; `windows:exe=input-leaps.exe`; `windows:exe=input-leapd.exe`; `any:exe=input-leap`; `any:exe=input-leapc`; `any:exe=input-leaps`; `macos:bundle=input-leap`.
- `tor-browser`: `linux:exe=firefox.real`; `macos:bundle=org.torproject.torbrowser`.
- `arc`: `windows:exe=Arc.exe`; `macos:bundle=company.thebrowser.Browser`.
- `zen-browser`: `windows:exe=zen.exe`; `any:exe=zen`; `macos:bundle=app.zen-browser.zen`.
- `librewolf`: `windows:exe=librewolf.exe`; `windows:exe=LibreWolf-Portable.exe`; `windows:exe=LibreWolf-WinUpdater.exe`; `any:exe=librewolf`; `macos:bundle=net.librewolf.librewolf`; `macos:bundle=io.gitlab.librewolf-community.librewolf`.
- `waterfox`: `windows:exe=waterfox.exe`; `any:exe=waterfox`; `macos:bundle=net.waterfox.waterfox`.
- `orion`: `macos:bundle=com.kagi.kagimacOS`.
- `duckduckgo-browser`: `windows:exe=DuckDuckGo.exe`; `macos:bundle=com.duckduckgo.macos.browser`.
- `google-update`: `windows:exe=GoogleUpdate.exe`; `windows:service=gupdate`; `windows:service=gupdatem`.
- `adobe-updaters`: `windows:exe=AdobeUpdateService.exe`; `windows:exe=armsvc.exe`; `windows:service=AdobeARMservice`; `macos:launchd=com.adobe.ARMDC.JobBlessHelper`.
- `java-updater`: `windows:exe=jusched.exe`; `windows:exe=jucheck.exe`.
- `logitech-g-hub`: `windows:exe=LGHUB.exe`; `windows:exe=lghub_agent.exe`; `windows:exe=lghub_updater.exe`; `windows:service=LGHUBUpdaterService`; `macos:launchd=com.logi.ghub`; `macos:launchd=com.logi.ghub.agent`; `macos:launchd=com.logi.ghub.updater`.
- `razer-synapse`: `windows:exe=RazerAppEngine.exe`; `windows:exe=Razer Central.exe`; `windows:exe=Razer Synapse 3.exe`; `windows:exe=RzSynapse.exe`.
- `corsair-icue`: `windows:exe=iCUE.exe`; `windows:exe=Corsair.Service.exe`; `windows:service=CorsairService`.
- `nvidia-app`: `windows:exe=NVIDIA App.exe`; `windows:exe=NVIDIA Overlay.exe`.
- `amd-software`: `windows:exe=RadeonSoftware.exe`; `windows:exe=AMDRSServ.exe`; `windows:exe=amdow.exe`.
- `dell-command-update`: `windows:exe=DellCommandUpdate.exe`; `windows:exe=dcu-cli.exe`.
- `hp-support-assistant`: `windows:exe=HPSF.exe`; `windows:exe=HPSSFUpdater.exe`; `windows:exe=HPSupportSolutionsFrameworkService.exe`; `windows:service=HPSupportSolutionsFrameworkService`.
- `lenovo-system-update`: `windows:exe=tvsu.exe`.

Icon mappings: 20 of the 51 entries use already-present bundled brand icon ids: Alfred, Raycast, Homebrew, 7-Zip, CCleaner, AutoHotkey, RustDesk, Tor Browser, Arc, Zen Browser, LibreWolf, DuckDuckGo Private Browser, Google Update, Razer Synapse, Corsair iCUE, NVIDIA app, AMD Software, Dell Command Update, HP Support Assistant, and Lenovo System Update. The remaining 31 entries intentionally have an empty icon field because the required brand id is absent from the pinned offline pack or the available brand mark would be ambiguous for the specific product: Keka, The Unarchiver, Rectangle, CleanMyMac, Bartender, iStat Menus, AppCleaner, Karabiner-Elements, BetterTouchTool, WinRAR, Everything, Microsoft PowerToys, Process Explorer, TreeSize Free, Rufus, Ventoy, Windows Terminal, Timeshift, Flameshot, Deluge, Remmina, TigerVNC, Parsec, Moonlight, Sunshine, Input Leap, Waterfox, Orion, Adobe update services, Java Update, and Logitech G HUB. Terminal empty fields retain the significant trailing tab required by the TSV shape.

Skipped or omitted platforms/apps:

- No required CB01d program was wholly skipped: every listed macOS utility, Windows utility, Linux utility, remote-access program, browser, and vendor update/helper program has one entry and at least one catalogued identifier. TreeSize is represented by the freely distributed TreeSize Free product, and Karabiner by Karabiner-Elements.
- Vendor/platform absences are intentional rather than verification failures: the listed macOS utilities are macOS applications; the listed Windows utilities and vendor update tools are Windows applications in scope; Timeshift and Remmina are Linux applications in scope; Orion is a macOS browser; Arc has no official Linux browser client; and DuckDuckGo has no official Linux desktop browser client in scope.
- Tor Browser Windows is deliberately omitted. Its real browser process is the generic `firefox.exe`, which is already owned by Mozilla Firefox and cannot be attributed to Tor Browser by filename without misidentification. No stable install-path identifier exists because Tor Browser installation locations are user- or package-dependent.
- Tor Browser Linux uses the verified real executable `firefox.real`. It is catalogued because a process observed under that exact name can match it, but no coverage row is possible with the current harness: the harness passes the entry key as `app_name`, so production lookup tests the stem `firefox` before the full filename `firefox.real` and resolves the pre-existing Firefox entry first. This is a lookup-order limitation/collision, not a duplicate-owner lint failure. The macOS bundle-id coverage row remains valid.
- Sunshine macOS identifiers were not catalogued because no current official bundle/executable identity was verified strongly enough. Windows and Linux executable names are catalogued.
- TigerVNC's `tigervncserver@.service` template unit was not catalogued because production service matching observes instantiated unit names rather than the template text; concrete executable identifiers are catalogued instead.
- PowerToys module/helper executables beyond the verified `PowerToys.exe` runner were not enumerated. `wt.exe` is the Windows Terminal command-line execution alias while `WindowsTerminal.exe` is the durable terminal process.
- Homebrew's `brew` entry is the verified command filename. Because the command is shell/Ruby-hosted, runtime network sockets can still be attributed to an interpreter or a child such as Git or curl rather than to `brew` itself.
- Rufus is portable software; `rufus.exe` covers renamed copies and `rufus-4.16.exe` is the verified current versioned download filename. Future versioned filenames are not guessed.
- Razer rows intentionally span generations still found on installed systems: `RzSynapse.exe` and `Razer Synapse 3.exe` are legacy/Synapse 3 names, while `RazerAppEngine.exe` is the Synapse 4 host. `NVIDIA Web Helper.exe` was deliberately omitted because it is generation-shared with legacy GeForce Experience installations and was not verified as a current NVIDIA App-specific identity; `NVIDIA App.exe` and `NVIDIA Overlay.exe` are the current NVIDIA App-specific names.
- HP Support Assistant identifiers are the verified classic HP Support Solutions Framework components. Current Store-packaged helper process names were not verified and were not guessed. Dell rows cover the documented GUI and command-line executables. Adobe rows cover the generation-dependent Creative Cloud update service and Acrobat Refresh Manager components rather than pretending one helper name covers all Adobe products.
- Java Update, Google Update, Dell Command Update, HP Support Assistant, Lenovo System Update, and the Windows hardware/vendor control applications have no native Linux/macOS counterparts in scope. Adobe's macOS launchd helper and Logitech G HUB macOS launchd identities are catalogued where verified, but launchd-label probes are outside the current coverage harness's exe/bundle-only query shape.

Collision report:

- Final normalized `(id_type,value)` collision count is zero. The builder's duplicate-owner lint passed across all 1,085 core identifiers, and independent pre-build replication found no collision with either the pre-existing TSV data or within the new rows.
- No existing entry was deleted or reassigned. In particular, the pre-existing `nvidia-container` entry remains separate from the new `nvidia-app` entry, and the pre-existing Firefox entry remains the owner of `firefox`.
- The only unresolved attribution collision is intentional and disclosed rather than encoded: Tor Browser's Windows `firefox.exe` cannot be distinguished from Mozilla Firefox by executable filename. It is therefore absent rather than reassigned. The Linux `firefox.real` harness precedence limitation is described above.
- Cross-platform non-Windows executable names shared by Linux and macOS are represented once with platform `any`, following the existing catalog convention for rows such as `brew`, `zen`, `librewolf`, `waterfox`, and the Input Leap core commands. This avoids false duplicate-owner failures in a lookup table whose executable keys are globally unique.

Evidence types used:

- Homebrew cask metadata (`app`, `command_wrapper`, `uninstall quit/launchctl/signal`, and `zap` preference/saved-state fields) for macOS bundle ids, launchd labels and executable evidence, covering the macOS utilities, Flameshot, Deluge, TigerVNC, RustDesk, Parsec, Moonlight, Tor Browser, Arc, Zen, LibreWolf, Waterfox, Orion, DuckDuckGo, and Logitech G HUB.
- Direct release/archive inspection: Input Leap's macOS release `InputLeap.app/Contents/Info.plist` and executable files, the Input Leap Windows/Linux artifacts, the AutoHotkey official zip, Microsoft's Process Explorer zip, the Ventoy distribution archive, the Sunshine Debian package, and the Parsec Linux package.
- Ubuntu noble `.deb` contents and package metadata for Timeshift, Flameshot, Deluge/deluged/deluge-web, Remmina, and TigerVNC server/viewer executables and concrete Deluge systemd units.
- Scoop and winget package manifests plus installer/portable-package evidence for Windows executable names, covering 7-Zip, WinRAR, Everything, TreeSize Free, CCleaner, Rufus, Windows Terminal, Flameshot, Deluge, RustDesk, Moonlight, Sunshine, Zen, LibreWolf, and Waterfox.
- Official project/vendor documentation and repositories for PowerToys (`PowerToys.exe` runner), AutoHotkey, Windows Terminal, Timeshift, Flameshot, Deluge, Remmina, TigerVNC, RustDesk, Moonlight, Sunshine, Input Leap, Tor Browser, Zen, LibreWolf, Waterfox, Google Update, Adobe background update processes, Java Update, Dell Command Update, and Lenovo System Update; HP official documentation established the product scope while exact filenames relied on the corroborating installed-copy evidence below.
- Corroborating installed-copy, version-resource, vendor-forum, and enterprise-deployment observations where closed-source vendors do not publish complete process lists: Arc and DuckDuckGo Windows package executable evidence, Razer Synapse generation-specific executables, Corsair iCUE service/GUI names, NVIDIA App/overlay names, AMD Software host/service/overlay names, HP Support Solutions Framework components, and Dell Command Update's GUI executable.
- macOS bundle ids remain name-only (`probable`) matches in production lookup by design; no signature or verified-identity claim is made.

Implementation-local validation:

- Source-level replication of the builder lint passed with zero errors for the 398 core entries, 1,085 core identifiers and 525 coverage rows. New-batch source counts are 51 entries, 148 identifiers (96 `exe_name`, 26 `bundle_id`, 18 `launchd_label`, 6 `win_service`, 2 `systemd_unit`) and 96 coverage rows.
- A SQLite production-lookup simulation of all 525 coverage rows resolved every row to its expected entry key and display name with zero errors. The one structurally unresolvable Tor Browser Linux probe was removed from coverage and is disclosed above rather than hidden.
- The prebuilt `target/release/catalog-builder` first validated the initial catalog-input state successfully. A final evidence review then removed the generation-ambiguous `NVIDIA Web Helper.exe` row, and the completed core input state was rebuilt once; no intermediate catalog state is part of the final change. The final invocation completed successfully with schema 2, `SRC-PROJECT core entries: 398`, `SRC-PROJECT icon-mapped core entries: 225`, licence check ok, and `build report: 14111 entries, 62896 identifiers`. The two remaining non-port entries without descriptions are pre-existing Microsoft Learn rows, not CB01d rows.
- `catalog.sqlite` grew from 13,574,144 to 13,651,968 bytes (+77,824 bytes). Entry count increased from 14,060 to 14,111 (+51) and identifier count from 62,748 to 62,896 (+148). Schema remains 2 and catalog version is 2026-12-18. The final builder invocation necessarily regenerated `catalog-ccbysa.sqlite`.
- Independent SQLite inspection recomputed the content checksum as `ea670cf6ffed37049fdbd29e37431e64b4af083b0aa01de3495780b434d53e97`, exactly matching the embedded `sha256` value. `catalog-ccbysa.sqlite` remains schema 2/version 2026-12-18 at 65,536 bytes with 36 entries/identifiers and checksum `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304` matching its embedded SHA-256.
- `cargo fmt --check` and `git diff --check` passed during implementation. No Rust source was changed. Heavyweight workspace check/test/build execution was intentionally deferred to external verification; the implementation evidence was Linux-host static/builder/SQLite validation only.

#### Final external verification and finalize review (2026-12-18)

- External verification in `.devin/verification/CB01d.log` passed at `2026-12-18T21:36:59+01:00`: `cargo fmt --check` PASS, `cargo check --workspace` PASS (0.72s), `cargo test --workspace --no-fail-fast` PASS (aggregate 743 passed / 0 failed / 6 ignored across 23 test targets, including production coverage-resolution and catalog-builder lint/schema/icon/collision coverage), and `cargo build --release` PASS (0.37s). The change-dependent Windows `snm-fw` cross-check was correctly skipped because no firewall/core/daemon source changed. Final cgroup memory peak was 1724 MiB.
- Finalize review performed no heavyweight rebuild. Read-only TSV/SQLite inspection confirmed 51 new entries, 148 identifiers (96 executable, 26 bundle-id, 18 launchd-label, 6 Windows-service, 2 systemd-unit), 96 coverage rows, schema 2, catalog version 2026-12-18, 14,111 entries, 62,896 identifiers, `catalog.sqlite` size 13,651,968 bytes, embedded SHA-256 `ea670cf6ffed37049fdbd29e37431e64b4af083b0aa01de3495780b434d53e97`, and regenerated `catalog-ccbysa.sqlite` size 65,536 bytes with embedded SHA-256 `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`. `git diff --check` passes.
- Remaining platform/evidence caveats are unchanged: Linux-host compile/test/static inspection only, no GUI smoke, and no Windows/macOS runtime validation. Tor Browser Windows remains intentionally absent because the real `firefox.exe` collides with Firefox; Linux `firefox.real` is catalogued but cannot be coverage-tested because Firefox stem lookup wins in the harness; Sunshine macOS, generation-ambiguous NVIDIA Web Helper, current Store-packaged HP helper names, extra PowerToys module helpers, and TigerVNC template units remain omitted rather than guessed. Homebrew/interpreter-hosted sockets can remain child/interpreter-owned, and macOS bundle-id matches are name-only rather than verified identity.

### CB01e

Implement curated catalog batch CB01e from `.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md`: Linux-only desktop, display-server, session, remote-access, and desktop-integration processes that genuinely open sockets, own network/DNS traffic, or can appear in a connection list. Read CAT-51 through CAT-59 plus the common CAT-31 through CAT-39 rules before editing.

Required scope:

- Target about 100 entries across GNOME (about 40), KDE (about 40), and Xfce/X11/Wayland/remote tools (about 20), while excluding pure UI helpers with no network role. Xfce may be small because it has few network processes.
- Use one entry per program with platform `linux`; add verified `exe_name` identifiers and `systemd_unit` identifiers only where a unit exists and production lookup can use it.
- First test whether user-level `systemd_unit` identifiers are matched by the production lookup. If they are not, use `exe_name` only, skip unit identifiers, and report that limitation explicitly.
- Verify Plasma 5/6 renames, Tracker/LocalSearch renames, exact version-dependent `gsd-*` names, and all other executable/unit names against distro package file lists or installed-copy evidence. Never write them from memory.
- Keep Xorg/Xwayland wording factual and do not imply remote access. Mention remote X11 TCP ports only in port-related text if not already covered.
- Use only the approved existing categories named in CAT-57, existing icon ids, project-authored CC0 text, and no safety verdicts. Add representative coverage rows for each group and rebuild `catalog.sqlite` once at the end.

Verification: builder lint, coverage harness, collision checks, ordinary external verification, size delta, and a batch report listing evidence sources, skipped processes, renames, user-unit lookup disposition, and collisions.

### CB01f-1

Implement the first macOS system batch from `.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md`, reading CAT-60 through CAT-71 and CAT-78 through CAT-81 plus the common CAT-31 through CAT-39 rules. This row covers networking/discovery, iCloud/accounts/Siri, and update/assets/diagnostics daemons at at most about 60 entries.

Required scope:

- Because this is the first protected-system-path batch, implement or verify the shared CAT-62/CAT-63/CAT-79 infrastructure before adding data: consistent builder/runtime `exe_path` normalization, protected-path-only builder lint with a negative unit test, and protected-path match wording equivalent to `matches the protected system file path` rather than signature-implying `verified identity`. Name-only wording must remain unchanged.
- Verify which process-name source the macOS collector uses and whether long names are truncated; add verified truncated-form aliases where needed. If any new path calls `macos_launchd_label_for_program` more than once per app, implement the CAT-71 cached worker-built index invalidated by folder modification time.
- Cover the listed networking/discovery, iCloud/accounts/Siri, and update/assets/diagnostics programs where verified. Apple daemons use verified `exe_name`, SIP-protected `exe_path`, and `launchd_label` identifiers when all are available; never guess missing identifiers.
- Use verification sources required by CAT-64, record OS versions/evidence types, skipped entries, collisions, and reuse existing macOS entries rather than duplicating them.
- Add required coverage rows, including macOS daemon `exe_path` and launchd-label examples. Rebuild `catalog.sqlite` once at the end.

Verification: builder lint including protected-path rejection, coverage/negative tests, collision checks, ordinary external verification, size delta, exact batch report, and explicit statement that Linux-host evidence is not macOS runtime validation.


#### CB01f-1 implementation report

Scope and result:

- Added 31 new project-written CC0 macOS system-daemon entries and augmented 15 existing macOS entries rather than duplicating them. The batch added 132 identifier rows (30 `exe_name`, 49 protected `exe_path`, and 53 exact-case `launchd_label` rows). Two obsolete or unverified pre-existing mDNSResponder rows (`bundle_id com.apple.mDNSResponder` and launchd label `com.apple.mDNSResponder`) were removed and replaced by the verified current label/path; the net catalog identifier increase is therefore 130. Every new row is `SRC-PROJECT`, CC0, uses attribution `Space Net Monitor project-curated factual summary`, an official Apple HTTPS homepage, factual non-marketing text, and an already bundled Apple or iCloud icon id.
- All programs named in the CB01f-1 table are represented either by a new entry or an existing entry. `bird` remains part of the existing `icloud` entry, `appstoreagent` remains part of `apple-app-store`, and mDNSResponder remains its existing entry. `SubmitDiagInfo` was also catalogued because it is the distinct diagnostic-upload daemon rather than the local ReportCrash writer. No listed program was wholly skipped.
- Exact batch-added identifiers by entry:

- `com.apple.mDNSResponder`: `macos:launchd=com.apple.mDNSResponder.reloaded`; `macos:path=/usr/sbin/mDNSResponder`.
- `apsd`: `macos:launchd=com.apple.apsd`; `macos:path=/System/Library/PrivateFrameworks/ApplePushService.framework/apsd`.
- `trustd`: `macos:launchd=com.apple.trustd`; `macos:launchd=com.apple.trustd.agent`; `macos:path=/usr/libexec/trustd`.
- `nsurlsessiond`: `macos:launchd=com.apple.nsurlsessiond`; `macos:launchd=com.apple.nsurlsessiond_privileged`; `macos:path=/usr/libexec/nsurlsessiond`.
- `cloudd`: `macos:launchd=com.apple.cloudd`; `macos:path=/System/Library/PrivateFrameworks/CloudKitDaemon.framework/Support/cloudd`.
- `identityservicesd`: `macos:launchd=com.apple.identityservicesd`; `macos:path=/System/Library/PrivateFrameworks/IDS.framework/identityservicesd.app/Contents/MacOS/identityservicesd`.
- `softwareupdated`: `macos:launchd=com.apple.softwareupdated`; `macos:launchd=com.apple.mobile.softwareupdated`; `macos:path=/System/Library/CoreServices/Software Update.app/Contents/Resources/softwareupdated`; `macos:path=/System/Library/PrivateFrameworks/MobileSoftwareUpdate.framework/Support/softwareupdated`.
- `rapportd`: `macos:launchd=com.apple.rapportd`; `macos:path=/usr/libexec/rapportd`.
- `sharingd`: `macos:launchd=com.apple.sharingd`; `macos:path=/usr/libexec/sharingd`.
- `syspolicyd`: `macos:launchd=com.apple.security.syspolicy`; `macos:path=/usr/libexec/syspolicyd`.
- `akd`: `macos:launchd=com.apple.akd`; `macos:path=/System/Library/PrivateFrameworks/AuthKit.framework/Versions/A/Support/akd`.
- `timed`: `macos:launchd=com.apple.timed`; `macos:path=/usr/libexec/timed`.
- `locationd`: `macos:launchd=com.apple.locationd`; `macos:path=/usr/libexec/locationd`.
- `icloud`: `macos:launchd=com.apple.bird`; `macos:path=/System/Library/PrivateFrameworks/iCloudDriveCore.framework/Versions/A/Support/bird`.
- `apple-app-store`: `macos:launchd=com.apple.appstoreagent`; `macos:path=/System/Library/PrivateFrameworks/AppStoreDaemon.framework/Support/appstoreagent`.
- `mdnsresponderhelper`: `macos:exe=mDNSResponderHelper`; `macos:path=/usr/sbin/mDNSResponderHelper`; `macos:launchd=com.apple.mDNSResponderHelper.reloaded`.
- `configd`: `macos:exe=configd`; `macos:path=/usr/libexec/configd`; `macos:launchd=com.apple.configd`.
- `symptomsd`: `macos:exe=symptomsd`; `macos:path=/usr/libexec/symptomsd`; `macos:launchd=com.apple.symptomsd`.
- `netbiosd`: `macos:exe=netbiosd`; `macos:path=/usr/sbin/netbiosd`; `macos:launchd=com.apple.netbiosd`.
- `networkserviceproxy`: `macos:exe=networkserviceproxy`; `macos:path=/usr/libexec/networkserviceproxy`; `macos:launchd=com.apple.networkserviceproxy`.
- `nsurlstoraged`: `macos:exe=nsurlstoraged`; `macos:path=/usr/libexec/nsurlstoraged`; `macos:launchd=com.apple.nsurlstoraged`.
- `wifianalyticsd`: `macos:exe=wifianalyticsd`; `macos:path=/usr/libexec/wifianalyticsd`; `macos:launchd=com.apple.wifianalyticsd`.
- `wifiagent`: `macos:exe=WiFiAgent`; `macos:path=/System/Library/CoreServices/WiFiAgent.app/Contents/MacOS/WiFiAgent`; `macos:launchd=com.apple.wifi.WiFiAgent`.
- `airportd`: `macos:exe=airportd`; `macos:path=/usr/libexec/airportd`; `macos:launchd=com.apple.airportd`.
- `cloudpaird`: `macos:exe=cloudpaird`; `macos:path=/System/Library/CoreServices/cloudpaird`; `macos:launchd=com.apple.cloudpaird`.
- `accountsd`: `macos:exe=accountsd`; `macos:path=/System/Library/Frameworks/Accounts.framework/Versions/A/Support/accountsd`; `macos:launchd=com.apple.accountsd`.
- `imagent`: `macos:exe=imagent`; `macos:path=/System/Library/PrivateFrameworks/IMCore.framework/imagent.app/Contents/MacOS/imagent`; `macos:launchd=com.apple.imagent`.
- `searchpartyd`: `macos:exe=searchpartyd`; `macos:path=/usr/libexec/searchpartyd`; `macos:launchd=com.apple.icloud.searchpartyd`.
- `findmydeviced`: `macos:exe=findmydeviced`; `macos:path=/usr/libexec/findmydeviced`; `macos:launchd=com.apple.icloud.findmydeviced`.
- `photolibraryd`: `macos:exe=photolibraryd`; `macos:path=/System/Library/PrivateFrameworks/PhotoLibraryServices.framework/Versions/A/Support/photolibraryd`; `macos:path=/System/Library/PrivateFrameworks/PhotoLibraryPrivate.framework/Versions/A/Support/photolibraryd`; `macos:launchd=com.apple.photolibraryd`.
- `cloudphotod`: `macos:exe=cloudphotod`; `macos:path=/System/Library/PrivateFrameworks/CloudPhotoLibrary.framework/Versions/A/Support/cloudphotod`; `macos:launchd=com.apple.cloudphotod`.
- `assistantd`: `macos:exe=assistantd`; `macos:path=/System/Library/PrivateFrameworks/AssistantServices.framework/Versions/A/Support/assistantd`; `macos:path=/System/Library/PrivateFrameworks/AssistantServices.framework/assistantd`; `macos:launchd=com.apple.assistantd`.
- `apple-parsecd`: `macos:path=/System/Library/PrivateFrameworks/CoreParsec.framework/parsecd`; `macos:launchd=com.apple.parsecd`.
- `suggestd`: `macos:exe=suggestd`; `macos:path=/System/Library/PrivateFrameworks/CoreSuggestions.framework/Versions/A/Support/suggestd`; `macos:launchd=com.apple.suggestd`.
- `siriknowledged`: `macos:exe=siriknowledged`; `macos:path=/usr/libexec/siriknowledged`; `macos:launchd=com.apple.siriknowledged`.
- `mobileassetd`: `macos:exe=mobileassetd`; `macos:path=/usr/libexec/mobileassetd`; `macos:launchd=com.apple.mobileassetd`.
- `installd`: `macos:exe=installd`; `macos:path=/System/Library/PrivateFrameworks/PackageKit.framework/Resources/installd`; `macos:launchd=com.apple.installd`; `macos:launchd=com.apple.installd.user`.
- `storeassetd`: `macos:exe=storeassetd`; `macos:path=/System/Library/PrivateFrameworks/CommerceKit.framework/Versions/A/Resources/storeassetd`; `macos:launchd=com.apple.storeassetd`; `macos:launchd=com.apple.storeassetd.daemon`.
- `storedownloadd`: `macos:exe=storedownloadd`; `macos:path=/System/Library/PrivateFrameworks/CommerceKit.framework/Versions/A/Resources/storedownloadd`; `macos:launchd=com.apple.storedownloadd`; `macos:launchd=com.apple.storedownloadd.daemon`.
- `diagnosticd`: `macos:exe=diagnosticd`; `macos:path=/usr/libexec/diagnosticd`; `macos:launchd=com.apple.diagnosticd`.
- `analyticsd`: `macos:exe=analyticsd`; `macos:path=/System/Library/PrivateFrameworks/CoreAnalytics.framework/Support/analyticsd`; `macos:launchd=com.apple.analyticsd`.
- `reportcrash`: `macos:exe=ReportCrash`; `macos:path=/System/Library/CoreServices/ReportCrash`; `macos:launchd=com.apple.ReportCrash`; `macos:launchd=com.apple.ReportCrash.Root`; `macos:launchd=com.apple.ReportCrash.Self`.
- `submitdiaginfo`: `macos:exe=SubmitDiagInfo`; `macos:path=/System/Library/CoreServices/SubmitDiagInfo`; `macos:launchd=com.apple.SubmitDiagInfo`.
- `xprotectservice`: `macos:exe=XprotectService`; `macos:path=/System/Library/PrivateFrameworks/XprotectFramework.framework/Versions/A/XPCServices/XprotectService.xpc/Contents/MacOS/XprotectService`.
- `amfid`: `macos:exe=amfid`; `macos:path=/usr/libexec/amfid`; `macos:launchd=com.apple.MobileFileIntegrity`.
- `securityd`: `macos:exe=securityd`; `macos:path=/usr/sbin/securityd`; `macos:launchd=com.apple.securityd`.

Evidence and OS-version handling:

- Current evidence came from a real-Mac macOS 27.2.1 launchd service inventory mirrored in `/tmp/inframac-repo` (`Label` and `Program` facts only; no wording or GPL text was copied), Apple manual/product documentation, process-reference pages saved under `/tmp/kb-*.md`, and XprotectFramework bundle/signing-identifier inspection recorded during research. Older-version evidence came from a real macOS 10.12 build 16A323 launchd-plist dump in `/tmp/16A323_launchd.csv`.
- macOS 27.2.1 evidence is preferred where it conflicts with the older dump. `cloudpaird` and `nsurlstoraged` are explicitly described as macOS 10.12-era processes because they are absent from the macOS 27.2.1 inventory. The older and current `assistantd` and `photolibraryd` framework paths are both retained because both were verified in real plist evidence for different macOS generations. Legacy launchd labels `com.apple.ReportCrash.Self`, `com.apple.storeassetd.daemon`, and `com.apple.storedownloadd.daemon` are verified by the 10.12 plist dump even where the current inventory only retains the user/agent form.
- Empty or missing process-reference pages were not used as evidence. No identifier was written from memory.

Protected-path and identity infrastructure:

- Added shared `snm_core::catalog_path` normalization and protected-location predicates. Windows catalog/runtime drive paths normalize host-independently to lowercase forward-slash form (including Windows device-prefix removal); POSIX paths preserve case and collapse duplicate slashes because case-sensitive APFS volumes exist. Traversal components, control characters, empty paths, non-system nested Windows directories, user paths, `/Applications`, `/usr/local`, Homebrew locations, and platform `any` are rejected for catalog `exe_path` rows. Bare protected directory paths are rejected as well.
- Catalog-builder lint now rejects `exe_path` outside the protected CAT-61 locations in both direct insertion and `core-identifiers.tsv` parsing. The generated macOS local-service importer simply does not emit an `exe_path` for an unprotected program path while retaining its launchd/executable identifiers. Focused negative builder tests cover macOS and Windows writable/user/nested paths plus `any`; normalization tests cover host-independent Windows case/separator handling and POSIX slash/case behavior. Runtime catalog tests show that `C:\Users\alice\svchost.exe` does not match the protected `C:\Windows\System32\svchost.exe` identifier, a macOS protected row is not matched for a Linux runtime platform, and an unprotected `/tmp` path fixture is not trusted merely because a synthetic catalog row exists.
- Runtime protected-path lookup uses the same target-platform normalization as the builder, matches only identifier rows for the current OS, and returns no path match unless the runtime path itself is inside that OS protected-location predicate. Thus a Linux `/usr/libexec/configd` copy cannot claim the macOS SIP-path identity, and a handcrafted/unprotected catalog path is not trusted as a protected path. Successful matches return confidence `protected_path` rather than `exact`. User-facing firewall/scorecard text now says the item matches a protected system file path and explicitly that no signature check is performed. Other exact service/catalog identifier wording also carries the no-signature-check caveat; name-only wording is unchanged. The internal scorecard enum/helper names now use protected-path terminology, and the model feature label is now `catalog protected path` rather than `catalog verified`.
- launchd labels are case-sensitive identifiers. The initial lowercase-normalized intermediate state was deliberately corrected: catalog rows, `launchctl procinfo` parsing, plist fallback parsing, and service lookup now preserve exact label case. Pre-existing mixed-case third-party labels remain exact rather than being blindly lowercased, and a focused test asserts that `com.apple.ReportCrash.Root` does not match the wrong-case `com.apple.reportcrash.root` probe. The same service-lookup correction preserves exact case for `systemd_unit` values because unit filenames are case-sensitive and were already stored exact by the builder; Windows service names remain normalized case-insensitively. A focused systemd case regression test is included, although no systemd catalog data changed in this macOS batch.
- CAT-69 disposition: static inspection of the pinned `sysinfo` 0.40.5 macOS implementation shows `Process::name` is the file name of the executable path recovered through `KERN_PROCARGS2` or the `proc_pidpath` fallback, not the `MAXCOMLEN`-truncated `pbi_comm` name. No truncated-form aliases were therefore added; adding them would have been unverified guesses.
- CAT-71 disposition: no new code path calls `macos_launchd_label_for_program` more than once per application identity. It remains a fallback used at most once in `collect_identity` when `launchctl procinfo` did not supply a label, so the conditional cached worker-built index was not required or added.

Collision and omission report:

- Final normalized `(id_type,value)` collision count is zero across 1,349 core identifiers. No existing entry was deleted or reassigned.
- Apple `parsecd` cannot own the bare `exe_name parsecd` identifier because that identifier was already assigned to the third-party Parsec entry for its Linux daemon. The Apple entry is therefore `apple-parsecd` and uses only the verified protected path and launchd label. With a full macOS executable path the strong path lookup wins; a bare pathless `parsecd` name remains an unavoidable pre-existing name collision and is disclosed rather than hidden.
- `XprotectService` has verified executable and protected XPC-bundle paths but no standalone launchd plist/label, so no launchd identifier was guessed. The separate `xprotectd` daemon and `/Library/Apple` XProtect data paths were not forced into this batch; `/Library/Apple` is outside the CAT-61 protected-path predicate implemented here.
- Version-dependent or legacy rows are limited to verified evidence. Current-macOS absences are not treated as proof that a process never exists, and older identifiers are documented as legacy in entry text/reporting rather than represented as current universal behavior.

Coverage rows:

- Added 41 macOS coverage rows: 30 executable-name rows, 6 protected-path rows, and 5 launchd-label rows. Protected-path examples include mDNSResponder, bird, parsecd, mobileassetd, ReportCrash, and securityd. Exact-case launchd examples include `com.apple.ReportCrash.Root`; lowercase wrong-case input is intentionally absent from the catalog rather than treated as equivalent.
- The total coverage table is now 665 rows. A SQLite production-lookup simulation of the final catalog resolved all 665 rows to their expected owners/display names with zero errors and confirmed protected-path confidence behavior for path rows. After the final same-OS/protected-input runtime tightening, targeted SQLite replication of the 6 path and 5 launchd coverage rows also passed with zero errors, and all 49 catalog `exe_path` rows were confirmed canonical and protected for their own platform.

Implementation-local validation and catalog artifact:

- Source-level replication of the final builder lint passed with zero errors for 528 core entries, 1,349 core identifiers, and 3,397 available icon ids: no entry lacks an identifier, no icon id is unknown, no normalized duplicate owner exists, all 49 `exe_path` rows are macOS rows in protected locations, all path rows are canonical, and no control/traversal path is present. A final multiset comparison also confirmed that all 528 core TSV entries and all 1,349 non-alias core TSV identifiers are exactly the rows present in the rebuilt SQLite catalog. These checks are static replication, not a substitute for the externally compiled builder unit tests.
- `cargo fmt --check`, `git diff --check`, and the permitted small-crate `cargo check -p snm-core --tests` passed during implementation. As memory-limited syntax/type feedback only, direct `rustc --emit=metadata` checks of the standalone catalog-builder target passed both without and with `--test`; they used existing dependency artifacts, performed no codegen/link, and did not compile the `snm-app` library or Slint UI target. Heavyweight workspace compile/tests, including execution of the `snm-app` catalog/builder tests, were intentionally deferred to external verification under the task workflow.
- The catalog binary was rebuilt with the already existing prebuilt `target/release/catalog-builder` rather than compiling `snm-app` inside the implementation agent. An initial intermediate build was overwritten after the exact-case launchd correction; the final completed input state was then rebuilt once, and no intermediate artifact is part of the final change. The later same-OS/protected-input tightening touched only Rust runtime lookup code and tests, not catalog TSV inputs, so no second catalog rebuild was needed; the exact TSV/SQLite multiset comparison above confirms the retained artifact still matches the final sources. The final invocation reported schema 2, licence check ok, `SRC-PROJECT core entries: 528`, `SRC-PROJECT icon-mapped core entries: 341`, `SRC-PROJECT bounded process aliases: 69`, and `build report: 14241 entries, 63160 identifiers`. The two non-port entries without bundled descriptions are pre-existing rows outside this batch.
- Final `catalog.sqlite`: schema 2, catalog version 2026-12-18, 14,241 entries (+31), 63,160 identifiers (+130), 13,713,408 bytes (+8,192 from 13,705,216), embedded content SHA-256 `c44fc2999c58429edf042ef0135a3fbc2642c5e44beff35786dd4b5b4f0a33a0`. Independent SQLite recomputation produced the same checksum. Size growth is far below the CAT-81 1 MB budget.
- Final `catalog-ccbysa.sqlite`: schema 2, catalog version 2026-12-18, 36 entries/identifiers, 65,536 bytes, embedded SHA-256 `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`; independent recomputation matched.
- Platform honesty: this is Linux-host static evidence, source-level validation, small-crate compile feedback, prebuilt-builder output, and SQLite inspection only. No macOS runtime validation, no real launchd lookup, no GUI smoke, and no heavyweight workspace verification was executed by the implementation agent.

#### CB01f-1 finalize verification outcome

- External heavyweight verification passed at `2026-12-19T00:37:27+01:00` in `.devin/verification/CB01f-1.log`: `cargo fmt --check` PASS; `cargo check --workspace` PASS in 33.02s; `cargo test --workspace --no-fail-fast` PASS with aggregate 755 passed, 0 failed, and 6 ignored across 23 targets; `cargo check -p snm-fw --target x86_64-pc-windows-gnu` PASS in 41.00s; and `cargo build --release` PASS in 5m47s. Final cgroup memory peak was exactly 4096 MiB, so the run passed at the enforced cap rather than with headroom.
- The executed workspace tests include `coverage_names_resolve_through_production_catalog_lookup`, `exe_path_identifiers_outside_protected_locations_are_rejected`, `protected_exe_path_identifiers_are_normalized_host_independently`, `process_lookup_protected_path_beats_bundle_and_exe_name`, `protected_path_lookup_requires_runtime_platform_and_location`, `windows_user_copy_does_not_match_protected_system32_path`, wrong-case launchd/systemd negative tests, and the no-signature-check prompt wording tests.
- Finalize review did not rerun heavyweight cargo verification. It corrected one remaining display-only Scorecard R01 title from the stale `Verified identity` wording to `Protected system path match` so the title follows the same no-signature-check terminology as its detail text; `cargo fmt --check` and `git diff --check` were then rechecked as lightweight finalize evidence. Read-only inspection confirmed exactly 31 added entries, 132 added identifiers plus 2 removed obsolete identifiers, and 41 added coverage rows in the source diff; schema 2/catalog version 2026-12-18; 14,241 entries; 63,160 identifiers; 13,713,408 bytes; both embedded checksums; exact normalized multiset equality for all 1,349 core TSV/SQLite identifiers; zero normalized core collisions; and 49 protected macOS `exe_path` rows.
- Final platform caveat: all evidence is Linux-host compile/test/static/builder/SQLite evidence. The macOS identifiers were derived from recorded real-Mac launchd/plist evidence and documentation, but no daemon was executed on macOS in this task; there is no real launchd lookup validation, GUI smoke validation, or Windows runtime validation. The Windows `snm-fw` check is compile-only cross-target evidence.

### CB01f-2

Implement the second macOS system batch from `.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md`, reading CAT-60 through CAT-71 and CAT-78 through CAT-81 plus the common CAT-31 through CAT-39 rules. This row covers Apple apps with network use, sharing/remote access, enterprise management, and third-party helpers not already covered by CB01a-CB01d, at at most about 60 entries.

Required scope:

- Cover the listed Apple apps only where network visibility and verified identifiers justify inclusion. macOS apps use verified `exe_name` and `bundle_id`; daemons use verified `exe_name`, allowed protected `exe_path`, and `launchd_label`.
- Do not use `exe_path` for `/Applications`, user library locations, Homebrew, or other writable locations. Do not duplicate the existing macOS entries or programs already covered in CB01a-CB01d.
- Verify names/bundle ids/labels through the CAT-64 sources, including real system plist or app `Info.plist` evidence where available and Homebrew casks for third-party apps. Record OS versions/evidence types, skipped entries, and collisions.
- Write factual text only, including diagnostics/telemetry descriptions without verdicts. Add bundle-id/app/daemon coverage rows and rebuild `catalog.sqlite` once at the end.

Verification: builder lint, coverage harness, collision checks, ordinary external verification, size delta, exact batch report, and explicit platform-runtime caveats.

#### CB01f-2 implementation report

Implemented scope and source-data shape:

- Added 50 new project-written CC0 entries: 15 network-visible Apple apps, 32 Apple daemon/agent/tool entries, and 3 third-party macOS update-helper entries. No existing entry was deleted or reassigned.
- Reused three existing cross-platform entries instead of duplicating programs already covered in CB01a-CB01d: `sshd` for macOS Remote Login, `google-update` for current GoogleUpdater plus legacy Keystone forms, and `adobe-creative-cloud` for Creative Cloud background/helper processes. The existing `sshd` entry and its existing bare `sshd` executable identifier were broadened from Linux-only metadata to platform `any` because the same OpenSSH server executable name is platform-neutral; four additional macOS identifiers were added. Existing `zoom-app` and `microsoft-teams` remain application entries, while separate updater entries were added for their privileged/background update components.
- Added 169 net identifier rows. The 50 new entries carry 144 rows (54 `exe_name`, 32 protected `exe_path`, 18 `bundle_id`, 40 `launchd_label`); existing-entry augmentation adds 25 rows (14 `exe_name`, 2 protected `exe_path`, 1 `bundle_id`, 8 `launchd_label`). All new Apple daemon paths are under CAT-61 SIP-protected locations. No writable `/Applications`, user-library, `/Library/Application Support`, `/Library/PrivilegedHelperTools`, Homebrew, or other non-CAT-61 path was added.
- Final core sources contain 578 entries, 1,518 non-alias identifiers, and 805 coverage rows. The source diff is exactly +50 entry rows, +169 identifier rows, and +140 coverage rows, plus the two existing-entry metadata corrections described above.

Evidence and OS-version handling:

- Apple daemon exact `Label`/`Program` pairs came from the real-Mac launchd service inventory already mirrored locally from macOS 27.2.1 observations, with exact paths independently re-checked against that inventory while editing. Older ssh launchd evidence came from the real macOS 10.12 build 16A323 launchd-plist dump (`com.openssh.sshd` -> `/usr/libexec/sshd-keygen-wrapper`); the actual server executable `/usr/sbin/sshd` is the documented wrapper target and is separately path-identified.
- Apple application executable/bundle pairs came from application `Info.plist` evidence and installed-bundle records across current/recent macOS generations, including macOS 26.5/27.0.1 records for newer apps such as Weather, Home and System Settings plus older plist records for long-lived bundle identifiers such as Calendar `com.apple.iCal`, Contacts `com.apple.AddressBook` and Books `com.apple.iBooksX`. Version rename handling is explicit for System Preferences/System Settings.
- Functional wording was corroborated with Apple manual/product/framework documentation where available (for example `mdmclient`, `profiles`, `remotemanagementd`, Contacts/Calendar daemon roles, Mail Send Later, Home remote access, Media Sharing and Video Subscriber Account behavior). Descriptions remain factual and do not make safety verdicts.
- Microsoft evidence came from Microsoft Learn AutoUpdate/msupdate documentation and release-history notes, including the `Microsoft AU Daemon` -> `Microsoft Update Assistant` rename, `msupdate` XPC behavior, and the documented MAU bundle location. Launchd label evidence came from real plist/background-item records and current Homebrew cask metadata; old and current helper labels are both retained.
- Google evidence came from Chromium/GoogleUpdater design/user documentation corroborated by real macOS 15.x/27.x property-list, signing and background-item records for `GoogleUpdater`, plus current/legacy Keystone labels in Homebrew cask metadata. No user or `/Library/Google` path identifier was used.
- Zoom evidence came from a real ZoomUpdater/ZoomAutoUpdater bundle inspection, current Zoom cask launchd/uninstall metadata, and the documented updater daemon service name. Teams updater evidence came from the exact launchd plist (`Label` and `Program`) documented in independent macOS security research and retained in current Teams cask uninstall metadata. Adobe evidence came from Adobe background-process documentation (including the CoreSync/Adobe Content Synchronizer rename) and current Creative Cloud cask launchd/process metadata.
- Empty process-reference pages and memory-only claims were not used. No identifier was copied into the catalog without an exact executable/bundle/label/path observation in the evidence classes above.

Exact per-entry identifiers added for new entries:

- `apple-news`: `macos:exe=News`; `macos:bundle=com.apple.news`.
- `apple-stocks`: `macos:exe=Stocks`; `macos:bundle=com.apple.stocks`.
- `apple-weather`: `macos:exe=Weather`; `macos:bundle=com.apple.weather`.
- `apple-maps`: `macos:exe=Maps`; `macos:bundle=com.apple.Maps`.
- `apple-podcasts`: `macos:exe=Podcasts`; `macos:bundle=com.apple.podcasts`.
- `apple-tv`: `macos:exe=TV`; `macos:bundle=com.apple.TV`.
- `apple-notes`: `macos:exe=Notes`; `macos:bundle=com.apple.Notes`.
- `apple-reminders`: `macos:exe=Reminders`; `macos:bundle=com.apple.reminders`.
- `apple-calendar`: `macos:exe=Calendar`; `macos:bundle=com.apple.iCal`.
- `apple-contacts`: `macos:exe=Contacts`; `macos:bundle=com.apple.AddressBook`.
- `apple-photos`: `macos:exe=Photos`; `macos:bundle=com.apple.Photos`.
- `apple-books`: `macos:exe=Books`; `macos:bundle=com.apple.iBooksX`.
- `apple-home`: `macos:exe=Home`; `macos:bundle=com.apple.Home`.
- `apple-shortcuts`: `macos:exe=Shortcuts`; `macos:bundle=com.apple.shortcuts`.
- `apple-system-settings`: `macos:exe=System Settings`; `macos:bundle=com.apple.systempreferences`; `macos:exe=System Preferences`.
- `newsd`: `macos:exe=newsd`; `macos:path=/System/Library/PrivateFrameworks/NewsDaemon.framework/newsd`; `macos:launchd=com.apple.newsd`.
- `weatherd`: `macos:exe=weatherd`; `macos:path=/System/Library/PrivateFrameworks/WeatherDaemon.framework/weatherd`; `macos:launchd=com.apple.weatherd`.
- `sportsd`: `macos:exe=sportsd`; `macos:path=/usr/libexec/sportsd`; `macos:launchd=com.apple.sportsd`.
- `mapspushd`: `macos:exe=mapspushd`; `macos:path=/System/Library/CoreServices/mapspushd`; `macos:launchd=com.apple.Maps.mapspushd`.
- `mapssyncd`: `macos:exe=mapssyncd`; `macos:path=/System/Library/PrivateFrameworks/MapsSync.framework/mapssyncd`; `macos:launchd=com.apple.Maps.mapssyncd`.
- `destinationd`: `macos:exe=destinationd`; `macos:path=/System/Library/CoreServices/destinationd`; `macos:launchd=com.apple.maps.destinationd`.
- `navd`: `macos:exe=navd`; `macos:path=/System/Library/CoreServices/navd`; `macos:launchd=com.apple.navd`.
- `homed`: `macos:exe=homed`; `macos:path=/System/Library/PrivateFrameworks/HomeKitDaemon.framework/Support/homed`; `macos:launchd=com.apple.homed`.
- `calaccessd`: `macos:exe=calaccessd`; `macos:path=/System/Library/PrivateFrameworks/CalendarDaemon.framework/Support/calaccessd`; `macos:launchd=com.apple.calaccessd`.
- `contactsd`: `macos:exe=contactsd`; `macos:path=/System/Library/Frameworks/Contacts.framework/Support/contactsd`; `macos:launchd=com.apple.contactsd`.
- `dataaccessd`: `macos:exe=dataaccessd`; `macos:path=/System/Library/PrivateFrameworks/DataAccess.framework/Support/dataaccessd`; `macos:launchd=com.apple.dataaccess.dataaccessd`.
- `exchangesyncd`: `macos:exe=exchangesyncd`; `macos:path=/System/Library/PrivateFrameworks/ExchangeSync.framework/Versions/Current/exchangesyncd`; `macos:launchd=com.apple.exchange.exchangesyncd`.
- `exchangenotesd`: `macos:exe=exchangenotesd`; `macos:path=/System/Library/PrivateFrameworks/ExchangeNotes.framework/Versions/Current/exchangenotesd`; `macos:launchd=com.apple.notes.exchangenotesd`.
- `remindd`: `macos:exe=remindd`; `macos:path=/usr/libexec/remindd`; `macos:launchd=com.apple.remindd`.
- `maild`: `macos:exe=maild`; `macos:path=/System/Library/PrivateFrameworks/EmailDaemon.framework/Versions/A/maild`; `macos:launchd=com.apple.email.maild`.
- `mstreamd`: `macos:exe=mstreamd`; `macos:path=/System/Library/PrivateFrameworks/MediaStream.framework/Versions/A/Support/mstreamd`; `macos:launchd=com.apple.mediastream.mstreamd`.
- `itunescloudd`: `macos:exe=itunescloudd`; `macos:path=/System/Library/PrivateFrameworks/iTunesCloud.framework/Support/itunescloudd`; `macos:launchd=com.apple.itunescloudd`.
- `bookassetd`: `macos:exe=bookassetd`; `macos:path=/System/Library/PrivateFrameworks/BookLibraryCore.framework/Support/bookassetd`; `macos:launchd=com.apple.bookassetd`.
- `mediasharingd`: `macos:exe=mediasharingd`; `macos:path=/System/Library/PrivateFrameworks/AMPSharing.framework/Versions/A/Support/mediasharingd`; `macos:launchd=com.apple.amp.mediasharingd`.
- `ampartworkagent`: `macos:exe=AMPArtworkAgent`; `macos:path=/System/Library/PrivateFrameworks/AMPLibrary.framework/Versions/A/Support/AMPArtworkAgent`; `macos:launchd=com.apple.AMPArtworkAgent`.
- `videosubscriptionsd`: `macos:exe=videosubscriptionsd`; `macos:path=/usr/libexec/videosubscriptionsd`; `macos:launchd=com.apple.videosubscriptionsd`.
- `screensharingd`: `macos:exe=screensharingd`; `macos:path=/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd`; `macos:launchd=com.apple.screensharing`.
- `applevncserver`: `macos:exe=AppleVNCServer`; `macos:path=/System/Library/CoreServices/RemoteManagement/AppleVNCServer.bundle/Contents/MacOS/AppleVNCServer`; `macos:launchd=com.apple.screensharing.MessagesAgent`.
- `ardagent`: `macos:exe=ARDAgent`; `macos:path=/System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent`; `macos:launchd=com.apple.RemoteDesktop.agent`.
- `apple-smb-server`: `macos:path=/usr/sbin/smbd`; `macos:launchd=com.apple.smbd`.
- `airplayxpchelper`: `macos:exe=AirPlayXPCHelper`; `macos:path=/usr/libexec/AirPlayXPCHelper`; `macos:launchd=com.apple.AirPlayXPCHelper`.
- `airplayuiagent`: `macos:exe=AirPlayUIAgent`; `macos:path=/System/Library/CoreServices/AirPlayUIAgent.app/Contents/MacOS/AirPlayUIAgent`; `macos:launchd=com.apple.AirPlayUIAgent`.
- `universalcontrol`: `macos:exe=UniversalControl`; `macos:path=/System/Library/CoreServices/UniversalControl.app/Contents/MacOS/UniversalControl`; `macos:launchd=com.apple.ensemble`.
- `mdmclient`: `macos:exe=mdmclient`; `macos:path=/usr/libexec/mdmclient`; `macos:launchd=com.apple.mdmclient.daemon`; `macos:launchd=com.apple.mdmclient.daemon.runatboot`; `macos:launchd=com.apple.mdmclient.agent`.
- `teslad`: `macos:exe=teslad`; `macos:path=/usr/libexec/teslad`; `macos:launchd=com.apple.devicemanagementclient.teslad`.
- `remotemanagementd`: `macos:exe=remotemanagementd`; `macos:path=/System/Library/PrivateFrameworks/RemoteManagement.framework/remotemanagementd`; `macos:launchd=com.apple.remotemanagementd`.
- `profiles`: `macos:exe=profiles`; `macos:path=/usr/bin/profiles`.
- `microsoft-autoupdate`: `macos:exe=Microsoft AutoUpdate`; `macos:exe=Microsoft Update Assistant`; `macos:exe=Microsoft AU Daemon`; `macos:exe=msupdate`; `macos:bundle=com.microsoft.autoupdate2`; `macos:launchd=com.microsoft.update.agent`; `macos:launchd=com.microsoft.autoupdate.helper`; `macos:launchd=com.microsoft.autoupdate.helpertool`.
- `zoom-updater`: `macos:exe=ZoomUpdater`; `macos:exe=ZoomAutoUpdater`; `macos:bundle=us.zoom.updater`; `macos:bundle=us.zoom.ZoomAutoUpdater`; `macos:launchd=us.zoom.updater`; `macos:launchd=us.zoom.updater.login.check`; `macos:launchd=us.zoom.ZoomDaemon`.
- `microsoft-teams-updater`: `macos:exe=TeamsUpdaterDaemon`; `macos:launchd=com.microsoft.teams.TeamsUpdaterDaemon`.

Existing-entry augmentation detail:

- `sshd`: added `macos:exe=sshd-keygen-wrapper`, `macos:path=/usr/sbin/sshd`, `macos:path=/usr/libexec/sshd-keygen-wrapper`, and `macos:launchd=com.openssh.sshd`. The pre-existing `exe=sshd` row was platform-corrected to `any` rather than duplicated.
- `google-update`: added `macos:exe=GoogleUpdater`, `macos:exe=GoogleSoftwareUpdateAgent`, `macos:exe=GoogleSoftwareUpdateDaemon`, `macos:bundle=com.google.GoogleUpdater`, `macos:launchd=com.google.GoogleUpdater.wake`, `macos:launchd=com.google.GoogleUpdater.wake.system`, `macos:launchd=com.google.keystone.agent`, and `macos:launchd=com.google.keystone.daemon`. The description now states that current updater implementations differ by platform and may retain Omaha or Keystone-compatible components.
- `adobe-creative-cloud`: added macOS executables `Creative Cloud`, `Adobe Desktop Service`, `CCXProcess`, `Core Sync`, `Adobe Content Synchronizer`, `Creative Cloud Core Service`, `Creative Cloud Libraries Synchronizer`, `Creative Cloud Content Manager`, `CCLibrary`, and `AdobeIPCBroker`; added exact launchd labels `com.adobe.AdobeCreativeCloud`, `com.adobe.acc.installer`, and `com.adobe.acc.installer.v2`. The existing bundle id and AdobeDesktopService/CCXProcess labels were retained, and the description now states the recent CoreSync/Adobe Content Synchronizer rename.

Skips, collisions, and identifier boundaries:

- Terminal was deliberately skipped. Its own process is a terminal emulator host, while terminal network connections normally belong to child shells/commands; assigning those connections to Terminal would be misleading.
- `ssh-agent` was skipped because it provides local key-agent IPC rather than network service access. Screen Sharing menu/session UI helpers (`ScreensharingAgent` and `SSMenuAgent`) were also skipped as UI/session helpers rather than independently meaningful network endpoints; the server, VNC session server and Remote Desktop agent are catalogued.
- Bare `smbd` collides with the pre-existing Linux Samba entry. Consistent with the collision policy, macOS `smbd` is represented only by the protected `/usr/sbin/smbd` path and exact `com.apple.smbd` launchd label in `apple-smb-server`; no bare executable identifier was added. This means protected-path lookup wins for the real Apple server while a name-only `smbd` remains owned by the existing Samba entry.
- No `exe_path` was added for Google/Microsoft/Adobe/Zoom/Teams helper binaries because their verified locations are in user library, `/Library`, `/Library/Application Support`, `/Library/PrivilegedHelperTools`, or `/Applications`, none of which is a CAT-61 protected catalog location.
- `com.apple.screensharing.MessagesAgent` is an exact label for `AppleVNCServer` even though its name mentions Messages historically; it is not evidence of a Messages network service. `com.apple.mdmclient.daemon.runatboot` is retained although current macOS versions may ship it disabled by default; it is an exact real label.
- No final normalized core `(id_type,value)` ownership collision exists. The unrelated v2fly same-brand domain separation outside the project core remains unchanged.

Coverage rows:

- Added 140 macOS coverage rows: 52 executable-name probes, 18 bundle-id probes, 33 protected-path probes, and 37 exact-case launchd-label probes. Every new Apple app has both executable and bundle-id rows; Apple daemon/tool rows cover executable names where owned plus their protected paths and first exact launchd labels; representative rows cover the reused `sshd`, `google-update`, and `adobe-creative-cloud` entries and all three new third-party updater entries.
- The Zoom coverage intentionally uses `us.zoom.ZoomAutoUpdater` for a bundle-id probe and `us.zoom.updater.login.check` for a launchd-label probe. This avoids ambiguity from the fact that `us.zoom.updater` is both a bundle id and a launchd label.
- A SQLite production-lookup replication of the final rebuilt catalog resolved all 805 coverage rows to their expected owners/display names with zero errors. Path rows were checked through protected-path semantics, bundle rows through bundle-id semantics, and launchd rows by exact case-sensitive value.

Implementation-local validation and catalog artifact:

- Source-level replication of builder lint passed with zero errors after the final edits: 578 entries, 1,518 non-alias identifiers, LF/TSV column shape, required fields, sentence/length limits, forbidden words, categories, HTTPS homepages, icon ids, entry/identifier references, zero normalized core duplicate ownership, and all macOS `exe_path` rows protected/canonical. The rebuilt catalog contains 83 macOS `exe_path` identifiers in total, all in allowed protected locations.
- `cargo fmt --check` and `git diff --check` passed. No command compiling `snm-app` or `snm-app-ui` was run; workspace check/test/build execution is intentionally deferred to external verification.
- The catalog was rebuilt once after final TSV input completion using the already existing prebuilt `target/release/catalog-builder` under `.devin/run-capped.sh`. The builder completed with licence check ok and reported `SRC-PROJECT core entries: 578`, `SRC-PROJECT icon-mapped core entries: 389`, `SRC-PROJECT bounded process aliases: 69`, and `build report: 14291 entries, 63329 identifiers`.
- Final `catalog.sqlite`: schema 2, catalog version 2026-12-19, 14,291 entries (+50), 63,329 identifiers (+169), 13,766,656 bytes (+53,248 from 13,713,408), embedded content SHA-256 `b330d2a8876ebb4716df65dfa065bbf5770f6289389ffee4becf944a63546e1b`. Independent SQLite recomputation produced the same checksum. Size growth remains far below the CAT-81 1 MB budget.
- Final `catalog-ccbysa.sqlite`: schema 2, catalog version 2026-12-19 metadata, 36 entries/identifiers, 65,536 bytes, embedded SHA-256 `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`; independent recomputation matched.
- Exact SQLite/source inspection passed after the rebuild: all 578 core TSV entry rows and all 1,518 non-alias core TSV identifier rows match the rebuilt SQLite multisets; zero core non-alias duplicate ownership rows exist. The only apparent mismatch during inspection was the 69 intentional `process_alias` rows, which are generated from `core-process-aliases.tsv` and therefore correctly excluded from the non-alias comparison.
- Platform honesty: this is Linux-host static evidence, source-level validation, prebuilt-builder output, and SQLite inspection only. No macOS runtime validation, real launchd lookup, GUI smoke, Windows runtime validation, or heavyweight workspace verification was executed by this implementation agent.

#### CB01f-2 finalize verification outcome

- External heavyweight verification passed at `2026-12-19T01:43:22+01:00` in `.devin/verification/CB01f-2.log`: `cargo fmt --check` PASS; `cargo check --workspace` PASS in 2.48s; `cargo test --workspace --no-fail-fast` PASS with aggregate 755 passed, 0 failed, and 6 ignored across 23 targets; and `cargo build --release` PASS in 5m36s. The change-dependent Windows `snm-fw` cross-check was correctly skipped because no firewall/core/daemon source changed. Final cgroup memory peak was exactly 4096 MiB, so the run passed at the enforced cap rather than with headroom.
- The executed workspace tests include `coverage_names_resolve_through_production_catalog_lookup` and the 17 catalog-builder unit tests covering real core-row acceptance, column shape, factual-text limits/forbidden words, HTTPS/category lint, duplicate entries/identifiers, required identifiers, icon ids, protected-path normalization/rejection, bounded process aliases, and schema shape.
- Finalize review did not rerun heavyweight cargo verification. Read-only inspection confirmed exactly 50 added entries, three modified existing entries, 170 identifier tuple additions plus the one intentional `sshd` platform-correction removal for net +169, and 140 added coverage rows. It also confirmed schema 2/catalog version 2026-12-19, 14,291 entries, 63,329 identifiers, 13,766,656 bytes, both embedded checksums by independent recomputation, exact normalized multiset equality for all 578 core TSV entries and all 1,518 non-alias core TSV identifiers, zero normalized core collisions, 83 protected macOS `exe_path` rows, and `git diff --check` PASS.
- Final platform caveat: all evidence is Linux-host compile/test/static/builder/SQLite evidence. The macOS identifiers were derived from recorded real-Mac launchd/plist/bundle evidence and vendor/package documentation, but no daemon or application was executed on macOS in this task; there is no real launchd lookup validation, GUI smoke validation, or Windows runtime validation.

### CB01g-1

Implement the first Windows system batch from `.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md`, reading CAT-60 through CAT-67 and CAT-72 through CAT-81 plus the common CAT-31 through CAT-39 rules. This row covers core OS processes, update/servicing components, and network-using tools at at most about 60 entries.

Required scope:

- Confirm the shared protected-path lint/normalization/wording infrastructure from CB01f-1 is present and correct for Windows separator/case behavior; repair it here if verification shows a gap. Windows runtime lookup lowercases paths.
- Check how `identify.rs` treats a user-writable file named like a system process outside `System32`, including the existing `svchost` special case, and extend that protection only where the same risk applies to new entries. Add negative coverage proving a user-folder `svchost.exe` does not match the protected System32 path.
- Cover the listed core OS, update/servicing, and network-tool programs where verified. Use lowercase `exe_name` values ending in `.exe`; use `exe_path` only for protected System32/SysWOW64/direct-Windows locations and `win_service` only for verified services. Do not repeat services already represented through `svchost.exe`/`win_service` unless the requirements explicitly justify a distinct executable entry.
- Keep both Windows 10 and 11 names where verified, with “on recent versions” wording where appropriate. Record OS versions/evidence types, skipped entries, collisions, and existing-entry reuse.
- Add System32 by-path/by-name coverage rows and rebuild `catalog.sqlite` once at the end.

Verification: builder lint, positive/negative path coverage, collision checks, ordinary external verification, size delta, exact batch report, and compile-only versus runtime-validation caveats.

Implementation report (implementation phase, 2026-12-19):

- Added 40 project-written CC0 Windows entries in three groups. Core OS/session entries: `wininit`, `winlogon`, `csrss`, `smss`, `taskhostw`, `sihost`, `ctfmon`, `dwm`, `fontdrvhost`, `conhost`, `startmenuexperiencehost`, `shellexperiencehost`, `textinputhost`, `backgroundtaskhost`, `applicationframehost`, `securityhealthservice`, `dllhost`, `spoolsv`, `audiodg`, `dashost`, `wudfhost`, `msdtc`, `sppsvc`, `sgrmbroker`, `werfault`, `consent`, `logonui`. Update/servicing entries: `tiworker`, `uso-core-worker` (one entry for `usocoreworker.exe` and `mousocoreworker.exe`), `musnotification`, `msiexec`, `winget`, `microsoft-store`. Network-tool entries: `mstsc`, `rdpclip`, `certutil`, `bitsadmin`, `nslookup`, `netsh`, `w32tm`.
- Reused rather than duplicated the existing `svchost.exe`, `runtimebroker`, `searchhost` (`searchhost.exe`/`searchapp.exe`), `wmiprvse`, `lsass`, `services`, `explorer`, `trustedinstaller-app`, `usoclient`, `wuauclt`, `openssh-client` (`ssh.exe`), and `curl` entries. The reused entries received protected-path additions where CAT-61 permits them; the existing SearchHost entry description now explicitly uses the required “on recent versions” wording for SearchHost/SearchApp.
- Added 110 core identifier rows: 41 lowercase Windows `.exe` names on the new entries (the USO entry has both era names), 62 protected `exe_path` rows across new and reused entries, and 7 verified `win_service` rows. Added 43 bounded lowercase process-alias rows so extension-stripped Windows process names can still resolve when a full executable path is unavailable. No identifier or alias collided with the pre-existing core TSV namespace.
- The 62 catalogued paths normalize to 45 `C:/Windows/System32` descendants, 16 `C:/Windows/SysWOW64` descendants, and one direct-Windows path (`c:/windows/explorer.exe`); all 62 matched the exact filename-relative source paths recorded in the Microsoft-image binary metadata cache after separator/case normalization. Program Files/WindowsApps, SystemApps, WinSxS, servicing, and UUS paths were deliberately not catalogued because CAT-61 does not allow them. Consequently `winget.exe`, `WinStore.App.exe`, `tiworker.exe`, `searchhost.exe`, and `searchapp.exe` are name-only identifiers; `TiWorker` also documents the component-store/servicing location in text rather than claiming a System32 path.
- Verified `win_service` rows are `securityhealthservice`, `spooler`, `msdtc`, `sppsvc`, `sgrmbroker`, `msiserver`, and `trustedinstaller`, all present in the pinned Microsoft Windows Server/IoT service documentation snapshots. These values necessarily overlap generated SRC-MSDOCS documentation entries for the same service names; the project rows are the explicitly required distinct executable entries and are inserted before generated documentation rows. This is not a core-TSV ownership collision.
- Evidence types: Winbindex metadata for Microsoft-distributed Windows image/symbol binaries (paths, file descriptions, machine type, and image-version labels), pinned Microsoft Learn service-documentation snapshots, live Microsoft Learn command/package pages (`msiexec`, `mstsc`, `certutil`, `bitsadmin`, `nslookup`, `netsh`, the Windows commands index for `w32tm`, and the winget overview), the Microsoft Store web entry point, and Microsoft Update/UUS path evidence already collected for this batch. Entry prose is project-written and was not copied from those sources.
- Indexed OS evidence was recorded rather than inferred from memory. Most always-inbox core/tool executables are indexed continuously for Windows 10 1507-22H2 and Windows 11 21H2-26H1. Notable exceptions: `securityhealthservice.exe` starts at Windows 10 1703 in the index; `sgrmbroker.exe` at 1803 and is indexed through Windows 11 24H2; `ssh.exe`/`curl.exe` inbox copies start at 1803; `startmenuexperiencehost.exe` and `mousocoreworker.exe` start at 1903; `textinputhost.exe` starts at 2004; `usocoreworker.exe` is indexed for Windows 10 1903-22H2 but not Windows 11; `musnotification.exe` is indexed for Windows 10 1507-22H2 plus Windows 11 21H2 only; `searchapp.exe` is indexed for Windows 10 2004-22H2 plus Windows 11 21H2, while `searchhost.exe` is indexed for Windows 11 21H2-26H1; `tiworker.exe` has sparse servicing-package index rows for Windows 10 1809/1909/2004/21H2/22H2 and Windows 11 21H2-26H1; `winget.exe` package-image rows appear for Windows 11 22H2-25H2; `winstore.app.exe` rows cover Windows 10 1703-22H2 and Windows 11 21H2-25H2. The 26H1 label is an index label only and is not runtime validation.
- `identify.rs` now generalizes the former `svchost` special case into conservative Windows unexpected-location rules. System32/SysWOW64-only names include the newly catalogued core/service executables and uncommon System32 network tools; UUS is accepted only for `MoUsoCoreWorker`/`wuauclt`, SystemApps only for the packaged shell/search processes, direct Windows/SysWOW64 only for `explorer`, servicing/WinSxS only for `TiWorker`, and servicing only for `TrustedInstaller`. User-tool copies such as `curl.exe` remain outside this warning because legitimate non-system installs are common. Focused positive/negative unit-test cases were added but intentionally not executed in this implementation phase.
- `coverage-names.tsv` gained 113 rows. Every one of the 62 catalogued target paths now has a positive by-path row, the target System32 executables have by-name rows, both USO and Search era names are covered, and one explicit `<no protected-path match>` row proves that `C:\Users\coverage-user\svchost.exe` does not match the protected System32 path. The production coverage harness understands that sentinel without weakening normal positive-row ownership checks.
- Rebuilt the catalog once with the existing prebuilt `target/release/catalog-builder` under `.devin/run-capped.sh`: builder lint and licence check passed; output was 14,331 entries and 63,482 identifiers, with 618 SRC-PROJECT core entries and 112 bounded aliases. This is +40 entries/+153 identifiers over the pre-build artifact. Schema remains 2 and catalog version is 2026-12-19.
- Artifact measurements: `catalog.sqlite` grew from 13,766,656 to 13,840,384 bytes (+73,728, well under 1 MiB). File SHA-256 changed from `e10d90faa0dd85858e19a787dbd74bec9c5ab7bd9bf9a7f045e3d3b5ce79c4ce` to `7a04503ed92e46be47eac3fc2fe0d171dd72b1cc927bfd1c171718072785ec46`; independently recomputed embedded content checksum changed from `b330d2a8876ebb4716df65dfa065bbf5770f6289389ffee4becf944a63546e1b` to `a77b651d01ab512b8396b74839b18bfc160b6f50d668f185586b6fd49bcdad36` and matches the embedded value. `catalog-ccbysa.sqlite` remains 65,536 bytes/36 entries/36 identifiers; its entry/identifier content and content checksum `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304` are unchanged, although file bytes changed because build metadata was regenerated.
- Lightweight implementation-phase checks run here: `cargo fmt --check` PASS after formatting; `git diff --check` PASS; source-level lint found exact column counts, LF endings, length/sentence/HTTPS/category/forbidden-word compliance, no duplicate entries, no protected-path violations, and no core identifier/alias collisions; all 62 catalogued target paths matched binary-evidence paths; coverage simulation against the rebuilt production database resolved all 918 rows (610 name, 101 path, 42 launchd, 164 bundle, 1 negative) with zero errors; both embedded catalog checksums matched independent recomputation; normalized project TSV entry/identifier multisets exactly matched SQLite (618 entries and 1,740 identifiers including aliases).
- Not run here, by design: no `snm-app`/`snm-app-ui` compile, test, clippy, release build, workspace verification, leak/CPU/security gates, or GUI smoke. No real Windows 10/11 install was available and no Windows process/service runtime query was executed. Evidence is therefore compile-time/static builder evidence plus Microsoft binary/package/documentation metadata, not live Windows runtime validation; protected-path matching still explicitly means path-shape matching without a signature check.
- Skipped required programs: none. Every program named for CB01g-1 is represented either by a new entry or an explicitly reused existing entry. Remaining evidence caveat: Winbindex is an index of Microsoft-distributed binaries rather than a first-party live machine inventory, so exact runtime service executable mapping and version presence still need external Windows validation if that becomes available.

Finalize report (finalize phase, 2026-12-19):

- External heavyweight verification in `.devin/verification/CB01g-1.log` passed at 2026-12-19T02:21:56+01:00: `cargo fmt --check` PASS, `cargo check --workspace` PASS in 2.60s, `cargo test --workspace --no-fail-fast` PASS with an aggregate 757 passed/0 failed/6 ignored across 23 test targets, and `cargo build --release` PASS in 5m19s. The change-dependent Windows `snm-fw` cross-check was correctly skipped because no firewall/core/daemon source changed. Final cgroup memory peak was exactly 4096 MiB. The executed tests included production coverage resolution, the hardcoded user-folder `svchost.exe` protected-path negative, Windows location-rule positive/negative unit tests, protected-path normalization/location tests, and catalog-builder lint/schema/icon/collision tests.
- Finalize did not rerun heavyweight verification. Read-only inspection confirmed exact TSV column counts; 918 coverage rows; 618 project entries and 1,740 project identifiers in SQLite; all 40 new entries; 41 lowercase new Windows `.exe` identifiers; the selected 62 protected paths split as 45 System32, 16 SysWOW64, and one direct-Windows path; exact normalized TSV/SQLite equality for those 62 paths; the seven verified service identifiers; no user-copy `svchost.exe` protected-path row; both catalog metadata checksums; and `git diff --check` PASS.
- Final artifact state remains schema 2/catalog version 2026-12-19, 14,331 entries, 63,482 identifiers, `catalog.sqlite` 13,840,384 bytes (+73,728), file SHA-256 `7a04503ed92e46be47eac3fc2fe0d171dd72b1cc927bfd1c171718072785ec46`, and embedded content checksum `a77b651d01ab512b8396b74839b18bfc160b6f50d668f185586b6fd49bcdad36`. The CC BY-SA catalog remains 36 entries/36 identifiers with unchanged content checksum `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`.
- Platform honesty is unchanged: this is Linux-host compile/test/static/builder/SQLite evidence plus Microsoft binary/package/documentation metadata. No real Windows 10/11 runtime inventory, `Get-Process`/`Win32_Service` query, GUI smoke, or Windows/macOS runtime validation was available. Protected-path identity is path-shape evidence without signature validation, and version labels are index/package evidence rather than runtime proof.

### CB01g-2

Implement the second Windows system batch from `.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md`, reading CAT-60 through CAT-67 and CAT-72 through CAT-81 plus the common CAT-31 through CAT-39 rules. This row covers Windows apps, hardware vendor software, and third-party update services at at most about 60 entries.

Required scope:

- Cover the listed Windows apps and vendor/update software only where network visibility and verified identifiers justify inclusion. Verify new Teams, new Outlook, Widgets, hardware-vendor helper, and update-service executable names rather than using memory.
- Use lowercase `exe_name` values ending in `.exe`; use `win_service` for verified services. Do not use `exe_path` for Program Files, AppData, ProgramData, or other writable locations.
- Do not duplicate entries already covered in CB01a-CB01d or CB01g-1. For update services such as Google Update, Edge Update, Mozilla Maintenance, Adobe update services, and Steam Client Service, verify both service and executable identifiers before adding both.
- Keep version-specific Windows 10/11 or classic/new application names on one entry where verified, with “on recent versions” wording where appropriate. Record OS versions/evidence types, skipped entries, collisions, and existing-entry reuse.
- Add representative coverage rows and rebuild `catalog.sqlite` once at the end.

Verification: builder lint, coverage harness, collision checks, ordinary external verification, size delta, exact batch report, and compile-only versus runtime-validation caveats.

Implementation report (implementation phase, 2026-12-19):

- Added 13 project-written CC0 entries in three groups. Windows apps: `windows-widgets` (widgets.exe, widgetservice.exe), `phone-link` (phoneexperiencehost.exe on recent versions, yourphone.exe as the earlier name), `xbox-game-bar` (gamebar.exe, gamebarftserver.exe), `feedback-hub` (pilotshubapp.exe), `windows-copilot` (mscopilot.exe plus the protected System32 path `C:\Windows\System32\Microsoft-Edge-WebView\mscopilot.exe`), and `windows-security` (sechealthui.exe). Hardware vendor software: `intel-driver-support-assistant` (five verified executables plus the DSAService and DSAUpdateService services), `asus-armoury-crate`, `asus-myasus`, `msi-center`, `steelseries-gg`, and `lenovo-vantage`. Third-party update services: `mozilla-maintenance` (maintenanceservice.exe plus the MozillaMaintenance service). Brand icons were reused only where the id already exists in the pack (intel, asus, msi, steelseries, lenovo, mozilla).
- Augmented five existing entries instead of duplicating them: `microsoftedgeupdate` gained the `edgeupdate` and `edgeupdatem` win_service identifiers documented in the pinned Microsoft Learn IoT services snapshot; `microsoft-outlook` gained `olk.exe` for the new Outlook for Windows; `xbox-app` gained `xboxapp.exe` for the earlier Windows 10 era Xbox app; `steam-client` gained the `Steam Client Service` win_service identifier (its steamservice.exe executable was already catalogued); `adobe-updaters` gained the `AdobeUpdateService` win_service identifier. Reused without changes because their required programs are already fully represented: `microsoft-teams` (ms-teams.exe for new Teams), `windows-terminal`, `google-update` (gupdate/gupdatem plus executables), `logitech-g-hub`, `razer-synapse`, `corsair-icue`, `nvidia-app`, `nvidia-container`, `amd-software`, `dell-command-update`, `hp-support-assistant`, `lenovo-system-update`, and `securityhealthservice` (CB01g-1). Windows Security was split honestly: the existing `securityhealthservice` entry keeps the background service while the new `windows-security` entry covers the SecHealthUI.exe dashboard app.
- Evidence types: Winbindex metadata for Microsoft-distributed binaries (paths, file descriptions, machine types, image-version labels); the official Intel Driver & Support Assistant installer 26.2.0.7 downloaded from dsadata.intel.com, whose embedded WiX MSI File and ServiceInstall tables directly yielded the five executable names, the DSAService/DSAUpdateService service names, and their display names; the official ASUS Armoury Crate installer download page/API and installer binary; Microsoft Learn architecture documentation for the new Outlook; winget-pkgs manifests for SteelSeries GG and Intel DSA; official SteelSeries support articles listing SteelSeriesGG.exe, SteelSeriesGGClient.exe, SteelSeriesGGEZClient.exe and SteelSeriesEngine.exe; the official Lenovo Commercial Vantage deployment guide plus corroborating installed-copy records for LenovoVantageService.exe; Mozilla wiki/support documentation for maintenanceservice.exe and the MozillaMaintenance service; the pinned in-repository Microsoft Learn IoT services snapshot for edgeupdate/edgeupdatem; Adobe security bulletin APSB16-21 for AdobeUpdateService; and corroborating public installed-copy/version-resource observations (including the ROG forum service-repair thread, the g-helper open-source service list, file.net/processchecker/systemlookup records, and the DEF CON 33 MSI Center analysis) for ASUS, MSI and Steam service names. Entry prose is project-written and was not copied from those sources.
- Indexed OS evidence was recorded rather than inferred from memory. widgets.exe is indexed for Windows 11 21H2-25H2 only; widgetservice.exe for Windows 11 24H2; phoneexperiencehost.exe for Windows 11 24H2-25H2 while yourphone.exe covers Windows 10 1809-22H2 plus Windows 11 21H2; gamebar.exe covers Windows 10 1703-22H2 and Windows 11 21H2-25H2 while gamebarftserver.exe appears at Windows 11 25H2; pilotshubapp.exe covers Windows 10 1511-22H2 and Windows 11 21H2-25H2; sechealthui.exe covers Windows 10 1703-22H2 and Windows 11 21H2-25H2; mscopilot.exe is indexed for Windows 11 23H2-26H1 at the System32 Microsoft-Edge-WebView path; olk.exe is indexed for Windows 11 24H2-25H2; xboxapp.exe is indexed for Windows 10 1507-22H2 only; ms-teams.exe (already catalogued) is indexed for Windows 11 24H2-25H2. The 26H1 label is an index label only and is not runtime validation.
- `identify.rs` unexpected-location rules were extended only where the same masquerade risk applies: `mscopilot` joined the System32/SysWOW64-only list because its only indexed legitimate location is inside System32, and `sechealthui` joined the SystemApps-only list because the Windows Security app is a fixed system app. The WindowsApps-hosted inbox apps (widgets, widgetservice, phoneexperiencehost, yourphone, gamebar, gamebarftserver, pilotshubapp) were deliberately left out of strict location rules because Microsoft Store apps can legitimately be moved to another drive, so a prefix rule would produce false positives; vendor executables were also left out because custom install locations are legitimate. Focused positive/negative test assertions were added for the two new rules but intentionally not executed in this phase.
- `coverage-names.tsv` gained 29 rows: one by-name row for every new exe_name identifier plus the augmented olk.exe and XboxApp.exe names, and one by-path row for the protected mscopilot.exe System32 path. Coverage simulation against the rebuilt production database resolved all 947 rows (638 name, 102 path, 42 launchd, 164 bundle, 1 negative) with zero errors, and the hardcoded user-folder `svchost.exe` protected-path negative still holds.
- Rebuilt the catalog once with the existing prebuilt `target/release/catalog-builder` under `.devin/run-capped.sh`: builder lint and licence check passed; output was 14,344 entries and 63,526 identifiers, with 631 SRC-PROJECT core entries and 112 bounded aliases. This is +13 entries/+44 identifiers over the pre-build artifact. Schema remains 2 and catalog version is 2026-12-19.
- Artifact measurements: `catalog.sqlite` is now 13,815,808 bytes (pre-build 13,840,384; SQLite page layout fluctuated downward while content grew, cumulative growth across batches remains far below the CAT-81 1 MB budget). File SHA-256 changed from `7a04503ed92e46be47eac3fc2fe0d171dd72b1cc927bfd1c171718072785ec46` to `7997181f85d31505dff9373871cc0fff996bce0b4ae956edf04f40be66734d0c`; the independently recomputed embedded content checksum `a8dadc7833d1fd6f2ddbf18334158a6ae5ccb3eebd8ec323dfb9105552ca6942` matches the embedded value. `catalog-ccbysa.sqlite` remains 65,536 bytes/36 entries/36 identifiers; its content checksum `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304` is unchanged and independently recomputed, although file bytes changed because build metadata was regenerated.
- Lightweight implementation-phase checks run here: `cargo fmt --check` PASS; `git diff --check` PASS; source-level lint found exact column counts, LF-only endings, length/sentence/HTTPS/category/forbidden-word compliance, no duplicate entries, no normalized core identifier or alias collisions, and zero entries missing identifiers; normalized project TSV entry/identifier multisets exactly match SQLite (631 entries and 1,672 non-alias identifiers plus 112 intentional process-alias rows).
- Not run here, by design: no `snm-app`/`snm-app-ui` compile, test, clippy, release build, workspace verification, leak/CPU/security gates, or GUI smoke. No real Windows 10/11 install was available and no Windows process/service runtime query was executed. Evidence is therefore compile-time/static builder evidence plus Microsoft binary/package/documentation metadata, official vendor installer/package evidence, and corroborating public installed-copy observations, not live Windows runtime validation; protected-path matching still explicitly means path-shape matching without a signature check.
- Project-core collisions: none. Every new identifier was checked against the existing core rows before writing and the rebuilt SQLite/source comparison confirms no cross-entry collision inside the project-written namespace. Finalize cross-source inspection found one unavoidable overlap pattern if the required project rows carry the verified Edge Update service identifiers: `edgeupdate` and `edgeupdatem` are also owned by generated `SRC-MSDOCS` service-documentation entries derived from the pinned Microsoft snapshot. Those generated rows were not deleted; the overlap is disclosed rather than counted as a core collision, and existing catalog source ordering/alternative-description behavior determines which description is surfaced first. All other new or augmented identifiers occur only once in the bundled catalog. Skipped or narrowed items: `m365copilot.exe`/`m365copilot_autostart.exe` are not indexed and were not catalogued; the Copilot Store-app executable name could not be verified beyond the indexed mscopilot.exe; the MyASUS and Armoury Crate store-app interface executable names could not be verified, so those entries carry only service/helper identifiers; the MicrosoftEdgeElevationService executable was not separately verified, so only the two documented update-service names were added; NVIDIA/AMD/Logitech/Razer/Corsair/Dell/HP service additions were unnecessary because those entries already carry their verified service or executable identifiers. Every program named for CB01g-2 is otherwise represented either by a new entry, an augmented entry, or an explicitly reused existing entry. Remaining evidence caveat: Winbindex is an index of Microsoft-distributed binaries rather than a first-party live machine inventory, and the vendor service-to-executable mappings rely partly on documented public installed copies, so exact runtime behavior still needs external Windows validation if that becomes available.


Finalize review (returned to implementation, 2026-12-19):

- External heavyweight verification in `.devin/verification/CB01g-2.log` did pass at 2026-12-19T02:52:14+01:00: `cargo fmt --check` PASS, `cargo check --workspace` PASS in 2.47s, `cargo test --workspace --no-fail-fast` PASS with an aggregate 757 passed/0 failed/6 ignored across 23 test targets, and `cargo build --release` PASS in 4m58s. The Windows `snm-fw` cross-check was correctly skipped because no firewall/core/daemon source changed, and final cgroup memory peak was 4023 MiB. This is therefore not a compile/test failure.
- Final review found a substantive scope/evidence gap in the hardware-vendor support-app requirement. The implementation adds Lenovo Vantage and MyASUS as the Lenovo/ASUS support applications and reuses HP Support Assistant, but treats the pre-existing CB01d `dell-command-update` entry as sufficient coverage for “Dell … support apps”. Dell Command Update is explicitly a driver/firmware update utility, not the analogous Dell SupportAssist support application. Public Dell support documentation and corroborating installed-copy/service records identify Dell SupportAssist/Dell SupportAssist Agent and network-visible service components such as `SupportAssistAgent.exe` and `SupportAssist.exe` (with related remediation/data-collection services varying by version). Even if the correct outcome is a narrowed entry or an evidence-based skip, the current report neither catalogues nor even mentions Dell SupportAssist, so the claim that every named CB01g-2 program is represented is not supported.
- Finalize also corrected the collision reporting above rather than hiding it: inside the project-written namespace there are no collisions, but `edgeupdate` and `edgeupdatem` each also exist on generated Microsoft Learn service-documentation entries. Existing deterministic source ordering surfaces `SRC-MSDOCS` before `SRC-PROJECT` for single service lookup, while multi-match/alternative-description paths and the executable identifiers retain project evidence. This overlap follows the CB01g-1 service-documentation pattern and is a documented caveat, not by itself a reason to return the row.
- Read-only inspection otherwise confirmed exact TSV column counts and LF shape, exact normalized project TSV/SQLite multiset equality (631 entries and 1,784 identifiers including the separate 112 process aliases), zero project-namespace cross-entry collisions, all 13 new entries and six augmented identifiers present in source and SQLite, lowercase `.exe` spelling for new executable identifiers, the sole new protected path under System32, 947 coverage rows classified as 638 name/102 path/42 launchd/164 bundle/1 negative with zero unresolved rows, both catalog metadata checksums, and `git diff --check` PASS.
- Because verifying and potentially adding Dell SupportAssist requires new catalog evidence/content, a catalog rebuild, and another external verification round, the row is returned to `in_progress`. The passing verification log must not be treated as final completion evidence until this scope question is resolved and any resulting artifact change is externally verified.

Implementation continuation (Dell SupportAssist scope repair, 2026-12-19):

- Re-reviewed the hardware-vendor support-app scope. `dell-command-update` remains reused only for Dell's driver/firmware update utility; it is not evidence for the separate Dell SupportAssist support application. Dell SupportAssist is now catalogued rather than skipped.
- Identifier evidence came from Dell's current official distribution chain, not memory or a third-party process list. The official `https://downloads.dell.com/serviceability/catalog/SupportAssistInstaller.exe` wrapper (version 5.3.0.3997, SHA-256 `2146aac75dc9c651fd1b78aba31f148ccecf139122eb72fffacdeb9077ea0c1b`) contains the installer that references `SUPPORTASSISTAGENTCATALOG.CAB` and `https://saupdates.dell.com/`; the official catalog cabinet was downloaded from `https://downloads.dell.com/serviceability/catalog/SupportAssistAgentCatalog.cab` (SHA-256 `84e3ca28d0c1d1ac67ac1ee4d574c2c671f8577a9399648858ecf4d2c3b25ca4`) and its embedded `SupportAssistCatalog.xml` selected `serviceability/Catalog/x64/5.3.0.3997/SupportAssist_x64.msi` with published SHA-256 `DB90BFB6D1FC81640701F966D97A6C7985AE79B67F417BD35BB1A9308D41D261`. The downloaded MSI matched that hash exactly (`db90bfb6d1fc81640701f966d97a6c7985ae79b67f417bd35bb1a9308d41d261` lowercase).
- Read-only extraction of the MSI database tables showed a `ServiceInstall` row with service name `SupportAssistAgent`, automatic start, component `Service`; that component's key file is `supportassistagent.exe`, and the `File` table maps it to long filename `SupportAssistAgent.exe` version 5.3.0.3997. The same official MSI `File` table also contains the application executable `SupportAssist.exe` version 5.3.0.3997. These are the two executable identifiers plus the exact internal Windows service name now catalogued.
- The MSI also carries Dell TechHub, Dell Client Management Service/ServiceShell, remote-assistance, OS-recovery, diagnostics, remediation, and Dell Update plugin components. They were deliberately not added as Dell SupportAssist identifiers in this row because they are shared Dell infrastructure or feature-specific helper components rather than identifiers uniquely established as the central SupportAssist application/agent; omitting them is narrower matching, not a claim that those components never use the network.
- Added one project-written CC0 `dell-supportassist` entry with display name Dell SupportAssist, category `update`, official Dell SupportAssist homepage, and existing `brand/dell` icon. Added lowercase Windows executable identifiers `supportassistagent.exe` and `supportassist.exe` plus exact-case source service identifier `SupportAssistAgent` (normalized lowercase by the builder). Added two representative coverage rows for the two executable filenames. No writable Program Files/AppData/ProgramData `exe_path` identifier was added.
- Rebuilt the catalog once for this continuation with the already-built `target/release/catalog-builder` under `.devin/run-capped.sh`; builder lint and licence validation passed. Output is schema 2/catalog version 2026-12-19 with 14,345 entries and 63,529 identifiers (+1 entry/+3 identifiers over the first CB01g-2 build), 632 `SRC-PROJECT` core entries, 1,675 non-alias project identifiers, and 112 bounded process aliases.
- Artifact measurements: `catalog.sqlite` is 13,828,096 bytes, +12,288 bytes over the first CB01g-2 artifact (the total remains well under the CAT-81 budget); file SHA-256 is `25b7066a58224e98b411921e08304c3459ba7e8532888b5507bb5a0c40271851`; independently recomputed embedded content checksum `16bfead7a8215ac0e94c748da84bc207cda73ab97c89ef8c75c349c477d35e35` matches the embedded value. `catalog-ccbysa.sqlite` remains 65,536 bytes with 36 entries/36 identifiers and unchanged independently recomputed content checksum `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304` (file bytes/metadata were regenerated).
- Implementation-local inspection after the rebuild: exact normalized project TSV/SQLite multisets match for 632 entries and all 1,787 identifier rows including the 112 intentional aliases; zero normalized core non-alias cross-entry collisions exist. In the complete bundled catalog, each new Dell identifier has exactly one owner (`dell-supportassist`, `SRC-PROJECT`), so unlike `edgeupdate`/`edgeupdatem` there is no generated-service overlap. `coverage-names.tsv` has 949 rows with zero shape/duplicate/empty-column errors; direct SQLite production-identifier inspection resolves both new executable rows to Dell SupportAssist for Windows, and the service identifier likewise has exactly that one owner. `cargo fmt --check` PASS and `git diff --check` PASS.
- Not run after this continuation, by workflow design: no `snm-app`/`snm-app-ui` compile, workspace test, clippy, release build, GUI smoke, quality gate, or real Windows runtime query. The earlier external verification pass applied to the prior artifact without Dell SupportAssist and is not final evidence for this changed artifact; external verification must rerun. Evidence remains Linux-host static/builder/SQLite inspection plus official Dell installer/catalog/MSI table evidence, not execution on a real Windows 10/11 system.


#### CB01g-2 final verification outcome

- External heavyweight verification after the Dell SupportAssist artifact change passed at `2026-12-19T03:14:27+01:00` in `.devin/verification/CB01g-2.log`: `cargo fmt --check` PASS; `cargo check --workspace` PASS in 0.73s; `cargo test --workspace --no-fail-fast` PASS with aggregate 757 passed/0 failed/6 ignored across 23 test targets; and `cargo build --release` PASS in 0.38s. The change-dependent Windows `snm-fw` cross-check was correctly skipped because no firewall/core/daemon source changed. Final cgroup memory peak was 2248 MiB. The executed tests include `coverage_names_resolve_through_production_catalog_lookup`, `windows_versioned_system_locations_are_accepted_only_where_verified`, and the catalog-builder lint/schema/icon/collision/protected-path tests.
- Finalize did not rerun heavyweight cargo verification. Read-only source/SQLite inspection confirmed schema 2/catalog version 2026-12-19, 14,345 entries, 63,529 identifiers, and `catalog.sqlite` size 13,828,096 bytes (12,288 bytes smaller than the pre-CB01g-2 artifact because the whole SQLite file was rewritten and page packing changed, despite the row growth). File SHA-256 is `25b7066a58224e98b411921e08304c3459ba7e8532888b5507bb5a0c40271851`; independently recomputed content SHA-256 `16bfead7a8215ac0e94c748da84bc207cda73ab97c89ef8c75c349c477d35e35` matches the embedded value. `catalog-ccbysa.sqlite` is 65,536 bytes with 36 entries/identifiers and matching content checksum `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`.
- Exact normalized project TSV/SQLite multisets match for all 632 core entries and all 1,787 project identifier rows (1,675 explicit identifiers plus 112 intentional generated process aliases); zero normalized core non-alias cross-entry collisions exist. The 47 batch identifiers are 30 executable names, 16 Windows services, and one protected executable path. Forty-five have exactly one owner in the complete bundled catalog; the only multi-owner rows remain the disclosed generated `SRC-MSDOCS` overlaps for `edgeupdate` and `edgeupdatem`. `coverage-names.tsv` has 949 unique well-formed rows, including the two Dell SupportAssist executable rows.
- Completion review found no remaining substantive implementation gap. Coverage execution exercises the new executable/path rows through the production catalog harness; `win_service` rows were validated through builder lint plus exact source/SQLite ownership inspection because the coverage harness is process/bundle/path/launchd oriented rather than a Windows service-control-runtime emulation. Evidence remains Linux-host compile/test/static/builder/SQLite evidence plus Microsoft-index metadata, official vendor installer/package/documentation evidence, and corroborating public installed-copy observations. No real Windows 10/11 inventory, `Get-Process`/`Win32_Service` query, GUI smoke, or Windows/macOS runtime validation is claimed. Protected-path matching is path-shape evidence without signature validation; Winbindex version labels such as 26H1 are index labels, not runtime proof; and some vendor service-to-executable mappings still depend on public installed-copy evidence. Shared Dell TechHub/Client Management/remediation/helper components remain deliberately omitted as non-unique or feature-specific components rather than central SupportAssist identity.

### CB06

Implement CAT-46 through CAT-50 from `.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md` after all catalog runtime and batch rows are complete.

Required scope:

- Write `docs/catalog-contributing.md` covering entry shape, identifier verification standards, builder use, lint, coverage tests, categories/icons, collisions, and rebuild/version policy.
- Update README's catalog/offline-documentation section for bundle-id/helper/version matching, metadata fallback honesty, coverage report/export, privacy, and limitations.
- Update REQUIREMENTS.md with an explicit statement that metadata-derived information is informational only and never drives a decision.
- Verify the cumulative catalog size growth is under 1 MB, process lookup cache-miss latency remains under 1 ms where measurable, and metadata worker reads remain under 20 ms per app where measurable. Add or keep focused budget tests/benchmarks where practical.
- Run the relevant existing static/leak/CPU/security/quality/final-quality gates for touched areas. If the QL06-specific final-gate preflight cannot literally run because CB06 is the active final row, adapt/generalize the harness honestly rather than skipping the evidence; do not weaken any gate.
- Produce a final coverage/verification report: entries added per batch, total coverage rows, skipped apps/platforms, unresolved collisions if any, binary-plist evidence, Windows feature evidence, catalog size delta, performance numbers, and remaining platform honesty caveats.

Verification: full ordinary external verification plus the row-specific quality/static/security/resource gates and documentation consistency review. Notes/commit must state exactly which gates ran and which platform/runtime validations remain manual.

### PF02

Implement PF02 from `.devin/task-inputs/performance/01-PERFORMANCE-REQUIREMENTS.md`; read the whole measurement discipline first. This is a correctness-first capture row, not a generic optimization row.

Required scope:

- Verify the exact packet-loop and privileged-helper behavior in the current tree before editing, including batch limits, sleeps, shutdown handling, device errors, and supported capture-handle wait semantics.
- Drain immediately available packets up to a documented fairness bound and wait only when idle. Prefer descriptor/poll/event waiting where the capture API supports it; document any platform fallback timeout honestly.
- Preserve optional capture behavior, shutdown responsiveness, bounded stream reconstruction, passive DNS/TLS correlation, and error handling. Do not spin when idle.
- Add a high-rate network-namespace replay/stress test comparing sent and counted packets/bytes plus kernel/drop counters where available, with DNS/SNI-shaped traffic included.
- Record exact before/after capture idle and loaded wake-ups, CPU, throughput, and drop/loss evidence.

Verification: focused capture/correlation tests, high-rate netns evidence, ordinary external verification, and exact measurements. Notes/commit must distinguish Linux/netns evidence from unvalidated macOS/Windows capture behavior.

### PF03

Implement PF03 from `.devin/task-inputs/performance/01-PERFORMANCE-REQUIREMENTS.md`. Verify the current daemon maintenance loop, shutdown waker, locking, signal handling, and DNS observer hook before editing.

Required scope:

- Remove polling-only shutdown wake-ups where an evented shutdown mechanism can preserve correctness.
- Make maintenance event-driven with the existing DNS observer hook, a slow idle fallback around one second, and a bounded fast burst around 100 ms only briefly after DNS changes.
- Avoid global-state lock acquisition on every idle tick while preserving maintenance/correlation semantics and shutdown reliability.
- Record before/after daemon idle wake-ups per second and CPU. The expected direction is roughly twenty unnecessary wake-ups per second down to about one, but correctness outranks the number.

Verification: focused maintenance/shutdown tests, existing DNS/firewall correlation tests, relevant daemon namespace tests, ordinary external verification, and exact measurements with platform caveats.

### PF04

Implement PF04 from `.devin/task-inputs/performance/01-PERFORMANCE-REQUIREMENTS.md`. Verify every transparent, explicit, and LAN TLS listener accept loop before editing.

Required scope:

- Replace idle non-blocking accept polling with blocking accept plus reliable self-connect shutdown, poll/select with timeout, or an equivalent small evented mechanism.
- Listener shutdown must be prompt without depending on accidental client traffic; no thread may remain stuck indefinitely.
- Preserve TLS feature gating, bind/authorization behavior, forwarded-device semantics, proxy behavior, and error handling.
- Record before/after TLS-enabled idle listener wake-ups and CPU.

Verification: focused accept/shutdown tests, existing TLS integration tests, TLS-feature on/off compile evidence where supported, ordinary external verification, and exact measurements with platform caveats.

### PF05

Implement PF05 from `.devin/task-inputs/performance/01-PERFORMANCE-REQUIREMENTS.md`. This row creates the wake-up regression evidence needed to keep PF02-PF04 honest and then dispositions remaining idle pollers.

Required scope:

- Extend `.devin/check-cpu.sh` or a companion gate with low-overhead wake-up/scheduling-count measurement, preserving existing CPU/RSS measurements.
- Establish steady-state idle baselines for default operation and, where practical, capture/TLS-enabled modes. Handle unavailable kernel accounting honestly rather than silently passing.
- Inspect the named candidate loops in `threat_hits.rs`, `firewall_prompt.rs`, `mdns.rs`, and other top offenders shown by the measurement. Determine which run while idle versus only while their feature is active.
- Fix unnecessary idle polling with event-driven waits where a bounded change is safe. Document legitimate protocol/retry/shutdown waits rather than rewriting them blindly.
- Set a regression budget only after measuring variance; do not make the gate flaky.

Verification: before/after gate output, a written loop-by-loop disposition list, ordinary external verification, and the existing CPU gate still passing.

### PF06

Implement PF06 from `.devin/task-inputs/performance/01-PERFORMANCE-REQUIREMENTS.md`. Profile first; do not guess at memory causes.

Required scope:

- Produce a startup and tab-switch heap/RSS profile using an available low-risk profiler, especially for Scorecard, Connections, Applications, and Network graph.
- Attribute memory as precisely as practical among static embedded data, heap allocations, renderer buffers, row models, caches, database/catalog pages, and allocator retention.
- Inventory Slint renderer features and determine which renderer actually runs on Linux. Compare RSS where selectable and document Windows/macOS consequences before considering feature removal.
- Implement lazy per-tab loading or safe hidden-tab data release only where measurements show material benefit without UI stalls, repeated churn, or broken bounded caches.
- Record before/after startup RSS, tab RSS, hidden RSS, CPU, wake-ups, and binary size.

Verification: heap-profile summary, focused regression coverage for changed cache/tab behavior, ordinary external verification, exact measurements, and Linux/Xvfb-only caveats.

### PF07

Implement PF07 from `.devin/task-inputs/performance/01-PERFORMANCE-REQUIREMENTS.md`. This row is measurement-driven; revert or document negative experiments rather than keeping unproven optimization.

Required scope:

- Verify Cargo per-package profile override semantics before relying on them. Try higher optimization only for measured hot crates if supported, comparing benchmark time, artifact size, build time, and build memory.
- Do not use codegen-units one or fat LTO without proving the 4 GiB memory boundary; negative size/build results must be reported honestly.
- Instrument or profile startup sufficiently to identify non-critical first-paint work. Defer suitable icon/catalog/scorecard/other initialization only when ordering is race-free and user-visible state remains honest.
- Run the existing CPU gate and adblock/scorecard benchmarks before/after. Tighten the CPU budget toward about three percent only if repeated measurements support it.
- Record exact before/after benchmark, CPU, RSS, binary-size, build-time, and build-memory numbers.

Verification: ordinary external verification, focused startup-order regression coverage where practical, exact measurements, and explicit statement whether each experiment was kept, reverted, or deferred.

### RL102

Final v1.0.2 release row. Start only after every CB and PF row is terminal and the working tree is clean. This row exists because the owner explicitly requires the release and release notes after all 1.0.2 tasks are done; do not tag earlier.

Required scope:

- Confirm all prerequisite rows are done and inspect HANDOVER/WORKLOG/commit evidence for the actual completed scope. Do not invent release-note claims.
- Run the final validation appropriate for the release: formatting, workspace check/tests, release build, license/audit checks, packaging/workflow syntax, catalog checksum/version consistency, and any final quality/static/security/resource gates not already satisfied by the completed rows. Use the established external-verification/memory-cap workflow.
- Update the GitHub release notes embedded in `.github/workflows/release.yml` before tagging. They must accurately cover the macOS notification fix, catalog matching/coverage/metadata/batch/documentation work, and the measured performance changes from PF02-PF07. Include honest platform/runtime caveats and asset descriptions. Do not claim macOS/Windows runtime validation that did not happen.
- Verify every version reference remains aligned at 1.0.2, including crates, macOS plist, Windows installer, README/workflow expectations, and catalog metadata where applicable.
- Commit release-note/final documentation updates, tag `v1.0.2`, push the branch and tag, and monitor the GitHub release workflow. If the macOS runner-queue cancellation recurs, rerun only failed/cancelled jobs through the GitHub API as was done for 1.0.1; do not rebuild successful artifacts unnecessarily.
- Verify the published release exists and hash-check every published asset against `SHA256SUMS.txt`. Confirm catalog databases/license texts are present in packaged artifacts where the existing packaging checks support that evidence.
- After release success, merge or fast-forward `main` to the released hotfix state and push it. Preserve the owner's earlier decision not to rewrite the temporary premature main-branch history.
- Record the exact release URL, workflow run ids, asset hashes, validation results, and remaining manual platform-validation requirements in Notes/commit/HANDOVER.

Verification: final heavyweight external validation plus live GitHub workflow/release evidence. This row is complete only when the release is published, assets are verified, main is updated, and the exact release evidence is recorded.

Additional scope clarification: CB01j, CB01k, CB01l, TI-R, and CB07 were inserted before RL102 after the original performance queue. RL102 must not run while any of those rows remain pending/incomplete. Final validation and release notes must accurately include the security/monitoring/network-tool catalog additions, the firewall service-unavailable UX improvement, and the existence/limits of `docs/threat-feed-research.md`; TI-R remains report-only unless the owner separately decides to adopt a feed.

### CB01j

Implement the antivirus/endpoint-security vendor batch from `.devin/task-inputs/catalog/02-SECURITY-NETWORK-CATALOG-REQUIREMENTS.md`, applying SEC-01 through SEC-21 together with the still-applicable existing catalog requirements in `.devin/task-inputs/catalog/01-CATALOG-REQUIREMENTS.md`.

Required scope:

- Extend the existing vendor/product entries listed in SEC-17 instead of duplicating them.
- Add the verified enterprise, consumer/small-business, Linux/server, and management-console agent products from SEC-18 at product level, normally about 40 new entries plus about 20 existing-entry extensions and at most about 60 entry changes.
- Verify every executable, service, bundle, and platform identifier from real installed copies or vendor official documentation as required by SEC-10. Record sources, skipped platforms/products, collisions, generic-name risks, and existing-entry identifier additions in this task detail report.
- Use neutral factual wording exactly within SEC-03/SEC-04 and SEC-19/SEC-20. Security agents must not use protected-path identifiers merely because they are system vendors; SEC-11 applies.
- Add the required positive and negative coverage rows, rebuild `catalog.sqlite` once, update `catalog_version`, and keep batch growth under 150 KiB.
- Preserve SEC-09: these entries are display/catalog information only and must not become scorecard, firewall-prompt, rule, default, or enforcement inputs.

Implementation/verification boundary: the implementation agent must follow the normal phase rules and must not compile `snm-app`/`snm-app-ui`. If the batch would otherwise produce a catalog-only diff whose external verification skips Rust tests, extend `.devin/verify-task.sh` in this row so external verification explicitly runs the catalog builder lint/build validation, production coverage lookup test, focused catalog/identify tests, workspace check, and `.devin/check-static.sh` required by SEC-16. Do not weaken the existing workflow or run those heavyweight checks inside the implementation agent.

Finalize acceptance: no duplicate product entries; all verified identifiers added; builder/coverage/static/external verification passed; exact catalog size/version/checksum and source/skipped-product/collision/generic-name report recorded honestly, including platforms that could not be verified.

#### Implementation batch report (2026-12-19)

Implemented scope:

- Added 28 product-level entries and extended 9 existing entries. Total source additions are 28 entry rows, 212 identifier rows (146 `exe_name`, 36 `systemd_unit`, 14 `win_service`, 10 `bundle_id`, 6 `launchd_label`), and 49 coverage rows (48 positive rows plus the required negative user-copy row). Of the identifiers, 156 belong to new entries and 56 extend existing entries.
- New entries: `microsoft-defender-endpoint`, `cortex-xdr`, `carbon-black-cloud`, `trend-micro-apex-one`, `trellix-endpoint-security`, `trellix-agent`, `symantec-endpoint-protection`, `cisco-secure-endpoint`, `elastic-defend`, `jamf-protect`, `kaspersky-network-agent`, `eset-management-agent`, `webroot-endpoint-protection`, `gdata-total-security`, `gdata-security-client`, `watchguard-endpoint-security`, `comodo-internet-security`, `drweb-security-space`, `drweb-enterprise-agent`, `cylance-protect`, `cylance-optics`, `withsecure-endpoint-protection`, `withsecure-linux-protection`, `trend-micro-security`, `drweb-server-security`, `intego-virusbarrier`, `intego-netupdate`, and `avira-security`.
- Existing entries extended: `bitdefender`, `clamav`, `crowdstrike-falcon`, `eset`, `kaspersky`, `malwarebytes`, `msmpeng`, `sophos-endpoint`, and `windows-security`.
- No existing product entry was duplicated, deleted, or reassigned. No category, icon, runtime code, scorecard input, firewall input, rule input, default-decision input, or enforcement input was added. Security-agent identifiers use names/services/bundles only; no security product received an `exe_path` identifier.
- `.devin/verify-task.sh` now explicitly runs the catalog builder, cumulative catalog consistency gate, production coverage lookup test, focused catalog and identify tests, workspace check, and `.devin/check-static.sh` for CB01j/CB01k/CB01l during the external phase. Those heavyweight commands were not run by this implementation agent.

Exact identifiers added (`exe` is `exe_name`, `service` is `win_service`, `systemd` is `systemd_unit`, `bundle` is `bundle_id`, and `launchd` is `launchd_label`):

New entries:
- `microsoft-defender-endpoint` (19): `windows:exe=MsSense.exe`; `windows:exe=SenseIR.exe`; `windows:exe=SenseNdr.exe`; `windows:exe=SenseCM.exe`; `windows:exe=SenseCncProxy.exe`; `windows:exe=SenseTVM.exe`; `windows:exe=SenseSampleUploader.exe`; `windows:exe=SenseCE.exe`; `windows:exe=SenseTracer.exe`; `windows:exe=SenseDlpProcessor.exe`; `macos:exe=wdavdaemon_enterprise`; `macos:exe=wdavdaemon_unprivileged`; `macos:exe=telemetryd_v1`; `macos:exe=Netext`; `macos:exe=Epsext`; `linux:exe=wdavdaemon`; `linux:exe=mdatp`; `linux:exe=mde_netfilter`; `linux:systemd=mdatp.service`.
- `cortex-xdr` (10): `windows:exe=cytool.exe`; `any:exe=cytool`; `macos:exe=Cortex XDR`; `macos:exe=Cortex XDR Agent`; `macos:bundle=com.paloaltonetworks.traps.securityextension`; `macos:bundle=com.paloaltonetworks.traps.networkextension`; `macos:bundle=com.paloaltonetworks.cortex.agent`; `macos:bundle=com.paloaltonetworks.cortex.app`; `linux:exe=pmd`; `linux:systemd=traps_pmd.service`.
- `carbon-black-cloud` (5): `windows:exe=RepMgr.exe`; `windows:exe=RepCLI.exe`; `any:exe=repcli`; `linux:exe=cbagentd`; `linux:systemd=cbagentd.service`.
- `trend-micro-apex-one` (14): `windows:exe=TmListen.exe`; `windows:exe=NTRtScan.exe`; `windows:exe=TmPfw.exe`; `windows:exe=TMBMSRV.exe`; `windows:exe=TmCCSF.exe`; `windows:exe=TmWSCSvc.exe`; `windows:exe=dsagent.exe`; `windows:exe=ATASAgent.exe`; `windows:exe=TMiACAgentSvc.exe`; `windows:exe=TMESE.exe`; `windows:exe=TMESC.exe`; `windows:exe=iVPAgent.exe`; `windows:exe=TmCoreFrameworkHost.exe`; `windows:exe=tm_netsrv.exe`.
- `trellix-endpoint-security` (3): `windows:exe=mcshield.exe`; `windows:exe=mfetp.exe`; `windows:exe=amcfg.exe`.
- `trellix-agent` (12): `windows:exe=masvc.exe`; `windows:exe=macmnsvc.exe`; `windows:exe=macompatsvc.exe`; `windows:exe=McScript_InUse.exe`; `windows:exe=UpdaterUI.exe`; `windows:exe=mctray.exe`; `windows:service=masvc`; `windows:service=macmnsvc`; `any:exe=masvc`; `any:exe=macmnsvc`; `any:exe=macompatsvc`; `any:exe=Mue_InUse`.
- `symantec-endpoint-protection` (5): `windows:exe=SmcGui.exe`; `windows:exe=ccSvcHst.exe`; `windows:service=smc`; `linux:exe=rtvscand`; `linux:exe=smcd`.
- `cisco-secure-endpoint` (2): `windows:service=CiscoAMP`; `any:exe=ampcli`.
- `elastic-defend` (3): `windows:exe=elastic-endpoint.exe`; `any:exe=elastic-endpoint`; `macos:bundle=co.elastic.systemextension`.
- `jamf-protect` (4): `macos:exe=JamfProtect`; `macos:exe=JamfProtectAgent`; `macos:launchd=com.jamf.protect.daemon`; `macos:bundle=com.jamf.protect.security-extension`.
- `kaspersky-network-agent` (5): `windows:exe=klnagent.exe`; `linux:exe=klnagent`; `windows:service=klnagent`; `linux:systemd=klnagent.service`; `linux:systemd=klnagent64.service`.
- `eset-management-agent` (3): `windows:exe=ERAAgent.exe`; `linux:systemd=eraagent.service`; `macos:exe=ERAAgent`.
- `webroot-endpoint-protection` (1): `windows:exe=WRSA.exe`.
- `gdata-total-security` (4): `windows:exe=avk.exe`; `windows:exe=AVKTray.exe`; `windows:exe=AVKWCtlx64.exe`; `windows:exe=avkcmd.exe`.
- `gdata-security-client` (2): `linux:exe=gdavclientd`; `linux:exe=gdb2bclientd`.
- `watchguard-endpoint-security` (3): `windows:exe=PSANHost.exe`; `windows:exe=PSUAService.exe`; `macos:exe=AgentSvc`.
- `comodo-internet-security` (3): `windows:exe=cmdagent.exe`; `windows:exe=cis.exe`; `windows:exe=cfpconfg.exe`.
- `drweb-security-space` (2): `windows:exe=dwscanner.exe`; `windows:exe=drwupsrv.exe`.
- `drweb-enterprise-agent` (1): `windows:exe=es-service.exe`.
- `cylance-protect` (8): `windows:exe=CylanceSvc.exe`; `windows:exe=CylanceUI.exe`; `windows:exe=CyUpdate.exe`; `windows:exe=CyProtect.exe`; `windows:service=CylanceSvc`; `linux:systemd=cylancesvc.service`; `macos:bundle=com.cylance.CylanceEndpointSecurity`; `macos:bundle=com.cylance.CylanceEndpointSecurity.extension`.
- `cylance-optics` (3): `windows:exe=CyOptics.exe`; `any:exe=CyOptics`; `linux:systemd=cyoptics.service`.
- `withsecure-endpoint-protection` (7): `windows:exe=fsscan.exe`; `windows:service=fshoster`; `windows:service=fsnethoster`; `windows:service=fsulhoster`; `windows:service=fsulnethoster`; `windows:service=wsulavprothoster`; `windows:service=fsulprothoster`.
- `withsecure-linux-protection` (15): `linux:exe=fsanalyze`; `linux:exe=lsctl`; `linux:systemd=f-secure-baseguard-accd.service`; `linux:systemd=f-secure-baseguard-doormand.service`; `linux:systemd=f-secure-baseguard-icap.service`; `linux:systemd=f-secure-baseguard-telemetry.service`; `linux:systemd=f-secure-linuxsecurity-fsicd.service`; `linux:systemd=f-secure-linuxsecurity-scand.service`; `linux:systemd=f-secure-linuxsecurity-lspmd.service`; `linux:systemd=f-secure-linuxsecurity-statusd.service`; `linux:systemd=f-secure-linuxsecurity-webserver.service`; `linux:systemd=fsbg-pmd.service`; `linux:systemd=fsbg-statusd.service`; `linux:systemd=fsbg-updated.service`; `linux:systemd=fsma2.service`.
- `trend-micro-security` (5): `windows:exe=coreServiceShell.exe`; `windows:exe=uiWinMgr.exe`; `windows:exe=uiProtectedBrowser.exe`; `windows:exe=uiseagnt.exe`; `windows:exe=ToolbarNativeMsgHost.exe`.
- `drweb-server-security` (3): `linux:exe=drweb-ctl`; `linux:exe=drweb-configd`; `linux:systemd=drweb-configd.service`.
- `intego-virusbarrier` (8): `macos:exe=virusbarrierd`; `macos:exe=virusbarrierl`; `macos:exe=virusbarriers`; `macos:exe=VirusBarrier`; `macos:bundle=com.intego.virusbarrier.application`; `macos:launchd=com.intego.virusbarrier.daemon`; `macos:launchd=com.intego.virusbarrier.daemon.scanner`; `macos:launchd=com.intego.virusbarrier.daemon.logger`.
- `intego-netupdate` (5): `macos:exe=NetUpdate`; `macos:exe=com.intego.netupdated`; `macos:bundle=com.intego.NetUpdate`; `macos:launchd=com.intego.netupdate.daemon`; `macos:launchd=com.intego.netupdate.installer`.
- `avira-security` (1): `windows:exe=IPMgui.exe`.

Existing entries extended:
- `bitdefender` (14): `windows:exe=bdredline.exe`; `windows:exe=epconsole.exe`; `windows:exe=epintegrationservice.exe`; `windows:exe=epprotectedservice.exe`; `windows:exe=epsecurityservice.exe`; `windows:exe=epupdateservice.exe`; `windows:exe=epupdateserver.exe`; `linux:systemd=bdsec.service`; `linux:systemd=bdsec-daemon.service`; `linux:systemd=bdsec-epagng.service`; `linux:systemd=bdsec-minidump.service`; `linux:systemd=bdsec-osqueryd.service`; `linux:systemd=bdsec-update.service`; `linux:systemd=bdsec-arrakis.service`.
- `clamav` (3): `linux:exe=clamonacc`; `linux:exe=clamdscan`; `linux:exe=clamav-milter`.
- `crowdstrike-falcon` (2): `linux:systemd=falcon.service`; `linux:systemd=falcon-sensor.service`.
- `eset` (2): `linux:systemd=eea.service`; `linux:systemd=efs.service`.
- `kaspersky` (3): `windows:exe=avpui.exe`; `linux:systemd=kesl.service`; `linux:systemd=kesl-supervisor.service`.
- `malwarebytes` (5): `windows:exe=MBCloudEA.exe`; `windows:exe=EAServiceMonitor.exe`; `windows:exe=EATray.exe`; `windows:service=MBEndpointAgent`; `windows:service=EAServiceMonitor`.
- `msmpeng` (1): `windows:exe=MpDefenderCoreService.exe`.
- `sophos-endpoint` (24): `windows:exe=SophosUI.exe`; `windows:exe=SophosUITray.exe`; `windows:exe=McsAgent.exe`; `windows:exe=McsClient.exe`; `windows:exe=SophosHealth.exe`; `windows:exe=SophosFileScanner.exe`; `windows:exe=SophosFS.exe`; `windows:exe=hmpalert.exe`; `windows:exe=SophosNtpService.exe`; `windows:exe=SophosNetFilter.exe`; `windows:exe=SophosLiveQueryService.exe`; `macos:exe=Sophos Endpoint`; `macos:exe=SophosAntiVirus`; `macos:exe=SophosHealthD`; `macos:exe=SophosCleanD`; `macos:exe=SophosUpdater`; `macos:exe=SophosConfigD`; `macos:exe=SophosEventMonitor`; `macos:exe=SophosServiceManager`; `macos:exe=SophosCBR`; `macos:exe=SophosMDR`; `macos:exe=SophosLiveQuery`; `linux:systemd=sophos-spl.service`; `linux:exe=avscanner`.
- `windows-security` (2): `windows:exe=SecurityHealthSystray.exe`; `windows:exe=SecurityHealthHost.exe`.

Identifier evidence matrix (all pages/packages were retrieved or inspected on 2026-12-19 unless otherwise stated). These are evidence types only; no Windows/macOS/Linux runtime execution or runtime support claim is made:

- Microsoft Defender for Endpoint and Microsoft Defender/Windows Security additions: Microsoft Learn vendor documentation, especially the streamlined-connectivity client-process tables at <https://learn.microsoft.com/en-us/defender-endpoint/streamlined-device-connectivity-urls-commercial> (document updated 2026-11-25) and the Windows client-analyzer process list at <https://learn.microsoft.com/en-us/defender-endpoint/data-collection-analyzer>; Microsoft Windows servicing/support material and public installed-copy/version-resource observations for the Windows Security health/tray executables. Evidence covers current Windows, macOS, and Linux agent process names.
- Cortex XDR: Palo Alto Networks Cortex XDR Agent Administrator Guide versions 7.9/8.5/8.7/9.0/9.1, including <https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR/9.1/Cortex-XDR-Agent-Administrator-Guide/Install-the-Cortex-XDR-agent-for-Linux?contentId=D35DTBujP4enfHyVM3i1vA>, <https://docs-cortex.paloaltonetworks.com/r/Cortex-XDR/9.0/Cortex-XDR-Agent-Administrator-Guide/Troubleshooting-Resources-for-Mac?contentId=oG3H8nKCQtcUQ5AFx2boPw>, and the Windows troubleshooting/Cytool pages. Evidence type: vendor documentation for Windows/macOS/Linux processes, macOS extension bundle identifiers, and the Linux `traps_pmd.service` unit.
- Carbon Black Cloud: VMware Carbon Black Cloud Sensor Installation Guide pages including <https://docs.vmware.com/en/VMware-Carbon-Black-Cloud/services/cbc-sensor-installation-guide/GUID-06D2CB73-968A-466E-BD69-B7480CBA800A.html>, Broadcom Carbon Black Cloud Windows Sensor 4.2.0 release notes, and Broadcom/VMware RepCLI documentation at <https://knowledge.broadcom.com/external/article/291756/using-the-repcli-commandline-utility-in.html>. Evidence type: vendor documentation for Windows, macOS/Linux RepCLI, and Linux daemon/service names.
- Trend Micro Apex One: Trend Micro Apex One Service Pack 1 2025 Server online help, “Security Agent Services” / third-party exclusion tables, especially <https://docs.trendmicro.com/en-us/documentation/article/apex-one-service-pack-1-2025-server-online-help-trend-client-program_016>. Evidence type: vendor documentation for Windows process names.
- Trend Micro Security consumer: Trend Micro Help Center articles <https://helpcenter.trendlife.com/en-us/article/tmka-14440/> (`coreServiceShell.exe`), <https://helpcenter.trendlife.com/en-us/article/tmka-11350/> (`uiProtectedBrowser.exe` / UI framework), <https://helpcenter.trendlife.com/en-us/article/tmka-11355> (`uiseagnt.exe`), and <https://helpcenter.trendlife.com/en-us/article/tmka-12278> (`ToolbarNativeMsgHost.exe`). Evidence type: vendor support documentation for current Windows consumer-product processes.
- Trellix Endpoint Security and Trellix Agent: Trellix product documentation, including the Endpoint Security 26.x Windows product guide at <https://docs.trellix.com/docs/trellix-endpoint-security-ens-26-x-product-guide-windows> and Trellix Agent log/service documentation at <https://docs.trellix.com/docs/trellix-agent-logs>. Evidence type: vendor documentation for Windows services/processes and cross-platform agent executable names.
- Symantec Endpoint Protection: Broadcom TechDocs Windows command/service documentation at <https://techdocs.broadcom.com/us/en/symantec-security-software/endpoint-security-and-management/endpoint-protection/all/appendices/windows-commands-for-the-endpoint-protection-clien-v9567615-d19e6200.html>, Linux command reference at <https://techdocs.broadcom.com/us/en/symantec-security-software/endpoint-security-and-management/endpoint-protection/all/symantec-single-agent-for-linux-guide/linux-command-line-reference-v92054576-d33e3.html>, and SEP 14.3.x installation/administration PDFs. Evidence type: vendor documentation for Windows and Linux.
- Cisco Secure Endpoint: Cisco Secure Endpoint User Guide and Quick Start PDFs at <https://docs.amp.cisco.com/en/SecureEndpoint/Secure%20Endpoint%20User%20Guide.pdf> and <https://docs.amp.cisco.com/en/SecureEndpoint/Secure%20Endpoint%20Quick%20Start.pdf>, plus Cisco service/update documentation. Evidence type: vendor documentation for the Windows `CiscoAMP` service and cross-platform `ampcli`; the generic `sfc.exe` name was deliberately not used (collision report below).
- Elastic Defend: Elastic Security 8.19 documentation, especially <https://www.elastic.co/guide/en/security/8.19/endpoint-command-ref.html> and <https://www.elastic.co/guide/en/security/8.19/allowlist-endpoint-3rd-party-av-apps.html>. Evidence type: vendor documentation for Windows/macOS/Linux executable paths and the macOS system-extension bundle id.
- Jamf Protect: Jamf Protect documentation “Installation Files” and “Making Jamf Protect Non-Removable System Extension” at <https://learn.jamf.com/r/en-US/jamf-protect-documentation/Installation_Files> and <https://learn.jamf.com/r/en-US/jamf-protect-documentation/Making_Jamf_Protect_Non-Removable_System_Extension>. Evidence type: vendor documentation for macOS executables, launchd label, and system-extension bundle id.
- Kaspersky Network Agent and Kaspersky Endpoint Security for Linux: Kaspersky Security Center documentation at <https://support.kaspersky.com/help/KSC/14/en-US/3305.htm> and <https://support.kaspersky.com/KSCLinux/15.3/en-US/all-in-one.htm>, plus Kaspersky Endpoint Security for Linux service documentation at <https://support.kaspersky.com/kes11linux/197929>. Evidence type: vendor documentation for Windows/Linux process and service names; macOS was not verified.
- ESET Management Agent and ESET Linux services: ESET PROTECT 13.x installation/administration documentation, including <https://help.eset.com/protect_install/13.1/en-US/component_installation_agent_windows.html>, <https://help.eset.com/protect_install/13.1/en-US/component_installation_agent_mac.html>, and Linux file-structure documentation at <https://help.eset.com/essl/13.2/en-US/file_and_folder_structure.html>. In addition, the official Windows `agent_x64.msi` (57,438,208 bytes, SHA-256 `7803b79348bced617d0d9120d85c035e2a4ff429808a86945133e2ab89db30ec`) was inspected without executing it. Its `F_AgentServiceFile` payload had SHA-256 `73637b83a442a55c48db2289bf1ca17c09500c1ef9ec8c1e7ed63a0055127b87` and PE version resource OriginalFilename `ERAAgent.exe`, ProductName `ESET Management Agent`, FileVersion/ProductVersion `13.3.1192.0`.
- Webroot/OpenText Core Endpoint Protection: OpenText/ Webroot Business Endpoint Protection Admin Guide at <https://docs.webroot.com/jp/ja/business/wsab_endpointprotection_adminguide/Content/ManagingEndpoints/DeployingSecureAnywhereToEndpoints.htm> and endpoint-command documentation. Evidence type: vendor documentation for Windows `WRSA.exe`.
- G DATA Total Security: G DATA consumer online documentation, especially the Backup Extractor file-list examples at <https://www.gdata.de/help-en/tools/BackupExtract/> showing `AVK.exe`, `avkcmd.exe`, `AVKWCtlx64.exe`, and `AVKTray.exe` under `C:\Program Files (x86)\G DATA\TotalSecurity`. Evidence type: vendor documentation for Windows.
- G DATA Security Client for Linux: G DATA Business Solutions manual/reference guide version 14.1 and Linux client log documentation at <https://www.gdata.de/help-en/business/ProblemSolving/LogfilesAndDebugging/logfilesClient/>; the manual documents `gdavclientd`, `gdb2bclientd`, `gdavclient-cli`, and related components. Evidence type: vendor documentation for Linux.
- WatchGuard Endpoint Security: WatchGuard Endpoint Security help, including <https://www.watchguard.com/help/docs/help-center/en-US/Content/en-US/Endpoint-Security/troubleshooting/collect-process-dump-PSAN.html>, Linux troubleshooting, and platform installation documentation at <https://www.watchguard.com/help/docs/help-center/en-US/Content/en-US/common/wg-agent-installation.html>. Evidence type: vendor documentation for Windows and macOS; Linux identifiers were not sufficiently verified for this batch.
- Comodo Internet Security: Comodo Internet Security 12.2 User Guide at <https://help.comodo.com/uploads/helpers/Comodo_Internet_Security_ver.12.2_User_Guide.pdf> and Comodo-operated file-intelligence entries for `cmdagent.exe`/`cfpconfg.exe`. Evidence type: vendor documentation/vendor-operated file intelligence for Windows.
- Dr.Web Security Space and Dr.Web Enterprise Agent: Doctor Web official documentation, including the Windows Security Space 12.0 manual at <https://cdn-download.drweb.com/pub/drweb/windows/workstation/12.0/documentation/drweb-12.0-ss-win-en.pdf> and Enterprise Agent 13.0.1 manual at <https://cdn-download.drweb.com/pub/drweb/esuite/13.0.1/documentation/drweb-13.0.1-esuite-agent-windows-en.pdf>. Evidence type: vendor documentation for Windows.
- Dr.Web Server Security Suite: Doctor Web Unix server documentation version 11.1, including <https://cdn-download.drweb.com/pub/drweb/unix/server/11.1/documentation/drweb-11.1-sss-unix-en.pdf> and the ConfigD command/service documentation. Evidence type: vendor documentation for Linux/Unix `drweb-ctl` and `drweb-configd`.
- Aurora Protect/Focus (Cylance): Arctic Wolf Aurora Endpoint Security setup/administration and platform release documentation, including <https://docs.arcticwolf.com/en/aurora-endpoint-security/aurora-endpoint-security-setup/aurora-endpoint-security-setup-guide/best-practices-for-deploying-aurora-protect-on-windows-virtual-machines/deploy-aurora-protect-on-virtual-machines> and the macOS/Windows/Linux agent configuration documentation. Evidence type: current-vendor documentation for Windows services/processes, Linux units, and macOS bundle identifiers.
- WithSecure Endpoint Protection and Linux Protection: WithSecure support documentation for monitored Windows services at <https://support.withsecure.com/en/support-articles/which-withsecure-elements-agent-windows-services-should-be-monitored-and-running-all-the-time/>, process articles for `fsscan.exe`/hoster services, and Linux Security 64 / Linux Protection administrator guides at <https://support.withsecure.com/userguides/data/pdf/wsls64-adminguide-eng.pdf> and <https://support.withsecure.com/userguides/data/pdf/wslinux-protection-adminguide-eng.pdf>. Evidence type: vendor documentation for Windows services and Linux executables/systemd units.
- Intego VirusBarrier/NetUpdate: official VirusBarrier X9 DMG downloaded from Intego, SHA-256 `c5d2ca3d52a6c8315a6f0f6a78000395159825b45f1c91129885fc332b46341d`, inspected offline without execution. Package metadata/file lists identified VirusBarrier package version 10.9.22/application 10.9.103 (3742), NetUpdate package 10.9.29/bundle 10.9.40 (773), executable names, bundle ids `com.intego.virusbarrier.application`/`com.intego.NetUpdate`, and launchd labels including `com.intego.virusbarrier.daemon`, `.scanner`, `.logger`, `com.intego.netupdate.daemon`, and `.installer`. Evidence type: vendor package inspection on macOS installer data.
- Avira Security: Avira support article “What is Avira in-product Messaging (IPM)” at <https://support.avira.com/hc/en-us/articles/360000807849-What-is-Avira-in-product-Messaging-IPM>. Evidence type: vendor documentation for `IPMgui.exe`; broader current service process names were not verified strongly enough and were not guessed.
- Existing-entry extensions, by product:
  - Bitdefender: GravityZone security-agent installation documentation at <https://www.bitdefender.com/business/support/en/77211-157497-install-security-agents---standard-procedure.html>, BEST Linux service migration documentation at <https://www.bitdefender.com/business/support/en/77211-351976-enabling-best-linux-v7-services-after-an-init-d-to-systemd-os-upgrade.html>, the BEST Linux quick-start guide at <https://www.bitdefender.com/business/support/en/77212-157515-bitdefender-endpoint-security-tools-for-linux-quick-start-guide.html>, and Windows endpoint documentation listing `epconsole.exe`/`epsecurityservice.exe` and related services. Evidence type: vendor documentation for Windows service executables and Linux systemd units.
  - ClamAV: official manual pages <https://docs.clamav.net/manual/OnAccess.html> and <https://docs.clamav.net/manual/Usage/Scanning.html>. Evidence type: vendor documentation for `clamonacc`, `clamdscan`, and `clamav-milter`.
  - CrowdStrike Falcon: CrowdStrike Developer Center container systemd documentation at <https://developer.crowdstrike.com/falcon-sensor/scripts/systemd/docker/> and <https://developer.crowdstrike.com/falcon-sensor/scripts/systemd/podman/>, deployment script documentation at <https://developer.crowdstrike.com/falcon-sensor/scripts/overview/>, and Chef service documentation at <https://developer.crowdstrike.com/falcon-sensor/chef/resources/> documenting service name `falcon-sensor`; public macOS installation/product material at <https://www.crowdstrike.com/en-us/resources/tech-hub/endpoint-security/install-falcon-sensor-for-mac/> was used only for platform context because it does not expose the exact daemon executable name. Evidence type: vendor documentation for Linux service units; no new macOS executable was inferred.
  - ESET: ESET Endpoint Antivirus/Server Security for Linux 13.2 file-structure pages <https://help.eset.com/eeau/13.2/en-US/file_and_folder_structure.html> and <https://help.eset.com/essl/13.2/en-US/file_and_folder_structure.html>, which document `eea.service` and `efs.service`. Evidence type: vendor documentation for Linux systemd units.
  - Kaspersky: current consumer documentation at <https://support.kaspersky.com/kaspersky-for-windows/21.28/faq/13825> for `avpui.exe` and Endpoint Security for Linux service documentation at <https://support.kaspersky.com/kes11linux/197929> for `kesl.service`/`kesl-supervisor.service`. Evidence type: vendor documentation.
  - Malwarebytes/ThreatDown: Endpoint Agent system-component documentation at <https://support.threatdown.com/hc/en-us/articles/7419721172883-Endpoint-Agent-system-components>. Evidence type: vendor documentation for endpoint-agent executables and services.
  - Sophos: Linux process/service confirmation at <https://support.sophos.com/support/s/article/KBA-000007858?language=en_US>, `avscanner` documentation at <https://support.sophos.com/support/s/article/KBA-000008715?language=en_US>, macOS process overview at <https://support.sophos.com/support/s/article/KBA-000004009?language=en_US>, and Linux Server Protection Agent documentation at <https://docs.sophos.com/esg/spl/en-us/help/ServerProtectionAgent/index.html>. Evidence type: vendor documentation for Windows/macOS process names and Linux service/scanner names.
  - Microsoft Windows Security/Defender core: Microsoft endpoint documentation listed above plus Microsoft Windows servicing/support material and public installed-copy/version-resource observations for `SecurityHealthSystray.exe` and `SecurityHealthHost.exe`; `MpDefenderCoreService.exe` is documented in Microsoft Defender antivirus exclusion documentation. Evidence type: vendor documentation plus installed-copy observation for the two health/tray executables.

OS/version evidence summary: no product was runtime-tested on any operating system in this phase. Platform evidence came from the vendor-current documentation or inspectable vendor packages cited above, including Cortex XDR agent-guide versions 7.9 through 9.1, Trend Micro Apex One SP1 2025, Trellix ENS 26.x, Symantec SEP 14.3.x documentation, Elastic Security 8.19, Kaspersky Security Center 14 / KESL 11-15.3 documentation, ESET 13.x documentation and agent 13.3.1192.0 package payload, Comodo 12.2, Dr.Web 11.1/12.0/13.0.1 documentation, Intego X9 package versions listed above, and current Microsoft/Bitdefender/CrowdStrike/Sophos/WithSecure web documentation as retrieved on 2026-12-19. Where a source was explicitly legacy rather than current (notably ESET `esets_daemon`), that limitation is called out in the skipped list instead of treating it as current platform evidence.

Skipped products, skipped platforms, and unverified identifiers:

- Cybereason was wholly skipped. The current product/company transition to LevelBlue and the customer-only nature of the accessible documentation portal did not provide authoritative current Windows/macOS/Linux sensor process names; no installer or installed copy was available.
- F-Secure consumer was wholly skipped. Current installers require the customer portal and the only precise `fshoster32.exe` evidence found was vendor-community discussion rather than formal current vendor documentation. WithSecure business/Linux products are catalogued separately where formal documentation exists.
- McAfee consumer was wholly skipped because no current vendor-official process/bundle documentation or inspectable installed copy was available. Trellix business endpoint/agent products are catalogued separately.
- SentinelOne was not extended beyond the pre-existing Windows identifiers. Public documentation confirmed platform support but not exact current macOS/Linux daemon/service names or the requested Windows service-host/UI names; those documents/installers are customer-portal controlled.
- Norton was not extended beyond the pre-existing identifiers because no additional persistent current service process was verified from formal vendor documentation. `SymSilent.exe` was rejected as a preinstallation/activation utility rather than a persistent network-security process.
- Avast/AVG firewall service `afwServ.exe` is documented by both sibling vendors for their respective products. Because normalized catalog identifiers must have exactly one owner and the same filename cannot distinguish Avast from AVG, it was omitted from both rather than creating a misleading attribution.
- Cisco Secure Endpoint `sfc.exe` was not catalogued because it collides semantically with the Windows System File Checker executable name. The specific `CiscoAMP` Windows service and cross-platform `ampcli` identifier were used instead.
- Additional platform gaps left unverified rather than guessed include Symantec macOS, Kaspersky Network Agent macOS, WatchGuard Linux, Webroot macOS, Dr.Web consumer macOS/Linux desktop variants, Avira macOS and the main current Windows service processes, Carbon Black macOS bundle/service details beyond `repcli`, Trellix Endpoint Security non-Windows variants, and ESET Management Agent Linux executable naming beyond its verified systemd unit. The absence of an identifier means evidence was insufficient; it does not mean the vendor lacks that platform.
- `avast.setup` was not catalogued because it does not end in `.exe`; transient installer-only names, kernel drivers, scripts, browser extensions, mobile apps, and update-installer bootstrapper names were not catalogued as endpoint identifiers.
- CrowdStrike Falcon macOS `falcond` was not added. Public CrowdStrike documentation confirmed macOS sensor installation and the existing bundle identifier, but did not expose the exact persistent daemon executable name outside customer-controlled documentation; no non-vendor process-name claim was used. The Linux container `falcon.service` and host `falcon-sensor.service` names were separately documented and added.
- ESET Linux `esets_daemon` was not added as a current identifier. The exact string is documented in legacy vendor-hosted ESET File/Mail Security manuals such as <https://download.eset.com/manuals/eset_file_security.pdf>, while current ESET Endpoint Antivirus/Server Security 13.2 documentation uses `eea.service`/`efs.service` and component basenames such as `startd`, `scand`, `confd`, `logd`, `updated`, `execd`, `watchd`, and `schedd`. Those current basenames are generic or collision-prone, so only the product-specific systemd units were added; the legacy daemon name was not presented as current evidence.

Collision and generic-name report:

- Final normalized core identifier collision count is zero in both the TSV source and rebuilt SQLite catalog. No `(id_type,value)` key has multiple owners.
- Resolved collisions/ambiguities: `afwServ.exe` omitted because it is shared by Avast and AVG; `sfc.exe` omitted because it is also a Windows system utility; no duplicate product entries were created for existing Avast/AVG/Bitdefender/ClamAV/CrowdStrike/ESET/Kaspersky/Malwarebytes/Microsoft/Norton/SentinelOne/Sophos products.
- Short/generic-name warnings: Linux `pmd` (Cortex XDR, three letters), Windows `cis.exe` (Comodo, three letters before extension), and Windows service `smc` (Symantec, three letters) are retained because they are exact vendor-documented product identifiers and have no in-catalog collision. They remain name-only matches and can theoretically collide with unrelated software outside the catalog. `ampcli`, `cytool`, `mdatp`, `repcli`, `masvc`, `klnagent`, and `lsctl` were collision-checked and have no normalized in-catalog collisions.
- `AgentSvc` (WatchGuard macOS) is vendor-documented and has no in-catalog collision, but it is a relatively generic display name and therefore remains only a name-only catalog match. `avscanner` (Sophos Linux) is also a generic descriptive filename rather than a vendor-specific coinage; it is retained only because Sophos documents that exact command/path and it has no normalized in-catalog collision.

Coverage rows:

- 48 positive rows were added across Windows, macOS, and Linux, covering each platform represented by the new identifiers, plus one negative row: `C:\Users\coverage-user\MsSense.exe` must not receive protected-path wording merely because it shares the Microsoft `MsSense.exe` basename.
- Implementation-local exact ownership inspection of the rebuilt SQLite artifact resolved all 48 positive source rows to the expected entry/display name and found zero errors; the negative row was recognized as the explicit no-protected-path sentinel. The full production coverage lookup test is intentionally deferred to external verification.

Catalog artifact and size evidence:

- Final core source counts: 660 entries, 1,887 identifiers, 112 aliases, 998 coverage rows.
- Final complete catalog build report: 14,373 entries and 63,741 identifiers; licence check ok; builder exit status 0.
- Final authoritative artifact facts below are from the last mandated external-verification builder run, which regenerated the implementation-phase artifact. `catalog.sqlite`: 13,836,288 bytes, schema 2, `catalog_version=2026-12-19`, build date `2026-12-19T12:00:39.740381541Z`, embedded content SHA-256 `6ee0c370d36c66900d5019b87b79b6ff301a8206aae9c299cc621aa5423645a8`, file SHA-256 `706dc1d928589001c914f0fa5d288c47d8aeb359eeefe4dc5b79b8adc1cfc648`.
- `catalog-ccbysa.sqlite`: 65,536 bytes, schema 2, `catalog_version=2026-12-19`, build date `2026-12-19T12:00:39.760952641Z`, embedded content SHA-256 `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`, file SHA-256 `d719af837848a3a636bee43468ae970e6ff586469d6ee8111b5a1f45d35b2bf4`.
- Growth from the HEAD/pre-CB01j artifact (13,828,096 bytes) is 8,192 bytes (8 KiB), below the 150 KiB batch budget. Cumulative growth reported by the final consistency gate is 376,832 bytes since the pre-CB01a batch baseline and 385,024 bytes since the pre-program baseline, still below that gate's 1 MiB limit. SQLite page packing means byte growth is not proportional to row count; the exact entry/identifier/count consistency evidence above is the authoritative content check.
- The final build rewrote `catalog_version` through the builder. Its value remains the date `2026-12-19` because the pre-batch HEAD artifact had also been built on that same UTC date; the exact new build timestamp above distinguishes this final artifact. The builder intentionally uses a UTC date as the documented version format.

Implementation-local validation actually run:

- Final catalog builder completed successfully after the final source edit: 14,373 entries, 63,741 identifiers, licence check ok.
- `.devin/check-catalog-final.sh` PASS: exact TSV/SQLite multisets, schema 2, embedded checksums match, zero normalized duplicate core identifiers.
- Batch coverage source/SQLite ownership inspection: 49 rows, 48 positive identifier rows, 1 negative row, 0 errors.
- `cargo fmt --check` PASS and `git diff --check` PASS.
- No `snm-app`/`snm-app-ui` compile, cargo test, workspace check, clippy/static analysis, release build, GUI smoke, or Windows/macOS runtime validation was run in this implementation phase, as required. Production coverage lookup, focused catalog/identify tests, workspace check, and static analysis are explicitly delegated to the extended external verification script.

#### External verification and finalize review (2026-12-19)

- External verification `.devin/verification/CB01j.log` passed at `2026-12-19T13:06:39+01:00`. Final passing sequence: `cargo fmt --check`; `cargo run -p snm-app --bin catalog-builder` (14,373 entries, 63,741 identifiers, licence check ok); `.devin/check-catalog-final.sh` (schema 2, embedded checksums match, exact project TSV/SQLite multisets, zero normalized duplicate core identifiers); `cargo check --workspace` (1.28 s); production coverage lookup test (1 passed/0 failed); focused catalog tests (28 passed/0 failed/1 ignored); focused identify tests (6 passed/0 failed); `.devin/check-static.sh` clippy warnings-denied PASS (36.47 s); `cargo test --workspace --no-fail-fast` (aggregate 784 passed/0 failed/8 ignored/95 filtered across 24 test-target summaries); `cargo check -p snm-fw --target x86_64-pc-windows-gnu` (1.02 s, compile-only); and `cargo build --release` (3m56s). Final cgroup memory peak was exactly 4096 MiB.
- The first external rounds exposed head-of-branch compile/static issues that preceded this catalog row: the PF07 finalize-only firewall catalog-picker repair partially moved `catalog_entry`; clippy denied `unwrap_or_else(Shutdown::new)`, overlong TLS-proxy parameter lists, a redundant `into_iter()`, and a collapsible nested scorecard `if`. The repair made only semantics-preserving compile/lint corrections: borrow the catalog entry in the picker, use `unwrap_or_default`, group TLS proxy runtime state in one cloneable struct, remove the redundant conversion, and collapse the conditional. Those repairs are included because the mandated CB01j external gates could not compile the workspace otherwise; they do not make catalog data a scorecard, firewall-prompt, rule, default-decision, or enforcement input.
- Finalize read-only inspection independently confirmed exactly 28 added entry rows, 212 added identifier rows (146 `exe_name`, 36 `systemd_unit`, 14 `win_service`, 10 `bundle_id`, 6 `launchd_label`), 49 coverage rows, 156 identifiers on new entries versus 56 existing-entry extensions, zero added `exe_path` identifiers, no forbidden word-boundary terms in added summaries/descriptions, the final artifact metadata/file hashes above, +8,192-byte batch growth, and `git diff --check` PASS. Finalize did not rerun cargo verification, as required.
- Platform honesty remains bounded: identifiers derive from vendor documentation, inspectable vendor packages/installers, or documented installed-copy evidence; no endpoint product was runtime-tested on Windows, macOS, or Linux. The verification evidence is Linux-host compile/test/static evidence plus a Windows `snm-fw` compile check only. No GUI smoke, real Windows/macOS inventory, real launchd/systemd service runtime validation, or enforcement behavior validation is claimed.

### CB01k

Implement the defender-side monitoring/logging batch from `.devin/task-inputs/catalog/02-SECURITY-NETWORK-CATALOG-REQUIREMENTS.md`, applying SEC-01 through SEC-16 and SEC-22 through SEC-27 together with the still-applicable existing catalog requirements.

Required scope:

- Cover verified host/endpoint monitoring, network detection, log/metrics shipping, intrusion-prevention/hardening, and vulnerability-scanner server/agent products from SEC-23, normally about 50 new entries plus extensions where products already exist.
- Use existing `logging` or `system-management` categories as appropriate; do not create categories or icons.
- Use factual collector/alert wording from SEC-24, with no quality or necessity verdicts.
- Verify native executable/service/bundle names per SEC-10 and SEC-12. Add Linux `systemd_unit` identifiers where verified, after confirming whether the production lookup supports the relevant user/system unit form (SEC-26).
- Apply SEC-25 strictly to generic process names such as `agent` and `telegraf`: use a verified service or other specific identifier where available, otherwise skip and report the product rather than creating misleading name-only matches.
- Add required positive/negative coverage rows, rebuild once, update `catalog_version`, and keep growth under 150 KiB.
- Preserve SEC-09 display-only behavior.

Implementation/verification boundary: same as CB01j. The implementation agent must not compile `snm-app`/`snm-app-ui`; external verification must explicitly include builder lint/build validation, production coverage lookup, focused catalog/identify tests, workspace check, and `.devin/check-static.sh` even if the row is otherwise catalog-only.

Finalize acceptance: report exact sources, OS versions/evidence types, skipped generic-name products, skipped unverified platforms, collisions, existing-entry extensions, catalog size/version/checksum, verification results, and platform caveats.

### CB01l

Implement the network/security-testing tools batch from `.devin/task-inputs/catalog/02-SECURITY-NETWORK-CATALOG-REQUIREMENTS.md`, applying SEC-01 through SEC-16 and SEC-28 through SEC-34 together with the still-applicable existing catalog requirements.

Required scope:

- Cover verified native scanners/discovery tools, web-testing proxies, password/wireless testing tools, network utilities, Windows admin tools, and vendor-supported `cloudflared` from SEC-29, normally about 60 entries plus extensions where products already exist.
- Apply the required neutral dual-use sentence to scanner, web-testing, password, and wireless entries (SEC-30), exact PsExec wording (SEC-31), and plain wording for ordinary utilities.
- Exclude credential-stealing, tunnelling/command-and-control, reverse-proxy exposure tools, and script-only tools exactly as SEC-06/SEC-08/SEC-32 require. Record skipped script/generic/Java-only tools individually.
- Extend rather than duplicate existing Nmap, Wireshark, tcpdump, mtr, iperf3, Tor, ngrok, curl, wget, ssh, nslookup, and ncat entries where applicable (SEC-02/SEC-33).
- Verify process names per platform from real installations or official vendor documentation. Pay special attention to launchers/Java process names and very generic names under SEC-07.
- Use `network-tools` category, no new categories/icons, required positive/negative coverage rows, one catalog rebuild, updated `catalog_version`, and under-150-KiB growth.
- Preserve SEC-09 display-only behavior.

Implementation/verification boundary: same as CB01j. The implementation agent must not compile `snm-app`/`snm-app-ui`; external verification must explicitly include builder lint/build validation, production coverage lookup, focused catalog/identify tests, workspace check, and `.devin/check-static.sh` even if the row is otherwise catalog-only.

Finalize acceptance: report exact sources, skipped scripts/generic process names/unverified platforms, collisions and resolution, existing-entry extensions, catalog size/version/checksum, verification results, and platform caveats.

### TI-R

Implement the report-only threat-feed licence research row from `.devin/task-inputs/catalog/02-SECURITY-NETWORK-CATALOG-REQUIREMENTS.md`, applying SEC-35 through SEC-45 exactly.

Required scope:

- Create `docs/threat-feed-research.md` with the required summary table and per-candidate sections for at most 25 candidates.
- Re-check currently restricted abuse.ch/URLhaus/ThreatFox/Feodo, OpenPhish, and Phishunt terms as well as the listed candidate classes. Record retrieval dates and exact upstream links for every licence/terms claim.
- Classify every candidate A/B/C according to SEC-39. If upstream licence terms cannot be established, classify C; never rely on blogs, aggregators, forums, or memory.
- Record redistribution, automated-download, commercial-use, attribution, aggregate-upstream, format/parser fit, size/update frequency, memory/platform-set impact, expiry/false-positive/overlap, and retrieval failures exactly as SEC-38 through SEC-41 require.
- End with the required owner open questions from SEC-43.

Strict boundary: this row is report-only. Do not add feeds, change application/source/catalog code, alter `RESTRICTED_FEED_MARKERS` or `PERMISSIVE_FEED_LICENSES`, download feeds into runtime state, or present legal advice. The report records terms and recommendations; the owner decides.

Verification: inspect that only documentation/task metadata changed, every licence claim has link/date, every candidate has a class, and SEC-45 is satisfied. Ordinary external verification may run its normal formatting/workspace checks, but heavyweight catalog/quality gates are not applicable to this documentation-only row.

### CB07

Close out CB01j through CB01l after all three catalog batches are complete. This row is intentionally small because CB06 already established catalog documentation and final-gate infrastructure.

Required scope:

- Update `docs/catalog-final-report.md` with exact entry/identifier/coverage/size/version/checksum deltas and batch reports for CB01j, CB01k, and CB01l.
- Update `docs/catalog-contributing.md` with the durable rules derived from SEC-02 through SEC-08: extend existing products, neutral dual-use wording, forbidden verdict words, script/generic-name exclusion policy, protected-path limits, excluded credential-theft/C2/tunnelling classes, and verification-source expectations.
- Confirm no catalog-derived information became a scorecard/firewall/rule/default decision input.
- Confirm each batch stayed below the 150 KiB growth budget and record total growth since the pre-CB01j artifact.
- Run or wire the appropriate final catalog quality gate once, reusing/generalizing `.devin/final-quality-gate.sh` rather than duplicating ad hoc commands. Include static/leak/CPU/security/resource evidence appropriate to the existing CB06-mode gate, while making clear that later RL102 remains the release-final gate.
- Do not start TI-R implementation here; TI-R is an independent report row even if it happens before or after this closeout in the sequential queue.

Finalize acceptance: exact gate results, artifact measurements/checksums, documentation diffs, remaining caveats, and confirmation that RL102 is still the only row allowed to tag/release v1.0.2.
