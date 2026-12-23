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
- Push after every completed task to the current task branch with `git -c credential.helper=store push origin <current-branch>`; version 2.0 Assistant work uses `feature/2.0.0`.
- Quality gates QL01-QL05 are intentionally last in the original queue. The TestMon continuation queue ends with QL06. Quality rows must not be marked done while unresolved requirement rows remain pending or in_progress. Rows blocked by unavailable platform hardware must carry exact evidence; `blocked-manual` means implementation artifacts/checklists are complete but runtime validation requires a human on the target platform.
- Assistant 2.0 dependency encoding: AI01-AI09 are the runnable deterministic-assistant sequence. AI-GATE is a manual owner decision row, and AI10+ remain blocked so the loop cannot skip the gate. AI15/AI16/QL07 additionally wait for the AI14 evaluation outcome. Never treat those blocked dependency rows as completed work.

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
| AI01 | Assistant module skeleton, finding and fact types, and local tables | done | 2 | Done: deterministic assistant foundation added with snm-app assistant module layout, typed facts/fact sources/snapshots, subjects/severities/finding ids/kinds/stable keys/playbook references, deterministic ordering/case merge/duplicate consolidation, 200 retained/50 presented constants, additive assistant dismissal/cache/feedback/coverage SQLite schema plus typed local CRUD/prune/logical-size helpers and 90d cache/365d feedback/10MiB constants. facts.rs has types only, findings.rs no rules, playbooks only references, ui_glue intentionally empty; no collectors/UI/model/network/daemon schema/polling/settings mutation. External verification PASS 2026-12-17T18:24:59+01:00: fmt, workspace check, workspace tests 712 pass/0 fail/6 ignored incl focused schema/stable-key/fact-serialization/ordering/case-merge/retention/storage tests, release build 8m10s; Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed; cgroup peak 4096MiB. Linux compile/unit evidence only for dormant app-local platform-independent code; no runtime workflow, help/status surface, GUI smoke, or Windows/macOS validation applies yet; size limit is constant+helper not enforcement, store timestamps are untyped integer seconds, and collectors/cards/rules/settings/review/docs remain AI02-AI09. |
| AI02 | Fact collectors from existing data and deferred-card fact report | done | 2 | Done: pure bounded deterministic assistant fact collectors implemented for already-held firewall status/rules/groups/inbound services/blocked rows/forwarding/device rules/talkers/observations/DNS-bypass/threat hits, adblock status/lists/recent-query aggregates/personal lists, daemon status, TLS inspection status/scopes/flows, scorecard factors/items, and network inventory; deterministic sanitization, scoped SHA-256 keys, time-ordered newest-first row caps, truncation facts, and unavailable-source reporting added with no IPC/network/filesystem/daemon polling/schema/settings/UI runtime wiring. docs/assistant-fact-report.md classifies 20 supported and 24 deferred of 44 cards with exact missing facts/ownership and answers AI-25: AdblockQueryLogEntry conditionally records Linux client_pid/client_process_name/client_exe, so process claims only when those exact fields are present; daemon AUDIT has no read-only IPC and remains an unavailable owner decision. External verification PASS 2026-12-17T20:19:08+01:00: fmt, workspace check, workspace tests 721 passed/0 failed/6 ignored/95 filtered across 23 targets including focused collectors, release build 6m33s; Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed; cgroup peak 2829MiB. Caveats: dormant platform-independent library code only, no assistant workflow/UI/help surface or Windows/macOS runtime validation; bounded status/log evidence can prove positives but not completeness; PB-T03 high-attention/poor-band mapping and PB-R15/N03 device-name fallback need owner wording confirmation; audit exposure, app-local longitudinal stores, exact daemon counters, and additional approved fact sources remain owner decisions. |
| AI03 | Findings for rules and policy playbook group | done | 3 | Done: deterministic dormant rules-policy evaluator implemented PB-R01 PB-R02 PB-R03 PB-R04 PB-R05 PB-R06 PB-R10 PB-R11 PB-R12 PB-R13 and PB-R15 over AI02 fact snapshots; PB-R07 PB-R08 PB-R09 PB-R14 and PB-R16 remain explicitly deferred with missing-fact evidence. thresholds.rs centralizes 30-day-no-hit, 14-day-minimum-age, over-1000-port, 7-day-no-note, and more-than-10-ungrouped defaults; stable keys, prior first-seen reuse, deterministic ordering/deduplication, bounded truncation guards, exact active persistent dismissal suppression for PB-R06/PB-R12, additive assistant_finding_state storage, and 200-finding persistence-cap primitives are implemented. External verification PASS 2026-12-17T21:45:34+01:00 after repair: fmt, workspace check, workspace tests 735 passed/0 failed/7 ignored/95 filtered including 14 focused rules-policy tests, release build 7m00s; Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed; cgroup peak 2843MiB. No UI, model, automatic adjustment, daemon change/polling, or runtime workflow. Linux compile/unit evidence only; unavailable historical/user-intent not_when facts are explicit rather than inferred, bounded evidence cannot prove completeness, and no Windows/macOS runtime validation is claimed. |
| AI04 | Findings for threats, DNS and Adblock, network, and TLS groups | done | 3 | Done: dormant deterministic evaluator implements PB-T03 PB-D01 PB-D06 PB-D07 PB-N01 PB-N02 PB-N03 PB-N04 PB-N05 over AI02 facts; PB-T01 PB-T02 PB-T04-T12 PB-D02-D05 PB-D08 PB-L01-L03 explicitly deferred with exact missing-fact evidence. thresholds.rs centralizes approved/card constants; stable keys, prior first-seen reuse, deterministic ordering/dedup, bounded-evidence caveats, and case-merge compatibility are implemented. External verification PASS 2026-12-17T23:08:12+01:00: fmt, workspace check, workspace tests 748 passed/0 failed/6 ignored/95 filtered incl 13 focused tests, release build 6m10s, cgroup peak 2880MiB; Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed. No UI/model/action/daemon polling/schema/runtime workflow. Linux compile/unit evidence only; no Windows/macOS validation; unavailable user-intent/historical facts are explicit rather than inferred; bounded evidence is not completeness proof. |
| AI05 | Playbook format, loader, lint tool, and initial 44 cards | done | 3 | Done: embedded schema-versioned JSON playbook system implemented for all 44 Part B cards PB-R01-R16/PB-T01-T12/PB-D01-D08/PB-N01-N05/PB-L01-L03 with typed loader/validation, deterministic rendering, AI-100 group labels, adjust target/prefill/action metadata, playbook-lint binary, startup validation, fail-closed production/deferred finding references, and exact golden tests. Wording report: zero prose copyedits or rewrites; byte-for-byte comparison found no differences in titles, severity hints, vars, fires_when, not_when, meaning, why, consequence fields, ordered steps, or adjust sentences; only machine-readable structured adjust metadata was added. External verification PASS 2026-12-18T00:25:14+01:00: cargo fmt --check, cargo check --workspace, workspace tests 756 passed/0 failed/6 ignored/95 filtered across 24 targets including 44-card golden/lint tests, release build 5m20s, playbook-lint pass with 44 cards, cgroup peak 4096MiB; Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed. First external round failed one contradiction-test fixture because the sample omitted a required adjust instruction; repair fixed the fixture and removed an unused import before the final PASS. Caveats: dormant platform-independent Linux compile/unit evidence only; no Review UI, scheduler/trigger, model, automatic adjustment, network access, daemon polling, runtime assistant workflow, GUI smoke, or Windows/macOS validation; adjust targets remain registry names until AI07; contradiction lint is conservative exact-phrase validation rather than semantic proof. |
| HF101 | Port released 1.0.1 hotfix fixes into 2.0 and preserve their constraints | done | 2 | Done: careful no-commit cherry-pick port of v1.0.1 hotfix 808c10d onto feature/2.0.0, preserving AI01-AI05 Assistant exports/playbook validation; no conflict markers or deliberately dropped hotfix hunks. Ported immediate Scorecard chip state and forced refresh, cross-platform catalog/license packaging plus executable-relative lookup before source fallback, lightweight-versus-worker-enriched process identity with distinct fast/enriched cache keys, ureq3/rustls-ring sha2-0.11 socket2-0.6 windows-0.101 mdns-sd-0.23 tray-icon-0.28 x11rb-0.14 signal-hook-0.4 webpki-roots-1.0/netlink migrations, vendored netstat2/systemicons warning fixes, hard-boundary and additive-packaging documentation, plus HF101 verification/static packaging harness. External verification PASS 2026-12-18T01:33:16+01:00: cargo fmt; warning-denying workspace check; warning-denying workspace tests 759 passed/0 failed/6 ignored/95 filtered across 24 targets; warning-denying snm-fw and full-workspace x86_64-pc-windows-gnu checks with available MinGW toolchain; cargo deny check licenses; cargo audit scanning 717 locked dependencies; warning-denying release build 13m12s; HF101 packaging/source checks and staged Linux strace proof that both catalogs resolve through bin/../share/spacenetmon/catalog; cgroup peak exactly 4096MiB. netlink-packet-core remains 0.9 because netlink-packet-sock-diag 0.5 requires that API generation; focused rustls ring deprecation allowances are deliberate and not post-quantum coverage. Caveats: Linux compile/unit/staged-layout evidence only, Windows is cross-compile typechecking not runtime validation, macOS/Windows/FreeBSD packaging is source/CI wiring evidence rather than manual installer execution, no GUI smoke or macOS/FreeBSD runtime validation, FreeBSD remains experimental. |
| AI06 | AI button, badge, Review panel UI, and enable-summaries link | done | 4 | Done: deterministic Assistant review worker/UI glue, AI top-bar button and zero-hidden count badge, side Review panel, exact Last review/No issues found state, severity/context rows, expandable embedded-playbook In plain words/Why/consequence/steps text, bounded non-applying Adjust placeholders, show-more 10+20 up to top 50 with 200 stored findings, focusable labeled controls/Escape close, Settings Assistant placeholder, Enable AI summaries link, and AI06 Xvfb smoke harness. No chat/text input/model/helper/download/editor opening/automatic fix/network/daemon polling was added. Reviews use already-held firewall/adblock/TLS/scorecard/network-inventory data and run on startup, manual Re-run, firewall/adblock availability-or-content-signature changes, and published scorecard signature changes; AssistantReviewThrottle permits at most one start per 60 seconds, coalesces overlapping triggers to one pending highest-priority trigger, and manual Re-run cannot bypass the limit. External verification PASS 2026-12-18T11:08:53+01:00: cargo fmt --check, cargo check --workspace, cargo test --workspace --no-fail-fast 767 passed/0 failed/6 ignored plus 95 filtered, cargo build --release, 1280x720 open/Escape release GUI smoke PASS, Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed, final cgroup peak 1499MiB. Earlier smoke failures were harness synchronization issues only: missing X11 focus for Escape and transient black first-frame capture; repaired without app behavior changes. Finalize added reduced-width harness evidence and ran only the lightweight release smoke, not cargo/workspace verification: PASS with panel ratios 0.8891 open, 0.0000 after Escape, 0.8735 at 700x620, process alive. Caveats: Linux Xvfb evidence only, no real window manager/tray/screen-reader/Windows/macOS runtime; smoke lacks privileged daemons and therefore proves panel/open/close/layout rather than populated production findings; daemon status/audit remain unavailable internal evidence because no read-only IPC or existing GUI polling, TLS cards remain deferred, scorecard facts only appear after legitimate publication, and startup reviews can precede daemon/network cache arrival with follow-up changes throttled. AI07 editors/prefill, AI08 settings data controls, and AI09 dismissal/feedback/docs remain future rows. |
| AI07 | Adjust flow into existing editors with preview | done | 2 | Done: typed assistant::adjust registry and typed plans for all 19 playbook adjust targets; deterministic FactMap prefill uses only declared prefill_keys plus declared actions. Review buttons now route into existing firewall rule edit/draft, forwarded-device preview draft/quarantine preselection, adblock personal unsaved drafts/list highlight, TLS unsaved exclusions, network-device details/graph highlight, scorecard details, and app details with runtime staleness or unknown-target disabled/error paths; no automatic apply, save, daemon mutation, or generated-text input. Immediate-apply firewall default-policy/control/service plus DNS resolver/encrypted/bypass surfaces and missing specialized group/expired editors are navigation-only and documented honestly. External verification PASS 2026-12-18T12:11:52+01:00: cargo fmt --check, cargo check --workspace, cargo test --workspace --no-fail-fast aggregate 779 passed/0 failed/6 ignored/95 filtered across 24 targets including focused adjust mapping/prefill/negative tests, cargo build --release 6m48s; Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed; cgroup peak 4096MiB. Caveats: Linux compile/unit evidence only, no AI07-specific GUI smoke or Windows/macOS runtime validation; navigation-only immediate-apply and missing-specialized editors remain future editor-redesign work. |
| AI08 | Assistant settings category, restore, retention, and reset | done | 4 | Done: Settings category 7 Assistant implemented with persisted default-on Review gating, default-off future-model preference, honest disabled/not-yet-available Download and Remove placeholders/status, validated Threads (1..available parallelism) and Idle-unload seconds (default 60), About-model disclosure, local-data usage/count status, Restore dismissed, and six-second confirmed assistant-only reset. assistant::settings/store add persisted keys, restore all dismissal rows, transactionally clear only the five assistant-local tables, and enforce cache 90-day, feedback 365-day, and deterministic 10 MiB logical-content bounds at startup, daily UI maintenance, and review completion in cache/feedback/coverage/finding-state/least-persistent-dismissal order. Review off blocks startup/state/manual queueing, clears pending triggers, hides stale rows/badge, and discards an already-running result; reset refuses while a review is writing state and preserves settings/history/firewall/scorecard/user data. Help, REQUIREMENTS.md, and HANDOVER.md document the on-device/no-upload boundary. No helper, model runtime/package/download, network request, telemetry, chat, or automatic fix was added. External verification PASS 2026-12-18T13:21:14+01:00: cargo fmt --check, cargo check --workspace, cargo test --workspace --no-fail-fast aggregate 786 passed/0 failed/6 ignored/95 filtered across 24 targets including focused settings persistence/range, restore/reset isolation, retention, 10 MiB eviction, and settings-index regression tests, cargo build --release 7m06s, Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed, cgroup peak 4096MiB. The first external round failed the oversized-cache eviction assertion (10 rows evicted instead of 1); repair corrected the bounded deletion behavior and the rerun passed. Finalize did not rerun cargo verification; lightweight release-only Xvfb evidence PASS with the existing review smoke ratios 0.8891 open/0.0000 Escape/0.8735 at 700x620 and temporary Settings navigation captures showing category 7 Review, model placeholders, About model, and local-data panels at 1280x720 plus nonblank/noncrashing 700x620 rendering. Caveats: Linux compile/unit and bare Xvfb evidence only, no real window manager/tray host/screen reader/Windows/macOS runtime validation, captures prove rendering/navigation rather than every control interaction, the 700px layout intentionally requires horizontal scrolling so right-side Idle-unload/text is clipped until scrolled, Threads/Idle values have no runtime effect until the future helper, model packaging/hash/download remains AI12, and dismissal/feedback/coverage UI plus full deterministic-assistant docs remain AI09. |
| HF102 | Merge released 1.0.2 mainline into 2.0 before assistant continuation | done | 2 | Done: real merge of released 1.0.2 mainline c74e09eba07049e51c5b4de06064ad30ae084216a84f5a381f2a217ff3a35ce9 into feature/2.0.0 completed; no cherry-pick and AI09 remains pending. Preserved AI01-AI08 assistant modules/review throttling/settings/local-data controls/adjust plans/tests/docs plus 2.0 queue/worklog/automation while importing macOS notification initialization, Settings About/changelog, clearer protection-service-unavailable UX, schema-2 catalog/matching/report/metadata fallback, report-only threat-feed research, PF02-PF07 capture/daemon/TLS/NFQUEUE/mDNS/memory/startup behavior, first-run feed seeding schedule, docs and additive packaging. Semantic conflict resolution kept Assistant category 7 and About category 8, async local non-mutating Assistant review, lightweight/enriched identity and deferred catalog/shared matcher/hidden-rendering boundaries; hotfix CB/PF/RL row state, worklog entries, verification logs, generated measurements/baselines and publication evidence intentionally excluded. External verification PASS 2026-12-19T22:38:00+01:00: fmt; warning-denying workspace check 51.96s; workspace tests aggregate 872 passed/0 failed/8 ignored/95 filtered; warning-denying snm-fw and full workspace x86_64-pc-windows-gnu checks; cargo deny licenses; cargo audit 717 dependencies; warning-denying release build 8m12s; catalog gate PASS schema 2 with 14,464 entries/64,144 identifiers, checksums and exact TSV/SQLite multisets; focused coverage/catalog/identify/assistant tests 1+29+6+86 passed; playbook lint 44 cards; Xvfb assistant smoke PASS ratios 0.8890 open/0.0000 Escape/0.8734 reduced at 700x620; cgroup peak exactly 4096MiB. Finalize did not rerun compilation; targeted ./.devin/check-hf101-hotfix.sh PASS packaging/source plus staged Linux strace executable-relative lookup for both catalogs, and verify-task now wires that harness. Caveats: Linux compile/unit/staged/Xvfb evidence only, Windows cross-compile not runtime, no manual Windows/macOS/FreeBSD installer or macOS runtime validation, Xvfb lacks real tray/window manager/screen reader, 1.0.2 performance numbers not remeasured here. |
| AI09 | Dismissals, feedback, coverage, and deterministic-assistant docs | done | 2 | Done: deterministic Assistant dismissal/feedback/coverage/docs completed. Expanded cases expose Dismiss once/30 days/always for exact stable kind+subject keys and local thumbs; merged cases transactionally write every current key, hide immediately, and queue a throttled review. Review persists first-seen state and cumulative kind-only coverage before filtering, consumes once only after completed absence, applies strict 30-day expiry, reports hidden counts, and shows unanimous/mixed merged feedback. Added transactional batched store writes, focused tests, panel Help/show_help_details 100, docs/assistant.md, README/REQUIREMENTS/help updates, THIRD-PARTY.md, and current AGENTS architecture wording; no model/helper/network/telemetry/chat/automatic mutation. External verification PASS 2026-12-19T23:32:58+01:00: cargo fmt --check, cargo check --workspace 40.81s, cargo test --workspace --no-fail-fast aggregate 877 passed/0 failed/8 ignored/95 filtered including focused persistence/scope/expiry/once/hidden-state/coverage/merged-feedback/source-wiring tests, cargo build --release 8m01s, Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed, cgroup peak 4012MiB. Finalize did not rerun compile/tests; git diff --check PASS and lightweight release Xvfb smoke PASS ratios 0.8856 open/0.0000 Escape/0.8694 at 700x620 with process alive. Caveats: Linux compile/unit/Xvfb evidence only, no real window manager/tray host/screen reader or Windows/macOS runtime; smoke had no populated daemon-backed finding case so it did not visually/end-to-end exercise Dismiss/thumbs; PB-R06/PB-R12 evaluator-level persistent-dismissal not_when suppressions intentionally create no coverage occurrence; optional model path remains unimplemented behind AI-GATE. |
| AI-GATE | Owner decision gate for optional model continuation | done | 0 | Owner decision 2026-12-20: do both. Expand the deterministic no-model playbook first through AI15 then implement and evaluate the optional local model path AI10-AI14. AI16 and QL07 remain blocked until the model evaluation and owner meaning decision so final documentation and quality gate run once. |
| AI15 | Playbook batch 2 growth toward 150 cards | done | 6 | Done: owner approval 2026-12-20 covered all 106 batch-2 cards verbatim with no edits or deferrals. Embedded cards.json is byte-identical to approved batch2-merged-candidate.json (150 cards; sha256 9382d1b171cd236874a1ddfc452c53b9b1d5c21010f731c364009f7bcb27aacf) and golden-renders.txt is byte-identical to the approved merged renders (sha256 da82efac79ef8487479791f8654dbb19422bd7399dda14513b087610f72a68c3); no approved wording changed and no implementation-required wording deviation was needed. Deterministic evaluators cover every batch-2 kind across firewall/rules, scorecard/threat visibility, DNS/adblock, network inventory, and TLS, with positive/negative/not-when fixtures, exact prefill keys, aggregate DNS attribution, and truncation-aware suppression; 126 kinds are implemented and the original 24 remain deferred. Capacity constants are centralized in snm-core (100 firewall blocked rows, 500 DNS query rows, 512 network devices, 256 TLS scopes); raw pre-truncation DNS row count and forwarding capacity facts were added; no daemon schema change, daemon polling, network access, model code, or automatic mutation. External verification PASS 2026-12-20T19:06:55+01:00: cargo fmt --check, cargo check --workspace 2.70s, cargo test --workspace --no-fail-fast aggregate 901 passed/0 failed/8 ignored/95 filtered across 25 test-result targets, cargo check -p snm-fw --target x86_64-pc-windows-gnu 42.64s, cargo build --release 13m32s, playbook-lint passed 150 cards, cgroup peak exactly 4096MiB. Earlier external failures (borrow/move compile, temporary lifetimes, broad-block matching, merged forwarded subject, stale dismissal expectations) were repaired before final PASS. Caveats: Linux compile/unit evidence only; Windows cross-compile is not runtime validation; no Windows/macOS runtime, GUI smoke, desktop/tray/screen-reader, or namespace runtime validation; capacity equality is retained-row cap visibility rather than completeness proof; dedicated quality gates remain later QL rows. AI10-AI14 dependency bookkeeping is released without implementing model work. Finalize added only the narrow .gitattributes whitespace exception required by the byte-exact golden fixture; git diff --check, verify-task bash syntax, JSON parsing, and approved byte comparisons then passed. |
| AI10 | Assistant helper crate, binary, IPC, lifecycle, and no-network isolation | done | 2 | Superseded, code removed in DT02. Original completion evidence preserved in git history. Done: Assistant helper process boundary completed. Added snm-ai workspace crate and spacenetmon-ai default binary with bounded 64 KiB JSON-lines hello/rewrite/result/error protocol, unknown-field tolerance, protocol errors for malformed/unknown/oversized input, source-plus-target build-id handshake, lazy one-client lifecycle, missing/corrupt GGUF placeholder preflight before spawn, explicit engine-unavailable response for structural placeholders, idle/parent-exit termination, lower priority, CPU-minus-one thread cap, minimized/hidden new-work gate, timeout backoff, reserved AI55 auto-disable wrapper, Linux seccomp/macOS Seatbelt/audit-only platform isolation, binary-only runtime enforcement preserving AI-18, explicit dependency-network audit, installer/release packaging, and honest Settings/help/README/REQUIREMENTS/docs text. No inference, tokenizer, prompt pipeline, model package/download/removal, masking, validation, cache, production rewrite caller, or automatic general mutation. External verification PASS 2026-12-20T20:28:09+01:00: cargo fmt --check, cargo check --workspace 37.19s, cargo test --workspace --no-fail-fast aggregate 922 passed/0 failed/8 ignored/95 filtered across 29 test-result targets including 8 snm-ai library, 5 helper binary unit, and 6 process integration tests for malformed/unknown/oversized input, placeholder states, build mismatch, kill containment/restart, idle exit, and parent exit, cargo build --release 8m13s, Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed, and check-ai10-helper PASS covering no-network dependency/source audit, packaging assertions, and x86_64 Windows/macOS/FreeBSD small cross-checks while unavailable aarch64 targets skipped; cgroup peak exactly 4096MiB. Implementation-phase small-crate checks/clippy had also passed. Finalize updated only handover/task documentation and ran git diff --check plus shell syntax checks PASS, without rerunning compilation/tests. Caveats: Linux compile/unit/process evidence only; cross-compile is not Windows/macOS/FreeBSD runtime or installer validation; macOS Seatbelt compile-only; Windows/FreeBSD/other unsupported platforms audit-only; seccomp is not a filesystem/MAC proof and cannot prove inherited descriptor state; aarch64 cross-checks unavailable. Optional model functionality remains later AI11-AI14 work. |
| AI11 | candle quantized T5 inference, tokenizer, prompt, and decoding | done | 3 | Superseded, code removed in DT02. Original completion evidence preserved in git history. Done: separate snm-ai-helper crate owns spacenetmon-ai runtime/isolation and candle-only CPU quantized-T5 inference; snm-ai remains the small app-linked protocol/client/preflight library. Added exact pins candle-core/candle-nn/candle-transformers 0.11.1 and tokenizers 0.23.2 with tokenizer defaults minimized and no hf-hub or native tokenizer build dependency, fixed plain-v1 prompt, 300 input/96 output token caps, greedy deterministic decoding, repetition guard, input_rejected for unsupported input or over-2-percent unk tokens, three-file structural package preflight, and pinned FLAN-T5-small shape checks. C2 probe evidence: google/flan-t5-small revision 0fc9ddf78a1e988dac52e2dac162b0ede4fd74ab is Apache-2.0; tokenizer.json is the same upstream revision artifact under those model-card terms and the Rust tokenizer crate is Apache-2.0; candle tensor-tools quantization succeeded and candle 0.11.1 loaded the gated-gelu/untied GGUF; Q6_K 78,221,472 bytes sha256 7ec547cb611d7012fda8371f258da95717ee2af96bb9dbda694064d4bcf8dcb6, Q8_0 81,851,552 bytes sha256 28db9fc60e79d845fae427a41784e5e0fd4844315ab9b304c92f40e1f68c0fff, with source hashes/sizes in docs; probe unknown-token count was zero; a 638-token over-512 input hit the 96-token cap in about 1.65 s, peaked at about 242 MiB RSS, and repeated text, motivating the 300-token cap and guard; short-input Q6_K load was about 99 ms, 23 tokens about 84 ms, RSS about 199 MiB. External verification PASS 2026-12-20T21:35:52+01:00: cargo fmt --check, cargo check --workspace 0.84s, cargo test --workspace --no-fail-fast aggregate 935 passed/0 failed/9 ignored/95 filtered across 31 test-result targets including focused prompt/tokenizer/config/greedy-decoding and helper-process tests, cargo build --release 11m55s, helper/no-network audit PASS, x86_64 Windows/macOS/FreeBSD helper cross-checks PASS, aarch64 Linux/macOS cross-checks skipped because targets unavailable, cgroup peak exactly 4096MiB; the initial external greedy-decoding unit failure was repaired before final PASS. Finalize measured Linux release spacenetmon-ai at 5,434,360 bytes and updated handover/task documentation only. Caveats: Linux compile/unit/process evidence only; cross-compile is not Windows/macOS/FreeBSD runtime or installer validation; macOS Seatbelt compile-only; Windows/FreeBSD audit-only network protection; Linux seccomp is not filesystem/MAC or inherited-descriptor proof. No model package/download/manifest, masking, validation, cache, production rewrite caller, evaluation, or user-visible rewrite feature exists; real-model ignored tests/evaluation remain AI14. |
| AI12 | Model quantization tooling, package, release asset, download, and removal | done | 3 | Superseded, code removed in DT02. Original completion evidence preserved in git history. Done: reproducible optional model packaging, release hosting, explicit download, verification, and removal completed. Added maintainer-only tools/quantize-model.sh plus pinned copied candle tensor-tools 0.11.1 with deterministic tensor/metadata ordering, exact pinned upstream source sizes/hashes, models/SOURCES.md reproducibility and Apache-2.0 license review, Q6_K artifact 78,221,472 bytes sha256 736c9092ee98fc5c8e14c3b5c0fefe63dd3e319e638ec23a2bcd659a285c83e7, and Q8_0 artifact 81,851,552 bytes sha256 103a1599f67e3a8669aa330ce3ff616c52b14fb760ba1b680972e661b515b317. The v1 package contract has model.gguf, tokenizer.json, config.json, MODEL-NOTICE.txt with full Apache-2.0 text plus Copyright 2022 The T5X Authors., quantization modification statement and upstream link, and manifest.json; root models.json compiles exact URLs/sizes/hashes and total 80,660,980 bytes. Assets are hosted only under GitHub tag model-flan-t5-small-q6k-v1; finalize confirmed all five uploaded asset names/sizes/SHA-256 digest metadata match exactly without downloading the model. Added snm-ai exact ModelIntegrity preflight and snm-app model_package state machine: explicit Settings download only after rendered source/size consent, existing ureq, hidden staging, .part resume/restart, cancellation/progress, per-file SHA-256 verification before atomic rename, exact file-set/manifest verification, staged package replacement with rollback attempt, missing/incomplete/installed/corrupt status, and bounded removal that disables only the model while deterministic review remains available; the helper never downloads. Settings/help/README/REQUIREMENTS/docs/THIRD-PARTY/AGENTS now distinguish package installation from the still-absent masking, validation, cache, evaluation, production rewrite caller, and user-visible rewrite feature. External verification PASS 2026-12-20T23:08:28+01:00: cargo fmt --check, cargo check --workspace 37.22s, cargo test --workspace --no-fail-fast aggregate 942 passed/0 failed/9 ignored/95 filtered across 31 test-result targets including focused contract/hash/manifest/local-mock-download/resume/cancel/atomic-replace/remove and helper-preflight tests, cargo build --release 7m46s, Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed, check-ai10-helper PASS including no-network audit and x86_64 Windows/macOS/FreeBSD helper cross-checks with aarch64 unavailable, quantize validate-only PASS, locked tensor-tools cargo check PASS, cgroup peak exactly 4096MiB. The first external round failed only the new corruption unit test because its shorter replacement hit size verification before the intended SHA-256 branch; repair used same-length different bytes and the rerun passed. Finalize did not rerun compilation/tests or a real model download; lightweight local package hash/size comparison, exact GitHub release metadata comparison, and git diff --check passed. Caveats: Linux compile/unit/mock-server evidence only; helper cross-checks are not Windows/macOS/FreeBSD runtime or full app runtime validation; no GUI click-through, desktop/tray/screen-reader, installer runtime, fresh post-patch full quantization rerun, or full 80 MB real download was performed; remote asset evidence is digest metadata plus implementation small-file byte checks rather than a fresh complete download; pre-spawn hash verification is not a race-proof continuous integrity monitor. |
| AI13 | Entity masker, output validator, and rewrite cache | done | 2 | Superseded, code removed in DT02. Original completion evidence preserved in git history. Done: entity masking, output validation, masked rewrite cache, and worker-only production rewrite integration completed. Added assistant/rewrite.rs with bounded plain-input sanitization, conservative over-cap fallback, exact fact/subject plus lexical domain/IP/URL/date/number masking as reusable X placeholders, exact restoration, all AI-62 validators, plain-text/link/markup/Slint rejection, restored-length cap, SHA-256 masked-input plus prompt/model-version cache keys, masked-only assistant_cache writes with retention maintenance, count-only failure logging, boolean rolling quality window, exact AI-64 disable note/re-enable reset, input_rejected skip behavior, and focused positive/negative coverage. Integrated cache-first worker rewriting through model_helper with nonblocking Arc<Mutex> client lifecycle, lazy verified-package gating, at most three proactive helper attempts per review, validated cache writes, deterministic fallbacks, exact AI-generated summary label, Settings quality/helper cutoff synchronization, and honest help/README/REQUIREMENTS/docs/AGENTS/HANDOVER text. External verification PASS 2026-12-21T00:41:01+01:00: cargo fmt --check, cargo check --workspace 36.61s, cargo test --workspace --no-fail-fast aggregate 968 passed/0 failed/9 ignored/95 filtered across 31 test-result targets including 26 focused rewrite tests for mask round trips, every validator rule, cache key/hit/cross-finding restore/input rejection/proactive cap/fallback/rolling-disable behavior, and cargo build --release 7m48s; Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed; cgroup peak exactly 4096MiB. Finalize updated handover/worklog/task notes only and did not rerun compilation/tests. Caveats: Linux compile/unit evidence with dependency-injected rewrite invokers only; no real quantized-model inference, real download, GUI click-through, installer execution, or Windows/macOS runtime validation was performed. AI14 evaluation/meaning/latency/memory decisions remain pending, so rewritten-text quality is not approved. Expansion-triggered lazy rewriting remains an explicit AI16 gap, so findings beyond the proactive top three use deterministic text unless already cached; static/leak/CPU/security/final quality gates remain later rows. |
| AI14 | Model evaluation set, measurements, report, and pass/fail decision evidence | done | 2 | Closed by owner decision 2026-12-21, model path dropped, evidence kept. FLAN-T5-small numeric gates passed but meaning/value was not approved; the separate FLAN-T5-base experiment exceeded the memory budget and mostly copied input. Deterministic cards are the only plain-words source. Model removal and evidence archive are DT02. |
| DT01 | Queue bookkeeping for deterministic assistant transition | done | 0 | Done interactively 2026-12-21: owner requirements preserved, model path closed, retry authorization removed, AI10-AI13 marked superseded, AI16/QL07 rescoped pending, DT01-DT18 plus owner-default SEC rows queued, and no product code changed. |
| DT02 | Remove model code, crates, tooling, packaging, and dependencies | done | 8 | Done: optional language-model implementation fully removed while the deterministic 150-card Assistant is preserved. Deleted snm-ai/snm-ai-helper workspace crates, assistant model_helper/model_package/rewrite modules with all call sites/tests/settings/worker/helper-lifecycle integration, models/ plus models.json, quantize-model.sh, tensor-tools, check-ai-no-network.sh, check-ai10-helper.sh, the assistant-engine feature, candle/tokenizers dependency entries, and CI/installer/release-packaging/license/doc references. Cargo.lock dropped 788 to 717 packages, byte-identical to pre-helper d627169; obsolete paste advisory exception removed. Evaluation evidence archived in docs/archive/model-evaluation with the owner decision recorded in prose and machine-readable JSON (FLAN-T5-small rejected for meaning/value, FLAN-T5-base over resource budget while mostly copying input); archived harness self-test and consistency checker PASS. cards.json and golden-renders.txt byte-identical to pre-removal HEAD. External verification PASS 2026-12-21T22:35:32+01:00: cargo fmt --check, cargo check --workspace 1.69s, cargo test --workspace --no-fail-fast aggregate 901 passed/0 failed/8 ignored plus 95 filtered namespace tests across 24 test-result targets, cargo build --release 5m44s, playbook-lint passed 150 cards, playbook/golden byte-identity diff PASS, check-static.sh clippy -D warnings 40.29s PASS, check-security.sh PASS (cargo audit 717 dependencies rc0, cargo deny, high-confidence secret scan), Windows snm-fw cross-check correctly skipped, cgroup memory peak exactly 4096MiB. Earlier external rounds exposed one stale UI-boundary test and then clippy-only findings in assistant code, all repaired before the final PASS. Finalize did not rerun compilation; repeated archive self-test/checker PASS, fixed one stale help heading, and made the security report output diff-clean. Legacy assistant_cache rows/schema intentionally remain read-only legacy data for the DT03 first-start migration; app-owned model-directory deletion and the AI-to-Assistant UI rename are also DT03 scope. External GitHub model release/tag untouched; deletion is a separate owner-confirmed external action. Caveats: Linux compile/unit/static/security evidence only; no GUI smoke, installer execution, Windows/macOS/FreeBSD runtime validation, or leak/CPU gate is claimed for this row. |
| DT03 | Assistant UI, Settings, docs, and startup cleanup | done | 2 | Done: Assistant UI, Settings, help, docs, and first-start deterministic cleanup completed. Top-bar and Settings category now say Assistant; stale standalone-AI branding plus removed model download/removal, thread/idle, quality, generated-summary, and Enable-AI-summaries user text are gone while the deterministic review remains model-free. New assistant/cleanup.rs one-time migration deletes all obsolete generated-text assistant_cache rows and removes only the exact real <data dir>/models/flan-t5-small-v1 directory, preserving symlink/non-directory paths, sibling/staging/backup/user files, unknown/old settings, dismissals, feedback, coverage, first-seen data, and post-migration rows; startup records a dedicated completion setting and logs only actual cleanup/preserved-path notices. Focused tests cover exact-boundary deletion, preservation, one-time behavior, non-directory preservation, Unix symlink non-following, and event text. README, REQUIREMENTS, docs/assistant.md, docs/assistant-fact-report.md, threat-feed wording, AGENTS, HANDOVER, GUI smoke wording, and verify-task DT03 hooks updated; playbook cards/goldens unchanged. External verification PASS 2026-12-21T23:13:58+01:00: cargo fmt --check, cargo check --workspace 32.44s, cargo test --workspace --no-fail-fast aggregate 905 passed/0 failed/8 ignored plus 95 filtered namespace-test entries across 25 test-result targets including 4 focused cleanup tests, cargo build --release 7m12s, playbook-lint 150 cards, playbook/golden diff PASS, check-dt03-assistant-cleanup.sh PASS, gui-smoke-assistant.sh PASS; Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed; cgroup memory peak exactly 4096MiB. Finalize visual review confirmed wide Assistant button/panel, Escape close, and readable 700x620 reduced panel; automated ratios 0.8862 open, 0.0000 after Escape, 0.8700 reduced, process alive. Caveats: Linux compile/unit/Xvfb evidence only, no real legacy-user-install migration test, no Windows/macOS runtime validation, Xvfb tray fallback is not desktop tray validation; obsolete cache schema and unknown/old setting keys remain inert rather than schema-deleted. |
| DT04 | Assistant card schema v2 and lint changes | done | 2 | Done: additive playbook schema v2 implemented for optional evidence/confidence_rule/related/false_positive/suggest metadata with bounded validation, typed rendering, strict null/empty/malformed handling, existing-card reference checks, adjust-action/reserved-option suggestions, and exact SHA-256 grandfathering for legacy forbidden prose. Embedded 150 owner-approved schema-v1 cards and golden renders remain byte-identical (full SHA-256 9382d1b171cd236874a1ddfc452c53b9b1d5c21010f731c364009f7bcb27aacf and da82efac79ef8487479791f8654dbb19422bd7399dda14513b087610f72a68c3); no wording was added. Added v1/v2/malformed fixtures, focused schema/lint tests, docs, HANDOVER, WORKLOG, and DT04 verify hook. External verification PASS 2026-12-21T23:57:40+01:00: cargo fmt --check, cargo check --workspace 4.23s, workspace tests aggregate 913 passed/0 failed/8 ignored plus 95 filtered namespace entries across 25 test-result targets including focused schema tests, cargo build --release 6m07s, playbook-lint 150 cards, playbook/golden diff PASS; Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed; cgroup peak exactly 4096MiB. Finalize did not rerun compilation; lightweight source scan confirmed all 35 embedded forbidden-word occurrences exactly match all 35 exemptions with none unused, plus hash/diff/git-diff-check PASS. Caveats: dormant platform-independent schema/lint plumbing only, no embedded schema-v2 cards or user-visible evidence/confidence/related/false-positive/suggested-step display until later DT06/DT07 wording/display rows; Linux compile/unit evidence only, no Windows/macOS runtime validation; one-sentence/contradiction/forbidden-word lint is structural and conservative, not semantic proof. |
| DT05 | Assistant glossary and tooltips | done | 5 | Done: owner-approved 44-term glossary embedded byte-identically as crates/snm-app/src/assistant/glossary.json sha256 9741b3963fffe0161eed35914c294fb4d7f6df78925ca7188724fe0862a23f10, with load-time validation of schema/count/unique ids and aliases/8-to-20-word definitions/required DET-10 terms/judgmental words. Display-time-only deterministic longest-match underlining scans static template prose, never fact values; substituted facts are markdown-escaped, approved cards.json and golden-renders.txt remain byte-identical, and styled companions do not affect severity/order/dismissal/enforcement. Review panel uses Slint StyledText glossary links, click/keyed bounded definition callout, row Glossary button, help/docs/status wiring, extended playbook-lint, DT05 verification hook, and owner-review artifact updates. External verification PASS 2026-12-22T12:49:26+01:00: cargo fmt --check, cargo check --workspace 3.59s, workspace tests aggregate 989 passed/0 failed/8 ignored plus 95 filtered across 25 targets, cargo build --release 8m44s, playbook-lint 150 cards plus glossary 44 terms, playbook/golden byte diff PASS, approved-hash gate PASS, focused tests 4/4 glossary plus 1/1 golden stability, 1/1 all-card styled parse and visible-byte equality, 1/1 ui-glue link safety, 1/1 panel source boundaries; Windows snm-fw cross-check correctly skipped because no firewall/core/daemon source changed, cgroup peak exactly 4096MiB. Xvfb smoke PASS at 1280x720 and 700x620 with open ratio 0.8861, Escape-close 0.0000, reduced-open 0.8700, process alive; finalize visual review confirmed those shells. Earlier missing styled-field consistency and a test-only iterator borrow error were repaired before final PASS. Caveats: Linux compile/unit/Xvfb evidence only, no Windows/macOS runtime validation; implementation is click/keyed in-panel definitions rather than native hover tooltips; row callout is capped at four entries so rare merged findings with more terms require clicking individual underlines for the remainder; zero-finding smoke did not screenshot expanded styled rows, covered instead by parse/plain-byte tests; asn intentionally has zero current approved-card matches; static/leak/CPU/security/final quality gates remain later rows. |
| DT06 | Assistant evidence facts and confidence display | done | 2 | Done: deterministic Assistant evidence facts and confidence display implemented with schema-v2 declared evidence/confidence rules and documented schema-v1 vars compatibility inference; typed byte/UTC-time/duration/percentage/service-aware-port formatting, deterministic deduplicated What we saw lines, Low/Medium/High display-only chip, UI transport, help/docs, and focused tests for formatting/groups/boundaries/ordering/missing/duplicates/schema-v2 absence/UI transport. External verification PASS 2026-12-22T01:00:24+01:00: cargo fmt --check, cargo check --workspace 31.91s, workspace tests aggregate 922 passed/0 failed/8 ignored plus 95 filtered namespace entries across 25 test-result targets, release build 6m40s, playbook-lint 150 cards, playbook/golden byte diff PASS; Windows snm-fw correctly skipped; cgroup peak exactly 4096MiB. Finalize updated HANDOVER/WORKLOG/notes only and did not rerun compilation. Caveats: Linux compile/unit evidence only, no GUI visual/Xvfb or Windows/macOS runtime validation; schema-v2 cards without evidence stay empty and unclassified facts create no label; confidence never affects severity/ordering/dismissal/enforcement/wording. |
| DT07 | Assistant suggested next step options | done | 5 | Done: deterministic max-three click-only suggested next steps implemented with consequence pairing, protected path/category safety ordering and exact Check-the-app-details-first warning, prior app+destination decision disclosure/reordering, navigation-only adjust clicks, and no automatic firewall/catalog/scorecard/settings mutation. Added additive assistant_app_mutes storage plus canonical normalized basename exact-key correlation across app subjects/item keys and app/exe/program/script facts, persisted review filtering, immediate click filtering, local-data accounting, retention eviction, restore/reset coverage, focused tests, docs/help/HANDOVER, and DT07 verification hook. Final external verification PASS 2026-12-22T03:35:52+01:00 after the first 03:16 round exposed and repair corrected a persisted-mute fixture that unintentionally produced two rule findings: cargo fmt --check PASS, cargo check --workspace 2.27s, workspace tests aggregate 946 passed/0 failed/8 ignored plus 95 filtered namespace entries across 25 test-result targets, cargo build --release 7m39s, playbook-lint 150 cards, byte-locked cards/golden diff PASS, 16 suggestion plus 4 mute plus 5 focused UI/store/cleanup tests PASS, gui-smoke-assistant PASS ratios 0.8860 open/0.0000 Escape/0.8699 reduced; cgroup peak exactly 4096MiB. Finalize did not rerun compilation/tests; git diff --check PASS and retained Xvfb captures visually reviewed. Caveats: Linux compile/unit/Xvfb evidence only, no Windows/macOS runtime validation, smoke had zero populated findings so populated suggestion rows are unit/source-transport covered rather than visually captured, basename correlation is not signature-proof identity, catalog-category safety uses only available/correlatable local metadata rather than fabricating missing evidence, DT18 owns the granular muted-list/unmute surface, and cases without correlatable app identity retain exact-item dismissal/fail-closed behavior. |
| DT08 | Catalog additive schema tables, builder, and lint | done | 2 | Done: additive-only catalog schema 3 builder/lint/read-side support implemented with no data rows. Builder creates exact entry_expected_domains, entry_location_hints, and entry_profile tables with CHECK constraints and checksum coverage; parses the header-only TSVs; validates exact headers/unknown fields, official-doc/real-install sources, controlled enums, domain/path shape, duplicates/conflicts, row bounds, and factual 1-120 character if_blocked text without advice; reports schema before=2 after=3. Read side validates exact base/additive shape, keeps schema 1/2 readable through temporary empty compatibility views without migration, exposes separate additive_facts_for_entry, and regression-tests the boundary that additive facts are not firewall or Scorecard decision inputs. Generated catalogs are schema 3 with all additive tables empty. External verification PASS 2026-12-22T04:42:52+01:00: cargo fmt --check, cargo check --workspace 4.31s, workspace tests 959 passed/0 failed/8 ignored/95 filtered across 25 targets, cargo build --release 5m46s, catalog rebuild before=2 after=3 with 14,464 entries/64,144 identifiers/0 additive rows and licence check ok, cumulative catalog consistency PASS with exact checksums/multisets schema 3 catalog_version 2026-12-22, 27 catalog-builder tests PASS, catalog-focused tests 31 passed/1 pre-existing benchmark ignored, both Scorecard boundary tests PASS, Windows snm-fw correctly skipped, cgroup peak exactly 4096MiB. Finalize did not rerun compilation/tests; git diff --check PASS and read-only SQLite inspection confirmed both artifacts schema 3 with zero additive rows. Caveats: no UI/Assistant consumer or additive data rows yet, Linux compile/unit/builder evidence only, no Windows/macOS runtime validation, and structural lint cannot prove semantic accuracy of future curated facts. |
| DT09 | Catalog data batch 1 common applications | done | 2 | Done: catalog data batch 1 populated 150 pre-existing common-application profiles without changing the HF102/CB07 base corpus: 171 expected-domain facts across 41 entries, 35 install-location hints across 18 entries, 150 sourced background-class facts, 108 factual if_blocked lines, and 4 sourced dual-use rows. Added the exact batch and skipped-item report, row validation gate, DT09 verification hook, docs/HANDOVER updates, and rebuilt schema-3 artifacts. External verification PASS 2026-12-22T05:16:56+01:00: cargo fmt --check PASS, cargo check --workspace PASS in 0.38s, workspace tests aggregate 959 passed/0 failed/8 ignored plus 95 filtered namespace entries across 25 targets, cargo build --release PASS in 0.36s using existing incremental artifacts, catalog rebuild PASS schema before=2 after=3 with licence check ok, 14464 entries, 64144 identifiers, and exact additive counts, catalog-final exact checksum/multiset PASS, DT09 gate PASS with official-doc 100 percent and real-install 0 plus exact skipped markers, 27 catalog-builder tests PASS, catalog tests 31 passed with 1 pre-existing benchmark ignored, both Scorecard additive-boundary tests PASS, Windows snm-fw correctly skipped, cgroup peak 1640 MiB. Finalize did not rerun compilation or workspace tests; git diff --check PASS, read-only schema/count/source inspection PASS, and lightweight DT09 gate rerun PASS after documentation edits. Caveats: Linux compile/unit/builder evidence only, no Windows/macOS runtime validation; facts are explanatory only and no UI or Assistant evaluator consumes them yet; structural gates cannot prove semantic accuracy of every vendor-document interpretation; no real-install evidence was used in this batch. |
| DT10 | Catalog data batch 2 applications and domain purpose tags | done | 2 | Done: additive catalog schema 4 implemented with exact domain_purpose_tags builder/runtime shape, schema-1/2/3 compatibility and version/shape rejection, checksum coverage, longest-suffix read-only accessor, focused tests, and Scorecard decision-input regression. Batch 2 annotates 150 additional pre-existing entries without base-corpus changes: 150 profiles, 111 if_blocked lines, 4 sourced dual-use rows (mstsc/nmap/parsec/tcpdump), 64 expected-domain facts across 17 entries, and 14 location hints across 8; added exactly 300 official-doc domain-purpose tags across 298 suffixes with exact report/counts/skipped lists. External verification PASS 2026-12-22T06:54:00+01:00: fmt PASS, workspace check 4.55s, workspace tests 962 passed/0 failed/8 ignored across 25 targets including the separate 95-test namespace-enabled snm-fw result, release build 6m19s, catalog rebuild schema3-to-4 PASS licence ok with 14464 entries/64144 identifiers and additive counts 235/49/300/300, catalog-final exact checksum/multiset PASS sha256 ca373840fffa4fc069e396c022477b2fee69d57f4f2100235cfb9ca0148e006a, DT10 gate PASS official-doc 100 percent/real-install 0, 27 builder tests PASS, catalog tests 34 passed plus 1 pre-existing ignored benchmark, both Scorecard boundary tests PASS, Windows snm-fw correctly skipped because no firewall/core/daemon source changed, cgroup peak exactly 4096MiB. Finalize did not rerun compilation/tests; git diff --check PASS and lightweight DT10 plus catalog-final read-only gates rerun PASS after documentation edits. Caveats: Linux compile/unit/builder evidence only, no Windows/macOS runtime validation; facts remain explanatory-only with no UI/Assistant consumer yet; structural gates cannot prove semantic accuracy of every vendor-document interpretation; domain-purpose tags are documented-infrastructure descriptions and neither block nor allow recommendations; no real-install evidence in this batch. |
| CB01j | Catalog data batch antivirus and endpoint-security tools | done | 3 | Done: HF102 already contained the complete 1.0.2 endpoint-security batch byte-identically, so this closed as reconciliation/regression evidence with no catalog-source rows, runtime behavior, UI, firewall, or Scorecard decision-input changes. Restored immutable hotfix requirement inputs; froze exact audit manifests (28 entries, 212 identifiers: 146 exe_name/36 systemd_unit/14 win_service/10 bundle_id/6 launchd_label/0 exe_path, 49 coverage rows); added reconciliation documentation, read-only row gate, CB01j external verification block, catalog docs, HANDOVER, and archive whitespace/ignore rules. Final external verification PASS 2026-12-22T07:45:01+01:00: cargo fmt --check; cargo check --workspace 1.79s; workspace tests 962 passed/0 failed/8 ignored plus 95 filtered namespace entries across 25 targets; release build 5m46s; catalog-builder licence check ok schema before=3 after=4 with 14,464 entries/64,144 identifiers and additive counts 235/49/300/300; catalog-final exact checksums/multisets/zero normalized duplicates PASS; CB01j gate PASS; production coverage lookup 1/1; focused catalog tests 34 passed plus 1 pre-existing benchmark ignored; identify tests 6/6; clippy workspace all-targets -D warnings PASS 42.21s; Windows snm-fw cross-check correctly skipped because firewall/core/daemon sources did not change; cgroup peak exactly 4096MiB. Initial static failure on four pre-existing collapsible-if findings was repaired with syntax-only let-chain collapses in assistant/evidence.rs and catalog.rs. External rebuild regenerated both SQLite artifacts with the same complete semantic row multiset keyed by complete owner-entry content (counts 14,464/64,144/3/235/49/300/300, comparison hash be8c24443866cd18658499c1bbed71f476100c0230d5b546a4174800e585f2ed); the main embedded checksum changed because it is numeric-row-id/insertion-order sensitive, so byte-for-byte builder reproducibility is not claimed. Finalize did not rerun compilation/tests; bash syntax checks, CB01j read-only gate, and git diff --check PASS after documentation edits. Caveats: historical vendor links were not freshly re-downloaded, structural gates cannot prove every vendor-document interpretation, documented skipped products/platform gaps remain absence of evidence, no endpoint product runtime testing/GUI smoke/Windows/macOS runtime validation, and the splunk capitalization anomaly belongs to CB01k. |
| CB01k | Catalog data batch monitoring and logging tools | done | 2 | Done: HF102 already contained the complete 1.0.2 monitoring/logging batch byte-identically, so this closed as reconciliation/regression evidence with no catalog-source rows, runtime behavior, UI, firewall, or Scorecard decision-input changes. Froze exact audit manifests (45 entries, 219 identifiers: 104 exe_name/60 systemd_unit/36 win_service/16 launchd_label/3 bundle_id/0 exe_path, 62 coverage rows); added detailed reconciliation documentation resolving the deliberate Splunkd/splunkd case pair and bundle-before-launchd boundary, read-only row gate, CB01k external verification block, catalog docs, and HANDOVER. Final external verification PASS 2026-12-22T07:56:32+01:00: cargo fmt --check; cargo check --workspace 0.43s; catalog-builder licence check ok schema output before=3 after=4 with 14,464 entries/64,144 identifiers and additive counts 235/49/300/300; catalog-final exact checksums/multisets/zero normalized duplicates PASS; CB01k gate PASS; production coverage lookup 1/1; focused catalog tests 34 passed plus 1 pre-existing benchmark ignored; identify tests 6/6; clippy workspace all-targets -D warnings PASS cached in 0.30s; cgroup peak 154MiB. Full workspace tests, release build, and Windows snm-fw cross-check were correctly skipped because no Rust/Cargo source changed and are not claimed. External rebuild regenerated both SQLite artifacts with the same complete semantic row multiset keyed by complete owner-entry content (main counts 14,464/64,144/3/235/49/300/300, canonical hash d8cc44ad663a4c08337ac5c5798cde7a163176b126bbe02ee06de0a256bdca67; CC BY-SA counts 36/36/0/0/0/0/0, canonical hash c8fc2525e61a9ddf83c2576a211df430928553aa28f371f0ea163c22a2785e46); the main embedded checksum changed and file size moved +8,192 bytes because checksums/layout are row-id/insertion-order sensitive, so byte-for-byte builder reproducibility is not claimed. Finalize did not rerun compilation/tests. Caveats: historical vendor links were not freshly re-downloaded; gates cannot prove semantic accuracy of every vendor-document interpretation; fail2ban/Fluentd/ospd-openvas/Lynis/rkhunter/chkrootkit remain script/interpreter skips; Security Onion has no distinct native orchestration identity; configurable service instances and manually started generic-name instances can remain unidentified; Linux compile/builder/focused-test/static evidence only, no product runtime, GUI smoke, or Windows/macOS validation. |
| CB01l | Catalog data batch network and security-testing tools | done | 2 | Done: HF102 already contained the complete 1.0.2 network/security-testing batch byte-identically, so this closed as reconciliation/regression evidence with no catalog-source rows, runtime behavior, UI, firewall, or Scorecard decision-input changes. Froze exact audit manifests (46 entries, 184 identifiers: 172 exe_name/5 bundle_id/2 win_service/2 protected exe_path/2 systemd_unit/1 launchd_label, 71 coverage rows), including the single existing wireshark extension with 35 identifiers and 149 identifiers on new entries; added detailed reconciliation documentation for factual dual-use wording, exact PsExec wording, Npcap protected paths, script/Java/generic-name skips, the generated-ngrok structural limitation, source evidence, and remaining gaps; added the read-only row gate, external verification block, catalog docs, and HANDOVER. Final external verification PASS 2026-12-22T08:11:09+01:00: cargo fmt --check PASS; cargo check --workspace 0.22s; catalog-builder licence check ok with schema output before=3 after=4, 14,464 entries, 64,144 identifiers, additive counts 235/49/300/300, and 112 aliases; catalog-final exact checksums/multisets/zero normalized duplicates PASS with schema 4, main artifact 14,172,160 bytes, CB01l growth 28,672 bytes, and current growth since pre-CB01j 344,064 bytes; CB01l gate PASS; production coverage lookup 1/1; focused catalog tests 34 passed plus 1 pre-existing benchmark ignored; identify tests 6/6; warnings-denied clippy PASS cached in 0.24s; cgroup peak 134MiB. Full workspace tests, release build, and Windows snm-fw cross-check were correctly skipped because no Rust/Cargo source changed and are not claimed. External rebuild regenerated both SQLite artifacts with the same complete semantic row multiset keyed by complete owner-entry content (main counts 14,464/64,144/3/235/49/300/300, canonical hash c6f10d4547bf4ec29fbe059f5119ca1cff57a1b7707790f4ff5181a919ffa896; CC BY-SA counts 36/36/0/0/0/0/0, canonical hash ef73255f809f7bfcf2474e4ee4e95acd2a6e50bedc00afaa7ab385d119e95043); the main embedded checksum changed and file size moved +20,480 bytes because checksums/layout are row-id/insertion-order sensitive, so byte-for-byte builder reproducibility is not claimed. Finalize did not rerun compilation/tests; read-only CB01l and catalog-final gates plus git diff --check PASS after documentation edits. Caveats: historical vendor links were not freshly re-downloaded; gates cannot prove semantic accuracy of every vendor-document interpretation; Zenmap/ndiff/speedtest-cli/sqlmap/nikto/enum4linux/Metasploit/Responder remain script/interpreter skips; SEC-08 credential-theft/C2/tunnelling/reverse-exposure products remain excluded; script/Java-only Burp/ZAP/Charles/Angry IP Scanner platform identities remain omitted; the generated ngrok cloud row remains a structural limitation; Linux compile/builder/focused-test/static evidence only, with no product runtime, GUI smoke, or Windows/macOS validation. |
| CB07 | Security and network catalog closeout | done | 2 | Done: audit-only schema-4 security/network catalog closeout completed with semantic snapshot/compare utility, read-only cross-batch closeout gate, consolidated closeout documentation, stale schema-2 final-report correction, catalog-maintenance docs/HANDOVER updates, and external verification hook. No catalog inputs, runtime behavior, trust verdicts, enforcement inputs, Scorecard inputs, or threat-feed behavior changed. Final external verification PASS 2026-12-22T08:37:33+01:00: cargo fmt --check PASS; cargo check --workspace PASS in 0.24s; workspace tests/release/Windows snm-fw cross-check correctly skipped because no Rust/Cargo source changed and are not claimed; semantic snapshot to catalog-builder rebuild to semantic compare PASS, licence check ok, 14,464 entries, 64,144 identifiers, 36 CC BY-SA entries, additive rows 235/49/300/300, complete logical multisets unchanged with main semantic d02d81b551d68ee2f757c75ad8ff520d37d437fc8090b343c2585bf5afb87a5a and CC BY-SA semantic 8625fd0b6eb2552c7cb39109acf16bce82cf1a68fa8b789634e7eab8bbbe87e9; catalog-final PASS schema 4 with exact checksums/multisets, zero normalized duplicate core identifiers, main artifact 14,143,488 bytes, embedded checksum 85b0303f5ce4bdb0964207fecfc9f153a04abfb4486a69b581e81002b6d79bc0, growth 315,392 bytes since pre-CB01j and 684,032/692,224 cumulative bytes; CB07 closeout gate PASS including CB01j/CB01k/CB01l gates, exact source/license/packaging evidence, process-key collision behavior, 150 Microsoft generated self-overlap plus 23 Microsoft/Wikipedia plus 10 project-curated Windows-service overlap classes, skipped-item documentation, and report-only threat-feed consistency; cgroup peak 131MiB. Finalize corrected final artifact measurements and fixed the semantic-compare failure label, did not rerun compilation/tests, then passed bash/Python syntax checks, git diff --check, a no-op semantic compare, and the read-only CB07 closeout gate. Caveats: rebuild changed SQLite bytes and main embedded checksum without content change, so byte-for-byte reproducibility is not claimed; Linux compile/builder/read-only audit evidence only, no Windows/macOS runtime/platform service inventory/GUI/enforcement validation; overlapping reference rows are deterministic descriptive data, not ownership/trust decisions; historical vendor evidence was not freshly re-downloaded; owner threat-feed questions remain open. |
| DT11 | Port metadata table extension | done | 2 | Done: additive schema-5 port_metadata extension completed with strict builder schema/import/lint, exact read-side shape validation and schema-1/2/3/4 compatibility views, checksum coverage, read-only port accessor, stable protocol-aware evidence display formatting, exactly 120 unique HTTPS official-doc ports (87/33 cleartext, 71/49 usually-internal, 78 TCP/24 UDP/18 TCP+UDP, 15 counterpart pairs), unchanged MALWARE_PORTS, no enforcement/scoring use, row/cumulative gates, semantic-hash support, regenerated artifacts, docs/report/HANDOVER updates, and frozen-CB07 schema-4 documentation clarification. Final external verification PASS 2026-12-22T09:30:54+01:00: cargo fmt --check; cargo check --workspace 5.53s; workspace tests aggregate 969 passed/0 failed/8 ignored plus 95 filtered across 25 targets; release build 5m48s; catalog-builder licence check ok schema before=4 after=5 with 14,464 entries/64,144 identifiers, 112 aliases, additive counts 235/49/300/300/120; catalog-final exact checksums/multisets/zero duplicates PASS schema 5 main artifact 14,172,160 bytes embedded sha256 b91af79e7c0bcc01dcbd3f326d8621a740f4629b5ac5c07fc8ac0206c107bbe5; DT11 gate PASS with official-doc 120/120, real-install 0, unsourced selected skips 0, empty CC BY-SA port rows, and zero enforcement/scoring references; 30 builder tests passed, catalog tests 38 passed plus 1 pre-existing benchmark ignored, evidence tests 8/8, both Scorecard boundary tests passed; Windows snm-fw correctly skipped because firewall/core/daemon unchanged; cgroup peak exactly 4096MiB. Finalize did not rerun compilation/tests/quality gates; it corrected stale pre-verification/report display wording, marked CB07 closeout and its gate docs as frozen schema-4 evidence, then passed shell/Python syntax checks, git diff --check, and read-only DT11 plus catalog-final gates. Read-only semantic fingerprints: main fc1175ae7757846056205023de7d483fc242ab09e13dc9860299607b75c3b4d7, CC BY-SA 98f8cb643150bc3e1a0ba870b1a1543868e543988d976bfe5c0dd41fd56ce814. Caveats: no UI/help/status or Assistant evaluator consumer yet because later DT rows own use; structural lint/gates cannot prove semantic accuracy of every vendor-document interpretation; byte-for-byte builder reproducibility is not claimed because SQLite row ids/layout/build metadata differ; Linux compile/unit/builder evidence only, no Windows/macOS runtime validation, although data/schema are platform-independent. |
| DT12 | Assistant local baseline store, learning switch, and clear control | done | 2 | Done: additive assistant baseline schema/store plus Settings controls completed — per-app first/last-seen and connection counts, bounded executable path and file size/mtime metadata, maximum 200 destination rows with counts/last-seen, hourly rx/tx/connection rows, exact 7-day plus 200-connection maturity helper, 30-day destination and 336-hour retention, event/maintenance-batch ingestion without new polling or hashing, default-on Learn switch, confirmed clear control, reset/status/logical-size/eviction integration, focused tests, docs/help/HANDOVER, and DT12 verification hook. Final external verification PASS 2026-12-22T10:46:32+01:00: cargo fmt --check; cargo check --workspace 32.62s; workspace tests aggregate 980 passed/0 failed/8 ignored plus 95 filtered across 25 targets; release build 6m49s; DT12 source/privacy gate PASS; focused baseline 8/8, store 9/9, settings 4/4, legacy migration 1/1, settings UI glue 1/1; Windows snm-fw correctly skipped because firewall/core/daemon unchanged; cgroup peak exactly 4096MiB. Finalize did not rerun compilation/tests/quality gates. Caveats: Linux compile/unit evidence only, no GUI visual smoke or Windows/macOS runtime validation; learning observes only the desktop application maintenance stream while it runs, byte totals depend on optional capture evidence, and future baseline finding evaluators/maturity consumption remain DT16. |
| DT13 | Expected-destination suppression for existing threat cards | done | 2 | Done: evaluator-only expected-destination suppression implemented for known catalog applications. Lightweight catalog identity now carries canonical entry key; after score_item completes, the scorecard worker resolves/caches schema-3/4/5 expected-domain suffixes through the read-only additive accessor and copies them onto ScoredItem only as Assistant metadata, absent from ItemContext/pure factors and with no firewall/scorecard/catalog/automatic-rule/default-decision effect. Fact collection exposes normalized/deduplicated entry/list facts; the evaluator suppresses PB-T08/T16/T17/T18 only for exact or dot-boundary subdomain host matches with case/trailing-dot normalization, while unknown/listless apps, bad string suffixes, other parents, network prefixes, and nonmatches still evaluate. Added positive/negative evaluator tests, fact pass-through coverage, docs/assistant.md, README, REQUIREMENTS, Assistant/Settings help, HANDOVER, WORKLOG, and the DT13 verify hook; no playbook/golden changes. External verification PASS 2026-12-22T11:25:22+01:00: cargo fmt --check; cargo check --workspace 3.87s; workspace tests aggregate 983 passed/0 failed/8 ignored across 25 targets including 95 namespace-enabled snm-fw tests; cargo build --release 7m28s; focused expected evaluator tests 3/3, fact pass-through 1/1, pure-scorecard additive boundary 1/1; Windows snm-fw correctly skipped because firewall/core/daemon unchanged; cgroup peak exactly 4096MiB. Finalize did not rerun compilation/tests/quality gates; lightweight git diff --check and bash -n verify/taskfile PASS. Caveats: Linux compile/unit evidence only, no Windows/macOS runtime validation or GUI smoke; expected lists are minimum documented destinations not exhaustive predictions; missing hostname/direct-IP network-prefix destinations fail open to normal review; PB-T08 remains deferred for unrelated missing evidence. |
| DT14 | New Assistant card wording batches and owner approval | done | 1 | Done: owner approval recorded 2026-12-22. Exact approved wording files exist in dt14-review: batch-01 sha256 e6d61777829eb09f381efab5cf2545fe237dcc61f89e9c40fbd62ae45ee2a194 and batch-02 sha256 9b78f2e1cb4ea5a16743955a8e5b65e7d476cabd653e7d8b4e87165114d37b12. Two short batches of five accepted; PB-C06 suppresses PB-C01; PB-P03/PB-S03 removed; PB-P02/PB-P05/PB-S01 deferred; DT17 closed deferred. Documentation-only closeout, no product source/card/golden change. |
| DT15 | Assistant evaluators and cards for catalog and protocol groups | done | 5 | Done: owner-approved Assistant catalog batch implemented exactly as PB-C01, PB-C03, PB-C04, PB-C05, and PB-C06; no protocol-group card shipped because PB-P02 and PB-P05 remain fact-deferred and PB-P03 remains removed. Added deterministic catalog evaluator, shared exact-or-dot-boundary host matcher, strict exe-name and lexical install-folder evidence, PB-C06-over-PB-C01 precedence, fixed-Low informational sensitivity/group emission behavior, separate schema-v2 catalog cards/golden renders, and post-scoring display-only catalog facts that stay outside ItemContext, preference features, scoring, firewall, automatic-rule, and default decisions. PB-C04 uses positive-only TCP SYN_SENT outbound-initiation evidence retained only for continuous active row keys, bounded to 4096 keys and fail-closed for accepted inbound, UDP, startup-established, missed-poll, and overflow rows; PB-C05 intentionally requires only a current off-computer connection. Original 150-card cards.json and golden-renders.txt remain byte-locked. External verification PASS 2026-12-22T19:08:39+01:00: cargo fmt --check; cargo check --workspace 3.59s; workspace tests aggregate 1023 passed/0 failed/8 ignored plus 95 filtered across 25 targets including namespace-enabled snm-fw; release build 6m38s; assistant-closeout PASS; playbook lint 155 cards and glossary lint 44 terms; byte-lock and approved-input SHA-256 PASS; focused catalog 9/9, install 5/5, strict exe 1/1, host 1/1, prose 1/1, goldens 1/1+1/1, facts 1/1, sensitivity/group 1/1, same-computer 1/1, outbound evidence 1/1+1/1, expected matching 1/1, settings 10/10; Xvfb smoke PASS wide 0.8861, Escape 0.0000, reduced 0.8700, settings diff 0.2081; Windows snm-fw correctly skipped; cgroup peak exactly 4096 MiB. Finalize visually reviewed retained screenshots, corrected stale Settings informational/group copy and one Looks fine documentation sentence, did not rerun heavyweight verification, and passed lightweight noncompiling validation: fmt check, diff check, shell syntax, in-memory Python syntax, coverage-report currency, byte-lock diff, approved-input hash, stale-wording scan. Caveats: Linux compile/unit/Xvfb evidence only, no Windows/macOS runtime validation; Xvfb smoke is not full interactive proof and forced 700px output is abnormal-resize evidence below the 1280px minimum; install-folder evidence is lexical rather than signature/publisher proof; PB-C04 can false-negative when SYN_SENT is not observed; expected-domain lists are curated minimums; Protocol/Baseline/Purpose/Hygiene remain no-op or pending/deferred in this build; the 24 original cards remain deferred. |
| DT16 | Assistant evaluators and cards for baseline and purpose groups | done | 6 | Done: deterministic owner-approved baseline/purpose batch implemented exactly as PB-B03, PB-B04, PB-U01, PB-U02, and PB-U03. Separate schema-v2 baseline-purpose-cards.json and baseline-purpose-golden-renders.txt preserve approved prose/labels from batch-02 sha256 9b78f2e1cb4ea5a16743955a8e5b65e7d476cabd653e7d8b4e87165114d37b12; original 150-card cards.json and golden-renders.txt remain byte-locked, and target-only adjust specs reuse the already approved Scorecard-details instruction rather than inventing prose. Added deterministic evaluator semantics for learning-on plus seven-day/200-connection ready baselines, interactive unusual-hour review, exact executable-change item provenance, sourced domain-purpose tags, shared exact-or-dot-boundary matching, fixed-Low informational hiding, group emission before first-seen/coverage persistence, deterministic ordering and Looks fine suppression. DT12 ingestion now atomically records new/previous executable size and mtime, detection time, and bounded exact proving connection/item keys at event-driven scan boundaries with a 60-second/512-entry cache, no hashing or continuous scanning; additive migration, bounded parameterized batch readers, SQL retention filtering, logical-size accounting, clear/reset/eviction integration, display-only post-scoring facts, coverage/docs/help/settings/count updates, row gate and verification hook were added. External verification PASS 2026-12-22T20:52:26+01:00 after repair of an invalid Copy derive, two test-only compile errors, and a stale generated coverage report: cargo fmt --check PASS; cargo check --workspace PASS; workspace tests aggregate 1042 passed/0 failed/8 ignored/95 filtered across 25 targets; release build PASS after a same-source full 6m58s build and cached post-documentation rerun; DT16 gate PASS; assistant-closeout PASS; playbook lint 160 cards plus glossary lint 44 terms; original byte-lock and approved-input hash PASS; focused tests passed baseline/purpose 11/11, baseline 10/10, facts 1/1+1/1, prose/golden/original-lock 1/1 each, UI sensitivity/group and baseline persistence 1/1 each, catalog/scorecard boundaries 1/1 each, host matching 1/1, settings 10/10, schema 1/1, migration 1/1. Xvfb smoke PASS wide-open 0.8860, Escape 0.0000, reduced 0.8699, settings diff 0.2076, process alive; Windows snm-fw cross-check correctly skipped because firewall/core/daemon source unchanged; cgroup peak exactly 4096 MiB. Finalize did not rerun heavyweight verification; it visually reviewed retained screenshots, clarified only the docs PB-B03 evidence boundary, and passed read-only DT16 gate, assistant-closeout, shell/Python syntax, and git diff --check. Caveats: Linux compile/unit/Xvfb evidence only, no Windows/macOS runtime validation, Xvfb lacks a real tray/window-manager host and had zero populated findings so populated cards are unit/golden rather than visually captured, forced 700px output is abnormal-resize evidence below the 1280px minimum, PB-B03 uses latest-observed connection presence rather than exact byte proof and its prior-hour comparison is bounded by current-plus-335 retained slots plus when learning began despite the seven-day maturity gate, PB-B04 is size/mtime metadata only and can miss change-and-revert between bounded event-driven scans, purpose tags are descriptive incomplete catalog metadata rather than payload proof, and static/leak/CPU/security/final quality gates remain dedicated rows or later re-scoped audit work. |
| SX01 | Scorecard zero-point context lines | done | 4 | Done: display-only zero-point Scorecard context lines implemented in new scorecard/context_lines.rs with the owner-approved five ordered kinds, exact positive/negative text, exact not-scored note, unknown-fact omission, empty-section hiding, centralized runtime strings, and no other runtime/help prose. ContextFacts are derived only after score and preference-feature computation from existing post-scoring catalog facts plus batched Assistant baseline rows while normal-behaviour learning is enabled; they stay outside ItemContext, preference features, weights, firewall decisions, automatic rules, and defaults, with no schema, daemon, polling, timer, filesystem-scan, or network addition. Conservative boundaries keep unresolved install hints, non-concrete paths, unmapped future purposes, different executable paths, and absent file comparisons unknown. Verification initially failed on an inferred slice type and then two fixture-isolation tests; repairs made the Vec<String> collection explicit and made fixtures/line visibility depend only on passed facts. Final external verification PASS 2026-12-22T21:46:38+01:00: cargo fmt --check, cargo check --workspace 2.39s, workspace tests aggregate 1051 passed/0 failed/8 ignored/95 filtered across 25 result targets including 95 namespace-enabled snm-fw tests, release build 5m57s, focused context-lines 7/7 + details-context 2/2 + host-match 1/1, and Scorecard Xvfb GUI smoke PASS with post-click diff 0.2059/process alive; Windows snm-fw cross-check correctly skipped, cgroup peak exactly 4096 MiB. Finalize did not rerun heavyweight verification; it visually reviewed the retained screenshot and made documentation-only assistant fact-boundary/HANDOVER corrections. Caveats: Linux compile/unit/Xvfb evidence only, no Windows/macOS/FreeBSD runtime validation, smoke did not open a populated details panel so exact detail rows are unit-test evidence, program-file state is size/mtime event-sampled metadata rather than hash/signature proof and can miss change-and-revert, expected lists are curated minimums, purpose tags are descriptive rather than payload proof, install-folder evidence is lexical rather than signature/publisher proof, and quality/security/leak/CPU gates remain dedicated rows. |
| SX02 | Scorecard 30-day score history | done | 2 | Done: PB-T12 was checked first and stores no reusable score history or band-transition data, only static deferred-card wording about prior score/band at the last review. Implemented additive scorecard_history(item_key, day, score, band, PRIMARY KEY(item_key, day)), learning-gated run-result writes at most once per item per UTC day using in-memory last-written state plus INSERT OR REPLACE, bounded latest-30 ascending load_history, pure trend_summary, inclusive 30-day maintenance pruning, clear-learned/reset erasure, exact approved disclosure phrase, Last 30 days bars/trend/not-enough detail rows, Settings/help/status/README/REQUIREMENTS/HANDOVER updates, and the SX02 verification hook. History remains display-only and does not enter scoring, preference features, firewall decisions, automatic rules, defaults, daemon behavior, polling, timers, or network access. External verification PASS 2026-12-22T22:54:19+01:00: cargo fmt --check PASS, cargo check --workspace PASS in 41.82s, workspace tests aggregate 1060 passed/0 failed/8 ignored across 25 result targets including 95 namespace-enabled snm-fw tests, release build PASS in 7m48s, focused history tests 6/6 plus details-history 2/2 plus detail-model cap/scaling 1/1, Scorecard Xvfb smoke PASS with post-click diff 0.2083 and process alive, Windows snm-fw cross-check correctly skipped because firewall/core/daemon source unchanged, cgroup peak exactly 4096 MiB. Finalize visually reviewed the retained screenshot, made documentation/bookkeeping updates only, and did not rerun heavyweight verification. Caveats: Linux compile/unit/Xvfb evidence only, no Windows/macOS/FreeBSD runtime validation; Xvfb lacks a real tray/window-manager host and smoke does not open a populated three-point details panel, so exact history rendering is unit/model-test evidence; memory-only writer state means the first post-restart same-day run may replace that day row; run-result write errors are logged without item keys while clear/reset deletion errors follow the existing local best-effort database style; quality/security/leak/CPU gates remain dedicated rows. |
| SX03 | Scorecard application roll-up sorting and filters | done | 4 | Done: pre-inspection recorded that Applications mode only grouped by app_key in first-seen input order, kept the highest-attention representative with lexicographically smallest destination on ties, and rewrote multi-item text to `{count} scored destinations`, with no review/high counts, `{n} to review`, New marker, Newest sort, or New-this-week filter; app_score_rows was details-only and remains unchanged. Implemented display-only scorecard/rollup.rs with the required AppRollup shape, AppRollupInput, app_rollups, is_new_within_days, inclusive NEW_ITEM_DAYS=7, labels/help, maximum-score/highest-band rows, Review plus High-attention `{n} to review` counts, New tags, deterministic first-seen Newest sorting with item-key ties, and New-this-week filtering combined with band/needs-review in both modes. Score weights, bands, preference features, firewall decisions, automatic rules, defaults, daemon behavior, polling, timers, and network access are untouched. Repairs fixed a test-local closure lifetime, removed dead compatibility wrappers, and hardened only the Xvfb smoke harness with explicit focus/raw-input evidence and the correct tab click coordinate. External verification PASS 2026-12-23T00:04:10+01:00: cargo fmt --check PASS; cargo check --workspace PASS; workspace tests aggregate 1066 passed/0 failed/8 ignored across 25 result targets including 95 namespace-enabled snm-fw tests; release build PASS cached in 0.62s after the same Rust source passed a full 8m34s release build in the prior attempt; focused tests passed rollup 3/3, Newest determinism 1/1, filter combinations 1/1, 1000-row table pipeline 1/1, row cap 1/1; Xvfb Scorecard smoke PASS with raw input observed, tab-strip diff 3388 pixels, content diff 0.2092, process alive; Windows snm-fw cross-check correctly skipped; final cgroup peak 2512 MiB. Finalize visually reviewed both retained screenshots, updated documentation/bookkeeping only, and did not rerun heavyweight verification. Caveats: Linux compile/unit/Xvfb evidence only, no Windows/macOS/FreeBSD runtime validation; Xvfb has no real tray/window-manager host; smoke does not switch Applications mode or click Newest/New-this-week, so exact roll-up/count/tag/sort/filter behavior is unit-test evidence rather than populated visual proof; application rows still open representative highest-attention destination details as before; quality/security/leak/CPU gates remain dedicated rows. |
| SX04 | Scoped scorecard marks | done | 2 | Done: pre-design check recorded that save_decision writes only item-level score_feedback and load_feedback_samples reads only that table, so preference fingerprint/training remains item-decision-only. Implemented exact additive scorecard_marks(scope,key,decision,expires_at,created_at, PRIMARY KEY(scope,key)) storage for validated app/destination keys, 30-day/1-year/never expiry, item then app then destination resolution before Prefetch.feedback, inclusive expiry semantics plus maintenance pruning, clear-learned/reset erasure, Undo and Marks-panel removal, S01/S02 scoped Looks fine exclusion with exact detail sentence, decision-source detail text, Looks fine scope popup, active Marks list, README/REQUIREMENTS/docs/help/settings/storage-disclosure/HANDOVER updates, and SX04 verification hooks. ItemContext shape, R02/R03, weights, bands, preference features, firewall behavior, automatic rules, daemon behavior, polling, timers, catalog behavior, and network access are unchanged; scoped marks never train the model. External verification PASS 2026-12-23T01:05:18+01:00: cargo fmt --check PASS; cargo check --workspace PASS in 44.00s; workspace tests aggregate 1075 passed/0 failed/8 ignored/95 filtered across 25 result targets including 95 namespace-enabled snm-fw tests; release build PASS in 8m31s; focused tests passed 2/2 precedence-security resolution, 3/3 scoped save/load/expiry/training boundary, 1/1 clear-reset removal, 2/2 resolution maps and exact S01/S02 text, 1/1 detail presentation; Windows snm-fw correctly skipped because firewall/core/daemon source was unchanged; Scorecard Xvfb smoke PASS with raw input, tab-strip diff 3388 pixels, content diff 0.2127, process alive; cgroup peak 4096 MiB. Finalize visually reviewed both retained 1280x720 screenshots, clarified inherited-effective-decision documentation only, and did not rerun heavyweight verification or quality gates. Caveats: Linux compile/unit/Xvfb evidence only, no Windows/macOS/FreeBSD runtime validation; Xvfb has no real tray/window-manager host; smoke does not open the scope popup or Marks list or mutate a real mark, so those interactions and exact detail behavior are unit-test evidence rather than populated visual proof; expired rows can remain physically present until normal maintenance although resolution/listing already ignore them; static/leak/CPU/security/quality gates remain dedicated rows. |
| SX05 | Scorecard unusualness breakdown | pending | 0 |  |
| SX06 | Assistant and Scorecard cross-links | pending | 0 |  |
| SX07 | Scorecard CSV export | pending | 0 |  |
| NGX01 | Network graph hover badges edge styles and legend | pending | 0 |  |
| NGX02 | Network graph filters search and list view | pending | 0 |  |
| NGX03 | Network device details panel sections | pending | 0 |  |
| NGX04 | Expandable Internet node | pending | 0 |  |
| QL08 | Final Scorecard and network graph quality gate | pending | 0 |  |
| DT17 | Assistant evaluators and cards for hygiene group | done | 1 | Done as deferred by owner decision 2026-12-22: PB-S01 deferred because exact historical prompt-count facts are unavailable; PB-S03 stays removed as a duplicate of existing deferred PB-R09. No card/evaluator/daemon/schema/fact-collection change is implemented or authorized. |
| DT18 | Assistant settings additions and threshold controls | done | 3 | Done: Settings→Assistant adds persisted Low/Normal/High sensitivity (missing or invalid values migrate/fail to Normal), ten default-on finding-group checkboxes, and a bounded Muted applications list (200 visible rows plus honest overflow) with per-key Unmute while keeping restore/reset/learn/clear controls. thresholds.rs centralizes the DET-21 defaults (unusual-hour no-traffic window 14 days, refused connections 20/minute, prompt fatigue 5/day) and scale_direct/scale_inverse; fire-when-high thresholds scale Low x2/Normal x1/High x0.5, inverse-direction confidence/renewal/recency thresholds scale oppositely, and card-wording evidence windows/sample-size/parser-shape limits remain fixed. Evaluator contexts receive sensitivity; group/Low-informational filtering happens before first-seen and coverage persistence; facts collection, ordering, enforcement, playbooks, and golden renders are unchanged. External verification PASS 2026-12-22T14:10:03+01:00: cargo fmt --check, workspace check 5.31s, workspace tests aggregate 1000 passed/0 failed/8 ignored across 25 result targets including the 95 namespace-enabled snm-fw tests, release build 7m31s, DT18 gate PASS, focused tests settings 10/10 + thresholds 3/3 + ui_glue 20/20 + rules 21/21 + threats/DNS/network/TLS 34/34 + store 9/9, playbook lint 150 cards and glossary lint 44 terms, Xvfb GUI smoke PASS (wide open 0.8861, Escape 0.0000, reduced review 0.8699, settings category diff 0.2048), Windows snm-fw cross-check correctly skipped, cgroup peak exactly 4096 MiB. Finalize did not rerun heavyweight verification; wording-only muted-cap, inverse-scaling, deferred-informational, and fact-collection corrections passed cargo fmt --check, git diff --check, and the read-only DT18 gate. Caveats: Linux compile/unit/Xvfb evidence only, no Windows/macOS runtime validation, Xvfb has no real tray host, smoke coordinates/pixel heuristics are not interactive correctness proof, the forced 700px settings capture is below the compiled 1280px minimum width and clips horizontally so it is abnormal-resize evidence only, muted rows beyond 200 require broad Restore dismissed rather than individual Unmute, Catalog/Protocol/Baseline/Purpose/Hygiene remain honest no-ops until blocked DT15-DT17 ship, and the direct/inverse/fixed threshold classification is documented implementation judgment rather than owner-verbatim wording. |
| AI16 | Deterministic assistant coverage report, budgets, dependency documentation, and final docs | done | 2 | Done: deterministic Assistant closeout completed. Added source-derived coverage generator/report recording input hashes, exactly 150 embedded owner-approved cards, 126 implemented kinds, 24 original deferred cards with exact missing facts, family totals, and the local kind/count/last_seen runtime coverage boundary; offline cargo-metadata target-aware dependency/license generator/report with Linux 483/35, Windows 378/35, macOS Intel+ARM 397/36, FreeBSD 463/34 closure counts plus Slint/MPL exceptions and removed-model absence evidence; read-only closeout gate; Linux Xvfb budget harness and committed docs/assistant-budgets.md original+final measurements; full eviction-order regression test; verify-task AI16 block; Help/docs/README/REQUIREMENTS/HANDOVER updates. External verification PASS 2026-12-22T15:25:01+01:00: fmt, workspace check 33.37s, tests aggregate 1001 passed/0 failed/8 ignored/95 filtered across 25 targets, release build 6m55s, closeout PASS, playbook lint 150 cards, cards/golden byte-identity diff, eviction test 1/1, Xvfb budget PASS, security gate PASS, cgroup peak exactly 4096MiB. Final budget confirmation: first populated panel 62.053ms/content 57.620ms, repeat opens 59.594/62.103ms, review write 0.288s/UI 0.299s, paused closed 0.399%/7.94events/s vs open 0.349%/6.74events/s, logical assistant content 275817 bytes, physical SQLite 1849920 bytes, 178 coverage observations across 14 kinds. Finalize updated budget/HANDOVER closeout state and gate expectation only; lightweight validation PASS for git diff --check, Python/shell syntax, assistant-closeout. Caveats: Linux/Xvfb evidence only; whole-process CPU/RSS is not Assistant-only and short CPU measurements have quantization/attribution limits; 24 original cards remain deferred; Catalog/Protocol/Baseline/Purpose/Hygiene groups remain no-op pending owner-approved DT14 wording; Slint GPL/royalty-free route remains unresolved; the external GitHub model release/tag was not deleted because destructive remote cleanup requires separate confirmation/execution; raw Xvfb screenshots are not committed. |
| QL07 | Final assistant quality gate | done | 4 | Done: final deterministic Assistant quality gate implemented and externally verified. Added unconditional .devin/assistant-final-quality-gate.sh selected by verify-task.sh plus read-only check-assistant-final.py; the gate sequences runnable-row/no-model/documentation preflight, fmt/workspace check/tests, playbook lint and approved byte identity, focused Assistant tests, AI16 closeout/catalog consistency, available Windows/macOS compile checks, TLS feature on/off checks, release build, installer/payload audit, staged Linux catalog lookup, all quality gates, reduced-width Assistant GUI smoke, Linux Xvfb budget harness, exact counts/sizes/hashes, owner decisions, terminal gaps, cross-compile skips, and committed QL07-FINAL.md. External repair history: the first full gate found two baseline collapsible_if clippy errors; the equivalent nested conditions were collapsed with let-chains without behavior change and the coverage report source hash regenerated, then the complete gate was rerun. Final external verification PASS 2026-12-22T16:16:32+01:00: preflight PASS; fmt PASS; workspace check PASS; workspace tests aggregate 1001 passed/0 failed/8 ignored/95 filtered across 25 targets; focused Assistant corpus 192 passed/0 failed; playbook lint 150 cards and glossary lint 44 terms; closeout/catalog consistency PASS; Windows and macOS snm-fw compile checks PASS; TLS feature-on/off checks/tests PASS; release build PASS in 352 s; packaging audit and staged Linux executable-relative catalog lookup PASS; static clippy, Valgrind leak, CPU, and security gates PASS; reduced-width Assistant release GUI smoke PASS; Linux Xvfb budget harness PASS; cgroup memory peak exactly 4096 MiB. Exact final artifacts: spacenetmon 50573048 bytes sha256 ff9d1c181fc66c44337fe082bdfec15d83886ac151586dd45c17cc832bd44bf5; spacenetmond 6617704 bytes sha256 a865f863691284e80c9998f3c926a26cdadd2e7c2ff54117e9822f854f32e8cf; catalog.sqlite 14172160 bytes sha256 916b0f704031fb0d7b26fa4a4ac927e75caa2645c434de229acdcc7a4d52dcc5; catalog-ccbysa.sqlite 118784 bytes sha256 9a9c6eeb142148ae64cc32a5249cbfa5e4974439514a5e1acf08596d3c49790d; icons.pack 2431055 bytes sha256 a31004b594964964660beb5e02a970bc6056d83e09c59b79af4d0bbb2d51dfbc. Resource/UI evidence: CPU average 2.97 percent, growth 0.07 points, peak RSS 179352 KiB, RSS growth 0.05 percent; GUI panel ratios 0.8861 open, 0.0000 after Escape, 0.8700 forced reduced width, Settings Assistant diff 0.2084; first populated panel visible 63.947 ms/content 59.447 ms, manual review write 0.291 s/UI 0.303 s, logical Assistant content 276007 of 10485760 bytes, physical SQLite 1858160 bytes, 182 coverage observations across 14 kinds. Finalize visually reviewed retained screenshots and updated only docs/notes/worklog plus whitespace cleanup; lightweight validation after edits passed shell/Python syntax, read-only preflight, and git diff --check; no heavyweight verification was rerun. Caveats: Linux compile/unit/Xvfb evidence only; Xvfb lacks a real tray/window manager and smoke pixel heuristics are not full interactive proof; forced 700 px width is below the compiled 1280 px minimum and is abnormal-resize robustness evidence only; full Windows daemon/app compile evidence is explicitly unavailable because no MinGW C compiler exists and full macOS daemon/app compile evidence is explicitly unavailable because no Darwin cross C/SDK driver exists, so those skips are not passes or runtime validation; packaging evidence is static plus staged Linux lookup, not locally built Windows/macOS installers; DT14 remains blocked-manual and DT15-DT17 blocked as terminal owner-wording gaps, 24 original cards remain deferred with exact missing facts, Catalog/Protocol/Baseline/Purpose/Hygiene groups remain no-op settings, Hungarian text is out of scope, historical FLAN-T5 evidence is archive-only, and external GitHub model release/tag cleanup is not claimed. |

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

### AI01

Source: `.devin/task-inputs/assistant/01-REQUIREMENTS-AND-PLAYBOOKS.md` Part A sections A3/A4/A9 and Part C row AI01, plus `.devin/task-inputs/assistant/02-OWNER-GUIDANCE.md`.

Implement the deterministic Assistant foundation without any model or UI panel:

- Create `crates/snm-app/src/assistant/` with the planned module layout (`facts.rs`, `findings.rs`, `playbooks/`, `review.rs`, `store.rs`, `ui_glue.rs`); modules may be skeletal where later rows own the behavior, but naming and boundaries must match the architecture.
- Define deterministic fact, subject, severity, finding, case, playbook-reference, dismissal, feedback, cache, and coverage types. Findings carry `id`, `kind`, `severity`, `subject`, typed key/value `facts`, `first_seen`, `playbook_id`, and a stable key derived from kind + subject. Do not use free-form JSON where a typed representation is practical.
- Implement case merge/order primitives and the 200-finding retention cap / top-50 presentation constants, even if no real finding rules exist before AI03.
- Add additive local SQLite tables in the existing app database for `assistant_dismissals`, `assistant_cache`, `assistant_feedback`, and `assistant_coverage`, including retention/size-limit constants. Owner guidance permits additive local schema changes only; do not change daemon schema or add daemon polling.
- Keep everything local and deterministic. No network access, model code, chat UI, daemon schema change, or automatic rule/setting mutation.

Verification: external verification must cover focused unit tests for schema migration, stable keys, typed fact serialization, ordering/case merge primitives, retention constants, fmt, workspace check/tests, and release build. Commit body must state exactly which modules are real versus intentionally skeletal for later rows.

### AI02

Source: requirements A4/C2 plus owner guidance items 2-3.

Implement fact collectors and the missing-fact report:

- Collect facts only from existing data listed in AI-19: firewall rules/status, adblock status/recent queries, daemon status, TLS inspection status, DNS bypass config, forwarded-device rules, scorecard factors/scored items/decision state, threat indicator hits, network inventory, and read-only daemon AUDIT data through existing IPC.
- Reuse existing data and IPC. Do not add daemon polling, cloud calls, raw connection-log access, or UI-thread blocking. Add only minimal additive app-local storage where owner guidance allows it.
- Verify and explicitly report whether `AdblockQueryLogEntry` records the asking process (C2 item 9). If it does not, no finding may claim which app asked.
- For every one of the 44 Part B cards, verify whether every variable and `fires_when` fact exists in current data. Produce a committed report (for example `docs/assistant-fact-report.md`) listing supported cards, deferred cards, exact missing facts, and whether each missing fact could be app-local or would require daemon collection/schema. Deferred is required; guessing is forbidden.
- Implement the collector layer needed by supported cards, with deterministic sanitization of untrusted names/strings. Missing daemon/platform data must be explicit unavailable facts, not fabricated values.

Verification: focused collector tests with representative fixtures/unavailable states, external workspace verification, and a commit body containing the AI-25 answer plus the deferred-card inventory. Any need for new daemon polling/schema must remain an owner question, not implemented.

### AI03

Source: requirements A4/B1 plus owner guidance item 4.

Implement deterministic rules-and-policy findings PB-R01 through PB-R16:

- Implement only cards whose required facts were confirmed available in AI02. Deferred cards must be absent or explicitly marked deferred with evidence; never infer missing facts.
- Put exact thresholds in one `thresholds.rs`: unused rule 30 days without hit and rule older than 14 days; broad port range over 1000 ports; plus the approved defaults relevant to this group. Keep thresholds easy to tune.
- Implement stable keys, first-seen persistence, severity hints, `not_when` handling, case merging, deterministic ordering, and cap behavior. Several findings on the same item may raise severity only through documented deterministic rules.
- Cover unused/duplicate/shadowed/allow-any/inbound-open/default-allow/firewall-off/service-not-running/expired-temporary/priority-conflict/no-note/no-group/broad-range/gone-app/forwarded-device-without-rules/high-risk-service cards as far as facts support them.
- Do not implement UI, model rewriting, automatic adjustment, or daemon changes in this row.

Verification: positive and negative unit tests for every supported rule and `not_when`, deterministic-repeatability tests, threshold-boundary tests, external workspace verification. Commit body must list implemented versus deferred PB-R cards and why.

### AI04

Source: requirements A4/B2-B5 plus owner guidance.

Implement deterministic findings for the remaining starting groups:

- Threats PB-T01 through PB-T12, DNS/Adblock PB-D01 through PB-D08, Network PB-N01 through PB-N05, and TLS PB-L01 through PB-L03.
- Use only facts confirmed available in AI02. Cards whose facts are missing remain deferred with exact evidence; do not claim process attribution, plaintext evidence, listening addresses, first-seen data, or certificate state that the app cannot prove.
- Use centralized approved thresholds: stale list older than 14 days, many destinations more than 50 distinct hosts in 10 minutes, repeated blocks at least 20 in one hour, and the other card-specific constants in `thresholds.rs`.
- Preserve deterministic stable keys/first-seen/case merging/ordering/caps and respect `not_when` clauses exactly.
- No model, no automatic action, no UI beyond testable glue needed by later rows, no additional daemon polling.

Verification: positive/negative/`not_when` tests for each supported card, golden deterministic fixtures across all groups, external workspace verification. Commit body must include the final implemented/deferred inventory by card id.

### AI05

Source: requirements A5/Part B plus owner guidance item 1.

Implement the playbook system and initial 44 cards:

- Choose RON, TOML or JSON for embedded card data; implement the schema with `id`, `title`, `severity_hint`, declared `vars`, `fires_when`, `not_when`, `meaning`, `why`, `if_allowed`, `if_blocked`, `if_ignored`, ordered `steps`, and `adjust` targets/prefill keys.
- Embed the 44 starting cards PB-R01-R16, PB-T01-T12, PB-D01-D08, PB-N01-N05, PB-L01-L03. Text fields are plain English and at most 80 words. Group-dependent consequence labels must follow AI-100 exactly.
- Implement loader/validation and `cargo run -p snm-app --bin playbook-lint`. Lint must fail on undeclared/unused variables, missing fields, over-limit fields, unknown adjust targets, duplicate ids, missing required `not_when`, and meaning/consequence negation contradictions.
- Owner guidance permits limited copyediting, not silent rewriting. Typos, variable names and awkward phrasing may be fixed, but every substantive wording change must be reported precisely in the commit/finalize output. Do not alter meaning, consequences, steps or severity merely for style.
- Golden tests must cover all 44 cards with sample facts and stable rendered output. A new finding kind must not ship without a card.

Verification: playbook-lint passes, golden tests pass, external workspace verification passes. Commit body must include the exact wording-change report or state that only typos/variable names changed.

### AI06

Source: requirements A2 plus owner guidance.

Implement the deterministic Assistant user experience:

- Add a top-bar **AI** `AppButton` in the existing style, with an open-finding count badge hidden at zero.
- Add a Review panel using the existing details/side-panel visual language. No chat window, text input, question box, or free-text model interaction.
- List findings sorted by severity then age, showing severity chip, title, and one context line. Cap display at top 50 with a show-more control while retaining the 200-finding storage cap.
- Expansion shows In plain words (card text until the optional model exists), Why it matters, the three consequence blocks using AI-100 group labels, What you can do steps, and Adjust buttons. Include the AI-generated-summary label only when model output is actually used later.
- Header shows last review time and Re-run. Run on app start and when firewall/adblock/scorecard state changes, throttled to at most once per minute. Empty state and last-review time must be exact.
- Footer has an **Enable AI summaries** link only when the model is missing/off; it opens Settings Assistant and never starts a download.
- Keyboard/accessibility: focusable labeled controls and Esc close. Test reduced-width behavior.
- Do not start the model/helper or implement download in this row. Deterministic review must work fully without it.

Verification: UI logic tests where practical plus external workspace verification and release smoke evidence. Commit body must state which events trigger reviews and exact throttling behavior.

### AI07

Source: requirements AI-07/AI-75 and playbook adjust metadata.

Implement the Adjust flow:

- Every Adjust button opens the appropriate existing editor (firewall rule editor, forwarded-device rule editor, adblock/list settings, TLS settings, DNS settings, network/device controls, or another already existing editor) with playbook/fact-derived prefill values.
- Prefill comes only from playbook card metadata and deterministic facts, never from generated text. Unsupported or unavailable adjust targets disable/hide honestly with a reason.
- The existing editor must show its normal preview/confirmation path. Nothing is applied directly by the Assistant, model output, or finding. No automatic fixes.
- Preserve safety behavior such as safe-apply/rollback where the target editor already has it.
- Keep deep-link/editor wiring maintainable rather than hard-coding one-off string manipulation throughout the UI.

Verification: focused mapping/prefill tests for each supported adjust target, negative tests for unknown/unavailable targets, external workspace verification, and honest documentation of editors that cannot yet be prefilled.

### AI08

Source: requirements A9 plus owner guidance.

Implement Settings category 7 **Assistant** and local data controls:

- Add the category to `settings_titles`, `ui_glue`, and `settings_category_safe` index 7 without breaking existing indexes.
- Settings include Review on/off default on; Use AI model for plain-words text default off; model status and Download/Remove controls as honest disabled/not-yet-available UI until AI12 implements them; Threads; Idle unload seconds default 60; Restore dismissed findings; About model; and Reset assistant data.
- Implement dismissal restore/reset behavior against the AI01 tables, cache/feedback retention limits (90/365 days), and the 10 MiB assistant-data size bound. Reset must not delete unrelated user data.
- Add the REQUIREMENTS.md clarification that the optional local assistant runs on-device, uploads nothing, and is not a cloud assistance service.
- The only network use ever permitted is the later explicit model download. This row must not implement or trigger that download.

Verification: schema/settings persistence tests, reset/restore/retention tests, settings index regression tests, reduced-width UI evidence where practical, external workspace verification.

### AI09

Source: requirements AI-08/AI-09/A13 plus owner guidance.

Finish deterministic Assistant interaction and documentation:

- Implement Dismiss choices: this once, for 30 days, always for this item. Dismissals attach to stable finding keys and can be restored in Settings Assistant.
- Implement thumbs up/down stored locally only, coverage counting, retention cleanup, and local-only privacy guarantees. No telemetry or upload.
- Ensure deterministic review works with no model downloaded/enabled and card text is shown without an AI-generated label.
- Add `docs/assistant.md` deterministic sections: what it does/does not do, how findings/playbooks work, privacy, dismissal/feedback, adjust safety, and current deferred-card reporting. Add sidebar Help Assistant entry through `show_help_details`, README Assistant section stating the model is optional, and appropriate NOTICE/third-party documentation for anything added so far.
- Do not document unimplemented model capabilities as working. Clearly separate current deterministic behavior from later optional model work.

Verification: dismissal scope/expiry/restore tests, feedback/coverage persistence tests, docs consistency review, external workspace verification.

### AI-GATE

This is a manual owner decision gate, not an implementation row. It is intentionally `blocked-manual` when created, and AI10+ are intentionally `blocked` so the autonomous loop cannot accidentally start model work.

After AI01-AI09 are complete, the owner uses the deterministic assistant and decides:

- **Continue with model:** set AI-GATE done with the exact decision/date, set AI10-AI14 pending, and leave AI15/AI16/QL07 blocked behind AI14 evaluation outcome.
- **No model:** set AI-GATE done with the exact decision/date, leave AI10-AI14 blocked with notes `closed as not needed by owner decision`, and set AI15/AI16/QL07 pending.

Do not implement code in this row. Do not reinterpret blocked as permission to skip the decision. The deterministic assistant remains shipped either way.


Owner sequencing amendment, 2026-12-20: the owner chose to do both paths, with the deterministic no-model expansion first and the optional local model afterward. This is not the original either/or sequencing. The intended order is AI15, then AI10-AI14, then AI16 and QL07 once after the model evaluation/outcome. The deterministic Assistant remains shipped either way. Owner wording approval for playbook batch text and the owner meaning-preservation review remain mandatory manual decisions.

### AI10

Source: requirements A3/A7/A10 plus owner guidance item 8. Starts only after explicit AI-GATE approval.

Implement the Assistant helper process boundary:

- Add workspace crate `snm-ai` and binary `spacenetmon-ai`; add the helper as a default workspace member and arrange installation beside `spacenetmon` in Windows/Linux/macOS installers. Cargo feature `assistant-engine` is default-on for normal builds and can be disabled by developers.
- Implement JSON-lines protocol on stdin/stdout: `hello`, `rewrite`, `result`, `error`; max message 64 KiB; unknown fields ignored; unknown types produce protocol errors; malformed/oversized input cannot crash helper or app.
- Implement version/build-id matching and refuse mismatched helpers.
- Implement lazy start, model load on first request, one helper per app instance, 60-second idle unload/exit, parent-exit termination, lower scheduling priority, configurable thread count, and no new work while minimized except already-started work.
- Implement best-available no-network isolation per platform. Where hard enforcement is unavailable, do not claim sandboxing; implement/document dependency audit plus a build/check that fails if a network crate enters the helper dependency tree, per owner guidance.
- Helper reads only the model package folder and writes nothing except stderr. Crashes/timeouts must not affect GUI/daemon.
- This row may include process/protocol scaffolding but not full candle inference, quantization, download, masker, or validator.

Verification: IPC parser/serialization, malformed/oversized input, lifecycle missing/corrupt model placeholders, killed helper, idle unload, parent exit, installer packaging checks, dependency-tree network audit, external workspace verification. Document exact platform isolation capabilities.

### AI11

Source: requirements A6/A7 plus C2 verify-first items 1-8. Starts only after AI10.

Implement candle quantized T5 inference carefully:

- First test and report the risky basics before full integration: exact pinned FLAN-T5-small revision/license/tokenizer terms; whether candle loads the produced GGUF despite flan-t5 gated feed-forward/untying; which candle version is pinned; whether `tensor-tools quantize` works; real Q6_K/Q8_0 sizes; tokenizer implementation/license/dependency tree; unknown-token rate; behavior above 512 tokens; initial latency/memory evidence.
- Implement candle-only CPU inference using the quantized T5 path, no other runtime/engine. Add tokenizer with default features minimized. If a license or C/C++ build dependency surprise appears, stop and ask with exact evidence per owner guidance.
- Implement fixed versioned prompt template in `prompt.rs`, plain-sentence input rules, 300-token input target, max 96 new output tokens, greedy deterministic decoding, no sampling/randomness, and a repetition guard.
- Tokenizer check skips model output for a finding when more than 2% of input maps to `<unk>`; card text remains available.
- CI must not download the model. Real-model tests are `#[ignore]` and run manually/evaluatively in AI14.

Verification: focused tokenizer/prompt/decoding tests plus compile evidence on supported desktop targets where available. Commit body must include the C2 verification results and exact pinned versions.

### AI12

Source: requirements AI-33 to AI-38 and AI-58 to AI-60 plus owner guidance item 12.

Implement reproducible model packaging and explicit download/removal:

- Create `tools/quantize-model.sh` to download the pinned FLAN-T5-small source revision, verify SHA-256, run candle `tensor-tools quantize`, and produce Q6_K plus Q8_0 artifacts/hash files reproducibly. Record revision, source hashes, script, candle version, quantization type, prompt version, and real file sizes in `models/SOURCES.md`.
- Create the package contract: `model.gguf`, tokenizer file(s), `config.json`, `MODEL-NOTICE.txt`, and `manifest.json` with names/sizes/SHA-256/model version/quantization/candle/prompt version. Include Apache-2.0 text, upstream copyright, modification statement, and upstream link.
- Host the selected package only as a GitHub release asset under a separate model tag, with URL and per-file hashes compiled into `models.json`. Ask before any hosting-design change; no mirror or alternate host.
- Implement app-side explicit **Download model** only after showing size/source and receiving click consent. Use existing `ureq`; `.part` files; per-file SHA-256 verification; atomic rename; clean resume/restart after failure; progress and cancellation. Helper never downloads.
- Implement model folder `<data dir>/models/flan-t5-small-<version>/`, Remove model, missing/corrupt hash behavior, and status reporting. Removal disables the model but keeps deterministic review.

Verification: hash/manifest/atomic-install corruption tests, download state-machine tests with local/mock server where practical, packaging script validation, external workspace verification. Do not download the model in CI. Report exact sizes and license review.

### AI13

Source: requirements AI-41/AI-45/A8 plus owner guidance.

Implement entity masking, validation, and cache:

- Before model input, mask domains, IPs, ports, numbers, dates, app names, rule names and other untrusted entities as alphanumeric placeholders X1, X2, etc. Sanitize control characters and cap lengths. Restore placeholders exactly after generation.
- Cache key is hash of masked input + prompt version + model version; store in `assistant_cache` so findings are rewritten once, with retention/size cleanup.
- Implement every validator check in AI-62: exact placeholder counts/no unknown placeholders; no new digits/domain/IP/date; same negation count; 0.5x-1.5x word length; no repeated sentence; printable ASCII/common punctuation only; no first-person/chat/question artifacts; copy ratio at least 40%.
- Any failure uses card text without exposing failure noise in the panel. Log counts only, never text. Rolling window of 20 with over 30% failures disables the model and shows the exact Settings note required by AI-64.
- Model output is plain text only and never markup/links/commands/Slint expressions or adjustment input.

Verification: positive and negative tests for mask round-trip and every validator rule, cache-key/retention tests, rolling-disable tests, external workspace verification.

### AI14

Source: requirements AI-91 to AI-93 plus owner guidance items 9-11/13.

Run the real model evaluation and decision evidence:

- Create `eval/` with at least 60 hand-written masked inputs across all card groups.
- Run the real quantized Q6_K and Q8_0 models. Record validator pass rate, manual meaning review, median/p95 latency, and peak memory. CI must not download models; this is an explicit evaluation row.
- AI-92 hard pass criteria remain: validator pass rate at least 85%, zero meaning-wrong cases in manual review of at least 30 passed outputs, p95 under 5 s, peak memory under 400 MB.
- Developer pre-reviews and prepares a concise owner sample; owner makes final meaning-preservation call. If criteria fail, exactly one bounded correction is allowed (Q8_0 instead of Q6_K or one prompt-template correction), then stop and report measurements for owner decision. No open-ended tuning and no SmolLM2 fallback without explicit approval.
- AI15/AI16/QL07 remain blocked until AI14 closes successfully or the owner closes the model path.

Verification: committed evaluation report with exact commands, model hashes, versions, raw aggregate metrics, failures by category (counts only), owner review outcome, and pass/fail evidence. Do not upload user data.


Sequencing amendment, 2026-12-20: because AI15 now runs first, the evaluation set must include both original playbook cards and representative expanded batch-2 cards across consequence labels and platforms. If some batch-2 cards were deferred or not approved, record the exact gap instead of silently narrowing the sample. AI16 and QL07 remain blocked until this evaluation closes successfully and the owner completes the meaning-preservation decision.


Owner final decision, 2026-12-21: the model path is closed and dropped. Deterministic cards remain the only source of "In plain words". The corrected FLAN-T5-small evidence and the separate non-integrated FLAN-T5-base experiment are retained only as historical evaluation evidence; DT02 archives that evidence and removes the model implementation. No further prompt correction, model retry, fallback model, extra inference engine, or model integration is authorized by this row.

### AI15

Source: requirement AI-31 plus owner guidance item 14.

Grow the playbook toward 150 or more cards:

- Add batch 2 by families first, using the same schema/lint/golden-test rules. Every new finding kind must have a card; no cardless finding ships.
- Owner approval of wording is required for each batch before it ships. Prepare reviewable diffs and do not silently copyedit meaning. If the owner later chooses sample-plus-diff review, record that explicit change.
- New cards still cannot invent facts. If a desired card lacks facts, defer it with exact missing-fact evidence rather than adding daemon polling or schema automatically.
- Keep consequence labels, variable declaration, word limits, thresholds centralization, and deterministic tests consistent.

Verification: playbook lint, golden tests for every added card, finding positive/negative tests, external workspace verification, exact owner wording-approval evidence in the final report.


Sequencing amendment, 2026-12-20: AI15 intentionally runs before the optional model rows so the model evaluation can use the richer deterministic playbook. Because owner approval of new wording remains mandatory, the implementation agent must prepare reviewable wording diffs and, if approval is not already explicitly recorded in the task file, leave this row blocked-manual with exact review material rather than shipping unapproved text or letting model rows start. AI10-AI14 must remain blocked while AI15 is pending, in progress, verifying, finalizing, or awaiting wording approval. Only after owner wording approval is explicitly recorded and this row is otherwise ready to close may the finalize phase perform narrow queue bookkeeping that sets AI10-AI14 pending immediately before marking AI15 done. That bookkeeping is dependency management only and must not implement AI10.


Owner wording approval, 2026-12-20: the owner reviewed the batch-2 review package summary and explicitly approved moving forward without edits or per-card deferrals. Treat this as approval of all 106 proposed cards verbatim as represented by `batch2-merged-candidate.json`. Do not copyedit or silently alter wording during implementation. Regeneration may update structural indexes/tests/renders, but user-facing approved card text must remain identical except for implementation-required variable interpolation or defect fixes explicitly reported in the final report.

### AI16


Source: owner deterministic Assistant requirements 2026-12-21 (`.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`), especially DET-24 and DET-25.

Deterministic-only closeout after DT01-DT18:

- Produce coverage reporting for finding kinds/cards, including deferred cards and exact missing facts. Ensure assistant coverage data remains local and bounded.
- Measure and document deterministic Assistant budgets: panel open time, memory change, CPU behavior, baseline store size, retention/eviction behavior, and no new continuous work. There is no model/helper/package budget because the model path is removed.
- Verify final dependency/license documentation after model-code removal. The candle/tokenizer/model documentation must be gone; remaining dependency documentation must be accurate.
- Finish `docs/assistant.md`, Help, README, platform-limitation text, privacy/no-telemetry statements, and the exact owner decisions/defaults used.
- Document honest limits: Linux evidence only unless tested elsewhere, and the 24 original deferred cards remain deferred.
- Ensure no cloud model, telemetry, automatic fix, chat, language-model runtime, model download, or non-English scope crept in.

Verification: budget measurements and docs evidence committed, cargo deny/security checks pass or precise blockers reported, playbook lint passes with existing goldens byte-identical plus separate new-card goldens where applicable, external workspace verification.

### QL07


Final deterministic Assistant quality gate.

Run once after DT01-DT18 and AI16 are done. Preflight must fail if runnable DT/AI Assistant rows remain. Verify the complete final quality suite sequentially under the existing capped workflow: fmt, workspace check/tests, playbook lint, assistant-focused tests, Windows/macOS compile checks where available, release build, static clippy gate, leak/CPU/security/quality gates, GUI smoke including the Assistant panel/settings at reduced width, installer artifact presence/size checks, and documentation consistency.

The product must contain no language-model runtime, helper, download package, tokenizer/candle dependency, model packaging, or model CI artifact. Historical model evaluation evidence may remain only as clearly marked archive documentation. The final commit body must be a complete audit summary with exact test counts, artifact sizes, platform limitations, deferred cards, owner decisions, and remaining caveats. Do not mark this row done while unresolved assistant requirements are pending or hidden.

### HF101

Port the released 1.0.1 hotfix into the 2.0 branch and take its constraints into account in the remaining Assistant work.

Source: hotfix commit `808c10d92607232997caf40a6e3e2566fe8350542282f03c5486f6a0ed340c63` on branch `hotfix/1.0.1`, tagged `v1.0.1`. Prefer a careful cherry-pick/port of that commit rather than merging unrelated branch state. Preserve all AI01+ Assistant work when resolving conflicts.

Required behavior to port:

- Scorecard sort chips, band chips, and the needs-review toggle update their bound Slint state before callbacks; later scoring results preserve that state. Manual Scorecard refresh is forced and must not depend on unreliable platform window-visibility reporting.
- Windows, macOS, Linux, and FreeBSD packages/installers carry `catalog.sqlite`, `catalog-ccbysa.sqlite`, and catalog license texts. Runtime catalog lookup includes the macOS `Contents/Resources/catalog` and Unix `../share/spacenetmon/catalog` executable-relative locations.
- Process identity is split into a lightweight render/catalog path and a fully enriched detail path. Row/icon rendering must not synchronously invoke `launchctl`, `codesign`, PowerShell, `sc.exe`, package-manager queries, signature helpers, or desktop-file scans for each newly seen process. Full local identity enrichment belongs on the bounded worker-thread path and must not be reintroduced into UI rendering, detail-click first paint, Assistant review opening, or periodic refresh paths.
- Fast and enriched identity/cache keys stay distinct so late enrichment can improve catalog matching without repeated expensive collection.
- The 1.0.1 dependency/toolchain updates and API migrations are reconciled without downgrading 2.0 dependencies: ureq 3/rustls ring provider initialization, sha2 0.11, socket2 0.6, windows-sys/windows-rs 0.101, mdns-sd 0.23, tray-icon 0.28, x11rb 0.14, signal-hook 0.4, webpki-roots 1.0, and the compatible netlink family. If 2.0 already has newer versions, keep the newer compatible versions and explain conflicts.
- Vendored `netstat2` and `systemicons` warning fixes are preserved: no old `num_derive` non-local impl warnings on macOS, no deprecated Cocoa/block implementation or block 0.1 future-incompatibility, and current windows-rs type conversions.
- README/release workflow/packaging lessons are preserved in 2.0: new Assistant/helper/model artifacts must be additive and must not accidentally drop the existing offline catalog/license payload from any installer or bundle.

Implementation guidance:

- Resolve conflicts in favor of the 2.0 Assistant architecture while retaining the hotfix behavior. Do not revert AI01-AI05 files merely to make cherry-picking easy.
- The Assistant must treat the lightweight/enriched identity distinction as a hard performance boundary. Any Assistant UI that opens process details must use the same asynchronous enrichment path.
- Any future installer/package changes for the Assistant helper or model must include explicit artifact-presence checks for the catalog databases as well as the new Assistant artifacts.
- Keep the release binary small and document any dependency conflicts or versions that cannot be latest because upstream APIs are incompatible.

Verification: after porting, run `cargo fmt --check`, `cargo check --workspace`, `cargo test --workspace --no-fail-fast`, `cargo check --workspace --target x86_64-pc-windows-gnu` when the cross toolchain is available, `cargo build --release`, `cargo deny check licenses`, and `cargo audit` under the existing capped workflow. Validate that the Linux staged install layout still finds the packaged catalog files, review macOS/Windows packaging steps for catalog presence, and ensure no new compiler warnings are introduced in first-party or vendored code. The final commit body must list conflict resolutions, exact verification, remaining platform caveats, and any hotfix hunks that could not be applied cleanly.

### HF102

Merge the released 1.0.2 mainline into `feature/2.0.0` before any independent Assistant continuation. This row is the explicit prerequisite for AI09; do not start or complete AI09 in this row.

Source state: `hotfix/1.0.2` and `main` are synchronized at final documentation/evidence commit `c74e09eba07049e51c5b4de06064ad30ae084216a84f5a381f2a217ff3a35ce9`. Annotated tag `v1.0.2` peels to release-preparation commit `62d26100a4f2675de21345c43d4cc24cfa5935daa61bbb156dd5c0ef509a2c0b`; the later `c74e09e` commit contains only final publication evidence/documentation and is part of the mainline state to merge.

Required method:

- Use a real merge of the released `main`/`hotfix/1.0.2` state into `feature/2.0.0`, normally `git merge --no-commit c74e09eba07049e51c5b4de06064ad30ae084216a84f5a381f2a217ff3a35ce9`, so conflicts are visible and the final merge can be committed only after external verification. Do not cherry-pick hundreds of catalog/performance commits one by one unless a precise merge blocker makes that necessary; if so, document the exact deviation.
- Preserve all AI01-AI08 Assistant architecture and behavior when resolving conflicts. Do not discard Assistant modules, review throttling, settings/local-data controls, adjust plans, tests, or documentation merely to make merging easy.
- If this row is interrupted, the next agent must inspect and continue the existing merge/conflict state rather than reverting it blindly.

Required 1.0.2 behavior/documentation to carry forward:

- macOS notification initialization fix, Settings → About with embedded changelog, and the clearer Firewall protection-service-unavailable UX.
- Offline catalog matching improvements, local catalog coverage report/export, display-only unverified local metadata fallback, final schema-2 catalog data including the curated application/platform/security/monitoring/network-tool batches, protected-path/bundle/service/unit identifier handling, coverage harness, builder lint, checksums, and catalog documentation. Final 1.0.2 catalog evidence is 14,464 entries and 64,144 identifiers; do not regress to the older 2.0 catalog unless a deliberate conflict resolution is documented.
- Report-only `docs/threat-feed-research.md` exactly as research/owner-decision evidence. Do not adopt or reclassify any feed in this row.
- PF02 capture-drain/event-wait correctness, PF03 event-driven daemon maintenance/shutdown, PF04 event-driven TLS accept loops, PF05 NFQUEUE/mDNS/control-plane wake-up elimination and wake-up regression gates, PF06 measured memory/shared-state/lazy-hidden rendering work, and PF07 race-safe deferred blacklist/catalog startup indexing plus the measured `snm-core` release optimization override.
- The first-run threat-feed seeding behavior that avoids an immediate redundant upstream refresh.
- User-facing README/REQUIREMENTS/help/platform-honesty caveats and relevant packaging/catalog-license payload requirements, reconciled with existing 2.0 Assistant constraints rather than overwriting them.

Conflict and automation-boundary rules:

- `feature/2.0.0` remains authoritative for its own task queue and automation state. Do not import hotfix row statuses, hotfix `.devin/SpaceNetMon-Task.md`, hotfix worklog entries, verification logs, generated measurement reports, or release evidence as if they were 2.0 task state. Resolve `.devin` conflicts selectively: keep AI-specific wiring and 2.0 queue/task-input state, while reusable verification/performance infrastructure may be ported only where it does not erase Assistant-specific rows or checks.
- Treat `HANDOVER.md` as branch-specific documentation: merge durable architecture/behavior lessons, but do not replace the 2.0 handover wholesale with the hotfix handover.
- Preserve Assistant packaging/runtime constraints from HF101/AI rows. Release workflow and installer changes must remain additive: catalog databases/license payloads must not be dropped, and future Assistant/helper/model artifacts must not be removed or hidden.
- Do not tag, release, alter release notes for 1.0.2, or change published assets from this row.
- Do not port hotfix taskqueue rows CB/PF/RL as work to execute in 2.0; port their product behavior, tests, documentation, and reusable infrastructure only.

Conflict-resolution expectations:

- `main.rs`, `ui.rs`, catalog/matching/startup/cache code, capture/daemon/TLS/mDNS/network code, release workflow, and dependency/profile files are expected conflict hotspots. Resolve them semantically, not by choosing one side wholesale.
- Keep Assistant review data flow asynchronous/local and compatible with the 1.0.2 lightweight/enriched process-identity, deferred catalog, shared matcher, and hidden-memory boundaries.
- Keep the 1.0.2 protection-service wording and catalog decision boundary: catalog data is factual identity metadata/advisory Scorecard evidence only and must not automatically allow, block, trust, or alter firewall/rule state.
- Keep both the 1.0.2 wake-up/performance regression tests and the AI smoke/test harnesses where technically compatible. If a gate cannot apply because the 2.0 runtime shape differs, document the precise reason instead of silently deleting it.

Verification required:

- Implementation must leave a coherent, formatted merge in the working tree and may use only the normal lightweight implementation feedback allowed by the workflow. Heavy verification remains external.
- Extend `.devin/verify-task.sh` or add focused harnesses if needed so HF102 external verification covers: `cargo fmt --check`, warning-clean workspace check, workspace tests, Windows cross-checks available in this environment, release build, cargo license/audit checks where the existing HF101 workflow supports them, catalog artifact/checksum/coverage consistency, Assistant-focused regression tests, and at least one lightweight GUI smoke proving the application and Assistant review panel still start/render after the merge.
- Verify packaged/staged Linux catalog lookup remains executable-relative and review Windows/macOS/FreeBSD packaging for continued catalog/license payload presence.
- Do not claim new Windows/macOS runtime validation or repeat Linux performance measurements unless actually rerun. It is sufficient to preserve the ported tests/gates and honestly state that 1.0.2 performance evidence originated on Linux/Xvfb/network namespaces.

Finalize acceptance: the merge commit body must list major conflict resolutions, intentionally excluded hotfix automation artifacts, exact verification results, catalog artifact state, Assistant preservation evidence, and remaining platform/performance caveats. Push the completed merge to `feature/2.0.0`. AI09 must remain pending until HF102 is done.

### DT01


Source: owner deterministic Assistant requirements 2026-12-21 in `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially DET-01/DET-02 and section I.

Queue bookkeeping only; no product code change. This row records the owner decision to drop the language-model path and continue with the deterministic Assistant. Required bookkeeping performed interactively before implementation rows may run:

- preserve the owner requirements in `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`;
- close AI14 as done with the exact owner-decision outcome and remove retry authorization;
- keep AI10-AI13 done but marked superseded, with removal assigned to DT02;
- rescope AI16 and QL07 to deterministic-only final docs/budgets/gate and make them pending after the DT rows;
- insert the DT rows in owner-specified order;
- apply unanswered owner defaults from section I: delete the GitHub model release assets after DT02 merges, enable expected-destination suppression, baseline learning default on, no Hungarian text now, and add the earlier SEC catalog rows after DT10.

Verification for this row is queue consistency only: `taskfile.sh list` shows AI14 done, DT01 done, DT02 next, AI16/QL07 pending after the DT/SEC rows, and no product-source diff belongs to DT01.

### DT02


Source: `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially DET-03, DET-04 and DET-07.

Remove the optional language-model implementation completely while preserving deterministic Assistant functionality. Treat the existing uncommitted AI14 files as interrupted model-path evidence: do not blindly revert them; separate historical evaluation evidence from product code before deletion.

Required removal/cleanup:

- remove workspace crates `snm-ai` and `snm-ai-helper` and all workspace/app dependency/feature references;
- remove `assistant/model_helper.rs`, `assistant/model_package.rs`, and `assistant/rewrite.rs` plus all call sites, tests, settings state, cache behavior, worker logic, helper lifecycle, packaging and installer references;
- remove `models/`, `models.json`, `tools/quantize-model.sh`, `tools/tensor-tools/`, `tools/check-ai-no-network.sh`, `.devin/check-ai10-helper.sh`, assistant-engine feature references, and candle/tokenizer dependency/documentation entries;
- remove CI, installer, release packaging, deny/license/THIRD-PARTY, AGENTS/README/REQUIREMENTS/docs references that become obsolete;
- move usable evaluation evidence from `eval/` into `docs/archive/model-evaluation/` and add one clear paragraph explaining the owner decision: FLAN-T5-small was not approved for meaning/value and FLAN-T5-base exceeded resource cost while mostly copying input;
- keep the 150 approved cards, deterministic evaluators, dismissals, feedback, coverage, thresholds, retention/reset, and review panel intact;
- update `.devin/verify-task.sh` and quality/security scripts so they no longer reference deleted model tooling and so this row externally runs the owner-required gates.

Do not delete the external GitHub model release/tag inside this row. Owner default is deletion after DT02 merges, but that is an external side-effect requiring separate confirmation/execution.

Verification required by DET-07: fmt, workspace check, workspace tests, playbook-lint proving 150 existing cards and existing `golden-renders.txt` byte-identical, release build through the normal external workflow, `.devin/check-static.sh`, and `.devin/check-security.sh`. Cargo.lock should return near the main package count of 717; report the exact before/after count and remaining caveats.

### DT03


Source: `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially DET-05.

User-visible deterministic Assistant cleanup after DT02:

- top-bar button and Settings category are both named Assistant; remove the word AI from UI, docs and help;
- remove Enable AI summaries, model Download/Remove controls, model thread/idle settings, model-quality note, and AI-generated summary labeling;
- first-start cleanup drops obsolete assistant_cache rewrite rows and removes only the app-owned `<data dir>/models/flan-t5-small-v1/` directory if present; delete nothing else and ignore unknown stored setting keys;
- deterministic review must remain available without any model download or helper;
- preserve existing dismissed findings, feedback, coverage data, retention controls, and valid settings.

Add focused migration/cleanup tests proving only rewrite rows and the exact app-owned model directory are removed. Verify UI text/help/docs grep evidence, workspace checks/tests, playbook lint, and a lightweight Assistant GUI smoke where practical.

### DT04


Source: `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially DET-08 and DET-09.

Implement additive card schema version 2. Existing owner-approved 150 cards, existing schema behavior, and existing `golden-renders.txt` must remain byte-identical and untouched.

- optional fields only: `evidence` (maximum 5 fact ids), `confidence_rule`, `related` (maximum 3 card ids), `false_positive` (one sentence), and `suggest` (ordered option ids);
- existing cards remain valid without the new fields;
- unknown fields still fail lint;
- existing lint rules for existing fields stay intact;
- forbidden-word lint applies only to new or changed text, not retroactively to approved cards;
- add schema/lint tests and fixtures proving old cards load unchanged and malformed new optional fields fail.

Do not use this row to add new card wording. Wording batches remain DT14 and require owner-supplied/approved text.

### DT05


Source: `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially DET-10.

Implement the glossary/tooltip support. Prepare about 40 concise term definitions, each at most 25 words, covering DNS, resolver, TLS, port, listener, beaconing, cleartext, threat list, baseline, ASN, CDN and related terms used in card text.

Important approval boundary: the implementation agent may prepare reviewable definitions, but owner approval is required before embedding/shipping them. If approval is not already explicitly recorded, leave this row blocked-manual with exact review material. Do not silently edit approved card text; matching happens at display time through the term table.

After approval, implement underlining/tooltips or the closest accessible Slint-native equivalent without changing card bytes. Add glossary id coverage tests, length lint, deterministic matching tests, and reduced-width UI verification where practical.

Owner approval recorded 2026-12-21:

Base candidate `926da4e96d9bfa51528498e785d8b63e77d34b32bc217056ba9a8a8b224e65d1` is approved with these exact replacement definitions:

- scorecard: "SpaceNetMon's local assessment that scores a program's connections to a destination using several evidence factors."
- tls: "The encryption protocol that protects HTTPS and many other network connections."
- hit-count: "The number of times traffic or a lookup matched an indicator, rule, or filtering entry."
- interface: "Either a network connection point on a device, or a web page used to manage a service."
- listener: "A program waiting for incoming connections on a port."

All other definitions are approved verbatim. The exact approved `glossary-candidate.json` SHA-256 is `9741b3963fffe0161eed35914c294fb4d7f6df78925ca7188724fe0862a23f10`. Validation passed after the edits: 44 terms, 8-20 words per definition, all 11 required DET-10 concepts present, unique ids and case-insensitive canonical/alias keys, single-line sentence-ending definitions, and no forbidden judgmental words. Implementation must embed exactly this approved table and must not alter approved card bytes or golden renders.

### DT06


Source: `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially DET-11 and section H.

First verify whether the review panel already shows finding facts and a confidence label. If it already does, reduce this row to gap documentation/tests rather than duplicate UI.

If missing, add a deterministic "What we saw" block using the card's declared evidence facts, formatted plainly with units, times and service-aware port labels. Add Low/Medium/High confidence exactly as specified: High requires agreeing facts from at least two groups (identity, destination, behaviour, protocol); Medium is one strong fact or two weak facts from one group; Low is one weak fact.

Confidence must never alter severity, ordering, dismissal, or approved card wording. Add tests for fact formatting, group classification, confidence boundaries, deterministic ordering, and absence of evidence.

### DT07


Source: `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially DET-12.

Implement Suggested next step as a short ordered list of at most 3 options using only the card's existing adjust actions plus Keep watching (existing dismissal) and Mute for this app. Every option shows the matching consequence line from `if_allowed` or `if_blocked`.

Hard rules:

- nothing is applied without a click;
- Adjust only navigates to the existing editor;
- protected system paths and catalog operating-system/security-category apps never offer Block/Delete first, and the card shows `Check the app's details first`;
- if the user previously decided on the same app and destination, state that under What we saw and put the same choice first;
- no automatic firewall, catalog, scorecard or settings mutation.

Add tests for option ordering, safety rule, prior-decision correlation, consequence-line selection, maximum count, and deterministic behavior.

### DT08


Source: `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially DET-14 and DET-19.

Add the catalog schema/builder/lint support only; do not add data in this row.

Additive schema bump:

- `entry_expected_domains`: domain suffix plus purpose enum sync/update/licence/telemetry/auth/api/cdn/crash-report;
- `entry_location_hints`: usual install folders per OS;
- `if_blocked`: maximum 120 characters, factual effect only, no advice;
- `background_class`: always-on/on-demand/scheduled/updater/interactive;
- `dual_use` flag.

All additions are CC0 project-curated facts with sources. They must not become firewall or scorecard decision inputs; preserve/strengthen the existing test boundary. Builder lint must reject unsourced rows, invalid enums, overlong text, malformed domain suffixes/paths, duplicate/conflicting facts, and unknown schema fields. Include migration/backward-compatibility tests and report the exact schema version before/after.

### DT09


Source: `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially section C, DET-14, DET-19, and queue section G.

Catalog data batch 1: about 150 common applications. Add expected domains, location hints, background class, dual-use flags, and factual if_blocked lines where official documentation or real-install evidence exists. Items without a source are skipped and listed in the report.

Use CC0 project-curated facts only. Do not copy restricted databases. Do not use these facts for firewall or scorecard enforcement. Validate builder lint, catalog consistency, source coverage, exact entry counts, skipped-item report, and no regression to the existing 1.0.2 catalog corpus merged by HF102.

### DT10


Source: `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially DET-15 and DET-19.

Catalog data batch 2: about 150 additional applications and about 300 well-known domain purpose tags covering update, telemetry, crash-report, ads, cdn, cloud-api, auth, ocsp-crl, time-sync, captive-portal, push, package-registry and dns-resolver.

Every expected domain, purpose tag and if_blocked line requires official documentation or real-install evidence; unsourced items are skipped and listed in the report. Preserve the existing catalog corpus and builder reproducibility. Report exact counts by purpose and source type.

The owner-default SEC rows CB01j/CB01k/CB01l/CB07 follow immediately after this row before DT11.

### CB01j


Owner default from deterministic Assistant requirements section I: add the earlier antivirus/endpoint-security catalog batch as a separate row after DT10.

Before implementing, port or reconstruct the authoritative security/network catalog requirements from the 1.0.2 hotfix work and reconcile them with the catalog data already merged into feature/2.0.0 by HF102. Do not duplicate entries that already exist. This row may become a gap-closure/verification row if the merged catalog already contains the batch.

Add only factual, sourced, redistributable catalog metadata. No trust verdicts, signatures, firewall decisions or scorecard inputs. Verify builder lint, catalog consistency, source coverage, exact entry counts, and remaining gaps honestly.

#### feature/2.0.0 implementation reconciliation (2026-12-22)

This row was implemented as reconciliation and regression evidence, not as a second catalog-data batch. The complete 1.0.2 endpoint-security batch from commit `f81bac3` was already merged into this branch by HF102 and every historical row is still present byte-for-byte. No rows in `catalog-sources/`, UI copy, runtime behavior, firewall behavior, or Scorecard decision inputs were changed. The implementation phase did not edit generated catalog artifacts or Rust code; mandatory external verification later regenerated both catalog SQLite files with the same semantic catalog row multiset, and its static-analysis repair collapsed two pre-existing nested conditional patterns in `assistant/evidence.rs`/`catalog.rs` into `let` chains without behavior change.

- Restored immutable hotfix inputs `01-CATALOG-REQUIREMENTS.md` and `02-SECURITY-NETWORK-CATALOG-REQUIREMENTS.md` byte-for-byte; file SHA-256 values are `3aa5cd9cc88f70ee2b378fd4c86abbbc70fc1a252124fd0a844737536516ad23` and `d97140aa6941217a077447a9d99232d0b0572ffda4c62672220c4229f830ed29`.
- Added `.devin/task-inputs/catalog/cb01j/` frozen audit manifests: 28 new-entry rows, 212 identifier rows (146 `exe_name`, 36 `systemd_unit`, 14 `win_service`, 10 `bundle_id`, 6 `launchd_label`, 0 `exe_path`), and 49 coverage rows. The nine extended existing entries are `bitdefender`, `clamav`, `crowdstrike-falcon`, `eset`, `kaspersky`, `malwarebytes`, `msmpeng`, `sophos-endpoint`, and `windows-security`.
- Added `docs/catalog-cb01j-reconciliation.md`, preserving the per-product source URLs/evidence types, explicit product/platform skips, collision decisions, historical schema-2 measurements, current schema-4 context, decision boundary, and remaining evidence gaps.
- Added read-only `.devin/check-cb01j-catalog.sh`; it validates restored input hashes, archive documentation, frozen manifests, byte-identical live-row preservation, exact counts/distributions, generated schema-4 artifact rows, coverage shape, normalized duplicate boundaries, source evidence markers, and report markers.
- Added the CB01j external verification block in `.devin/verify-task.sh`: catalog-builder rebuild/lint, cumulative catalog consistency, row gate, production coverage lookup, focused catalog and identify tests, and static analysis. Those app-linked compile/test steps are deliberately deferred to the external phase.
- Updated catalog documentation/final report and HANDOVER. `.gitignore` now tracks the catalog task-input archive; `.gitattributes` preserves significant terminal tabs in frozen TSV rows.
- Implementation-local validation actually run: shell syntax checks PASS, `.devin/check-cb01j-catalog.sh` PASS, read-only `.devin/check-catalog-final.sh` PASS (schema 4, 14,464 entries, 64,144 identifiers, exact checksums/multisets, zero normalized duplicate project identifiers), `cargo fmt --check` PASS, `git diff --check` PASS, and custom trailing-whitespace inspection PASS. No catalog-builder run, snm-app/snm-app-ui compile, cargo test, workspace check, clippy/static analysis, release build, endpoint installation, or Windows/macOS runtime validation was run in this implementation phase.
- Final external verification PASS at `2026-12-22T07:45:01+01:00`: `cargo fmt --check`; `cargo check --workspace` in 1.79 s; workspace tests aggregate 962 passed/0 failed/8 ignored plus 95 filtered namespace entries across 25 test-result targets; `cargo build --release` in 5m46s; catalog-builder rebuild PASS with licence check ok, schema before=3 after=4, 14,464 entries, 64,144 identifiers, and additive counts 235/49/300/300; cumulative catalog-final PASS with matching embedded checksums/exact multisets/zero normalized duplicate project identifiers; CB01j row gate PASS; production coverage lookup 1/1; focused catalog tests 34 passed plus one pre-existing ignored benchmark; focused identify tests 6/6; static clippy workspace all-targets warnings-denied PASS in 42.21 s; Windows snm-fw cross-check correctly skipped because firewall/core/daemon sources were unchanged; cgroup peak exactly 4096 MiB. The first external round failed only static analysis on four pre-existing collapsible-if findings, repaired as syntax-only let chains before the final pass.
- Finalize did not rerun compilation or workspace tests. Read-only comparison of the regenerated artifacts against pre-row HEAD found the same complete semantic catalog row multiset keyed by complete owner-entry content (entries/identifiers/relations/additive rows 14,464/64,144/3/235/49/300/300, comparison hash `be8c24443866cd18658499c1bbed71f476100c0230d5b546a4174800e585f2ed`). The main embedded checksum changed from `ca373840fffa4fc069e396c022477b2fee69d57f4f2100235cfb9ca0148e006a` to `5bc3fde9a846eeef6e8883064c0a2ea3212d07af798b271ec88b4544e9d3542b` because the checksum is sensitive to SQLite numeric row ids/insertion order; artifact size stayed 14,143,488 bytes. Byte-for-byte builder reproducibility is not claimed.
- Honest remainder: source links are preserved historical evidence rather than a fresh vendor-doc re-download; structural gates cannot prove semantic accuracy of every vendor-document interpretation. Cybereason/consumer F-Secure/consumer McAfee remain wholly skipped, SentinelOne and Norton remain unextended, and documented platform/identifier gaps remain absence of evidence rather than negative findings. The pre-existing splunk systemd-unit capitalization anomaly belongs to the later monitoring/logging reconciliation row, not CB01j. Evidence is Linux compile/test/builder/static plus file/SQLite inspection only; no endpoint product runtime test, GUI smoke, or Windows/macOS runtime validation is claimed.

### CB01k


Owner default from deterministic Assistant requirements section I: add the earlier monitoring/logging tools catalog batch as a separate row after CB01j.

Reconcile with the already merged 1.0.2 catalog corpus before adding anything; avoid duplicates and document whether this is new data or gap closure. Use only factual, sourced, redistributable metadata. Verify builder lint, catalog consistency, source coverage, exact entry counts, and remaining gaps.

#### feature/2.0.0 implementation reconciliation (2026-12-22)

This row was implemented as reconciliation and regression evidence, not as a second catalog-data batch. The complete 1.0.2 monitoring/logging batch from commit `5de0ff3` (`feat(catalog): add monitoring and logging tools`) is already merged into this branch through HF102, and every historical row is still present byte-for-byte in the current curated TSV sources. No rows in `catalog-sources/`, UI copy, runtime behavior, firewall behavior, or Scorecard decision inputs were changed. The implementation phase did not edit generated catalog artifacts or Rust code.

- Added `.devin/task-inputs/catalog/cb01k/` frozen audit snapshots: exactly 45 new-entry rows, 219 identifier rows (104 `exe_name`, 60 `systemd_unit`, 36 `win_service`, 16 `launchd_label`, 3 `bundle_id`, and 0 `exe_path`), and 62 coverage rows extracted from the original historical diff. The batch extended zero existing entries; Tripwire and auditd were new entries because the original requirement text incorrectly assumed they already existed.
- Added `docs/catalog-cb01k-reconciliation.md`, preserving the per-product source URLs/evidence types, explicit script/interpreter and platform skips, collision/generic-name decisions, historical schema-2 artifact measurements/verification, current schema-4 context, decision boundary, SEC-26 lookup evidence, and remaining evidence gaps.
- Resolved the case-variant `splunkd.service`/`Splunkd.service` question as documentation rather than a data edit: the pair is vendor-documented in the preserved evidence, systemd unit names are case-sensitive, both values are owned by the same `splunk` entry, and neither row is a cross-owner duplicate. No vendor evidence was freshly re-downloaded, so reordering/deleting rows would be an unjustified data mutation rather than reconciliation.
- Documented the overlapping `io.osquery.agent` and `co.elastic.elastic-agent` bundle/launchd regression boundary. Production catalog lookup and the coverage harness must try bundle identity before launchd service identity; no Rust source changed in this row.
- Added read-only `.devin/check-cb01k-catalog.sh`; it validates restored input hashes, archive documentation, frozen manifests, byte-identical live-row preservation, exact counts/distributions, generated schema-4 artifact rows, coverage shape, normalized duplicate boundaries, the Splunk case pair, overlapping bundle/launchd evidence/order, source evidence markers, and report markers.
- Added the CB01k external verification block in `.devin/verify-task.sh`: catalog-builder rebuild/lint, cumulative catalog consistency, row gate, production coverage lookup, focused catalog and identify tests, and static analysis. Those app-linked compile/test steps are deliberately deferred to the external phase.
- Updated catalog documentation/final report and HANDOVER. `.gitattributes` now preserves significant terminal tabs in the CB01k frozen TSV rows.
- Implementation-local validation actually run: shell syntax checks PASS, `.devin/check-cb01k-catalog.sh` PASS, read-only `.devin/check-catalog-final.sh` PASS (schema 4, 14,464 entries, 64,144 identifiers, exact checksums/multisets, zero normalized duplicate project identifiers, CB01k batch growth 90,112 bytes), `cargo fmt --check` PASS, `git diff --check` PASS. No catalog-builder run, `snm-app`/`snm-app-ui` compile, cargo test, workspace check, clippy/static analysis, release build, product installation, GUI smoke, or Windows/macOS runtime validation was run in this implementation phase.
- Final external verification PASS at `2026-12-22T07:56:32+01:00`: `cargo fmt --check`; `cargo check --workspace` in 0.43 s; catalog-builder licence/checksum PASS with schema output before=3 after=4, 14,464 entries, 64,144 identifiers, additive counts 235/49/300/300, and 112 bounded aliases; cumulative catalog-final exact checksums/multisets/zero normalized duplicates PASS; CB01k row gate PASS; production coverage lookup 1/1; focused catalog tests 34 passed plus one pre-existing benchmark ignored; focused identify tests 6/6; warnings-denied clippy PASS with cached completion in 0.30 s; cgroup peak 154 MiB. Full workspace tests, release build, and the Windows `snm-fw` cross-check were explicitly skipped because this row changed no Rust/Cargo source and are not claimed.
- Finalize did not rerun compilation, workspace tests, release verification, or app-linked cargo commands. Read-only comparison of regenerated artifacts against pre-row HEAD found the same complete semantic catalog row multiset keyed by complete owner-entry content (main rows 14,464/64,144/3/235/49/300/300, canonical comparison hash `d8cc44ad663a4c08337ac5c5798cde7a163176b126bbe02ee06de0a256bdca67`; CC BY-SA rows 36/36/0/0/0/0/0, canonical comparison hash `c8fc2525e61a9ddf83c2576a211df430928553aa28f371f0ea163c22a2785e46`). The main embedded checksum changed from `5bc3fde9a846eeef6e8883064c0a2ea3212d07af798b271ec88b4544e9d3542b` to `7016dbec7dc21a028aa63c43dd4e5bfd5dd2ea4f0938bfc5facb7a65cffb69cf` because it is numeric-row-id/insertion-order sensitive; main file size moved from 14,143,488 to 14,151,680 bytes due SQLite page layout, while CC BY-SA size stayed 114,688 bytes and its embedded checksum stayed `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`. Byte-for-byte builder reproducibility is not claimed.
- Honest remainder: source links are preserved historical evidence rather than a fresh vendor-doc re-download; structural gates cannot prove semantic accuracy of every vendor-document interpretation. fail2ban, Fluentd, `ospd-openvas`, Lynis, rkhunter, and chkrootkit remain wholly skipped as script/interpreter implementations; Security Onion remains without a distinct native orchestration identity; configurable service instances and manually started generic-name instances can remain unidentified by design. Evidence is Linux compile/builder/focused-test/static plus file/SQLite inspection only; no monitoring/logging product runtime test, GUI smoke, or Windows/macOS runtime validation is claimed.

### CB01l


Owner default from deterministic Assistant requirements section I: add the earlier network/security-testing tools catalog batch as a separate row after CB01k.

Reconcile with the already merged 1.0.2 catalog corpus before adding anything; avoid duplicates and document whether this is new data or gap closure. Dual-use marking must remain factual and sourced. These entries must not become firewall or scorecard decision inputs. Verify builder lint, catalog consistency, source coverage, exact entry counts, and remaining gaps.

#### feature/2.0.0 implementation reconciliation (2026-12-22)

This row was implemented as reconciliation and regression evidence, not as a second catalog-data batch. The complete 1.0.2 network/security-testing batch from commit `af4c432` (`feat(catalog): add network security testing tools`) is already merged into this branch through HF102, and every historical row is still present byte-for-byte in the current curated TSV sources. No rows in `catalog-sources/`, UI copy, runtime behavior, firewall behavior, or Scorecard decision inputs were changed. The implementation phase did not edit generated catalog artifacts or Rust code.

- Added `.devin/task-inputs/catalog/cb01l/` frozen audit snapshots: exactly 46 new-entry rows, 184 identifier rows (172 `exe_name`, 5 `bundle_id`, 2 `win_service`, 2 protected `exe_path`, 2 `systemd_unit`, and 1 `launchd_label`), and 71 coverage rows extracted from the original historical diff. The batch extended exactly one existing entry, `wireshark`, with 35 identifiers; 149 identifiers belong to the new entries.
- Added `docs/catalog-cb01l-reconciliation.md`, preserving the per-product source URLs/evidence types, explicit script/Java/platform skips, collision/generic-name decisions, exact SEC-31 PsExec wording, protected Npcap path boundary, generated-ngrok structural limitation, historical schema-2 artifact measurements/verification, current schema-4 context, decision boundary, and remaining evidence gaps.
- Documented the schema-3/4 additive boundary exactly: the base batch itself has no expected-domain or location-hint rows; later explanatory `entry_profile` rows exist for `dig`, `host`, `openssl`, `whois`, and the pre-existing `wireshark` entry (with Wireshark's sourced dual-use flag), and those are not original CB01l identity rows.
- Added read-only `.devin/check-cb01l-catalog.sh`; it validates restored input hashes, archive documentation, frozen manifests, byte-identical live-row preservation, exact counts/distributions, generated schema-4 artifact rows, coverage shape, normalized duplicate boundaries, required factual dual-use wording, exact PsExec wording, protected-only Npcap `exe_path` rows, excluded script/Java/generic identities, cloudflared service evidence, source evidence markers, and report markers.
- Added the CB01l external verification block in `.devin/verify-task.sh`: catalog-builder rebuild/lint, cumulative catalog consistency, row gate, production coverage lookup, focused catalog and identify tests, and static analysis. Those app-linked compile/test steps are deliberately deferred to the external phase.
- Updated catalog documentation/final report and HANDOVER. `.gitattributes` now preserves significant terminal tabs in the CB01l frozen TSV rows.
- Implementation-local validation actually run: shell syntax checks PASS, inline-Python syntax compilation PASS, `.devin/check-cb01l-catalog.sh` PASS, read-only `.devin/check-catalog-final.sh` PASS (schema 4, 14,464 entries, 64,144 identifiers, additive counts 235/49/300/300, exact checksums/multisets, zero normalized duplicate project identifiers, historical CB01l batch growth 28,672 bytes, current main artifact 14,151,680 bytes), `cargo fmt --check` PASS, and `git diff --check` PASS. No catalog-builder run, `snm-app`/`snm-app-ui` compile, cargo test, workspace check, clippy/static analysis, release build, product installation, GUI smoke, or Windows/macOS runtime validation was run in this implementation phase.
- Final external verification PASS at `2026-12-22T08:11:09+01:00`: `cargo fmt --check`; `cargo check --workspace` in 0.22 s; catalog-builder rebuild PASS with licence check ok, schema output before=3 after=4, 14,464 entries, 64,144 identifiers, additive counts 235/49/300/300, and 112 bounded aliases; cumulative catalog-final PASS with exact checksums/multisets/zero normalized duplicate project identifiers, schema 4, main artifact 14,172,160 bytes, CB01l growth 28,672 bytes, and closeout growth since pre-CB01j 344,064 bytes; CB01l row gate PASS; production coverage lookup 1/1; focused catalog tests 34 passed plus one pre-existing ignored benchmark; focused identify tests 6/6; warnings-denied clippy PASS cached in 0.24 s; cgroup peak 134 MiB. Full workspace tests, release build, and the Windows snm-fw cross-check were correctly skipped because no Rust/Cargo source changed and are not claimed.
- Finalize did not rerun compilation or workspace tests. Read-only comparison of the regenerated artifacts against pre-row HEAD found the same complete semantic catalog row multiset keyed by complete owner-entry content (main counts 14,464/64,144/3/235/49/300/300, canonical hash `c6f10d4547bf4ec29fbe059f5119ca1cff57a1b7707790f4ff5181a919ffa896`; CC BY-SA counts 36/36/0/0/0/0/0, canonical hash `ef73255f809f7bfcf2474e4ee4e95acd2a6e50bedc00afaa7ab385d119e95043`). The main embedded checksum changed from `7016dbec7dc21a028aa63c43dd4e5bfd5dd2ea4f0938bfc5facb7a65cffb69cf` to `59ea4ccb0384d92d34fbfb2844c329e0b58666755454b01006b0f70a89101ed5`, and the main file size moved from 14,151,680 to 14,172,160 bytes because checksums/layout are row-id/insertion-order sensitive; byte-for-byte builder reproducibility is not claimed.
- Honest remainder: source links are preserved historical evidence rather than a fresh vendor-doc re-download; structural gates cannot prove semantic accuracy of every vendor-document interpretation. Zenmap/`ndiff`/speedtest-cli/sqlmap/nikto/enum4linux/Metasploit/Responder remain script/interpreter skips; SEC-08 credential-theft/C2/tunnelling/reverse-exposure products remain excluded; script/Java-only Burp/ZAP/Charles/Angry IP Scanner platform identities remain omitted; the generated ngrok cloud row remains a structural catalog-source limitation; documented platform gaps remain absence of evidence rather than negative findings. Evidence is Linux compile/builder/focused-test/static plus file/SQLite inspection only; no network/security-testing product runtime test, GUI smoke, or Windows/macOS runtime validation is claimed.

### CB07


Owner default from deterministic Assistant requirements section I: close out the security/network catalog batches after CB01j-CB01l.

Audit entry counts, source coverage, redistribution/license notes, builder reproducibility, catalog checksums, duplicate/conflict behavior, exact skipped/unsourced items, and whether threat-feed research documentation is consistent. If the 1.0.2 merge already completed part of this work, preserve that evidence and close only remaining gaps. No trust verdicts or enforcement-input expansion.

#### feature/2.0.0 implementation closeout (2026-12-22)

CB07 was implemented as an audit-only schema-4 closeout of the already merged CB01j/CB01k/CB01l security/network catalog batches. It added no catalog rows and changed no runtime matching, UI, firewall, Scorecard decision-input, trust-verdict, enforcement-input, or threat-feed behavior.

- Added `.devin/catalog-semantic-hash.py`, an order-independent logical catalog snapshot/compare utility. It canonicalizes complete owner-entry content, sorted child rows, NULL/storage-class distinctions, related-entry references independent of numeric row ids, schema version, and all schema-4 catalog rows while intentionally excluding build date, embedded checksum, file bytes, and catalog-version artifact metadata. This supplies the honest reproducibility standard because SQLite row ids/insertion order/page layout/build metadata make byte-for-byte reproducibility an invalid claim.
- Added read-only `.devin/check-cb07-closeout.sh`, composing `.devin/check-catalog-final.sh` and the immutable CB01j/CB01k/CB01l gates, then auditing exact source/additive counts, official-doc evidence use, wholly skipped identity absence, frozen batch manifests, curated-core ownership collisions, generated database source/license/attribution distributions, exact semantic fingerprints, process-key collision behavior, Windows-service overlap classes, retrieval/license files, release/install packaging markers, report-only threat-feed consistency, and required closeout documentation markers.
- Added consolidated `docs/catalog-cb07-closeout.md`; updated `docs/catalog-final-report.md` so historical schema-2 1.0.2 CB07 evidence cannot be mistaken for current schema-4 evidence; updated `docs/catalog-contributing.md`, `.devin/README.md`, and HANDOVER with the semantic reproducibility and closeout contract.
- Wired `.devin/verify-task.sh` for CB07 as semantic snapshot → catalog-builder rebuild → semantic compare → cumulative catalog gate → closeout gate.
- Final audited corpus: 751 curated entries, 2,290 non-alias identifiers, 112 bounded aliases, 1,131 coverage rows; generated main database 14,464 entries and 64,144 identifiers; separate CC BY-SA database 36 entries and 36 identifiers; additive schema-4 rows exactly 235 expected-domain, 49 install-location, 300 entry-profile, and 300 domain-purpose rows. Main source/license distribution is 11,724 IANA CC0/public-domain, 1,554 v2fly MIT, 751 project CC0, and 435 Microsoft Docs CC BY 4.0 entries; Wikipedia CC BY-SA remains isolated in the separate database.
- Duplicate/conflict closeout: zero curated-core normalized ownership collisions and zero cross-entry generated-database collisions for executable names/paths, bundle ids, launchd labels, systemd units, and process aliases. Windows service overlap is explicit reference-data overlap in exactly three disjoint classes: 150 Microsoft generated self-overlap keys, 23 Microsoft/Wikipedia overlap keys, and 10 project-curated overlap keys. Runtime deterministic service-context precedence and multi-result detail lookup were not changed.
- Exact skipped/unsourced evidence is consolidated, including Cybereason/consumer F-Secure/consumer McAfee, ambiguous Avast/AVG `afwServ.exe` and Cisco `sfc.exe`, script/interpreter tools, credential-theft/C2/tunnelling exclusions, unverified platform/helper names, and the generated ngrok structural limitation. These remain evidence boundaries, not negative platform findings.
- Threat-feed research consistency was audited as documentation only: 24 summary rows/sections, class distribution A7/B6/C11, dense retrieval evidence, unchanged permissive/restricted license lists, exactly one automatic MIT Phishing.Database recommendation, and all owner open questions still open. No feed or enforcement behavior changed.
- Final external verification PASS at `2026-12-22T08:37:33+01:00`: `cargo fmt --check` PASS; `cargo check --workspace` PASS in 0.24 seconds; semantic snapshot PASS; catalog-builder rebuild PASS with licence check ok and the exact counts above; semantic compare PASS with complete logical row multisets unchanged (main `d02d81b551d68ee2f757c75ad8ff520d37d437fc8090b343c2585bf5afb87a5a`, CC BY-SA `8625fd0b6eb2552c7cb39109acf16bce82cf1a68fa8b789634e7eab8bbbe87e9`); `.devin/check-catalog-final.sh` PASS with schema 4, exact checksums/multisets, zero normalized duplicate core identifiers, main artifact 14,143,488 bytes, embedded checksum `85b0303f5ce4bdb0964207fecfc9f153a04abfb4486a69b581e81002b6d79bc0`, growth 315,392 bytes since pre-CB01j and 684,032/692,224 cumulative bytes; `.devin/check-cb07-closeout.sh` PASS; cgroup peak 131 MiB.
- The rebuild changed SQLite file bytes in both artifacts and changed the main embedded checksum while preserving semantic content; the CC BY-SA embedded checksum stayed `2cba77f2776f7734b131289f5989031da123415f9d0d187ca93f4ee8b4c20304`. Byte-for-byte reproducibility is therefore explicitly not claimed. Full workspace tests, release build, and Windows `snm-fw` cross-check were correctly skipped by the generic change-dependent harness because no Rust/Cargo source changed; those results are not claimed.
- Honest remainder: Linux compile/builder and read-only audit evidence only; no Windows/macOS runtime validation, real platform service inventory, interactive catalog UI validation, endpoint-product runtime test, GUI smoke, or enforcement validation. Historical vendor links were not freshly re-downloaded. Structural gates cannot prove semantic accuracy of every vendor-document interpretation. Overlapping reference rows are descriptive deterministic data rather than exclusive ownership or trust decisions.

### DT11


Source: `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially DET-16.

Extend the port metadata table for about 120 ports with purpose, cleartext flag, usually_internal flag, and one factual note per port. `MALWARE_PORTS` remains unchanged.

Use factual sourced/service metadata already available in the project where possible. Do not turn port metadata into enforcement or scoring decisions. Add schema/lint/tests for enum/type validity, exact counts, cleartext/internal consistency, and display formatting used by later Assistant evidence blocks.

### DT12


Source: `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially DET-17 and DET-18.

Implement the local baseline store and controls:

- per app: first seen, destinations (maximum 200 with counts and last seen), hourly byte totals for 14 days, file size and modified time;
- update only from events the daemon already handles, aggregated when Assistant opens or in the existing maintenance tick; no new polling and no hashing;
- baseline findings require at least 7 days and 200 connections for that app;
- retention: 30 days destinations, 14 days hourly totals;
- Learn normal behaviour switch default on and Clear learned data button in Settings;
- baseline data counts inside the existing 10 MiB assistant bound; eviction order is cache, oldest baseline rows, feedback, then coverage.

Add migration, bounds, eviction-order, retention, aggregation, clear-button and no-new-polling tests. Document privacy/local-only behavior.

### DT13


Source: `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially DET-13. Depends on DT09 catalog expected-domain data.

Owner default is yes: when a known app connects to a domain on its catalog expected-domain list, suppress evaluators PB-T08, PB-T16, PB-T17 and PB-T18. This is only an evaluator condition; it must not change approved card text, firewall behavior, scorecard behavior, or catalog data.

Record the behavior in `docs/assistant.md`. Add positive/negative evaluator tests for exact suffix matching, unknown apps, apps without expected lists, subdomains, case normalization, and non-matching destinations.

### DT14


Source: `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially section D and DET-22.

Prepare owner-review material for the new card series without inventing wording. The owner prepares all card text in batches of 8 and approves it verbatim; the implementation agent prepares no card wording itself and must not ship unapproved text.

Before review material, list existing R and D card titles and remove any proposed new card that duplicates already-covered behavior. Verify fact availability for PB-S01, PB-S03, PB-P02 and PB-P05. If owner wording is not already supplied, set this row blocked-manual with the exact batch template/dedup report and stop.

Only after explicit owner approval may later rows embed the approved text. Existing `golden-renders.txt` remains untouched; new-card golden renders go in a separate file.

Owner approval and rescope recorded 2026-12-22:

Owner approved 2026-12-22 verbatim: PB-C01, C03, C04, C05, C06 and PB-B03, B04, U01, U02, U03; shared labels If you allow it / If you block it / If you ignore this for PB-C, PB-B, PB-U; PB-C06 suppresses PB-C01 for the same security-category row; two short batches of five accepted; PB-P03 and PB-S03 stay removed; PB-P02, PB-P05, PB-S01 deferred (facts unavailable).

The exact approved wording now exists as files:

- `.devin/task-inputs/assistant/dt14-review/batch-01-catalog-approved.json` SHA-256 `e6d61777829eb09f381efab5cf2545fe237dcc61f89e9c40fbd62ae45ee2a194`
- `.devin/task-inputs/assistant/dt14-review/batch-02-baseline-purpose-approved.json` SHA-256 `9b78f2e1cb4ea5a16743955a8e5b65e7d476cabd653e7d8b4e87165114d37b12`

Validation of the approval input passed before queueing: JSON syntax valid, five cards per batch in the required order, required prose fields present, no forbidden judgmental words, prose fields within the 80-word maximum, and placeholders consistent with the placeholder inventory. This row is documentation/approval bookkeeping only: no product source, embedded playbook, or golden render changed here.

### DT15


Source: `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially section D, DET-22 and DET-23.

Implement evaluators and embed owner-approved cards for groups C and P only after DT14 owner approval covers them:

- PB-C01, PB-C03, PB-C04, PB-C05, PB-C06;
- PB-P02, PB-P03, PB-P05.

First verify required facts: DNS-before-connect, encrypted-DNS ownership, refused-connection counters, remote-access/security catalog categories. If a fact source does not exist, implement the minimal deterministic fact source or honestly defer the exact card; do not fabricate evidence.

Informational C04/C05 have severity Low and are hidden when Sensitivity is Low. Every card needs fires/does-not-fire/not-when fixtures and separate golden renders. Do not touch existing goldens/approved text.

Owner rescope recorded 2026-12-22:

Implement only the owner-approved catalog batch from `.devin/task-inputs/assistant/dt14-review/batch-01-catalog-approved.json`: PB-C01, PB-C03, PB-C04, PB-C05 and PB-C06. PB-P02 and PB-P05 are deferred because facts are unavailable; PB-P03 stays removed as a duplicate. Do not implement protocol-group cards in this row.

Use the exact approved prose bytes and shared PB-C consequence labels `If you allow it`, `If you block it`, `If you ignore this`. PB-C06 suppresses PB-C01 for the same security-category row. Catalog facts are display-only post-scoring metadata on `ScoredItem` or a sibling struct; they must never enter `ItemContext`, preference features, score weights, or firewall decisions. Host matching must use one shared exact-or-dot-boundary function. PB-C04 and PB-C05 are fixed Low and hidden when Sensitivity is Low.

Where `adjust_spec` only names targets, use only existing approved target/instruction wording or report the exact missing prose; do not invent additional user-visible text. Each implemented card needs positive, negative and not-when fixtures plus renders in a separate new golden file. Existing `cards.json` prose and `golden-renders.txt` for the original 150 cards remain byte-locked.

### DT16


Source: `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially section D, DET-22 and DET-23.

Implement evaluators and embed owner-approved cards for groups B and U only after DT14 owner approval covers them:

- PB-B03, PB-B04;
- PB-U01, PB-U02, PB-U03.

Use the DT12 baseline store and DT10/DT15 domain purpose tags. U cards are informational severity Low and hidden when Sensitivity is Low. Enforce baseline minimums/retention exactly. Every card needs fires/does-not-fire/not-when fixtures and separate golden renders. Do not touch existing goldens/approved text.

Owner rescope recorded 2026-12-22:

Implement only the owner-approved baseline/purpose batch from `.devin/task-inputs/assistant/dt14-review/batch-02-baseline-purpose-approved.json`: PB-B03, PB-B04, PB-U01, PB-U02 and PB-U03.

Use the exact approved prose bytes and shared PB-B/PB-U consequence labels `If you allow it`, `If you block it`, `If you ignore this`. Baseline and catalog facts are display-only post-scoring metadata on `ScoredItem` or a sibling struct; they must never enter `ItemContext`, preference features, score weights, or firewall decisions. PB-B03 and PB-B04 fire only when learning is on and the app's baseline is ready. PB-U01, PB-U02 and PB-U03 are fixed Low and hidden when Sensitivity is Low. Host/purpose matching must use the shared exact-or-dot-boundary host function where applicable.

Where `adjust_spec` only names targets, use only existing approved target/instruction wording or report the exact missing prose; do not invent additional user-visible text. Each implemented card needs positive, negative and not-when fixtures plus renders in a separate new golden file. Existing `cards.json` prose and `golden-renders.txt` for the original 150 cards remain byte-locked.

### DT17


Source: `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially section D, DET-22 and DET-23.

Implement evaluators and embed owner-approved cards for group S only after DT14 owner approval covers them: PB-S01 and PB-S03.

First verify whether prompt counts and temporary-rule expiry/activity facts already exist. If absent, implement the minimal deterministic counters/fact source without new continuous polling. Every card needs fires/does-not-fire/not-when fixtures and separate golden renders. Do not touch existing goldens/approved text.

Owner closeout recorded 2026-12-22:

DT17 is closed as deferred. PB-S01 is deferred because exact historical prompt-count facts are unavailable. PB-S03 stays removed as a duplicate of existing deferred PB-R09. No owner wording is required now, no evaluator or card is implemented, and no daemon/schema/fact-collection change is authorized by this closeout.

### DT18


Source: `.devin/task-inputs/assistant/03-DETERMINISTIC-ASSISTANT-REQUIREMENTS.md`, especially DET-20 and DET-21.

Settings → Assistant additions:

- keep restore dismissed and reset assistant data;
- Sensitivity Low/Normal/High multiplying values in `thresholds.rs`: Low ×2, Normal ×1, High ×0.5;
- finding-group checkboxes for Rules, Threats, DNS, Network, TLS, Catalog, Protocol, Baseline, Purpose, Hygiene;
- Learn normal behaviour and Clear learned data controls from DT12;
- Muted list with Unmute.

Threshold numbers live only in `thresholds.rs`. Normal defaults for new rules: unusual hour 14 days with no traffic, refused connections 20 per minute, prompt fatigue 5 per day. Group visibility must not change facts, severity ordering, enforcement, or approved card wording; it only filters display/evaluator emission as documented. Add settings persistence, migration, sensitivity multiplier, group filtering, mute/unmute, and reduced-width UI tests.

### SX01

Source: `.devin/task-inputs/assistant/04-AGREED-AFTER-MODEL-DECISION.md` section 6 SX01. Depends on completed DT15/DT16 fact plumbing.

Implement zero-point Scorecard context lines in new `scorecard/context_lines.rs`: `ContextLine { id, label, value }` and `context_lines(item, facts) -> Vec<ContextLine>`. The facts struct is display-only, filled after scoring; it must never enter `ItemContext`, preference features, weights, firewall decisions, or `factors.rs`/`score.rs`/`model.rs`.

Implement the exact ordered lines and destination-purpose tag mapping from the requirements: expected destinations, destination purpose, program type, install folder, program file. Omit unknown facts. Details panel section `Context (not scored)` shows at most five lines plus exact note `Information only. These lines do not change the score.` Hide when empty.

Tests required: every line appears/disappears with facts; `score_item` output identical with/without lines; source scan proves scoring modules do not reference context lines; tag table covers every catalog tag id.

### SX02

Source: `.devin/task-inputs/assistant/04-AGREED-AFTER-MODEL-DECISION.md` section 6 SX02.

First verify what PB-T12 already stores and record that finding before designing storage. Implement additive table `scorecard_history(item_key, day, score, band, PRIMARY KEY(item_key, day))`. Write at most once per item per day from the run-result handler using in-memory `last_written_day` and `INSERT OR REPLACE`; only when learning is on. Prune beyond 30 days in maintain. Clear learned data and reset remove the table contents. Add exact approved disclosure text `a daily attention score per item` to `LEARNING_STORAGE_DISCLOSURE`.

Implement `load_history(db, item_key)` and pure `trend_summary(points) -> { first, last, band_since_day }`. Details section `Last 30 days` shows up to 30 small bars, height by score and colour by band with band also in text, plus `Score {first} to {last}. {Band} since {date}.`; fewer than three points show `Not enough history yet.`

Tests: one write/day, prune edge, clear, band-since rising/falling/flat, learning off writes nothing. No daemon change, polling, timer, or network access.

### SX03

Source: `.devin/task-inputs/assistant/04-AGREED-AFTER-MODEL-DECISION.md` section 6 SX03.

First inspect and record in row notes exactly what `PresentationMode::Applications` and `app_score_rows` already show; add only missing behavior.

Implement new `scorecard/rollup.rs` with `AppRollup { app_key, app_name, items, review_count, high_count, max_score, newest_first_seen, last_seen }`. Applications mode shows highest band, `{n} to review`, and `New` when `newest_first_seen` is within `NEW_ITEM_DAYS = 7`.

Add `ScoreSort::Newest` (first seen newest-first, tie-break item key) and filter `New this week`. Keep sorting deterministic and avoid touching weights, bands, preference features, or firewall decisions.

Tests: rollup counts, exact 7-day edge, sort determinism, filter combinations, 1000-row check.

### SX04

Source: `.devin/task-inputs/assistant/04-AGREED-AFTER-MODEL-DECISION.md` section 6 SX04.

First verify how `save_decision` feeds the preference model and record it. Implement additive table `scorecard_marks(scope, key, decision, expires_at, created_at, PRIMARY KEY(scope, key))` with scopes app (`app_key`) and destination (`host_key`). Item marks remain in the existing feedback table.

`resolve_feedback` precedence is item, then app, then destination, ignoring expired marks. Compute per item when building `Prefetch.feedback` so `ItemContext.feedback` and factors R02/R03 remain unchanged. An app/destination looks-fine mark must not apply when S01 or S02 is active; panel text exactly `Your mark is not applied because: {factor title}.`

Expiry choices: 30 days, 1 year, never. Prune in maintain. Clear learned/reset removes rows. Preference-model training remains item-level only; catalog is not involved. UI: Looks fine offers `This item`, `This app`, `This destination` plus expiry choice; Marks list shows scope, name, decision, expires, Remove.

Tests: precedence, expiry edge, S01/S02 exclusion, removal, clear learned, training samples unchanged.

### SX05

Source: `.devin/task-inputs/assistant/04-AGREED-AFTER-MODEL-DECISION.md` section 6 SX05.

Extend `model.rs` `Unusualness` with components `Vec<{ id, label, surprise, share_percent }>`. Preserve exactly: host 0.4, port 0.2, ASN 0.2, hour 0.2 weights; ASN-missing renormalization; unusualness value; bonus. Do not touch `WEIGHTS`, band thresholds, preference features, or firewall decisions.

Use labels `Destination`, `Port`, `Network owner`, `Hour of day`. Shares use largest-remainder rounding and add to 100. Details line exact form: `Mostly from: Destination {x}%, Hour of day {y}%, Port {z}%.` Show only components above 10%.

Tests: shares sum to 100, ASN-missing case, value and bonus unchanged against golden numbers.

### SX06

Source: `.devin/task-inputs/assistant/04-AGREED-AFTER-MODEL-DECISION.md` section 6 SX06.

Implement read-only `findings_for_item(item_key) -> { count, max_severity, first_case_id }` in `assistant/review.rs`, using the latest completed review only and returning nothing when no review exists or Assistant is off.

Scorecard row badge exact form `{n} findings`, with highest severity text and hidden at zero. Details button `Open in Assistant` uses a new `assistant_open_case(case_id)` callback. The existing Adjust link back to Scorecard remains. Keep this as thin glue; no daemon/polling/network/timer and no scoring/firewall effect.

Tests: counts/severity match, no badge when empty or disabled, button targets the right case.

### SX07

Source: `.devin/task-inputs/assistant/04-AGREED-AFTER-MODEL-DECISION.md` section 6 SX07.

First verify which save-file dialog pattern the app already uses and record it. Implement new `scorecard/export.rs` with `to_csv(items, learning) -> String`.

Exact columns: app, destination, remote_ip, ports, protocol, country, network_owner, band, score, main_reason, first_seen_utc, last_seen_utc, decision, factor_ids, catalog_entry.

Use RFC 4180 quoting. A cell starting with `=`, `+`, `-`, `@`, tab or CR gets a leading apostrophe. ISO 8601 UTC times. Semicolon-separated factor ids. At most `MAX_SCORECARD_ROWS`; honor current filters and sort. Use the existing save-file dialog pattern. Cancel writes nothing. Button text `Export CSV`.

Tests: quoting, spreadsheet-formula guard, ISO times, empty list gives header only, cancel path.

### NGX01

Source: `.devin/task-inputs/assistant/04-AGREED-AFTER-MODEL-DECISION.md` section 7 NGX01.

First verify existing graph hover/legend/filter/search capabilities and data available for dashed edges/threat badge; record findings. Implement new `network/graph_info.rs` with `node_badges(device, ctx)` and `hover_text(device, ctx)`.

Badge rules: open Assistant findings/severity using logic behind `network_graph_assistant_highlights`; threat from device threat-indicator hits; `is_new` within `NEW_DEVICE_HOURS = 24` in `thresholds.rs`; unmanaged forwarded device without device rules; services open-port count. Extend `NetworkGraphNodeRow` with badge fields. Every badge needs number/short word, not colour alone.

Hover callback `node_hover_changed(string, bool)` and `hover_card_text`; build hover text only in callback, never per-second rebuild. Max 6 lines/240 chars with exact required sparse/full content. Edges get solid/dashed style and `upload_dominant`; dashed only when existing blocked-history/prompt data supports it. Legend exact strings are in the requirements.

Tests: badge rules, full/sparse hover, callback-only construction, layout signature unchanged, GUI smoke.

### NGX02

Source: `.devin/task-inputs/assistant/04-AGREED-AFTER-MODEL-DECISION.md` section 7 NGX02.

Implement new `network/graph_filter.rs` with `GraphFilter { kinds, online_only, has_findings, new_only, cluster, query }` and deterministic `matches`. Query is case-insensitive substring over name, IPs, hostname, vendor and MAC; MAC comparison ignores separators so `aa:bb`, `AA-BB`, `aabb` match.

Non-matching nodes draw at 25% opacity and keep positions. No layout recompute on filter change. Show `{m} of {n} devices match`. Controls: search box, type dropdown, `Online only`, `Has findings`, `New`, cluster dropdown, `Clear filters`.

Add list view with header switch `Graph | List` (requirement text; avoid pipe in row title only). Columns: Name, IP, MAC, Vendor, Type, Status, Last seen, Findings, Traffic (1 h). Header-click sort, ties by device id, same filters, max 500 rows. Row/node selection syncs both ways.

Tests: every filter, MAC forms, sort determinism, selection sync, `should_request_layout` false after filter change, 500-row check.

### NGX03

Source: `.devin/task-inputs/assistant/04-AGREED-AFTER-MODEL-DECISION.md` section 7 NGX03.

First verify what forwarded-device traffic rows contain and record findings. Implement new `network/device_sections.rs`, rendered by `show_network_device_details` after identity and before actions.

Sections: Traffic (24 hours) top five applications/destinations for connections between this computer and device, using forwarded talker rows for forwarded devices; exact note `Connections seen by this computer.` and empty text `No connections seen in the last 24 hours.` Services: open ports with port-table names, mDNS services, SSDP server/type. History: first seen, last seen, online/offline since; no address history because that needs new storage. Findings: open Assistant cases for device with `Open in Assistant`. Keep existing forwarded-device rules section.

Each list max five lines with `Show more`. Sanitize device/app/host strings with existing sanitizers. Tests: empty states, ordering, truncation, sanitization.

### NGX04

Source: `.devin/task-inputs/assistant/04-AGREED-AFTER-MODEL-DECISION.md` section 7 NGX04. Depends on NGX01-NGX03.

Implement `network_graph_internet_expanded` and `expanded_app`. Internet details gets `Show applications`; collapsing restores exact earlier layout. Expanded state shows up to 12 deterministic application nodes prefixed `app:` around Internet, from live connections by connection count/bytes, with app icon/name and existing Scorecard band colour only when a result already exists. Clicking app shows up to 15 destination nodes prefixed `dest:` grouped by network owner/country (`unknown network` when geo missing). Clicking destination opens Scorecard tab on that item.

Cap 40 virtual nodes plus `+{n} more`. Virtual nodes are never saved as positions. Extend `GraphLayoutRequest` so worker placement is deterministic. Do not start a Scorecard run. Exact panel note: `Shows connections this computer made. It does not show other devices' traffic unless forwarding is on.`

Tests: layout determinism, caps, collapse restores layout, click mapping, no work when tab hidden.

### QL08

Source: `.devin/task-inputs/assistant/04-AGREED-AFTER-MODEL-DECISION.md` section 8. Final gate after SX01-SX07 and NGX01-NGX04.

Run or orchestrate: `cargo fmt --check`, `cargo check --workspace`, `cargo test --workspace --no-fail-fast`, playbook-lint, `.devin/check-static.sh`, `.devin/check-leaks.sh`, `.devin/check-cpu.sh`, `.devin/check-security.sh`, release build, and Scorecard plus Network graph GUI smoke checks. Use the external verification phase for heavyweight commands.

Report Scorecard with 1000 rows (render time, memory), graph with 500 nodes (time per update, memory), and added database size. Update docs, README, REQUIREMENTS, help text, CHANGELOG and learning storage disclosure. Confirm no card text, golden file, weight, or band threshold changed outside DT15/DT16 additions. Document Linux/platform evidence boundaries honestly.
