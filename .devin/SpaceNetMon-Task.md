# Devin autonomous task list — SpaceNetMon remaining requirements

This file is the sequential task queue for `.devin/taskloop.sh`. Each run picks the first row whose Status is `pending` or `in_progress`, works only that task, verifies it, updates this file, commits, pushes, and stops.

Status values: `pending` | `in_progress` | `done` | `blocked`

Rules for the agent working this file:

- Mark the row `in_progress` before starting and `done` only after the task-specific verification passes.
- Never fake completion. Use `blocked` plus a precise reason when genuinely impossible in the available environment.
- One task per agent run. After committing and pushing, stop.
- Do not execute independent builds/tests/checks in parallel. Use `.devin/run-capped.sh` for heavyweight commands; the memory ceiling is 4 GiB unless the user explicitly changes `SNM_MEMORY_LIMIT`.
- Never revert unrelated working-tree changes.
- Use `.devin/taskfile.sh` for row mutations; do not edit table rows directly.
- Append a one-line outcome to `.devin/WORKLOG.md` when a task completes or becomes blocked.
- The table is a summary. The authoritative scope lives in the matching `### <id>` section under `## Task details`.
- Commit subject must be concise. The commit body MUST describe everything done for the task: behavior changes, implementation details, files/areas changed, verification commands/results, platform limits, and remaining caveats. Vague one-line commit messages are forbidden.
- Push after every completed task with `git -c credential.helper=store push origin main`.
- Quality gates QL01-QL05 are intentionally last. They must not be marked done while unresolved requirement rows remain pending or in_progress. Rows blocked by unavailable platform hardware must carry exact evidence and may be left blocked while quality work proceeds only if the user accepts that limitation in the notes.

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
