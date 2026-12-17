# QL06 final continuation quality gate

- started: 2026-12-17T07:42:42+01:00
- host: Linux 7.0.0-44-generic x86_64 GNU/Linux
- rustc: rustc 1.99.0 (b940084d7 2026-09-28)
- cargo: cargo 1.99.0 (5f94df478 2026-08-27)
- memory/parallelism: .devin/run-capped.sh with SNM_MEMORY_LIMIT=4G, CARGO_BUILD_JOBS=1, sequential steps
- pre-SC01 release GUI baseline: 38,646,264 bytes (PF01 final measurement, the recorded pre-scorecard baseline)

## Step results

| Step | Result | Seconds |
|---|---:|---:|
| queue prerequisite preflight | PASS | 0 |
| cargo fmt --check | PASS | 1 |
| cargo check --workspace | PASS | 1 |
| cargo test --workspace --no-fail-fast | PASS | 62 |
| cargo check -p snm-fw --target x86_64-pc-windows-gnu | PASS | 0 |
| cargo check -p snm-daemon --target x86_64-pc-windows-gnu | PASS | 0 |
| cargo check -p snm-app --target x86_64-pc-windows-gnu | PASS | 1 |
| TLS feature-on daemon check | PASS | 0 |
| cargo check -p snm-daemon --no-default-features | PASS | 0 |
| TLS feature-off focused tests | PASS | 0 |
| cargo build --release | PASS | 1 |
| .devin/quality-gate.sh | PASS | 421 |
| daemon Linux namespace integration suite | PASS | 138 |
| firewall Linux namespace integration tests | PASS | 2 |
| DNS bypass Linux namespace integration test | PASS | 0 |
| LAN discovery namespace integration test | PASS | 18 |
| reduced-width Scorecard release GUI smoke | PASS | 17 |
| scorecard release benchmark | PASS | 186 |
| adblock ignored release benchmark acceptance test | PASS | 27 |
| adblock compiled-index release benchmark | PASS | 21 |

## Release artifact sizes

| Artifact | Bytes |
|---|---:|
| target/release/spacenetmon | 45794168 |
| target/release/spacenetmond | 6580840 |
| crates/snm-app/assets/icons/icons.pack | 2431055 |

Release GUI change from the recorded pre-SC01 PF01 baseline (38,646,264 bytes): 7147904 bytes.

## Workspace test result lines

aggregate across 23 test targets: 696 passed, 0 failed, 6 ignored, 0 measured, 95 filtered out

```text
test result: ok. 261 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 6.21s
test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 74 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.43s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 37 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 4.89s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s
test result: ok. 140 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 36.18s
test result: ok. 27 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.64s
test result: ok. 48 passed; 0 failed; 3 ignored; 0 measured; 0 filtered out; finished in 1.11s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 95 filtered out; finished in 0.00s
test result: ok. 95 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.31s
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```

## Quality-gate report summaries

```text
STATIC: - result: PASS
LEAKS package results: - result: PASS - result: PASS - result: PASS - result: PASS
CPU: - average cpu: 4.37% (limit 8.00%) - growth: -3.67 percentage points (limit 3.00) - peak RSS: 205592 KiB - RSS growth: 0.22% (limit 10.00%) - result: PASS
SECURITY: - result: PASS
```

## Namespace and GUI smoke summaries

```text
daemon summary:
daemon-netns-summary: 22 passed, 0 failed, 22 total

daemon individual results:
==> netns_quic_block_installs_without_tcp_transparent_redirect
<== PASS: netns_quic_block_installs_without_tcp_transparent_redirect
==> netns_transparent_application_block_uses_local_process_attribution
<== PASS: netns_transparent_application_block_uses_local_process_attribution
==> netns_transparent_non_tls_traffic_passes_through_original_destination
<== PASS: netns_transparent_non_tls_traffic_passes_through_original_destination
==> netns_transparent_ipv6_non_tls_traffic_passes_through_original_destination
<== PASS: netns_transparent_ipv6_non_tls_traffic_passes_through_original_destination
==> netns_transparent_ipv6_application_block_uses_local_process_attribution
<== PASS: netns_transparent_ipv6_application_block_uses_local_process_attribution
==> netns_transparent_redirect_is_not_partially_installed_without_ipv6_listener
<== PASS: netns_transparent_redirect_is_not_partially_installed_without_ipv6_listener
==> netns_lan_explicit_proxy_acl_rebind_and_udp443_fallback
<== PASS: netns_lan_explicit_proxy_acl_rebind_and_udp443_fallback
==> netns_forwarded_device_transparent_redirect_passes_through_ipv4_and_ipv6
<== PASS: netns_forwarded_device_transparent_redirect_passes_through_ipv4_and_ipv6
==> netns_forwarded_device_interface_and_mac_pins_are_enforced
<== PASS: netns_forwarded_device_interface_and_mac_pins_are_enforced
==> netns_prompt_rule_holds_and_releases_outbound_tcp_packet
<== PASS: netns_prompt_rule_holds_and_releases_outbound_tcp_packet
==> netns_per_application_reject_fails_outbound_tcp_connect_fast
<== PASS: netns_per_application_reject_fails_outbound_tcp_connect_fast
==> netns_numeric_threat_indicators_enforce_outbound_drops
<== PASS: netns_numeric_threat_indicators_enforce_outbound_drops
==> netns_numeric_threat_indicators_enforce_forwarded_drops
<== PASS: netns_numeric_threat_indicators_enforce_forwarded_drops
==> netns_routed_threat_forward_exceptions_bypass_only_configured_sources
<== PASS: netns_routed_threat_forward_exceptions_bypass_only_configured_sources
==> netns_forwarded_device_rules_match_mac_and_follow_neighbour_ip_changes
<== PASS: netns_forwarded_device_rules_match_mac_and_follow_neighbour_ip_changes
==> netns_static_block_rule_reports_exact_rule_attribution
<== PASS: netns_static_block_rule_reports_exact_rule_attribution
==> netns_once_block_rule_expires_after_first_kernel_hit
<== PASS: netns_once_block_rule_expires_after_first_kernel_hit
==> netns_until_app_exits_program_rule_expires_after_script_process_exit
<== PASS: netns_until_app_exits_program_rule_expires_after_script_process_exit
==> netns_program_rule_blocks_matching_executable_and_changed_pin_prompts
<== PASS: netns_program_rule_blocks_matching_executable_and_changed_pin_prompts
==> netns_scoped_quic_classification_allows_out_of_scope_and_blocks_scoped_sni
<== PASS: netns_scoped_quic_classification_allows_out_of_scope_and_blocks_scoped_sni
==> netns_dns_bypass_config_syncs_but_stays_gated_without_local_resolver
<== PASS: netns_dns_bypass_config_syncs_but_stays_gated_without_local_resolver
==> netns_lan_dns_zones_and_forwarded_device_detection
<== PASS: netns_lan_dns_zones_and_forwarded_device_detection

firewall/DNS-bypass test result lines:
test linux::tests::applying_owned_table_in_namespace_leaves_other_tables_unchanged ... ok
test linux::tests::forwarding_accounting_objects_are_accepted_in_live_namespace ... ok
test linux::tests::nft_json_counters_are_read_from_live_namespace_ruleset ... ok
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 92 filtered out; finished in 2.35s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 95 filtered out; finished in 0.00s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 94 filtered out; finished in 0.00s

LAN/GUI evidence:
LAN discovery namespace test: starting
LAN discovery namespace test: PASS
window geometry: 1280x720+0+0
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql06-gui/01-overview-1280x720.png colors=1221 mean_rgb=(25.64, 60.64, 75.43)
click target: root 920,73 (window-relative 920,73, intended Scorecard tab)
screenshot: /home/szefi/Documents/Github/SpaceNetMon/.devin/verification/ql06-gui/02-scorecard-1280x720.png colors=1406 mean_rgb=(27.83, 63.83, 78.16)
tab-strip changed pixels near click: 3468 in x 800..1040, y 55..90
post-click content-difference ratio: 0.2125 (heuristic threshold 0.0800)
gui-smoke-scorecard: PASS
```

## Benchmark evidence

```text
scorecard:
test scorecard::score::tests::scorecard_benchmark_scores_ten_thousand_items_under_budget ... scorecard benchmark: 10,000 items in 19.657 ms (1000000)
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 262 filtered out; finished in 0.02s

adblock ignored acceptance benchmark:
test filter::tests::compiled_index_release_performance_300k_domains ... parsed 300000 rules in 503.139117ms; compiled in 383.156603ms; active 300000, redundant 0; index rss delta Some(18264)
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 37 filtered out; finished in 0.57s

adblock compiled index:
fixture: deterministic synthetic domains=1000000; no downloaded or restricted data
baseline rss Some(2164) KiB hwm Some(2168) KiB
fixture generation: 135.509976ms; bytes 19471200; rss Some(21316) KiB
parse: 396.597355ms; domain_rules 1000000 network_rules 0 unsupported 0; rss Some(91632) KiB hwm Some(91632) KiB
compile[mapped]: 1.881967001s; active 1000000 redundant 0; artifact Some(15327867) bytes; rss Some(131920) KiB hwm Some(192552) KiB
cache reopen[mapped]: 40.726µs; rss Some(131920) KiB
idle after dropping input/rules: rss Some(3284) KiB hwm Some(192552) KiB
hit lookup: throughput 683625 lookups/s p50 1.218µs p90 1.386µs p99 1.679µs max 19.631µs
miss lookup: throughput 1299491 lookups/s p50 695ns p90 706ns p99 718ns max 9.962µs
post-lookup rss Some(20392) KiB hwm Some(192552) KiB
reload/swap: replacement compile 1.847939964s; critical swap 520.721µs; concurrent lookups 2784546 in 4.000000966s (696136/s), worst 893 us; rss Some(18488) KiB hwm Some(208916) KiB

Ignored encrypted-DNS/GeoIP download tests are network-dependent utility tests, not required offline release benchmarks, and are intentionally outside this final gate.
```

## Completion

- finished: 2026-12-17T07:57:38+01:00
- elapsed seconds: 896
- Windows cross C compiler: /tmp/snm-mingw-root/usr/bin/x86_64-w64-mingw32-gcc-posix
- cgroup memory peak while final gate was active: 4096 MiB
- result: PASS
