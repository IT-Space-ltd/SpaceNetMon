# RL102 final v1.0.2 release validation gate

- started: 2026-12-19T18:04:12+01:00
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
| cargo check --workspace | PASS | 2 |
| cargo test --workspace --no-fail-fast | PASS | 63 |
| catalog static final consistency gate | PASS | 0 |
| catalog process lookup cache-miss budget | PASS | 2 |
| metadata worker cache-miss budget | PASS | 0 |
| release metadata workflow notes readiness | PASS | 0 |
| cargo check -p snm-fw --target x86_64-pc-windows-gnu | PASS | 1 |
| cargo check -p snm-daemon --target x86_64-pc-windows-gnu | PASS | 0 |
| cargo check -p snm-app --target x86_64-pc-windows-gnu | PASS | 1 |
| TLS feature-on daemon check | PASS | 0 |
| cargo check -p snm-daemon --no-default-features | PASS | 1 |
| TLS feature-off focused tests | PASS | 0 |
| cargo build --release | PASS | 188 |
| .devin/quality-gate.sh | PASS | 446 |
| daemon Linux namespace integration suite | PASS | 138 |
| firewall Linux namespace integration tests | PASS | 3 |
| DNS bypass Linux namespace integration test | PASS | 0 |
| LAN discovery namespace integration test | PASS | 21 |
| reduced-width Scorecard release GUI smoke | PASS | 15 |
| scorecard release benchmark | PASS | 2 |
| adblock ignored release benchmark acceptance test | PASS | 0 |
| adblock compiled-index release benchmark | PASS | 6 |

## Release artifact sizes

| Artifact | Bytes |
|---|---:|
| target/release/spacenetmon | 47995896 |
| target/release/spacenetmond | 6617768 |
| crates/snm-app/assets/icons/icons.pack | 2431055 |

Release GUI change from the recorded pre-SC01 PF01 baseline (38,646,264 bytes): 9349632 bytes.

## Workspace test result lines

aggregate across 24 test targets: 784 passed, 0 failed, 8 ignored, 0 measured, 95 filtered out

```text
test result: ok. 317 passed; 0 failed; 4 ignored; 0 measured; 0 filtered out; finished in 6.16s
test result: ok. 17 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 82 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.44s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test result: ok. 41 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 5.10s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s
test result: ok. 151 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 31.27s
test result: ok. 28 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.48s
test result: ok. 48 passed; 0 failed; 3 ignored; 0 measured; 0 filtered out; finished in 1.06s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 95 filtered out; finished in 0.00s
test result: ok. 95 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.35s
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
CPU: - average cpu: 3.07% (limit 8.00%) - growth: 0.40 percentage points (limit 3.00) - peak RSS: 179288 KiB - RSS growth: 0.05% (limit 10.00%) - result: PASS 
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
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 92 filtered out; finished in 2.34s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 95 filtered out; finished in 0.00s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 94 filtered out; finished in 0.00s

LAN/GUI evidence:
LAN discovery namespace test: starting
LAN discovery namespace test: PASS
window geometry: 1280x720+0+0
screenshot: /home/szefi/Documents/Github/SpaceNetMon-hotfix-1.0.2/.devin/verification/rl102-gui/01-overview-1280x720.png colors=1197 mean_rgb=(25.68, 60.63, 75.43)
click target: root 920,73 (window-relative 920,73, intended Scorecard tab)
screenshot: /home/szefi/Documents/Github/SpaceNetMon-hotfix-1.0.2/.devin/verification/rl102-gui/02-scorecard-1280x720.png colors=1404 mean_rgb=(27.82, 63.86, 78.18)
tab-strip changed pixels near click: 3468 in x 800..1040, y 55..90
post-click content-difference ratio: 0.2091 (heuristic threshold 0.0800)
gui-smoke-scorecard: PASS
```

## Benchmark evidence

```text
scorecard:
test scorecard::score::tests::scorecard_benchmark_scores_ten_thousand_items_under_budget ... scorecard benchmark: 10,000 items in 18.036 ms (1000000)
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 320 filtered out; finished in 0.02s

adblock ignored acceptance benchmark:
test filter::tests::compiled_index_release_performance_300k_domains ... parsed 300000 rules in 381.320399ms; compiled in 322.620828ms; active 300000, redundant 0; index rss delta Some(18264)
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 41 filtered out; finished in 0.43s

adblock compiled index:
fixture: deterministic synthetic domains=1000000; no downloaded or restricted data
baseline rss Some(2176) KiB hwm Some(2180) KiB
fixture generation: 95.526156ms; bytes 19471200; rss Some(21264) KiB
parse: 206.68229ms; domain_rules 1000000 network_rules 0 unsupported 0; rss Some(91708) KiB hwm Some(91708) KiB
compile[mapped]: 1.455759361s; active 1000000 redundant 0; artifact Some(15327867) bytes; rss Some(131976) KiB hwm Some(192764) KiB
cache reopen[mapped]: 10.476µs; rss Some(131976) KiB
idle after dropping input/rules: rss Some(3340) KiB hwm Some(192764) KiB
hit lookup: throughput 790813 lookups/s p50 893ns p90 1.439µs p99 2.324µs max 523.529µs
miss lookup: throughput 1791292 lookups/s p50 491ns p90 504ns p99 589ns max 3.981µs
post-lookup rss Some(20448) KiB hwm Some(192764) KiB
reload/swap: replacement compile 1.59265085s; critical swap 380ns; concurrent lookups 4481598 in 4.000000911s (1120399/s), worst 851 us; rss Some(18544) KiB hwm Some(209008) KiB

Ignored encrypted-DNS/GeoIP download tests are network-dependent utility tests, not required offline release benchmarks, and are intentionally outside this final gate.
```


## Catalog final evidence

The process/metadata cache-miss measurements reuse the production budget tests introduced by CB06; their test-output labels retain `CB06` as the introducing row even when this report is generated for CB07 or RL102.

```text
static consistency:
catalog-final: core entries=751 identifiers=2290 aliases=112 coverage_rows=1131
catalog-final: main sqlite entries=14464 identifiers=64144; ccbysa entries=36 identifiers=36; main_bytes=13955072 growth_from_pre_batch=495616 growth_from_pre_program=503808
catalog-final: security batch growth cb01j=8192 cb01k=90112 cb01l=28672 closeout_since_pre_cb01j=126976 current_since_pre_cb01j=126976; per_batch_limit_bytes=153600
catalog-final: sqlite metadata schema=2 catalog_version=2026-12-19 embedded_sha256=09477fb0c00cbd0f000c85bc1bd3304c816cf137e1153a762faf870bf0dbd57c
catalog-final: embedded content checksums=match
catalog-final: normalized duplicate core identifiers=0
catalog-final: project TSV/SQLite entry identifier alias multisets=exact
catalog-final: PASS

process lookup budget:
test catalog::tests::process_lookup_cache_misses_measure_below_one_millisecond ... CB06 catalog process lookup cache-miss evidence (catalog pages and fixed prepared statements pre-warmed): 160 samples, p50 166.479µs, p95 169.784µs, max 175.984µs, over_1ms=0
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 320 filtered out; finished in 0.38s

metadata worker budget:
test app_metadata::tests::linux_metadata_worker_cache_misses_measure_below_twenty_milliseconds_per_app ... CB06 Linux metadata worker cache-miss evidence (shared desktop scan pre-warmed): 64 samples, p50 3.236139ms, p95 3.329051ms, max 3.480674ms, over_20ms=0
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 320 filtered out; finished in 0.22s
```

## Release readiness evidence

This release-final gate validates release metadata, workflow syntax/shape, embedded release-note evidence, exact catalog artifact identity, and TI-R report-only boundaries before any tag exists. It deliberately performs no tag, push, GitHub release publication, asset download, or merge; those live release operations and their evidence remain finalize-phase requirements after this validation passes.

```text
release-readiness: PASS
version alignment: 1.0.2 across 7 first-party crates, Cargo.lock, macOS plist, NSIS default, README, and workflow dispatch default
workflow shape: YAML parses; sha256 checkouts use fetch-depth 0; all expected build/package/publish jobs and catalog/license asset staging markers are present
release notes: required macOS-notification, catalog, security/network batch, threat-report, firewall-UX, PF02-PF07 measurement, asset, and platform-caveat evidence markers are present
catalog identity: final post-CB01l SQLite sizes/counts/versions/embedded and file SHA-256 values match the documented release artifact
threat-feed research: report-only document present with 24 candidates classified A=7/B=6/C=11; no feed adoption claimed
release tag expected later: v1.0.2; this check performs no tag, push, publication, or network mutation
```

## Completion

- finished: 2026-12-19T18:19:02+01:00
- elapsed seconds: 890
- Windows cross C compiler: /tmp/snm-mingw-root/usr/bin/x86_64-w64-mingw32-gcc-posix
- cgroup memory peak while final gate was active: 4096 MiB
- result: PASS
