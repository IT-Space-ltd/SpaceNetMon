# Memory leak gate

Date: 2026-12-13T02:07:01Z

Valgrind Memcheck runs one package at a time through .devin/run-capped.sh with a single test thread: Memcheck serializes every guest thread onto one emulated CPU, so parallel test threads starve in-process loopback peers and turn fixed test timeouts into flakes. Definite and indirect leaks fail; still-reachable dependency/test-harness retention is reported but not automatically fatal. GUI coverage is excluded unless QL02 demonstrates it fits the memory cap.

## snm-core

- result: PASS

```text
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.11s
     Running unittests src/lib.rs (target/debug/deps/snm_core-889956ee515f550b)
==659519== Memcheck, a memory error detector
==659519== Copyright (C) 2002-2024, and GNU GPL'd, by Julian Seward et al.
==659519== Using Valgrind-3.26.0 and LibVEX; rerun with -h for copyright info
==659519== Command: /home/szefi/Documents/Github/SpaceNetMon/target/debug/deps/snm_core-889956ee515f550b --test-threads=1
==659519== 

running 21 tests
test filter::tests::compiled_index_release_performance_300k_domains ... ignored, release-build performance acceptance check
test filter::tests::hosts_file_entries_are_exact_only ... ok
test filter::tests::network_ranges_are_merged_and_binary_searchable ... ok
test filter::tests::plain_and_adblock_domain_rules_match_subdomains ... ok
test filter::tests::precedence_is_safety_personal_allow_personal_block_exception_then_lists ... ok
test filter::tests::redundant_child_exact_entries_are_dropped ... ok
test filter::tests::reference_cross_check_for_generated_names ... ok
test filter::tests::underscore_names_and_network_entries_are_accepted ... ok
test filter::tests::unicode_bom_crlf_and_single_label_list_entries_are_normalized ... ok
test tests::forwarded_tls_device_entries_accept_interface_and_mac_pins ... ok
test tests::forwarded_tls_devices_are_exact_ip_networks ... ok
test tests::forwarding_zone_validation_rejects_bad_names_and_duplicate_names ... ok
test tests::forwarding_zone_validation_rejects_empty_enabled_zone_and_duplicate_interfaces ... ok
test tests::threat_firewall_validation_and_canonicalization_are_bounded ... ok
test tests::threat_forward_exceptions_use_the_pinned_forwarded_source_grammar ... ok
test tests::tls_application_identity_fields_are_validated ... ok
test tests::tls_application_scope_can_pin_interpreted_script_identity ... ok
test tests::tls_application_scope_hash_pins_must_match_exactly ... ok
test tests::tls_config_validation_and_never_intercept_matching ... ok
test tests::tls_scope_entry_matching_uses_domain_or_exact_application_identity ... ok
test tests::transparent_tls_validation_accepts_explicitly_ported_application_scope ... ok

test result: ok. 20 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 5.32s

==659519== 
==659519== HEAP SUMMARY:
==659519==     in use at exit: 596 bytes in 3 blocks
==659519==   total heap usage: 732,323 allocs, 732,320 frees, 189,245,326 bytes allocated
==659519== 
==659519== LEAK SUMMARY:
==659519==    definitely lost: 0 bytes in 0 blocks
==659519==    indirectly lost: 0 bytes in 0 blocks
==659519==      possibly lost: 48 bytes in 1 blocks
==659519==    still reachable: 548 bytes in 2 blocks
==659519==         suppressed: 0 bytes in 0 blocks
==659519== Reachable blocks (those to which a pointer was found) are not shown.
==659519== To see them, rerun with: --leak-check=full --show-leak-kinds=all
==659519== 
==659519== For lists of detected and suppressed errors, rerun with: -s
==659519== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
```

## snm-ipc

- result: PASS

```text
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.09s
     Running unittests src/lib.rs (target/debug/deps/snm_ipc-522fd426b1152fc1)
==659642== Memcheck, a memory error detector
==659642== Copyright (C) 2002-2024, and GNU GPL'd, by Julian Seward et al.
==659642== Using Valgrind-3.26.0 and LibVEX; rerun with -h for copyright info
==659642== Command: /home/szefi/Documents/Github/SpaceNetMon/target/debug/deps/snm_ipc-522fd426b1152fc1 --test-threads=1
==659642== 

running 2 tests
test tests::oversized_length_is_rejected ... ok
test tests::request_envelope_roundtrip ... ok

test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.11s

==659642== 
==659642== HEAP SUMMARY:
==659642==     in use at exit: 596 bytes in 3 blocks
==659642==   total heap usage: 230 allocs, 227 frees, 33,376 bytes allocated
==659642== 
==659642== LEAK SUMMARY:
==659642==    definitely lost: 0 bytes in 0 blocks
==659642==    indirectly lost: 0 bytes in 0 blocks
==659642==      possibly lost: 48 bytes in 1 blocks
==659642==    still reachable: 548 bytes in 2 blocks
==659642==         suppressed: 0 bytes in 0 blocks
==659642== Reachable blocks (those to which a pointer was found) are not shown.
==659642== To see them, rerun with: --leak-check=full --show-leak-kinds=all
==659642== 
==659642== For lists of detected and suppressed errors, rerun with: -s
==659642== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
```

## snm-dns

- result: PASS

```text
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.11s
     Running unittests src/lib.rs (target/debug/deps/snm_dns-61727f3f5b6608b6)
==659695== Memcheck, a memory error detector
==659695== Copyright (C) 2002-2024, and GNU GPL'd, by Julian Seward et al.
==659695== Using Valgrind-3.26.0 and LibVEX; rerun with -h for copyright info
==659695== Command: /home/szefi/Documents/Github/SpaceNetMon/target/debug/deps/snm_dns-61727f3f5b6608b6 --test-threads=1
==659695== 

running 34 tests
test encrypted::tests::cloudflare_doh_roundtrip ... ignored, requires network access to Cloudflare
test encrypted::tests::cloudflare_dot_roundtrip ... ignored, requires network access to Cloudflare
test encrypted::tests::encrypted_exceptions_match_exact_names_and_subdomains_only ... ok
test encrypted::tests::encrypted_failover_uses_secondary_resolver ... ignored, requires network access to Cloudflare
test resolver::tests::answer_observer_fires_only_when_the_snapshot_changes ... ok
test resolver::tests::authenticated_answer_observations_are_canonicalized_and_bounded ... ok
test resolver::tests::blocked_a_query_gets_zero_address_response ... ok
test resolver::tests::captive_portal_mode_temporarily_uses_plaintext_network_dns ... ok
test resolver::tests::cname_target_is_checked_in_upstream_response ... ok
test resolver::tests::encrypted_dns_exceptions_use_plaintext_without_counting_as_fallback ... ok
test resolver::tests::encrypted_failure_does_not_fall_back_to_plaintext_by_default ... ok
test resolver::tests::explicit_plaintext_fallback_is_used_after_encrypted_failure ... ok
test resolver::tests::filtering_can_be_disabled_while_resolver_stays_active_for_encrypted_dns ... ok
test resolver::tests::fixed_buffer_normalization_lowercases_without_allocation ... ok
test resolver::tests::local_exceptions_prefer_discovered_network_dns_over_static_fallback ... ok
test resolver::tests::negative_answers_evict_correlations_immediately ... ok
test resolver::tests::nxdomain_mode_is_selectable ... ok
test resolver::tests::personal_allow_is_an_explicit_exception_to_threat_domains ... ok
test resolver::tests::query_log_respects_blocked_only_mode ... ok
test resolver::tests::subscription_allow_does_not_override_threat_domains ... ok
test resolver::tests::successful_answers_feed_the_firewall_correlation_snapshot ... ok
test resolver::tests::threat_cname_target_is_checked_in_upstream_response ... ok
test resolver::tests::threat_domains_block_even_when_adblock_filtering_is_disabled ... ok
test resolver::tests::udp_resolver_serves_blocked_query_on_loopback ... ok
test system::tests::default_route_interfaces_are_parsed ... ok
test system::tests::missing_backup_recovery_is_idempotent ... ok
test system::tests::networksetup_services_skip_header_and_disabled_rows ... ok
test system::tests::nm_connection_rows_are_parsed_from_the_rightmost_separator ... ok
test system::tests::resolv_conf_network_dns_servers_skip_loopback ... ok
test system::tests::resolv_conf_rewrite_preserves_non_nameserver_options ... ok
test system::tests::resolvectl_network_dns_servers_are_parsed_without_duplicates ... ok
test system::tests::resolved_links_are_parsed ... ok
test system::tests::tiny_base64_decoder_handles_windows_names ... ok
test tests::recovery_is_idempotent ... ok

test result: ok. 31 passed; 0 failed; 3 ignored; 0 measured; 0 filtered out; finished in 27.96s

==659695== 
==659695== HEAP SUMMARY:
==659695==     in use at exit: 596 bytes in 3 blocks
==659695==   total heap usage: 4,891 allocs, 4,888 frees, 713,920,696 bytes allocated
==659695== 
==659695== LEAK SUMMARY:
==659695==    definitely lost: 0 bytes in 0 blocks
==659695==    indirectly lost: 0 bytes in 0 blocks
==659695==      possibly lost: 48 bytes in 1 blocks
==659695==    still reachable: 548 bytes in 2 blocks
==659695==         suppressed: 0 bytes in 0 blocks
==659695== Reachable blocks (those to which a pointer was found) are not shown.
==659695== To see them, rerun with: --leak-check=full --show-leak-kinds=all
==659695== 
==659695== For lists of detected and suppressed errors, rerun with: -s
==659695== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
```

## snm-fw

- result: PASS

```text
    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.09s
     Running unittests src/lib.rs (target/debug/deps/snm_fw-59e2e244ffefd358)
==660139== Memcheck, a memory error detector
==660139== Copyright (C) 2002-2024, and GNU GPL'd, by Julian Seward et al.
==660139== Using Valgrind-3.26.0 and LibVEX; rerun with -h for copyright info
==660139== Command: /home/szefi/Documents/Github/SpaceNetMon/target/debug/deps/snm_fw-59e2e244ffefd358 --test-threads=1
==660139== 

running 59 tests
test linux::tests::applying_owned_table_in_namespace_leaves_other_tables_unchanged ... ok
test linux::tests::block_log_marks_are_stable_across_rule_ordering ... ok
test linux::tests::dns_observed_hostnames_expand_exactly_and_wildcards_include_subdomains ... ok
test linux::tests::documented_destination_and_deny_precedence_is_rendered ... ok
test linux::tests::essential_dns_upstreams_are_accepted_before_fallbacks ... ok
test linux::tests::forwarding_zones_render_locked_established_icmpv6_and_default_policy ... ok
test linux::tests::generated_script_is_scoped_to_own_table ... ok
test linux::tests::inbound_block_rules_use_the_inbound_logging_queue ... ok
test linux::tests::inbound_service_presets_render_lan_ipv4_ipv6_and_port_ranges ... ok
test linux::tests::input_policies_are_rendered_inside_owned_chain ... ok
test linux::tests::invalid_inbound_services_are_rejected ... ok
test linux::tests::invalid_rule_port_ranges_are_rejected ... ok
test linux::tests::ip_cidr_protocol_and_port_rules_are_rendered ... ok
test linux::tests::lifetime_validation_allows_once_and_requires_program_scope_for_until_app_exits ... ok
test linux::tests::malformed_or_oversized_threat_snapshots_are_rejected ... ok
test linux::tests::nft_json_counters_are_read_from_live_namespace_ruleset ... ok
test linux::tests::numeric_threat_indicators_are_enforced_in_forward_chain_without_host_exceptions ... ok
test linux::tests::numeric_threat_indicators_render_as_bounded_sets_with_exception_precedence ... ok
test linux::tests::outbound_modes_render_fallback_behavior_and_verdicts_precede_prompts ... ok
test linux::tests::outbound_numeric_user_scope_renders_owner_match ... ok
test linux::tests::parses_json_rule_counter_packets_and_aggregates_expanded_rules ... ok
test linux::tests::program_scoped_reject_uses_the_userspace_queue_and_icmp_still_fails ... ok
test linux::tests::prompt_rules_render_to_the_bounded_userspace_queue ... ok
test linux::tests::reject_port_sets_interfaces_and_high_priority_are_rendered ... ok
test linux::tests::rendered_rule_lines_have_stable_counter_comments ... ok
test linux::tests::routed_threat_forward_exceptions_return_before_drops_and_keep_the_policy_tail ... ok
test linux::tests::unobserved_hostnames_are_dormant_and_program_rules_use_the_userspace_queue ... ok
test linux::tests::unowned_ruleset_display_removes_only_the_owned_table ... ok
test macos::tests::active_main_rule_detection_matches_only_the_owned_anchor ... ok
test macos::tests::documented_rule_precedence_is_rendered ... ok
test macos::tests::essential_dns_upstreams_use_exact_protocols_and_ports ... ok
test macos::tests::expands_observed_dns_answers_only ... ok
test macos::tests::forwarding_policy_tail_uses_the_non_local_destination_boundary ... ok
test macos::tests::inbound_rules_are_directional_and_include_ipv6_lan_sources ... ok
test macos::tests::ipport_tables_are_bounded_and_truncation_is_reported ... ok
test macos::tests::mac_pinned_routed_exceptions_are_skipped_fail_closed ... ok
test macos::tests::main_anchor_block_is_inserted_replaced_and_removed ... ok
test macos::tests::numeric_threat_indicators_render_as_tables_with_direction_scope ... ok
test macos::tests::parses_pfctl_label_counter_rows ... ok
test macos::tests::pf_enable_reference_tokens_and_markers_are_parsed ... ok
test macos::tests::rejects_interface_and_cidr_injection ... ok
test macos::tests::renders_macos_rules_and_rejects_application_scope ... ok
test macos::tests::renders_user_scope_and_inbound_interface_scope ... ok
test macos::tests::routed_threat_exceptions_render_only_when_the_forward_tail_accepts ... ok
test macos::tests::rule_lines_carry_deterministic_shared_counter_labels ... ok
test macos::tests::threat_drops_sit_between_priority_bands_and_before_inbound_rules ... ok
test macos::tests::unexpressible_rule_forms_fail_with_precise_reasons ... ok
test tests::noop_firewall_can_be_repeatedly_cleared ... ok
test windows_plan::tests::disabled_or_empty_threat_config_plans_no_filters ... ok
test windows_plan::tests::enforcement_is_bounded_and_truncation_is_reported ... ok
test windows_plan::tests::exceptions_render_only_when_the_forward_tail_accepts ... ok
test windows_plan::tests::filter_keys_are_deterministic_and_direction_unique ... ok
test windows_plan::tests::invalid_configs_fail_instead_of_planning ... ok
test windows_plan::tests::ipport_indicators_match_peer_port_at_ale_and_destination_at_forward ... ok
test windows_plan::tests::ips_and_cidrs_aggregate_into_direction_triples ... ok
test windows_plan::tests::mac_pinned_exceptions_are_skipped_fail_closed ... ok
test windows_plan::tests::outbound_reject_resolves_to_ale_block_but_inbound_reject_fails ... ok
test windows_plan::tests::program_sha256_pins_verify_against_executable_content ... ok
test windows_plan::tests::unexpressible_rule_forms_fail_with_precise_reasons ... ok

test result: ok. 59 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.90s

==660139== 
==660139== HEAP SUMMARY:
==660139==     in use at exit: 596 bytes in 3 blocks
==660139==   total heap usage: 263,377 allocs, 263,374 frees, 20,387,700 bytes allocated
==660139== 
==660139== LEAK SUMMARY:
==660139==    definitely lost: 0 bytes in 0 blocks
==660139==    indirectly lost: 0 bytes in 0 blocks
==660139==      possibly lost: 48 bytes in 1 blocks
==660139==    still reachable: 548 bytes in 2 blocks
==660139==         suppressed: 0 bytes in 0 blocks
==660139== Reachable blocks (those to which a pointer was found) are not shown.
==660139== To see them, rerun with: --leak-check=full --show-leak-kinds=all
==660139== 
==660139== For lists of detected and suppressed errors, rerun with: -s
==660139== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
```

## Findings and triage

- Fixed (SpaceNetMon-owned): `snm-dns` test `resolver::tests::answer_observer_fires_only_when_the_snapshot_changes` registered an observer `Arc` that strongly captured its own `FilterRuntime` while the runtime owns the observer slot — an Arc cycle that definitely leaked the whole runtime (~250 KB: observer Arc, DNS answer cache, compiled indexes, stats). The observer now reaches the answer cache through `Arc::downgrade`, mirroring the daemon (`crates/snm-daemon/src/server.rs` already uses a `Weak` on its state). `FilterRuntime::set_answer_observer` documents the no-strong-capture contract.
- Test-harness noise, non-fatal: every test binary reports 48 bytes "possibly lost" — the main thread `ArcInner<thread::Inner>` allocated lazily inside libtest `mpmc::Context` TLS init (interior-pointer classification) — and 548 bytes "still reachable" — the `std::sys::pal::unix::stack_overflow::thread_info` BTreeMap node plus the main-thread name registered during `lang_start` and never drained at exit. Both are Rust std/libtest owned, identical across all four packages, outside the definite/indirect fail kinds, and require no suppressions; `.devin/valgrind.supp` stays empty.
- Timing hardening: snm-dns loopback forwarding tests use generous client/upstream timeouts (5-10 s) because Memcheck serializes all guest threads onto one emulated CPU; the gate also runs each test binary single-threaded. These are test-harness tolerances only.
- Coverage: `--lib` unit tests for snm-core, snm-ipc, snm-dns, and snm-fw under Memcheck full leak check. `snm-daemon` and the `snm-app` GUI binary stay excluded — pulling in the privileged-daemon/GUI stacks under Memcheck would not fit the 4 GiB cap; any expansion must remain sequential and capped.
