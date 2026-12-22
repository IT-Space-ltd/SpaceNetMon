# Memory leak gate

Date: 2026-12-22T15:06:16Z

Valgrind Memcheck runs one package at a time through .devin/run-capped.sh with a single test thread: Memcheck serializes every guest thread onto one emulated CPU, so parallel test threads starve in-process loopback peers and turn fixed test timeouts into flakes. Definite and indirect leaks fail; still-reachable dependency/test-harness retention is reported but not automatically fatal. GUI coverage is excluded unless QL02 demonstrates it fits the memory cap.

## snm-core

- result: PASS

```text
   Compiling rustix v1.1.6
   Compiling getrandom v0.4.4
   Compiling linux-raw-sys v0.12.1
   Compiling once_cell v1.21.4
   Compiling tempfile v3.27.0
   Compiling wait-timeout v0.2.1
   Compiling rusty-fork v0.3.1
   Compiling rand v0.10.5
   Compiling proptest v1.12.0
   Compiling serde_json v1.0.157
   Compiling snm-core v1.0.2 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-core)
    Finished `test` profile [unoptimized] target(s) in 6.17s
     Running unittests src/lib.rs (target/debug/deps/snm_core-cad8d3ea85897301)
==2335895== Memcheck, a memory error detector
==2335895== Copyright (C) 2002-2024, and GNU GPL'd, by Julian Seward et al.
==2335895== Using Valgrind-3.26.0 and LibVEX; rerun with -h for copyright info
==2335895== Command: /home/szefi/Documents/Github/SpaceNetMon/target/debug/deps/snm_core-cad8d3ea85897301 --test-threads=1
==2335895==

running 42 tests
test cache::tests::full_cache_evicts_least_recently_used_entry_incrementally ... ok
test cache::tests::retain_does_not_clear_unrelated_entries ... ok
test cache::tests::zero_capacity_never_stores_entries ... ok
test catalog_path::tests::posix_paths_keep_case_and_collapse_interior_slashes ... ok
test catalog_path::tests::protected_macos_locations_are_exactly_bounded ... ok
test catalog_path::tests::protected_windows_locations_are_exactly_bounded ... ok
test catalog_path::tests::windows_paths_are_host_independent_canonical_lower_forward_slash_paths ... ok
test filter::tests::compiled_index_release_performance_300k_domains ... ignored, release-build performance acceptance check
test filter::tests::hosts_file_entries_are_exact_only ... ok
test filter::tests::mapped_compiled_index_roundtrips_and_matches_memory_decisions ... ok
test filter::tests::network_ranges_are_merged_and_binary_searchable ... ok
test filter::tests::parser_fuzz_generated_text_never_panics_and_keeps_counts_bounded ... ok
test filter::tests::plain_and_adblock_domain_rules_match_subdomains ... ok
test filter::tests::precedence_is_safety_personal_allow_personal_block_exception_then_lists ... ok
test filter::tests::redundant_child_exact_entries_are_dropped ... ok
test filter::tests::reference_cross_check_for_one_million_generated_names ... ok
test filter::tests::underscore_names_and_network_entries_are_accepted ... ok
test filter::tests::unicode_bom_crlf_and_single_label_list_entries_are_normalized ... ok
test tests::forwarded_device_rule_normalize_preserves_snapshot_and_defaults_devices_group ... ok
test tests::forwarded_device_rule_validation_is_explicit_about_identity_and_scope ... ok
test tests::forwarded_device_shadow_detection_is_conservative_and_ordered ... ok
test tests::forwarded_tls_device_entries_accept_interface_and_mac_pins ... ok
test tests::forwarded_tls_devices_are_exact_ip_networks ... ok
test tests::forwarded_tls_platform_boundaries_are_explicit_and_host_independent ... ok
test tests::forwarding_config_rejects_duplicate_or_missing_device_rule_references ... ok
test tests::forwarding_zone_validation_rejects_bad_names_and_duplicate_names ... ok
test tests::forwarding_zone_validation_rejects_empty_enabled_zone_and_duplicate_interfaces ... ok
test tests::inbound_presets_are_disabled_lan_scoped_and_cover_the_documented_services ... ok
test tests::input_policy_supports_exactly_the_three_documented_forms ... ok
test tests::lan_dns_validation_rejects_open_and_overlapping_configuration ... ok
test tests::threat_firewall_validation_and_canonicalization_are_bounded ... ok
test tests::threat_forward_exceptions_use_the_pinned_forwarded_source_grammar ... ok
test tests::tls_application_identity_fields_are_validated ... ok
test tests::tls_application_scope_can_pin_interpreted_script_identity ... ok
test tests::tls_application_scope_hash_pins_must_match_exactly ... ok
test tests::tls_config_validation_and_never_intercept_matching ... ok
test tests::tls_lan_proxy_config_defaults_for_old_peers_and_rejects_transparent_port_overlap ... ok
test tests::tls_lan_proxy_enablement_requires_exact_private_bindings_sources_and_acknowledgement ... ok
test tests::tls_lan_proxy_sources_are_private_canonical_and_bounded ... ok
test tests::tls_scope_entry_matching_uses_domain_or_exact_application_identity ... ok
test tests::tls_status_missing_implementation_field_defaults_to_legacy_available ... ok
test tests::transparent_tls_validation_accepts_explicitly_ported_application_scope ... ok

test result: ok. 41 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 339.24s

==2335895==
==2335895== HEAP SUMMARY:
==2335895==     in use at exit: 620 bytes in 4 blocks
==2335895==   total heap usage: 3,136,142 allocs, 3,136,138 frees, 184,550,273 bytes allocated
==2335895==
==2335895== LEAK SUMMARY:
==2335895==    definitely lost: 0 bytes in 0 blocks
==2335895==    indirectly lost: 0 bytes in 0 blocks
==2335895==      possibly lost: 48 bytes in 1 blocks
==2335895==    still reachable: 572 bytes in 3 blocks
==2335895==         suppressed: 0 bytes in 0 blocks
==2335895== Reachable blocks (those to which a pointer was found) are not shown.
==2335895== To see them, rerun with: --leak-check=full --show-leak-kinds=all
==2335895==
==2335895== For lists of detected and suppressed errors, rerun with: -s
==2335895== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
```

## snm-ipc

- result: PASS

```text
   Compiling snm-core v1.0.2 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-core)
   Compiling snm-ipc v1.0.2 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-ipc)
    Finished `test` profile [unoptimized] target(s) in 3.00s
     Running unittests src/lib.rs (target/debug/deps/snm_ipc-9d63e456306b911b)
==2339317== Memcheck, a memory error detector
==2339317== Copyright (C) 2002-2024, and GNU GPL'd, by Julian Seward et al.
==2339317== Using Valgrind-3.26.0 and LibVEX; rerun with -h for copyright info
==2339317== Command: /home/szefi/Documents/Github/SpaceNetMon/target/debug/deps/snm_ipc-9d63e456306b911b --test-threads=1
==2339317==

running 2 tests
test tests::oversized_length_is_rejected ... ok
test tests::request_envelope_roundtrip ... ok

test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.11s

==2339317==
==2339317== HEAP SUMMARY:
==2339317==     in use at exit: 596 bytes in 3 blocks
==2339317==   total heap usage: 230 allocs, 227 frees, 33,378 bytes allocated
==2339317==
==2339317== LEAK SUMMARY:
==2339317==    definitely lost: 0 bytes in 0 blocks
==2339317==    indirectly lost: 0 bytes in 0 blocks
==2339317==      possibly lost: 48 bytes in 1 blocks
==2339317==    still reachable: 548 bytes in 2 blocks
==2339317==         suppressed: 0 bytes in 0 blocks
==2339317== Reachable blocks (those to which a pointer was found) are not shown.
==2339317== To see them, rerun with: --leak-check=full --show-leak-kinds=all
==2339317==
==2339317== For lists of detected and suppressed errors, rerun with: -s
==2339317== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
```

## snm-dns

- result: PASS

```text
   Compiling getrandom v0.2.17
   Compiling socket2 v0.6.7
   Compiling mio v1.2.6
   Compiling ring v0.17.14
   Compiling tokio v1.54.2
   Compiling rustls-webpki v0.103.17
   Compiling rustls v0.23.49
   Compiling tokio-util v0.7.20
   Compiling rand v0.10.5
   Compiling h2 v0.4.21
   Compiling hickory-proto v0.26.4
   Compiling tokio-rustls v0.26.6
   Compiling hickory-net v0.26.4
   Compiling snm-core v1.0.2 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-core)
   Compiling snm-dns v1.0.2 (/home/szefi/Documents/Github/SpaceNetMon/crates/snm-dns)
    Finished `test` profile [unoptimized] target(s) in 13.63s
     Running unittests src/lib.rs (target/debug/deps/snm_dns-a662be352b8f0d2c)
==2340111== Memcheck, a memory error detector
==2340111== Copyright (C) 2002-2024, and GNU GPL'd, by Julian Seward et al.
==2340111== Using Valgrind-3.26.0 and LibVEX; rerun with -h for copyright info
==2340111== Command: /home/szefi/Documents/Github/SpaceNetMon/target/debug/deps/snm_dns-a662be352b8f0d2c --test-threads=1
==2340111==

running 51 tests
test encrypted::tests::cloudflare_doh_roundtrip ... ignored, requires network access to Cloudflare
test encrypted::tests::cloudflare_dot_roundtrip ... ignored, requires network access to Cloudflare
test encrypted::tests::doh_server_that_never_responds_times_out_boundedly ... ok
test encrypted::tests::dot_server_that_never_responds_fails_within_bounded_timeout ... ok
test encrypted::tests::encrypted_exceptions_match_exact_names_and_subdomains_only ... ok
test encrypted::tests::encrypted_failover_uses_secondary_resolver ... ignored, requires network access to Cloudflare
test resolver::tests::answer_cache_evicts_least_recently_used_name_at_hard_cap ... ok
test resolver::tests::answer_cache_ttl_pruning_removes_expired_entries_without_clearing_live_ones ... ok
test resolver::tests::answer_observer_fires_only_when_the_snapshot_changes ... ok
test resolver::tests::authenticated_answer_observations_are_canonicalized_and_bounded ... ok
test resolver::tests::blocked_a_query_gets_zero_address_response ... ok
test resolver::tests::captive_portal_mode_temporarily_uses_plaintext_network_dns ... ok
test resolver::tests::clearing_doh_bypass_index_restores_normal_decisions ... ok
test resolver::tests::client_exe_path_reads_proc_exe ... ok
test resolver::tests::client_identity_resolves_only_for_logged_queries ... ok
test resolver::tests::cname_target_is_checked_in_upstream_response ... ok
test resolver::tests::dns_answer_addresses_have_per_name_incremental_cap ... ok
test resolver::tests::doh_bypass_domains_block_and_report_dns_bypass_origin ... ok
test resolver::tests::encrypted_dns_exceptions_use_plaintext_without_counting_as_fallback ... ok
test resolver::tests::encrypted_failure_does_not_fall_back_to_plaintext_by_default ... ok
test resolver::tests::explicit_plaintext_fallback_is_used_after_encrypted_failure ... ok
test resolver::tests::filtering_can_be_disabled_while_resolver_stays_active_for_encrypted_dns ... ok
test resolver::tests::fixed_buffer_normalization_lowercases_without_allocation ... ok
test resolver::tests::local_exceptions_prefer_discovered_network_dns_over_static_fallback ... ok
test resolver::tests::manual_encrypted_test_captive_portal_skips_the_network_probe ... ok
test resolver::tests::manual_encrypted_test_does_not_fall_back_unless_explicitly_enabled ... ok
test resolver::tests::manual_encrypted_test_exception_skips_the_network_probe ... ok
test resolver::tests::manual_encrypted_test_uses_explicit_plaintext_fallback_and_reports_it ... ok
test resolver::tests::negative_answers_evict_correlations_immediately ... ok
test resolver::tests::nxdomain_mode_is_selectable ... ok
test resolver::tests::personal_allow_is_an_explicit_exception_to_doh_bypass_domains ... ok
test resolver::tests::personal_allow_is_an_explicit_exception_to_threat_domains ... ok
test resolver::tests::query_log_respects_blocked_only_mode ... ok
test resolver::tests::safety_and_subscription_allows_do_not_override_doh_bypass_domains ... ok
test resolver::tests::subscription_allow_does_not_override_threat_domains ... ok
test resolver::tests::successful_answers_feed_the_firewall_correlation_snapshot ... ok
test resolver::tests::tcp_client_socket_resolves_own_pid ... ok
test resolver::tests::threat_cname_target_is_checked_in_upstream_response ... ok
test resolver::tests::threat_domains_block_even_when_adblock_filtering_is_disabled ... ok
test resolver::tests::udp_client_socket_resolves_own_pid ... ok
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

test result: ok. 48 passed; 0 failed; 3 ignored; 0 measured; 0 filtered out; finished in 29.28s

==2340111==
==2340111== HEAP SUMMARY:
==2340111==     in use at exit: 48,809 bytes in 37 blocks
==2340111==   total heap usage: 98,980 allocs, 98,943 frees, 1,172,076,388 bytes allocated
==2340111==
==2340111== LEAK SUMMARY:
==2340111==    definitely lost: 0 bytes in 0 blocks
==2340111==    indirectly lost: 0 bytes in 0 blocks
==2340111==      possibly lost: 27,856 bytes in 3 blocks
==2340111==    still reachable: 20,953 bytes in 34 blocks
==2340111==         suppressed: 0 bytes in 0 blocks
==2340111== Reachable blocks (those to which a pointer was found) are not shown.
==2340111== To see them, rerun with: --leak-check=full --show-leak-kinds=all
==2340111==
==2340111== For lists of detected and suppressed errors, rerun with: -s
==2340111== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
```

## snm-fw

- result: PASS

```text
test linux::tests::forwarding_accounting_renders_bounded_dynamic_sets_and_named_zone_counters ... ok
test linux::tests::forwarding_counter_parsers_read_zone_packets_bytes_and_talker_elements ... ok
test linux::tests::forwarding_script_defines_empty_neighbour_sets_and_ordered_rules ... ok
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
test macos::tests::forwarded_device_pf_rules_render_ip_only_and_reject_mac_matching ... ok
test macos::tests::forwarding_policy_tail_uses_the_non_local_destination_boundary ... ok
test macos::tests::inbound_rules_are_directional_and_include_ipv6_lan_sources ... ok
test macos::tests::ipport_table_polling_round_robins_bounded_slices ... ok
test macos::tests::ipport_tables_are_bounded_and_truncation_is_reported ... ok
test macos::tests::mac_pinned_routed_exceptions_are_skipped_fail_closed ... ok
test macos::tests::main_anchor_block_is_inserted_replaced_and_removed ... ok
test macos::tests::nested_pf_network_counters_reconstruct_covering_cidr_hits ... ok
test macos::tests::numeric_threat_indicators_render_as_tables_with_direction_scope ... ok
test macos::tests::overlapping_network_indicators_stay_separate_pf_table_entries ... ok
test macos::tests::parses_documented_pfctl_interleaved_match_counter_layout ... ok
test macos::tests::parses_pfctl_label_counter_rows ... ok
test macos::tests::parses_pfctl_verbose_table_entry_counters ... ok
test macos::tests::pf_enable_reference_tokens_and_markers_are_parsed ... ok
test macos::tests::pf_hit_tracker_baselines_keys_independently_for_round_robin_samples ... ok
test macos::tests::pf_hit_tracker_baselines_then_reports_deltas_and_reset_suffixes ... ok
test macos::tests::pf_hit_tracker_preserves_baselines_for_unsampled_round_robin_keys ... ok
test macos::tests::pf_table_outputs_become_canonical_per_indicator_snapshots ... ok
test macos::tests::rejects_interface_and_cidr_injection ... ok
test macos::tests::renders_macos_rules_and_rejects_application_scope ... ok
test macos::tests::renders_user_scope_and_inbound_interface_scope ... ok
test macos::tests::routed_threat_exceptions_render_only_when_the_forward_tail_accepts ... ok
test macos::tests::rule_lines_carry_deterministic_shared_counter_labels ... ok
test macos::tests::same_start_pf_prefixes_attribute_parent_before_child ... ok
test macos::tests::threat_drops_sit_between_priority_bands_and_before_inbound_rules ... ok
test macos::tests::unexpressible_rule_forms_fail_with_precise_reasons ... ok
test macos::tests::unsampled_ipport_ports_are_omitted_not_zeroed ... ok
test tests::noop_firewall_can_be_repeatedly_cleared ... ok
test tls_process::tests::interpreter_script_args_require_exact_pinnable_script_identity ... ok
test tls_process::tests::macos_libproc_network_order_fields_decode_to_host_values ... ok
test tls_process::tests::tcp_flow_pid_selection_requires_the_exact_four_tuple ... ok
test tls_process::tests::windows_verbatim_identity_paths_normalize_without_changing_unc_targets ... ok
test windows_plan::tests::classification_drop_correlates_aggregated_network_to_original_indicators ... ok
test windows_plan::tests::classification_drop_correlates_ipport_and_covering_indicators ... ok
test windows_plan::tests::classification_drop_ignores_non_drops_and_non_threat_owners ... ok
test windows_plan::tests::classification_drop_uses_local_address_only_as_forward_fallback ... ok
test windows_plan::tests::classification_network_drop_uses_event_port_for_all_covering_indicators ... ok
test windows_plan::tests::disabled_or_empty_threat_config_plans_no_filters ... ok
test windows_plan::tests::enforcement_is_bounded_and_truncation_is_reported ... ok
test windows_plan::tests::exceptions_render_only_when_the_forward_tail_accepts ... ok
test windows_plan::tests::filter_keys_are_deterministic_and_direction_unique ... ok
test windows_plan::tests::forwarded_device_both_rule_plans_distinct_directions_and_ordered_weights ... ok
test windows_plan::tests::forwarded_device_from_rule_plans_one_source_filter_per_interface ... ok
test windows_plan::tests::forwarded_device_windows_support_rejects_unavailable_match_forms ... ok
test windows_plan::tests::invalid_configs_fail_instead_of_planning ... ok
test windows_plan::tests::ipport_indicators_match_peer_port_at_ale_and_destination_at_forward ... ok
test windows_plan::tests::ips_and_cidrs_aggregate_into_direction_triples ... ok
test windows_plan::tests::mac_pinned_exceptions_are_skipped_fail_closed ... ok
test windows_plan::tests::outbound_reject_resolves_to_ale_block_but_inbound_reject_fails ... ok
test windows_plan::tests::program_sha256_pins_verify_against_executable_content ... ok
test windows_plan::tests::unexpressible_rule_forms_fail_with_precise_reasons ... ok

test result: ok. 95 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.37s

==2340900==
==2340900== HEAP SUMMARY:
==2340900==     in use at exit: 596 bytes in 3 blocks
==2340900==   total heap usage: 268,685 allocs, 268,682 frees, 21,128,184 bytes allocated
==2340900==
==2340900== LEAK SUMMARY:
==2340900==    definitely lost: 0 bytes in 0 blocks
==2340900==    indirectly lost: 0 bytes in 0 blocks
==2340900==      possibly lost: 48 bytes in 1 blocks
==2340900==    still reachable: 548 bytes in 2 blocks
==2340900==         suppressed: 0 bytes in 0 blocks
==2340900== Reachable blocks (those to which a pointer was found) are not shown.
==2340900== To see them, rerun with: --leak-check=full --show-leak-kinds=all
==2340900==
==2340900== For lists of detected and suppressed errors, rerun with: -s
==2340900== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
```

## Findings and triage

- Fixed (SpaceNetMon-owned): `snm-dns` test `resolver::tests::answer_observer_fires_only_when_the_snapshot_changes` registered an observer `Arc` that strongly captured its own `FilterRuntime` while the runtime owns the observer slot — an Arc cycle that definitely leaked the whole runtime (~250 KB: observer Arc, DNS answer cache, compiled indexes, stats). The observer now reaches the answer cache through `Arc::downgrade`, mirroring the daemon (`crates/snm-daemon/src/server.rs` already uses a `Weak` on its state). `FilterRuntime::set_answer_observer` documents the no-strong-capture contract.
- Test-harness/dependency retention, non-fatal: the common small residual pattern is 48 bytes "possibly lost" plus roughly 548-572 bytes "still reachable". The 48-byte possibly-lost allocation is the main thread `ArcInner<thread::Inner>` allocated lazily inside libtest `mpmc::Context` TLS init (interior-pointer classification); the still-reachable baseline includes the `std::sys::pal::unix::stack_overflow::thread_info` BTreeMap node and main-thread name registered during `lang_start`. Those common components are Rust std/libtest owned, outside the definite/indirect fail kinds, and require no suppressions; `.devin/valgrind.supp` stays empty. Individual package sections are authoritative for exact counts: package-specific or larger possible/still-reachable retention, currently visible in snm-dns, is unattributed interior-pointer/reachable retention rather than proven SpaceNetMon-owned leakage because detailed stacks are requested only for definite/indirect failure kinds. Do not describe such retention as third-party noise without ownership evidence.
- Timing hardening: snm-dns loopback forwarding tests use generous client/upstream timeouts (5-10 s) because Memcheck serializes all guest threads onto one emulated CPU; the gate also runs each test binary single-threaded. These are test-harness tolerances only.
- Coverage: `--lib` unit tests for snm-core, snm-ipc, snm-dns, and snm-fw under Memcheck full leak check. `snm-daemon` and the `snm-app` GUI binary stay excluded — pulling in the privileged-daemon/GUI stacks under Memcheck would not fit the 4 GiB cap; any expansion must remain sequential and capped.
