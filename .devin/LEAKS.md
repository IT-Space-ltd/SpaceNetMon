# Memory leak gate

Date: 2027-01-02T05:13:28Z

Valgrind Memcheck runs one package at a time through .devin/run-capped.sh with a single test thread: Memcheck serializes every guest thread onto one emulated CPU, so parallel test threads starve in-process loopback peers and turn fixed test timeouts into flakes. Definite and indirect leaks fail; still-reachable dependency/test-harness retention is reported but not automatically fatal. GUI coverage is excluded unless QL02 demonstrates it fits the memory cap.

## snm-core

- result: PASS

```text
    Finished `test` profile [unoptimized] target(s) in 0.32s
     Running unittests src/lib.rs (target/debug/deps/snm_core-fa8c17b7b0049eca)
==64962== Memcheck, a memory error detector
==64962== Copyright (C) 2002-2024, and GNU GPL'd, by Julian Seward et al.
==64962== Using Valgrind-3.26.0 and LibVEX; rerun with -h for copyright info
==64962== Command: /home/szefi/Documents/Github/SpaceNetMon/target/debug/deps/snm_core-fa8c17b7b0049eca --test-threads=1
==64962==

running 47 tests
test cache::tests::full_cache_evicts_least_recently_used_entry_incrementally ... ok
test cache::tests::retain_does_not_clear_unrelated_entries ... ok
test cache::tests::zero_capacity_never_stores_entries ... ok
test catalog_path::tests::posix_paths_keep_case_and_collapse_interior_slashes ... ok
test catalog_path::tests::protected_linux_locations_are_exactly_bounded ... ok
test catalog_path::tests::protected_macos_locations_are_exactly_bounded ... ok
test catalog_path::tests::protected_windows_locations_are_exactly_bounded ... ok
test catalog_path::tests::windows_paths_are_host_independent_canonical_lower_forward_slash_paths ... ok
test catalog_publisher::tests::publisher_key_drops_only_trailing_legal_words ... ok
test catalog_publisher::tests::publisher_key_normalizes_real_world_legal_and_punctuation_forms ... ok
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
test tests::install_path_insecure_status_fields_are_additive_and_serde_defaulted ... ok
test tests::lan_dns_validation_rejects_open_and_overlapping_configuration ... ok
test tests::pf_enforcement_status_is_additive_serde_defaulted_and_versioned ... ok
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

test result: ok. 46 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 380.39s

==64962==
==64962== HEAP SUMMARY:
==64962==     in use at exit: 620 bytes in 4 blocks
==64962==   total heap usage: 3,136,928 allocs, 3,136,924 frees, 184,610,450 bytes allocated
==64962==
==64962== LEAK SUMMARY:
==64962==    definitely lost: 0 bytes in 0 blocks
==64962==    indirectly lost: 0 bytes in 0 blocks
==64962==      possibly lost: 48 bytes in 1 blocks
==64962==    still reachable: 572 bytes in 3 blocks
==64962==         suppressed: 0 bytes in 0 blocks
==64962== Reachable blocks (those to which a pointer was found) are not shown.
==64962== To see them, rerun with: --leak-check=full --show-leak-kinds=all
==64962==
==64962== For lists of detected and suppressed errors, rerun with: -s
==64962== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
```

## snm-ipc

- result: PASS

```text
    Finished `test` profile [unoptimized] target(s) in 0.23s
     Running unittests src/lib.rs (target/debug/deps/snm_ipc-b72ee3e756a9f278)
==177388== Memcheck, a memory error detector
==177388== Copyright (C) 2002-2024, and GNU GPL'd, by Julian Seward et al.
==177388== Using Valgrind-3.26.0 and LibVEX; rerun with -h for copyright info
==177388== Command: /home/szefi/Documents/Github/SpaceNetMon/target/debug/deps/snm_ipc-b72ee3e756a9f278 --test-threads=1
==177388==

running 2 tests
test tests::oversized_length_is_rejected ... ok
test tests::request_envelope_roundtrip ... ok

test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.12s

==177388==
==177388== HEAP SUMMARY:
==177388==     in use at exit: 596 bytes in 3 blocks
==177388==   total heap usage: 230 allocs, 227 frees, 33,378 bytes allocated
==177388==
==177388== LEAK SUMMARY:
==177388==    definitely lost: 0 bytes in 0 blocks
==177388==    indirectly lost: 0 bytes in 0 blocks
==177388==      possibly lost: 48 bytes in 1 blocks
==177388==    still reachable: 548 bytes in 2 blocks
==177388==         suppressed: 0 bytes in 0 blocks
==177388== Reachable blocks (those to which a pointer was found) are not shown.
==177388== To see them, rerun with: --leak-check=full --show-leak-kinds=all
==177388==
==177388== For lists of detected and suppressed errors, rerun with: -s
==177388== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
```

## snm-dns

- result: PASS

```text
test encrypted::tests::doh_server_closing_immediately_produces_a_bounded_io_error ... ok
test encrypted::tests::doh_server_that_never_responds_times_out_boundedly ... ok
test encrypted::tests::dot_server_closing_immediately_produces_a_bounded_io_error ... ok
test encrypted::tests::dot_server_that_never_responds_fails_within_bounded_timeout ... ok
test encrypted::tests::encrypted_exceptions_match_exact_names_and_subdomains_only ... ok
test encrypted::tests::encrypted_failover_uses_secondary_resolver ... ignored, requires network access to Cloudflare
test encrypted::tests::marked_tokio_stream_and_runtime_provider_perform_loopback_io ... ok
test encrypted::tests::tls_server_name_syntax_is_rejected_before_any_handshake ... ok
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
test resolver::tests::encrypted_protocol_labels_match_user_facing_protocol_names ... ok
test resolver::tests::explicit_plaintext_fallback_is_used_after_encrypted_failure ... ok
test resolver::tests::filtering_can_be_disabled_while_resolver_stays_active_for_encrypted_dns ... ok
test resolver::tests::fixed_buffer_normalization_lowercases_without_allocation ... ok
test resolver::tests::forward_tcp_upstream_reports_a_server_closing_before_the_response ... ok
test resolver::tests::forward_tcp_upstream_reports_a_truncated_response_body ... ok
test resolver::tests::forward_tcp_upstream_reports_connection_refused ... ok
test resolver::tests::forward_tcp_upstream_roundtrips_a_length_prefixed_dns_message ... ok
test resolver::tests::lan_interface_assignment_validation_rejects_invalid_ip_before_scanning ... ok
test resolver::tests::lan_validation_failure_is_reported_without_binding_a_broader_listener ... ok
test resolver::tests::local_exceptions_prefer_discovered_network_dns_over_static_fallback ... ok
test resolver::tests::loopback_interface_assignment_is_detected_from_real_interface_state ... ok
test resolver::tests::manual_encrypted_test_captive_portal_skips_the_network_probe ... ok
test resolver::tests::manual_encrypted_test_does_not_fall_back_unless_explicitly_enabled ... ok
test resolver::tests::manual_encrypted_test_exception_skips_the_network_probe ... ok
test resolver::tests::manual_encrypted_test_rejects_a_malformed_plaintext_fallback_response ... ok
test resolver::tests::manual_encrypted_test_uses_explicit_plaintext_fallback_and_reports_it ... ok
test resolver::tests::negative_answers_evict_correlations_immediately ... ok
test resolver::tests::nxdomain_mode_is_selectable ... ok
test resolver::tests::personal_allow_is_an_explicit_exception_to_doh_bypass_domains ... ok
test resolver::tests::personal_allow_is_an_explicit_exception_to_threat_domains ... ok
test resolver::tests::pf11_release_performance_dns_runtime_workload ... ignored, release-build PF11 performance measurement
test resolver::tests::poisoned_rule_index_locks_fail_closed_to_empty_indexes ... ok
test resolver::tests::query_log_respects_blocked_only_mode ... ok
test resolver::tests::resolver_config_validation_rejects_recursive_and_incomplete_upstreams ... ok
test resolver::tests::runtime_control_and_statistics_methods_update_real_state ... ok
test resolver::tests::safety_and_subscription_allows_do_not_override_doh_bypass_domains ... ok
test resolver::tests::subscription_allow_does_not_override_threat_domains ... ok
test resolver::tests::successful_answers_feed_the_firewall_correlation_snapshot ... ok
test resolver::tests::tcp_client_socket_resolves_fixture_pid ... ok
test resolver::tests::tcp_resolver_serves_a_forwarded_query_on_loopback ... ok
test resolver::tests::tcp_worker_drops_clients_outside_the_lan_acl ... ok
test resolver::tests::threat_cname_target_is_checked_in_upstream_response ... ok
test resolver::tests::threat_domains_block_even_when_adblock_filtering_is_disabled ... ok
test resolver::tests::udp_client_socket_resolves_fixture_pid ... ok
test resolver::tests::udp_resolver_serves_blocked_query_on_loopback ... ok
test resolver::tests::udp_worker_drops_clients_outside_the_lan_acl ... ok
test system::tests::atomic_write_and_backup_roundtrip_preserve_the_complete_snapshot ... ok
test system::tests::backup_write_failure_identifies_the_target_path ... ok
test system::tests::collect_results_aggregates_errors_without_dropping_warnings ... ok
test system::tests::default_route_interfaces_are_parsed ... ok
test system::tests::default_state_empty_recovery_and_discovery_are_idempotent_and_bounded ... ok
test system::tests::empty_backup_carries_version_backend_and_timestamp ... ok
test system::tests::empty_linux_apply_and_restore_operation_sets_are_explicit_noops ... ok
test system::tests::foreign_backup_apply_failure_reports_rollback_failure_without_touching_dns ... ok
test system::tests::foreign_platform_backups_are_never_applied_on_linux ... ok
test system::tests::linux_dns_capture_probes_are_read_only_and_report_host_state ... ok
test system::tests::malformed_backup_json_is_reported_as_a_parse_error ... ok
test system::tests::missing_backup_recovery_is_idempotent ... ok
test system::tests::networksetup_services_skip_header_and_disabled_rows ... ok
test system::tests::nm_connection_rows_are_parsed_from_the_rightmost_separator ... ok
test system::tests::process_runner_captures_success_failure_and_missing_program_errors ... ok
test system::tests::resolv_conf_network_dns_servers_skip_loopback ... ok
test system::tests::resolv_conf_rewrite_preserves_non_nameserver_options ... ok
test system::tests::resolvectl_network_dns_servers_are_parsed_without_duplicates ... ok
test system::tests::resolved_links_are_parsed ... ok
test system::tests::tiny_base64_decoder_handles_windows_names ... ok
test tests::filter_config_default_is_disabled_with_no_upstreams ... ok
test tests::recovery_is_idempotent ... ok

test result: ok. 80 passed; 0 failed; 4 ignored; 0 measured; 0 filtered out; finished in 38.99s

==177446==
==177446== HEAP SUMMARY:
==177446==     in use at exit: 48,809 bytes in 37 blocks
==177446==   total heap usage: 82,498 allocs, 82,461 frees, 1,449,114,232 bytes allocated
==177446==
==177446== LEAK SUMMARY:
==177446==    definitely lost: 0 bytes in 0 blocks
==177446==    indirectly lost: 0 bytes in 0 blocks
==177446==      possibly lost: 27,856 bytes in 3 blocks
==177446==    still reachable: 20,953 bytes in 34 blocks
==177446==         suppressed: 0 bytes in 0 blocks
==177446== Reachable blocks (those to which a pointer was found) are not shown.
==177446== To see them, rerun with: --leak-check=full --show-leak-kinds=all
==177446==
==177446== For lists of detected and suppressed errors, rerun with: -s
==177446== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
```

## snm-fw

- result: PASS

```text
==178670==    definitely lost: 0 bytes in 0 blocks
==178670==    indirectly lost: 0 bytes in 0 blocks
==178670==      possibly lost: 304 bytes in 1 blocks
==178670==    still reachable: 54,050 bytes in 37 blocks
==178670==         suppressed: 0 bytes in 0 blocks
==178670== Reachable blocks (those to which a pointer was found) are not shown.
==178670== To see them, rerun with: --leak-check=full --show-leak-kinds=all
==178670==
==178670== For lists of detected and suppressed errors, rerun with: -s
==178670== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
==178671==
==178671== HEAP SUMMARY:
==178671==     in use at exit: 54,432 bytes in 41 blocks
==178671==   total heap usage: 113,251 allocs, 113,210 frees, 4,841,448 bytes allocated
==178671==
==178671== LEAK SUMMARY:
==178671==    definitely lost: 0 bytes in 0 blocks
==178671==    indirectly lost: 0 bytes in 0 blocks
==178671==      possibly lost: 304 bytes in 1 blocks
==178671==    still reachable: 54,128 bytes in 40 blocks
==178671==         suppressed: 0 bytes in 0 blocks
==178671== Reachable blocks (those to which a pointer was found) are not shown.
==178671== To see them, rerun with: --leak-check=full --show-leak-kinds=all
==178671==
==178671== For lists of detected and suppressed errors, rerun with: -s
==178671== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
==178672==
==178672== HEAP SUMMARY:
==178672==     in use at exit: 54,403 bytes in 40 blocks
==178672==   total heap usage: 113,264 allocs, 113,224 frees, 4,841,966 bytes allocated
==178672==
==178672== LEAK SUMMARY:
==178672==    definitely lost: 0 bytes in 0 blocks
==178672==    indirectly lost: 0 bytes in 0 blocks
==178672==      possibly lost: 304 bytes in 1 blocks
==178672==    still reachable: 54,099 bytes in 39 blocks
==178672==         suppressed: 0 bytes in 0 blocks
==178672== Reachable blocks (those to which a pointer was found) are not shown.
==178672== To see them, rerun with: --leak-check=full --show-leak-kinds=all
==178672==
==178672== For lists of detected and suppressed errors, rerun with: -s
==178672== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
ok
test macos::tests::rejects_interface_and_cidr_injection ... ok
test macos::tests::renders_macos_rules_and_rejects_application_scope ... ok
test macos::tests::renders_user_scope_and_inbound_interface_scope ... ok
test macos::tests::routed_threat_exceptions_render_only_when_the_forward_tail_accepts ... ok
test macos::tests::rule_lines_carry_deterministic_shared_counter_labels ... ok
test macos::tests::same_start_pf_prefixes_attribute_parent_before_child ... ok
test macos::tests::suffix_hostname_matching_requires_a_label_boundary ... ok
test macos::tests::threat_drops_sit_between_priority_bands_and_before_inbound_rules ... ok
test macos::tests::unexpressible_rule_forms_fail_with_precise_reasons ... ok
test macos::tests::unsampled_ipport_ports_are_omitted_not_zeroed ... ok
test tests::noop_backend_reports_the_explicit_none_backend_name ... ok
test tests::noop_firewall_can_be_repeatedly_cleared ... ok
test tls_process::tests::canonical_identity_path_falls_back_to_the_input_for_missing_files ... ok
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
test windows_plan::tests::forwarded_device_without_interface_or_zone_uses_the_any_interface_seed ... ok
test windows_plan::tests::forwarded_device_zone_interfaces_expand_and_missing_zones_fail_closed ... ok
test windows_plan::tests::invalid_configs_fail_instead_of_planning ... ok
test windows_plan::tests::ipport_indicators_match_peer_port_at_ale_and_destination_at_forward ... ok
test windows_plan::tests::ips_and_cidrs_aggregate_into_direction_triples ... ok
test windows_plan::tests::mac_pinned_exceptions_are_skipped_fail_closed ... ok
test windows_plan::tests::outbound_reject_resolves_to_ale_block_but_inbound_reject_fails ... ok
test windows_plan::tests::program_sha256_pins_verify_against_executable_content ... ok
test windows_plan::tests::unexpressible_rule_forms_fail_with_precise_reasons ... ok

test result: ok. 125 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 5.83s

==178402==
==178402== HEAP SUMMARY:
==178402==     in use at exit: 596 bytes in 3 blocks
==178402==   total heap usage: 269,780 allocs, 269,777 frees, 21,228,515 bytes allocated
==178402==
==178402== LEAK SUMMARY:
==178402==    definitely lost: 0 bytes in 0 blocks
==178402==    indirectly lost: 0 bytes in 0 blocks
==178402==      possibly lost: 48 bytes in 1 blocks
==178402==    still reachable: 548 bytes in 2 blocks
==178402==         suppressed: 0 bytes in 0 blocks
==178402== Reachable blocks (those to which a pointer was found) are not shown.
==178402== To see them, rerun with: --leak-check=full --show-leak-kinds=all
==178402==
==178402== For lists of detected and suppressed errors, rerun with: -s
==178402== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
```

## Findings and triage

- Fixed (SpaceNetMon-owned): `snm-dns` test `resolver::tests::answer_observer_fires_only_when_the_snapshot_changes` registered an observer `Arc` that strongly captured its own `FilterRuntime` while the runtime owns the observer slot — an Arc cycle that definitely leaked the whole runtime (~250 KB: observer Arc, DNS answer cache, compiled indexes, stats). The observer now reaches the answer cache through `Arc::downgrade`, mirroring the daemon (`crates/snm-daemon/src/server.rs` already uses a `Weak` on its state). `FilterRuntime::set_answer_observer` documents the no-strong-capture contract.
- Test-harness/dependency retention, non-fatal: the common small residual pattern is 48 bytes "possibly lost" plus roughly 548-572 bytes "still reachable". The 48-byte possibly-lost allocation is the main thread `ArcInner<thread::Inner>` allocated lazily inside libtest `mpmc::Context` TLS init (interior-pointer classification); the still-reachable baseline includes the `std::sys::pal::unix::stack_overflow::thread_info` BTreeMap node and main-thread name registered during `lang_start`. Those common components are Rust std/libtest owned, outside the definite/indirect fail kinds, and require no suppressions; `.devin/valgrind.supp` stays empty. Individual package sections are authoritative for exact counts: package-specific or larger possible/still-reachable retention, currently visible in snm-dns, is unattributed interior-pointer/reachable retention rather than proven SpaceNetMon-owned leakage because detailed stacks are requested only for definite/indirect failure kinds. Do not describe such retention as third-party noise without ownership evidence.
- Timing hardening: snm-dns loopback forwarding tests use generous client/upstream timeouts (5-10 s) because Memcheck serializes all guest threads onto one emulated CPU; the gate also runs each test binary single-threaded. These are test-harness tolerances only.
- Memcheck process-spawn hardening: the snm-dns process-runner test exercises the synchronous spawn-error branch with an interior-NUL program name rather than relying on missing-executable posix_spawn behavior. Valgrind bug 481679 makes posix_spawn report success for a missing executable and then surface only the child exit status, which is an instrumentation artifact rather than a SpaceNetMon behavior change; the test still asserts the production cannot-execute error mapping in native and instrumented runs.
- Coverage: `--lib` unit tests for snm-core, snm-ipc, snm-dns, and snm-fw under Memcheck full leak check. `snm-daemon` and the `snm-app` GUI binary stay excluded — pulling in the privileged-daemon/GUI stacks under Memcheck would not fit the 4 GiB cap; any expansion must remain sequential and capped.
