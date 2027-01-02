# Coverage quality gate

Date: 2027-01-02T19:15:25Z

- command: `.devin/run-capped.sh python3 .devin/coverage-baseline.py --measure && .devin/run-capped.sh python3 .devin/coverage-final.py --write-report`
- canonical entry point: `.devin/check-coverage.sh`
- final report: `docs/coverage-final-report.md`
- memory/parallelism: .devin/run-capped.sh, 4G, CARGO_BUILD_JOBS=1, sequential measurement/test execution
- heavyweight cost: seven sequential instrumented compile/test measurements, including the memory-heavy snm-app binary/generated-UI measurement; do not run inside an implementation agent
- result: PASS

```text
     Running unittests src/main.rs (target/coverage-baseline/build/app-binary/coverage-app-binary/deps/spacenetmon-0ac6dfbb522354a3)

running 97 tests
test cov05_tests::cov05_headless_main_exercises_binary_ui_behavior ... Error loading image from /usr/share/pixmaps/veracrypt.xpm: The image format could not be determined
Error loading image from /usr/share/pixmaps/veracrypt.xpm: The image format could not be determined
Error loading image from /usr/share/pixmaps/python3.xpm: The image format could not be determined
Error loading image from /usr/share/pixmaps/python3.xpm: The image format could not be determined
ok
test firewall_ui::tests::builtin_group_coverage_lists_catalog_domains ... ok
test firewall_ui::tests::cov05_firewall_forwarded_rule_and_identity_edges ... ok
test firewall_ui::tests::cov05_firewall_identity_offer_and_async_edges ... ok
test firewall_ui::tests::cov05_firewall_parser_and_row_edge_matrix ... ok
test firewall_ui::tests::fd05_randomized_or_shared_mac_creation_falls_back_to_ip_identity ... ok
test firewall_ui::tests::firewall_connection_error_is_explained_without_raw_ipc_text ... ok
test firewall_ui::tests::firewall_group_export_is_versioned_and_import_rejects_malformed_input ... ok
test firewall_ui::tests::firewall_non_connection_errors_remain_specific ... ok
test firewall_ui::tests::firewall_port_ranges_and_custom_services_are_validated ... ok
test firewall_ui::tests::firewall_rule_destinations_and_optional_ports_are_validated ... ok
test firewall_ui::tests::firewall_user_names_are_validated ... ok
test firewall_ui::tests::forwarding_traffic_detail_reports_tracking_and_scan_time ... ok
test firewall_ui::tests::fw02_blocked_decision_uses_exact_rule_group_mode_policy_fallback_and_unknown ... ok
test firewall_ui::tests::fw02_protected_essentials_are_exact_or_withheld_when_bypass_makes_them_ambiguous ... ok
test firewall_ui::tests::fw02_threat_decision_names_exact_synchronized_lists_or_unavailable ... ok
test firewall_ui::tests::fw25_ask_offers_are_bounded_destination_only_when_identity_unreliable_and_not_preselected ... ok
test firewall_ui::tests::fw25_ask_offers_deduplicate_existing_covering_allows_and_create_only_narrow_rules ... ok
test firewall_ui::tests::fw25_cancelled_review_preserves_prior_mode_without_starting_safe_apply ... ok
test firewall_ui::tests::fw25_disabled_user_rules_group_rejects_offer_apply_without_mode_change ... ok
test firewall_ui::tests::import_group_names_never_overwrite_same_name_and_stay_bounded ... ok
test firewall_ui::tests::imported_rules_start_disabled_in_the_new_group_without_hit_metadata ... ok
test firewall_ui::tests::install_path_insecurity_uses_exact_keyed_warning_in_existing_diagnostic_area ... ok
test firewall_ui::tests::listener_allow_enables_presets_or_creates_lan_scoped_custom_service ... ok
test firewall_ui::tests::macos_ruleset_preview_renders_pf_anchor ... ok
test firewall_ui::tests::pf09_only_repeated_empty_prompt_lists_are_collapsed ... ok
test firewall_ui::tests::pf09_repeated_identical_daemon_errors_are_not_ui_events ... ok
test firewall_ui::tests::pf09_status_worker_uses_visible_fast_and_hidden_slow_waits ... ok
test firewall_ui::tests::pf09_sync_worker_prefers_retry_deadline_then_hidden_backoff ... ok
test firewall_ui::tests::pf_enforcement_states_use_exact_keyed_text_in_existing_diagnostic_area ... ok
test firewall_ui::tests::remote_session_cutoff_risk_requires_restrictive_policy_active_session_and_missing_service ... ok
test firewall_ui::tests::rendered_ruleset_includes_essential_dns_upstreams ... ok
test firewall_ui::tests::rendered_ruleset_includes_external_inventory_and_flowtable_warning ... ok
test firewall_ui::tests::threat_snapshot_extraction_canonicalizes_numeric_entries_and_counts_domains ... ok
test firewall_ui::tests::tls_ca_expiry_status_is_explicit ... ok
test firewall_ui::tests::tls_ui_application_scope_round_trips_ui_owned_entries_only ... ok
test firewall_ui::tests::windows_ruleset_preview_is_not_reported_as_unimplemented ... ok
test render_backend::tests::software_renderer_recommendation_is_limited_to_unaccelerated_evidence ... ok
test tests::adblock_client_label_shows_name_category_and_confidence ... ok
test tests::application_model_cap_retains_bounded_rows_with_explicit_overflow ... ok
test tests::automatic_feeds_use_only_permissively_licensed_sources ... ok
test tests::blacklist_snapshot_compile_produces_matcher_stats_and_hit_index ... ok
test tests::blacklist_snapshot_worker_waits_for_seed_completion_before_compiling ... ok
test tests::bundled_default_feeds_contain_supported_indicators ... ok
test tests::catalog_match_prompt_keeps_match_text_when_note_is_appended ... ok
test tests::connection_model_cap_retains_bounded_rows_with_explicit_overflow ... ok
test tests::connection_tls_text_is_explicit_about_unobserved_states ... ok
test tests::connection_tls_text_reports_recorded_daemon_decisions ... ok
test tests::csv_values_are_escaped ... ok
test tests::dt29_protection_checklist_golden_slint_property_values ... ok
test tests::encrypted_custom_servers_parse_and_preserve_custom_ports ... ok
test tests::encrypted_detail_text_validates_exceptions_and_timeout ... ok
test tests::encrypted_dns_status_text_includes_server_protocol_latency_and_failure_state ... ok
test tests::encrypted_dns_status_text_keeps_captive_portal_state_explicit ... ok
test tests::encrypted_dns_status_text_reports_inactive_and_error_states_explicitly ... ok
test tests::encrypted_dns_test_result_message_preserves_explicit_daemon_outcomes ... ok
test tests::explicit_attention_review_overrides_environment_prompt_suppression ... ok
test tests::fw04_context_rule_creation_keeps_exact_destination_port_and_rejects_script_app_scope ... ok
test tests::hidden_notification_body_is_generic_and_still_redacts_urls ... ok
test tests::hidden_release_replaces_cached_row_model_allocation ... ok
test tests::host_filter_accepts_scorecard_network_keys ... ok
test tests::icon_settings_have_safe_defaults_and_persisted_values ... ok
test tests::local_day_start_is_a_midnight_boundary ... ok
test tests::metadata_fallback_prompt_and_detail_rows_have_explicit_non_trust_wording ... ok
test tests::network_device_notification_switches_are_default_off_compatible_aliases ... ok
test tests::network_graph_manual_positions_are_pruned_with_device_retention ... ok
test tests::notification_category_defaults_match_the_documented_switches ... ok
test tests::notification_keys_encode_the_documented_grouping ... ok
test tests::notification_text_never_contains_full_urls ... ok
test tests::panel_domain_blocking_validation_keeps_existing_registrable_domain_rules ... ok
test tests::pf09_chart_image_comparison_uses_pixels_not_allocation_identity ... ok
test tests::pf09_uniform_chart_input_has_length_independent_visual_signature ... ok
test tests::prompt_catalog_domain_line_is_associative_and_warns_about_shared_clouds ... ok
test tests::prompt_catalog_line_describes_protected_path_without_signature_claim ... ok
test tests::prompt_catalog_line_describes_service_match_without_signature_claim ... ok
test tests::prompt_catalog_line_marks_user_overridden_provenance ... ok
test tests::prompt_catalog_line_shows_name_only_confidence_warning ... ok
test tests::prompt_note_is_flattened_and_appended ... ok
test tests::score_detail_history_models_cap_at_thirty_and_scale_heights ... ok
test tests::search_tokens_are_specific_and_composable ... ok
test tests::tray_popover_is_above_bottom_anchor_and_below_top_anchor ... ok
test tests::tray_popover_is_clamped_to_work_area ... ok
test tests::tray_protection_state_prioritizes_error_pause_off_and_normal ... ok
test tests::user_rule_text_is_flattened_and_bounded ... ok
test tests::utc_time_formats_match_previous_chrono_layouts ... ok
test tray::platform::tests::rgba_converts_to_network_argb ... ok
test tray::tests::attention_overlay_marks_top_right ... ok
test tray::tests::native_menu_ids_map_to_shared_tray_commands ... ok
test tray::tests::native_menu_structure_contains_full_parity_set ... ok
test tray::tests::native_windows_macos_menu_specification_has_no_scorecard_entries ... ok
test tray::tests::protection_overlay_marks_bottom_left_with_distinct_shape ... ok
test tray::tests::scorecard_review_state_is_bounded_to_visibility_and_count ... ok
test tray::tests::tls_overlay_marks_top_left ... ok
test tray::tests::tray_firewall_mode_cycle_matches_backend_capabilities ... ok
test tray::tests::tray_input_policy_cycle_matches_backend_capabilities ... ok
test tray_x11::tests::opaque_pixels_scale_without_color_channel_swap ... ok
test tray_x11::tests::transparent_pixels_are_composited_to_tray_background ... ok

test result: ok. 97 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 72.05s


    Finished report saved to target/coverage-baseline/json/snm-app-binary.json
wrote docs/coverage-final-report.md
snm-core: 314/324 (96.91%), baseline 293/395 (74.18%), required
snm-ipc: 14/15 (93.33%), baseline 4/17 (23.53%), required
snm-dns: 245/267 (91.76%), baseline 235/355 (66.20%), required
snm-fw: 290/321 (90.34%), baseline 389/491 (79.23%), required
snm-daemon: 797/874 (91.19%), baseline 783/1353 (57.87%), required
snm-app library target: 3715/4098 (90.65%), baseline 5044/6196 (81.41%), required
snm-app binary modules: 1946/2147 (90.64%), baseline 338/2257 (14.98%), required
snm-app-ui generated Slint expansion: 2/2 (100.00%), baseline 0/2 (0.00%), excluded
Gherkin scenarios: 22 across 7 feature files
coverage final gate passed
```
