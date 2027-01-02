use super::*;

fn entry<'a>(
    timestamp_ms: u64,
    name: &'a str,
    query_type: &'a str,
    result: &'a str,
    app_key: Option<&'a str>,
) -> DnsQueryObservation<'a> {
    DnsQueryObservation {
        timestamp_ms,
        name,
        query_type,
        result,
        app_key,
    }
}

fn assert_close(actual: f64, expected: f64) {
    assert!(
        (actual - expected).abs() < 0.000_000_001,
        "expected {expected}, got {actual}"
    );
}

#[test]
fn entropy_uses_fixed_byte_distribution_vectors() {
    assert_close(shannon_entropy_bits(""), 0.0);
    assert_close(shannon_entropy_bits("a"), 0.0);
    assert_close(shannon_entropy_bits("aaaa"), 0.0);
    assert_close(shannon_entropy_bits("ab"), 1.0);
    assert_close(shannon_entropy_bits("abcd"), 2.0);
    assert_close(shannon_entropy_bits("aab"), 0.918_295_834_054_489_6);
    assert_close(shannon_entropy_bits("abcdefg"), 2.807_354_922_057_604);
}

#[test]
fn edit_distance_uses_fixed_ascii_case_insensitive_vectors() {
    for (left, right, expected) in [
        ("", "", 0),
        ("abc", "abc", 0),
        ("ABC", "abc", 0),
        ("abc", "abd", 1),
        ("AbC", "aBd", 1),
        ("abc", "ab", 1),
        ("abc", "abcd", 1),
        ("abc", "acb", 2),
        ("kitten", "sitting", 3),
        ("", "abc", 3),
    ] {
        assert_eq!(
            ascii_case_insensitive_levenshtein(left, right),
            expected,
            "{left} versus {right}"
        );
    }
}

#[test]
fn exact_or_dot_boundary_suffix_matching_is_deterministic() {
    assert!(dns_name_matches_exact_or_dot_boundary(
        "deep.Service.Example.",
        "service.example"
    ));
    assert!(dns_name_matches_exact_or_dot_boundary(
        "service.example",
        "SERVICE.EXAMPLE."
    ));
    assert!(!dns_name_matches_exact_or_dot_boundary(
        "badservice.example",
        "service.example"
    ));
    assert!(!dns_name_matches_exact_or_dot_boundary(
        "service.example.evil",
        "service.example"
    ));
    assert!(dns_name_matches_any_suffix(
        "x.cloudfront.net",
        ["example.com", "cloudfront.net"]
    ));
}

#[test]
fn sliding_window_includes_edges_and_excludes_outside_or_future_entries() {
    let entries = [
        entry(74_999, "longalpha", "A", "forwarded", Some("app")),
        entry(75_000, "longbeta", "A", "forwarded", Some("app")),
        entry(100_000, "longgamma", "A", "forwarded", Some("app")),
        entry(100_001, "longdelta", "A", "forwarded", Some("app")),
    ];
    let summaries = long_name_counts_by_app(entries, 100_000, 25_000, 7);
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].matching_queries, 2);
    assert_eq!(summaries[0].distinct_names, ["longbeta", "longgamma"]);
}

#[test]
fn window_start_saturates_at_zero_without_wrapping() {
    let entries = [
        entry(0, "longzero", "A", "forwarded", Some("app")),
        entry(6, "longfuture", "A", "forwarded", Some("app")),
    ];
    let summaries = long_name_counts_by_app(entries, 5, u64::MAX, 7);
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].distinct_names, ["longzero"]);
}

#[test]
fn empty_and_single_inputs_have_explicit_counts() {
    let empty: [DnsQueryObservation<'static>; 0] = [];
    assert!(long_name_counts_by_app(empty, 1_000, 500, 4).is_empty());
    assert!(unusual_query_type_counts_by_app(empty, 1_000, 500, &["TXT"]).is_empty());
    assert!(
        failing_name_counts(empty, 1_000, 500, &["NXDOMAIN"], DnsCountScope::Computer).is_empty()
    );
    assert!(random_looking_name_counts_by_app(empty, 1_000, 500, 7, 2.8).is_empty());
    assert!(blocked_lookup_ratios_by_app(empty, 1_000, 500, &["blocked"]).is_empty());
    assert_eq!(look_alike_service_match("microsft.com", &[], 6), None);
    let single = [entry(1_000, "alpha", "A", "forwarded", Some("app"))];
    let summaries = long_name_counts_by_app(single, 1_000, 500, 5);
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].distinct_name_count(), 1);
    assert_eq!(summaries[0].matching_queries, 1);
}

#[test]
fn long_name_count_uses_case_insensitive_distinct_names_at_the_length_boundary() {
    let entries = [
        entry(900, "abcdefgh", "A", "forwarded", Some("app")),
        entry(950, "ABCDEFGH.", "A", "forwarded", Some("app")),
        entry(975, "abcdefg", "A", "forwarded", Some("app")),
    ];
    let summaries = long_name_counts_by_app(entries, 1_000, 500, 8);
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].matching_queries, 2);
    assert_eq!(summaries[0].distinct_names, ["abcdefgh"]);
}

#[test]
fn unusual_type_counts_count_lookups_and_skip_unattributed_entries() {
    let entries = [
        entry(900, "one.example", "txt", "forwarded", Some("app")),
        entry(910, "two.example", " NULL ", "forwarded", Some("app")),
        entry(920, "two.example", "ANY", "forwarded", Some("app")),
        entry(930, "three.example", "A", "forwarded", Some("app")),
        entry(940, "four.example", "TXT", "forwarded", None),
    ];
    let summaries = unusual_query_type_counts_by_app(entries, 1_000, 500, &["TXT", "null", "any"]);
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].subject, DnsCountSubject::App("app"));
    assert_eq!(summaries[0].matching_queries, 3);
    assert_eq!(summaries[0].distinct_names, ["one.example", "two.example"]);
}

#[test]
fn failing_names_support_per_app_and_whole_computer_scopes() {
    let entries = [
        entry(900, "missing-one.example", "A", "NXDOMAIN", Some("app")),
        entry(910, "MISSING-ONE.example", "AAAA", "nxdomain", Some("app")),
        entry(920, "missing-two.example", "A", "NXDOMAIN", Some("other")),
        entry(930, "missing-three.example", "A", "NXDOMAIN", None),
        entry(940, "present.example", "A", "forwarded", Some("app")),
    ];
    let per_app = failing_name_counts(entries, 1_000, 500, &["nxdomain"], DnsCountScope::PerApp);
    assert_eq!(per_app.len(), 2);
    assert_eq!(per_app[0].subject, DnsCountSubject::App("app"));
    assert_eq!(per_app[0].distinct_names, ["missing-one.example"]);
    assert_eq!(per_app[1].subject, DnsCountSubject::App("other"));

    let computer = failing_name_counts(entries, 1_000, 500, &["nxdomain"], DnsCountScope::Computer);
    assert_eq!(computer.len(), 1);
    assert_eq!(computer[0].subject, DnsCountSubject::Computer);
    assert_eq!(computer[0].matching_queries, 4);
    assert_eq!(computer[0].distinct_name_count(), 3);
}

#[test]
fn random_looking_names_use_main_label_boundaries_and_content_network_exclusion() {
    let entries = [
        entry(900, "abcdefg.example", "A", "forwarded", Some("app")),
        entry(910, "ABCDEFG.example", "A", "forwarded", Some("app")),
        entry(920, "abcdef.example", "A", "forwarded", Some("app")),
        entry(930, "aaaaaaa.example", "A", "forwarded", Some("app")),
        entry(940, "abcdefg.cloudfront.net", "A", "forwarded", Some("app")),
    ];
    let summaries = random_looking_name_counts_by_app(entries, 1_000, 500, 7, 2.8);
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].matching_queries, 2);
    assert_eq!(summaries[0].distinct_names, ["abcdefg.example"]);
    assert!(is_random_looking_dns_name("abcdefg.example", 7, 2.8));
    assert!(is_random_looking_dns_name(
        "abcdefg.example",
        7,
        shannon_entropy_bits("abcdefg")
    ));
    assert!(!is_random_looking_dns_name("abcdef.example", 7, 2.8));
    assert!(!is_random_looking_dns_name("aaaaaaa.example", 7, 2.8));
    assert!(!is_random_looking_dns_name(
        "abcdefg.cloudfront.net",
        7,
        2.8
    ));
}

#[test]
fn blocked_ratio_counts_windowed_attributed_lookups_with_exact_integer_boundary() {
    let entries = [
        entry(900, "one.example", "A", "blocked", Some("app")),
        entry(910, "two.example", "A", "forwarded", Some("app")),
        entry(920, "three.example", "A", "BLOCKED", Some("app")),
        entry(930, "four.example", "A", "blocked", Some("app")),
        entry(940, "five.example", "A", "blocked", None),
        entry(100, "old.example", "A", "blocked", Some("app")),
    ];
    let ratios = blocked_lookup_ratios_by_app(entries, 1_000, 500, &["blocked"]);
    assert_eq!(ratios.len(), 1);
    assert_eq!(
        ratios[0],
        DnsBlockedLookupRatio {
            app_key: "app",
            blocked: 3,
            total: 4,
        }
    );
    assert!(blocked_ratio_reaches(3, 4, 4, 75));
    assert!(blocked_ratio_reaches(
        usize::MAX,
        usize::MAX,
        usize::MAX,
        100
    ));
    assert!(!blocked_ratio_reaches(2, 4, 4, 75));
    assert!(!blocked_ratio_reaches(3, 4, 5, 75));
    assert!(!blocked_ratio_reaches(0, 0, 0, 75));
}

#[test]
fn look_alike_matching_uses_same_shape_suffixes_and_excludes_known_names() {
    let services = ["microsoft.com", "apple.com"];
    assert_eq!(
        look_alike_service_match("microsft.com", &services, 6),
        Some("microsoft.com")
    );
    assert_eq!(
        look_alike_service_match("www.microsft.com", &services, 6),
        Some("microsoft.com")
    );
    assert_eq!(
        look_alike_service_match("MICROSFT.COM.", &services, 6),
        Some("microsoft.com")
    );
    assert_eq!(
        look_alike_service_match("microsoft.com", &services, 6),
        None
    );
    assert_eq!(
        look_alike_service_match("login.microsoft.com", &services, 6),
        None
    );
    assert_eq!(
        look_alike_service_match("microsoft.com.evil", &services, 6),
        None
    );
    assert_eq!(look_alike_service_match("microsxx.com", &services, 6), None);
    assert_eq!(look_alike_service_match("aple.com", &services, 6), None);
    assert_eq!(
        look_alike_service_match("microsft.com", &services, 8),
        Some("microsoft.com")
    );
    assert_eq!(look_alike_service_match("microsft.com", &services, 9), None);
}

#[test]
fn look_alike_comparison_prefers_deterministic_caseless_service_order() {
    let services = ["zicrosoft.com", "microsoft.com"];
    assert_eq!(
        look_alike_service_match("icrosoft.com", &services, 6),
        Some("microsoft.com")
    );
}

#[test]
fn look_alike_index_is_conservative_against_full_service_scans() {
    let services = [
        "microsoft.com",
        "apple.com",
        "example.co.uk",
        "cdn.microsoft.com",
    ];
    let owned = services
        .iter()
        .map(|service| (*service).to_string())
        .collect::<Vec<_>>();
    let index = DnsLookAlikeServiceIndex::new(owned);
    assert_eq!(index.len(), services.len());
    assert!(!index.is_empty());
    assert!(DnsLookAlikeServiceIndex::new(Vec::<String>::new()).is_empty());
    for candidate in [
        "microsft.com",
        "www.microsft.com",
        "microsoft.com",
        "login.microsoft.com",
        "microsoft.com.evil",
        "exampl.co.uk",
        "sub.exampl.co.uk",
        "unrelated.test",
    ] {
        let full = look_alike_service_match(candidate, &services, 6);
        let filtered_services = index.potential_matches(candidate);
        let filtered = look_alike_service_match(candidate, &filtered_services, 6);
        assert_eq!(filtered, full, "indexed lookup for {candidate}");
    }
}

#[test]
fn very_long_labels_have_bounded_explicit_results() {
    let long_label = "x".repeat(100_000);
    assert_close(shannon_entropy_bits(&long_label), 0.0);
    let candidate = format!("{long_label}.example");
    assert!(!is_random_looking_dns_name(&candidate, 7, 2.8));
    let services = ["microsoft.com"];
    assert_eq!(look_alike_service_match(&candidate, &services, 6), None);
}
