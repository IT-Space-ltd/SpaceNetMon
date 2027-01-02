use super::*;
use crate::geo::GeoInfo;
use crate::scorecard::Baseline;
use crate::scorecard::context::ObservedPort;
use std::collections::HashMap;

fn baseline() -> Baseline {
    let mut hour_counts = [0.0; 24];
    hour_counts[12] = 5.0;
    hour_counts[9] = 45.0;
    Baseline {
        days_observed: 7,
        total_conns: 50,
        host_counts: HashMap::from([
            ("example.com".to_string(), 3),
            ("other.example".to_string(), 47),
        ]),
        port_counts: HashMap::from([(443, 10), (80, 40)]),
        asn_counts: HashMap::from([("AS64500 Example Net".to_string(), 10)]),
        country_counts: HashMap::from([("DE".to_string(), 50)]),
        hour_counts,
        tx_daily: Vec::new(),
    }
}

fn context<'a>(baseline: &'a Baseline) -> ItemContext<'a> {
    ItemContext {
        item_key: "firefox|example.com".to_string(),
        app_key: "firefox".to_string(),
        host_key: "example.com".to_string(),
        app_name: "Firefox".to_string(),
        exe: "/usr/bin/firefox".to_string(),
        proto: "tcp".to_string(),
        remote_host: "example.com".to_string(),
        remote_ip: "192.0.2.8".to_string(),
        remote_ports: vec![ObservedPort {
            port: 443,
            proto: "tcp".to_string(),
        }],
        listen_all_endpoints: Vec::new(),
        is_local: false,
        service: "https".to_string(),
        service_category: "web".to_string(),
        states: vec!["ESTABLISHED".to_string()],
        first_seen: 100,
        last_seen: 200,
        start_hour: Some(12),
        catalog: None,
        catalog_available: true,
        blacklist: None,
        blacklist_checked: true,
        geo: Some(GeoInfo {
            country_code: "DE".to_string(),
            country_name: "Germany".to_string(),
            asn_org: "AS64500 Example Net".to_string(),
        }),
        geo_country_available: true,
        geo_asn_available: true,
        baseline: Some(baseline),
        recent_starts: None,
        learning_enabled: true,
        bytes_24h: None,
        feedback: None,
        feedback_checked: true,
    }
}

#[test]
fn known_counts_produce_the_exact_specified_unusualness() {
    let baseline = baseline();
    let context = context(&baseline);
    let result = unusualness(&context).expect("mature baseline produces U");

    // alpha = 0.5 and total = 50. Host/port/hour have two distinct
    // learned values (denominator 51.5); ASN has one (denominator 51.0).
    let p_host = 3.5_f64 / 51.5_f64;
    let p_port = 10.5_f64 / 51.5_f64;
    let p_asn = 10.5_f64 / 51.0_f64;
    let p_hour = 5.5_f64 / 51.5_f64;
    let surprise =
        0.4 * (-p_host.ln()) + 0.2 * (-p_port.ln()) + 0.2 * (-p_asn.ln()) + 0.2 * (-p_hour.ln());
    let expected = (100.0 * (1.0 - (-surprise / 8.0).exp())).round() as u8;

    assert_eq!(expected, 24);
    assert_eq!(result.value, expected);
    assert_eq!(result.bonus, 4);
    assert_eq!(result.host_count, 3);
    assert_eq!(result.port_count, 10);
    assert_eq!(result.asn_count, Some(10));
}

#[test]
fn weighted_components_use_largest_remainder_shares_and_sum_to_100() {
    let baseline = baseline();
    let context = context(&baseline);
    let result = unusualness(&context).expect("mature baseline produces U");

    assert_eq!(result.value, 24);
    assert_eq!(result.bonus, 4);
    assert_eq!(result.components.len(), 4);
    assert_eq!(
        result
            .components
            .iter()
            .map(|component| component.id)
            .collect::<Vec<_>>(),
        vec!["host", "port", "asn", "hour"]
    );
    assert_eq!(
        result
            .components
            .iter()
            .map(|component| component.label)
            .collect::<Vec<_>>(),
        vec!["Destination", "Port", "Network owner", "Hour of day"]
    );
    assert_eq!(
        result
            .components
            .iter()
            .map(|component| component.share_percent)
            .collect::<Vec<_>>(),
        vec![50, 15, 14, 21]
    );
    assert_eq!(
        result
            .components
            .iter()
            .map(|component| component.share_percent)
            .sum::<u8>(),
        100
    );

    let host = &result.components[0];
    let port = &result.components[1];
    let network_owner = &result.components[2];
    let hour = &result.components[3];
    let epsilon = 1e-12;
    assert!((host.surprise + (3.5_f64 / 51.5_f64).ln()).abs() < epsilon);
    assert!((port.surprise + (10.5_f64 / 51.5_f64).ln()).abs() < epsilon);
    assert!((network_owner.surprise + (10.5_f64 / 51.0_f64).ln()).abs() < epsilon);
    assert!((hour.surprise + (5.5_f64 / 51.5_f64).ln()).abs() < epsilon);
    assert_eq!(
        result.breakdown_text(),
        "Mostly from: Destination 50%, Hour of day 21%, Port 15%, Network owner 14%."
    );

    let mut filtered = result.clone();
    filtered.components[0].share_percent = 54;
    filtered.components[2].share_percent = 10;
    assert_eq!(
        filtered.breakdown_text(),
        "Mostly from: Destination 54%, Hour of day 21%, Port 15%."
    );
}

#[test]
fn never_seen_host_raises_unusualness() {
    let baseline = baseline();
    let mut context = context(&baseline);
    let known = unusualness(&context).expect("known baseline value").value;
    context.host_key = "never-seen.example".to_string();
    let unknown = unusualness(&context).expect("unknown baseline value").value;
    assert!(
        unknown > known,
        "unknown {unknown} should exceed known {known}"
    );
    assert_eq!(unknown, 31);
}

#[test]
fn missing_asn_drops_and_renormalises_that_term() {
    let baseline = baseline();
    let mut context = context(&baseline);
    context.geo_asn_available = false;
    let result = unusualness(&context).expect("U without ASN");

    let p_host = 3.5_f64 / 51.5_f64;
    let p_port = 10.5_f64 / 51.5_f64;
    let p_hour = 5.5_f64 / 51.5_f64;
    let surprise = 0.5 * (-p_host.ln()) + 0.25 * (-p_port.ln()) + 0.25 * (-p_hour.ln());
    let expected = (100.0 * (1.0 - (-surprise / 8.0).exp())).round() as u8;
    assert_eq!(expected, 25);
    assert_eq!(result.value, expected);
    assert_eq!(result.bonus, 4);
    assert_eq!(result.asn_count, None);
    assert_eq!(result.components.len(), 3);
    assert_eq!(
        result
            .components
            .iter()
            .map(|component| component.id)
            .collect::<Vec<_>>(),
        vec!["host", "port", "hour"]
    );
    assert_eq!(
        result
            .components
            .iter()
            .map(|component| component.share_percent)
            .collect::<Vec<_>>(),
        vec![59, 17, 24]
    );
    assert_eq!(
        result
            .components
            .iter()
            .map(|component| component.share_percent)
            .sum::<u8>(),
        100
    );
    assert_eq!(
        result.breakdown_text(),
        "Mostly from: Destination 59%, Hour of day 24%, Port 17%."
    );
}

#[test]
fn hour_term_uses_connection_start_hour() {
    let baseline = baseline();
    let mut context = context(&baseline);
    context.start_hour = Some(12);
    let learned_hour = unusualness(&context).expect("hour 12 value").value;
    context.start_hour = Some(3);
    let unseen_hour = unusualness(&context).expect("hour 3 value");
    assert_eq!(unseen_hour.hour, 3);
    assert_eq!(unseen_hour.hour_count, 0.0);
    assert!(unseen_hour.value > learned_hour);
}

#[test]
fn learning_state_and_disabled_learning_suppress_unusualness() {
    let mut baseline = baseline();
    baseline.total_conns = 49;
    let learning_context = context(&baseline);
    assert!(unusualness(&learning_context).is_none());

    baseline.total_conns = 50;
    let mut context = context(&baseline);
    context.learning_enabled = false;
    assert!(unusualness(&context).is_none());
}

fn preference_fixture_sample(item_key: String, label: u8) -> PreferenceSample {
    let mut features = [0.0; PREFERENCE_FEATURE_COUNT];
    if label == 1 {
        features[0] = 1.0;
        features[1] = 1.0;
        features[10] = 1.0;
    }
    features[15] = 1.0;
    PreferenceSample {
        item_key,
        label,
        features,
    }
}

fn separable_samples() -> Vec<PreferenceSample> {
    let mut samples = Vec::new();
    for index in 0..15 {
        samples.push(preference_fixture_sample(format!("suspicious{index}"), 1));
        samples.push(preference_fixture_sample(format!("fine{index}"), 0));
    }
    samples
}

#[test]
fn separable_preference_fixture_reaches_required_probabilities() {
    let samples = separable_samples();
    let model = train_preference_model(&samples, 123).expect("separable model trains");
    assert_eq!(model.version, 1);
    assert_eq!(model.n, 30);
    assert_eq!(model.trained_at, 123);
    assert_eq!(model.w.len(), PREFERENCE_FEATURE_COUNT);
    let suspicious = samples
        .iter()
        .find(|sample| sample.label == 1)
        .expect("suspicious fixture");
    let fine = samples
        .iter()
        .find(|sample| sample.label == 0)
        .expect("fine fixture");
    assert!(
        model.probability(&suspicious.features) >= 0.9,
        "suspicious probability {}",
        model.probability(&suspicious.features)
    );
    assert!(
        model.probability(&fine.features) <= 0.1,
        "fine probability {}",
        model.probability(&fine.features)
    );
}

#[test]
fn insufficient_decisions_or_labels_do_not_train() {
    let mut samples = separable_samples();
    samples.pop();
    assert_eq!(train_preference_model(&samples, 1), Err(29));

    let mut labels_unbalanced = (0..23)
        .map(|index| preference_fixture_sample(format!("unbalanced-suspicious{index}"), 1))
        .collect::<Vec<_>>();
    labels_unbalanced.extend(
        (0..7).map(|index| preference_fixture_sample(format!("unbalanced-fine{index}"), 0)),
    );
    assert_eq!(labels_unbalanced.len(), 30);
    assert_eq!(
        labels_unbalanced
            .iter()
            .filter(|sample| sample.label == 0)
            .count(),
        7
    );
    assert_eq!(train_preference_model(&labels_unbalanced, 1), Err(30));
    assert_eq!(
        insufficient_suggestion(17),
        "Suggestion available after 30 decisions (you have 17)"
    );
}

#[test]
fn preference_training_is_bit_identical_for_same_input() {
    let samples = separable_samples();
    let first = train_preference_model(&samples, 99).expect("first model");
    let second = train_preference_model(&samples, 99).expect("second model");
    assert_eq!(first, second);
    let mut reversed = samples.clone();
    reversed.reverse();
    assert_eq!(
        first,
        train_preference_model(&reversed, 99).expect("sorted model")
    );
}

#[test]
fn bad_model_json_is_ignored_defensively() {
    assert!(PreferenceModel::from_json("not json").is_none());
    assert!(PreferenceModel::from_json(r#"{"version":1,"n":30,"trained_at":1,"w":[]}"#).is_none());
    assert!(
        PreferenceModel::from_json(
            r#"{"version":2,"n":30,"trained_at":1,"w":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}"#
        )
        .is_none()
    );
}

#[test]
fn suggestion_threshold_texts_include_decision_count() {
    let mut model = PreferenceModel {
        version: 1,
        n: 30,
        trained_at: 1,
        w: vec![0.0; PREFERENCE_FEATURE_COUNT],
    };
    let features = [1.0; PREFERENCE_FEATURE_COUNT];
    model.w[0] = 6.0;
    assert!(suggestion_text(&model, &features).contains("Similar to items you marked suspicious"));
    model.w[0] = -6.0;
    assert!(suggestion_text(&model, &features).contains("Similar to items you marked fine"));
    model.w[0] = 0.0;
    let text = suggestion_text(&model, &features);
    assert!(text.contains("No clear suggestion"));
    assert!(text.contains("Based on 30 of your decisions"));
    assert!(!text.contains('%'));
}

#[test]
fn preference_feature_vector_uses_documented_order_and_missing_zeroes() {
    let baseline = baseline();
    let mut context = context(&baseline);
    context.catalog = Some(crate::scorecard::CatalogInfo {
        confidence: CatalogConfidence::ProtectedExePath,
        entry_name: "firefox".into(),
        display_name: "Firefox".into(),
        source_label: "fixture".into(),
        category: String::new(),
    });
    let result = crate::scorecard::score_item(&context);
    let features = preference_features(&context, &result);
    assert_eq!(PREFERENCE_FEATURE_NAMES.len(), 16);
    assert_eq!(features[2], 0.0, "exact catalog identity is not S03");
    assert_eq!(
        features[11],
        f32::from(result.unusualness.as_ref().expect("U").value) / 100.0
    );
    assert_eq!(features[12], 0.0);
    assert_eq!(features[13], 1.0, "443 is a low remote port");
    assert_eq!(features[14], 1.0, "exact catalog verification");
    assert_eq!(features[15], 1.0, "bias");

    context.feedback = Some(1);
    let feedback_result = crate::scorecard::score_item(&context);
    assert!(
        feedback_result.hits.iter().any(|hit| hit.id == "R03"),
        "fixture decision must activate R03"
    );
    assert_eq!(
        preference_features(&context, &feedback_result),
        features,
        "feedback factors R02/R03 must not become model inputs"
    );
    context.feedback = None;

    context.catalog_available = false;
    context.catalog = None;
    context.remote_ports.clear();
    let result = crate::scorecard::score_item(&context);
    let missing = preference_features(&context, &result);
    assert_eq!(missing[2], 0.0, "missing catalog evidence is zero");
    assert_eq!(missing[13], 0.0, "missing port evidence is zero");
    assert_eq!(missing[15], 1.0);
}

#[test]
fn unusualness_breakdown_breaks_equal_shares_by_original_component_order() {
    let unusualness = Unusualness {
        value: 80,
        bonus: 20,
        host_count: 0,
        port_count: 0,
        asn_count: None,
        hour_count: 0.0,
        total_conns: 10,
        port: 443,
        hour: 12,
        components: vec![
            UnusualnessComponent {
                id: "first",
                label: "First component",
                surprise: 1.0,
                share_percent: 30,
            },
            UnusualnessComponent {
                id: "second",
                label: "Second component",
                surprise: 1.0,
                share_percent: 30,
            },
        ],
    };
    assert_eq!(
        unusualness.breakdown_text(),
        "Mostly from: First component 30%, Second component 30%."
    );
}
