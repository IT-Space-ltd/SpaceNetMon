use super::context::{CatalogConfidence, ItemContext};
use super::score::ScoreResult;
use serde::{Deserialize, Serialize};

pub const UNUSUALNESS_FACTOR_ID: &str = "U01";
const ALPHA: f64 = 0.5;
const HOST_WEIGHT: f64 = 0.4;
const PORT_WEIGHT: f64 = 0.2;
const ASN_WEIGHT: f64 = 0.2;
const HOUR_WEIGHT: f64 = 0.2;
const SURPRISE_SCALE: f64 = 8.0;

#[derive(Clone, Debug, PartialEq)]
pub struct UnusualnessComponent {
    pub id: &'static str,
    pub label: &'static str,
    pub surprise: f64,
    pub share_percent: u8,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Unusualness {
    pub value: u8,
    pub bonus: i32,
    pub host_count: u32,
    pub port_count: u32,
    pub asn_count: Option<u32>,
    pub hour_count: f32,
    pub total_conns: u32,
    pub port: u16,
    pub hour: u8,
    pub components: Vec<UnusualnessComponent>,
}

impl Unusualness {
    pub fn breakdown_text(&self) -> String {
        let mut components = self
            .components
            .iter()
            .enumerate()
            .filter(|(_, component)| component.share_percent > 10)
            .collect::<Vec<_>>();
        components.sort_by(|(a_index, a), (b_index, b)| {
            b.share_percent
                .cmp(&a.share_percent)
                .then_with(|| a_index.cmp(b_index))
        });
        if components.is_empty() {
            return String::new();
        }
        let parts = components
            .into_iter()
            .map(|(_, component)| format!("{} {}%", component.label, component.share_percent))
            .collect::<Vec<_>>()
            .join(", ");
        format!("Mostly from: {parts}.")
    }

    pub fn evidence_text(&self) -> String {
        let mut parts = vec![
            format!("destination seen {} times before", self.host_count),
            format!(
                "{} of {} learned connections used port {}",
                self.port_count, self.total_conns, self.port
            ),
        ];
        if let Some(asn_count) = self.asn_count {
            parts.push(format!(
                "{} of {} learned connections used this network owner",
                asn_count, self.total_conns
            ));
        }
        parts.push(format!(
            "{} of {} learned connections started in hour {}",
            format_hour_count(self.hour_count),
            self.total_conns,
            self.hour
        ));
        parts.join("; ")
    }
}

fn format_hour_count(count: f32) -> String {
    if (count.fract()).abs() < 0.05 {
        (count.round() as u32).to_string()
    } else {
        format!("{count:.1}")
    }
}

fn surprise_term(count: f64, total: f64, distinct: usize) -> f64 {
    let probability = (count + ALPHA) / (total + ALPHA * (distinct as f64 + 1.0));
    -probability.ln()
}

fn largest_remainder_shares(contributions: &[f64]) -> Vec<u8> {
    if contributions.is_empty() {
        return Vec::new();
    }
    let total = contributions.iter().sum::<f64>();
    if !total.is_finite() || total <= 0.0 {
        let mut shares = vec![0; contributions.len()];
        shares[0] = 100;
        return shares;
    }

    let exact_shares = contributions
        .iter()
        .map(|contribution| (contribution / total) * 100.0)
        .collect::<Vec<_>>();
    let mut shares = exact_shares
        .iter()
        .map(|share| share.floor().clamp(0.0, 100.0) as u8)
        .collect::<Vec<_>>();
    let remaining = 100_i32 - i32::from(shares.iter().sum::<u8>());
    if remaining > 0 {
        let mut order = (0..contributions.len()).collect::<Vec<_>>();
        order.sort_by(|a, b| {
            exact_shares[*b]
                .fract()
                .total_cmp(&exact_shares[*a].fract())
                .then_with(|| a.cmp(b))
        });
        for index in order.into_iter().take(remaining as usize) {
            shares[index] = shares[index].saturating_add(1);
        }
    }
    shares
}

/// Compute the local baseline unusualness value for one scored item.
///
/// The denominator is the application's learned connection total for every
/// term, matching the scorecard specification. Hour counts are decayed by the
/// store, so old time-of-day habits naturally become more surprising while the
/// connection total remains the count of learned connections.
pub fn unusualness(context: &ItemContext<'_>) -> Option<Unusualness> {
    if !context.learning_enabled {
        return None;
    }
    let baseline = context.baseline?;
    if baseline.is_learning() || baseline.total_conns == 0 {
        return None;
    }
    let port = context
        .remote_ports
        .iter()
        .map(|observed| observed.port)
        .find(|port| *port != 0)?;
    let hour = context.start_hour?;
    let total = f64::from(baseline.total_conns);

    let host_count = baseline
        .host_counts
        .get(&context.host_key)
        .copied()
        .unwrap_or_default();
    let port_count = baseline.port_counts.get(&port).copied().unwrap_or_default();
    let hour_count = baseline
        .hour_counts
        .get(usize::from(hour))
        .copied()
        .unwrap_or_default();
    let asn = context
        .geo
        .as_ref()
        .map(|geo| geo.asn_org.trim())
        .filter(|asn| !asn.is_empty());
    let asn_count = if context.geo_asn_available {
        asn.map(|asn| baseline.asn_counts.get(asn).copied().unwrap_or_default())
    } else {
        None
    };

    let host_surprise = surprise_term(f64::from(host_count), total, baseline.host_counts.len());
    let port_surprise = surprise_term(f64::from(port_count), total, baseline.port_counts.len());
    let distinct_hours = baseline
        .hour_counts
        .iter()
        .filter(|count| **count > 0.0)
        .count();
    let hour_surprise = surprise_term(f64::from(hour_count), total, distinct_hours);

    let (host_weight, port_weight, hour_weight, asn_surprise) = if let Some(count) = asn_count {
        (
            HOST_WEIGHT,
            PORT_WEIGHT,
            HOUR_WEIGHT,
            surprise_term(f64::from(count), total, baseline.asn_counts.len()),
        )
    } else {
        let weight_total = HOST_WEIGHT + PORT_WEIGHT + HOUR_WEIGHT;
        (
            HOST_WEIGHT / weight_total,
            PORT_WEIGHT / weight_total,
            HOUR_WEIGHT / weight_total,
            0.0,
        )
    };
    let host_contribution = host_weight * host_surprise;
    let port_contribution = port_weight * port_surprise;
    let hour_contribution = hour_weight * hour_surprise;
    let asn_contribution = if asn_count.is_some() {
        ASN_WEIGHT * asn_surprise
    } else {
        0.0
    };
    let surprise = host_contribution + port_contribution + hour_contribution + asn_contribution;
    let scaled = 100.0 * (1.0 - (-surprise / SURPRISE_SCALE).exp());
    let value = scaled.round().clamp(0.0, 100.0) as u8;
    let bonus = (0.15 * f64::from(value)).round() as i32;

    let mut component_parts = vec![
        ("host", "Destination", host_surprise, host_contribution),
        ("port", "Port", port_surprise, port_contribution),
    ];
    if asn_count.is_some() {
        component_parts.push(("asn", "Network owner", asn_surprise, asn_contribution));
    }
    component_parts.push(("hour", "Hour of day", hour_surprise, hour_contribution));
    let contributions = component_parts
        .iter()
        .map(|(_, _, _, contribution)| *contribution)
        .collect::<Vec<_>>();
    let shares = largest_remainder_shares(&contributions);
    let components = component_parts
        .into_iter()
        .zip(shares)
        .map(
            |((id, label, surprise, _), share_percent)| UnusualnessComponent {
                id,
                label,
                surprise,
                share_percent,
            },
        )
        .collect();

    Some(Unusualness {
        value,
        bonus,
        host_count,
        port_count,
        asn_count,
        hour_count,
        total_conns: baseline.total_conns,
        port,
        hour,
        components,
    })
}

/// Fixed preference-model feature order. The first eleven entries are the
/// rule-factor states S01, S02, S03, S04, S05, S06, S07, S08, S10,
/// S11 and S12 (S03 is 0.5 for a name-only catalog match), followed by
/// unusualness/100, local-connection scope, whether any remote port is below
/// 1024, exact catalog verification, and the constant bias feature. Missing
/// or inactive evidence is always zero; feedback factors R02/R03 are never
/// part of the input because they are outcomes of a user decision.
pub const PREFERENCE_FEATURE_COUNT: usize = 16;
pub const PREFERENCE_FEATURE_NAMES: [&str; PREFERENCE_FEATURE_COUNT] = [
    "S01",
    "S02",
    "S03",
    "S04",
    "S05",
    "S06",
    "S07",
    "S08",
    "S10",
    "S11",
    "S12",
    "U/100",
    "is_local",
    "remote_port<1024",
    "catalog protected path",
    "bias",
];
const PREFERENCE_MIN_DECISIONS: usize = 30;
const PREFERENCE_MIN_PER_LABEL: usize = 8;
const PREFERENCE_LEARNING_RATE: f64 = 0.1;
const PREFERENCE_L2: f64 = 0.01;
const PREFERENCE_MAX_ITERATIONS: usize = 300;
const PREFERENCE_LOSS_EPSILON: f64 = 1e-5;

pub type PreferenceFeatures = [f32; PREFERENCE_FEATURE_COUNT];

#[derive(Clone, Debug, PartialEq)]
pub struct PreferenceSample {
    pub item_key: String,
    pub label: u8,
    pub features: PreferenceFeatures,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PreferenceModel {
    pub version: u32,
    pub n: usize,
    pub trained_at: i64,
    pub w: Vec<f64>,
}

impl PreferenceModel {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    pub fn from_json(json: &str) -> Option<Self> {
        let model = serde_json::from_str::<Self>(json).ok()?;
        (model.version == 1
            && model.n > 0
            && model.w.len() == PREFERENCE_FEATURE_COUNT
            && model.w.iter().all(|weight| weight.is_finite()))
        .then_some(model)
    }

    pub fn probability(&self, features: &PreferenceFeatures) -> f64 {
        let z = self
            .w
            .iter()
            .zip(features.iter())
            .map(|(weight, feature)| weight * f64::from(*feature))
            .sum::<f64>()
            .clamp(-60.0, 60.0);
        1.0 / (1.0 + (-z).exp())
    }
}

fn factor_active(result: &ScoreResult, id: &str) -> bool {
    result.hits.iter().any(|hit| hit.id == id)
}

/// Build the fixed 16-value feature vector for one already-scored item. The
/// vector intentionally uses factor activity rather than factor points so
/// local-network point halving does not rescale the preference input.
pub fn preference_features(context: &ItemContext<'_>, result: &ScoreResult) -> PreferenceFeatures {
    let mut features = [0.0_f32; PREFERENCE_FEATURE_COUNT];
    for (id, feature_index) in [
        ("S01", 0),
        ("S02", 1),
        ("S04", 3),
        ("S05", 4),
        ("S06", 5),
        ("S07", 6),
        ("S08", 7),
        ("S10", 8),
        ("S11", 9),
        ("S12", 10),
    ] {
        if factor_active(result, id) {
            features[feature_index] = 1.0;
        }
    }
    if context.catalog_available {
        features[2] = match context.catalog.as_ref().map(|catalog| &catalog.confidence) {
            Some(CatalogConfidence::ProtectedExePath) => 0.0,
            Some(CatalogConfidence::NameOnly) => 0.5,
            None => 1.0,
        };
    }
    features[11] = result
        .unusualness
        .as_ref()
        .map(|unusualness| f32::from(unusualness.value) / 100.0)
        .unwrap_or(0.0);
    features[12] = f32::from(u8::from(context.is_local));
    features[13] = f32::from(u8::from(
        context
            .remote_ports
            .iter()
            .any(|observed| observed.port != 0 && observed.port < 1024),
    ));
    features[14] = f32::from(u8::from(matches!(
        context.catalog.as_ref().map(|catalog| &catalog.confidence),
        Some(CatalogConfidence::ProtectedExePath)
    )));
    features[15] = 1.0;
    features
}

/// Train the deterministic full-batch logistic regression specified for the
/// preference model. The objective is summed binary cross-entropy plus L2
/// regularization on the non-bias weights; every sample contributes a full
/// gradient term to each batch step. Samples are sorted by item key so
/// database iteration order cannot affect the bit-identical result.
pub fn train_preference_model(
    samples: &[PreferenceSample],
    trained_at: i64,
) -> Result<PreferenceModel, usize> {
    let mut samples = samples
        .iter()
        .filter(|sample| {
            sample.label <= 1 && sample.features.iter().all(|feature| feature.is_finite())
        })
        .cloned()
        .collect::<Vec<_>>();
    samples.sort_by(|a, b| a.item_key.cmp(&b.item_key));
    let decisions = samples.len();
    let fine = samples.iter().filter(|sample| sample.label == 0).count();
    let suspicious = decisions.saturating_sub(fine);
    if decisions < PREFERENCE_MIN_DECISIONS
        || fine < PREFERENCE_MIN_PER_LABEL
        || suspicious < PREFERENCE_MIN_PER_LABEL
    {
        return Err(decisions);
    }

    let mut weights = vec![0.0_f64; PREFERENCE_FEATURE_COUNT];
    let mut previous_loss: Option<f64> = None;
    for _ in 0..PREFERENCE_MAX_ITERATIONS {
        let mut gradients = [0.0_f64; PREFERENCE_FEATURE_COUNT];
        let mut loss = 0.0;
        for sample in &samples {
            let z = weights
                .iter()
                .zip(sample.features.iter())
                .map(|(weight, feature)| weight * f64::from(*feature))
                .sum::<f64>()
                .clamp(-60.0, 60.0);
            let probability = 1.0 / (1.0 + (-z).exp());
            let clamped = probability.clamp(1e-15, 1.0 - 1e-15);
            let label = f64::from(sample.label);
            loss += -(label * clamped.ln() + (1.0 - label) * (1.0 - clamped).ln());
            for (gradient, feature) in gradients.iter_mut().zip(sample.features.iter()) {
                *gradient += (probability - label) * f64::from(*feature);
            }
        }
        loss += 0.5
            * PREFERENCE_L2
            * weights[..PREFERENCE_FEATURE_COUNT - 1]
                .iter()
                .map(|weight| weight * weight)
                .sum::<f64>();
        for index in 0..PREFERENCE_FEATURE_COUNT {
            let regularization = if index + 1 == PREFERENCE_FEATURE_COUNT {
                0.0
            } else {
                PREFERENCE_L2 * weights[index]
            };
            weights[index] -= PREFERENCE_LEARNING_RATE * (gradients[index] + regularization);
        }
        if previous_loss.is_some_and(|previous| (previous - loss).abs() < PREFERENCE_LOSS_EPSILON) {
            break;
        }
        previous_loss = Some(loss);
    }

    Ok(PreferenceModel {
        version: 1,
        n: decisions,
        trained_at,
        w: weights,
    })
}

pub fn insufficient_suggestion(decisions: usize) -> String {
    format!("Suggestion available after 30 decisions (you have {decisions})")
}

pub fn suggestion_text(model: &PreferenceModel, features: &PreferenceFeatures) -> String {
    let probability = model.probability(features);
    let text = if probability >= 0.70 {
        "Similar to items you marked suspicious"
    } else if probability <= 0.30 {
        "Similar to items you marked fine"
    } else {
        "No clear suggestion"
    };
    format!("{text}. Based on {} of your decisions.", model.n)
}

/// Stable fingerprint of the training rows. It is not a security primitive;
/// it only lets the worker distinguish an intentional reset at the current
/// decision set from missing/corrupt model JSON that should be retrained.
pub fn preference_samples_fingerprint(samples: &[PreferenceSample]) -> String {
    let mut samples = samples.to_vec();
    samples.sort_by(|a, b| a.item_key.cmp(&b.item_key));
    let mut hash = 0xcbf29ce484222325_u64;
    for sample in samples {
        for byte in sample.item_key.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash ^= u64::from(sample.label);
        hash = hash.wrapping_mul(0x100000001b3);
        for feature in sample.features {
            hash ^= u64::from(feature.to_bits());
            hash = hash.wrapping_mul(0x100000001b3);
        }
    }
    format!("{hash:016x}")
}

#[cfg(test)]
mod tests {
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
        let surprise = 0.4 * (-p_host.ln())
            + 0.2 * (-p_port.ln())
            + 0.2 * (-p_asn.ln())
            + 0.2 * (-p_hour.ln());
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
        assert!(
            PreferenceModel::from_json(r#"{"version":1,"n":30,"trained_at":1,"w":[]}"#).is_none()
        );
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
        assert!(
            suggestion_text(&model, &features).contains("Similar to items you marked suspicious")
        );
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
}
