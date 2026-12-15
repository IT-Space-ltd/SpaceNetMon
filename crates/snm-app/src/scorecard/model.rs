use super::context::ItemContext;

pub const UNUSUALNESS_FACTOR_ID: &str = "U01";
const ALPHA: f64 = 0.5;
const HOST_WEIGHT: f64 = 0.4;
const PORT_WEIGHT: f64 = 0.2;
const ASN_WEIGHT: f64 = 0.2;
const HOUR_WEIGHT: f64 = 0.2;
const SURPRISE_SCALE: f64 = 8.0;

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
}

impl Unusualness {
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
    let surprise = host_weight * host_surprise
        + port_weight * port_surprise
        + hour_weight * hour_surprise
        + if asn_count.is_some() {
            ASN_WEIGHT * asn_surprise
        } else {
            0.0
        };
    let scaled = 100.0 * (1.0 - (-surprise / SURPRISE_SCALE).exp());
    let value = scaled.round().clamp(0.0, 100.0) as u8;
    let bonus = (0.15 * f64::from(value)).round() as i32;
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
    })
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
        assert_eq!(result.asn_count, None);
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
}
