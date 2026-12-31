use crate::services::MALWARE_PORTS;

use super::baseline::Baseline;
use super::context::{CatalogConfidence, ItemContext};
use super::text;

pub(crate) const WEIGHTS: &[(&str, i32)] = &[
    ("S01", 40),
    ("S02", 25),
    ("S03", 10),
    ("S03_NAME_ONLY", 5),
    ("S04", 10),
    ("S05", 8),
    ("S06", 8),
    ("S07", 6),
    ("S08", 12),
    ("S09", 10),
    ("S10", 10),
    ("S11", 8),
    ("S12", 10),
    ("R01", -10),
    ("R02", -30),
    ("R03", 20),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FactorLink {
    pub label: &'static str,
    pub target: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FactorHit {
    pub id: &'static str,
    pub points: i32,
    pub text: String,
    pub link: Option<FactorLink>,
    pub inactive: bool,
}

pub struct FactorDef {
    pub id: &'static str,
    pub title: &'static str,
    pub eval: fn(&ItemContext<'_>) -> Option<FactorHit>,
}

pub static FACTORS: &[FactorDef] = &[
    FactorDef {
        id: "S01",
        title: "Listed by a blocklist",
        eval: listed_by_blocklist,
    },
    FactorDef {
        id: "S02",
        title: "Port linked to malware",
        eval: malware_port,
    },
    FactorDef {
        id: "S03",
        title: "Application not identified",
        eval: application_not_identified,
    },
    FactorDef {
        id: "S04",
        title: "New destination for this application",
        eval: new_destination,
    },
    FactorDef {
        id: "S05",
        title: "New network owner for this application",
        eval: new_network_owner,
    },
    FactorDef {
        id: "S06",
        title: "New country for this application",
        eval: new_country,
    },
    FactorDef {
        id: "S07",
        title: "Unusual port for this application",
        eval: unusual_port,
    },
    FactorDef {
        id: "S08",
        title: "Large upload",
        eval: large_upload,
    },
    FactorDef {
        id: "S09",
        title: "Regular beaconing",
        eval: regular_beaconing,
    },
    FactorDef {
        id: "S10",
        title: "Unencrypted admin or file protocol",
        eval: unencrypted_admin_protocol,
    },
    FactorDef {
        id: "S11",
        title: "Listening on all interfaces",
        eval: listening_on_all_interfaces,
    },
    FactorDef {
        id: "S12",
        title: "Runs from a temporary or download folder",
        eval: temporary_or_download_folder,
    },
    FactorDef {
        id: "R01",
        title: "Protected system path match",
        eval: protected_path_identity,
    },
    FactorDef {
        id: "R02",
        title: "You marked this looks fine",
        eval: marked_looks_fine,
    },
    FactorDef {
        id: "R03",
        title: "You marked this suspicious",
        eval: marked_suspicious,
    },
];

pub(crate) fn weight(id: &str) -> i32 {
    WEIGHTS
        .iter()
        .find_map(|(factor_id, points)| (*factor_id == id).then_some(*points))
        .unwrap_or(0)
}

fn hit(id: &'static str, points: i32, text: String) -> FactorHit {
    FactorHit {
        id,
        points,
        text,
        link: None,
        inactive: false,
    }
}

pub(crate) fn factor_title(id: &str) -> &str {
    FACTORS
        .iter()
        .find_map(|factor| (factor.id == id).then_some(factor.title))
        .unwrap_or(id)
}

fn inactive(id: &'static str, reason: &str) -> FactorHit {
    FactorHit {
        id,
        points: 0,
        text: format!("Not checked: {} — {reason}", factor_title(id)),
        link: None,
        inactive: true,
    }
}

fn baseline_state<'a>(context: &ItemContext<'a>) -> Result<&'a Baseline, String> {
    if !context.learning_enabled {
        return Err(text::LEARNING_OFF_REASON.to_string());
    }
    let Some(baseline) = context.baseline else {
        return Err(text::NO_BASELINE_REASON.to_string());
    };
    if baseline.is_learning() {
        return Err(baseline.learning_summary());
    }
    Ok(baseline)
}

fn baseline_points(id: &str, context: &ItemContext<'_>) -> i32 {
    let points = weight(id);
    if context.is_local { points / 2 } else { points }
}

fn ports_missing(context: &ItemContext<'_>) -> bool {
    context
        .remote_ports
        .iter()
        .all(|observed| observed.port == 0 || observed.proto.trim().is_empty())
}

fn listed_by_blocklist(context: &ItemContext<'_>) -> Option<FactorHit> {
    if !context.blacklist_checked {
        return Some(inactive("S01", text::NO_BLACKLIST_INDEX_REASON));
    }
    context.blacklist.as_ref().map(|blacklist| {
        hit(
            "S01",
            weight("S01"),
            format!(
                "This destination matches the {} blocklist entry `{}`.",
                text::clean_display(&blacklist.kind, 32),
                text::clean_display(&blacklist.value, 253)
            ),
        )
    })
}

pub(crate) fn malware_port_description(port: u16, proto: &str) -> Option<&'static str> {
    MALWARE_PORTS
        .iter()
        .find(|(listed_port, listed_proto, _, _, _)| {
            *listed_port == port && proto.eq_ignore_ascii_case(listed_proto)
        })
        .map(|(_, _, _, description, _)| *description)
}

fn malware_port(context: &ItemContext<'_>) -> Option<FactorHit> {
    if ports_missing(context) {
        return Some(inactive("S02", text::NO_PORT_REASON));
    }
    context
        .remote_ports
        .iter()
        .find_map(|observed| {
            malware_port_description(observed.port, &observed.proto)
                .map(|description| (observed, description))
        })
        .map(|(observed, description)| {
            hit(
                "S02",
                weight("S02"),
                format!(
                    "Port {}/{} is linked to malware activity: {}.",
                    observed.port,
                    observed.proto.to_uppercase(),
                    text::clean_display(description, 160)
                ),
            )
        })
}

fn application_not_identified(context: &ItemContext<'_>) -> Option<FactorHit> {
    if context.app_key.is_empty() {
        return Some(inactive("S03", text::NO_APP_IDENTITY_REASON));
    }
    if !context.catalog_available {
        return Some(inactive("S03", text::CATALOG_UNAVAILABLE_REASON));
    }
    match context.catalog.as_ref().map(|catalog| &catalog.confidence) {
        None => Some(hit(
            "S03",
            weight("S03"),
            format!(
                "The local catalog does not identify application `{}`.",
                text::clean_display(&context.app_name, 120)
            ),
        )),
        Some(CatalogConfidence::NameOnly) => Some(hit(
            "S03",
            weight("S03_NAME_ONLY"),
            format!(
                "Application `{}` is identified only by a probable name match.",
                text::clean_display(&context.app_name, 120)
            ),
        )),
        Some(CatalogConfidence::ProtectedExePath) => None,
    }
}

fn new_destination(context: &ItemContext<'_>) -> Option<FactorHit> {
    let baseline = match baseline_state(context) {
        Ok(baseline) => baseline,
        Err(reason) => return Some(inactive("S04", &reason)),
    };
    (baseline
        .host_counts
        .get(&context.host_key)
        .copied()
        .unwrap_or_default()
        == 0)
        .then(|| {
            hit(
                "S04",
                baseline_points("S04", context),
                format!(
                    "This application has not contacted `{}` in the {} days I have been learning.",
                    text::clean_display(&context.host_key, 253),
                    baseline.days_observed
                ),
            )
        })
}

fn new_network_owner(context: &ItemContext<'_>) -> Option<FactorHit> {
    let baseline = match baseline_state(context) {
        Ok(baseline) => baseline,
        Err(reason) => return Some(inactive("S05", &reason)),
    };
    let asn = context
        .geo
        .as_ref()
        .map(|geo| geo.asn_org.trim())
        .filter(|asn| !asn.is_empty());
    if !context.geo_asn_available || asn.is_none() {
        return Some(inactive("S05", text::NO_ASN_REASON));
    }
    let asn = asn.unwrap_or_default();
    (baseline.asn_counts.get(asn).copied().unwrap_or_default() == 0).then(|| {
        hit(
            "S05",
            baseline_points("S05", context),
            format!(
                "This application has not contacted network owner `{}` in the learned baseline.",
                text::clean_display(asn, 160)
            ),
        )
    })
}

fn new_country(context: &ItemContext<'_>) -> Option<FactorHit> {
    let baseline = match baseline_state(context) {
        Ok(baseline) => baseline,
        Err(reason) => return Some(inactive("S06", &reason)),
    };
    let country = context.geo.as_ref().and_then(|geo| {
        if !geo.country_code.trim().is_empty() {
            Some(geo.country_code.trim())
        } else if !geo.country_name.trim().is_empty() {
            Some(geo.country_name.trim())
        } else {
            None
        }
    });
    if !context.geo_country_available || country.is_none() {
        return Some(inactive("S06", text::NO_COUNTRY_REASON));
    }
    let country = country.unwrap_or_default();
    (baseline
        .country_counts
        .get(country)
        .copied()
        .unwrap_or_default()
        == 0)
        .then(|| {
            hit(
                "S06",
                baseline_points("S06", context),
                format!(
                    "This application has not contacted country `{}` in the learned baseline.",
                    text::clean_display(country, 80)
                ),
            )
        })
}

fn unusual_port(context: &ItemContext<'_>) -> Option<FactorHit> {
    if ports_missing(context) {
        return Some(inactive("S07", text::NO_PORT_REASON));
    }
    let baseline = match baseline_state(context) {
        Ok(baseline) => baseline,
        Err(reason) => return Some(inactive("S07", &reason)),
    };
    context
        .remote_ports
        .iter()
        .filter(|observed| !matches!(observed.port, 53 | 80 | 123 | 443))
        .find(|observed| {
            baseline
                .port_counts
                .get(&observed.port)
                .copied()
                .unwrap_or_default()
                == 0
        })
        .map(|observed| {
            hit(
                "S07",
                baseline_points("S07", context),
                format!(
                    "Port {}/{} has not appeared for this application in the learned baseline.",
                    observed.port,
                    observed.proto.to_uppercase()
                ),
            )
        })
}

fn large_upload(context: &ItemContext<'_>) -> Option<FactorHit> {
    let baseline = match baseline_state(context) {
        Ok(baseline) => baseline,
        Err(reason) => return Some(inactive("S08", &reason)),
    };
    let Some((_, tx_24h)) = context.bytes_24h else {
        return Some(inactive("S08", text::NO_CAPTURE_BYTES_REASON));
    };
    let Some(median_x2) = baseline.median_daily_tx_x2() else {
        return Some(inactive("S08", text::NO_BASELINE_BYTES_REASON));
    };
    let threshold_x2 = (20_u128 * 1024 * 1024).max(median_x2 * 5);
    let threshold = threshold_x2 as f64 / 2.0;
    (u128::from(tx_24h) * 2 > threshold_x2).then(|| {
        hit(
            "S08",
            weight("S08"),
            format!(
                "This application uploaded {} in 24 hours, above its learned baseline ceiling of {}.",
                text::format_bytes(tx_24h),
                text::format_bytes_f64(threshold)
            ),
        )
    })
}

fn regular_beaconing(context: &ItemContext<'_>) -> Option<FactorHit> {
    if !context.learning_enabled {
        return Some(inactive("S09", text::LEARNING_OFF_REASON));
    }
    let starts = context.recent_starts.unwrap_or(&[]);
    if starts.len() < 6 {
        return None;
    }
    let gaps = starts
        .windows(2)
        .map(|window| window[1].saturating_sub(window[0]).max(0) as f64)
        .collect::<Vec<_>>();
    if gaps.iter().any(|gap| *gap <= 0.0) {
        return None;
    }
    let mut sorted_gaps = gaps.clone();
    sorted_gaps.sort_by(|a, b| a.total_cmp(b));
    let middle = sorted_gaps.len() / 2;
    let median = if sorted_gaps.len() % 2 == 1 {
        sorted_gaps[middle]
    } else {
        (sorted_gaps[middle - 1] + sorted_gaps[middle]) / 2.0
    };
    if !(10.0..=3600.0).contains(&median) {
        return None;
    }
    let mean = gaps.iter().sum::<f64>() / gaps.len() as f64;
    if mean <= 0.0 {
        return None;
    }
    let variance = gaps
        .iter()
        .map(|gap| {
            let delta = gap - mean;
            delta * delta
        })
        .sum::<f64>()
        / gaps.len() as f64;
    let coefficient = variance.sqrt() / mean;
    if coefficient >= 0.1 {
        return None;
    }
    Some(hit(
        "S09",
        weight("S09"),
        format!(
            "Connections to `{}` start at a regular interval: median gap {:.0} s, coefficient of variation {:.2}, across {} recorded starts.",
            context.remote_host,
            median,
            coefficient,
            starts.len()
        ),
    ))
}

fn unencrypted_admin_protocol(context: &ItemContext<'_>) -> Option<FactorHit> {
    if ports_missing(context) {
        return Some(inactive("S10", text::NO_PORT_REASON));
    }
    if context.is_local {
        return None;
    }
    const PROTOCOLS: &[(u16, &str)] = &[
        (21, "FTP"),
        (23, "Telnet"),
        (69, "TFTP"),
        (513, "rlogin"),
        (514, "rsh"),
    ];
    context
        .remote_ports
        .iter()
        .find_map(|observed| {
            PROTOCOLS
                .iter()
                .find(|(port, _)| *port == observed.port)
                .map(|(_, name)| (observed, name))
        })
        .map(|(observed, name)| {
            hit(
                "S10",
                weight("S10"),
                format!(
                    "The connection uses unencrypted {} on port {}/{} to a non-local address.",
                    name,
                    observed.port,
                    observed.proto.to_uppercase()
                ),
            )
        })
}

fn listening_on_all_interfaces(context: &ItemContext<'_>) -> Option<FactorHit> {
    if !context.catalog_available {
        return Some(inactive("S11", text::CATALOG_UNAVAILABLE_REASON));
    }
    if context.listen_all_endpoints.is_empty()
        || matches!(
            context.catalog.as_ref().map(|catalog| &catalog.confidence),
            Some(CatalogConfidence::ProtectedExePath)
        )
    {
        return None;
    }
    let endpoint = context
        .listen_all_endpoints
        .first()
        .cloned()
        .unwrap_or_default();
    Some(hit(
        "S11",
        weight("S11"),
        format!(
            "This application listens on all interfaces at `{}` and does not match a protected system executable path.",
            text::clean_display(&endpoint, 120)
        ),
    ))
}

fn temporary_or_download_folder(context: &ItemContext<'_>) -> Option<FactorHit> {
    if context.exe.trim().is_empty() {
        return Some(inactive("S12", text::NO_EXE_REASON));
    }
    is_temporary_or_download_path(&context.exe).then(|| {
        hit(
            "S12",
            weight("S12"),
            format!(
                "The application runs from a temporary or download folder: `{}`.",
                text::clean_display(&context.exe, 240)
            ),
        )
    })
}

fn protected_path_identity(context: &ItemContext<'_>) -> Option<FactorHit> {
    if context.exe.trim().is_empty() {
        return Some(inactive("R01", text::NO_EXE_REASON));
    }
    if !context.catalog_available {
        return Some(inactive("R01", text::CATALOG_UNAVAILABLE_REASON));
    }
    matches!(
        context.catalog.as_ref().map(|catalog| &catalog.confidence),
        Some(CatalogConfidence::ProtectedExePath)
    )
    .then(|| {
        hit(
            "R01",
            weight("R01"),
            "The executable path matches a protected system path in the local catalog; no signature check is performed.".to_string(),
        )
    })
}

fn marked_looks_fine(context: &ItemContext<'_>) -> Option<FactorHit> {
    if !context.feedback_checked {
        return Some(inactive("R02", text::NO_FEEDBACK_INDEX_REASON));
    }
    (context.feedback == Some(0)).then(|| {
        hit(
            "R02",
            weight("R02"),
            "You marked this item as looking fine.".to_string(),
        )
    })
}

fn marked_suspicious(context: &ItemContext<'_>) -> Option<FactorHit> {
    if !context.feedback_checked {
        return Some(inactive("R03", text::NO_FEEDBACK_INDEX_REASON));
    }
    (context.feedback == Some(1)).then(|| {
        hit(
            "R03",
            weight("R03"),
            "You marked this item as suspicious.".to_string(),
        )
    })
}

fn is_temporary_or_download_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/").to_lowercase();
    if normalized == "/tmp"
        || normalized.starts_with("/tmp/")
        || normalized == "/var/tmp"
        || normalized.starts_with("/var/tmp/")
        || normalized == "%temp%"
        || normalized.starts_with("%temp%/")
        || normalized.starts_with("%localappdata%/temp/")
        || normalized == "~/downloads"
        || normalized.starts_with("~/downloads/")
        || normalized == "~/library/caches"
        || normalized.starts_with("~/library/caches/")
    {
        return true;
    }
    let components = normalized
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    components
        .windows(3)
        .any(|window| window[0] == "appdata" && window[1] == "local" && window[2] == "temp")
        || components
            .windows(3)
            .any(|window| window[0] == "users" && window[2] == "downloads")
        || components
            .windows(3)
            .any(|window| window[0] == "home" && window[2] == "downloads")
        || components
            .windows(4)
            .any(|window| window[0] == "users" && window[2] == "library" && window[3] == "caches")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geo::GeoInfo;
    use crate::scorecard::Baseline;
    use crate::scorecard::context::{BlacklistHit, CatalogInfo, ObservedPort};
    use std::collections::HashMap;
    use std::sync::OnceLock;

    fn ready_baseline() -> Baseline {
        Baseline {
            days_observed: 7,
            total_conns: 50,
            host_counts: HashMap::from([("example.com".to_string(), 4)]),
            port_counts: HashMap::from([(443, 20)]),
            asn_counts: HashMap::from([("AS64500 Example Net".to_string(), 30)]),
            country_counts: HashMap::from([("DE".to_string(), 30)]),
            hour_counts: [0.0; 24],
            tx_daily: vec![1024 * 1024],
        }
    }

    fn context_with_baseline<'a>(baseline: Option<&'a Baseline>) -> ItemContext<'a> {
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
            baseline,
            recent_starts: None,
            learning_enabled: true,
            bytes_24h: Some((0, 0)),
            feedback: None,
            feedback_checked: true,
        }
    }

    fn context() -> ItemContext<'static> {
        static BASELINE: OnceLock<Baseline> = OnceLock::new();
        context_with_baseline(Some(BASELINE.get_or_init(ready_baseline)))
    }

    fn protected_path_catalog() -> CatalogInfo {
        CatalogInfo {
            confidence: CatalogConfidence::ProtectedExePath,
            entry_name: "firefox".into(),
            display_name: "Firefox".to_string(),
            source_label: "test catalog".to_string(),
            category: String::new(),
        }
    }

    fn name_only_catalog() -> CatalogInfo {
        CatalogInfo {
            confidence: CatalogConfidence::NameOnly,
            entry_name: "firefox".into(),
            display_name: "Firefox".to_string(),
            source_label: "test catalog".to_string(),
            category: String::new(),
        }
    }

    fn eval_one(id: &str, context: &ItemContext<'_>) -> Option<FactorHit> {
        FACTORS
            .iter()
            .find(|factor| factor.id == id)
            .and_then(|factor| (factor.eval)(context))
    }

    fn fire(id: &str, context: &ItemContext<'_>) -> FactorHit {
        let hit = eval_one(id, context).unwrap_or_else(|| panic!("{id} did not fire"));
        assert!(!hit.inactive);
        hit
    }

    #[test]
    fn s01_fires_does_not_fire_and_is_inactive() {
        let mut context = context();
        assert!(eval_one("S01", &context).is_none());
        context.blacklist = Some(BlacklistHit {
            id: 1,
            kind: "domain".to_string(),
            value: "example.com".to_string(),
            source: "test".to_string(),
        });
        let hit = fire("S01", &context);
        assert_eq!(hit.points, 40);
        assert!(hit.text.contains("example.com"));
        context.blacklist_checked = false;
        assert!(eval_one("S01", &context).is_some_and(|hit| hit.inactive));
    }

    #[test]
    fn s02_fires_does_not_fire_and_is_inactive() {
        let mut context = context();
        assert!(eval_one("S02", &context).is_none());
        context.remote_ports = vec![ObservedPort {
            port: 4444,
            proto: "tcp".to_string(),
        }];
        assert_eq!(fire("S02", &context).points, 25);
        context.remote_ports.clear();
        assert!(eval_one("S02", &context).is_some_and(|hit| hit.inactive));
    }

    #[test]
    fn s03_fires_for_missing_and_probable_identity_not_exact_and_inactive() {
        let mut context = context();
        assert_eq!(fire("S03", &context).points, 10);
        context.catalog = Some(name_only_catalog());
        assert_eq!(fire("S03", &context).points, 5);
        context.catalog = Some(protected_path_catalog());
        assert!(eval_one("S03", &context).is_none());
        context.catalog_available = false;
        assert!(eval_one("S03", &context).is_some_and(|hit| hit.inactive));
    }

    #[test]
    fn local_application_metadata_has_no_scorecard_decision_input() {
        // CB03/CAT-43 regression: platform fallback metadata is display-only.
        // ItemContext intentionally has no metadata field, so even metadata
        // resembling catalog/publisher text cannot alter S03 or any other hit.
        let metadata = crate::app_metadata::AppMetadata {
            display_name: "Firefox".into(),
            publisher: "test catalog".into(),
            version: "1.0".into(),
            description: "authoritative-looking metadata".into(),
            copyright: String::new(),
            category_hint: "web-browser".into(),
            origin: crate::app_metadata::AppMetadataOrigin::LinuxDesktop,
        };
        assert_eq!(metadata.display_name, "Firefox");
        let context = context();
        let hits = FACTORS
            .iter()
            .filter_map(|factor| (factor.eval)(&context))
            .map(|hit| (hit.id, hit.points, hit.inactive))
            .collect::<Vec<_>>();
        assert!(
            hits.iter()
                .any(|(id, points, inactive)| { *id == "S03" && *points == 10 && !*inactive })
        );
        let catalog_hit = application_not_identified(&context).expect("S03 hit");
        assert_eq!(catalog_hit.points, 10);
        assert!(
            catalog_hit
                .text
                .contains("The local catalog does not identify application")
        );
        assert!(context.catalog.is_none());
    }

    #[test]
    fn catalog_additive_facts_have_no_scorecard_decision_input() {
        // DT08/DT10/DT11/CAT09 regression boundary: schema-3/4/5/6 explanatory facts
        // intentionally have no representation anywhere in the pure scorecard
        // context or factor evaluator. Keep the spellings split here so this regression
        // test can scan its own source without matching the test itself.
        for source in [include_str!("context.rs"), include_str!("factors.rs")] {
            for forbidden in [
                concat!("if", "_blocked"),
                concat!("background", "_class"),
                concat!("dual", "_use"),
                concat!("expected", "_domains"),
                concat!("location", "_hints"),
                concat!("domain", "_purpose_tags"),
                concat!("domain", "_suffix"),
                concat!("port", "_metadata"),
                concat!("publisher", "_profile"),
                concat!("usually", "_internal"),
                concat!("clear", "text"),
                concat!("unexpected", "_location"),
            ] {
                assert!(
                    !source.contains(forbidden),
                    "scorecard decision input unexpectedly references {forbidden}"
                );
            }
        }
    }

    #[test]
    fn s04_fires_does_not_fire_and_is_inactive() {
        let baseline = ready_baseline();
        let mut context = context_with_baseline(Some(&baseline));
        assert!(eval_one("S04", &context).is_none());
        context.host_key = "new.example".to_string();
        assert_eq!(fire("S04", &context).points, 10);
        context.learning_enabled = false;
        assert!(eval_one("S04", &context).is_some_and(|hit| hit.inactive));

        let mut learning = ready_baseline();
        learning.total_conns = 49;
        let context = context_with_baseline(Some(&learning));
        let hit = eval_one("S04", &context).expect("learning baseline is inactive");
        assert!(hit.inactive);
        assert!(
            hit.text
                .contains("Learning: 7 of 7 days and 49 of 50 connections")
        );
    }

    #[test]
    fn s05_fires_does_not_fire_and_is_inactive() {
        let baseline = ready_baseline();
        let mut context = context_with_baseline(Some(&baseline));
        assert!(eval_one("S05", &context).is_none());
        context.geo.as_mut().unwrap().asn_org = "AS64501 New Net".to_string();
        assert_eq!(fire("S05", &context).points, 8);
        context.geo_asn_available = false;
        assert!(eval_one("S05", &context).is_some_and(|hit| hit.inactive));
    }

    #[test]
    fn s06_fires_does_not_fire_and_is_inactive() {
        let baseline = ready_baseline();
        let mut context = context_with_baseline(Some(&baseline));
        assert!(eval_one("S06", &context).is_none());
        context.geo.as_mut().unwrap().country_code = "FR".to_string();
        assert_eq!(fire("S06", &context).points, 8);
        context.geo_country_available = false;
        assert!(eval_one("S06", &context).is_some_and(|hit| hit.inactive));
    }

    #[test]
    fn s07_fires_does_not_fire_and_is_inactive() {
        let baseline = ready_baseline();
        let mut context = context_with_baseline(Some(&baseline));
        assert!(eval_one("S07", &context).is_none());
        context.remote_ports = vec![ObservedPort {
            port: 8080,
            proto: "tcp".to_string(),
        }];
        assert_eq!(fire("S07", &context).points, 6);
        context.remote_ports.clear();
        assert!(eval_one("S07", &context).is_some_and(|hit| hit.inactive));
    }

    #[test]
    fn s08_fires_does_not_fire_and_is_inactive() {
        let baseline = ready_baseline();
        let mut context = context_with_baseline(Some(&baseline));
        assert!(eval_one("S08", &context).is_none());
        context.bytes_24h = Some((0, 10 * 1024 * 1024));
        assert!(eval_one("S08", &context).is_none());
        context.bytes_24h = Some((0, 10 * 1024 * 1024 + 1));
        assert_eq!(fire("S08", &context).points, 12);
        context.bytes_24h = None;
        assert!(eval_one("S08", &context).is_some_and(|hit| hit.inactive));
    }

    #[test]
    fn s09_fires_for_regular_starts_and_not_for_irregular_or_insufficient_starts() {
        let regular = [0, 100, 200, 300, 400, 500];
        let mut context = context();
        context.recent_starts = Some(&regular);
        let hit = fire("S09", &context);
        assert_eq!(hit.points, 10);
        assert!(hit.text.contains("median gap 100 s"));
        assert!(hit.text.contains("coefficient of variation 0.00"));
        assert!(hit.text.contains("6 recorded starts"));

        let insufficient = [0, 100, 200, 300, 400];
        context.recent_starts = Some(&insufficient);
        assert!(eval_one("S09", &context).is_none());

        let irregular = [0, 10, 30, 430, 440, 640];
        context.recent_starts = Some(&irregular);
        assert!(eval_one("S09", &context).is_none());

        let too_fast = [0, 5, 10, 15, 20, 25];
        context.recent_starts = Some(&too_fast);
        assert!(eval_one("S09", &context).is_none());
    }

    #[test]
    fn s09_is_inactive_when_learning_data_is_unavailable() {
        let regular = [0, 100, 200, 300, 400, 500];
        let mut context = context();
        context.recent_starts = Some(&regular);
        context.learning_enabled = false;
        let hit = eval_one("S09", &context).expect("learning off is inactive");
        assert!(hit.inactive);
        assert!(hit.text.contains("Learning is off"));

        context.learning_enabled = true;
        context.baseline = None;
        assert_eq!(fire("S09", &context).points, 10);
        context.recent_starts = None;
        assert!(eval_one("S09", &context).is_none());
    }

    #[test]
    fn s10_fires_does_not_fire_for_tls_or_local_and_is_inactive() {
        let mut context = context();
        assert!(eval_one("S10", &context).is_none());
        context.remote_ports = vec![ObservedPort {
            port: 23,
            proto: "tcp".to_string(),
        }];
        assert_eq!(fire("S10", &context).points, 10);
        context.is_local = true;
        assert!(eval_one("S10", &context).is_none());
        context.is_local = false;
        context.remote_ports.clear();
        assert!(eval_one("S10", &context).is_some_and(|hit| hit.inactive));
    }

    #[test]
    fn s11_fires_does_not_fire_and_is_inactive() {
        let mut context = context();
        assert!(eval_one("S11", &context).is_none());
        context.listen_all_endpoints = vec!["0.0.0.0:8080/tcp".to_string()];
        assert_eq!(fire("S11", &context).points, 8);
        context.catalog = Some(protected_path_catalog());
        assert!(eval_one("S11", &context).is_none());
        context.catalog_available = false;
        assert!(eval_one("S11", &context).is_some_and(|hit| hit.inactive));
    }

    #[test]
    fn s12_fires_does_not_fire_and_is_inactive() {
        let mut context = context();
        assert!(eval_one("S12", &context).is_none());
        context.exe = "/tmp/downloaded-tool".to_string();
        assert_eq!(fire("S12", &context).points, 10);
        context.exe.clear();
        assert!(eval_one("S12", &context).is_some_and(|hit| hit.inactive));
    }

    #[test]
    fn r01_fires_does_not_fire_and_is_inactive() {
        let mut context = context();
        assert!(eval_one("R01", &context).is_none());
        context.catalog = Some(protected_path_catalog());
        let hit = fire("R01", &context);
        assert_eq!(hit.points, -10);
        context.exe.clear();
        assert!(eval_one("R01", &context).is_some_and(|hit| hit.inactive));
    }

    #[test]
    fn r02_fires_does_not_fire_and_is_inactive() {
        let mut context = context();
        assert!(eval_one("R02", &context).is_none());
        context.feedback = Some(1);
        assert!(eval_one("R02", &context).is_none());
        context.feedback = Some(0);
        assert_eq!(fire("R02", &context).points, -30);
        context.feedback_checked = false;
        assert!(eval_one("R02", &context).is_some_and(|hit| hit.inactive));
    }

    #[test]
    fn r03_fires_does_not_fire_and_is_inactive() {
        let mut context = context();
        assert!(eval_one("R03", &context).is_none());
        context.feedback = Some(0);
        assert!(eval_one("R03", &context).is_none());
        context.feedback = Some(1);
        assert_eq!(fire("R03", &context).points, 20);
        context.feedback_checked = false;
        assert!(eval_one("R03", &context).is_some_and(|hit| hit.inactive));
    }

    #[test]
    fn local_items_halve_s04_to_s07_points() {
        let mut baseline = ready_baseline();
        baseline.host_counts.clear();
        baseline.asn_counts.clear();
        baseline.country_counts.clear();
        baseline.port_counts.clear();
        let mut context = context_with_baseline(Some(&baseline));
        context.is_local = true;
        context.geo.as_mut().unwrap().asn_org = "AS64501 New Net".to_string();
        context.geo.as_mut().unwrap().country_code = "FR".to_string();
        context.host_key = "new.example".to_string();
        context.remote_ports = vec![ObservedPort {
            port: 8080,
            proto: "tcp".to_string(),
        }];
        assert_eq!(fire("S04", &context).points, 5);
        assert_eq!(fire("S05", &context).points, 4);
        assert_eq!(fire("S06", &context).points, 4);
        assert_eq!(fire("S07", &context).points, 3);
    }

    #[test]
    fn factor_registry_ids_are_unique_and_have_weights() {
        let mut ids = FACTORS.iter().map(|factor| factor.id).collect::<Vec<_>>();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), FACTORS.len());
        for factor in FACTORS {
            assert_ne!(weight(factor.id), 0, "{} missing a weight", factor.id);
        }
    }

    #[test]
    fn temporary_and_download_path_matching_is_cross_platform() {
        for path in [
            "/tmp/tool",
            "/var/tmp/tool",
            "/home/alice/Downloads/tool",
            "/Users/alice/Downloads/tool",
            "/Users/alice/Library/Caches/tool",
            "C:\\Users\\alice\\AppData\\Local\\Temp\\tool.exe",
            "C:\\Users\\alice\\Downloads\\tool.exe",
            "~/Library/Caches/tool",
        ] {
            assert!(is_temporary_or_download_path(path), "{path}");
        }
        for path in [
            "/usr/bin/tool",
            "/opt/tmpish/tool",
            "/home/alice/Documents/DownloadsBackup/tool",
        ] {
            assert!(!is_temporary_or_download_path(path), "{path}");
        }
    }
}
