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
#[path = "../../../../tests/unit/snm-app/scorecard/factors.rs"]
mod tests;
