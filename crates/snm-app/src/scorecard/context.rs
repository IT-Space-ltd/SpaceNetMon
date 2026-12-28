use crate::catalog::Catalog;
use crate::geo::{GeoInfo, GeoResolver};
use crate::models::Connection;
use crate::security::BlacklistMatcher;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::baseline::Baseline;
use super::store::{app_key, destination_key, local_hour, sanitize_network_name};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogConfidence {
    ProtectedExePath,
    NameOnly,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogInfo {
    pub confidence: CatalogConfidence,
    /// Canonical offline-catalog entry key. This is identity metadata from the
    /// existing match, not an additive explanatory fact.
    pub entry_name: String,
    pub display_name: String,
    pub source_label: String,
    /// Offline catalog category. This is presentation/suggestion-ordering
    /// metadata only and is not a score or enforcement input. Schema-3
    /// additive profile, domain-purpose, and install-location facts are
    /// intentionally not represented in this decision context.
    pub category: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlacklistHit {
    pub id: i64,
    pub kind: String,
    pub value: String,
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObservedPort {
    pub port: u16,
    pub proto: String,
}

#[derive(Clone, Debug)]
pub struct ItemContext<'a> {
    pub item_key: String,
    pub app_key: String,
    pub host_key: String,
    pub app_name: String,
    pub exe: String,
    pub proto: String,
    pub remote_host: String,
    pub remote_ip: String,
    pub remote_ports: Vec<ObservedPort>,
    pub listen_all_endpoints: Vec<String>,
    pub is_local: bool,
    pub service: String,
    pub service_category: String,
    pub states: Vec<String>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub start_hour: Option<u8>,
    pub catalog: Option<CatalogInfo>,
    pub catalog_available: bool,
    pub blacklist: Option<BlacklistHit>,
    pub blacklist_checked: bool,
    pub geo: Option<GeoInfo>,
    pub geo_country_available: bool,
    pub geo_asn_available: bool,
    pub baseline: Option<&'a Baseline>,
    pub recent_starts: Option<&'a [i64]>,
    pub learning_enabled: bool,
    pub bytes_24h: Option<(u64, u64)>,
    pub feedback: Option<i32>,
    pub feedback_checked: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct ConnectionObservation<'a> {
    pub conn: &'a Connection,
    pub first_seen: i64,
    pub last_seen: i64,
    pub bytes: Option<(u64, u64)>,
}

pub struct Prefetch<'a> {
    pub catalog: Option<&'a Catalog>,
    pub blacklist: Option<&'a BlacklistMatcher>,
    pub geo: Option<&'a GeoResolver>,
    pub baselines: &'a HashMap<String, Baseline>,
    pub start_series: &'a HashMap<String, Vec<i64>>,
    pub feedback: &'a HashMap<String, i32>,
    pub learning_enabled: bool,
}

pub fn build_item_contexts<'baseline>(
    observations: &[ConnectionObservation<'_>],
    prefetch: &Prefetch<'baseline>,
) -> Vec<ItemContext<'baseline>> {
    let observations = merge_duplicate_observations(observations);
    let mut listeners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut groups: BTreeMap<(String, String), Vec<ConnectionObservation<'_>>> = BTreeMap::new();

    for observation in &observations {
        let conn = observation.conn;
        let app_key = app_key(conn);
        if app_key.is_empty() {
            continue;
        }
        if conn.state.eq_ignore_ascii_case("LISTEN") {
            if conn.local_ip == "0.0.0.0" || conn.local_ip == "::" {
                listeners.entry(app_key).or_default().insert(format!(
                    "{}:{}/{}",
                    conn.local_ip,
                    conn.local_port,
                    conn.proto.to_lowercase()
                ));
            }
            continue;
        }
        if conn.remote_port == 0 {
            continue;
        }
        let Some(host_key) = destination_key(conn) else {
            continue;
        };
        groups
            .entry((app_key, host_key))
            .or_default()
            .push(*observation);
    }

    let mut catalog_cache = HashMap::new();
    let mut geo_cache = HashMap::new();
    let mut catalog_lookup_us = 0_u64;
    let mut geo_lookup_us = 0_u64;
    let mut output = Vec::with_capacity(groups.len());
    for ((app_key, host_key), mut rows) in groups {
        rows.sort_by(|a, b| {
            b.last_seen
                .cmp(&a.last_seen)
                .then_with(|| a.conn.key.cmp(&b.conn.key))
        });
        let newest = rows[0].conn;
        let item_key = format!("{app_key}|{host_key}");
        let first_seen = rows.iter().map(|row| row.first_seen).min().unwrap_or(0);
        let last_seen = rows.iter().map(|row| row.last_seen).max().unwrap_or(0);
        let exe = rows
            .iter()
            .map(|row| row.conn.exe.trim())
            .find(|exe| !exe.is_empty())
            .unwrap_or_default()
            .to_string();
        let app_name = sanitize_network_name(if newest.app.trim().is_empty() {
            &app_key
        } else {
            newest.app.trim()
        });
        let mut protocols = rows
            .iter()
            .map(|row| row.conn.proto.to_lowercase())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let proto = if protocols.len() == 1 {
            protocols.pop().unwrap_or_default()
        } else {
            "mixed".to_string()
        };
        let remote_ports = rows
            .iter()
            .map(|row| ObservedPort {
                port: row.conn.remote_port,
                proto: row.conn.proto.to_lowercase(),
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let states = rows
            .iter()
            .map(|row| row.conn.state.clone())
            .filter(|state| !state.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let remote_host = rows
            .iter()
            .map(|row| sanitize_network_name(&row.conn.remote_host))
            .find(|host| !host.is_empty() && host != "-")
            .unwrap_or_else(|| host_key.clone());
        let remote_ip = rows
            .iter()
            .map(|row| row.conn.remote_ip.clone())
            .find(|ip| !ip.is_empty())
            .unwrap_or_default();
        let service = rows
            .iter()
            .map(|row| row.conn.service.clone())
            .find(|service| !service.is_empty())
            .unwrap_or_default();
        let service_category = rows
            .iter()
            .map(|row| row.conn.service_category.clone())
            .find(|category| !category.is_empty())
            .unwrap_or_default();
        let mut bytes_24h = Some((0_u64, 0_u64));
        for row in &rows {
            let Some((rx, tx)) = row.bytes else {
                bytes_24h = None;
                break;
            };
            if let Some((total_rx, total_tx)) = bytes_24h {
                bytes_24h = Some((total_rx.saturating_add(rx), total_tx.saturating_add(tx)));
            }
        }
        let catalog_key = (app_name.to_lowercase(), exe.clone());
        let (catalog_available, catalog) = catalog_cache
            .entry(catalog_key)
            .or_insert_with(|| {
                let started = crate::benchmark::timer();
                let identity = catalog_identity(prefetch.catalog, &newest.app, &exe);
                catalog_lookup_us =
                    catalog_lookup_us.saturating_add(crate::benchmark::micros_since(started));
                identity
            })
            .clone();
        let blacklist = prefetch.blacklist.and_then(|matcher| {
            rows.iter()
                .filter_map(|row| matcher.match_entry(row.conn))
                .map(|hit| BlacklistHit {
                    id: hit.id,
                    kind: hit.kind.to_string(),
                    value: hit.value,
                    source: hit.source,
                })
                .min_by(|a, b| {
                    a.id.cmp(&b.id)
                        .then_with(|| a.kind.cmp(&b.kind))
                        .then_with(|| a.value.cmp(&b.value))
                })
        });
        let (geo_country_available, geo_asn_available, geo) = geo_cache
            .entry(remote_ip.clone())
            .or_insert_with(|| {
                let started = crate::benchmark::timer();
                let lookup = geo_lookup(prefetch.geo, &remote_ip);
                geo_lookup_us =
                    geo_lookup_us.saturating_add(crate::benchmark::micros_since(started));
                lookup
            })
            .clone();
        let baseline = prefetch.baselines.get(&app_key);
        let recent_starts = prefetch.start_series.get(&item_key).map(Vec::as_slice);
        let listen_all_endpoints = listeners
            .get(&app_key)
            .map(|values| values.iter().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        output.push(ItemContext {
            feedback: prefetch.feedback.get(&item_key).copied(),
            item_key,
            app_key,
            host_key,
            app_name,
            exe,
            proto,
            remote_host,
            remote_ip,
            remote_ports,
            listen_all_endpoints,
            is_local: rows.iter().all(|row| row.conn.is_local),
            service,
            service_category,
            states,
            first_seen,
            last_seen,
            start_hour: Some(local_hour(first_seen)),
            catalog,
            catalog_available,
            blacklist,
            blacklist_checked: prefetch.blacklist.is_some(),
            geo,
            geo_country_available,
            geo_asn_available,
            baseline,
            recent_starts,
            learning_enabled: prefetch.learning_enabled,
            bytes_24h,
            feedback_checked: true,
        });
    }
    if crate::benchmark::enabled() {
        eprintln!(
            "benchmark metric=scorecard_worker_context_lookups items={} catalog_lookup_us={} geo_lookup_us={}",
            output.len(),
            catalog_lookup_us,
            geo_lookup_us
        );
    }
    output
}

fn merge_duplicate_observations<'conn>(
    observations: &[ConnectionObservation<'conn>],
) -> Vec<ConnectionObservation<'conn>> {
    let mut by_key: BTreeMap<&str, ConnectionObservation<'conn>> = BTreeMap::new();
    for observation in observations {
        by_key
            .entry(observation.conn.key.as_str())
            .and_modify(|existing| {
                existing.first_seen = existing.first_seen.min(observation.first_seen);
                existing.last_seen = existing.last_seen.max(observation.last_seen);
                existing.bytes = match (existing.bytes, observation.bytes) {
                    (Some((old_rx, old_tx)), Some((new_rx, new_tx))) => {
                        Some((old_rx.max(new_rx), old_tx.max(new_tx)))
                    }
                    (Some(bytes), None) | (None, Some(bytes)) => Some(bytes),
                    (None, None) => None,
                };
            })
            .or_insert(*observation);
    }
    by_key.into_values().collect()
}

fn catalog_identity(
    catalog: Option<&Catalog>,
    app: &str,
    exe: &str,
) -> (bool, Option<CatalogInfo>) {
    let Some(catalog) = catalog else {
        return (false, None);
    };
    if !catalog.is_available() {
        return (false, None);
    }
    if !exe.trim().is_empty()
        && let Some(found) = catalog.lookup_exe_path(exe)
    {
        return (
            true,
            Some(CatalogInfo {
                confidence: CatalogConfidence::ProtectedExePath,
                entry_name: found.name,
                display_name: found.display_name,
                source_label: found.source_label,
                category: found.category,
            }),
        );
    }
    if let Some(found) = catalog.lookup_process(app, exe) {
        return (
            true,
            Some(CatalogInfo {
                confidence: CatalogConfidence::NameOnly,
                entry_name: found.name,
                display_name: found.display_name,
                source_label: found.source_label,
                category: found.category,
            }),
        );
    }
    (true, None)
}

fn geo_lookup(geo: Option<&GeoResolver>, ip: &str) -> (bool, bool, Option<GeoInfo>) {
    let Some(resolver) = geo else {
        return (false, false, None);
    };
    if ip.trim().is_empty() {
        return (resolver.country_available(), resolver.asn_available(), None);
    }
    (
        resolver.country_available(),
        resolver.asn_available(),
        Some(resolver.lookup(ip)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection(key: &str, app: &str, host: &str, ip: &str, port: u16) -> Connection {
        Connection {
            key: key.to_string(),
            app: app.to_string(),
            exe: format!("/usr/bin/{app}"),
            pid: 10,
            proto: "TCP".to_string(),
            local_ip: "192.0.2.2".to_string(),
            local_port: 50000,
            remote_ip: ip.to_string(),
            remote_port: port,
            remote_host: host.to_string(),
            state: "ESTABLISHED".to_string(),
            is_local: false,
            service: String::new(),
            service_category: String::new(),
        }
    }

    #[test]
    fn aggregates_connections_by_item_and_merges_duplicate_observations() {
        let first = connection("a", "Firefox", "Example.COM", "192.0.2.8", 443);
        let second = connection("b", "Firefox", "example.com", "192.0.2.9", 443);
        let observations = [
            ConnectionObservation {
                conn: &first,
                first_seen: 100,
                last_seen: 150,
                bytes: Some((10, 20)),
            },
            ConnectionObservation {
                conn: &first,
                first_seen: 90,
                last_seen: 160,
                bytes: Some((15, 25)),
            },
            ConnectionObservation {
                conn: &second,
                first_seen: 200,
                last_seen: 250,
                bytes: Some((5, 7)),
            },
        ];
        let baselines = HashMap::new();
        let start_series = HashMap::new();
        let feedback = HashMap::new();
        let prefetch = Prefetch {
            catalog: None,
            blacklist: None,
            geo: None,
            baselines: &baselines,
            start_series: &start_series,
            feedback: &feedback,
            learning_enabled: false,
        };
        let items = build_item_contexts(&observations, &prefetch);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].app_key, "firefox");
        assert_eq!(items[0].host_key, "example.com");
        assert_eq!(items[0].first_seen, 90);
        assert_eq!(items[0].last_seen, 250);
        assert_eq!(items[0].bytes_24h, Some((20, 32)));
        assert_eq!(items[0].remote_ports.len(), 1);
    }

    #[test]
    fn listener_exposure_is_attached_to_application_items() {
        let listener = Connection {
            key: "listen".to_string(),
            state: "LISTEN".to_string(),
            local_ip: "0.0.0.0".to_string(),
            local_port: 8080,
            remote_port: 0,
            remote_ip: String::new(),
            remote_host: "-".to_string(),
            ..connection("x", "Firefox", "example.com", "192.0.2.8", 443)
        };
        let outbound = connection("out", "Firefox", "example.com", "192.0.2.8", 443);
        let observations = [
            ConnectionObservation {
                conn: &listener,
                first_seen: 1,
                last_seen: 2,
                bytes: None,
            },
            ConnectionObservation {
                conn: &outbound,
                first_seen: 3,
                last_seen: 4,
                bytes: None,
            },
        ];
        let baselines = HashMap::new();
        let start_series = HashMap::new();
        let feedback = HashMap::new();
        let prefetch = Prefetch {
            catalog: None,
            blacklist: None,
            geo: None,
            baselines: &baselines,
            start_series: &start_series,
            feedback: &feedback,
            learning_enabled: false,
        };
        let items = build_item_contexts(&observations, &prefetch);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].listen_all_endpoints, vec!["0.0.0.0:8080/tcp"]);
    }
}
