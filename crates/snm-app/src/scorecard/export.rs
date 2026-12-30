use std::path::Path;

use super::ui_glue::{MAX_SCORECARD_ROWS, ScoredItem};

pub const CSV_HEADER: &str = "app,destination,remote_ip,ports,protocol,country,network_owner,band,score,main_reason,first_seen_utc,last_seen_utc,decision,factor_ids,catalog_entry";

const UTC_ISO_FORMAT: &[time::format_description::FormatItem<'static>] =
    time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");

fn iso_utc(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|time| time.format(UTC_ISO_FORMAT).ok())
        .unwrap_or_default()
}

fn spreadsheet_guarded(value: &str) -> String {
    if value
        .chars()
        .next()
        .is_some_and(|first| matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r'))
    {
        format!("'{value}")
    } else {
        value.to_string()
    }
}

fn csv_cell(value: &str) -> String {
    let value = spreadsheet_guarded(value);
    if !value
        .chars()
        .any(|ch| matches!(ch, ',' | '"' | '\r' | '\n'))
    {
        return value;
    }
    let mut escaped = String::with_capacity(value.len() + 2);
    escaped.push('"');
    for ch in value.chars() {
        if ch == '"' {
            escaped.push('"');
        }
        escaped.push(ch);
    }
    escaped.push('"');
    escaped
}

fn decision_text(decision: i32) -> String {
    match decision {
        0 => "looks fine".to_string(),
        1 => "suspicious".to_string(),
        -1 => "undecided".to_string(),
        other => other.to_string(),
    }
}

fn csv_row(fields: &[String]) -> String {
    fields
        .iter()
        .map(|field| csv_cell(field))
        .collect::<Vec<_>>()
        .join(",")
}

fn append_item_csv(output: &mut String, item: &ScoredItem) {
    let ports = item
        .ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(";");
    let factor_ids = item
        .result
        .hits
        .iter()
        .map(|hit| hit.id)
        .collect::<Vec<_>>()
        .join(";");
    let fields = [
        item.app_name.clone(),
        item.destination.clone(),
        item.remote_ip.clone(),
        ports,
        item.proto.clone(),
        item.country.clone(),
        item.asn.clone(),
        item.result.band.label().to_string(),
        item.result.attention_score.to_string(),
        item.main_reason(),
        iso_utc(item.first_seen),
        iso_utc(item.last_seen),
        decision_text(item.decision),
        factor_ids,
        item.catalog_entry_name.clone(),
    ];
    output.push_str(&csv_row(&fields));
    output.push_str("\r\n");
}

/// Serialize the already filtered and ordered scorecard presentation. The
/// `learning` flag is part of the required API but intentionally does not
/// rewrite the scored snapshot: its exact fixed columns have no learning field,
/// and filtering existing factor ids independently of the score would make the
/// export inconsistent with the row being exported.
pub fn to_csv(items: &[ScoredItem], learning: bool) -> String {
    to_csv_iter(items, learning)
}

/// Iterator form used by the UI so exporting the already presented bounded
/// order does not clone every scored item merely to serialize it.
pub fn to_csv_iter<'a>(items: impl IntoIterator<Item = &'a ScoredItem>, learning: bool) -> String {
    let _ = learning;
    let items = items.into_iter();
    let estimated = items.size_hint().0.min(64);
    let mut output = String::with_capacity(CSV_HEADER.len() + 2 + estimated * 160);
    output.push_str(CSV_HEADER);
    output.push_str("\r\n");
    for item in items.take(MAX_SCORECARD_ROWS) {
        append_item_csv(&mut output, item);
    }
    output
}

/// Write a completed CSV document for a selected save path. `None` is the
/// native-dialog cancellation path and deliberately touches no file.
pub fn write_csv_file(path: Option<&Path>, csv: &str) -> std::io::Result<bool> {
    let Some(path) = path else {
        return Ok(false);
    };
    std::fs::write(path, csv)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Connection;
    use crate::scorecard::{ContextFacts, FactorHit, ScoreBand, ScoreResult};

    fn item(key: &str) -> ScoredItem {
        ScoredItem {
            item_key: key.into(),
            app_key: "firefox".into(),
            host_key: "example.com".into(),
            app_name: "Firefox".into(),
            exe: "/usr/bin/firefox".into(),
            destination: "example.com".into(),
            remote_ip: "192.0.2.10".into(),
            proto: "tcp".into(),
            ports: vec![443, 80],
            country: "DE".into(),
            asn: "AS64500 Example Net".into(),
            service: "https".into(),
            catalog_category: String::new(),
            catalog_entry_name: "firefox".into(),
            catalog_expected_domain_suffixes: Vec::new(),
            catalog_linked_service_domain_suffixes: Default::default(),
            catalog_protected_path: false,
            catalog_file_name_match: false,
            catalog_dual_use: false,
            catalog_install_folders: Vec::new(),
            catalog_location_hint_count: 0,
            catalog_unresolved_location_hint_count: 0,
            catalog_background_class: String::new(),
            catalog_domain_purpose_tags: Vec::new(),
            active_now: false,
            active_leaves_computer: false,
            active_outbound_initiation_observed: false,
            is_local: false,
            first_seen: 0,
            last_seen: 1_700_000_000,
            conn: Connection {
                key: key.into(),
                app: "Firefox".into(),
                exe: "/usr/bin/firefox".into(),
                pid: 1,
                proto: "TCP".into(),
                local_ip: "192.0.2.2".into(),
                local_port: 40_000,
                remote_ip: "192.0.2.10".into(),
                remote_port: 443,
                remote_host: "example.com".into(),
                state: "ESTABLISHED".into(),
                is_local: false,
                service: "https".into(),
                service_category: "web".into(),
            },
            result: ScoreResult {
                rule_score: 60,
                attention_score: 60,
                band: ScoreBand::HighAttention,
                hits: vec![
                    FactorHit {
                        id: "S01",
                        points: 40,
                        text: "Listed by a blocklist".into(),
                        link: None,
                        inactive: false,
                    },
                    FactorHit {
                        id: "U01",
                        points: 20,
                        text: "Unusual for this computer".into(),
                        link: None,
                        inactive: false,
                    },
                ],
                not_checked: Vec::new(),
                unusualness: None,
            },
            learning_status: String::new(),
            decision: 1,
            decision_source: None,
            mark_not_applied_text: String::new(),
            suggestion: String::new(),
            features: [0.0; crate::scorecard::PREFERENCE_FEATURE_COUNT],
            context_facts: ContextFacts::default(),
            history: Vec::new(),
        }
    }

    #[test]
    fn empty_list_is_header_only() {
        assert_eq!(to_csv(&[], false), format!("{CSV_HEADER}\r\n"));
    }

    #[test]
    fn rfc4180_quoting_escapes_commas_quotes_and_line_breaks() {
        assert_eq!(csv_cell("plain"), "plain");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("two\nlines"), "\"two\nlines\"");
    }

    #[test]
    fn spreadsheet_formula_cells_receive_a_leading_apostrophe() {
        for dangerous in ["=1+1", "+cmd", "-2", "@lookup", "\t=x", "\r=x"] {
            assert!(
                csv_cell(dangerous).starts_with('\'') || csv_cell(dangerous).starts_with("\"'"),
                "{dangerous:?} must be guarded"
            );
        }
        assert_eq!(csv_cell("safe"), "safe");
    }

    #[test]
    fn row_uses_iso_utc_semicolon_factor_ids_and_exact_columns() {
        let csv = to_csv(&[item("firefox|example.com")], true);
        let lines = csv.split("\r\n").collect::<Vec<_>>();
        assert_eq!(lines[0], CSV_HEADER);
        let fields = lines[1].split(',').collect::<Vec<_>>();
        assert_eq!(fields.len(), 15);
        assert_eq!(fields[3], "443;80");
        assert_eq!(fields[10], "1970-01-01T00:00:00Z");
        assert_eq!(fields[11], "2023-11-14T22:13:20Z");
        assert_eq!(fields[12], "suspicious");
        assert_eq!(fields[13], "S01;U01");
        assert_eq!(fields[14], "firefox");
    }

    #[test]
    fn export_is_capped_at_max_scorecard_rows() {
        let items = (0..MAX_SCORECARD_ROWS + 3)
            .map(|index| item(&format!("app|host{index}")))
            .collect::<Vec<_>>();
        let csv = to_csv(&items, true);
        assert_eq!(
            csv.lines().count(),
            MAX_SCORECARD_ROWS + 1,
            "header plus the bounded row set"
        );
    }

    #[test]
    fn cancel_path_writes_nothing() {
        assert!(!write_csv_file(None, "must not be written").unwrap());
    }

    #[test]
    fn selected_path_writes_the_exact_csv_bytes() {
        let path = std::env::temp_dir().join(format!(
            "spacenetmon-scorecard-export-test-{}-{}.csv",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let csv = to_csv(&[], true);
        assert!(write_csv_file(Some(&path), &csv).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), csv);
        let _ = std::fs::remove_file(path);
    }
}
