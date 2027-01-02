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
#[path = "../../../../tests/unit/snm-app/scorecard/export.rs"]
mod tests;
