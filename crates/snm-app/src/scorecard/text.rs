pub const LEARNING_STORAGE_DISCLOSURE: &str = "Scorecard normal-behaviour learning is local-only. Scorecard history is stored only when learning is enabled. When learning is on, Space Net Monitor stores on this computer only: application name, destination hostname or network, remote port and protocol, country and ASN organisation when offline GeoIP data is available, connection counts, a daily attention score per item, first/last times and recent start times, hourly use counts, and exact byte totals only when packet capture measured them. If you mark an item Looks fine or Suspicious, it also stores that decision, its time, and the local feature snapshot used only for suggestions; app and destination Looks fine marks store only the chosen scope key, decision, creation time, and expiry. A small local suggestion model stores only numeric weights, the decision count, and the training time. Nothing leaves this computer.";

pub const LEARNING_OFF_REASON: &str = "Learning is off";
pub const NO_BASELINE_REASON: &str = "no learned baseline is available yet";
pub const CATALOG_UNAVAILABLE_REASON: &str = "the local catalog is not available";
pub const NO_APP_IDENTITY_REASON: &str = "no application identity was observed";
pub const NO_EXE_REASON: &str = "no executable path is available";
pub const NO_PORT_REASON: &str = "no remote port and protocol were observed";
pub const NO_ASN_REASON: &str = "GeoIP ASN data is not available";
pub const NO_COUNTRY_REASON: &str = "GeoIP country data is not available";
pub const NO_CAPTURE_BYTES_REASON: &str = "packet capture byte counts are not available";
pub const NO_BASELINE_BYTES_REASON: &str =
    "the learned baseline has no captured daily upload volume";
pub const NO_BLACKLIST_INDEX_REASON: &str = "the blocklist index is not available";
pub const NO_FEEDBACK_INDEX_REASON: &str = "score feedback is not available";

pub(crate) fn clean_display(value: &str, max_bytes: usize) -> String {
    let cleaned = value
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .collect::<String>();
    let mut end = 0;
    for (index, ch) in cleaned.char_indices() {
        let next = index + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    cleaned[..end].to_string()
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub(crate) fn format_bytes_f64(bytes: f64) -> String {
    if !bytes.is_finite() || bytes < 0.0 {
        return "0 B".to_string();
    }
    format_bytes(bytes.ceil().min(u64::MAX as f64) as u64)
}
