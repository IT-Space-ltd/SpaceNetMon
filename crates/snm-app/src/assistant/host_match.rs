/// Normalize a hostname for exact-or-dot-boundary comparisons. This is not a
/// DNS validation or canonicalization step beyond case and trailing-root-dot
/// normalization; network-prefix privacy keys intentionally remain nonmatches.
pub fn normalize_host_for_exact_or_dot_boundary_match(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Return true when `host` is exactly `suffix` or is below it at a dot
/// boundary. String-prefix/suffix lookalikes such as `badexample.com` and
/// unrelated parents such as `example.com.evil` never match.
pub fn host_matches_exact_or_dot_boundary(host: &str, suffix: &str) -> bool {
    let host = normalize_host_for_exact_or_dot_boundary_match(host);
    let suffix = normalize_host_for_exact_or_dot_boundary_match(suffix);
    if host.is_empty() || suffix.is_empty() {
        return false;
    }
    host == suffix
        || host
            .strip_suffix(&suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_is_exact_dot_bounded_and_case_normalized() {
        for (host, suffix) in [
            ("example.com", "example.com"),
            ("cdn.example.com", "example.com"),
            ("deep.cdn.example.com", "example.com"),
            ("CDN.EXAMPLE.COM", "example.com"),
            ("cdn.example.com", "EXAMPLE.COM"),
            ("cdn.example.com.", "example.com"),
        ] {
            assert!(
                host_matches_exact_or_dot_boundary(host, suffix),
                "{host} must match suffix {suffix}"
            );
        }
        for (host, suffix) in [
            ("badexample.com", "example.com"),
            ("example.com.evil", "example.com"),
            ("example.com", "cdn.example.com"),
            ("192.0.2.0/24", "example.com"),
            ("", "example.com"),
            ("example.com", ""),
        ] {
            assert!(
                !host_matches_exact_or_dot_boundary(host, suffix),
                "{host} must not match suffix {suffix}"
            );
        }
    }
}
