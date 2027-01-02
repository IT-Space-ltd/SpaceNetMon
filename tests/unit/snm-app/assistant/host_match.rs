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
