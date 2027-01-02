use super::*;

#[test]
fn rustls_ring_provider_installation_is_idempotent() {
    install_rustls_ring_provider();
    install_rustls_ring_provider();
}

#[test]
fn agent_uses_the_requested_global_timeout() {
    let timeout = Duration::from_millis(25);
    let agent = agent(timeout);
    assert_eq!(agent.config().timeouts().global, Some(timeout));
}

#[test]
fn response_body_is_read_to_exact_utf8_text() {
    let body = ureq::Body::builder()
        .mime_type("text/plain")
        .charset("utf-8")
        .data("loopback fixture body");
    let response = ureq::http::Response::builder()
        .status(200)
        .body(body)
        .expect("fixture response builds");
    assert_eq!(
        read_body_to_string(response).expect("fixture body reads"),
        "loopback fixture body"
    );
}
