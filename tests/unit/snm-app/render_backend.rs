use super::software_renderer_recommended;

#[test]
fn software_renderer_recommendation_is_limited_to_unaccelerated_evidence() {
    assert!(!software_renderer_recommended(false, false, false));
    assert!(software_renderer_recommended(true, false, false));
    assert!(software_renderer_recommended(false, true, false));
    assert!(software_renderer_recommended(false, false, true));
}
