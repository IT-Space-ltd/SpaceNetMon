use super::PromptSuppression;

#[test]
fn suppression_reasons_are_explicit() {
    assert!(!PromptSuppression::None.suppressed());
    assert!(PromptSuppression::Fullscreen.suppressed());
    assert!(PromptSuppression::DoNotDisturb.suppressed());
    assert!(
        PromptSuppression::Fullscreen
            .reason()
            .contains("full-screen")
    );
}
