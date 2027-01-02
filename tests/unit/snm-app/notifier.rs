use super::*;

#[test]
fn macos_notification_bundle_selection_uses_app_bundle_or_finder() {
    assert_eq!(
        macos_notification_bundle_id(Path::new(
            "/Applications/Space Net Monitor.app/Contents/MacOS/spacenetmon"
        )),
        MACOS_APP_BUNDLE_ID
    );
    assert_eq!(
        macos_notification_bundle_id(Path::new("/usr/local/bin/spacenetmon")),
        MACOS_FALLBACK_NOTIFICATION_BUNDLE_ID
    );
    assert_eq!(
        macos_notification_bundle_id(Path::new("/tmp/spacenetmon.appish/spacenetmon")),
        MACOS_FALLBACK_NOTIFICATION_BUNDLE_ID
    );
}

#[test]
fn macos_notification_bundle_id_matches_packaged_bundle() {
    let plist_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/macos/Info.plist");
    let plist = std::fs::read_to_string(plist_path).expect("read macOS Info.plist");
    assert!(plist.contains("<key>CFBundleIdentifier</key>"));
    assert!(plist.contains(&format!("<string>{MACOS_APP_BUNDLE_ID}</string>")));
}

#[test]
fn cooldown_is_five_minutes_per_key() {
    let notifier = Notifier::default();
    assert_eq!(notifier.cooldown, Duration::from_secs(300));
    assert!(notifier.claim_key_with_cooldown("domain:example.test", notifier.cooldown));
    assert!(!notifier.claim_key_with_cooldown("domain:example.test", notifier.cooldown));
    assert!(notifier.claim_key_with_cooldown("domain:other.test", notifier.cooldown));
}

#[test]
fn notification_key_cache_is_bounded() {
    let notifier = Notifier::default();
    for index in 0..MAX_NOTIFICATION_KEYS {
        assert!(notifier.claim_key_with_cooldown(&format!("key-{index}"), notifier.cooldown));
    }
    assert!(notifier.claim_key_with_cooldown("overflow-key", notifier.cooldown));
    let last = notifier.last.lock().expect("notifier mutex poisoned");
    assert!(last.len() <= MAX_NOTIFICATION_KEYS);
    assert!(last.peek("key-0").is_none());
    assert!(last.peek("overflow-key").is_some());
}

#[test]
fn desktop_notification_backlog_is_bounded() {
    let (tx, _rx) = notification_channel();
    for index in 0..MAX_NOTIFICATION_BACKLOG {
        assert!(
            tx.try_send(NotificationRequest {
                title: format!("title-{index}"),
                message: "message".into(),
            })
            .is_ok()
        );
    }
    assert!(
        tx.try_send(NotificationRequest {
            title: "overflow".into(),
            message: "message".into(),
        })
        .is_err()
    );
}

#[test]
fn custom_cooldown_is_per_key_and_zero_cooldown_expires_immediately() {
    let notifier = Notifier::default();
    assert!(notifier.claim_key_with_cooldown("scorecard:one", Duration::from_secs(86_400)));
    assert!(!notifier.claim_key_with_cooldown("scorecard:one", Duration::from_secs(86_400)));
    assert!(notifier.claim_key_with_cooldown("scorecard:two", Duration::from_secs(86_400)));
    assert!(notifier.claim_key_with_cooldown("scorecard:one", Duration::ZERO));
}
