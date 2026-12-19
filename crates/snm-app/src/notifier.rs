use crossbeam_channel::{Receiver, Sender, bounded};
use snm_core::cache::LruCache;
#[cfg(any(target_os = "macos", test))]
use std::path::Path;
#[cfg(target_os = "macos")]
use std::sync::Once;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const MAX_NOTIFICATION_KEYS: usize = 4096;
const MAX_NOTIFICATION_BACKLOG: usize = 16;
#[cfg(any(target_os = "macos", test))]
const MACOS_APP_BUNDLE_ID: &str = "com.spacenetmon.app";
#[cfg(any(target_os = "macos", test))]
const MACOS_FALLBACK_NOTIFICATION_BUNDLE_ID: &str = "com.apple.Finder";

#[cfg(any(target_os = "macos", test))]
fn macos_notification_bundle_id(executable: &Path) -> &'static str {
    let in_app_bundle = executable
        .components()
        .any(|component| component.as_os_str().to_string_lossy().ends_with(".app"));
    if in_app_bundle {
        MACOS_APP_BUNDLE_ID
    } else {
        MACOS_FALLBACK_NOTIFICATION_BUNDLE_ID
    }
}

#[cfg(target_os = "macos")]
pub fn initialize_platform_notifications() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let bundle_id = std::env::current_exe()
            .map(|executable| macos_notification_bundle_id(&executable))
            .unwrap_or(MACOS_FALLBACK_NOTIFICATION_BUNDLE_ID);
        if let Err(error) = notify_rust::set_application(bundle_id) {
            eprintln!(
                "warning: could not set macOS notification application to {bundle_id}: {error}"
            );
        }
    });
}

#[cfg(not(target_os = "macos"))]
pub fn initialize_platform_notifications() {}

struct NotificationRequest {
    title: String,
    message: String,
}

fn notification_channel() -> (Sender<NotificationRequest>, Receiver<NotificationRequest>) {
    bounded(MAX_NOTIFICATION_BACKLOG)
}

fn notification_worker_tx() -> &'static Sender<NotificationRequest> {
    static TX: LazyLock<Sender<NotificationRequest>> = LazyLock::new(|| {
        let (tx, rx) = notification_channel();
        std::thread::Builder::new()
            .name("spacenetmon-notifier".into())
            .spawn(move || {
                while let Ok(request) = rx.recv() {
                    let _ = notify_rust::Notification::new()
                        .appname("Space Net Monitor")
                        .summary(&request.title)
                        .body(&request.message)
                        .show();
                }
            })
            .ok();
        tx
    });
    &TX
}

pub struct Notifier {
    last: Mutex<LruCache<String, (Instant, Duration)>>,
    cooldown: Duration,
}

impl Default for Notifier {
    fn default() -> Self {
        Self {
            last: Mutex::new(LruCache::new(MAX_NOTIFICATION_KEYS)),
            cooldown: Duration::from_secs(300),
        }
    }
}

impl Notifier {
    fn claim_key_with_cooldown(&self, key: &str, cooldown: Duration) -> bool {
        let mut last = self.last.lock().expect("notifier mutex poisoned");
        if last
            .get(key)
            .is_some_and(|(instant, _)| instant.elapsed() < cooldown)
        {
            return false;
        }
        if last.len() >= MAX_NOTIFICATION_KEYS {
            last.retain(|_, (instant, key_cooldown)| instant.elapsed() < *key_cooldown);
        }
        last.insert(key.to_string(), (Instant::now(), cooldown));
        true
    }

    pub fn notify_with_cooldown(
        &self,
        key: &str,
        title: &str,
        message: &str,
        cooldown: Duration,
    ) -> bool {
        if !self.claim_key_with_cooldown(key, cooldown) {
            return false;
        }
        let request = NotificationRequest {
            title: title.to_string(),
            message: message.to_string(),
        };
        if notification_worker_tx().try_send(request).is_err() {
            // A wedged desktop notification service must not turn each accepted
            // cooldown key into another blocked thread. Drop this replaceable
            // notification, undo the cooldown claim, and let a later event retry.
            if let Ok(mut last) = self.last.lock() {
                last.remove(key);
            }
            return false;
        }
        true
    }

    pub fn notify(&self, key: &str, title: &str, message: &str) -> bool {
        self.notify_with_cooldown(key, title, message, self.cooldown)
    }
}

#[cfg(test)]
mod tests {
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
        let plist_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/macos/Info.plist");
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
}
