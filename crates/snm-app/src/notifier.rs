use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_NOTIFICATION_KEYS: usize = 4096;

pub struct Notifier {
    last: Mutex<HashMap<String, Instant>>,
    cooldown: Duration,
}

impl Default for Notifier {
    fn default() -> Self {
        Self {
            last: Mutex::new(HashMap::new()),
            cooldown: Duration::from_secs(300),
        }
    }
}

impl Notifier {
    fn claim_key(&self, key: &str) -> bool {
        let mut last = self.last.lock().expect("notifier mutex poisoned");
        if last.get(key).is_some_and(|t| t.elapsed() < self.cooldown) {
            return false;
        }
        if last.len() >= MAX_NOTIFICATION_KEYS {
            last.retain(|_, instant| instant.elapsed() < self.cooldown);
        }
        if last.len() >= MAX_NOTIFICATION_KEYS {
            last.clear();
        }
        last.insert(key.to_string(), Instant::now());
        true
    }

    pub fn notify(&self, key: &str, title: &str, message: &str) -> bool {
        if !self.claim_key(key) {
            return false;
        }
        let title = title.to_string();
        let message = message.to_string();
        std::thread::spawn(move || {
            let _ = notify_rust::Notification::new()
                .appname("Space Net Monitor")
                .summary(&title)
                .body(&message)
                .show();
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cooldown_is_five_minutes_per_key() {
        let notifier = Notifier::default();
        assert_eq!(notifier.cooldown, Duration::from_secs(300));
        assert!(notifier.claim_key("domain:example.test"));
        assert!(!notifier.claim_key("domain:example.test"));
        assert!(notifier.claim_key("domain:other.test"));
    }

    #[test]
    fn notification_key_cache_is_bounded() {
        let notifier = Notifier::default();
        for index in 0..MAX_NOTIFICATION_KEYS {
            assert!(notifier.claim_key(&format!("key-{index}")));
        }
        assert!(notifier.claim_key("overflow-key"));
        assert!(
            notifier.last.lock().expect("notifier mutex poisoned").len() <= MAX_NOTIFICATION_KEYS
        );
    }
}
