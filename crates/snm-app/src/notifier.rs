use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_NOTIFICATION_KEYS: usize = 4096;

pub struct Notifier {
    last: Mutex<HashMap<String, (Instant, Duration)>>,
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
        if last.len() >= MAX_NOTIFICATION_KEYS {
            last.clear();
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

    pub fn notify(&self, key: &str, title: &str, message: &str) -> bool {
        self.notify_with_cooldown(key, title, message, self.cooldown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(
            notifier.last.lock().expect("notifier mutex poisoned").len() <= MAX_NOTIFICATION_KEYS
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
