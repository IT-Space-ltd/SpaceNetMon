use std::sync::OnceLock;
use std::time::Instant;

pub fn phase_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var_os("SPACENETMON_PHASE_PROFILE")
            .is_some_and(|value| value.to_string_lossy() == "1")
    })
}

pub fn start(enabled: bool) -> Option<Instant> {
    enabled.then(Instant::now)
}

pub fn micros_since(started: Option<Instant>) -> u64 {
    started
        .map(|instant| u64::try_from(instant.elapsed().as_micros()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub fn add_micros(total: &mut u64, started: Option<Instant>) {
    *total = total.saturating_add(micros_since(started));
}

pub fn unix_millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

#[cfg(test)]
mod tests {
    use super::{add_micros, micros_since, start, unix_millis};

    #[test]
    fn disabled_clock_has_zero_cost_output() {
        assert!(start(false).is_none());
        assert_eq!(micros_since(None), 0);
        let mut total = 7;
        add_micros(&mut total, None);
        assert_eq!(total, 7);
    }

    #[test]
    fn enabled_clock_reports_nonnegative_microseconds() {
        let started = start(true);
        assert!(started.is_some());
        let elapsed = micros_since(started);
        let mut total = 0;
        add_micros(&mut total, started);
        assert!(total >= elapsed);
    }

    #[test]
    fn unix_millis_is_nonzero_epoch_time() {
        assert!(unix_millis() > 0);
    }
}
