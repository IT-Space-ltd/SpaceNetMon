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
#[path = "../../../tests/unit/snm-app/profile.rs"]
mod tests;
