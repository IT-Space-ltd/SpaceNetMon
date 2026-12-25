use std::sync::OnceLock;
use std::time::Instant;

pub fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var_os("SPACENETMON_BENCHMARK_TIMINGS")
            .is_some_and(|value| value.to_string_lossy() == "1")
    })
}

pub fn timer() -> Option<Instant> {
    if enabled() {
        Some(Instant::now())
    } else {
        None
    }
}

pub fn micros_since(started: Option<Instant>) -> u64 {
    started
        .map(|instant| u64::try_from(instant.elapsed().as_micros()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub fn log_elapsed(metric: &str, details: impl FnOnce() -> String, started: Option<Instant>) {
    if let Some(started) = started {
        eprintln!(
            "benchmark metric={metric} {} duration_ms={:.3}",
            details(),
            started.elapsed().as_secs_f64() * 1000.0
        );
    }
}
