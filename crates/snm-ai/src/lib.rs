pub mod client;
pub mod isolation;
pub mod model;
pub mod protocol;

/// Crate/package version shared by the helper binary and application-side
/// client in a normal coordinated release build.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Build identity compared by the JSON-lines hello handshake. It deliberately
/// includes the shared source build id and target triple. This is a mismatch
/// guard for coordinated installation, not a signature or authenticity proof.
pub fn build_id() -> String {
    format!(
        "{}|{}",
        env!("SNM_SOURCE_BUILD_ID"),
        env!("SNM_TARGET_TRIPLE")
    )
}

/// Inference threads are capped at one fewer than the logical CPU count so the
/// GUI and operating system retain scheduling headroom. Single-CPU systems
/// still permit one thread rather than making the feature impossible.
pub fn max_configurable_threads() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(2)
        .saturating_sub(1)
        .max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_identity_contains_source_and_target() {
        let id = build_id();
        assert!(id.contains(env!("SNM_SOURCE_BUILD_ID")));
        assert!(id.contains(env!("SNM_TARGET_TRIPLE")));
        assert!(!version().is_empty());
    }

    #[test]
    fn configurable_thread_cap_preserves_gui_headroom() {
        let available = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(2);
        assert_eq!(
            max_configurable_threads(),
            available.saturating_sub(1).max(1)
        );
    }
}
