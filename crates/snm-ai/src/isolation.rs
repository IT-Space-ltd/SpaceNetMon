/// Human-readable platform boundary used in settings/documentation. Runtime
/// handshake detail remains authoritative because this string cannot prove
/// that installation succeeded on a particular machine.
pub fn platform_isolation_explanation() -> &'static str {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        "Linux x86_64/aarch64: seccomp-bpf hard blocks helper socket creation, socket operations, io_uring bypass paths, and cross-process socket/execution escapes before model loading"
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "x86_64", target_arch = "aarch64"))
    ))]
    {
        "Linux on this architecture: no hard socket filter is implemented; the audited no-network dependency boundary is the safeguard"
    }
    #[cfg(target_os = "macos")]
    {
        "macOS: the legacy named Seatbelt profile `nonet` is applied before model loading (compile-checked, not runtime-validated here)"
    }
    #[cfg(target_os = "windows")]
    {
        "Windows: no process-local socket sandbox launcher is implemented in this build; the audited no-network dependency boundary is the safeguard, and the helper must not be described as sandboxed"
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        "this platform: no hard process-local socket sandbox is implemented; the audited no-network dependency boundary is the safeguard"
    }
}
