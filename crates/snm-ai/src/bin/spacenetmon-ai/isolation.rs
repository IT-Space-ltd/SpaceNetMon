use std::error::Error;
use std::fmt::{Display, Formatter};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkIsolationReport {
    pub enforced: bool,
    pub mechanism: &'static str,
    pub detail: String,
}

impl NetworkIsolationReport {
    #[allow(dead_code)] // Used only on platforms without a hard filter implementation.
    pub fn audit_only(reason: impl Into<String>) -> Self {
        Self {
            enforced: false,
            mechanism: "dependency-audit-only",
            detail: reason.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IsolationError {
    pub mechanism: &'static str,
    pub detail: String,
}

impl Display for IsolationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} isolation failed: {}",
            self.mechanism, self.detail
        )
    }
}

impl Error for IsolationError {}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux_seccomp {
    use super::IsolationError;
    use std::mem::size_of;

    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xc000_00b7;

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: libc::c_ushort,
        filter: *const SockFilter,
    }

    fn statement(code: u16, k: u32) -> SockFilter {
        SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    fn jump_equals(k: u32, jt: u8, jf: u8) -> SockFilter {
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt,
            jf,
            k,
        }
    }

    fn blocked_network_syscalls() -> Vec<u32> {
        #[cfg(target_arch = "x86_64")]
        {
            vec![
                libc::SYS_socket,
                libc::SYS_socketpair,
                libc::SYS_bind,
                libc::SYS_connect,
                libc::SYS_listen,
                libc::SYS_accept,
                libc::SYS_accept4,
                libc::SYS_sendto,
                libc::SYS_sendmsg,
                libc::SYS_sendmmsg,
                libc::SYS_recvfrom,
                libc::SYS_recvmsg,
                libc::SYS_recvmmsg,
                libc::SYS_getsockname,
                libc::SYS_getpeername,
                libc::SYS_getsockopt,
                libc::SYS_setsockopt,
                libc::SYS_shutdown,
                // io_uring can otherwise issue socket operations without the
                // corresponding synchronous socket syscalls. The helper never
                // uses io_uring, so block setup as well as use defensively.
                libc::SYS_io_uring_setup,
                libc::SYS_io_uring_enter,
                libc::SYS_io_uring_register,
                // These cross-process mechanisms could otherwise provide a
                // pre-existing socket or another process's execution context.
                libc::SYS_pidfd_getfd,
                libc::SYS_ptrace,
                libc::SYS_process_vm_readv,
                libc::SYS_process_vm_writev,
            ]
            .into_iter()
            .map(|syscall| syscall as u32)
            .collect()
        }
        #[cfg(target_arch = "aarch64")]
        {
            vec![
                libc::SYS_socket,
                libc::SYS_socketpair,
                libc::SYS_bind,
                libc::SYS_connect,
                libc::SYS_listen,
                libc::SYS_accept4,
                libc::SYS_sendto,
                libc::SYS_sendmsg,
                libc::SYS_sendmmsg,
                libc::SYS_recvfrom,
                libc::SYS_recvmsg,
                libc::SYS_recvmmsg,
                libc::SYS_getsockname,
                libc::SYS_getpeername,
                libc::SYS_getsockopt,
                libc::SYS_setsockopt,
                libc::SYS_shutdown,
                // io_uring can otherwise issue socket operations without the
                // corresponding synchronous socket syscalls. The helper never
                // uses io_uring, so block setup as well as use defensively.
                libc::SYS_io_uring_setup,
                libc::SYS_io_uring_enter,
                libc::SYS_io_uring_register,
                // These cross-process mechanisms could otherwise provide a
                // pre-existing socket or another process's execution context.
                libc::SYS_pidfd_getfd,
                libc::SYS_ptrace,
                libc::SYS_process_vm_readv,
                libc::SYS_process_vm_writev,
            ]
            .into_iter()
            .map(|syscall| syscall as u32)
            .collect()
        }
    }

    fn network_deny_filter() -> Vec<SockFilter> {
        let mut instructions = vec![
            // Validate the instruction architecture before interpreting syscall
            // numbers. A mismatch is fatal rather than silently unfiltered.
            statement(BPF_LD | BPF_W | BPF_ABS, size_of::<u32>() as u32),
            jump_equals(AUDIT_ARCH, 1, 0),
            statement(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
            statement(BPF_LD | BPF_W | BPF_ABS, 0),
        ];
        let errno_eprem = SECCOMP_RET_ERRNO | (libc::EPERM as u32);
        for syscall in blocked_network_syscalls() {
            // A match falls through to the following errno return; a mismatch
            // skips that return and reaches the next comparison.
            instructions.push(jump_equals(syscall, 0, 1));
            instructions.push(statement(BPF_RET | BPF_K, errno_eprem));
        }
        instructions.push(statement(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        instructions
    }

    pub fn install() -> Result<(), IsolationError> {
        let filter = network_deny_filter();
        let program = SockFprog {
            len: filter.len() as libc::c_ushort,
            filter: filter.as_ptr(),
        };
        // SAFETY: prctl is called with the documented argument types. The BPF
        // program outlives the call, after which the kernel owns the compiled
        // filter. no_new_privs is required for unprivileged seccomp install.
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(IsolationError {
                    mechanism: "linux-seccomp",
                    detail: format!(
                        "PR_SET_NO_NEW_PRIVS failed: {}",
                        std::io::Error::last_os_error()
                    ),
                });
            }
            if libc::prctl(
                libc::PR_SET_SECCOMP,
                SECCOMP_MODE_FILTER,
                &program as *const SockFprog,
                0,
                0,
            ) != 0
            {
                return Err(IsolationError {
                    mechanism: "linux-seccomp",
                    detail: format!("PR_SET_SECCOMP failed: {}", std::io::Error::last_os_error()),
                });
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn generated_filter_is_bounded_and_defaults_to_allow_after_deny_rules() {
            let filter = network_deny_filter();
            assert!(filter.len() < 128);
            assert_eq!(filter[1].k, AUDIT_ARCH);
            assert_eq!(
                filter.last().expect("filter is nonempty").k,
                SECCOMP_RET_ALLOW
            );
            let syscall_count = blocked_network_syscalls().len();
            assert!(syscall_count >= 17);
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_seatbelt {
    use super::IsolationError;
    use std::ffi::{CStr, CString};
    use std::os::raw::c_char;
    use std::ptr;

    const SANDBOX_NAMED: u64 = 0x0001;

    #[link(name = "sandbox")]
    unsafe extern "C" {
        fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> i32;
        fn sandbox_free_error(errorbuf: *mut c_char);
    }

    pub fn install() -> Result<(), IsolationError> {
        let profile = CString::new("nonet").expect("static sandbox profile has no NUL");
        let mut errorbuf: *mut c_char = ptr::null_mut();
        // SAFETY: both C strings are valid for the duration of the call. On
        // failure errorbuf is owned by the sandbox library and is released with
        // sandbox_free_error after copying the diagnostic.
        let result = unsafe { sandbox_init(profile.as_ptr(), SANDBOX_NAMED, &mut errorbuf) };
        if result == 0 {
            return Ok(());
        }
        let detail = if errorbuf.is_null() {
            format!("sandbox_init returned {result}")
        } else {
            // SAFETY: a non-null errorbuf is documented as a NUL-terminated
            // string allocated for the caller to free with sandbox_free_error.
            let copied = unsafe { CStr::from_ptr(errorbuf) }
                .to_string_lossy()
                .into_owned();
            unsafe { sandbox_free_error(errorbuf) };
            copied
        };
        Err(IsolationError {
            mechanism: "macos-seatbelt-nonet",
            detail,
        })
    }
}

/// Apply the strongest process-local no-network mechanism implemented for this
/// platform before the helper parses any model bytes. Unsupported platforms do
/// not pretend to be sandboxed: the caller exposes the returned audit-only
/// report in the handshake and documentation.
pub fn apply_network_isolation() -> Result<NetworkIsolationReport, IsolationError> {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        linux_seccomp::install()?;
        Ok(NetworkIsolationReport {
            enforced: true,
            mechanism: "linux-seccomp",
            detail: "seccomp-bpf returns EPERM for socket creation, socket operations, io_uring bypass paths, and cross-process socket/execution escapes".to_string(),
        })
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "x86_64", target_arch = "aarch64"))
    ))]
    {
        Ok(NetworkIsolationReport::audit_only(
            "Linux seccomp-bpf is implemented for x86_64 and aarch64; this architecture uses dependency auditing only",
        ))
    }
    #[cfg(target_os = "macos")]
    {
        macos_seatbelt::install()?;
        Ok(NetworkIsolationReport {
            enforced: true,
            mechanism: "macos-seatbelt-nonet",
            detail: "legacy named Seatbelt profile `nonet` is applied before model loading"
                .to_string(),
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Ok(NetworkIsolationReport::audit_only(
            "no process-local socket sandbox launcher is implemented on this platform; dependency auditing is the safeguard",
        ))
    }
}

pub fn lower_process_priority() -> Result<(), String> {
    #[cfg(unix)]
    {
        // SAFETY: setpriority with PRIO_PROCESS and id zero affects only the
        // current process. Raising the nice value (lowering priority) is
        // permitted for an unprivileged process.
        let result = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 5) };
        if result == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error().to_string())
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Threading::{
            BELOW_NORMAL_PRIORITY_CLASS, GetCurrentProcess, SetPriorityClass,
        };
        // SAFETY: GetCurrentProcess returns a pseudo-handle valid for the
        // current process and does not need to be closed.
        let result = unsafe { SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS) };
        if result != 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error().to_string())
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err("process priority lowering is not implemented on this platform".to_string())
    }
}
