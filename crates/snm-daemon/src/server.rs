#[cfg(unix)]
use crate::state::current_uid;
use crate::state::{Actor, DaemonState, ErrorContextExt, now_unix_ms, write_config_with_audit};
use interprocess::local_socket::{ListenerOptions, prelude::*};
use snm_core::{CapabilityStatus, DaemonStatus, DisableReport, FeatureState, IPC_PROTOCOL_VERSION};
use snm_ipc::{
    IpcCommand, IpcResult, WireRequest, WireResponse, endpoint_name, error_result, read_frame,
    write_frame,
};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

const MAINTENANCE_IDLE_INTERVAL: Duration = Duration::from_secs(1);
const MAINTENANCE_DNS_INTERVAL: Duration = Duration::from_millis(100);
const MAINTENANCE_DNS_BURST: Duration = Duration::from_secs(2);
const MAINTENANCE_SLOW_SYSTEM_INTERVAL: Duration = Duration::from_secs(30);
const SHUTDOWN_LISTENER_WAKE_ATTEMPTS: u32 = 10;
const SHUTDOWN_LISTENER_WAKE_RETRY: Duration = Duration::from_millis(10);

/// Shared shutdown state for the IPC listener, maintenance waiters, service
/// control handlers, and signal handling. `trigger` is evented: it wakes the
/// condition-variable waiters and uses an empty local IPC connection to
/// interrupt the blocking accept loop. The maintenance thread provides a
/// bounded redundant wake in case that first connection happens before the
/// listener is ready or hits a transient local-IPC error.
#[derive(Clone)]
pub struct Shutdown {
    flag: Arc<AtomicBool>,
    wake: MaintenanceWake,
}

impl Default for Shutdown {
    fn default() -> Self {
        Self::new()
    }
}

impl Shutdown {
    pub fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            wake: MaintenanceWake::default(),
        }
    }

    pub fn is_set(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    pub fn trigger(&self) {
        self.flag.store(true, Ordering::SeqCst);
        self.wake.notify_shutdown();
        wake_listener();
    }

    fn maintenance_wake(&self) -> MaintenanceWake {
        self.wake.clone()
    }
}

#[derive(Clone, Default)]
struct MaintenanceWake {
    inner: Arc<MaintenanceWakeInner>,
}

#[derive(Default)]
struct MaintenanceWakeInner {
    state: Mutex<MaintenanceWakeState>,
    condvar: Condvar,
}

#[derive(Default)]
struct MaintenanceWakeState {
    generation: u64,
    shutdown: bool,
}

impl MaintenanceWakeInner {
    fn lock_state(&self) -> MutexGuard<'_, MaintenanceWakeState> {
        // The state is two independent progress fields with no invariant that
        // can be broken by a panic while the lock is held, so recovering the
        // guard is safer than losing every future maintenance notification.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl MaintenanceWake {
    fn dns_changed(&self) {
        let mut state = self.inner.lock_state();
        state.generation = state.generation.wrapping_add(1);
        self.inner.condvar.notify_one();
    }

    fn notify_shutdown(&self) {
        let mut state = self.inner.lock_state();
        state.shutdown = true;
        self.inner.condvar.notify_all();
    }

    fn generation(&self) -> u64 {
        self.inner.lock_state().generation
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MaintenanceWait {
    Timer,
    DnsEvent(u64),
    Shutdown,
}

fn wait_for_maintenance(
    wake: &MaintenanceWake,
    seen_generation: u64,
    deadline: Instant,
    shutdown: &Shutdown,
) -> MaintenanceWait {
    if shutdown.is_set() {
        return MaintenanceWait::Shutdown;
    }
    let mut guard = wake.inner.lock_state();
    loop {
        if shutdown.is_set() || guard.shutdown {
            return MaintenanceWait::Shutdown;
        }
        if guard.generation != seen_generation {
            return MaintenanceWait::DnsEvent(guard.generation);
        }
        let now = Instant::now();
        if now >= deadline {
            return MaintenanceWait::Timer;
        }
        let remaining = deadline.duration_since(now);
        let (next_guard, _) = wake
            .inner
            .condvar
            .wait_timeout(guard, remaining)
            .unwrap_or_else(|e| e.into_inner());
        guard = next_guard;
    }
}

struct MaintenanceSchedule {
    next_due: Instant,
    fast_until: Option<Instant>,
}

impl MaintenanceSchedule {
    fn new(now: Instant) -> Self {
        Self {
            next_due: now + MAINTENANCE_IDLE_INTERVAL,
            fast_until: None,
        }
    }

    fn dns_event(&mut self, now: Instant) {
        self.fast_until = Some(now + MAINTENANCE_DNS_BURST);
        let fast_due = now + MAINTENANCE_DNS_INTERVAL;
        if fast_due < self.next_due {
            self.next_due = fast_due;
        }
    }

    fn after_tick(&mut self, now: Instant) {
        if self.fast_until.is_some_and(|until| now < until) {
            self.next_due = now + MAINTENANCE_DNS_INTERVAL;
        } else {
            self.fast_until = None;
            self.next_due = now + MAINTENANCE_IDLE_INTERVAL;
        }
    }
}

#[cfg(not(unix))]
pub fn run_server() -> io::Result<()> {
    run_server_with_shutdown(None)
}

pub fn run_server_with_shutdown(shutdown: Option<Shutdown>) -> io::Result<()> {
    let shutdown = shutdown.unwrap_or_default();
    let maintenance_wake = shutdown.maintenance_wake();
    let initial_maintenance_generation = maintenance_wake.generation();
    let state = Arc::new(Mutex::new(DaemonState::load()));
    // Push changed DNS/TLS hostname correlations into the firewall
    // synchronously. The resolver records answers before its response reaches
    // the client and TLS inspection records them before plaintext is
    // forwarded, so — while the state lock is uncontended — hostname rules
    // are already in the kernel for the client's first connection after an
    // answer. `try_lock` keeps the resolver/TLS record paths free of
    // lock-ordering hazards. Every change also notifies the evented
    // maintenance waiter, which uses a short 100 ms burst to finish deferred
    // coalesced reapplies or catch a notification skipped because the state
    // lock was contended; the one-second fallback retains TTL pruning and
    // firewall timer maintenance without a fixed fast poll.
    {
        let weak = Arc::downgrade(&state);
        let observer_wake = maintenance_wake.clone();
        if let Ok(guard) = state.lock() {
            guard.adblock.set_answer_observer(Arc::new(move || {
                let Some(state) = weak.upgrade() else {
                    return;
                };
                if let Ok(mut guard) = state.try_lock() {
                    let (dns_revision, dns_answers) = guard.adblock.dns_answer_snapshot();
                    guard
                        .firewall
                        .update_dns_answers(dns_revision, Some(dns_answers));
                }
                observer_wake.dns_changed();
            }));
        }
    }
    let name = endpoint_name()?;
    if !name.is_namespaced() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Some(parent) = snm_ipc::endpoint_path().parent() {
                std::fs::create_dir_all(parent)?;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
            }
        }
    }
    let options = ListenerOptions::new().name(name).reclaim_name(true);
    #[cfg(windows)]
    let options = {
        use interprocess::os::windows::local_socket::ListenerOptionsExt;
        match windows_pipe_security(&state) {
            Ok(sd) => options.security_descriptor(sd),
            Err(e) => return Err(io::Error::new(io::ErrorKind::PermissionDenied, e)),
        }
    };
    let listener = options.create_sync()?;
    eprintln!("spacenetmond: IPC listener ready (protocol {IPC_PROTOCOL_VERSION})");

    let maintenance = {
        let state = Arc::clone(&state);
        let shutdown = shutdown.clone();
        let maintenance_wake = maintenance_wake.clone();
        thread::Builder::new()
            .name("snm-maintenance".into())
            .spawn(move || {
                let mut schedule = MaintenanceSchedule::new(Instant::now());
                let mut seen_generation = initial_maintenance_generation;
                let mut last_system_maintenance = Instant::now();
                let mut last_dns_revision = u64::MAX;
                loop {
                    match wait_for_maintenance(
                        &maintenance_wake,
                        seen_generation,
                        schedule.next_due,
                        &shutdown,
                    ) {
                        MaintenanceWait::Shutdown => {
                            wake_listener_for_shutdown();
                            break;
                        }
                        MaintenanceWait::DnsEvent(generation) => {
                            seen_generation = generation;
                            schedule.dns_event(Instant::now());
                        }
                        MaintenanceWait::Timer => {
                            if shutdown.is_set() {
                                break;
                            }
                            if let Ok(mut guard) = state.lock() {
                                if last_system_maintenance.elapsed()
                                    >= MAINTENANCE_SLOW_SYSTEM_INTERVAL
                                {
                                    last_system_maintenance = Instant::now();
                                    guard.adblock.ensure_system_dns();
                                    guard.adblock.maintain_lan_dns();
                                    // Re-probe the loopback-resolver gate on the
                                    // same slow cadence: `ensure_system_dns` may
                                    // have just restored loopback DNS, or an
                                    // outside change may have broken it.
                                    guard.sync_dns_bypass_runtime();
                                    #[cfg(target_os = "macos")]
                                    guard.firewall.maintain_pf_enforcement();
                                }
                                guard.sync_threat_domain_runtime(false);
                                guard.sync_doh_bypass_domain_runtime(false);
                                // Compare revisions first: the full snapshot clone
                                // (every cached name and address) only happens when
                                // the answer map actually changed or when no
                                // snapshot was applied yet. Answer expiry is still
                                // pruned by this one-second fallback; fresh records
                                // use the observer-driven fast burst instead of a
                                // fixed 100 ms poll.
                                let dns_revision = guard.adblock.dns_answer_revision();
                                if dns_revision != last_dns_revision {
                                    let (applied_revision, dns_answers) =
                                        guard.adblock.dns_answer_snapshot();
                                    last_dns_revision = applied_revision;
                                    guard
                                        .firewall
                                        .update_dns_answers(applied_revision, Some(dns_answers));
                                } else {
                                    guard.firewall.update_dns_answers(dns_revision, None);
                                }
                                guard.firewall.tick();
                            }
                            schedule.after_tick(Instant::now());
                        }
                    }
                }
            })?
    };

    loop {
        if shutdown.is_set() {
            eprintln!("spacenetmond: IPC listener stopping");
            break;
        }
        match listener.accept() {
            Ok(stream) => {
                let state = Arc::clone(&state);
                let shutdown = shutdown.clone();
                thread::spawn(move || {
                    if let Err(e) = handle_connection(stream, state, shutdown) {
                        eprintln!("spacenetmond: IPC connection failed: {e}");
                    }
                });
            }
            Err(e) => eprintln!("spacenetmond: IPC accept failed: {e}"),
        }
    }
    if let Ok(mut guard) = state.lock() {
        guard.adblock.shutdown();
        guard.tls.shutdown();
    }
    let _ = maintenance.join();
    Ok(())
}

/// Wake a blocking accept loop after setting its shutdown flag. The connection
/// is deliberately empty; the accept loop checks the flag before accepting again.
/// A successful connection is enough because it is already queued in the
/// listener backlog even when the accept loop has not entered `accept` yet.
#[cfg(unix)]
fn wake_listener() -> bool {
    use interprocess::local_socket::{ConnectOptions, Stream};
    endpoint_name().is_ok_and(|name| {
        ConnectOptions::new()
            .name(name)
            .connect_sync_as::<Stream>()
            .is_ok()
    })
}

#[cfg(windows)]
fn wake_listener() -> bool {
    use interprocess::local_socket::{ConnectOptions, Stream};
    endpoint_name().is_ok_and(|name| {
        ConnectOptions::new()
            .name(name)
            .connect_sync_as::<Stream>()
            .is_ok()
    })
}

/// Shutdown wake-up is deliberately redundant but bounded: transient local IPC
/// connect errors must not strand the blocking accept loop, while the retry
/// loop itself runs only after shutdown was requested and never adds idle cost.
fn wake_listener_for_shutdown() {
    for attempt in 0..SHUTDOWN_LISTENER_WAKE_ATTEMPTS {
        if wake_listener() {
            break;
        }
        if attempt + 1 < SHUTDOWN_LISTENER_WAKE_ATTEMPTS {
            thread::sleep(SHUTDOWN_LISTENER_WAKE_RETRY);
        }
    }
}

fn firewall_status_with_lan(guard: &DaemonState) -> snm_core::FirewallDaemonStatus {
    let mut status = guard.firewall.status();
    status.lan_dns = guard.adblock.lan_dns_status();
    status.install_path_insecure = guard.install_path_insecure;
    status
}

fn handle_connection<S>(
    mut stream: S,
    state: Arc<Mutex<DaemonState>>,
    shutdown: Shutdown,
) -> io::Result<()>
where
    S: interprocess::local_socket::traits::Stream,
{
    let Some(actor) = authorize_peer(&stream, &state) else {
        let response = WireResponse {
            version: IPC_PROTOCOL_VERSION,
            result: error_result(
                "permission_denied",
                "local peer is not authorized to control the daemon",
            ),
        };
        write_frame(&mut stream, &response)?;
        return Ok(());
    };

    let request: WireRequest = read_frame(&mut stream)?;
    let result = if request.version != IPC_PROTOCOL_VERSION {
        error_result(
            "protocol_mismatch",
            format!(
                "unsupported IPC protocol {}; server supports {IPC_PROTOCOL_VERSION}",
                request.version
            ),
        )
    } else {
        dispatch(request.command, state, actor, shutdown)
    };
    write_frame(
        &mut stream,
        &WireResponse {
            version: IPC_PROTOCOL_VERSION,
            result,
        },
    )?;
    Ok(())
}

fn authorize_peer<S>(stream: &S, state: &Arc<Mutex<DaemonState>>) -> Option<Actor>
where
    S: interprocess::local_socket::traits::Stream,
{
    let creds = match stream.peer_creds() {
        Ok(creds) => creds,
        Err(e) => {
            eprintln!("spacenetmond: cannot inspect IPC peer credentials: {e}");
            return None;
        }
    };

    #[cfg(unix)]
    {
        let Some(uid) = creds.euid() else {
            eprintln!("spacenetmond: IPC peer did not expose a Unix uid");
            return None;
        };
        let allowed = uid == 0
            || current_uid() == Some(uid)
            || unix_user_is_admin(uid)
            || state
                .lock()
                .map(|s| s.config.authorized_unix_uids.contains(&uid))
                .unwrap_or(false);
        allowed.then_some(Actor::Unix { uid })
    }

    #[cfg(windows)]
    {
        // The pipe DACL is the primary authorization boundary. Peer PID is
        // retained for audit context; it is not used as a standalone identity.
        let _ = state;
        creds.pid().map(|pid| Actor::Windows {
            pid,
            sid: crate::state::user_sid_for_pid(pid),
        })
    }

    #[cfg(not(any(unix, windows)))]
    {
        let _ = creds;
        None
    }
}

#[cfg(windows)]
fn windows_pipe_security(
    state: &Arc<Mutex<DaemonState>>,
) -> Result<interprocess::os::windows::security_descriptor::SecurityDescriptor, String> {
    use interprocess::os::windows::security_descriptor::SecurityDescriptor;

    let mut sids = state
        .lock()
        .map(|s| s.config.authorized_windows_sids.clone())
        .unwrap_or_default();
    if let Some(sid) = crate::state::current_user_sid() {
        if !sids.contains(&sid) {
            sids.push(sid);
        }
    }
    // Protected DACL: LocalSystem, built-in Administrators, and explicitly
    // authorized installer SIDs. No network access is possible because this is
    // a named pipe, and no broad Authenticated Users right is granted.
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    for sid in sids {
        if sid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            sddl.push_str(&format!("(A;;GA;;;{sid})"));
        }
    }
    let wide = widestring::U16CString::from_str(sddl).map_err(|e| e.to_string())?;
    SecurityDescriptor::deserialize(&wide)
        .map_err(|e| format!("invalid pipe security descriptor: {e}"))
}

#[cfg(unix)]
fn unix_user_is_admin(uid: u32) -> bool {
    // Resolve membership by account rather than trusting a mutable process ID.
    // The group names are platform conventions: sudo/wheel on Linux, admin on macOS.
    use std::sync::Mutex;

    static GROUP_DB_LOCK: Mutex<()> = Mutex::new(());

    let _guard = match GROUP_DB_LOCK.lock() {
        Ok(guard) => guard,
        Err(_) => return false,
    };

    let wanted: Vec<libc::gid_t> = {
        #[cfg(target_os = "macos")]
        let names = ["admin"];
        #[cfg(not(target_os = "macos"))]
        let names = ["sudo", "wheel"];
        names
            .iter()
            .filter_map(|name| {
                let cname = std::ffi::CString::new(*name).ok()?;
                let group = unsafe { libc::getgrnam(cname.as_ptr()) };
                if group.is_null() {
                    None
                } else {
                    Some(unsafe { (*group).gr_gid })
                }
            })
            .collect()
    };
    if wanted.is_empty() {
        return false;
    }

    let passwd = unsafe { libc::getpwuid(uid) };
    if passwd.is_null() {
        return false;
    }
    let (name, primary_gid) = unsafe { ((*passwd).pw_name, (*passwd).pw_gid) };
    if name.is_null() {
        return false;
    }
    if wanted.contains(&primary_gid) {
        return true;
    }

    let mut count: libc::c_int = 0;
    #[cfg(target_os = "macos")]
    {
        let basegid = match libc::c_int::try_from(primary_gid) {
            Ok(gid) => gid,
            Err(_) => return false,
        };
        let first = unsafe { libc::getgrouplist(name, basegid, std::ptr::null_mut(), &mut count) };
        if first < 0 || count <= 0 {
            return false;
        }
        let mut groups = vec![0 as libc::c_int; count as usize];
        let second = unsafe { libc::getgrouplist(name, basegid, groups.as_mut_ptr(), &mut count) };
        if second < 0 {
            return false;
        }
        groups.truncate(count as usize);
        groups.iter().any(|gid| {
            u32::try_from(*gid)
                .map(|gid| wanted.contains(&(gid as libc::gid_t)))
                .unwrap_or(false)
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let first =
            unsafe { libc::getgrouplist(name, primary_gid, std::ptr::null_mut(), &mut count) };
        if first < 0 || count <= 0 {
            return false;
        }
        let mut groups = vec![0 as libc::gid_t; count as usize];
        let second =
            unsafe { libc::getgrouplist(name, primary_gid, groups.as_mut_ptr(), &mut count) };
        if second < 0 {
            return false;
        }
        groups.truncate(count as usize);
        groups.iter().any(|gid| wanted.contains(gid))
    }
}

fn dispatch(
    command: IpcCommand,
    state: Arc<Mutex<DaemonState>>,
    actor: Actor,
    shutdown: Shutdown,
) -> IpcResult {
    match command {
        IpcCommand::Hello { client } => {
            eprintln!("spacenetmond: IPC hello from {client}");
            IpcResult::HelloOk {
                server: "spacenetmond".into(),
                protocol_version: IPC_PROTOCOL_VERSION,
            }
        }
        IpcCommand::Status => status(&state)
            .map(|s| IpcResult::Status(Box::new(s)))
            .unwrap_or_else(|e| error_result("state_error", e)),
        IpcCommand::AdblockStatus => match state.lock() {
            Ok(guard) => IpcResult::AdblockStatus(Box::new(guard.adblock.status())),
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetAdblockEnabled { enabled } => match state.lock() {
            Ok(mut guard) => match guard.adblock.set_enabled(enabled, actor) {
                Ok(()) => {
                    // Resolver start/stop changes the DNS-bypass readiness
                    // gate; re-probe immediately rather than waiting for the
                    // slow maintenance cadence.
                    guard.sync_dns_bypass_runtime();
                    IpcResult::Ack
                }
                Err(e) => error_result("adblock_state_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::TestDomain { domain } => match state.lock() {
            Ok(guard) => IpcResult::DomainTest(Box::new(guard.adblock.test_domain(domain))),
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::ReplaceAdblockList {
            list_id,
            name,
            license,
            category,
            url,
            content,
        } => match state.lock() {
            Ok(mut guard) => match guard.adblock.replace_list(
                crate::adblock::AdblockListReplacement {
                    list_id,
                    name,
                    license,
                    category,
                    url,
                    content,
                },
                actor,
            ) {
                Ok(()) => IpcResult::Ack,
                Err(e) => error_result("adblock_list_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::RemoveAdblockList { list_id } => match state.lock() {
            Ok(mut guard) => match guard.adblock.remove_list(list_id, actor) {
                Ok(()) => IpcResult::Ack,
                Err(e) => error_result("adblock_list_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetAdblockListEnabled { list_id, enabled } => match state.lock() {
            Ok(mut guard) => match guard.adblock.set_list_enabled(list_id, enabled, actor) {
                Ok(()) => IpcResult::Ack,
                Err(e) => error_result("adblock_list_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetAdblockResolverOptions {
            blocked_answer,
            query_log_mode,
        } => match state.lock() {
            Ok(mut guard) => {
                match guard
                    .adblock
                    .set_resolver_options(blocked_answer, query_log_mode, actor)
                {
                    Ok(()) => IpcResult::Ack,
                    Err(e) => error_result("adblock_config_failed", e),
                }
            }
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetEncryptedDnsConfig { config } => match state.lock() {
            Ok(mut guard) => match guard.adblock.set_encrypted_dns_config(config, actor) {
                Ok(()) => {
                    guard.firewall.refresh_derived_rules();
                    // Encrypted-DNS enable/disable starts or stops the resolver
                    // and releases loopback DNS ownership; re-probe the
                    // DNS-bypass readiness gate immediately instead of waiting
                    // for the slow maintenance cadence so the port-53/853
                    // rejects can never outlive the local resolver.
                    guard.sync_dns_bypass_runtime();
                    IpcResult::Ack
                }
                Err(e) => error_result("encrypted_dns_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetEncryptedDnsCaptivePortal { active } => match state.lock() {
            Ok(mut guard) => match guard.adblock.set_encrypted_captive_portal(active, actor) {
                Ok(()) => {
                    // Captive-portal mode restarts the resolver; a failed
                    // restart must close the DNS-bypass gate immediately.
                    guard.sync_dns_bypass_runtime();
                    IpcResult::Ack
                }
                Err(e) => error_result("encrypted_dns_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::TestEncryptedDns => match state.lock() {
            Ok(guard) => match guard.adblock.test_encrypted_dns() {
                Ok(message) => IpcResult::EncryptedDnsTest { message },
                Err(e) => error_result("encrypted_dns_test_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::FirewallStatus => match state.lock() {
            Ok(guard) => IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard))),
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetFirewallEnabled { enabled } => match state.lock() {
            Ok(mut guard) => match guard.firewall.set_enabled(enabled, actor) {
                Ok(()) => {
                    guard.sync_threat_domain_runtime(false);
                    IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard)))
                }
                Err(e) => error_result("firewall_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::ReplaceFirewallRules { rules } => match state.lock() {
            Ok(mut guard) => match guard.firewall.set_rules(rules, actor) {
                Ok(()) => IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard))),
                Err(e) => error_result("firewall_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::CreateFirewallRuleGroup { name } => match state.lock() {
            Ok(mut guard) => match guard.firewall.create_rule_group(name, actor) {
                Ok(()) => IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard))),
                Err(e) => error_result("firewall_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::RenameFirewallRuleGroup { old_name, new_name } => match state.lock() {
            Ok(mut guard) => match guard.firewall.rename_rule_group(old_name, new_name, actor) {
                Ok(()) => IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard))),
                Err(e) => error_result("firewall_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetFirewallRuleGroupEnabled { name, enabled } => match state.lock() {
            Ok(mut guard) => match guard.firewall.set_rule_group_enabled(name, enabled, actor) {
                Ok(()) => IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard))),
                Err(e) => error_result("firewall_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::DeleteFirewallRuleGroup { name } => match state.lock() {
            Ok(mut guard) => match guard.firewall.delete_rule_group(name, actor) {
                Ok(()) => IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard))),
                Err(e) => error_result("firewall_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetFirewallInputPolicy { policy } => match state.lock() {
            Ok(mut guard) => match snm_core::FirewallInputPolicy::parse(&policy)
                .map_err(|e| e.to_string())
                .and_then(|policy| guard.firewall.set_input_policy(policy, actor))
            {
                Ok(()) => IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard))),
                Err(e) => error_result("firewall_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetFirewallPromptFailOpen { fail_open } => match state.lock() {
            Ok(mut guard) => match guard.firewall.set_prompt_fail_open(fail_open, actor) {
                Ok(()) => IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard))),
                Err(e) => error_result("firewall_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetFirewallPromptTimeout { seconds } => match state.lock() {
            Ok(mut guard) => match guard.firewall.set_prompt_timeout_seconds(seconds, actor) {
                Ok(()) => IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard))),
                Err(e) => error_result("firewall_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetFirewallMode { mode } => match state.lock() {
            Ok(mut guard) => match snm_core::FirewallMode::parse(&mode)
                .map_err(|e| e.to_string())
                .and_then(|mode| guard.firewall.set_mode(mode, actor))
            {
                Ok(()) => IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard))),
                Err(e) => error_result("firewall_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::ReplaceFirewallInboundServices { services } => match state.lock() {
            Ok(mut guard) => match guard.firewall.set_inbound_services(services, actor) {
                Ok(()) => IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard))),
                Err(e) => error_result("firewall_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetFirewallForwardingConfig { config } => match state.lock() {
            Ok(mut guard) => match guard.firewall.set_forwarding_config(config, actor) {
                Ok(()) => IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard))),
                Err(e) => error_result("firewall_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::ReplaceForwardedDeviceRules { rules } => match state.lock() {
            Ok(mut guard) => match guard.firewall.replace_forwarded_device_rules(rules, actor) {
                Ok(()) => IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard))),
                Err(e) => error_result("firewall_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetFirewallThreatIntel { config } => match state.lock() {
            Ok(mut guard) => match guard.firewall.set_threat_firewall(config, actor) {
                Ok(()) => {
                    guard.sync_threat_domain_runtime(true);
                    IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard)))
                }
                Err(e) => error_result("firewall_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetFirewallDnsBypass { config } => match state.lock() {
            Ok(mut guard) => match guard.firewall.set_dns_bypass(config, actor) {
                Ok(()) => {
                    // The readiness probe re-runs on every opt-in change so an
                    // already-ready resolver activates the rejects immediately.
                    guard.sync_dns_bypass_runtime();
                    IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard)))
                }
                Err(e) => error_result("firewall_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetFirewallLanDnsConfig { config } => match state.lock() {
            Ok(mut guard) => match guard.adblock.set_lan_dns_config(config, actor) {
                Ok(()) => {
                    guard.sync_dns_bypass_runtime();
                    IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard)))
                }
                Err(e) => error_result("lan_dns_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::TlsInspectionStatus => match state.lock() {
            Ok(guard) => IpcResult::TlsInspectionStatus(Box::new(guard.tls.status())),
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetTlsInspectionConfig { config } => match state.lock() {
            Ok(mut guard) => match guard.tls.set_config(config, actor) {
                Ok(()) => IpcResult::TlsInspectionStatus(Box::new(guard.tls.status())),
                Err(e) => error_result("tls_inspection_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::ExportTlsInspectionCa => match state.lock() {
            Ok(guard) => match guard.tls.export_ca_pem() {
                Ok(pem) => IpcResult::TlsInspectionCa { pem },
                Err(e) => error_result("tls_inspection_ca_missing", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::RotateTlsInspectionCa => match state.lock() {
            Ok(mut guard) => match guard.tls.rotate_ca(actor) {
                Ok(()) => IpcResult::TlsInspectionStatus(Box::new(guard.tls.status())),
                Err(e) => error_result("tls_inspection_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::FirewallPrompts => match state.lock() {
            Ok(guard) => IpcResult::FirewallPrompts {
                prompts: guard.firewall.prompts(),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::DecideFirewallPrompt { id, decision } => match state.lock() {
            Ok(mut guard) => match guard.firewall.decide_prompt(id, decision, actor) {
                Ok(()) => IpcResult::Ack,
                Err(e) => error_result("firewall_prompt_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::ConfirmFirewallApply => match state.lock() {
            Ok(mut guard) => match guard.firewall.confirm_apply(actor) {
                Ok(()) => IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard))),
                Err(e) => error_result("firewall_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::RollbackFirewallApply => match state.lock() {
            Ok(mut guard) => match guard.firewall.rollback_apply(actor) {
                Ok(()) => {
                    guard.sync_threat_domain_runtime(false);
                    IpcResult::FirewallStatus(Box::new(firewall_status_with_lan(&guard)))
                }
                Err(e) => error_result("firewall_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetAdblockPaused {
            paused_until_unix_ms,
        } => match state.lock() {
            Ok(mut guard) => match guard.adblock.set_paused_until(paused_until_unix_ms, actor) {
                Ok(()) => IpcResult::Ack,
                Err(e) => error_result("adblock_pause_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetPersonalAdblockList { allow, content } => match state.lock() {
            Ok(mut guard) => match guard.adblock.set_personal_list(allow, content, actor) {
                Ok(()) => IpcResult::Ack,
                Err(e) => error_result("adblock_list_failed", e),
            },
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::SetProtectionEnabled { enabled } => match state.lock() {
            Ok(mut guard) => {
                let mut next_config = guard.config.clone();
                next_config.protection_enabled = enabled;
                match write_config_with_audit(
                    &next_config,
                    actor,
                    "set_protection",
                    if enabled { "enabled" } else { "disabled" },
                ) {
                    Ok(()) => {
                        guard.config = next_config;
                        IpcResult::Ack
                    }
                    Err(e) => error_result(
                        "state_write_failed",
                        format!("could not persist daemon state and audit entry: {e}"),
                    ),
                }
            }
            Err(_) => error_result("state_error", "daemon state lock is poisoned"),
        },
        IpcCommand::DisableAll => {
            let report = disable_all(&state, actor);
            IpcResult::DisableReport(Box::new(report))
        }
        IpcCommand::Shutdown => {
            shutdown.trigger();
            IpcResult::Ack
        }
    }
}

fn status(state: &Arc<Mutex<DaemonState>>) -> Result<DaemonStatus, String> {
    let guard = state.lock().err_message("daemon state lock is poisoned")?;
    let enabled = guard.config.protection_enabled;
    let now = now_unix_ms();
    Ok(DaemonStatus {
        protocol_version: IPC_PROTOCOL_VERSION,
        daemon_version: env!("CARGO_PKG_VERSION").into(),
        started_unix_ms: guard.started_unix_ms,
        uptime_seconds: now.saturating_sub(guard.started_unix_ms) / 1000,
        protection: if enabled {
            FeatureState::Enabled
        } else {
            FeatureState::Disabled
        },
        dns: CapabilityStatus {
            name: "dns".into(),
            state: FeatureState::Disabled,
            detail: "DNS filtering is not installed in Phase 1".into(),
        },
        firewall: CapabilityStatus {
            name: "firewall".into(),
            state: FeatureState::Disabled,
            detail: "firewall enforcement is not installed in Phase 1".into(),
        },
        pid: std::process::id(),
        install_path_insecure: guard.install_path_insecure,
    })
}

pub fn disable_all(state: &Arc<Mutex<DaemonState>>, actor: Actor) -> DisableReport {
    let mut warnings = Vec::new();
    let dns_removed = match snm_dns::remove_owned_dns_configuration() {
        Ok(mut w) => {
            warnings.append(&mut w);
            true
        }
        Err(e) => {
            warnings.push(format!("DNS cleanup failed: {e}"));
            false
        }
    };
    let firewall_removed = match snm_fw::remove_owned_kernel_objects() {
        Ok(mut w) => {
            warnings.append(&mut w);
            true
        }
        Err(e) => {
            warnings.push(format!("firewall cleanup failed: {e}"));
            false
        }
    };

    if let Ok(mut guard) = state.lock() {
        if let Err(e) = guard.adblock.recovery_disable() {
            warnings.push(format!("could not disable adblock resolver: {e}"));
        }
        if let Err(e) = guard.firewall.recovery_disable() {
            warnings.push(format!("could not disable firewall policy: {e}"));
        }
        guard.sync_threat_domain_runtime(false);
        // The resolver was just stopped and loopback DNS released: drop the
        // readiness gate, disarm the upstream mark, and empty the DoH domain
        // index so recovery never leaves bypass enforcement residue behind.
        guard.sync_dns_bypass_runtime();
        let mut tls_config = guard.tls.config();
        tls_config.enabled = false;
        if let Err(e) = guard.tls.set_config(tls_config, actor.clone()) {
            warnings.push(format!("could not disable TLS inspection: {e}"));
        }
        let mut next_config = guard.config.clone();
        next_config.protection_enabled = false;
        let detail = if dns_removed && firewall_removed {
            "completed"
        } else {
            "completed_with_warnings"
        };
        match write_config_with_audit(&next_config, actor, "disable_all", detail) {
            Ok(()) => guard.config = next_config,
            Err(e) => warnings.push(format!(
                "could not persist disabled state and audit entry: {e}"
            )),
        }
    } else {
        warnings.push("daemon state lock is poisoned".into());
    }

    DisableReport {
        dns_removed,
        firewall_removed,
        kernel_objects_removed: dns_removed && firewall_removed,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maintenance_schedule_uses_slow_idle_interval_without_dns_events() {
        let start = Instant::now();
        let mut schedule = MaintenanceSchedule::new(start);
        assert_eq!(schedule.next_due, start + MAINTENANCE_IDLE_INTERVAL);

        let first_tick = schedule.next_due;
        schedule.after_tick(first_tick);
        assert_eq!(schedule.next_due, first_tick + MAINTENANCE_IDLE_INTERVAL);
        assert_eq!(schedule.fast_until, None);
    }

    #[test]
    fn dns_event_bounds_fast_maintenance_burst() {
        let start = Instant::now();
        let event = start + Duration::from_millis(300);
        let mut schedule = MaintenanceSchedule::new(start);
        schedule.dns_event(event);

        let first_fast_tick = event + MAINTENANCE_DNS_INTERVAL;
        assert_eq!(schedule.next_due, first_fast_tick);
        schedule.after_tick(first_fast_tick);
        assert_eq!(
            schedule.next_due,
            first_fast_tick + MAINTENANCE_DNS_INTERVAL
        );
        assert!(schedule.fast_until.is_some());

        let burst_end = event + MAINTENANCE_DNS_BURST;
        schedule.after_tick(burst_end);
        assert_eq!(schedule.fast_until, None);
        assert_eq!(schedule.next_due, burst_end + MAINTENANCE_IDLE_INTERVAL);
    }

    #[test]
    fn later_dns_events_extend_only_the_bounded_fast_burst() {
        let start = Instant::now();
        let mut schedule = MaintenanceSchedule::new(start);
        schedule.dns_event(start);
        let later = start + Duration::from_millis(1_500);
        schedule.dns_event(later);
        assert_eq!(schedule.fast_until, Some(later + MAINTENANCE_DNS_BURST));

        let still_inside = later + MAINTENANCE_DNS_BURST - Duration::from_millis(1);
        schedule.after_tick(still_inside);
        assert_eq!(schedule.next_due, still_inside + MAINTENANCE_DNS_INTERVAL);

        let outside = later + MAINTENANCE_DNS_BURST;
        schedule.after_tick(outside);
        assert_eq!(schedule.fast_until, None);
        assert_eq!(schedule.next_due, outside + MAINTENANCE_IDLE_INTERVAL);
    }

    #[test]
    fn maintenance_wake_reports_an_already_recorded_dns_event() {
        let wake = MaintenanceWake::default();
        let shutdown = Shutdown::new();
        let seen = wake.generation();
        wake.dns_changed();
        assert_eq!(
            wait_for_maintenance(
                &wake,
                seen,
                Instant::now() + Duration::from_secs(30),
                &shutdown,
            ),
            MaintenanceWait::DnsEvent(seen.wrapping_add(1))
        );
    }

    #[test]
    fn maintenance_waiter_observes_dns_notification_while_blocked() {
        let wake = MaintenanceWake::default();
        let shutdown = Shutdown::new();
        let seen = wake.generation();
        let waiter_wake = wake.clone();
        let waiter_shutdown = shutdown.clone();
        let waiter = thread::spawn(move || {
            wait_for_maintenance(
                &waiter_wake,
                seen,
                Instant::now() + Duration::from_secs(30),
                &waiter_shutdown,
            )
        });
        thread::sleep(Duration::from_millis(20));
        wake.dns_changed();
        assert_eq!(
            waiter.join().expect("maintenance waiter panicked"),
            MaintenanceWait::DnsEvent(seen.wrapping_add(1))
        );
    }

    #[test]
    fn maintenance_waiter_observes_shutdown_while_blocked() {
        let wake = MaintenanceWake::default();
        let shutdown = Shutdown::new();
        let seen = wake.generation();
        let waiter_wake = wake.clone();
        let waiter_shutdown = shutdown.clone();
        let waiter = thread::spawn(move || {
            wait_for_maintenance(
                &waiter_wake,
                seen,
                Instant::now() + Duration::from_secs(30),
                &waiter_shutdown,
            )
        });
        thread::sleep(Duration::from_millis(20));
        shutdown.flag.store(true, Ordering::SeqCst);
        wake.notify_shutdown();
        assert_eq!(
            waiter.join().expect("maintenance waiter panicked"),
            MaintenanceWait::Shutdown
        );
    }
    #[test]
    fn shutdown_default_and_unix_admin_lookup_are_explicit() {
        let shutdown = Shutdown::default();
        assert!(!shutdown.flag.load(Ordering::SeqCst));
        #[cfg(unix)]
        {
            let uid = current_uid().expect("Unix tests expose the current uid");
            let _ = unix_user_is_admin(uid);
            assert!(!unix_user_is_admin(u32::MAX));
        }
    }
}
