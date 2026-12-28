use crate::models::Connection;
use libloading::Library;
use snm_core::cache::LruCache;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::{CStr, CString};
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream};
use std::os::raw::{c_char, c_int, c_long, c_uint, c_void};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const DLT_NULL: c_int = 0;
const DLT_EN10MB: c_int = 1;
const DLT_RAW: c_int = 101;
const DLT_LINUX_SLL: c_int = 113;
const DLT_LINUX_SLL2: c_int = 276;
const DLT_IPV4: c_int = 228;
const DLT_IPV6: c_int = 229;
const PCAP_IF_LOOPBACK: u32 = 0x0000_0001;

// A device yields after at most 1024 immediately available packets so a
// saturated interface cannot starve shutdown checks or other selected devices.
// Packet processing is flushed in 64-packet chunks to keep the shared capture
// state lock hold bounded; this is a fairness bound, not a rate target.
const CAPTURE_DRAIN_PACKETS_PER_DEVICE: usize = 1024;
const CAPTURE_PROCESS_BATCH_PACKETS: usize = 64;
const CAPTURE_CONTROL_WAIT_TIMEOUT: Duration = Duration::from_millis(250);
const CAPTURE_FALLBACK_WAIT_TIMEOUT: Duration = Duration::from_millis(100);
#[allow(dead_code)]
const CAPTURE_HELPER_PROTOCOL_VERSION: u8 = 2;
const CAPTURE_HELPER_TOKEN_BYTES: usize = 32;
const CAPTURE_HELPER_TOKEN_TIMEOUT: Duration = Duration::from_secs(2);
const CAPTURE_SNAPSHOT_LENGTH: c_int = 2048;
const CAPTURE_PROMISCUOUS: c_int = 0;
const CAPTURE_TIMEOUT_MS: c_int = 100;
const MACOS_CAPTURE_BUFFER_BYTES: c_int = 2 * 1024 * 1024;

type PcapT = c_void;
type OpenLive = unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> *mut PcapT;
type Create = unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut PcapT;
type SetInt = unsafe extern "C" fn(*mut PcapT, c_int) -> c_int;
type Activate = unsafe extern "C" fn(*mut PcapT) -> c_int;
type Close = unsafe extern "C" fn(*mut PcapT);
type DataLink = unsafe extern "C" fn(*mut PcapT) -> c_int;
type SetNonBlock = unsafe extern "C" fn(*mut PcapT, c_int, *mut c_char) -> c_int;
type NextEx = unsafe extern "C" fn(*mut PcapT, *mut *mut PcapPacketHeader, *mut *const u8) -> c_int;
type GetErr = unsafe extern "C" fn(*mut PcapT) -> *const c_char;
type FindAllDevs = unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
type FreeAllDevs = unsafe extern "C" fn(*mut PcapIf);
type LibVersion = unsafe extern "C" fn() -> *const c_char;
type PcapStatsFn = unsafe extern "C" fn(*mut PcapT, *mut PcapStat) -> c_int;
#[cfg(not(target_os = "windows"))]
type GetSelectableFd = unsafe extern "C" fn(*mut PcapT) -> c_int;
#[cfg(not(target_os = "windows"))]
type GetRequiredSelectTimeout = unsafe extern "C" fn(*mut PcapT) -> *const libc::timeval;
#[cfg(target_os = "windows")]
type GetEvent = unsafe extern "C" fn(*mut PcapT) -> windows_sys::Win32::Foundation::HANDLE;

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut c_void,
    flags: c_uint,
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct PcapPacketHeader {
    ts_sec: c_long,
    ts_usec: c_long,
    caplen: c_uint,
    len: c_uint,
}

#[cfg(not(target_os = "windows"))]
#[repr(C)]
struct PcapPacketHeader {
    ts_sec: c_long,
    ts_usec: c_long,
    caplen: c_uint,
    len: c_uint,
}

#[cfg(not(target_os = "windows"))]
#[repr(C)]
#[derive(Default)]
struct PcapStat {
    ps_recv: c_uint,
    ps_drop: c_uint,
    ps_ifdrop: c_uint,
}

#[cfg(target_os = "windows")]
#[repr(C)]
#[derive(Default)]
struct PcapStat {
    ps_recv: c_uint,
    ps_drop: c_uint,
    ps_ifdrop: c_uint,
    ps_capt: c_uint,
    ps_sent: c_uint,
    ps_netdrop: c_uint,
}

struct PcapLibrary {
    _lib: Library,
    open_live: OpenLive,
    create: Option<Create>,
    set_snaplen: Option<SetInt>,
    set_promisc: Option<SetInt>,
    set_timeout: Option<SetInt>,
    set_buffer_size: Option<SetInt>,
    activate: Option<Activate>,
    close: Close,
    datalink: DataLink,
    setnonblock: SetNonBlock,
    next_ex: NextEx,
    geterr: GetErr,
    findalldevs: FindAllDevs,
    freealldevs: FreeAllDevs,
    libversion: LibVersion,
    stats: Option<PcapStatsFn>,
    #[cfg(not(target_os = "windows"))]
    get_selectable_fd: Option<GetSelectableFd>,
    #[cfg(not(target_os = "windows"))]
    get_required_select_timeout: Option<GetRequiredSelectTimeout>,
    #[cfg(target_os = "windows")]
    getevent: Option<GetEvent>,
}

impl PcapLibrary {
    fn load() -> Result<Self, String> {
        let names: &[&str] = if cfg!(target_os = "windows") {
            &["wpcap.dll"]
        } else if cfg!(target_os = "macos") {
            &["/usr/lib/libpcap.A.dylib", "libpcap.dylib"]
        } else {
            &["libpcap.so.0.8", "libpcap.so.0", "libpcap.so"]
        };
        let mut errors = Vec::new();
        for name in names {
            match unsafe { Library::new(*name) } {
                Ok(lib) => return unsafe { Self::from_library(lib) },
                Err(error) => errors.push(format!("{name}: {error}")),
            }
        }
        let hint = if cfg!(target_os = "windows") {
            "Install Npcap with WinPcap API-compatible mode."
        } else if cfg!(target_os = "macos") {
            "macOS normally includes libpcap; check system integrity and permissions."
        } else {
            "Install the libpcap runtime package."
        };
        Err(format!(
            "packet capture library not found ({}). {hint}",
            errors.join("; ")
        ))
    }

    unsafe fn from_library(lib: Library) -> Result<Self, String> {
        unsafe fn symbol<T: Copy>(lib: &Library, name: &[u8]) -> Result<T, String> {
            unsafe { lib.get::<T>(name) }
                .map(|symbol| *symbol)
                .map_err(|error| format!("missing {}: {error}", String::from_utf8_lossy(name)))
        }
        unsafe fn optional_symbol<T: Copy>(lib: &Library, name: &[u8]) -> Option<T> {
            unsafe { lib.get::<T>(name) }.ok().map(|symbol| *symbol)
        }
        Ok(Self {
            open_live: unsafe { symbol(&lib, b"pcap_open_live\0") }?,
            create: unsafe { optional_symbol(&lib, b"pcap_create\0") },
            set_snaplen: unsafe { optional_symbol(&lib, b"pcap_set_snaplen\0") },
            set_promisc: unsafe { optional_symbol(&lib, b"pcap_set_promisc\0") },
            set_timeout: unsafe { optional_symbol(&lib, b"pcap_set_timeout\0") },
            set_buffer_size: unsafe { optional_symbol(&lib, b"pcap_set_buffer_size\0") },
            activate: unsafe { optional_symbol(&lib, b"pcap_activate\0") },
            close: unsafe { symbol(&lib, b"pcap_close\0") }?,
            datalink: unsafe { symbol(&lib, b"pcap_datalink\0") }?,
            setnonblock: unsafe { symbol(&lib, b"pcap_setnonblock\0") }?,
            next_ex: unsafe { symbol(&lib, b"pcap_next_ex\0") }?,
            geterr: unsafe { symbol(&lib, b"pcap_geterr\0") }?,
            findalldevs: unsafe { symbol(&lib, b"pcap_findalldevs\0") }?,
            freealldevs: unsafe { symbol(&lib, b"pcap_freealldevs\0") }?,
            libversion: unsafe { symbol(&lib, b"pcap_lib_version\0") }?,
            stats: unsafe { optional_symbol(&lib, b"pcap_stats\0") },
            #[cfg(not(target_os = "windows"))]
            get_selectable_fd: unsafe { optional_symbol(&lib, b"pcap_get_selectable_fd\0") },
            #[cfg(not(target_os = "windows"))]
            get_required_select_timeout: unsafe {
                optional_symbol(&lib, b"pcap_get_required_select_timeout\0")
            },
            #[cfg(target_os = "windows")]
            getevent: unsafe { optional_symbol(&lib, b"pcap_getevent\0") },
            _lib: lib,
        })
    }

    fn version(&self) -> String {
        unsafe {
            let ptr = (self.libversion)();
            if ptr.is_null() {
                "libpcap".into()
            } else {
                CStr::from_ptr(ptr).to_string_lossy().into_owned()
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct PcapStatSnapshot {
    received: u64,
    dropped: u64,
    interface_dropped: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CaptureHostPlatform {
    Linux,
    Macos,
    Windows,
    Other,
}

fn host_capture_platform() -> CaptureHostPlatform {
    if cfg!(target_os = "macos") {
        CaptureHostPlatform::Macos
    } else if cfg!(target_os = "windows") {
        CaptureHostPlatform::Windows
    } else if cfg!(target_os = "linux") {
        CaptureHostPlatform::Linux
    } else {
        CaptureHostPlatform::Other
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CaptureOpenConfiguration {
    snapshot_length: c_int,
    promiscuous: c_int,
    timeout_ms: c_int,
    buffer_size_bytes: Option<c_int>,
}

impl CaptureOpenConfiguration {
    fn uses_configured_activation(self) -> bool {
        self.buffer_size_bytes.is_some()
    }
}

fn capture_open_configuration(platform: CaptureHostPlatform) -> CaptureOpenConfiguration {
    CaptureOpenConfiguration {
        snapshot_length: CAPTURE_SNAPSHOT_LENGTH,
        promiscuous: CAPTURE_PROMISCUOUS,
        timeout_ms: CAPTURE_TIMEOUT_MS,
        buffer_size_bytes: match platform {
            CaptureHostPlatform::Macos => Some(MACOS_CAPTURE_BUFFER_BYTES),
            CaptureHostPlatform::Linux
            | CaptureHostPlatform::Windows
            | CaptureHostPlatform::Other => None,
        },
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CaptureActivationStep {
    SetSnapshotLength(c_int),
    SetPromiscuous(c_int),
    SetTimeoutMs(c_int),
    SetBufferSizeBytes(c_int),
    Activate,
}

fn capture_activation_steps(config: CaptureOpenConfiguration) -> Vec<CaptureActivationStep> {
    let mut steps = vec![
        CaptureActivationStep::SetSnapshotLength(config.snapshot_length),
        CaptureActivationStep::SetPromiscuous(config.promiscuous),
        CaptureActivationStep::SetTimeoutMs(config.timeout_ms),
    ];
    if let Some(buffer_size) = config.buffer_size_bytes {
        steps.push(CaptureActivationStep::SetBufferSizeBytes(buffer_size));
    }
    steps.push(CaptureActivationStep::Activate);
    steps
}

fn apply_capture_activation_steps<T>(
    handle: &T,
    steps: &[CaptureActivationStep],
    mut apply_step: impl FnMut(&T, CaptureActivationStep) -> Result<(), String>,
) -> Result<(), String> {
    for step in steps.iter().copied() {
        apply_step(handle, step)?;
    }
    Ok(())
}

fn configure_capture_before_activation<T>(
    handle: T,
    steps: &[CaptureActivationStep],
    apply_step: impl FnMut(&T, CaptureActivationStep) -> Result<(), String>,
    close: impl FnOnce(&T),
) -> Result<T, String> {
    if let Err(error) = apply_capture_activation_steps(&handle, steps, apply_step) {
        close(&handle);
        Err(error)
    } else {
        Ok(handle)
    }
}

const CONFIGURED_CAPTURE_SYMBOLS: [&str; 6] = [
    "pcap_create",
    "pcap_set_snaplen",
    "pcap_set_promisc",
    "pcap_set_timeout",
    "pcap_set_buffer_size",
    "pcap_activate",
];

fn missing_configured_capture_symbols(
    mut is_available: impl FnMut(&str) -> bool,
) -> Vec<&'static str> {
    CONFIGURED_CAPTURE_SYMBOLS
        .iter()
        .copied()
        .filter(|name| !is_available(name))
        .collect()
}

struct ConfiguredCaptureApi {
    create: Create,
    set_snaplen: SetInt,
    set_promisc: SetInt,
    set_timeout: SetInt,
    set_buffer_size: SetInt,
    activate: Activate,
}

impl ConfiguredCaptureApi {
    fn load(lib: &PcapLibrary, device: &str) -> Result<Self, String> {
        let missing = missing_configured_capture_symbols(|name| match name {
            "pcap_create" => lib.create.is_some(),
            "pcap_set_snaplen" => lib.set_snaplen.is_some(),
            "pcap_set_promisc" => lib.set_promisc.is_some(),
            "pcap_set_timeout" => lib.set_timeout.is_some(),
            "pcap_set_buffer_size" => lib.set_buffer_size.is_some(),
            "pcap_activate" => lib.activate.is_some(),
            _ => false,
        });
        if !missing.is_empty() {
            return Err(format!(
                "{device}: libpcap does not provide the activation APIs required for the platform capture configuration: {}",
                missing.join(", ")
            ));
        }
        Ok(Self {
            create: lib.create.expect("pcap_create availability checked"),
            set_snaplen: lib
                .set_snaplen
                .expect("pcap_set_snaplen availability checked"),
            set_promisc: lib
                .set_promisc
                .expect("pcap_set_promisc availability checked"),
            set_timeout: lib
                .set_timeout
                .expect("pcap_set_timeout availability checked"),
            set_buffer_size: lib
                .set_buffer_size
                .expect("pcap_set_buffer_size availability checked"),
            activate: lib.activate.expect("pcap_activate availability checked"),
        })
    }
}

fn pcap_handle_error_text(lib: &PcapLibrary, ptr: *mut PcapT, fallback: &str) -> String {
    let error_ptr = unsafe { (lib.geterr)(ptr) };
    if error_ptr.is_null() {
        return fallback.to_string();
    }
    let text = unsafe { CStr::from_ptr(error_ptr) }
        .to_string_lossy()
        .trim()
        .to_string();
    if text.is_empty() {
        fallback.to_string()
    } else {
        text
    }
}

fn capture_activation_step_name(step: CaptureActivationStep) -> &'static str {
    match step {
        CaptureActivationStep::SetSnapshotLength(_) => "pcap_set_snaplen",
        CaptureActivationStep::SetPromiscuous(_) => "pcap_set_promisc",
        CaptureActivationStep::SetTimeoutMs(_) => "pcap_set_timeout",
        CaptureActivationStep::SetBufferSizeBytes(_) => "pcap_set_buffer_size",
        CaptureActivationStep::Activate => "pcap_activate",
    }
}

fn capture_activation_step_failed(step: CaptureActivationStep, result: c_int) -> bool {
    if matches!(step, CaptureActivationStep::Activate) {
        result < 0
    } else {
        result != 0
    }
}

fn apply_capture_activation_step(
    lib: &PcapLibrary,
    api: &ConfiguredCaptureApi,
    ptr: *mut PcapT,
    step: CaptureActivationStep,
) -> Result<(), String> {
    let result = match step {
        CaptureActivationStep::SetSnapshotLength(value) => unsafe { (api.set_snaplen)(ptr, value) },
        CaptureActivationStep::SetPromiscuous(value) => unsafe { (api.set_promisc)(ptr, value) },
        CaptureActivationStep::SetTimeoutMs(value) => unsafe { (api.set_timeout)(ptr, value) },
        CaptureActivationStep::SetBufferSizeBytes(value) => unsafe {
            (api.set_buffer_size)(ptr, value)
        },
        CaptureActivationStep::Activate => unsafe { (api.activate)(ptr) },
    };
    if capture_activation_step_failed(step, result) {
        let name = capture_activation_step_name(step);
        Err(format!(
            "{name} failed: {}",
            pcap_handle_error_text(lib, ptr, "libpcap did not provide an error message")
        ))
    } else {
        Ok(())
    }
}

struct PcapHandle<'a> {
    lib: &'a PcapLibrary,
    ptr: *mut PcapT,
    datalink: c_int,
    device: String,
}

impl<'a> PcapHandle<'a> {
    fn open(lib: &'a PcapLibrary, device: &str) -> Result<Self, String> {
        let name =
            CString::new(device).map_err(|_| format!("invalid capture device name {device}"))?;
        let configuration = capture_open_configuration(host_capture_platform());
        let ptr = if configuration.uses_configured_activation() {
            Self::open_configured(lib, device, &name, configuration)?
        } else {
            let mut errbuf = [0 as c_char; 256];
            let ptr = unsafe {
                (lib.open_live)(
                    name.as_ptr(),
                    configuration.snapshot_length,
                    configuration.promiscuous,
                    configuration.timeout_ms,
                    errbuf.as_mut_ptr(),
                )
            };
            if ptr.is_null() {
                return Err(format!("{device}: {}", errbuf_text(&errbuf)));
            }
            ptr
        };
        let mut nonblock_err = [0 as c_char; 256];
        let nonblock_result = unsafe { (lib.setnonblock)(ptr, 1, nonblock_err.as_mut_ptr()) };
        if nonblock_result != 0 {
            let detail = errbuf_text(&nonblock_err);
            unsafe { (lib.close)(ptr) };
            return Err(format!(
                "{device}: could not enable non-blocking capture mode: {}",
                if detail.is_empty() {
                    "pcap_setnonblock failed"
                } else {
                    detail.as_str()
                }
            ));
        }
        let datalink = unsafe { (lib.datalink)(ptr) };
        Ok(Self {
            lib,
            ptr,
            datalink,
            device: device.to_string(),
        })
    }

    fn open_configured(
        lib: &PcapLibrary,
        device: &str,
        name: &CStr,
        configuration: CaptureOpenConfiguration,
    ) -> Result<*mut PcapT, String> {
        let api = ConfiguredCaptureApi::load(lib, device)?;
        let mut errbuf = [0 as c_char; 256];
        let ptr = unsafe { (api.create)(name.as_ptr(), errbuf.as_mut_ptr()) };
        if ptr.is_null() {
            return Err(format!("{device}: {}", errbuf_text(&errbuf)));
        }
        let steps = capture_activation_steps(configuration);
        configure_capture_before_activation(
            ptr,
            &steps,
            |handle, step| apply_capture_activation_step(lib, &api, *handle, step),
            |handle| unsafe { (lib.close)(*handle) },
        )
        .map_err(|error| format!("{device}: {error}"))
    }

    #[cfg(not(target_os = "windows"))]
    fn selectable_fd(&self) -> c_int {
        self.lib
            .get_selectable_fd
            .map(|get_selectable_fd| unsafe { get_selectable_fd(self.ptr) })
            .unwrap_or(-1)
    }

    #[cfg(not(target_os = "windows"))]
    fn required_select_timeout(&self) -> Option<Duration> {
        let get_required = self.lib.get_required_select_timeout?;
        let ptr = unsafe { get_required(self.ptr) };
        if ptr.is_null() {
            return None;
        }
        let value = unsafe { &*ptr };
        if value.tv_sec < 0 || value.tv_usec < 0 {
            return None;
        }
        Some(Duration::new(
            value.tv_sec as u64,
            (value.tv_usec.clamp(0, 999_999) as u32) * 1000,
        ))
    }

    #[cfg(target_os = "windows")]
    fn event_handle(&self) -> Option<windows_sys::Win32::Foundation::HANDLE> {
        self.lib
            .getevent
            .map(|getevent| unsafe { getevent(self.ptr) })
            .filter(|handle| !handle.is_null())
    }

    fn stats(&self) -> Option<PcapStatSnapshot> {
        let stats_fn = self.lib.stats?;
        let mut raw = PcapStat::default();
        if unsafe { stats_fn(self.ptr, &mut raw) } != 0 {
            return None;
        }
        Some(PcapStatSnapshot {
            received: raw.ps_recv as u64,
            dropped: raw.ps_drop as u64,
            interface_dropped: raw.ps_ifdrop as u64,
        })
    }

    fn next_packet(&self) -> Result<Option<Vec<u8>>, String> {
        let mut header: *mut PcapPacketHeader = std::ptr::null_mut();
        let mut data: *const u8 = std::ptr::null();
        let result = unsafe { (self.lib.next_ex)(self.ptr, &mut header, &mut data) };
        match result {
            1 => {
                if header.is_null() || data.is_null() {
                    return Ok(None);
                }
                let caplen = unsafe { (*header).caplen } as usize;
                if caplen == 0 || caplen > 16 * 1024 * 1024 {
                    return Ok(None);
                }
                Ok(Some(
                    unsafe { std::slice::from_raw_parts(data, caplen) }.to_vec(),
                ))
            }
            0 => Ok(None),
            -2 => Ok(None),
            _ => {
                let message = unsafe {
                    let ptr = (self.lib.geterr)(self.ptr);
                    if ptr.is_null() {
                        "unknown capture error".into()
                    } else {
                        CStr::from_ptr(ptr).to_string_lossy().into_owned()
                    }
                };
                Err(format!("{}: {message}", self.device))
            }
        }
    }
}

impl Drop for PcapHandle<'_> {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { (self.lib.close)(self.ptr) };
        }
    }
}

fn errbuf_text(errbuf: &[c_char]) -> String {
    unsafe { CStr::from_ptr(errbuf.as_ptr()) }
        .to_string_lossy()
        .trim()
        .to_string()
}

#[derive(Clone, Debug, Default)]
pub struct ByteCounts {
    pub rx: u64,
    pub tx: u64,
}

#[derive(Clone, Debug, Default)]
pub struct FlowMetadata {
    pub http_host: String,
    pub user_agent: String,
    pub tls_sni: String,
}

#[derive(Clone, Debug)]
pub struct PassiveDnsEntry {
    pub name: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug)]
struct SocketIdentity {
    key: String,
    app: String,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FlowKey {
    proto: u8,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
}

const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLOW_LIMIT: usize = 2048;
const TCP_FLOW_IDLE_SECS: u64 = 300;
const CAPTURE_CONN_STATE_ENTRIES: usize = 8192;
const CAPTURE_APP_STATE_ENTRIES: usize = 1024;
const PASSIVE_DNS_ENTRIES: usize = 4096;
const CAPTURE_MAINTENANCE_SECS: u64 = 300;
const TCP_STREAM_PREFIX_LIMIT: usize = 16 * 1024;
const TCP_STREAM_BUFFERED_BYTES: usize = 16 * 1024;
const TCP_STREAM_BUFFERED_SEGMENTS: usize = 16;
const TCP_STREAM_MAX_DNS_MESSAGES: usize = 64;

/// Reassembles the initial contiguous byte prefix of one TCP direction so
/// metadata parsers see complete protocol units even when the sender split or
/// reordered segments. All buffers are strictly bounded; a direction stops
/// consuming memory as soon as its content is resolved or decisively
/// unparseable.
#[derive(Default)]
struct TcpDirectionReassembly {
    base_seq: Option<u32>,
    /// True when the prefix is anchored at the stream start by an observed
    /// SYN. Only then may an incompatible prefix decide the direction dead;
    /// otherwise an out-of-order or mid-capture first segment could make the
    /// real stream start unrecoverable.
    anchored: bool,
    assembled: Vec<u8>,
    buffered: BTreeMap<u32, Vec<u8>>,
    buffered_bytes: usize,
    done: bool,
}

impl TcpDirectionReassembly {
    fn feed(&mut self, seq: u32, syn: bool, payload: &[u8]) {
        if self.done {
            return;
        }
        let data_seq = if syn { seq.wrapping_add(1) } else { seq };
        if self.base_seq.is_none() {
            self.base_seq = Some(data_seq);
            self.anchored = syn;
        }
        if payload.is_empty() {
            return;
        }
        if !self.insert_segment(data_seq, payload) {
            // A gap segment we cannot buffer means the prefix can never become
            // contiguous again; stop tracking instead of growing unboundedly.
            self.finish();
            return;
        }
        self.drain_buffered();
        if self.assembled.len() > TCP_STREAM_PREFIX_LIMIT {
            self.assembled.truncate(TCP_STREAM_PREFIX_LIMIT);
        }
    }

    /// Places one segment into the contiguous prefix or the bounded
    /// out-of-order buffer. Returns false when buffering limits are exceeded.
    fn insert_segment(&mut self, seq: u32, payload: &[u8]) -> bool {
        let base = self.base_seq.unwrap_or(seq);
        let end = base.wrapping_add(self.assembled.len() as u32);
        let head_gap = base.wrapping_sub(seq) as i32;
        let tail_gap = seq.wrapping_sub(end) as i32;
        if head_gap > 0 {
            // Starts before the known prefix: extend backwards when this
            // segment reaches the current base, otherwise buffer it so a
            // later bridge segment can still connect it.
            let missing = head_gap as usize;
            if missing <= payload.len() {
                let mut merged = Vec::with_capacity(missing + self.assembled.len());
                merged.extend_from_slice(&payload[..missing]);
                merged.append(&mut self.assembled);
                self.assembled = merged;
                self.base_seq = Some(seq);
                true
            } else {
                self.buffer_segment(seq, payload)
            }
        } else if tail_gap > 0 {
            self.buffer_segment(seq, payload)
        } else {
            let offset = seq.wrapping_sub(base) as usize;
            let skip = self.assembled.len().saturating_sub(offset);
            if skip < payload.len() {
                self.assembled.extend_from_slice(&payload[skip..]);
            }
            true
        }
    }

    fn buffer_segment(&mut self, seq: u32, payload: &[u8]) -> bool {
        if self.buffered.len() >= TCP_STREAM_BUFFERED_SEGMENTS
            || self.buffered_bytes.saturating_add(payload.len()) > TCP_STREAM_BUFFERED_BYTES
        {
            return false;
        }
        if let std::collections::btree_map::Entry::Vacant(entry) = self.buffered.entry(seq) {
            self.buffered_bytes += payload.len();
            entry.insert(payload.to_vec());
        }
        true
    }

    fn unbuffer(&mut self, seq: u32) -> Option<Vec<u8>> {
        let segment = self.buffered.remove(&seq)?;
        self.buffered_bytes = self.buffered_bytes.saturating_sub(segment.len());
        Some(segment)
    }

    /// Repeatedly extends the contiguous prefix from buffered segments, in
    /// both directions, and drops segments that are now fully covered.
    fn drain_buffered(&mut self) {
        loop {
            let base = self.base_seq.unwrap_or_default();
            let end = base.wrapping_add(self.assembled.len() as u32);
            let mut extend_head = None;
            let mut extend_tail = None;
            let mut stale = Vec::new();
            for (&seg_seq, segment) in self.buffered.iter() {
                let seg_end = seg_seq.wrapping_add(segment.len() as u32);
                if (seg_seq.wrapping_sub(base) as i32) < 0
                    && (seg_end.wrapping_sub(base) as i32) >= 0
                {
                    extend_head = Some(seg_seq);
                    break;
                }
                if (seg_seq.wrapping_sub(end) as i32) <= 0 && (seg_end.wrapping_sub(end) as i32) > 0
                {
                    extend_tail = Some(seg_seq);
                    break;
                }
                if (seg_seq.wrapping_sub(base) as i32) >= 0
                    && (seg_end.wrapping_sub(end) as i32) <= 0
                {
                    stale.push(seg_seq);
                }
            }
            if let Some(seg_seq) = extend_head {
                let Some(segment) = self.unbuffer(seg_seq) else {
                    break;
                };
                let missing = base.wrapping_sub(seg_seq) as usize;
                let mut merged = Vec::with_capacity(missing + self.assembled.len());
                merged.extend_from_slice(&segment[..missing]);
                merged.append(&mut self.assembled);
                self.assembled = merged;
                self.base_seq = Some(seg_seq);
                continue;
            }
            if let Some(seg_seq) = extend_tail {
                let Some(segment) = self.unbuffer(seg_seq) else {
                    break;
                };
                let skip = end.wrapping_sub(seg_seq) as usize;
                if skip < segment.len() {
                    self.assembled.extend_from_slice(&segment[skip..]);
                }
                continue;
            }
            for seg_seq in stale {
                self.unbuffer(seg_seq);
            }
            break;
        }
    }

    fn finish(&mut self) {
        self.done = true;
        self.assembled = Vec::new();
        self.buffered = BTreeMap::new();
        self.buffered_bytes = 0;
    }
}

#[derive(Default)]
struct TcpFlowState {
    outgoing: TcpDirectionReassembly,
    incoming: TcpDirectionReassembly,
    last_seen: u64,
}

pub struct CaptureState {
    pub status: String,
    /// Explicit capture availability evidence for review wiring. `None` means
    /// startup or an in-progress permission prompt has not produced a terminal
    /// availability answer yet; it is never treated as a positive failure.
    pub capture_active: Option<bool>,
    pub library_version: String,
    pub devices: Vec<String>,
    pub packets: u64,
    pub matched_packets: u64,
    pub dns_answers: u64,
    pub wait_mode: String,
    pub kernel_stats_available: bool,
    pub kernel_received: u64,
    pub kernel_dropped: u64,
    pub kernel_interface_dropped: u64,
    sockets_exact: HashMap<FlowKey, SocketIdentity>,
    sockets_local: HashMap<(u8, u16), Vec<SocketIdentity>>,
    pub conn_bytes: LruCache<String, ByteCounts>,
    pub app_bytes: HashMap<String, ByteCounts>,
    pub conn_metadata: LruCache<String, FlowMetadata>,
    pub conn_minute_activity: LruCache<String, HashMap<u64, ByteCounts>>,
    pub passive_dns: LruCache<IpAddr, PassiveDnsEntry>,
    tcp_flows: HashMap<FlowKey, TcpFlowState>,
    pub anomalies: VecDeque<String>,
    last_maintenance_unix: u64,
    anomaly_keys: HashSet<String>,
    privileged_prompt_blocked: bool,
}

impl Default for CaptureState {
    fn default() -> Self {
        Self {
            status: String::new(),
            capture_active: None,
            library_version: String::new(),
            devices: Vec::new(),
            packets: 0,
            matched_packets: 0,
            dns_answers: 0,
            wait_mode: String::new(),
            kernel_stats_available: false,
            kernel_received: 0,
            kernel_dropped: 0,
            kernel_interface_dropped: 0,
            sockets_exact: HashMap::new(),
            sockets_local: HashMap::new(),
            conn_bytes: LruCache::new(CAPTURE_CONN_STATE_ENTRIES),
            app_bytes: HashMap::new(),
            conn_metadata: LruCache::new(CAPTURE_CONN_STATE_ENTRIES),
            conn_minute_activity: LruCache::new(CAPTURE_CONN_STATE_ENTRIES),
            passive_dns: LruCache::new(PASSIVE_DNS_ENTRIES),
            tcp_flows: HashMap::new(),
            anomalies: VecDeque::new(),
            anomaly_keys: HashSet::new(),
            privileged_prompt_blocked: false,
            last_maintenance_unix: 0,
        }
    }
}

pub type SharedCaptureState = Arc<Mutex<CaptureState>>;

pub fn new_shared_state() -> SharedCaptureState {
    Arc::new(Mutex::new(CaptureState {
        status: "Capture is starting…".into(),
        ..CaptureState::default()
    }))
}

fn lock_state(state: &SharedCaptureState) -> std::sync::MutexGuard<'_, CaptureState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn capture_lru_entry<'a, V: Default>(cache: &'a mut LruCache<String, V>, key: &str) -> &'a mut V {
    if !cache.contains_key(key) {
        cache.insert(key.to_string(), V::default());
    }
    cache.get_mut(key).expect("capture cache entry inserted")
}

fn set_status(state: &SharedCaptureState, status: impl Into<String>, capture_active: Option<bool>) {
    let mut guard = lock_state(state);
    guard.status = status.into();
    guard.capture_active = capture_active;
}

pub fn update_socket_map(state: &SharedCaptureState, rows: &HashMap<String, Connection>) {
    let mut exact = HashMap::new();
    let mut local: HashMap<(u8, u16), Vec<SocketIdentity>> = HashMap::new();
    for conn in rows.values() {
        let proto = match conn.proto.as_str() {
            "TCP" => 6,
            "UDP" => 17,
            _ => continue,
        };
        if conn.local_port == 0 {
            continue;
        }
        let identity = SocketIdentity {
            key: conn.key.clone(),
            app: conn.app.clone(),
        };
        let local_entry = local.entry((proto, conn.local_port)).or_default();
        if !local_entry.iter().any(|item| item.key == identity.key) {
            local_entry.push(identity.clone());
        }
        let (Ok(local_ip), Ok(remote_ip)) = (
            conn.local_ip.parse::<IpAddr>(),
            conn.remote_ip.parse::<IpAddr>(),
        ) else {
            continue;
        };
        if conn.remote_port == 0 || local_ip.is_unspecified() {
            continue;
        }
        exact.insert(
            FlowKey {
                proto,
                local_ip,
                local_port: conn.local_port,
                remote_ip,
                remote_port: conn.remote_port,
            },
            identity,
        );
    }
    let mut guard = lock_state(state);
    guard.sockets_exact = exact;
    guard.sockets_local = local;
    // Metadata is only display/correlation state for live rows. Byte and
    // minute counters instead stay in their bounded LRU caches for a churn-
    // bounded tail so scorecard/zoom evidence does not disappear the instant a
    // socket closes.
    guard.conn_metadata.retain(|key, _| rows.contains_key(key));
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct DrainOutcome {
    packets: usize,
    hit_fairness_bound: bool,
}

fn drain_available<T, E>(
    fairness_bound: usize,
    mut next: impl FnMut() -> Result<Option<T>, E>,
    mut consume: impl FnMut(T) -> Result<(), E>,
) -> Result<DrainOutcome, E> {
    let mut packets = 0usize;
    while packets < fairness_bound {
        let Some(packet) = next()? else {
            return Ok(DrainOutcome {
                packets,
                hit_fairness_bound: false,
            });
        };
        packets += 1;
        consume(packet)?;
    }
    Ok(DrainOutcome {
        packets,
        hit_fairness_bound: true,
    })
}

#[cfg(not(target_os = "windows"))]
fn capture_wait_timeout(handles: &[PcapHandle<'_>], preferred: Duration) -> Duration {
    let mut timeout = preferred;
    for handle in handles {
        if let Some(required) = handle.required_select_timeout() {
            let required = if required.is_zero() {
                Duration::from_millis(1)
            } else {
                required
            };
            timeout = timeout.min(required);
        }
    }
    timeout.max(Duration::from_millis(1))
}

#[cfg(not(target_os = "windows"))]
fn wait_capture_handles(handles: &[PcapHandle<'_>], preferred: Duration) {
    let timeout = capture_wait_timeout(handles, preferred);
    let mut fds = Vec::with_capacity(handles.len());
    for handle in handles {
        let fd = handle.selectable_fd();
        if fd >= 0 {
            fds.push(libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
        }
    }
    if fds.is_empty() {
        std::thread::sleep(timeout.min(CAPTURE_FALLBACK_WAIT_TIMEOUT));
        return;
    }
    let millis = timeout.as_millis().clamp(1, c_int::MAX as u128) as c_int;
    let _ = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
}

#[cfg(target_os = "windows")]
fn wait_capture_handles(handles: &[PcapHandle<'_>], preferred: Duration) {
    let events = handles
        .iter()
        .filter_map(PcapHandle::event_handle)
        .take(64)
        .collect::<Vec<_>>();
    if events.is_empty() {
        std::thread::sleep(preferred.min(CAPTURE_FALLBACK_WAIT_TIMEOUT));
        return;
    }
    let millis = preferred.as_millis().clamp(1, u32::MAX as u128) as u32;
    let _ = unsafe {
        windows_sys::Win32::System::Threading::WaitForMultipleObjects(
            events.len() as u32,
            events.as_ptr(),
            0,
            millis,
        )
    };
}

#[cfg(not(target_os = "windows"))]
fn capture_wait_mode(handles: &[PcapHandle<'_>]) -> &'static str {
    let selectable = handles
        .iter()
        .filter(|handle| handle.selectable_fd() >= 0)
        .count();
    if selectable == handles.len() {
        "poll on capture descriptors"
    } else if selectable > 0 {
        "partial descriptor poll with bounded timeout"
    } else if handles
        .iter()
        .any(|handle| handle.required_select_timeout().is_some())
    {
        "libpcap required-timeout fallback"
    } else {
        "100 ms non-event fallback"
    }
}

#[cfg(target_os = "windows")]
fn capture_wait_mode(handles: &[PcapHandle<'_>]) -> &'static str {
    let events = handles
        .iter()
        .filter(|handle| handle.event_handle().is_some())
        .count();
    if events == handles.len() {
        "Windows capture event wait"
    } else if events > 0 {
        "partial capture event wait with bounded timeout"
    } else {
        "100 ms non-event fallback"
    }
}

fn publish_kernel_stats(state: &SharedCaptureState, handles: &[PcapHandle<'_>]) {
    if handles.is_empty() {
        return;
    }
    let mut received = 0u64;
    let mut dropped = 0u64;
    let mut interface_dropped = 0u64;
    for handle in handles {
        let Some(stats) = handle.stats() else {
            lock_state(state).kernel_stats_available = false;
            return;
        };
        received = received.saturating_add(stats.received);
        dropped = dropped.saturating_add(stats.dropped);
        interface_dropped = interface_dropped.saturating_add(stats.interface_dropped);
    }
    let mut guard = lock_state(state);
    guard.kernel_stats_available = true;
    guard.kernel_received = received;
    guard.kernel_dropped = dropped;
    guard.kernel_interface_dropped = interface_dropped;
}

pub fn start_capture_worker(control: Arc<crate::ControlState>, state: SharedCaptureState) {
    std::thread::Builder::new()
        .name("spacenetmon-capture".into())
        .spawn(move || capture_loop(control, state))
        .ok();
}

fn capture_loop(control: Arc<crate::ControlState>, state: SharedCaptureState) {
    loop {
        let revision = control.capture_revision();
        if !control
            .capture_enabled
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            lock_state(&state).privileged_prompt_blocked = false;
            set_status(
                &state,
                "Capture disabled in Settings — socket-table monitoring remains active",
                Some(false),
            );
            control.wait_for_capture_change(revision, None);
            continue;
        }
        let library = match PcapLibrary::load() {
            Ok(library) => library,
            Err(error) => {
                set_status(
                    &state,
                    format!("Capture unavailable — {error}"),
                    Some(false),
                );
                control.wait_for_capture_change(revision, Some(Duration::from_secs(5)));
                continue;
            }
        };
        if lock_state(&state).library_version.is_empty() {
            lock_state(&state).library_version = library.version();
        }
        let selection = control
            .interface
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if selection == "<none>" {
            set_status(
                &state,
                "Capture disabled because no interfaces are selected",
                Some(false),
            );
            control.wait_for_capture_change(revision, None);
            continue;
        }

        let devices = select_devices(&library, &selection);
        if devices.is_empty() {
            set_status(
                &state,
                format!(
                    "Capture waiting — no capture device matches '{}'",
                    selection.replace('\n', ", ")
                ),
                Some(false),
            );
            control.wait_for_capture_change(revision, Some(Duration::from_secs(3)));
            continue;
        }

        let mut handles = Vec::new();
        let mut errors = Vec::new();
        for device in &devices {
            match PcapHandle::open(&library, device) {
                Ok(handle) => handles.push(handle),
                Err(error) => errors.push(error),
            }
        }
        if handles.is_empty() {
            let detail = errors.into_iter().take(2).collect::<Vec<_>>().join("; ");
            if is_permission_error(&detail) && !lock_state(&state).privileged_prompt_blocked {
                match run_privileged_capture(
                    Arc::clone(&control),
                    Arc::clone(&state),
                    &selection,
                    &devices,
                ) {
                    Ok(()) => continue,
                    Err(error) => {
                        lock_state(&state).privileged_prompt_blocked = true;
                        set_status(
                            &state,
                            format!(
                                "Capture permission not granted — {error}. Turn capture off and on to try again."
                            ),
                            Some(false),
                        );
                        control.wait_for_capture_change(revision, Some(Duration::from_secs(2)));
                        continue;
                    }
                }
            }
            let guidance = if lock_state(&state).privileged_prompt_blocked {
                "The operating-system permission prompt was not completed. Turn capture off and on to try again."
            } else {
                "The operating system did not allow packet capture."
            };
            set_status(
                &state,
                format!("Capture permission unavailable — {detail}. {guidance}"),
                Some(false),
            );
            control.wait_for_capture_change(revision, Some(Duration::from_secs(5)));
            continue;
        }

        {
            let mut guard = lock_state(&state);
            guard.devices = handles.iter().map(|handle| handle.device.clone()).collect();
            guard.wait_mode = capture_wait_mode(&handles).to_string();
            guard.status = format!(
                "Capture active on {} ({})",
                guard.devices.join(", "),
                guard.wait_mode
            );
            guard.capture_active = Some(true);
            guard.kernel_stats_available = false;
            guard.kernel_received = 0;
            guard.kernel_dropped = 0;
            guard.kernel_interface_dropped = 0;
        }

        while control
            .capture_enabled
            .load(std::sync::atomic::Ordering::Relaxed)
            && control
                .interface
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
                == selection
        {
            let mut reopen = false;
            let mut hit_fairness_bound = false;
            for handle in &handles {
                let mut batch = Vec::with_capacity(CAPTURE_PROCESS_BATCH_PACKETS);
                let drained = drain_available(
                    CAPTURE_DRAIN_PACKETS_PER_DEVICE,
                    || handle.next_packet(),
                    |packet| {
                        batch.push((packet, handle.datalink));
                        if batch.len() >= CAPTURE_PROCESS_BATCH_PACKETS {
                            process_packets(&state, &batch);
                            batch.clear();
                        }
                        Ok(())
                    },
                );
                if !batch.is_empty() {
                    process_packets(&state, &batch);
                }
                match drained {
                    Ok(outcome) => {
                        hit_fairness_bound |= outcome.hit_fairness_bound;
                    }
                    Err(error) => {
                        set_status(&state, format!("Capture restarting — {error}"), None);
                        reopen = true;
                    }
                }
                if reopen {
                    break;
                }
            }
            if reopen {
                break;
            }
            publish_kernel_stats(&state, &handles);
            if !hit_fairness_bound {
                wait_capture_handles(&handles, CAPTURE_CONTROL_WAIT_TIMEOUT);
            }
        }
        drop(handles);
    }
}

fn is_permission_error(detail: &str) -> bool {
    let lower = detail.to_lowercase();
    lower.contains("permission")
        || lower.contains("not permitted")
        || lower.contains("denied")
        || lower.contains("administrator")
        || lower.contains("root")
}

fn encode_helper_devices(devices: &[String]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let joined = devices.join("\n");
    let mut output = String::with_capacity(joined.len() * 2);
    for byte in joined.as_bytes() {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn decode_helper_devices(encoded: &str) -> Result<Vec<String>, String> {
    if !encoded.len().is_multiple_of(2)
        || !encoded
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("invalid privileged-helper device encoding".into());
    }
    let mut bytes = Vec::with_capacity(encoded.len() / 2);
    for pair in encoded.as_bytes().chunks(2) {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid helper encoding".to_string())?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid helper encoding".to_string())?;
        bytes.push(((high << 4) | low) as u8);
    }
    let text = String::from_utf8(bytes).map_err(|_| "invalid helper device text".to_string())?;
    let devices = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    if devices.is_empty() {
        Err("no capture devices supplied to privileged helper".into())
    } else {
        Ok(devices)
    }
}

fn encode_helper_token(token: &[u8; CAPTURE_HELPER_TOKEN_BYTES]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(CAPTURE_HELPER_TOKEN_BYTES * 2);
    for byte in token {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn decode_helper_token(encoded: &str) -> Result<[u8; CAPTURE_HELPER_TOKEN_BYTES], String> {
    if encoded.len() != CAPTURE_HELPER_TOKEN_BYTES * 2
        || !encoded
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err("invalid privileged-helper token encoding".into());
    }
    let mut token = [0u8; CAPTURE_HELPER_TOKEN_BYTES];
    for (index, pair) in encoded.as_bytes().chunks(2).enumerate() {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid helper token encoding".to_string())?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid helper token encoding".to_string())?;
        token[index] = ((high << 4) | low) as u8;
    }
    Ok(token)
}

fn create_helper_token_file()
-> Result<(tempfile::TempPath, [u8; CAPTURE_HELPER_TOKEN_BYTES]), String> {
    let mut token = [0u8; CAPTURE_HELPER_TOKEN_BYTES];
    getrandom::fill(&mut token)
        .map_err(|error| format!("could not generate the privileged-helper token: {error}"))?;
    let encoded = encode_helper_token(&token);
    let mut file = tempfile::NamedTempFile::new()
        .map_err(|error| format!("could not create the privileged-helper token file: {error}"))?;
    file.write_all(encoded.as_bytes())
        .map_err(|error| format!("could not write the privileged-helper token file: {error}"))?;
    file.flush()
        .map_err(|error| format!("could not flush the privileged-helper token file: {error}"))?;
    Ok((file.into_temp_path(), token))
}

fn read_helper_token_file(path: &str) -> Result<[u8; CAPTURE_HELPER_TOKEN_BYTES], String> {
    let encoded = std::fs::read_to_string(path).map_err(|error| {
        format!("privileged capture helper could not read the token file: {error}")
    })?;
    decode_helper_token(&encoded)
}

fn helper_token_matches(
    actual: &[u8; CAPTURE_HELPER_TOKEN_BYTES],
    expected: &[u8; CAPTURE_HELPER_TOKEN_BYTES],
) -> bool {
    let mut difference = 0u8;
    for (actual_byte, expected_byte) in actual.iter().copied().zip(expected.iter().copied()) {
        difference |= actual_byte ^ expected_byte;
    }
    difference == 0
}

fn verify_helper_token(
    stream: &mut impl Read,
    expected: &[u8; CAPTURE_HELPER_TOKEN_BYTES],
) -> bool {
    let mut actual = [0u8; CAPTURE_HELPER_TOKEN_BYTES];
    if stream.read_exact(&mut actual).is_err() {
        return false;
    }
    helper_token_matches(&actual, expected)
}

fn restore_accepted_capture_helper_blocking(stream: &TcpStream) -> std::io::Result<()> {
    stream.set_nonblocking(false)
}

fn prepare_accepted_capture_helper(
    stream: TcpStream,
    restore_blocking: impl FnOnce(&TcpStream) -> std::io::Result<()>,
    install_read_timeout: impl FnOnce(&TcpStream) -> std::io::Result<()>,
) -> std::io::Result<TcpStream> {
    restore_blocking(&stream)?;
    install_read_timeout(&stream)?;
    Ok(stream)
}

fn prepare_accepted_capture_helper_for_handshake(stream: TcpStream) -> std::io::Result<TcpStream> {
    prepare_accepted_capture_helper(stream, restore_accepted_capture_helper_blocking, |stream| {
        stream.set_read_timeout(Some(CAPTURE_HELPER_TOKEN_TIMEOUT))
    })
}

fn write_helper_frame(stream: &mut TcpStream, datalink: u32, packet: &[u8]) -> std::io::Result<()> {
    let len = packet.len() as u32;
    stream.write_all(&datalink.to_le_bytes())?;
    stream.write_all(&len.to_le_bytes())?;
    stream.write_all(packet)?;
    stream.flush()
}

/// Runs inside the same executable after it has been started by the operating
/// system's privilege-elevation mechanism. It intentionally does not open the
/// user database or GUI; it only captures packets and forwards framed bytes to
/// the unprivileged monitor over loopback.
pub fn run_capture_helper(
    port: u16,
    encoded_devices: &str,
    token_file: &str,
) -> Result<(), String> {
    let devices = decode_helper_devices(encoded_devices)?;
    let token = read_helper_token_file(token_file)?;
    let mut stream = TcpStream::connect((IpAddr::from([127, 0, 0, 1]), port)).map_err(|error| {
        format!("privileged capture helper could not connect to the monitor: {error}")
    })?;
    stream
        .write_all(&token)
        .map_err(|error| format!("privileged capture helper could not send its token: {error}"))?;
    stream.set_nodelay(true).ok();
    let library = PcapLibrary::load()?;
    let mut handles = Vec::new();
    let mut errors = Vec::new();
    for device in &devices {
        match PcapHandle::open(&library, device) {
            Ok(handle) => handles.push(handle),
            Err(error) => errors.push(error),
        }
    }
    if handles.is_empty() {
        return Err(format!(
            "privileged capture helper could not open {}: {}",
            devices.join(", "),
            errors.join("; ")
        ));
    }
    let mut last_heartbeat = Instant::now()
        .checked_sub(Duration::from_secs(2))
        .unwrap_or_else(Instant::now);
    loop {
        let mut hit_fairness_bound = false;
        for handle in &handles {
            let mut relay_failed = false;
            let drained = drain_available(
                CAPTURE_DRAIN_PACKETS_PER_DEVICE,
                || handle.next_packet(),
                |packet| {
                    // The privileged helper relays packets over loopback. Exclude that
                    // relay connection itself so capturing "all interfaces" cannot
                    // recursively amplify its own traffic.
                    let is_relay_packet =
                        parse_packet(&packet, handle.datalink).is_some_and(|parsed| {
                            parsed.proto == 6 && (parsed.sport == port || parsed.dport == port)
                        });
                    if !is_relay_packet
                        && write_helper_frame(&mut stream, handle.datalink as u32, &packet).is_err()
                    {
                        relay_failed = true;
                        return Err("privileged helper relay closed".to_string());
                    }
                    Ok(())
                },
            );
            if relay_failed {
                return Ok(());
            }
            match drained {
                Ok(outcome) => {
                    hit_fairness_bound |= outcome.hit_fairness_bound;
                }
                Err(_) => return Err("capture device read failed in privileged helper".into()),
            }
        }
        if last_heartbeat.elapsed() >= Duration::from_secs(1) {
            if write_helper_frame(&mut stream, u32::MAX, &[]).is_err() {
                return Ok(());
            }
            last_heartbeat = Instant::now();
        }
        if !hit_fairness_bound {
            wait_capture_handles(&handles, CAPTURE_CONTROL_WAIT_TIMEOUT);
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(any(target_os = "macos", test))]
fn macos_helper_shell_command(
    exe_text: &str,
    port: u16,
    encoded_devices: &str,
    token_file: &str,
) -> String {
    format!(
        "{} --capture-helper {} {} {}",
        shell_quote(exe_text),
        port,
        encoded_devices,
        shell_quote(token_file)
    )
}

#[cfg(any(target_os = "windows", test))]
fn powershell_quote(value: &str) -> String {
    value.replace('\'', "''")
}

#[cfg(any(target_os = "windows", test))]
fn powershell_process_argument_quote(value: &str) -> String {
    format!("\"{}\"", powershell_quote(value))
}

#[cfg(any(target_os = "windows", test))]
fn windows_helper_script(
    exe_text: &str,
    port: u16,
    encoded_devices: &str,
    token_file: &str,
) -> String {
    format!(
        "Start-Process -Verb RunAs -FilePath '{}' -ArgumentList '--capture-helper','{}','{}','{}'",
        powershell_quote(exe_text),
        port,
        encoded_devices,
        powershell_process_argument_quote(token_file)
    )
}

fn spawn_privileged_helper(
    port: u16,
    encoded_devices: &str,
    token_file: &str,
) -> Result<Option<Child>, String> {
    let exe = std::env::current_exe()
        .map_err(|error| format!("could not locate the running executable: {error}"))?;
    let exe_text = exe.to_string_lossy().to_string();

    #[cfg(target_os = "linux")]
    {
        let child = Command::new("pkexec")
            .arg(&exe_text)
            .arg("--capture-helper")
            .arg(port.to_string())
            .arg(encoded_devices)
            .arg(token_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| {
                format!(
                    "could not start the operating-system permission prompt with pkexec: {error}"
                )
            })?;
        return Ok(Some(child));
    }

    #[cfg(target_os = "windows")]
    {
        let script = windows_helper_script(&exe_text, port, encoded_devices, token_file);
        let mut child = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| format!("could not start the Windows UAC prompt: {error}"))?;
        let status = child
            .wait()
            .map_err(|error| format!("could not finish the Windows UAC request: {error}"))?;
        return if status.success() {
            Ok(None)
        } else {
            Err("the Windows UAC prompt was cancelled or could not start the helper".into())
        };
    }

    #[cfg(target_os = "macos")]
    {
        let shell_command =
            macos_helper_shell_command(&exe_text, port, encoded_devices, token_file);
        let escaped = shell_command.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!(
            "do shell script \"{}\" with administrator privileges",
            escaped
        );
        let child = Command::new("osascript")
            .arg("-e")
            .arg(script)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| format!("could not start the macOS administrator prompt: {error}"))?;
        return Ok(Some(child));
    }

    #[allow(unreachable_code)]
    Err("in-app capture elevation is not implemented for this operating system".into())
}

fn privileged_helper_reader(
    mut stream: TcpStream,
    state: SharedCaptureState,
    finished: Arc<AtomicBool>,
) {
    loop {
        let mut header = [0u8; 8];
        if stream.read_exact(&mut header).is_err() {
            break;
        }
        let datalink = u32::from_le_bytes(header[0..4].try_into().unwrap_or([0, 0, 0, 0]));
        let len = u32::from_le_bytes(header[4..8].try_into().unwrap_or([0, 0, 0, 0])) as usize;
        if len > 16 * 1024 * 1024 {
            break;
        }
        let mut packet = vec![0u8; len];
        if stream.read_exact(&mut packet).is_err() {
            break;
        }
        if datalink == u32::MAX {
            continue;
        }
        process_packets(&state, &[(packet, datalink as c_int)]);
    }
    finished.store(true, Ordering::Relaxed);
}

fn run_privileged_capture(
    control: Arc<crate::ControlState>,
    state: SharedCaptureState,
    selection: &str,
    devices: &[String],
) -> Result<(), String> {
    let listener = TcpListener::bind((IpAddr::from([127, 0, 0, 1]), 0))
        .map_err(|error| format!("could not open the local privileged-helper channel: {error}"))?;
    let port = listener
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    listener
        .set_nonblocking(true)
        .map_err(|error| error.to_string())?;
    let encoded = encode_helper_devices(devices);
    let (token_path, expected_token) = create_helper_token_file()?;
    let token_file = token_path.to_string_lossy().to_string();
    let mut token_path = Some(token_path);
    let mut child = spawn_privileged_helper(port, &encoded, &token_file)?;
    set_status(
        &state,
        "Waiting for the operating-system capture-permission prompt…",
        None,
    );

    let started = Instant::now();
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => {
                let Ok(mut stream) = prepare_accepted_capture_helper_for_handshake(stream) else {
                    continue;
                };
                if verify_helper_token(&mut stream, &expected_token) {
                    if let Some(path) = token_path.take()
                        && let Err(error) = path.close()
                    {
                        if let Some(child_process) = child.as_mut() {
                            let _ = child_process.kill();
                        }
                        return Err(format!(
                            "could not delete the privileged-helper token file at {token_file}: {error}"
                        ));
                    }
                    if let Err(error) = stream.set_read_timeout(None) {
                        if let Some(child_process) = child.as_mut() {
                            let _ = child_process.kill();
                        }
                        return Err(format!(
                            "could not clear the privileged-helper read timeout: {error}"
                        ));
                    }
                    break stream;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if let Some(child_process) = child.as_mut()
                    && let Some(status) = child_process.try_wait().ok().flatten()
                    && !status.success()
                {
                    return Err("the operating-system permission prompt was cancelled or the helper failed to start".into());
                }
                if started.elapsed() > Duration::from_secs(45) {
                    if let Some(child_process) = child.as_mut() {
                        let _ = child_process.kill();
                    }
                    return Err("the permission prompt did not complete within 45 seconds".into());
                }
                if !control.capture_enabled.load(Ordering::Relaxed) {
                    if let Some(child_process) = child.as_mut() {
                        let _ = child_process.kill();
                    }
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => return Err(format!("local privileged-helper channel failed: {error}")),
        }
    };

    stream.set_nodelay(true).ok();
    let shutdown_stream = stream.try_clone().map_err(|error| error.to_string())?;
    let finished = Arc::new(AtomicBool::new(false));
    std::thread::Builder::new()
        .name("spacenetmon-privileged-capture".into())
        .spawn({
            let state = Arc::clone(&state);
            let finished = Arc::clone(&finished);
            move || privileged_helper_reader(stream, state, finished)
        })
        .map_err(|error| format!("could not start privileged-capture reader: {error}"))?;
    set_status(
        &state,
        format!(
            "Capture active through the operating-system privileged helper on {}",
            devices.join(", ")
        ),
        Some(true),
    );

    while control.capture_enabled.load(Ordering::Relaxed)
        && control
            .interface
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            == selection
        && !finished.load(Ordering::Relaxed)
    {
        if let Some(child_process) = child.as_mut()
            && child_process.try_wait().ok().flatten().is_some()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    let _ = shutdown_stream.shutdown(Shutdown::Both);
    if let Some(child_process) = child.as_mut() {
        let _ = child_process.kill();
        let _ = child_process.wait();
    }
    for _ in 0..10 {
        if finished.load(Ordering::Relaxed) {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    if !control.capture_enabled.load(Ordering::Relaxed)
        || control
            .interface
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            != selection
    {
        Ok(())
    } else {
        Err("the privileged capture helper disconnected".into())
    }
}

fn select_devices(library: &PcapLibrary, selection: &str) -> Vec<String> {
    let requested = selection
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    let all_requested = selection == "*" || selection.is_empty();

    #[cfg(target_os = "linux")]
    if all_requested {
        return vec!["any".into()];
    }

    let available = enumerate_devices(library);
    if all_requested {
        let non_loopback = available
            .iter()
            .filter(|device| !device.loopback)
            .map(|device| device.name.clone())
            .collect::<Vec<_>>();
        return if non_loopback.is_empty() {
            available.into_iter().map(|device| device.name).collect()
        } else {
            non_loopback
        };
    }

    let mut selected = Vec::new();
    for want in &requested {
        if let Some(device) = available.iter().find(|device| {
            device.name.eq_ignore_ascii_case(want)
                || device.description.eq_ignore_ascii_case(want)
                || (!want.is_empty()
                    && device
                        .description
                        .to_lowercase()
                        .contains(&want.to_lowercase()))
        }) {
            if !selected.contains(&device.name) {
                selected.push(device.name.clone());
            }
        } else if !selected.contains(want) {
            selected.push(want.clone());
        }
    }
    selected
}

struct CaptureDevice {
    name: String,
    description: String,
    loopback: bool,
}

fn enumerate_devices(library: &PcapLibrary) -> Vec<CaptureDevice> {
    let mut errbuf = [0 as c_char; 256];
    let mut list: *mut PcapIf = std::ptr::null_mut();
    let result = unsafe { (library.findalldevs)(&mut list, errbuf.as_mut_ptr()) };
    if result != 0 || list.is_null() {
        return Vec::new();
    }
    let mut devices = Vec::new();
    let mut current = list;
    while !current.is_null() {
        unsafe {
            let item = &*current;
            let name = if item.name.is_null() {
                String::new()
            } else {
                CStr::from_ptr(item.name).to_string_lossy().into_owned()
            };
            let description = if item.description.is_null() {
                String::new()
            } else {
                CStr::from_ptr(item.description)
                    .to_string_lossy()
                    .into_owned()
            };
            if !name.is_empty() {
                devices.push(CaptureDevice {
                    name,
                    description,
                    loopback: item.flags & PCAP_IF_LOOPBACK != 0,
                });
            }
            current = item.next;
        }
    }
    unsafe { (library.freealldevs)(list) };
    devices
}

#[derive(Clone, Copy, Debug)]
struct ParsedPacket {
    proto: u8,
    src: IpAddr,
    dst: IpAddr,
    sport: u16,
    dport: u16,
    seq: u32,
    flags: u8,
    ip_len: u32,
    payload_offset: usize,
    payload_len: usize,
}

fn process_packets(state: &SharedCaptureState, packets: &[(Vec<u8>, c_int)]) {
    let mut guard = lock_state(state);
    for (packet, datalink) in packets {
        process_packet_locked(&mut guard, packet, *datalink);
    }
}

fn process_packet_locked(guard: &mut CaptureState, packet: &[u8], datalink: c_int) {
    let Some(parsed) = parse_packet(packet, datalink) else {
        return;
    };
    let payload_end = parsed
        .payload_offset
        .saturating_add(parsed.payload_len)
        .min(packet.len());
    let payload = if parsed.payload_offset < payload_end {
        &packet[parsed.payload_offset..payload_end]
    } else {
        &[]
    };
    let now = now_unix();
    let mut dns_answers = if parsed.proto == 17 && payload.len() >= 12 && payload.len() <= 1500 {
        parse_dns_answers(payload, false)
    } else {
        Vec::new()
    };
    let mut dns_stream_handled = false;

    guard.packets = guard.packets.saturating_add(1);
    if let Some((identity, incoming)) = match_socket(guard, &parsed) {
        guard.matched_packets = guard.matched_packets.saturating_add(1);
        if parsed.proto == 6 {
            let flow_key = tcp_flow_key(&parsed, incoming);
            let dns_flow = parsed.sport == 53 || parsed.dport == 53;
            // Only directions we actually parse get reassembly buffers: the
            // client->server prefix for TLS/HTTP metadata, and the side whose
            // source port is 53 for length-prefixed DNS-over-TCP responses.
            let needs_feed = if dns_flow {
                parsed.sport == 53
            } else {
                !incoming
            };
            if needs_feed
                && (guard.tcp_flows.contains_key(&flow_key)
                    || guard.tcp_flows.len() < TCP_FLOW_LIMIT)
            {
                let mut sni = None;
                let mut http = None;
                let mut tls_prefix_seen = false;
                {
                    let flow = guard
                        .tcp_flows
                        .entry(flow_key)
                        .or_insert_with(|| TcpFlowState {
                            last_seen: now,
                            ..TcpFlowState::default()
                        });
                    flow.last_seen = now;
                    let direction = if incoming {
                        &mut flow.incoming
                    } else {
                        &mut flow.outgoing
                    };
                    direction.feed(parsed.seq, parsed.flags & TCP_FLAG_SYN != 0, payload);
                    if parsed.sport == 53 && !direction.done {
                        dns_answers = parse_dns_tcp_stream(direction);
                        dns_stream_handled = true;
                    }
                    if !dns_flow && !incoming && !direction.done {
                        tls_prefix_seen = looks_like_tls_client_hello(&direction.assembled);
                        match decide_client_stream(&direction.assembled, direction.anchored) {
                            ClientStreamDecision::TlsSni(value) => {
                                sni = Some(value);
                                direction.finish();
                            }
                            ClientStreamDecision::Http(metadata) => {
                                http = Some(metadata);
                                direction.finish();
                            }
                            ClientStreamDecision::Dead => direction.finish(),
                            ClientStreamDecision::Wait => {}
                        }
                    }
                }
                if let Some(value) = sni {
                    capture_lru_entry(&mut guard.conn_metadata, &identity.key).tls_sni = value;
                }
                if tls_prefix_seen && matches!(parsed.dport, 80 | 8000 | 8080 | 8081) {
                    push_anomaly(
                        guard,
                        format!("tls-on-http-port:{}:{}", identity.key, parsed.dport),
                        format!(
                            "{} sent TLS to HTTP-associated port {} ({}:{})",
                            identity.app, parsed.dport, parsed.dst, parsed.dport
                        ),
                    );
                }
                if let Some(observed) = http {
                    if matches!(parsed.dport, 443 | 853 | 8443) {
                        push_anomaly(
                            guard,
                            format!("http-on-tls-port:{}:{}", identity.key, parsed.dport),
                            format!(
                                "{} sent plaintext HTTP to TLS-associated port {} ({}:{})",
                                identity.app, parsed.dport, parsed.dst, parsed.dport
                            ),
                        );
                    }
                    let metadata = capture_lru_entry(&mut guard.conn_metadata, &identity.key);
                    if !observed.http_host.is_empty() {
                        metadata.http_host = observed.http_host;
                    }
                    if !observed.user_agent.is_empty() {
                        metadata.user_agent = observed.user_agent;
                    }
                }
            }
            if parsed.flags & (TCP_FLAG_FIN | TCP_FLAG_RST) != 0 {
                guard.tcp_flows.remove(&flow_key);
            }
        }
        {
            let conn_entry = capture_lru_entry(&mut guard.conn_bytes, &identity.key);
            if incoming {
                conn_entry.rx = conn_entry.rx.saturating_add(parsed.ip_len as u64);
            } else {
                conn_entry.tx = conn_entry.tx.saturating_add(parsed.ip_len as u64);
            }
        }
        if guard.app_bytes.contains_key(&identity.app)
            || guard.app_bytes.len() < CAPTURE_APP_STATE_ENTRIES
        {
            let app_entry = guard.app_bytes.entry(identity.app).or_default();
            if incoming {
                app_entry.rx = app_entry.rx.saturating_add(parsed.ip_len as u64);
            } else {
                app_entry.tx = app_entry.tx.saturating_add(parsed.ip_len as u64);
            }
        }
        {
            let minute = now / 60;
            let minute_entry = capture_lru_entry(&mut guard.conn_minute_activity, &identity.key)
                .entry(minute)
                .or_default();
            if incoming {
                minute_entry.rx = minute_entry.rx.saturating_add(parsed.ip_len as u64);
            } else {
                minute_entry.tx = minute_entry.tx.saturating_add(parsed.ip_len as u64);
            }
        }
        if guard.packets.is_multiple_of(4096)
            || now.saturating_sub(guard.last_maintenance_unix) >= CAPTURE_MAINTENANCE_SECS
        {
            guard.last_maintenance_unix = now;
            let cutoff_minute = now.saturating_sub(24 * 60 * 60) / 60;
            guard.conn_minute_activity.retain(|_, minutes| {
                minutes.retain(|minute, _| *minute >= cutoff_minute);
                !minutes.is_empty()
            });
            guard
                .tcp_flows
                .retain(|_, flow| now.saturating_sub(flow.last_seen) <= TCP_FLOW_IDLE_SECS);
            guard.passive_dns.retain(|_, entry| entry.expires_at > now);
        }
    }
    if parsed.proto == 6 && (parsed.sport == 53 || parsed.dport == 53) && !dns_stream_handled {
        // Unattributed or stream-untracked TCP DNS traffic keeps the previous
        // single-segment parse; tracked flows already consumed their framed
        // messages through the reassembly path above.
        dns_answers = parse_dns_answers(payload, true);
    }
    let dns_answer_count = dns_answers.len();
    for (name, ip, ttl) in dns_answers {
        let ttl = ttl.clamp(30, 86_400) as u64;
        guard.passive_dns.insert(
            ip,
            PassiveDnsEntry {
                name,
                expires_at: now.saturating_add(ttl),
            },
        );
        guard.dns_answers = guard.dns_answers.saturating_add(1);
    }
    if dns_answer_count > 0 && parsed.sport != 53 && parsed.dport != 53 {
        push_anomaly(
            guard,
            format!(
                "dns-nonstandard-port:{}:{}:{}",
                parsed.src,
                parsed.dst,
                parsed.sport.min(parsed.dport)
            ),
            format!(
                "DNS wire-format response observed on non-standard port {} ↔ {}:{}",
                parsed.src, parsed.dst, parsed.dport
            ),
        );
    }
}

fn match_socket(state: &CaptureState, packet: &ParsedPacket) -> Option<(SocketIdentity, bool)> {
    let outgoing = FlowKey {
        proto: packet.proto,
        local_ip: packet.src,
        local_port: packet.sport,
        remote_ip: packet.dst,
        remote_port: packet.dport,
    };
    if let Some(identity) = state.sockets_exact.get(&outgoing) {
        return Some((identity.clone(), false));
    }
    let incoming = FlowKey {
        proto: packet.proto,
        local_ip: packet.dst,
        local_port: packet.dport,
        remote_ip: packet.src,
        remote_port: packet.sport,
    };
    if let Some(identity) = state.sockets_exact.get(&incoming) {
        return Some((identity.clone(), true));
    }

    let source_candidates = state.sockets_local.get(&(packet.proto, packet.sport));
    let dest_candidates = state.sockets_local.get(&(packet.proto, packet.dport));
    match (
        single_candidate(source_candidates),
        single_candidate(dest_candidates),
    ) {
        (Some(local), None) => Some((local, false)),
        (None, Some(local)) => Some((local, true)),
        _ => None,
    }
}

fn single_candidate(candidates: Option<&Vec<SocketIdentity>>) -> Option<SocketIdentity> {
    let candidates = candidates?;
    if candidates.len() == 1 {
        candidates.first().cloned()
    } else {
        None
    }
}

/// Canonicalizes a packet into the outgoing orientation (local endpoint first)
/// so both directions of one flow share a reassembly state.
fn tcp_flow_key(packet: &ParsedPacket, incoming: bool) -> FlowKey {
    if incoming {
        FlowKey {
            proto: packet.proto,
            local_ip: packet.dst,
            local_port: packet.dport,
            remote_ip: packet.src,
            remote_port: packet.sport,
        }
    } else {
        FlowKey {
            proto: packet.proto,
            local_ip: packet.src,
            local_port: packet.sport,
            remote_ip: packet.dst,
            remote_port: packet.dport,
        }
    }
}

enum ClientStreamDecision {
    Wait,
    Dead,
    TlsSni(String),
    Http(FlowMetadata),
}

/// Decides whether the reassembled client-to-server prefix has produced
/// extractable metadata, should keep buffering, or can never yield metadata.
/// Bytes are interpreted only after a complete protocol unit is present, so a
/// truncated record or header block is never misread as finished metadata.
fn decide_client_stream(assembled: &[u8], anchored: bool) -> ClientStreamDecision {
    if let Some(sni) = parse_tls_client_hello_sni(assembled) {
        return ClientStreamDecision::TlsSni(sni);
    }
    if http_headers_complete(assembled)
        && let Some(metadata) = parse_http_request_metadata(assembled)
    {
        return ClientStreamDecision::Http(metadata);
    }
    if anchored {
        if http_headers_complete(assembled) {
            return ClientStreamDecision::Dead;
        }
        if looks_like_tls_client_hello(assembled) {
            // A complete record whose ClientHello has no usable SNI can never
            // gain one; a fragmented hello keeps buffering until the limit.
            let record_len = u16::from_be_bytes([assembled[3], assembled[4]]) as usize;
            let handshake_len = ((assembled[6] as usize) << 16)
                | ((assembled[7] as usize) << 8)
                | assembled[8] as usize;
            if assembled.len() >= 5 + record_len && handshake_len + 4 <= record_len {
                return ClientStreamDecision::Dead;
            }
        }
        if !tls_prefix_compatible(assembled) && !http_request_possible(assembled) {
            return ClientStreamDecision::Dead;
        }
    }
    if assembled.len() >= TCP_STREAM_PREFIX_LIMIT {
        return ClientStreamDecision::Dead;
    }
    ClientStreamDecision::Wait
}

fn tls_prefix_compatible(data: &[u8]) -> bool {
    for (index, byte) in data.iter().enumerate().take(6) {
        let ok = match index {
            0 => *byte == 0x16,
            1 => *byte == 0x03,
            2 => matches!(*byte, 0x00..=0x04),
            3 | 4 => true,
            _ => *byte == 0x01,
        };
        if !ok {
            return false;
        }
    }
    true
}

fn http_request_possible(data: &[u8]) -> bool {
    const METHODS: &[&str] = &[
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ",
    ];
    METHODS.iter().any(|method| {
        let method = method.as_bytes();
        let common = method.len().min(data.len());
        data[..common] == method[..common]
    })
}

fn http_headers_complete(data: &[u8]) -> bool {
    data.windows(4).any(|window| window == b"\r\n\r\n")
        || data.windows(2).any(|window| window == b"\n\n")
}

/// Drains complete length-prefixed DNS messages from the reassembled
/// server-to-client TCP stream. Handles messages fragmented across segments
/// and multiple messages packed into one segment; consumed bytes are removed
/// so long-lived DNS connections stay bounded.
fn parse_dns_tcp_stream(direction: &mut TcpDirectionReassembly) -> Vec<(String, IpAddr, u32)> {
    let mut answers = Vec::new();
    let mut consumed = 0usize;
    for _ in 0..TCP_STREAM_MAX_DNS_MESSAGES {
        let available = &direction.assembled[consumed..];
        if available.len() < 2 {
            break;
        }
        let message_len = u16::from_be_bytes([available[0], available[1]]) as usize;
        if message_len < 12 {
            // Framing is unrecoverably desynchronized; stop tracking.
            direction.finish();
            return Vec::new();
        }
        if message_len > TCP_STREAM_PREFIX_LIMIT - 2 {
            direction.finish();
            return Vec::new();
        }
        if available.len() < 2 + message_len {
            break;
        }
        answers.extend(parse_dns_answers(&available[2..2 + message_len], false));
        consumed += 2 + message_len;
    }
    if consumed > 0 {
        direction.assembled.drain(..consumed);
        if let Some(base) = direction.base_seq {
            direction.base_seq = Some(base.wrapping_add(consumed as u32));
        }
    }
    answers
}

fn parse_packet(data: &[u8], datalink: c_int) -> Option<ParsedPacket> {
    let offset = network_offset(data, datalink)?;
    match data.get(offset)? >> 4 {
        4 => parse_ipv4(data, offset),
        6 => parse_ipv6(data, offset),
        _ => None,
    }
}

fn network_offset(data: &[u8], datalink: c_int) -> Option<usize> {
    match datalink {
        DLT_EN10MB => {
            if data.len() < 14 {
                return None;
            }
            let mut offset = 12;
            let mut ether_type = u16::from_be_bytes([*data.get(offset)?, *data.get(offset + 1)?]);
            offset = 14;
            while matches!(ether_type, 0x8100 | 0x88a8 | 0x9100) {
                if data.len() < offset + 4 {
                    return None;
                }
                ether_type = u16::from_be_bytes([*data.get(offset + 2)?, *data.get(offset + 3)?]);
                offset += 4;
            }
            if matches!(ether_type, 0x0800 | 0x86dd) {
                Some(offset)
            } else {
                None
            }
        }
        DLT_LINUX_SLL => {
            if data.len() < 16 {
                return None;
            }
            let protocol = u16::from_be_bytes([*data.get(14)?, *data.get(15)?]);
            matches!(protocol, 0x0800 | 0x86dd).then_some(16)
        }
        DLT_LINUX_SLL2 => {
            if data.len() < 20 {
                return None;
            }
            let protocol = u16::from_be_bytes([*data.first()?, *data.get(1)?]);
            matches!(protocol, 0x0800 | 0x86dd).then_some(20)
        }
        DLT_RAW | DLT_IPV4 | DLT_IPV6 => Some(0),
        DLT_NULL => Some(4),
        _ => {
            for candidate in [0, 4, 14, 16, 20] {
                if matches!(data.get(candidate).map(|byte| byte >> 4), Some(4 | 6)) {
                    return Some(candidate);
                }
            }
            None
        }
    }
}

fn parse_ipv4(data: &[u8], offset: usize) -> Option<ParsedPacket> {
    if data.len() < offset + 20 {
        return None;
    }
    let ihl = ((*data.get(offset)? & 0x0f) as usize) * 4;
    if ihl < 20 || data.len() < offset + ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([*data.get(offset + 2)?, *data.get(offset + 3)?]) as u32;
    let fragment = u16::from_be_bytes([*data.get(offset + 6)?, *data.get(offset + 7)?]);
    if fragment & 0x1fff != 0 {
        return None;
    }
    let proto = *data.get(offset + 9)?;
    if !matches!(proto, 6 | 17) {
        return None;
    }
    let src = IpAddr::from([
        *data.get(offset + 12)?,
        *data.get(offset + 13)?,
        *data.get(offset + 14)?,
        *data.get(offset + 15)?,
    ]);
    let dst = IpAddr::from([
        *data.get(offset + 16)?,
        *data.get(offset + 17)?,
        *data.get(offset + 18)?,
        *data.get(offset + 19)?,
    ]);
    let transport = offset + ihl;
    parse_transport(
        data,
        transport,
        proto,
        src,
        dst,
        total_len,
        offset + total_len as usize,
    )
}

fn parse_ipv6(data: &[u8], offset: usize) -> Option<ParsedPacket> {
    if data.len() < offset + 40 {
        return None;
    }
    let payload_len = u16::from_be_bytes([*data.get(offset + 4)?, *data.get(offset + 5)?]) as usize;
    let mut proto = *data.get(offset + 6)?;
    let src_bytes: [u8; 16] = data.get(offset + 8..offset + 24)?.try_into().ok()?;
    let dst_bytes: [u8; 16] = data.get(offset + 24..offset + 40)?.try_into().ok()?;
    let mut transport = offset + 40;
    let end = offset + 40 + payload_len;
    for _ in 0..8 {
        match proto {
            0 | 43 | 60 => {
                if data.len() < transport + 2 || transport + 2 > end {
                    return None;
                }
                let next = *data.get(transport)?;
                let len = ((*data.get(transport + 1)? as usize) + 1) * 8;
                transport = transport.checked_add(len)?;
                proto = next;
            }
            44 => {
                if data.len() < transport + 8 || transport + 8 > end {
                    return None;
                }
                let fragment =
                    u16::from_be_bytes([*data.get(transport + 2)?, *data.get(transport + 3)?]);
                if fragment & 0xfff8 != 0 {
                    return None;
                }
                proto = *data.get(transport)?;
                transport += 8;
            }
            51 => {
                if data.len() < transport + 2 || transport + 2 > end {
                    return None;
                }
                let next = *data.get(transport)?;
                let len = ((*data.get(transport + 1)? as usize) + 2) * 4;
                transport = transport.checked_add(len)?;
                proto = next;
            }
            _ => break,
        }
        if transport > end || transport > data.len() {
            return None;
        }
    }
    if !matches!(proto, 6 | 17) {
        return None;
    }
    parse_transport(
        data,
        transport,
        proto,
        IpAddr::from(src_bytes),
        IpAddr::from(dst_bytes),
        (40 + payload_len) as u32,
        end,
    )
}

fn parse_transport(
    data: &[u8],
    transport: usize,
    proto: u8,
    src: IpAddr,
    dst: IpAddr,
    ip_len: u32,
    ip_end: usize,
) -> Option<ParsedPacket> {
    if data.len() < transport + 4 || transport + 4 > ip_end {
        return None;
    }
    let sport = u16::from_be_bytes([*data.get(transport)?, *data.get(transport + 1)?]);
    let dport = u16::from_be_bytes([*data.get(transport + 2)?, *data.get(transport + 3)?]);
    let mut seq = 0u32;
    let mut flags = 0u8;
    let header_len = if proto == 6 {
        if data.len() < transport + 20 {
            return None;
        }
        seq = u32::from_be_bytes([
            *data.get(transport + 4)?,
            *data.get(transport + 5)?,
            *data.get(transport + 6)?,
            *data.get(transport + 7)?,
        ]);
        flags = *data.get(transport + 13)?;
        ((*data.get(transport + 12)? >> 4) as usize) * 4
    } else {
        8
    };
    if header_len < if proto == 6 { 20 } else { 8 } {
        return None;
    }
    let payload_offset = transport.checked_add(header_len)?;
    let payload_len = ip_end.saturating_sub(payload_offset);
    Some(ParsedPacket {
        proto,
        src,
        dst,
        sport,
        dport,
        seq,
        flags,
        ip_len,
        payload_offset,
        payload_len,
    })
}

fn parse_dns_answers(payload: &[u8], tcp: bool) -> Vec<(String, IpAddr, u32)> {
    let mut data = payload;
    if tcp && data.len() >= 2 {
        let tcp_len = u16::from_be_bytes([data[0], data[1]]) as usize;
        if tcp_len + 2 <= data.len() && tcp_len >= 12 {
            data = &data[2..2 + tcp_len];
        }
    }
    if data.len() < 12 {
        return Vec::new();
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if flags & 0x8000 == 0 {
        return Vec::new();
    }
    let questions = u16::from_be_bytes([data[4], data[5]]) as usize;
    let answers = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..questions.min(64) {
        let Some((_, end)) = read_dns_name(data, pos) else {
            return Vec::new();
        };
        pos = end.saturating_add(4);
        if pos > data.len() {
            return Vec::new();
        }
    }

    let mut results = Vec::new();
    for _ in 0..answers.min(128) {
        let Some((owner, end)) = read_dns_name(data, pos) else {
            break;
        };
        pos = end;
        if pos + 10 > data.len() {
            break;
        }
        let record_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let class = u16::from_be_bytes([data[pos + 2], data[pos + 3]]);
        let ttl = u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]);
        let rdlen = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > data.len() {
            break;
        }
        if class == 1 && record_type == 1 && rdlen == 4 {
            let ip = IpAddr::from([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
            if !owner.is_empty() {
                results.push((owner.clone(), ip, ttl));
            }
        } else if class == 1 && record_type == 28 && rdlen == 16 {
            let bytes: [u8; 16] = match data[pos..pos + 16].try_into() {
                Ok(bytes) => bytes,
                Err(_) => {
                    pos += rdlen;
                    continue;
                }
            };
            let ip = IpAddr::from(bytes);
            if !owner.is_empty() {
                results.push((owner.clone(), ip, ttl));
            }
        }
        pos += rdlen;
    }
    results
}

fn read_dns_name(data: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut end = start;
    let mut jumped = false;
    let mut labels = Vec::new();
    for _ in 0..128 {
        if pos >= data.len() {
            return None;
        }
        let len = data[pos] as usize;
        if len == 0 {
            if !jumped {
                end = pos + 1;
            }
            let name = labels.join(".").to_lowercase();
            return Some((name, end));
        }
        if len & 0xc0 == 0xc0 {
            if pos + 1 >= data.len() {
                return None;
            }
            let pointer = ((len & 0x3f) << 8) | data[pos + 1] as usize;
            if pointer >= data.len() {
                return None;
            }
            if !jumped {
                end = pos + 2;
            }
            pos = pointer;
            jumped = true;
            continue;
        }
        if len & 0xc0 != 0 || len > 63 {
            return None;
        }
        pos += 1;
        if pos + len > data.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&data[pos..pos + len]).into_owned());
        pos += len;
        if !jumped {
            end = pos;
        }
    }
    None
}

fn parse_tls_client_hello_sni(payload: &[u8]) -> Option<String> {
    if !looks_like_tls_client_hello(payload) || payload.len() < 9 {
        return None;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if payload.len() < 5 + record_len || record_len < 4 {
        return None;
    }
    let handshake_len =
        ((payload[6] as usize) << 16) | ((payload[7] as usize) << 8) | payload[8] as usize;
    let body_start = 9usize;
    let body_end = (body_start + handshake_len)
        .min(5 + record_len)
        .min(payload.len());
    let data = payload.get(body_start..body_end)?;
    let mut pos = 34usize; // client version + random
    let session_len = *data.get(pos)? as usize;
    pos = pos.checked_add(1 + session_len)?;
    let cipher_len = u16::from_be_bytes([*data.get(pos)?, *data.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2 + cipher_len)?;
    let compression_len = *data.get(pos)? as usize;
    pos = pos.checked_add(1 + compression_len)?;
    if pos + 2 > data.len() {
        return None;
    }
    let extensions_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let extensions_end = pos.checked_add(extensions_len)?.min(data.len());
    while pos + 4 <= extensions_end {
        let extension_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let extension_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + extension_len > extensions_end {
            return None;
        }
        if extension_type == 0 && extension_len >= 5 {
            let list_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            let mut cursor = pos + 2;
            let list_end = (cursor + list_len).min(pos + extension_len);
            while cursor + 3 <= list_end {
                let name_type = data[cursor];
                let name_len = u16::from_be_bytes([data[cursor + 1], data[cursor + 2]]) as usize;
                cursor += 3;
                if cursor + name_len > list_end {
                    break;
                }
                if name_type == 0 {
                    let name = std::str::from_utf8(&data[cursor..cursor + name_len])
                        .ok()?
                        .trim_end_matches('.')
                        .to_lowercase();
                    if !name.is_empty()
                        && name.len() <= 253
                        && name.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')
                        })
                    {
                        return Some(name);
                    }
                }
                cursor += name_len;
            }
        }
        pos += extension_len;
    }
    None
}

fn looks_like_tls_client_hello(payload: &[u8]) -> bool {
    payload.len() >= 6
        && payload[0] == 0x16
        && payload[1] == 0x03
        && matches!(payload[2], 0x00..=0x04)
        && payload[5] == 0x01
}

fn push_anomaly(state: &mut CaptureState, key: String, text: String) {
    if state.anomaly_keys.len() >= 4096 && !state.anomaly_keys.contains(&key) {
        return;
    }
    if state.anomaly_keys.insert(key) {
        if state.anomalies.len() >= 100 {
            state.anomalies.pop_front();
        }
        state.anomalies.push_back(text);
    }
}

pub fn drain_anomalies(state: &SharedCaptureState) -> Vec<String> {
    lock_state(state).anomalies.drain(..).collect()
}

fn parse_http_request_metadata(payload: &[u8]) -> Option<FlowMetadata> {
    const METHODS: &[&str] = &[
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ",
    ];
    let text = std::str::from_utf8(payload).ok()?;
    if !METHODS.iter().any(|method| text.starts_with(method)) {
        return None;
    }
    let mut metadata = FlowMetadata::default();
    for line in text.lines().skip(1).take(48) {
        if line.is_empty() || line == "\r" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            if name.eq_ignore_ascii_case("host") {
                metadata.http_host = value.to_string();
            } else if name.eq_ignore_ascii_case("user-agent") {
                metadata.user_agent = value.chars().take(240).collect();
            }
        }
    }
    (!metadata.http_host.is_empty() || !metadata.user_agent.is_empty()).then_some(metadata)
}

pub fn apply_capture_hostnames(rows: &mut HashMap<String, Connection>, state: &SharedCaptureState) {
    let guard = lock_state(state);
    if guard.conn_metadata.is_empty() {
        return;
    }
    for conn in rows.values_mut() {
        let Some(metadata) = guard.conn_metadata.peek(&conn.key) else {
            continue;
        };
        let observed = if !metadata.tls_sni.is_empty() {
            &metadata.tls_sni
        } else {
            &metadata.http_host
        };
        if !observed.is_empty() {
            conn.remote_host = observed.clone();
        }
    }
}

pub fn apply_passive_dns_names(rows: &mut HashMap<String, Connection>, state: &SharedCaptureState) {
    let now = now_unix();
    let guard = lock_state(state);
    if guard.passive_dns.is_empty() {
        return;
    }
    for conn in rows.values_mut() {
        let Ok(ip) = conn.remote_ip.parse::<IpAddr>() else {
            continue;
        };
        if let Some(entry) = guard.passive_dns.peek(&ip)
            && entry.expires_at > now
        {
            conn.remote_host = entry.name.clone();
        }
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn macos_capture_configuration_requests_two_mib_buffer_before_activation() {
        let configuration = capture_open_configuration(CaptureHostPlatform::Macos);
        assert_eq!(configuration.snapshot_length, CAPTURE_SNAPSHOT_LENGTH);
        assert_eq!(configuration.promiscuous, CAPTURE_PROMISCUOUS);
        assert_eq!(configuration.timeout_ms, CAPTURE_TIMEOUT_MS);
        assert_eq!(
            configuration.buffer_size_bytes,
            Some(MACOS_CAPTURE_BUFFER_BYTES)
        );
        assert_eq!(configuration.buffer_size_bytes, Some(2 * 1024 * 1024));
        assert!(configuration.uses_configured_activation());
        assert_eq!(
            capture_activation_steps(configuration),
            vec![
                CaptureActivationStep::SetSnapshotLength(CAPTURE_SNAPSHOT_LENGTH),
                CaptureActivationStep::SetPromiscuous(CAPTURE_PROMISCUOUS),
                CaptureActivationStep::SetTimeoutMs(CAPTURE_TIMEOUT_MS),
                CaptureActivationStep::SetBufferSizeBytes(MACOS_CAPTURE_BUFFER_BYTES),
                CaptureActivationStep::Activate,
            ]
        );
    }

    #[test]
    fn non_macos_capture_configurations_keep_the_legacy_open_live_shape() {
        for platform in [
            CaptureHostPlatform::Linux,
            CaptureHostPlatform::Windows,
            CaptureHostPlatform::Other,
        ] {
            let configuration = capture_open_configuration(platform);
            assert!(configuration.buffer_size_bytes.is_none());
            assert!(!configuration.uses_configured_activation());
            assert_eq!(
                capture_activation_steps(configuration),
                vec![
                    CaptureActivationStep::SetSnapshotLength(CAPTURE_SNAPSHOT_LENGTH),
                    CaptureActivationStep::SetPromiscuous(CAPTURE_PROMISCUOUS),
                    CaptureActivationStep::SetTimeoutMs(CAPTURE_TIMEOUT_MS),
                    CaptureActivationStep::Activate,
                ]
            );
        }
    }

    #[test]
    fn configured_activation_applies_steps_in_order_and_returns_the_handle_on_success() {
        let configuration = capture_open_configuration(CaptureHostPlatform::Macos);
        let steps = capture_activation_steps(configuration);
        let calls = RefCell::new(Vec::new());
        let closed = RefCell::new(false);
        let handle = configure_capture_before_activation(
            7usize,
            &steps,
            |handle, step| {
                assert_eq!(*handle, 7);
                calls.borrow_mut().push(step);
                Ok(())
            },
            |handle| {
                assert_eq!(*handle, 7);
                closed.replace(true);
            },
        )
        .expect("injected activation succeeds");
        assert_eq!(handle, 7);
        assert_eq!(*calls.borrow(), steps);
        assert!(!*closed.borrow());
    }

    #[test]
    fn configured_activation_stops_at_the_first_failure_and_closes_the_inactive_handle() {
        let configuration = capture_open_configuration(CaptureHostPlatform::Macos);
        let steps = capture_activation_steps(configuration);
        let calls = RefCell::new(Vec::new());
        let closed = RefCell::new(false);
        let error = configure_capture_before_activation(
            9usize,
            &steps,
            |handle, step| {
                assert_eq!(*handle, 9);
                calls.borrow_mut().push(step);
                if matches!(step, CaptureActivationStep::SetBufferSizeBytes(_)) {
                    Err("injected buffer failure".to_string())
                } else {
                    Ok(())
                }
            },
            |handle| {
                assert_eq!(*handle, 9);
                closed.replace(true);
            },
        )
        .expect_err("injected activation failure");
        assert_eq!(error, "injected buffer failure");
        assert_eq!(
            *calls.borrow(),
            vec![
                CaptureActivationStep::SetSnapshotLength(CAPTURE_SNAPSHOT_LENGTH),
                CaptureActivationStep::SetPromiscuous(CAPTURE_PROMISCUOUS),
                CaptureActivationStep::SetTimeoutMs(CAPTURE_TIMEOUT_MS),
                CaptureActivationStep::SetBufferSizeBytes(MACOS_CAPTURE_BUFFER_BYTES),
            ]
        );
        assert!(*closed.borrow());
    }

    #[test]
    fn missing_configured_capture_symbols_are_reported_in_required_order() {
        assert!(missing_configured_capture_symbols(|_| true).is_empty());
        assert_eq!(
            missing_configured_capture_symbols(|name| {
                !matches!(
                    name,
                    "pcap_create" | "pcap_set_buffer_size" | "pcap_activate"
                )
            }),
            vec!["pcap_create", "pcap_set_buffer_size", "pcap_activate"]
        );
    }

    #[test]
    fn activation_failure_classification_preserves_positive_activate_warnings() {
        assert!(!capture_activation_step_failed(
            CaptureActivationStep::Activate,
            1
        ));
        assert!(!capture_activation_step_failed(
            CaptureActivationStep::Activate,
            0
        ));
        assert!(capture_activation_step_failed(
            CaptureActivationStep::Activate,
            -1
        ));
        assert!(capture_activation_step_failed(
            CaptureActivationStep::SetBufferSizeBytes(MACOS_CAPTURE_BUFFER_BYTES),
            1
        ));
        assert!(capture_activation_step_failed(
            CaptureActivationStep::SetBufferSizeBytes(MACOS_CAPTURE_BUFFER_BYTES),
            -1
        ));
        assert!(!capture_activation_step_failed(
            CaptureActivationStep::SetBufferSizeBytes(MACOS_CAPTURE_BUFFER_BYTES),
            0
        ));
    }

    #[test]
    fn drain_available_stops_at_fairness_bound_without_dropping_input() {
        let mut input = VecDeque::from([1, 2, 3, 4]);
        let mut consumed = Vec::new();
        let first = drain_available::<i32, String>(
            3,
            || Ok(input.pop_front()),
            |value| {
                consumed.push(value);
                Ok(())
            },
        )
        .expect("first drain");
        assert_eq!(first.packets, 3);
        assert!(first.hit_fairness_bound);
        assert_eq!(consumed, vec![1, 2, 3]);
        assert_eq!(input.pop_front(), Some(4));
    }

    #[test]
    fn drain_available_reports_idle_after_last_packet() {
        let mut input = VecDeque::from([1]);
        let mut consumed = Vec::new();
        let outcome = drain_available::<i32, String>(
            CAPTURE_DRAIN_PACKETS_PER_DEVICE,
            || Ok(input.pop_front()),
            |value| {
                consumed.push(value);
                Ok(())
            },
        )
        .expect("drain");
        assert_eq!(outcome.packets, 1);
        assert!(!outcome.hit_fairness_bound);
        assert_eq!(consumed, vec![1]);
    }

    #[test]
    fn parses_ethernet_ipv4_tcp_packet() {
        let mut packet = vec![0u8; 14 + 20 + 20];
        packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        packet[14] = 0x45;
        packet[16..18].copy_from_slice(&40u16.to_be_bytes());
        packet[23] = 6;
        packet[26..30].copy_from_slice(&[192, 168, 1, 2]);
        packet[30..34].copy_from_slice(&[1, 1, 1, 1]);
        packet[34..36].copy_from_slice(&12345u16.to_be_bytes());
        packet[36..38].copy_from_slice(&443u16.to_be_bytes());
        packet[46] = 0x50;
        let parsed = parse_packet(&packet, DLT_EN10MB).expect("packet parses");
        assert_eq!(parsed.sport, 12345);
        assert_eq!(parsed.dport, 443);
        assert_eq!(parsed.ip_len, 40);
    }

    #[test]
    fn parses_compressed_dns_answer() {
        let mut dns = Vec::new();
        dns.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        dns.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        dns.extend_from_slice(&[0, 1, 0, 1]);
        dns.extend_from_slice(&[0xc0, 0x0c]);
        dns.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        let answers = parse_dns_answers(&dns, false);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].0, "example.com");
        assert_eq!(answers[0].1, IpAddr::from([93, 184, 216, 34]));
    }

    #[test]
    fn parses_http_host_and_user_agent() {
        let metadata = parse_http_request_metadata(
            b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: SpaceNetTest/1.0\r\n\r\n",
        )
        .expect("metadata");
        assert_eq!(metadata.http_host, "example.com");
        assert_eq!(metadata.user_agent, "SpaceNetTest/1.0");
    }

    fn test_client_hello(host: &[u8]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7u8; 32]);
        body.push(0); // session id length
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0); // null compression
        let mut server_name = Vec::new();
        server_name.extend_from_slice(&(1 + 2 + host.len() as u16).to_be_bytes());
        server_name.push(0);
        server_name.extend_from_slice(&(host.len() as u16).to_be_bytes());
        server_name.extend_from_slice(host);
        let extension_len = server_name.len() as u16;
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0u16.to_be_bytes());
        extensions.extend_from_slice(&extension_len.to_be_bytes());
        extensions.extend_from_slice(&server_name);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let handshake_len = body.len();
        let record_len = handshake_len + 4;
        let mut hello = vec![0x16, 0x03, 0x01];
        hello.extend_from_slice(&(record_len as u16).to_be_bytes());
        hello.push(0x01);
        hello.extend_from_slice(&[
            (handshake_len >> 16) as u8,
            (handshake_len >> 8) as u8,
            handshake_len as u8,
        ]);
        hello.extend_from_slice(&body);
        hello
    }

    #[test]
    fn parses_tls_client_hello_sni() {
        let hello = test_client_hello(b"example.com");
        assert_eq!(
            parse_tls_client_hello_sni(&hello).as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn detects_tls_client_hello_prefix() {
        assert!(looks_like_tls_client_hello(&[
            0x16, 0x03, 0x01, 0x01, 0x00, 0x01
        ]));
        assert!(!looks_like_tls_client_hello(b"GET / HTTP/1.1"));
    }

    #[test]
    fn helper_device_encoding_round_trips() {
        let devices = vec![
            "any".to_string(),
            "Intel Wi-Fi".to_string(),
            "lo".to_string(),
        ];
        let encoded = encode_helper_devices(&devices);
        assert!(
            encoded
                .as_bytes()
                .iter()
                .all(|byte| byte.is_ascii_hexdigit())
        );
        assert_eq!(decode_helper_devices(&encoded).expect("decodes"), devices);
    }

    #[test]
    fn helper_token_file_contains_64_hex_chars_and_decodes_to_the_random_token() {
        let (path, token) = create_helper_token_file().expect("token file");
        let file_path = path.to_path_buf();
        let text = std::fs::read_to_string(&file_path).expect("token file text");
        assert_eq!(text.len(), CAPTURE_HELPER_TOKEN_BYTES * 2);
        assert!(text.as_bytes().iter().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(decode_helper_token(&text).expect("token decodes"), token);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file_path)
                .expect("token file metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn helper_token_decoding_rejects_wrong_length_and_non_hex_text() {
        assert!(decode_helper_token("abcd").is_err());
        assert!(decode_helper_token(&"zz".repeat(CAPTURE_HELPER_TOKEN_BYTES)).is_err());
    }

    #[test]
    fn verify_helper_token_accepts_the_correct_token() {
        let expected = [7u8; CAPTURE_HELPER_TOKEN_BYTES];
        let mut stream = std::io::Cursor::new(expected.to_vec());
        assert!(verify_helper_token(&mut stream, &expected));
    }

    #[test]
    fn verify_helper_token_rejects_a_wrong_token() {
        let expected = [7u8; CAPTURE_HELPER_TOKEN_BYTES];
        let mut actual = expected;
        actual[CAPTURE_HELPER_TOKEN_BYTES - 1] ^= 1;
        let mut stream = std::io::Cursor::new(actual.to_vec());
        assert!(!verify_helper_token(&mut stream, &expected));
    }

    #[test]
    fn verify_helper_token_rejects_short_and_empty_streams() {
        let expected = [9u8; CAPTURE_HELPER_TOKEN_BYTES];
        let mut short = std::io::Cursor::new(vec![9u8; CAPTURE_HELPER_TOKEN_BYTES - 1]);
        assert!(!verify_helper_token(&mut short, &expected));
        let mut empty = std::io::Cursor::new(Vec::<u8>::new());
        assert!(!verify_helper_token(&mut empty, &expected));
    }

    struct PartialThenTimeout {
        bytes: Vec<u8>,
        offset: usize,
    }

    impl std::io::Read for PartialThenTimeout {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            if self.offset >= self.bytes.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "mock helper token timeout",
                ));
            }
            if output.is_empty() {
                return Ok(0);
            }
            output[0] = self.bytes[self.offset];
            self.offset += 1;
            Ok(1)
        }
    }

    #[test]
    fn verify_helper_token_rejects_a_slow_stream_that_times_out() {
        let expected = [11u8; CAPTURE_HELPER_TOKEN_BYTES];
        let mut stream = PartialThenTimeout {
            bytes: expected[..8].to_vec(),
            offset: 0,
        };
        assert!(!verify_helper_token(&mut stream, &expected));
    }

    fn loopback_tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let client = TcpStream::connect(endpoint).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        (client, accepted)
    }

    #[test]
    fn accepted_capture_helper_preparation_restores_blocking_before_timeout() {
        let (_client, accepted) = loopback_tcp_pair();
        let calls = std::cell::RefCell::new(Vec::new());
        prepare_accepted_capture_helper(
            accepted,
            |_| {
                calls.borrow_mut().push("restore");
                Ok(())
            },
            |_| {
                calls.borrow_mut().push("timeout");
                Ok(())
            },
        )
        .expect("successful preparation keeps the accepted helper stream");
        assert_eq!(calls.borrow().as_slice(), &["restore", "timeout"]);
    }

    #[test]
    fn accepted_capture_helper_preparation_is_fail_closed_on_restore_error() {
        let (_client, accepted) = loopback_tcp_pair();
        let timeout_called = std::cell::Cell::new(false);
        let error = prepare_accepted_capture_helper(
            accepted,
            |_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected restoration failure",
                ))
            },
            |_| {
                timeout_called.set(true);
                Ok(())
            },
        )
        .expect_err("restoration failure must reject the accepted helper stream before use");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            !timeout_called.get(),
            "the read timeout must not be installed when blocking-mode restoration fails"
        );
    }

    #[test]
    fn accepted_capture_helper_preparation_is_fail_closed_on_timeout_error() {
        let (_client, accepted) = loopback_tcp_pair();
        let error = prepare_accepted_capture_helper(
            accepted,
            |_| Ok(()),
            |_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "injected timeout failure",
                ))
            },
        )
        .expect_err("timeout failure must reject the accepted helper stream before use");
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    }

    #[cfg(target_os = "linux")]
    fn linux_socket_nonblocking(stream: &TcpStream) -> bool {
        use std::os::fd::AsRawFd;

        let flags = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_GETFL) };
        assert_ne!(flags, -1, "fcntl(F_GETFL) failed for test socket");
        flags & libc::O_NONBLOCK != 0
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restore_accepted_capture_helper_blocking_clears_socket_nonblocking_mode() {
        let (_client, accepted) = loopback_tcp_pair();
        accepted.set_nonblocking(true).unwrap();
        assert!(linux_socket_nonblocking(&accepted));
        restore_accepted_capture_helper_blocking(&accepted).unwrap();
        assert!(
            !linux_socket_nonblocking(&accepted),
            "accepted capture-helper streams must be returned to blocking mode"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn handshake_preparation_clears_socket_nonblocking_mode() {
        let (_client, accepted) = loopback_tcp_pair();
        accepted.set_nonblocking(true).unwrap();
        assert!(linux_socket_nonblocking(&accepted));
        let accepted = prepare_accepted_capture_helper_for_handshake(accepted)
            .expect("production handshake preparation accepts a restorable socket");
        assert!(
            !linux_socket_nonblocking(&accepted),
            "production handshake preparation must return the accepted stream to blocking mode"
        );
    }

    #[test]
    fn verify_helper_token_rejects_the_old_frame_header_first_protocol() {
        let expected = [0xa5u8; CAPTURE_HELPER_TOKEN_BYTES];
        let mut old_protocol = Vec::new();
        old_protocol.extend_from_slice(&1u32.to_le_bytes());
        old_protocol.extend_from_slice(&24u32.to_le_bytes());
        old_protocol.extend_from_slice(&[0u8; 24]);
        assert_eq!(old_protocol.len(), CAPTURE_HELPER_TOKEN_BYTES);
        let mut stream = std::io::Cursor::new(old_protocol);
        assert!(!verify_helper_token(&mut stream, &expected));
    }

    #[test]
    fn capture_helper_protocol_version_was_bumped_for_the_token_handshake() {
        assert_eq!(CAPTURE_HELPER_PROTOCOL_VERSION, 2);
    }

    #[test]
    fn macos_helper_command_quotes_a_token_path_with_space_and_apostrophe() {
        let command = macos_helper_shell_command(
            "/Applications/Space Net Monitor.app/Contents/MacOS/spacenetmon",
            4242,
            "deadbeef",
            "/tmp/capture helper/it's token",
        );
        assert_eq!(
            command,
            "'/Applications/Space Net Monitor.app/Contents/MacOS/spacenetmon' --capture-helper 4242 deadbeef '/tmp/capture helper/it'\\''s token'"
        );
    }

    #[test]
    fn windows_helper_script_quotes_a_token_path_with_space_and_apostrophe() {
        let script = windows_helper_script(
            "C:\\Program Files\\SpaceNetMon\\spacenetmon.exe",
            4242,
            "deadbeef",
            "C:\\Users\\me\\AppData\\Local\\Temp\\capture helper\\it's token",
        );
        assert_eq!(
            script,
            "Start-Process -Verb RunAs -FilePath 'C:\\Program Files\\SpaceNetMon\\spacenetmon.exe' -ArgumentList '--capture-helper','4242','deadbeef','\"C:\\Users\\me\\AppData\\Local\\Temp\\capture helper\\it''s token\"'"
        );
    }

    #[test]
    fn capture_permission_errors_are_detected() {
        assert!(is_permission_error(
            "any: You don't have permission to capture on that device"
        ));
        assert!(is_permission_error("Operation not permitted"));
        assert!(!is_permission_error("libpcap library not found"));
    }

    fn tcp_ipv4_packet(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut packet = vec![0u8; 14 + 20 + 20 + payload.len()];
        packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        packet[14] = 0x45;
        let total = (20 + 20 + payload.len()) as u16;
        packet[16..18].copy_from_slice(&total.to_be_bytes());
        packet[23] = 6;
        packet[26..30].copy_from_slice(&src);
        packet[30..34].copy_from_slice(&dst);
        packet[34..36].copy_from_slice(&sport.to_be_bytes());
        packet[36..38].copy_from_slice(&dport.to_be_bytes());
        packet[38..42].copy_from_slice(&seq.to_be_bytes());
        packet[46] = 0x50;
        packet[47] = flags;
        packet[54..].copy_from_slice(payload);
        packet
    }

    fn tcp_connection_row(
        key: &str,
        local_port: u16,
        remote_ip: &str,
        remote_port: u16,
    ) -> Connection {
        Connection {
            key: key.into(),
            app: "test-app".into(),
            exe: "/usr/bin/test-app".into(),
            pid: 1234,
            proto: "TCP".into(),
            local_ip: "192.168.1.2".into(),
            local_port,
            remote_ip: remote_ip.into(),
            remote_port,
            remote_host: String::new(),
            state: "ESTABLISHED".into(),
            is_local: false,
            service: String::new(),
            service_category: String::new(),
        }
    }

    fn state_with_connections(rows: Vec<Connection>) -> SharedCaptureState {
        let state = new_shared_state();
        let mut map = HashMap::new();
        for row in rows {
            map.insert(row.key.clone(), row);
        }
        update_socket_map(&state, &map);
        state
    }

    fn client_packet(
        local_port: u16,
        remote_ip: [u8; 4],
        remote_port: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        tcp_ipv4_packet(
            [192, 168, 1, 2],
            remote_ip,
            local_port,
            remote_port,
            seq,
            flags,
            payload,
        )
    }

    #[test]
    fn closed_connection_metadata_is_retired_while_bounded_history_remains() {
        let row = tcp_connection_row("c-close", 12345, "1.1.1.1", 443);
        let state = state_with_connections(vec![row]);
        process_packets(
            &state,
            &[(
                client_packet(12345, [1, 1, 1, 1], 443, 100, 0x18, b"x"),
                DLT_EN10MB,
            )],
        );
        assert!(lock_state(&state).conn_bytes.contains_key("c-close"));

        update_socket_map(&state, &HashMap::new());
        let guard = lock_state(&state);
        // Byte/minute evidence is historical and remains in the bounded LRU
        // tail; only live-row display metadata is retired immediately.
        assert!(guard.conn_bytes.contains_key("c-close"));
        assert!(!guard.conn_metadata.contains_key("c-close"));
        assert!(guard.conn_minute_activity.contains_key("c-close"));
        assert!(guard.app_bytes.contains_key("test-app"));
    }

    #[test]
    fn connection_byte_lru_eviction_is_incremental() {
        let mut cache: LruCache<String, ByteCounts> = LruCache::new(2);
        capture_lru_entry(&mut cache, "a").rx = 1;
        capture_lru_entry(&mut cache, "b").rx = 2;
        capture_lru_entry(&mut cache, "a").tx = 1;
        capture_lru_entry(&mut cache, "c").rx = 3;
        assert!(cache.peek("a").is_some());
        assert!(cache.peek("b").is_none());
        assert!(cache.peek("c").is_some());
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn passive_dns_cache_has_hard_incremental_cap() {
        let state = new_shared_state();
        let mut guard = lock_state(&state);
        for index in 0..PASSIVE_DNS_ENTRIES + 2 {
            guard.passive_dns.insert(
                IpAddr::from([10, 250, (index / 250) as u8, (index % 250) as u8]),
                PassiveDnsEntry {
                    name: format!("host-{index}.example"),
                    expires_at: now_unix() + 300,
                },
            );
        }
        assert_eq!(guard.passive_dns.len(), PASSIVE_DNS_ENTRIES);
        assert!(
            guard
                .passive_dns
                .peek(&IpAddr::from([10, 250, 0, 0]))
                .is_none()
        );
        assert!(
            guard
                .passive_dns
                .peek(&IpAddr::from([10, 250, 1, 2]))
                .is_some()
        );
    }

    #[test]
    fn fragmented_tls_client_hello_yields_sni_after_reassembly() {
        let state = state_with_connections(vec![tcp_connection_row("c1", 12345, "1.1.1.1", 443)]);
        let hello = test_client_hello(b"fragmented.example");
        let split = hello.len() / 3;
        process_packets(
            &state,
            &[(
                client_packet(12345, [1, 1, 1, 1], 443, 1000, TCP_FLAG_SYN, b""),
                DLT_EN10MB,
            )],
        );
        process_packets(
            &state,
            &[(
                client_packet(12345, [1, 1, 1, 1], 443, 1001, 0x18, &hello[..split]),
                DLT_EN10MB,
            )],
        );
        {
            let guard = lock_state(&state);
            assert!(!guard.conn_metadata.contains_key("c1"));
            assert!(!guard.tcp_flows.is_empty());
        }
        process_packets(
            &state,
            &[(
                client_packet(
                    12345,
                    [1, 1, 1, 1],
                    443,
                    1001 + split as u32,
                    0x18,
                    &hello[split..],
                ),
                DLT_EN10MB,
            )],
        );
        let guard = lock_state(&state);
        assert_eq!(
            guard
                .conn_metadata
                .peek("c1")
                .map(|meta| meta.tls_sni.as_str()),
            Some("fragmented.example")
        );
    }

    #[test]
    fn reordered_tls_client_hello_segments_still_yield_sni() {
        let state = state_with_connections(vec![tcp_connection_row("c1", 12345, "1.1.1.1", 443)]);
        let hello = test_client_hello(b"reordered.example");
        let split = 40;
        // Second half arrives before the first half.
        process_packets(
            &state,
            &[(
                client_packet(
                    12345,
                    [1, 1, 1, 1],
                    443,
                    2000 + split as u32,
                    0x18,
                    &hello[split..],
                ),
                DLT_EN10MB,
            )],
        );
        {
            let guard = lock_state(&state);
            assert!(!guard.conn_metadata.contains_key("c1"));
        }
        process_packets(
            &state,
            &[(
                client_packet(12345, [1, 1, 1, 1], 443, 2000, 0x18, &hello[..split]),
                DLT_EN10MB,
            )],
        );
        let guard = lock_state(&state);
        assert_eq!(
            guard
                .conn_metadata
                .peek("c1")
                .map(|meta| meta.tls_sni.as_str()),
            Some("reordered.example")
        );
    }

    #[test]
    fn split_http_request_reports_metadata_only_after_complete_headers() {
        let state = state_with_connections(vec![tcp_connection_row("c1", 40500, "1.1.1.1", 80)]);
        let request =
            b"GET /x HTTP/1.1\r\nHost: split.example\r\nUser-Agent: SpaceNetTest/2.0\r\n\r\n";
        let split = request
            .windows(4)
            .position(|window| window == b"Host")
            .unwrap_or(10)
            + 4;
        process_packets(
            &state,
            &[(
                client_packet(40500, [1, 1, 1, 1], 80, 500, 0x18, &request[..split]),
                DLT_EN10MB,
            )],
        );
        {
            // A header cut mid-value must not be stored as partial metadata.
            let guard = lock_state(&state);
            assert!(!guard.conn_metadata.contains_key("c1"));
        }
        process_packets(
            &state,
            &[(
                client_packet(
                    40500,
                    [1, 1, 1, 1],
                    80,
                    500 + split as u32,
                    0x18,
                    &request[split..],
                ),
                DLT_EN10MB,
            )],
        );
        let guard = lock_state(&state);
        let metadata = guard.conn_metadata.peek("c1").expect("metadata");
        assert_eq!(metadata.http_host, "split.example");
        assert_eq!(metadata.user_agent, "SpaceNetTest/2.0");
    }

    #[test]
    fn retransmitted_segment_does_not_corrupt_reassembly() {
        let state = state_with_connections(vec![tcp_connection_row("c1", 12345, "1.1.1.1", 443)]);
        let hello = test_client_hello(b"retransmit.example");
        let split = 24;
        let first = client_packet(12345, [1, 1, 1, 1], 443, 7000, 0x18, &hello[..split]);
        let first_packet = [(first, DLT_EN10MB)];
        process_packets(&state, &first_packet);
        process_packets(&state, &first_packet);
        process_packets(
            &state,
            &[(
                client_packet(
                    12345,
                    [1, 1, 1, 1],
                    443,
                    7000 + split as u32,
                    0x18,
                    &hello[split..],
                ),
                DLT_EN10MB,
            )],
        );
        let guard = lock_state(&state);
        assert_eq!(
            guard
                .conn_metadata
                .peek("c1")
                .map(|meta| meta.tls_sni.as_str()),
            Some("retransmit.example")
        );
    }

    #[test]
    fn non_metadata_protocol_releases_its_buffer() {
        let state = state_with_connections(vec![tcp_connection_row("c1", 12345, "1.1.1.1", 22)]);
        process_packets(
            &state,
            &[
                (
                    client_packet(12345, [1, 1, 1, 1], 22, 9000, TCP_FLAG_SYN, b""),
                    DLT_EN10MB,
                ),
                (
                    client_packet(12345, [1, 1, 1, 1], 22, 9001, 0x18, b"SSH-2.0-test\r\n"),
                    DLT_EN10MB,
                ),
            ],
        );
        let guard = lock_state(&state);
        let flow = guard
            .tcp_flows
            .values()
            .next()
            .expect("flow tracked before teardown");
        assert!(flow.outgoing.done);
        assert!(flow.outgoing.assembled.is_empty());
    }

    fn dns_tcp_response_frame(name: &str, ip: [u8; 4], transaction: u16) -> Vec<u8> {
        let mut dns = Vec::new();
        dns.extend_from_slice(&transaction.to_be_bytes());
        dns.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        for label in name.split('.') {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label.as_bytes());
        }
        dns.push(0);
        dns.extend_from_slice(&[0, 1, 0, 1]);
        dns.extend_from_slice(&[0xc0, 0x0c]);
        dns.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        dns.extend_from_slice(&ip);
        let mut framed = (dns.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&dns);
        framed
    }

    #[test]
    fn split_dns_over_tcp_response_yields_passive_name() {
        let state = state_with_connections(vec![tcp_connection_row("dns1", 53530, "9.9.9.9", 53)]);
        let frame = dns_tcp_response_frame("parts.example", [10, 20, 30, 40], 0x1234);
        let split = frame.len() / 2;
        process_packets(
            &state,
            &[(
                tcp_ipv4_packet(
                    [9, 9, 9, 9],
                    [192, 168, 1, 2],
                    53,
                    53530,
                    400,
                    0x18,
                    &frame[..split],
                ),
                DLT_EN10MB,
            )],
        );
        {
            let guard = lock_state(&state);
            assert!(
                !guard
                    .passive_dns
                    .contains_key(&IpAddr::from([10, 20, 30, 40]))
            );
        }
        process_packets(
            &state,
            &[(
                tcp_ipv4_packet(
                    [9, 9, 9, 9],
                    [192, 168, 1, 2],
                    53,
                    53530,
                    400 + split as u32,
                    0x18,
                    &frame[split..],
                ),
                DLT_EN10MB,
            )],
        );
        let guard = lock_state(&state);
        assert_eq!(
            guard
                .passive_dns
                .peek(&IpAddr::from([10, 20, 30, 40]))
                .map(|entry| entry.name.as_str()),
            Some("parts.example")
        );
    }

    #[test]
    fn multiple_dns_tcp_messages_in_one_segment_all_parse() {
        let state = state_with_connections(vec![tcp_connection_row("dns1", 53530, "9.9.9.9", 53)]);
        let mut payload = dns_tcp_response_frame("first.example", [10, 0, 0, 1], 0x1234);
        payload.extend_from_slice(&dns_tcp_response_frame(
            "second.example",
            [10, 0, 0, 2],
            0x5678,
        ));
        process_packets(
            &state,
            &[(
                tcp_ipv4_packet(
                    [9, 9, 9, 9],
                    [192, 168, 1, 2],
                    53,
                    53530,
                    400,
                    0x18,
                    &payload,
                ),
                DLT_EN10MB,
            )],
        );
        let guard = lock_state(&state);
        assert_eq!(
            guard
                .passive_dns
                .peek(&IpAddr::from([10, 0, 0, 1]))
                .map(|entry| entry.name.as_str()),
            Some("first.example")
        );
        assert_eq!(
            guard
                .passive_dns
                .peek(&IpAddr::from([10, 0, 0, 2]))
                .map(|entry| entry.name.as_str()),
            Some("second.example")
        );
    }

    #[test]
    fn unattributed_tcp_dns_still_uses_single_segment_parse() {
        let state = new_shared_state();
        let frame = dns_tcp_response_frame("unmatched.example", [10, 9, 9, 9], 0x1234);
        process_packets(
            &state,
            &[(
                tcp_ipv4_packet([9, 9, 9, 9], [192, 168, 1, 2], 53, 53530, 400, 0x18, &frame),
                DLT_EN10MB,
            )],
        );
        let guard = lock_state(&state);
        assert_eq!(
            guard
                .passive_dns
                .peek(&IpAddr::from([10, 9, 9, 9]))
                .map(|entry| entry.name.as_str()),
            Some("unmatched.example")
        );
    }

    #[test]
    fn rst_releases_tcp_flow_state() {
        let state = state_with_connections(vec![tcp_connection_row("c1", 12345, "1.1.1.1", 443)]);
        let hello = test_client_hello(b"closing.example");
        let split = hello.len() / 2;
        process_packets(
            &state,
            &[(
                client_packet(12345, [1, 1, 1, 1], 443, 8000, 0x18, &hello[..split]),
                DLT_EN10MB,
            )],
        );
        assert!(!lock_state(&state).tcp_flows.is_empty());
        process_packets(
            &state,
            &[(
                client_packet(
                    12345,
                    [1, 1, 1, 1],
                    443,
                    8000 + split as u32,
                    TCP_FLAG_RST,
                    b"",
                ),
                DLT_EN10MB,
            )],
        );
        assert!(lock_state(&state).tcp_flows.is_empty());
    }

    #[test]
    fn metadata_still_extracted_for_single_segment_hello() {
        let state = state_with_connections(vec![tcp_connection_row("c1", 12345, "1.1.1.1", 443)]);
        let hello = test_client_hello(b"single.example");
        process_packets(
            &state,
            &[(
                client_packet(12345, [1, 1, 1, 1], 443, 3000, 0x18, &hello),
                DLT_EN10MB,
            )],
        );
        let guard = lock_state(&state);
        assert_eq!(
            guard
                .conn_metadata
                .peek("c1")
                .map(|meta| meta.tls_sni.as_str()),
            Some("single.example")
        );
    }
}
