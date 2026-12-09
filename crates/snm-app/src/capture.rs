use crate::models::Connection;
use libloading::Library;
use std::collections::{HashMap, HashSet, VecDeque};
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

type PcapT = c_void;
type OpenLive = unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> *mut PcapT;
type Close = unsafe extern "C" fn(*mut PcapT);
type DataLink = unsafe extern "C" fn(*mut PcapT) -> c_int;
type SetNonBlock = unsafe extern "C" fn(*mut PcapT, c_int, *mut c_char) -> c_int;
type NextEx = unsafe extern "C" fn(*mut PcapT, *mut *mut PcapPacketHeader, *mut *const u8) -> c_int;
type GetErr = unsafe extern "C" fn(*mut PcapT) -> *const c_char;
type FindAllDevs = unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int;
type FreeAllDevs = unsafe extern "C" fn(*mut PcapIf);
type LibVersion = unsafe extern "C" fn() -> *const c_char;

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

struct PcapLibrary {
    _lib: Library,
    open_live: OpenLive,
    close: Close,
    datalink: DataLink,
    setnonblock: SetNonBlock,
    next_ex: NextEx,
    geterr: GetErr,
    findalldevs: FindAllDevs,
    freealldevs: FreeAllDevs,
    libversion: LibVersion,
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
            match unsafe { Library::new(name) } {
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
        Ok(Self {
            open_live: unsafe { symbol(&lib, b"pcap_open_live\0") }?,
            close: unsafe { symbol(&lib, b"pcap_close\0") }?,
            datalink: unsafe { symbol(&lib, b"pcap_datalink\0") }?,
            setnonblock: unsafe { symbol(&lib, b"pcap_setnonblock\0") }?,
            next_ex: unsafe { symbol(&lib, b"pcap_next_ex\0") }?,
            geterr: unsafe { symbol(&lib, b"pcap_geterr\0") }?,
            findalldevs: unsafe { symbol(&lib, b"pcap_findalldevs\0") }?,
            freealldevs: unsafe { symbol(&lib, b"pcap_freealldevs\0") }?,
            libversion: unsafe { symbol(&lib, b"pcap_lib_version\0") }?,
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
        let mut errbuf = [0 as c_char; 256];
        let ptr = unsafe { (lib.open_live)(name.as_ptr(), 2048, 0, 100, errbuf.as_mut_ptr()) };
        if ptr.is_null() {
            return Err(format!("{device}: {}", errbuf_text(&errbuf)));
        }
        let mut nonblock_err = [0 as c_char; 256];
        unsafe {
            let _ = (lib.setnonblock)(ptr, 1, nonblock_err.as_mut_ptr());
        }
        let datalink = unsafe { (lib.datalink)(ptr) };
        Ok(Self {
            lib,
            ptr,
            datalink,
            device: device.to_string(),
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

#[derive(Default)]
pub struct CaptureState {
    pub status: String,
    pub library_version: String,
    pub devices: Vec<String>,
    pub packets: u64,
    pub matched_packets: u64,
    pub dns_answers: u64,
    sockets_exact: HashMap<FlowKey, SocketIdentity>,
    sockets_local: HashMap<(u8, u16), Vec<SocketIdentity>>,
    pub conn_bytes: HashMap<String, ByteCounts>,
    pub app_bytes: HashMap<String, ByteCounts>,
    pub conn_metadata: HashMap<String, FlowMetadata>,
    pub conn_minute_activity: HashMap<String, HashMap<u64, ByteCounts>>,
    pub passive_dns: HashMap<IpAddr, PassiveDnsEntry>,
    pub anomalies: VecDeque<String>,
    anomaly_keys: HashSet<String>,
    privileged_prompt_blocked: bool,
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

fn set_status(state: &SharedCaptureState, status: impl Into<String>) {
    lock_state(state).status = status.into();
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
}

pub fn start_capture_worker(control: Arc<crate::ControlState>, state: SharedCaptureState) {
    std::thread::Builder::new()
        .name("spacenetmon-capture".into())
        .spawn(move || capture_loop(control, state))
        .ok();
}

fn capture_loop(control: Arc<crate::ControlState>, state: SharedCaptureState) {
    loop {
        if !control
            .capture_enabled
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            lock_state(&state).privileged_prompt_blocked = false;
            set_status(
                &state,
                "Capture disabled in Settings — socket-table monitoring remains active",
            );
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        let library = match PcapLibrary::load() {
            Ok(library) => library,
            Err(error) => {
                set_status(&state, format!("Capture unavailable — {error}"));
                std::thread::sleep(Duration::from_secs(5));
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
            );
            std::thread::sleep(Duration::from_secs(1));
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
            );
            std::thread::sleep(Duration::from_secs(3));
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
                        );
                        std::thread::sleep(Duration::from_secs(2));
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
            );
            std::thread::sleep(Duration::from_secs(5));
            continue;
        }

        {
            let mut guard = lock_state(&state);
            guard.devices = handles.iter().map(|handle| handle.device.clone()).collect();
            guard.status = format!("Capture active on {}", guard.devices.join(", "));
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
            for handle in &handles {
                let mut batch = Vec::with_capacity(64);
                for _ in 0..64 {
                    match handle.next_packet() {
                        Ok(Some(packet)) => batch.push((packet, handle.datalink)),
                        Ok(None) => break,
                        Err(error) => {
                            set_status(&state, format!("Capture restarting — {error}"));
                            reopen = true;
                            break;
                        }
                    }
                }
                if !batch.is_empty() {
                    process_packets(&state, &batch);
                }
                if reopen {
                    break;
                }
            }
            if reopen {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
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
pub fn run_capture_helper(port: u16, encoded_devices: &str) -> Result<(), String> {
    let devices = decode_helper_devices(encoded_devices)?;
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
    let mut stream = TcpStream::connect((IpAddr::from([127, 0, 0, 1]), port)).map_err(|error| {
        format!("privileged capture helper could not connect to the monitor: {error}")
    })?;
    stream.set_nodelay(true).ok();
    let mut last_heartbeat = Instant::now()
        .checked_sub(Duration::from_secs(2))
        .unwrap_or_else(Instant::now);
    loop {
        for handle in &handles {
            for _ in 0..64 {
                match handle.next_packet() {
                    Ok(Some(packet)) => {
                        // The privileged helper relays packets over loopback. Exclude that
                        // relay connection itself so capturing "all interfaces" cannot
                        // recursively amplify its own traffic.
                        let is_relay_packet =
                            parse_packet(&packet, handle.datalink).is_some_and(|parsed| {
                                parsed.proto == 6 && (parsed.sport == port || parsed.dport == port)
                            });
                        if !is_relay_packet
                            && write_helper_frame(&mut stream, handle.datalink as u32, &packet)
                                .is_err()
                        {
                            return Ok(());
                        }
                    }
                    Ok(None) => break,
                    Err(_) => return Err("capture device read failed in privileged helper".into()),
                }
            }
        }
        if last_heartbeat.elapsed() >= Duration::from_secs(1) {
            if write_helper_frame(&mut stream, u32::MAX, &[]).is_err() {
                return Ok(());
            }
            last_heartbeat = Instant::now();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(target_os = "macos")]
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(target_os = "windows")]
fn powershell_quote(value: &str) -> String {
    value.replace('\'', "''")
}

fn spawn_privileged_helper(port: u16, encoded_devices: &str) -> Result<Option<Child>, String> {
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
        let script = format!(
            "Start-Process -Verb RunAs -FilePath '{}' -ArgumentList '--capture-helper','{}','{}'",
            powershell_quote(&exe_text),
            port,
            encoded_devices
        );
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
        let shell_command = format!(
            "{} --capture-helper {} {}",
            shell_quote(&exe_text),
            port,
            encoded_devices
        );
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
    let mut child = spawn_privileged_helper(port, &encoded)?;
    set_status(
        &state,
        "Waiting for the operating-system capture-permission prompt…",
    );

    let started = Instant::now();
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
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
    let dns_answers = if parsed.proto == 17 && payload.len() >= 12 && payload.len() <= 1500 {
        parse_dns_answers(payload, false)
    } else if parsed.proto == 6 && (parsed.sport == 53 || parsed.dport == 53) {
        parse_dns_answers(payload, true)
    } else {
        Vec::new()
    };

    guard.packets = guard.packets.saturating_add(1);
    if let Some((identity, incoming)) = match_socket(guard, &parsed) {
        guard.matched_packets = guard.matched_packets.saturating_add(1);
        if !incoming && parsed.proto == 6 {
            if let Some(sni) = parse_tls_client_hello_sni(payload) {
                guard
                    .conn_metadata
                    .entry(identity.key.clone())
                    .or_default()
                    .tls_sni = sni;
            }
            if let Some(observed) = parse_http_request_metadata(payload) {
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
                let metadata = guard.conn_metadata.entry(identity.key.clone()).or_default();
                if !observed.http_host.is_empty() {
                    metadata.http_host = observed.http_host;
                }
                if !observed.user_agent.is_empty() {
                    metadata.user_agent = observed.user_agent;
                }
            } else if looks_like_tls_client_hello(payload)
                && matches!(parsed.dport, 80 | 8000 | 8080 | 8081)
            {
                push_anomaly(
                    guard,
                    format!("tls-on-http-port:{}:{}", identity.key, parsed.dport),
                    format!(
                        "{} sent TLS to HTTP-associated port {} ({}:{})",
                        identity.app, parsed.dport, parsed.dst, parsed.dport
                    ),
                );
            }
        }
        {
            let conn_entry = guard.conn_bytes.entry(identity.key.clone()).or_default();
            if incoming {
                conn_entry.rx = conn_entry.rx.saturating_add(parsed.ip_len as u64);
            } else {
                conn_entry.tx = conn_entry.tx.saturating_add(parsed.ip_len as u64);
            }
        }
        {
            let app_entry = guard.app_bytes.entry(identity.app).or_default();
            if incoming {
                app_entry.rx = app_entry.rx.saturating_add(parsed.ip_len as u64);
            } else {
                app_entry.tx = app_entry.tx.saturating_add(parsed.ip_len as u64);
            }
        }
        let minute = now / 60;
        let minute_entry = guard
            .conn_minute_activity
            .entry(identity.key)
            .or_default()
            .entry(minute)
            .or_default();
        if incoming {
            minute_entry.rx = minute_entry.rx.saturating_add(parsed.ip_len as u64);
        } else {
            minute_entry.tx = minute_entry.tx.saturating_add(parsed.ip_len as u64);
        }
        if guard.packets.is_multiple_of(4096) {
            let cutoff_minute = now.saturating_sub(24 * 60 * 60) / 60;
            guard.conn_minute_activity.retain(|_, minutes| {
                minutes.retain(|minute, _| *minute >= cutoff_minute);
                !minutes.is_empty()
            });
        }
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
    if guard.passive_dns.len() > 4096 {
        guard.passive_dns.retain(|_, entry| entry.expires_at > now);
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
    let header_len = if proto == 6 {
        if data.len() < transport + 13 {
            return None;
        }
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
        let Some(metadata) = guard.conn_metadata.get(&conn.key) else {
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
        if let Some(entry) = guard.passive_dns.get(&ip)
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

    #[test]
    fn parses_tls_client_hello_sni() {
        let host = b"example.com";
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
    fn capture_permission_errors_are_detected() {
        assert!(is_permission_error(
            "any: You don't have permission to capture on that device"
        ));
        assert!(is_permission_error("Operation not permitted"));
        assert!(!is_permission_error("libpcap library not found"));
    }
}
