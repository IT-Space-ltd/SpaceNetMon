// Standalone Linux loop-level PF02 measurement harness. It intentionally does
// not use or compile snm-app: `before` reconstructs the exact packet-read
// shape from the pre-change capture loop (at most 64 packets, copy batches,
// then a fixed 20 ms sleep), while `after` mirrors the new 1024-packet
// fairness drain, 64-packet processing batches, and descriptor-poll idle wait.
// Packet parsing/correlation is represented only by batch copying/counting, so
// this is a comparative loop-transport measurement; the full application-level
// DNS/SNI correctness evidence remains crates/snm-app/tests/capture_netns.rs.

use std::ffi::CString;
use std::os::raw::{c_char, c_int, c_long, c_uint, c_ulong, c_void};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

type PcapT = c_void;
type OpenLive = unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> *mut PcapT;
type SetNonBlock = unsafe extern "C" fn(*mut PcapT, c_int, *mut c_char) -> c_int;
type DataLink = unsafe extern "C" fn(*mut PcapT) -> c_int;
type NextEx = unsafe extern "C" fn(*mut PcapT, *mut *mut PcapPacketHeader, *mut *const u8) -> c_int;
type StatsFn = unsafe extern "C" fn(*mut PcapT, *mut PcapStat) -> c_int;
type SelectableFd = unsafe extern "C" fn(*mut PcapT) -> c_int;
type RequiredSelectTimeout = unsafe extern "C" fn(*mut PcapT) -> *mut Timeval;

#[repr(C)]
struct PcapPacketHeader {
    ts_sec: c_long,
    ts_usec: c_long,
    caplen: c_uint,
    len: c_uint,
}

#[repr(C)]
struct Timeval {
    tv_sec: c_long,
    tv_usec: c_long,
}

#[repr(C)]
#[derive(Default)]
struct PcapStat {
    ps_recv: c_uint,
    ps_drop: c_uint,
    ps_ifdrop: c_uint,
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

#[derive(Clone, Copy)]
struct PcapOps {
    setnonblock: SetNonBlock,
    datalink: DataLink,
    next_ex: NextEx,
    stats: StatsFn,
    selectable_fd: Option<SelectableFd>,
    required_select_timeout: Option<RequiredSelectTimeout>,
}

unsafe impl Send for PcapOps {}

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
}

static PACKETS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
static FIRST_CAPLEN: AtomicU64 = AtomicU64::new(0);
static NONUNIFORM_CAPLEN: AtomicU64 = AtomicU64::new(0);
static READ_ERRORS: AtomicU64 = AtomicU64::new(0);
static STOP_CAPTURE: AtomicBool = AtomicBool::new(false);
static KERNEL_RECV: AtomicU64 = AtomicU64::new(0);
static KERNEL_DROP: AtomicU64 = AtomicU64::new(0);
static KERNEL_IFDROP: AtomicU64 = AtomicU64::new(0);

unsafe fn load_symbol<T>(lib: *mut c_void, name: &'static [u8]) -> T {
    let ptr = unsafe { dlsym(lib, name.as_ptr().cast()) };
    assert!(
        !ptr.is_null(),
        "missing libpcap symbol {}",
        String::from_utf8_lossy(name)
    );
    unsafe { std::mem::transmute_copy::<*mut c_void, T>(&ptr) }
}

unsafe fn load_optional_symbol<T>(lib: *mut c_void, name: &'static [u8]) -> Option<T> {
    let ptr = unsafe { dlsym(lib, name.as_ptr().cast()) };
    if ptr.is_null() {
        None
    } else {
        Some(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&ptr) })
    }
}

fn count_batch(batch: &[Vec<u8>]) {
    for packet in batch {
        let caplen = packet.len() as u64;
        let first = FIRST_CAPLEN.load(Ordering::Relaxed);
        if first == 0 {
            let _ = FIRST_CAPLEN.compare_exchange(0, caplen, Ordering::Relaxed, Ordering::Relaxed);
        } else if first != caplen {
            NONUNIFORM_CAPLEN.store(1, Ordering::Relaxed);
        }
        PACKETS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(caplen, Ordering::Relaxed);
    }
}

fn next_packet(ops: &PcapOps, handle: *mut PcapT) -> Result<Option<Vec<u8>>, String> {
    let mut header: *mut PcapPacketHeader = std::ptr::null_mut();
    let mut data: *const u8 = std::ptr::null();
    let result = unsafe { (ops.next_ex)(handle, &mut header, &mut data) };
    match result {
        1 if !header.is_null() && !data.is_null() => {
            let caplen = unsafe { (*header).caplen } as usize;
            Ok(Some(
                unsafe { std::slice::from_raw_parts(data, caplen) }.to_vec(),
            ))
        }
        1 => Err("pcap_next_ex returned a null packet/header".into()),
        0 => Ok(None),
        -2 => Ok(None),
        code => Err(format!("pcap_next_ex failed with {code}")),
    }
}

fn publish_stats(ops: &PcapOps, handle: *mut PcapT) {
    let mut raw = PcapStat::default();
    if unsafe { (ops.stats)(handle, &mut raw) } == 0 {
        KERNEL_RECV.store(raw.ps_recv as u64, Ordering::Relaxed);
        KERNEL_DROP.store(raw.ps_drop as u64, Ordering::Relaxed);
        KERNEL_IFDROP.store(raw.ps_ifdrop as u64, Ordering::Relaxed);
    }
}

fn wait_after(ops: &PcapOps, handle: *mut PcapT) {
    let preferred = Duration::from_millis(250);
    let mut timeout = preferred;
    if let Some(required_select_timeout) = ops.required_select_timeout {
        let ptr = unsafe { required_select_timeout(handle) };
        if !ptr.is_null() {
            let value = unsafe { &*ptr };
            if value.tv_sec >= 0 && value.tv_usec >= 0 {
                let required = Duration::new(
                    value.tv_sec as u64,
                    (value.tv_usec.clamp(0, 999_999) as u32) * 1000,
                );
                timeout = timeout.min(required.max(Duration::from_millis(1)));
            }
        }
    }
    let fd = ops
        .selectable_fd
        .map(|selectable_fd| unsafe { selectable_fd(handle) })
        .unwrap_or(-1);
    if fd < 0 {
        thread::sleep(timeout.min(Duration::from_millis(100)));
        return;
    }
    let mut pollfd = PollFd {
        fd,
        events: 1,
        revents: 0,
    };
    let millis = timeout.as_millis().clamp(1, c_int::MAX as u128) as c_int;
    let _ = unsafe { poll(&mut pollfd, 1, millis) };
}

fn capture_thread(mode_before: bool, ops: PcapOps, handle_addr: usize) {
    let handle = handle_addr as *mut PcapT;
    while !STOP_CAPTURE.load(Ordering::Relaxed) {
        if mode_before {
            let mut batch = Vec::with_capacity(64);
            for _ in 0..64 {
                match next_packet(&ops, handle) {
                    Ok(Some(packet)) => batch.push(packet),
                    Ok(None) => break,
                    Err(_) => {
                        READ_ERRORS.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                }
            }
            if !batch.is_empty() {
                count_batch(&batch);
            }
            thread::sleep(Duration::from_millis(20));
        } else {
            let mut batch = Vec::with_capacity(64);
            let mut drained = 0usize;
            loop {
                if drained >= 1024 {
                    break;
                }
                match next_packet(&ops, handle) {
                    Ok(Some(packet)) => {
                        drained += 1;
                        batch.push(packet);
                        if batch.len() >= 64 {
                            count_batch(&batch);
                            batch.clear();
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        READ_ERRORS.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                }
            }
            if !batch.is_empty() {
                count_batch(&batch);
            }
            publish_stats(&ops, handle);
            if drained < 1024 {
                wait_after(&ops, handle);
            }
        }
    }
}

fn schedstat() -> Option<(u64, u64)> {
    for entry in std::fs::read_dir("/proc/self/task").ok()? {
        let entry = entry.ok()?;
        let comm = std::fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
        if comm.trim() == "pf02loopcap" {
            let text = std::fs::read_to_string(entry.path().join("schedstat")).ok()?;
            let fields = text.split_whitespace().collect::<Vec<_>>();
            return Some((fields.first()?.parse().ok()?, fields.get(2)?.parse().ok()?));
        }
    }
    None
}

fn sched_delta(start: Option<(u64, u64)>, end: Option<(u64, u64)>, elapsed: f64) -> (f64, f64) {
    let (Some((runtime0, slices0)), Some((runtime1, slices1))) = (start, end) else {
        return (f64::NAN, f64::NAN);
    };
    (
        (runtime1.saturating_sub(runtime0) as f64 / 1e9) / elapsed * 100.0,
        slices1.saturating_sub(slices0) as f64 / elapsed,
    )
}

fn dns_response_payload() -> Vec<u8> {
    let mut dns = Vec::new();
    dns.extend_from_slice(&0x42u16.to_be_bytes());
    dns.extend_from_slice(&0x8180u16.to_be_bytes());
    dns.extend_from_slice(&0u16.to_be_bytes());
    dns.extend_from_slice(&1u16.to_be_bytes());
    dns.extend_from_slice(&0u16.to_be_bytes());
    dns.extend_from_slice(&0u16.to_be_bytes());
    for label in ["stress-node", "example"] {
        dns.push(label.len() as u8);
        dns.extend_from_slice(label.as_bytes());
    }
    dns.push(0);
    dns.extend_from_slice(&1u16.to_be_bytes());
    dns.extend_from_slice(&1u16.to_be_bytes());
    dns.extend_from_slice(&60u32.to_be_bytes());
    dns.extend_from_slice(&4u16.to_be_bytes());
    dns.extend_from_slice(&[192, 0, 2, 42]);
    while dns.len() < 96 {
        dns.push(0);
    }
    dns
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let mode_before = match mode.as_str() {
        "before" => true,
        "after" => false,
        _ => panic!("usage: pf02-capture-loop-measure before|after"),
    };
    assert_eq!(
        std::env::var("SNM_TEST_NETNS").ok().as_deref(),
        Some("1"),
        "run only inside the isolated network namespace"
    );

    let libname = CString::new("libpcap.so.0.8").unwrap();
    const RTLD_NOW: c_int = 2;
    let lib = unsafe { dlopen(libname.as_ptr(), RTLD_NOW) };
    assert!(!lib.is_null(), "dlopen libpcap.so.0.8 failed");
    let open_live: OpenLive = unsafe { load_symbol(lib, b"pcap_open_live\0") };
    let ops = PcapOps {
        setnonblock: unsafe { load_symbol(lib, b"pcap_setnonblock\0") },
        datalink: unsafe { load_symbol(lib, b"pcap_datalink\0") },
        next_ex: unsafe { load_symbol(lib, b"pcap_next_ex\0") },
        stats: unsafe { load_symbol(lib, b"pcap_stats\0") },
        selectable_fd: unsafe { load_optional_symbol(lib, b"pcap_get_selectable_fd\0") },
        required_select_timeout: unsafe {
            load_optional_symbol(lib, b"pcap_get_required_select_timeout\0")
        },
    };

    let device = CString::new("lo").unwrap();
    let mut errbuf = [0 as c_char; 256];
    let handle = unsafe { open_live(device.as_ptr(), 2048, 0, 100, errbuf.as_mut_ptr()) };
    assert!(!handle.is_null(), "pcap_open_live failed");
    assert_eq!(
        unsafe { (ops.setnonblock)(handle, 1, errbuf.as_mut_ptr()) },
        0,
        "pcap_setnonblock failed"
    );
    let datalink = unsafe { (ops.datalink)(handle) };

    let handle_addr = handle as usize;
    publish_stats(&ops, handle);
    let capture_thread = thread::Builder::new()
        .name("pf02loopcap".into())
        .spawn(move || capture_thread(mode_before, ops, handle_addr))
        .expect("spawn capture measurement thread");
    thread::sleep(Duration::from_millis(300));

    let idle0 = schedstat();
    let idle_start = Instant::now();
    thread::sleep(Duration::from_secs(2));
    let idle_elapsed = idle_start.elapsed().as_secs_f64();
    let idle1 = schedstat();
    let (idle_cpu, idle_sched) = sched_delta(idle0, idle1, idle_elapsed);
    let idle_packets = PACKETS.load(Ordering::Relaxed);

    let server = std::net::UdpSocket::bind(("127.0.0.1", 53)).expect("bind UDP source");
    let client = std::net::UdpSocket::bind(("127.0.0.1", 24153)).expect("bind UDP target");
    let target = client.local_addr().expect("target address");
    let payload = dns_response_payload();
    assert_eq!(payload.len(), 96);

    const STRESS_COUNT: usize = 24_000;
    const STRESS_BATCH: usize = 80;
    let before_packets = PACKETS.load(Ordering::Relaxed);
    let before_bytes = BYTES.load(Ordering::Relaxed);
    let before_recv = KERNEL_RECV.load(Ordering::Relaxed);
    let before_drop = KERNEL_DROP.load(Ordering::Relaxed);
    let before_ifdrop = KERNEL_IFDROP.load(Ordering::Relaxed);
    let load0 = schedstat();
    let load_start = Instant::now();
    let mut sent = 0usize;
    for batch in 0..(STRESS_COUNT / STRESS_BATCH) {
        for _ in 0..STRESS_BATCH {
            server
                .send_to(&payload, target)
                .expect("send stress DNS-shaped UDP");
            sent += 1;
        }
        if batch + 1 != STRESS_COUNT / STRESS_BATCH {
            thread::sleep(Duration::from_millis(10));
        }
    }
    let load_elapsed = load_start.elapsed().as_secs_f64();
    let load1 = schedstat();
    let during_packets = PACKETS.load(Ordering::Relaxed) - before_packets;
    let during_bytes = BYTES.load(Ordering::Relaxed) - before_bytes;
    let (load_cpu, load_sched) = sched_delta(load0, load1, load_elapsed);

    // Use one fixed drain/settle window for both modes so the measurements are
    // procedurally identical. Eight seconds is long enough for the old loop to
    // expose its backlog behavior while remaining a short regression harness.
    thread::sleep(Duration::from_secs(8));
    STOP_CAPTURE.store(true, Ordering::Relaxed);
    capture_thread
        .join()
        .expect("join capture measurement thread");
    publish_stats(&ops, handle);
    let final_packets = PACKETS.load(Ordering::Relaxed) - before_packets;
    let final_bytes = BYTES.load(Ordering::Relaxed) - before_bytes;
    let kernel_received = KERNEL_RECV
        .load(Ordering::Relaxed)
        .saturating_sub(before_recv);
    let kernel_dropped = KERNEL_DROP
        .load(Ordering::Relaxed)
        .saturating_sub(before_drop);
    let kernel_ifdrop = KERNEL_IFDROP
        .load(Ordering::Relaxed)
        .saturating_sub(before_ifdrop);
    let frame_len = FIRST_CAPLEN.load(Ordering::Relaxed);
    let expected_frame_bytes = frame_len * sent as u64;

    println!(
        "PF02_LOOP_{} datalink={} idle_seconds={:.3} idle_cpu_percent={:.3} idle_sched_per_sec={:.3} idle_packets={} loaded_seconds={:.3} sent_udp={} send_rate_per_sec={:.1} counted_packets_during_load={} counted_bytes_during_load={} throughput_packets_per_sec={:.1} loaded_cpu_percent={:.3} loaded_sched_per_sec={:.3} final_counted_packets={} final_counted_bytes={} frame_len={} expected_frame_bytes={} missing_frame_bytes={} kernel_received_delta={} kernel_drop_delta={} kernel_ifdrop_delta={} nonuniform_caplen={} read_errors={}",
        mode.to_uppercase(),
        datalink,
        idle_elapsed,
        idle_cpu,
        idle_sched,
        idle_packets,
        load_elapsed,
        sent,
        sent as f64 / load_elapsed,
        during_packets,
        during_bytes,
        during_packets as f64 / load_elapsed,
        load_cpu,
        load_sched,
        final_packets,
        final_bytes,
        frame_len,
        expected_frame_bytes,
        expected_frame_bytes.saturating_sub(final_bytes),
        kernel_received,
        kernel_dropped,
        kernel_ifdrop,
        NONUNIFORM_CAPLEN.load(Ordering::Relaxed),
        READ_ERRORS.load(Ordering::Relaxed),
    );
}
