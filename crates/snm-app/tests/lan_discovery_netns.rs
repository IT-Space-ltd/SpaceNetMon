use snm_app::db::Db;
use snm_app::network::discovery;
use std::io;
use std::net::{IpAddr, TcpListener};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn netns_scanner_observes_tcp_responder() {
    if std::env::var("SNM_TEST_NETNS").ok().as_deref() != Some("1") {
        eprintln!("skipping: run through .devin/test-lan-discovery-netns.sh");
        return;
    }
    let interface = std::env::var("SNM_SCAN_INTERFACE").unwrap_or_else(|_| "vethsnm0".into());
    let target_ip = std::env::var("SNM_SCAN_TARGET_IP")
        .unwrap_or_else(|_| "192.168.230.2".into())
        .parse::<IpAddr>()
        .expect("SNM_SCAN_TARGET_IP must be an IP address");
    let listener = TcpListener::bind((target_ip, 9100)).expect("bind netns TCP responder");
    thread::spawn(move || {
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    drop(stream);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return,
            }
        }
    });

    let db = Arc::new(Db::open_in_memory().expect("in-memory db"));
    db.set_setting("lan_discovery_enabled", "1");
    db.set_setting("lan_discovery_consent", "1");
    db.set_setting("lan_discovery_interfaces", &interface);
    db.set_setting("lan_discovery_interval_minutes", "0");
    let state = discovery::start_lan_discovery_worker(Arc::clone(&db));
    state.request_scan();

    let deadline = Instant::now() + Duration::from_secs(32);
    loop {
        let status = state.status();
        if status.last_finished_at != 0 {
            assert!(status.targets > 0, "netns scan must have bounded targets");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for netns scan"
        );
        thread::sleep(Duration::from_millis(100));
    }

    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        if let Some(evidence) = state
            .evidence()
            .into_iter()
            .find(|evidence| evidence.ip == target_ip)
        {
            assert!(
                evidence.open_ports.contains(&9100),
                "scanner should report the netns responder port: {evidence:?}"
            );
            return;
        }
        assert!(
            Instant::now() < deadline,
            "netns scanner did not report the TCP responder"
        );
        thread::sleep(Duration::from_millis(100));
    }
}
