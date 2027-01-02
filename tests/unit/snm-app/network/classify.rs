use super::*;

fn services(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

#[test]
fn classification_table_covers_required_device_kinds() {
    let cases = [
        ("", "macbook-air", "", &[][..], DeviceKind::Laptop, 80),
        ("", "office-desktop", "", &[][..], DeviceKind::Desktop, 75),
        ("", "iphone-home", "", &[][..], DeviceKind::Phone, 80),
        ("", "ipad-home", "", &[][..], DeviceKind::Tablet, 80),
        ("", "", "MacBook Pro", &[][..], DeviceKind::Laptop, 80),
        ("", "", "Kitchen iPad", &[][..], DeviceKind::Tablet, 80),
        ("", "", "Apple TV", &["airplay"][..], DeviceKind::Tv, 85),
        (
            "Sonos Inc.",
            "",
            "Kitchen Sonos",
            &["raop"][..],
            DeviceKind::Speaker,
            90,
        ),
        (
            "Canon Inc.",
            "office-printer",
            "",
            &["ipp"][..],
            DeviceKind::Printer,
            95,
        ),
        ("", "router", "", &[][..], DeviceKind::Router, 75),
        (
            "",
            "hallway-access-point",
            "",
            &[][..],
            DeviceKind::SwitchAccessPoint,
            70,
        ),
        (
            "Synology Inc.",
            "diskstation",
            "",
            &["smb"][..],
            DeviceKind::Nas,
            90,
        ),
        (
            "Axis Communications AB",
            "axis-camera",
            "",
            &[][..],
            DeviceKind::Camera,
            85,
        ),
        (
            "Nintendo Co., Ltd.",
            "nintendo-switch",
            "",
            &[][..],
            DeviceKind::GameConsole,
            90,
        ),
        (
            "Shelly Europe",
            "shelly-relay",
            "",
            &[][..],
            DeviceKind::SmartHome,
            85,
        ),
    ];
    for (vendor, hostname, mdns_name, service_list, kind, minimum_confidence) in cases {
        let guess = classify_device(
            vendor,
            hostname,
            mdns_name,
            &services(service_list),
            false,
            false,
        );
        assert_eq!(
            guess.kind, kind,
            "{vendor} {hostname} {mdns_name}: {}",
            guess.reason
        );
        assert!(
            guess.confidence >= minimum_confidence,
            "{} below {minimum_confidence}",
            guess.confidence
        );
        assert!(!guess.reason.is_empty());
    }
}

#[test]
fn gateway_and_unknown_results_have_explicit_reasons() {
    let gateway = classify_device("", "", "", &[], true, false);
    assert_eq!(gateway.kind, DeviceKind::Router);
    assert_eq!(gateway.confidence, 90);
    assert!(gateway.reason.contains("routing table"));
    let unknown = classify_device("", "", "", &[], false, false);
    assert_eq!(unknown.kind, DeviceKind::Unknown);
    assert_eq!(unknown.confidence, 0);
    assert!(!unknown.reason.is_empty());
    let local = classify_device("", "", "", &[], false, true);
    assert_eq!(local.kind, DeviceKind::ThisComputer);
    assert_eq!(local.confidence, 100);
}

#[test]
fn weak_file_sharing_alone_does_not_claim_a_nas_strongly() {
    let guess = classify_device("", "", "", &services(&["smb"]), false, false);
    assert_eq!(guess.kind, DeviceKind::Nas);
    assert_eq!(guess.confidence, 35);
}

#[test]
fn active_open_ports_add_bounded_printer_nas_and_camera_evidence() {
    let printer = classify_device_with_ports("", "", "", &[], &[9100], false, false);
    assert_eq!(printer.kind, DeviceKind::Printer);
    assert!(printer.confidence >= 82);
    assert!(printer.reason.contains("active scan"));

    let nas = classify_device_with_ports("", "", "", &[], &[548], false, false);
    assert_eq!(nas.kind, DeviceKind::Nas);
    assert!(nas.confidence >= 64);

    let camera = classify_device_with_ports("", "", "", &[], &[554], false, false);
    assert_eq!(camera.kind, DeviceKind::Camera);
    assert!(camera.confidence >= 58);

    let weak_smb = classify_device_with_ports("", "", "", &[], &[445], false, false);
    assert_eq!(weak_smb.kind, DeviceKind::Nas);
    assert!(weak_smb.confidence < 50);
}
