use super::DeviceKind;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceKindGuess {
    pub kind: DeviceKind,
    pub confidence: u8,
    pub reason: String,
}

#[derive(Clone, Debug)]
struct Candidate {
    kind: DeviceKind,
    confidence: u8,
    source: &'static str,
    reason: String,
}

/// Pure local device-kind inference. Inputs must already be locally observed;
/// this function performs no I/O and treats weak vendor-only matches as low
/// confidence rather than proof of a device type.
pub fn classify_device(
    vendor: &str,
    hostname: &str,
    mdns_name: &str,
    mdns_services: &[String],
    gateway: bool,
    this_computer: bool,
) -> DeviceKindGuess {
    classify_device_with_ports(
        vendor,
        hostname,
        mdns_name,
        mdns_services,
        &[],
        gateway,
        this_computer,
    )
}

/// Port-augmented local inference used only after explicit opt-in active LAN
/// discovery. Open TCP ports are weak evidence on their own; strong mDNS,
/// gateway, hostname, and vendor evidence still dominates through the same
/// deterministic candidate merge.
pub fn classify_device_with_ports(
    vendor: &str,
    hostname: &str,
    mdns_name: &str,
    mdns_services: &[String],
    open_ports: &[u16],
    gateway: bool,
    this_computer: bool,
) -> DeviceKindGuess {
    if this_computer {
        return DeviceKindGuess {
            kind: DeviceKind::ThisComputer,
            confidence: 100,
            reason: "local interface inventory identifies this computer".into(),
        };
    }

    let vendor = normalize(vendor);
    let hostname = normalize(hostname);
    let mdns_name = normalize(mdns_name);
    let services = mdns_services
        .iter()
        .map(|service| normalize(service))
        .collect::<Vec<_>>();
    let service_text = services.join(" ");
    let mdns_text = format!("{mdns_name} {service_text}");
    let host_tokens = tokens(&hostname);
    let mdns_tokens = tokens(&mdns_text);

    let mut candidates = Vec::new();

    if has_service(
        &services,
        &["printer", "ipp", "ipps", "pdl-datastream", "pdl"],
    ) {
        add(
            &mut candidates,
            DeviceKind::Printer,
            90,
            "mdns",
            "mDNS printer service advertisement",
        );
    }
    if has_service(&services, &["scanner"]) {
        add(
            &mut candidates,
            DeviceKind::Printer,
            70,
            "mdns",
            "mDNS scanner service on a likely multifunction printer",
        );
    }
    if has_service(&services, &["androidtv"]) {
        add(
            &mut candidates,
            DeviceKind::Tv,
            90,
            "mdns",
            "mDNS Android TV service advertisement",
        );
    } else if has_service(&services, &["googlecast"]) {
        add(
            &mut candidates,
            DeviceKind::Tv,
            75,
            "mdns",
            "mDNS Google Cast service advertisement",
        );
    }
    if has_service(&services, &["raop", "airplay"]) {
        add(
            &mut candidates,
            DeviceKind::Speaker,
            70,
            "mdns",
            "mDNS AirPlay audio service advertisement",
        );
    }
    if has_service(&services, &["homekit", "matter"]) {
        add(
            &mut candidates,
            DeviceKind::SmartHome,
            78,
            "mdns",
            "mDNS smart-home service advertisement",
        );
    }
    if has_service(&services, &["workstation"]) {
        add(
            &mut candidates,
            DeviceKind::Desktop,
            62,
            "mdns",
            "mDNS workstation service advertisement",
        );
    }
    if has_service(&services, &["smb", "afpovertcp", "nfs"]) {
        add(
            &mut candidates,
            DeviceKind::Nas,
            35,
            "mdns",
            "mDNS file-sharing service advertisement",
        );
    }

    if contains_any(&mdns_text, &["apple tv", "appletv"]) {
        add(
            &mut candidates,
            DeviceKind::Tv,
            90,
            "mdns",
            "mDNS model/name identifies Apple TV",
        );
    }
    if contains_any(
        &mdns_text,
        &[
            "android tv",
            "google tv",
            "fire tv",
            "smart tv",
            "television",
            "bravia",
            "roku",
            "chromecast",
        ],
    ) {
        add(
            &mut candidates,
            DeviceKind::Tv,
            84,
            "mdns",
            "mDNS model/name looks like a TV or streaming display",
        );
    }
    if contains_any(
        &mdns_text,
        &[
            "sonos",
            "homepod",
            "speaker",
            "soundbar",
            "echo dot",
            "echo studio",
        ],
    ) {
        add(
            &mut candidates,
            DeviceKind::Speaker,
            84,
            "mdns",
            "mDNS model/name looks like a speaker",
        );
    }
    if contains_any(
        &mdns_text,
        &[
            "printer",
            "laserjet",
            "inkjet",
            "officejet",
            "deskjet",
            "pixma",
            "ecotank",
            "workforce",
        ],
    ) {
        add(
            &mut candidates,
            DeviceKind::Printer,
            84,
            "mdns",
            "mDNS model/name looks like a printer",
        );
    }
    if contains_any(
        &mdns_text,
        &["diskstation", "rackstation", "synology", "qnap", "nas"],
    ) || has_token(&mdns_tokens, "nas")
    {
        add(
            &mut candidates,
            DeviceKind::Nas,
            84,
            "mdns",
            "mDNS model/name looks like network-attached storage",
        );
    }
    if contains_any(
        &mdns_text,
        &[
            "camera",
            "webcam",
            "doorbell",
            "reolink",
            "hikvision",
            "dahua",
            "amcrest",
        ],
    ) {
        add(
            &mut candidates,
            DeviceKind::Camera,
            82,
            "mdns",
            "mDNS model/name looks like a camera or video doorbell",
        );
    }
    if contains_any(
        &mdns_text,
        &[
            "xbox",
            "playstation",
            "ps4",
            "ps5",
            "nintendo",
            "steam deck",
            "steamdeck",
        ],
    ) {
        add(
            &mut candidates,
            DeviceKind::GameConsole,
            84,
            "mdns",
            "mDNS model/name looks like a game console",
        );
    }

    if contains_any(&mdns_text, &["iphone"])
        || has_token(&mdns_tokens, "pixel")
        || has_token(&mdns_tokens, "galaxy")
    {
        add(
            &mut candidates,
            DeviceKind::Phone,
            82,
            "mdns",
            "mDNS model/name looks like a phone",
        );
    }
    if contains_any(&mdns_text, &["ipad", "tablet"]) {
        add(
            &mut candidates,
            DeviceKind::Tablet,
            82,
            "mdns",
            "mDNS model/name looks like a tablet",
        );
    }
    if contains_any(
        &mdns_text,
        &[
            "macbook", "laptop", "notebook", "thinkpad", "zenbook", "vivobook", "ideapad",
        ],
    ) {
        add(
            &mut candidates,
            DeviceKind::Laptop,
            82,
            "mdns",
            "mDNS model/name looks like a laptop",
        );
    }
    if contains_any(
        &mdns_text,
        &[
            "imac",
            "mac mini",
            "mac pro",
            "desktop",
            "workstation",
            "tower",
        ],
    ) {
        add(
            &mut candidates,
            DeviceKind::Desktop,
            74,
            "mdns",
            "mDNS model/name looks like a desktop computer",
        );
    }
    if contains_any(&mdns_text, &["router", "gateway", "modem", "mesh"]) {
        add(
            &mut candidates,
            DeviceKind::Router,
            78,
            "mdns",
            "mDNS model/name looks like a router or gateway",
        );
    }
    if contains_any(&mdns_text, &["access point", "wifi", "wireless", "switch"])
        || has_token(&mdns_tokens, "ap")
    {
        add(
            &mut candidates,
            DeviceKind::SwitchAccessPoint,
            74,
            "mdns",
            "mDNS model/name looks like a switch or access point",
        );
    }
    if contains_any(
        &mdns_text,
        &[
            "home assistant",
            "zigbee",
            "zwave",
            "tasmota",
            "shelly",
            "smartthings",
            "thermostat",
            "wemo",
            "kasa",
            "tuya",
        ],
    ) {
        add(
            &mut candidates,
            DeviceKind::SmartHome,
            78,
            "mdns",
            "mDNS model/name looks like a smart-home or IoT device",
        );
    }

    if contains_any(&hostname, &["iphone"])
        || has_token(&host_tokens, "pixel")
        || has_token(&host_tokens, "galaxy")
    {
        add(
            &mut candidates,
            DeviceKind::Phone,
            84,
            "hostname",
            "hostname looks like a phone",
        );
    } else if contains_any(&hostname, &["android", "mobile", "phone"]) {
        add(
            &mut candidates,
            DeviceKind::Phone,
            68,
            "hostname",
            "hostname suggests a mobile phone",
        );
    }
    if contains_any(&hostname, &["ipad", "tablet"]) {
        add(
            &mut candidates,
            DeviceKind::Tablet,
            84,
            "hostname",
            "hostname looks like a tablet",
        );
    }
    if contains_any(
        &hostname,
        &[
            "macbook", "laptop", "notebook", "thinkpad", "zenbook", "vivobook", "ideapad", "xps",
            "yoga",
        ],
    ) {
        add(
            &mut candidates,
            DeviceKind::Laptop,
            82,
            "hostname",
            "hostname looks like a laptop",
        );
    }
    if contains_any(
        &hostname,
        &[
            "imac",
            "mac-mini",
            "macmini",
            "mac-pro",
            "macpro",
            "desktop",
            "workstation",
            "tower",
            "nuc",
        ],
    ) || has_token(&host_tokens, "pc")
    {
        add(
            &mut candidates,
            DeviceKind::Desktop,
            76,
            "hostname",
            "hostname looks like a desktop computer",
        );
    }
    if contains_any(
        &hostname,
        &[
            "tv",
            "television",
            "bravia",
            "roku",
            "chromecast",
            "firetv",
            "fire-tv",
        ],
    ) {
        add(
            &mut candidates,
            DeviceKind::Tv,
            82,
            "hostname",
            "hostname looks like a TV or streaming display",
        );
    }
    if contains_any(&hostname, &["speaker", "soundbar", "sonos", "homepod"]) {
        add(
            &mut candidates,
            DeviceKind::Speaker,
            82,
            "hostname",
            "hostname looks like a speaker",
        );
    }
    if contains_any(
        &hostname,
        &[
            "printer",
            "laserjet",
            "inkjet",
            "officejet",
            "deskjet",
            "pixma",
        ],
    ) {
        add(
            &mut candidates,
            DeviceKind::Printer,
            82,
            "hostname",
            "hostname looks like a printer",
        );
    }
    if contains_any(
        &hostname,
        &["diskstation", "rackstation", "synology", "qnap"],
    ) || has_token(&host_tokens, "nas")
    {
        add(
            &mut candidates,
            DeviceKind::Nas,
            84,
            "hostname",
            "hostname looks like network-attached storage",
        );
    }
    if contains_any(&hostname, &["camera", "ipcam", "webcam", "doorbell"]) {
        add(
            &mut candidates,
            DeviceKind::Camera,
            80,
            "hostname",
            "hostname looks like a camera or video doorbell",
        );
    }
    if contains_any(
        &hostname,
        &[
            "xbox",
            "playstation",
            "ps4",
            "ps5",
            "nintendo",
            "steamdeck",
            "steam-deck",
        ],
    ) {
        add(
            &mut candidates,
            DeviceKind::GameConsole,
            86,
            "hostname",
            "hostname looks like a game console",
        );
    }
    if contains_any(&hostname, &["router", "gateway", "modem", "mesh"]) {
        add(
            &mut candidates,
            DeviceKind::Router,
            76,
            "hostname",
            "hostname looks like a router or gateway",
        );
    }
    if contains_any(
        &hostname,
        &["access-point", "accesspoint", "wifi", "wireless", "switch"],
    ) || has_token(&host_tokens, "ap")
    {
        add(
            &mut candidates,
            DeviceKind::SwitchAccessPoint,
            74,
            "hostname",
            "hostname looks like a switch or access point",
        );
    }
    if contains_any(
        &hostname,
        &[
            "home-assistant",
            "homeassistant",
            "zigbee",
            "zwave",
            "tasmota",
            "shelly",
            "smartthings",
            "thermostat",
            "wemo",
            "kasa",
            "tuya",
            "hue",
            "ring",
            "nest",
            "iot",
        ],
    ) {
        add(
            &mut candidates,
            DeviceKind::SmartHome,
            80,
            "hostname",
            "hostname looks like a smart-home or IoT device",
        );
    }

    if contains_any(
        &vendor,
        &[
            "canon",
            "epson",
            "brother",
            "xerox",
            "lexmark",
            "kyocera",
            "ricoh",
            "zebra technologies",
            "dymo",
        ],
    ) {
        add(
            &mut candidates,
            DeviceKind::Printer,
            56,
            "vendor",
            "OUI vendor is primarily a printer/scanner manufacturer",
        );
    }
    if contains_any(&vendor, &["synology", "qnap", "asustor"]) {
        add(
            &mut candidates,
            DeviceKind::Nas,
            70,
            "vendor",
            "OUI vendor is a network-attached-storage manufacturer",
        );
    }
    if contains_any(
        &vendor,
        &[
            "ubiquiti", "mikrotik", "cisco", "netgear", "tp-link", "d-link", "linksys", "aruba",
            "ruckus", "zyxel", "fortinet",
        ],
    ) {
        add(
            &mut candidates,
            DeviceKind::Router,
            52,
            "vendor",
            "OUI vendor is a network-equipment manufacturer",
        );
    }
    if contains_any(
        &vendor,
        &[
            "axis communications",
            "hikvision",
            "dahua",
            "reolink",
            "amcrest",
            "vivotek",
            "uniview",
        ],
    ) {
        add(
            &mut candidates,
            DeviceKind::Camera,
            70,
            "vendor",
            "OUI vendor is a camera manufacturer",
        );
    }
    if contains_any(&vendor, &["sonos"]) {
        add(
            &mut candidates,
            DeviceKind::Speaker,
            75,
            "vendor",
            "OUI vendor is a speaker manufacturer",
        );
    }
    if contains_any(&vendor, &["roku"]) {
        add(
            &mut candidates,
            DeviceKind::Tv,
            72,
            "vendor",
            "OUI vendor is a streaming-display manufacturer",
        );
    }
    if contains_any(&vendor, &["nintendo"]) {
        add(
            &mut candidates,
            DeviceKind::GameConsole,
            74,
            "vendor",
            "OUI vendor is a game-console manufacturer",
        );
    }
    if contains_any(
        &vendor,
        &[
            "shelly",
            "ecobee",
            "lutron",
            "tuya",
            "smartthings",
            "signify",
            "philips hue",
            "ikea of sweden",
        ],
    ) {
        add(
            &mut candidates,
            DeviceKind::SmartHome,
            66,
            "vendor",
            "OUI vendor is a smart-home manufacturer",
        );
    }

    if open_ports.contains(&9100) {
        add(
            &mut candidates,
            DeviceKind::Printer,
            82,
            "active-port",
            "active scan observed the raw printer TCP port 9100",
        );
    } else if open_ports.contains(&631) {
        add(
            &mut candidates,
            DeviceKind::Printer,
            62,
            "active-port",
            "active scan observed the IPP printing TCP port 631",
        );
    }
    if open_ports.contains(&548) {
        add(
            &mut candidates,
            DeviceKind::Nas,
            64,
            "active-port",
            "active scan observed the AFP file-sharing TCP port 548",
        );
    } else if open_ports.contains(&445) {
        add(
            &mut candidates,
            DeviceKind::Nas,
            32,
            "active-port",
            "active scan observed SMB file sharing, which is weak NAS evidence",
        );
    }
    if open_ports.contains(&554) {
        add(
            &mut candidates,
            DeviceKind::Camera,
            58,
            "active-port",
            "active scan observed the RTSP camera streaming TCP port 554",
        );
    }

    if gateway {
        add(
            &mut candidates,
            DeviceKind::Router,
            90,
            "gateway",
            "routing table identifies this address as a gateway",
        );
    }

    finish(candidates)
}

fn add(
    candidates: &mut Vec<Candidate>,
    kind: DeviceKind,
    confidence: u8,
    source: &'static str,
    reason: &'static str,
) {
    candidates.push(Candidate {
        kind,
        confidence,
        source,
        reason: reason.into(),
    });
}

fn finish(candidates: Vec<Candidate>) -> DeviceKindGuess {
    let mut merged = Vec::<Candidate>::new();
    'outer: for candidate in candidates {
        for existing in &mut merged {
            if existing.kind == candidate.kind {
                if existing.source != candidate.source {
                    existing.confidence = existing
                        .confidence
                        .max(candidate.confidence)
                        .saturating_add(10)
                        .min(95);
                    existing.reason = format!("{}; {}", existing.reason, candidate.reason);
                    existing.source = "combined";
                } else if candidate.confidence > existing.confidence {
                    existing.confidence = candidate.confidence;
                    existing.reason = candidate.reason;
                }
                continue 'outer;
            }
        }
        merged.push(candidate);
    }
    let Some(best) = merged
        .into_iter()
        .max_by_key(|candidate| candidate.confidence)
    else {
        return DeviceKindGuess {
            kind: DeviceKind::Unknown,
            confidence: 0,
            reason: "no device-type evidence".into(),
        };
    };
    DeviceKindGuess {
        kind: best.kind,
        confidence: best.confidence,
        reason: best.reason,
    }
}

fn normalize(input: &str) -> String {
    input.trim().to_ascii_lowercase().replace(['_', '-'], " ")
}

fn tokens(input: &str) -> Vec<&str> {
    input
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .collect()
}

fn has_token(tokens: &[&str], needle: &str) -> bool {
    tokens.contains(&needle)
}

fn has_service(services: &[String], needles: &[&str]) -> bool {
    services.iter().any(|service| {
        let compact = service.replace(' ', "");
        needles
            .iter()
            .any(|needle| compact == needle.replace('-', "") || service.contains(needle))
    })
}

fn contains_any(text: &str, needles: &[&str]) -> bool {
    needles
        .iter()
        .any(|needle| text.contains(&needle.replace(['-', '_'], " ")))
}

#[cfg(test)]
mod tests {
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
}
