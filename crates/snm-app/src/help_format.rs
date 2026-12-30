use crate::*;

pub(crate) fn simple_row(
    state: &AppState,
    kind: &str,
    key: &str,
    name: &str,
    count: usize,
) -> SimpleRow {
    SimpleRow {
        key: key.into(),
        name: name.into(),
        count: count.to_string().into(),
        detail: "".into(),
        selected: state
            .selected_overview
            .as_ref()
            .is_some_and(|(k, v)| k == kind && v == key),
        ratio: 0.0,
        icon: if matches!(kind, "host" | "country") {
            icons::globe_icon()
        } else {
            icons::letter_tile_icon(name)
        },
        flag_x: -1,
        flag_y: -1,
    }
}

pub(crate) fn flag_coordinates(code: &str) -> (i32, i32) {
    let index = crate::flags::flag_index(code);
    if index < 0 {
        (-1, -1)
    } else {
        (
            (index % crate::flags::FLAG_COLS) * 24,
            (index / crate::flags::FLAG_COLS) * 18,
        )
    }
}

pub(crate) fn traffic_volume_totals(history: &History) -> (f64, f64) {
    let mut rx = 0.0;
    let mut tx = 0.0;
    for pair in history.iter().collect::<Vec<_>>().windows(2) {
        let dt = pair[1]
            .at
            .saturating_duration_since(pair[0].at)
            .as_secs_f64();
        rx += (pair[0].rx + pair[1].rx) * 0.5 * dt;
        tx += (pair[0].tx + pair[1].tx) * 0.5 * dt;
    }
    (rx, tx)
}

pub(crate) fn fmt_volume(bytes: f64) -> String {
    fmt_rate(bytes).trim_end_matches("/s").trim().to_string()
}

pub(crate) fn update_time_axis(app: &AppWindow, state: &AppState) {
    let Some((start, end)) = chart_time_domain(state) else {
        app.set_chart_time_left("now".into());
        app.set_chart_time_mid("now".into());
        app.set_chart_time_right("now".into());
        return;
    };
    let span = end.saturating_duration_since(start);
    app.set_chart_time_left(format_instant_clock(start).into());
    app.set_chart_time_mid(format_instant_clock(start + span / 2).into());
    app.set_chart_time_right(format_instant_clock(end).into());
}

pub(crate) fn format_instant_clock(instant: std::time::Instant) -> String {
    let now_instant = std::time::Instant::now();
    let now_system = std::time::SystemTime::now();
    let system_time = if instant <= now_instant {
        now_system
            .checked_sub(now_instant.duration_since(instant))
            .unwrap_or(now_system)
    } else {
        now_system
            .checked_add(instant.duration_since(now_instant))
            .unwrap_or(now_system)
    };
    let datetime = time::OffsetDateTime::from(system_time).to_offset(local_offset());
    datetime.format(FMT_LOCAL_HMS).unwrap_or_default()
}

pub(crate) fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    if seconds >= 120 {
        format!("{} min", seconds / 60)
    } else if seconds >= 60 {
        "1 min".into()
    } else {
        format!("{seconds} s")
    }
}

pub(crate) fn show_help_details(app: &AppWindow, tab: i32, icon: slint::Image) {
    clear_catalog_panel_state(app);
    let (title, subtitle, rows) = match tab {
        100 => (
            "Assistant help",
            "Deterministic local review, sensitivity, groups, dismissal, feedback, and adjustment safety",
            vec![
                detail_section("What it does"),
                detail_row(
                    "Deterministic review",
                    "The Assistant button opens a local review of firewall, adblock, scorecard, TLS, and network-inventory facts already held by the application. It runs on app start, manual Re-run, and relevant state changes, at most once per minute. Findings are sorted by severity and age, related findings about the same subject can merge into one case, and embedded playbook cards supply the explanation, consequences, and steps word for word.",
                ),
                detail_row(
                    "Expected destinations",
                    "When the offline catalog identifies the application and the destination exactly matches one of that entry's documented expected-domain suffixes, or a subdomain at a dot boundary, the affected new-destination, network-owner, and country threat cards do not fire. The two catalog expected-list cards also do not fire when the destination exactly matches, or is a dot-boundary subdomain of, a cloud-service domain linked to that application entry; this only removes those two alarms and never creates another finding. Unknown applications, entries without expected-domain rows, and nonmatching destinations still review normally. This evaluator-only suppression never changes the Scorecard, catalog, firewall, or approved card text.",
                ),
                detail_row(
                    "What we saw and confidence",
                    "An expanded finding shows the supporting evidence facts under What we saw, formatted with units, UTC times, and known port service names where available. The Low, Medium, or High chip describes only the breadth of those deterministic facts: High means agreeing facts from at least two evidence groups, Medium is one strong fact or two weak facts from one group, and Low is one weak fact. It is not a probability or verdict and never changes severity, ordering, dismissal, or approved card wording.",
                ),
                detail_row(
                    "Glossary terms",
                    "Underlined words in a finding's explanation, consequences, and steps are approved glossary terms. Clicking an underlined term, or the row's Glossary button, opens a bounded in-panel definition callout listing the exact approved definitions; it does not use the network and never changes the approved card text. Underlining is added only at display time: the approved embedded cards and their golden renders keep their exact bytes.",
                ),
                detail_row(
                    "Suggested next step",
                    "The ordered suggestions are click-only choices built from the card's adjust actions plus Keep watching and Mute. Each row shows the matching allowed or blocked consequence. Adjust choices only open existing editors or settings surfaces; Assistant-settings application mutes also require the separate Confirm mute step. Keep watching stores a local dismiss-once row, while Mute for this app stores a separate normalized application mute key after your click; Mute this item remains exact-item dismissal. Protected system or security-sensitive apps do not offer restrictive choices first, and a prior Scorecard decision for the same app and destination is disclosed under What we saw.",
                ),
                detail_row(
                    "What it does not do",
                    "There is no chat, question box, language model, helper inference process, model download, cloud service, telemetry, automatic fix, blocking decision, or generated command. Embedded playbook cards supply the plain-words explanation and why-it-matters text word for word. Consequences, steps, severity, ordering, findings, and adjustments are deterministic.",
                ),
                detail_section("Dismiss and feedback"),
                detail_row(
                    "Dismiss choices",
                    "Dismiss once hides the current occurrence until a completed review no longer sees it; if the same finding later recurs it can appear again. For 30 days hides the stable finding key until that local expiry. Always for item hides that exact kind-plus-item key until restored. When several findings are merged into one visible case, the choice applies to each current key in that case. Mute for this app is broader: it hides findings whose exact normalized application key matches across destinations and later reviews, using basename-based correlation that is not signature-proof identity. Settings → Assistant lists up to 200 muted applications with individual Unmute controls that remove only the selected stored key; if more are stored, the overflow row explains that Restore dismissed is the broad recovery path. Restore dismissed findings there still clears both every dismissal and every app mute at once.",
                ),
                detail_row(
                    "Thumbs and coverage",
                    "Helpful and Not helpful votes are stored only in the local SQLite database, never uploaded, and do not change ordering or enforcement. Coverage rows count locally how many findings of each playbook kind have been observed and when the kind was last seen; they contain no app, host, device, or rule subject.",
                ),
                detail_row(
                    "Sensitivity and finding groups",
                    "Settings → Assistant offers Low, Normal, and High sensitivity. The choice multiplies only the centralized detection thresholds in thresholds.rs: direct count, age, duration, share, and port-span thresholds double at Low so fewer borderline findings fire, and halve at High so findings fire earlier. Inverse-direction confidence, renewal-warning, and recency windows scale oppositely so High remains more sensitive. Evidence windows written into approved card text, sample-size minimums, and list-parser shape limits are fixed and never scale. At Low, the purely informational cards (the implemented purpose series plus the implemented dual-use/remote-access catalog cards) stay hidden. The finding-group checkboxes control evaluator emission for Rules, Threats, DNS, Network, TLS, Catalog, Protocol, Baseline, Purpose, and Hygiene: an unchecked group is not emitted at all and stores no first-seen state or coverage, exactly as if the evaluator had not produced it. Neither control ever changes fact collection, severity ordering, enforcement, or approved card wording.",
                ),
                detail_section("Adjust safely"),
                detail_row(
                    "Existing editors",
                    "Adjust buttons navigate to the existing editor or settings surface with deterministic playbook/fact prefill only. The Assistant never saves or applies the change itself. Use the editor's normal preview, Save, Apply, or safe-apply confirmation; Assistant-settings actions only focus the control, and an application mute writes only after the separate Confirm mute step.",
                ),
                detail_row(
                    "macOS destination scope",
                    "On macOS, firewall rules cannot target one program. Owner-flagged blocking cards add this exact line after If you block it: On this computer, rules cannot target a single program, so blocking applies to the destination instead. A firewall-rule adjustment removes the program prefill: when a destination is known the editor draft is destination-scoped, and when no destination is known for a block-creation draft it opens empty. The Assistant still never saves or applies the rule.",
                ),
                detail_row(
                    "Local-only boundary",
                    "Review uses facts already held by this application and embedded playbook text; when firewall rules are reviewed, the worker may also perform bounded existence/type metadata checks on their program paths without reading or hashing file contents. It does not start a model helper, infer with a language model, download model files, use a network service, or send finding data anywhere. Learn normal behaviour is on by default and records, locally, each application's first-seen time, up to 200 host or network-prefix destination keys with counts and last-seen time, hourly byte totals only when the already enabled capture evidence supplies them, and executable file size plus modification time. It also records bounded network history: application network-use first/last times and day counts, up to 50 remote ports per application, countries, inventory-device identity/IP/port history, and exact UTC-day DNS/threat counters. Rolling windows for short-rate findings are bounded process memory only (at most 300 applications with 600 destination events each), never a SQLite table, and are cleared when learning is turned off or learned/assistant data is erased. Active-connection and device-transition review evidence is also bounded process memory only, and the device-cleanup check reads only reverse-DNS cache presence keys locally. These paths do not add network polling or executable hashing. Baseline destinations age out after 30 days and hourly totals after 14 days; application/port network history after 90 days and device history after 180 days; daily counters after 7 days; a baseline is treated as mature only after at least seven days and 200 connections. Store A status history also records only this application's firewall/daemon/recent temporary-rule-expiry/list-update/integrity-check state with fixed enum reason codes, 90-day retention, and a 2,000-row cap; it is not learning-gated. A non-startup review event may run the local database PRAGMA quick_check at most once every seven days only when no scan or scorecard work is active; it adds no timer or thread. Local baselines, network-history rows, daily-counter rows, status-history rows, dismissals, feedback, coverage, and first-seen state remain bounded in the application database and can be reset in Settings → Assistant. On the first startup of the deterministic Assistant, obsolete generated-text cache rows are removed and only the exact app-owned FLAN-T5 package directory is deleted if it exists.",
                ),
                detail_row(
                    "Coverage and deferred cards",
                    "The machine-checked inventory contains 179 embedded owner-approved cards: 169 implemented deterministic kinds, 2 retired duplicates, no batch-3 cards pending evaluator wiring, and 8 original cards still deferred because current facts cannot prove their conditions honestly. docs/assistant-coverage-report.md lists exact implemented/retired/pending/deferred kinds and input hashes; docs/assistant-fact-report.md explains the original fact gaps and duplicate retirements. The Catalog group has five implemented owner-approved cards, the Baseline group has PB-B03/PB-B04, and the Purpose group has PB-U01/PB-U02/PB-U03. The six PB-Y01 through PB-Y06 batch-3 DNS cards are wired by DT26b, DT27b wires PB-K01 through PB-K04 plus PB-N26 through PB-N28, and DT28b wires the six PB-H batch-3 Hygiene cards. The Protocol group remains a no-op filter because owner-approved deterministic evaluators are not implemented in this build. PB-H01, PB-H05, and PB-H06 ignore only the Hygiene checkbox as their approved cards require. Baseline findings require learning enabled plus the seven-day and 200-connection maturity gate; executable-change evidence uses size/modification metadata only, never hashing. Missing evidence is reported as unavailable rather than treated as safe.",
                ),
                detail_row(
                    "Budget evidence",
                    "The reproducible budget harness is Linux Xvfb evidence, not Windows or macOS runtime validation. In the recorded run the first populated panel became visible in about 57 ms and final repeated populated opens in about 51 ms, while CPU/RSS are whole-process measurements rather than Assistant-only attribution. docs/assistant-budgets.md records exact numbers, baseline-store size, paused open/closed CPU comparison, and the no-new-Assistant-polling architecture.",
                ),
            ],
        ),
        1 => (
            "Connections help",
            "Live and time-filtered network activity",
            vec![
                detail_section("What you are seeing"),
                detail_row(
                    "Rows",
                    "Applications or groups expand into individual sockets. Red means a blacklist or known malware/worm-port match, yellow a favorite, and green a local/private endpoint. The small corner glyph is an offline category hint resolved at display time from the local catalog/domain/port data; it never uses the daemon, DNS path, or network.",
                ),
                detail_row(
                    "Grouping",
                    "Use Group in the toolbar to group by application, registrable domain, or country. Country grouping uses the offline GeoIP database.",
                ),
                detail_row(
                    "Time zoom",
                    "Drag on the Overview chart to select a period. This view then shows sockets observed during that period. Reset zoom from the chart header.",
                ),
                detail_row(
                    "Memory cap",
                    "At most 2,048 table rows are kept in the live UI model; extreme connection bursts end in an explicit overflow row rather than unbounded UI memory growth. Counts and totals still reflect all visible sockets.",
                ),
                detail_row(
                    "Search tokens",
                    "Combine plain text with tokens such as app:firefox host:example.com port:443 proto:tcp service:https pid:1234 lan:true. Tokens are ANDed.",
                ),
                detail_section("Actions"),
                detail_row(
                    "Right-click",
                    "Open details, expand/collapse a group, or add the app/host to Favorites.",
                ),
                detail_row(
                    "Column widths",
                    "Drag the thin vertical dividers in the table header to resize columns. Escape closes this panel.",
                ),
            ],
        ),
        2 => (
            "Apps help",
            "Application-oriented activity summary",
            vec![
                detail_section("Purpose"),
                detail_row(
                    "Applications",
                    "Rows aggregate sockets by normalized executable or script. Parent/child attribution can appear as 'parent via helper'.",
                ),
                detail_row(
                    "Icons",
                    "Icons are resolved locally in this order: the installed operating-system/desktop-entry/bundle icon, a bundled catalog brand mark when one exists and brand logos are enabled, a category or process-type glyph, then a colored letter tile. Linux follows the active freedesktop icon theme in the background, including Flatpak/Snap/AppImage integration locations; Windows Store and macOS .app bundle lookup are best-effort. Settings → Data & storage can prefer built-in icons for a uniform look or hide third-party brand logos. Runtime icon resolution never uses the network; run `spacenetmon --icon-report` or open Settings → Data & storage for coverage and fallback details. Brand marks remain trademarks of their owners and only identify the software being run.",
                ),
                detail_row(
                    "Memory cap",
                    "At most 1,024 application-table rows are kept in the live UI model; extreme expansion ends in an explicit overflow row rather than unbounded UI memory growth.",
                ),
                detail_section("Actions"),
                detail_row(
                    "Right-click",
                    "Open details, jump to matching connections, or add the application to Favorites.",
                ),
                detail_row(
                    "Column widths",
                    "Drag the thin vertical dividers in the table header to resize columns. Escape closes this panel.",
                ),
            ],
        ),
        3 => (
            "Favorites help",
            "Things you want to notice quickly",
            vec![
                detail_section("Purpose"),
                detail_row(
                    "Favorites",
                    "Favorite applications and hosts are highlighted yellow and generate events when new matching connections appear.",
                ),
                detail_row(
                    "Manage",
                    "Add favorites from connection/app context menus. Remove them here when no longer needed.",
                ),
            ],
        ),
        4 => (
            "Intelligence help",
            "Offline GeoIP, ASN, and endpoint context",
            vec![
                detail_section("Databases"),
                detail_row(
                    "DB-IP Lite",
                    "Country: https://db-ip.com/db/download/ip-to-country-lite
ASN: https://db-ip.com/db/download/ip-to-asn-lite",
                ),
                detail_row(
                    "MaxMind",
                    "GeoLite2 country/ASN databases: https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/",
                ),
                detail_row(
                    "Privacy",
                    "Lookups are offline MMDB reads. Destination addresses are not sent to a remote GeoIP service.",
                ),
                detail_section("Interpretation"),
                detail_row(
                    "ASN",
                    "The ASN identifies the network operator, not necessarily the application owner. CDN and cloud addresses often show the provider.",
                ),
                detail_row(
                    "Names",
                    "Without packet capture, hostnames come from validated reverse DNS. Passive DNS accuracy requires capture mode.",
                ),
                detail_section("Local devices"),
                detail_row(
                    "Passive inventory",
                    "Passive LAN device evidence comes from the operating-system neighbour table, local interfaces/routes, and passively received mDNS. Optional consent-gated active discovery can add local ICMP/TCP/SSDP evidence from private directly attached ranges. The embedded IEEE registry can label a unicast MAC vendor offline; locally administered or randomized MACs are shown as private addresses rather than assigned to a vendor. Device-type guesses use local gateway/mDNS/hostname/vendor/open-port evidence, carry confidence and a reason, and are advisory rather than proof of identity. No MAC address, hostname, open-port, or device evidence is sent to a cloud lookup.",
                ),
            ],
        ),
        5 => (
            "Security help",
            "Local threat-indicator matching",
            vec![
                detail_section("Recommended feeds"),
                detail_row(
                    "Bundled offline starter",
                    "Phishing.Database active domains (MIT) is imported once even without network access, then refreshed from upstream. Botnet/IP reputation feeds are manual user choices while their terms are unresolved.",
                ),
                detail_row(
                    "Restricted feeds",
                    "OpenPhish, Feodo Tracker, Phishunt, and derived botnet/phishing aggregates are not used automatically because their upstream terms are not permissive enough for default use. If you add such a feed by URL yourself, you are responsible for reviewing its terms; downloads contain indicator lists only and connection data is never uploaded.",
                ),
                detail_row(
                    "Attribution",
                    "Bundled-feed licence and attribution notes are in assets/adblock-lists/NOTICES.md. Connection data is never uploaded to feed providers.",
                ),
                detail_section("Supported formats"),
                detail_row(
                    "Formats",
                    "One domain per line, hosts-file entries, plain IPv4/IPv6 addresses, CIDR ranges, IP:port pairs, and URLs whose host should be extracted.",
                ),
                detail_row(
                    "Matching",
                    "All matching is local. Connection data is never uploaded to the feed provider.",
                ),
                detail_row(
                    "Firewall enforcement",
                    "Settings → Threat intelligence can optionally synchronize enabled numeric IP/CIDR/IP:port indicators to the daemon as Linux nftables sets, macOS pf tables, or bounded Windows WFP filters for local outbound, inbound, and routed/forwarded traffic. High-priority user exceptions apply to host output first; user inbound rules are inbound exceptions; the Routed exceptions field exempts only forwarded traffic from listed `network [| if=<interface>] [| mac=<on-link MAC>]` sources from threat drops and never weakens local enforcement or the forwarding policy. When the firewall is enabled, domain indicators are exact-name/subdomain blocks only when the daemon resolver (adblock/encrypted DNS) or TLS inspection is active; direct-IP connections, clients using other DNS resolvers, already-established local connections on Linux/Windows, and detailed per-indicator blocked-history event rows on Windows/macOS remain explicit limitations; Windows/macOS hit/use-count attribution itself is compile-checked but not runtime-validated. Personal adblock allows are explicit exceptions.",
                ),
                detail_row(
                    "Updates",
                    "URL lists can be refreshed manually or automatically hourly, daily, or weekly. A successful refresh replaces that source's previous entries, and usage count/last-used columns show which indicators actually matched.",
                ),
                detail_section("Important"),
                detail_row(
                    "Meaning",
                    "A match is a reason to inspect, not proof that your system is compromised. Review the process, destination, and source before acting.",
                ),
            ],
        ),
        9 => (
            "Settings help",
            "General, network, threat-intelligence, and data preferences",
            vec![
                detail_section("General"),
                detail_row(
                    "Alerts",
                    "Choose which security, adblock, firewall and protection event categories create local notifications. Repeated notifications are grouped by event and silenced for five minutes; alert text never includes full URLs, and Hide names replaces application, host and endpoint details with generic text. Sound alerts can be tested without sending data anywhere.",
                ),
                detail_row(
                    "Attribution",
                    "Process aliases, runtime script rules, and helper-process rules control how executable names are grouped and displayed.",
                ),
                detail_section("Network"),
                detail_row(
                    "Interfaces",
                    "Select any combination of network adapters. Interface selection affects both bandwidth history and optional packet capture.",
                ),
                detail_row(
                    "Packet capture",
                    "Capture is optional. When enabled, the application asks the operating system for the required capture permission instead of requiring you to restart it manually from a terminal. Packet waiting uses operating-system capture events where libpcap/Npcap supports them and otherwise an explicit bounded-timeout fallback. Receive/drop counters are libpcap-reported values; interface-drop counters can be zero on platforms that do not expose them.",
                ),
                detail_row(
                    "LAN device discovery",
                    "Passive neighbour-table and mDNS discovery is the default. Active discovery is off until you accept the first-use consent warning, never targets public ranges, is limited to directly attached private /24-equivalent ranges, and can be controlled per interface with Scan now and Stop. ICMP evidence is IPv4-only and depends on OS support; TCP and SSDP evidence remain local. Offline-device retention, export, and clear controls are in the same panel.",
                ),
                detail_row(
                    "Flow collector",
                    "The optional UDP listener accepts NetFlow v5/v9 or IPFIX records from routers on the configured local port.",
                ),
                detail_section("Threat intelligence"),
                detail_row(
                    "GeoIP and ASN",
                    "Download or import offline MMDB databases here. Enrichment is performed locally and endpoint addresses are never sent to a lookup service.",
                ),
                detail_row(
                    "Feeds",
                    "Default redistributable feeds are seeded offline once. The first upstream refresh follows the configured automatic-update schedule rather than running concurrently with that seed; manual refresh remains available. Import additional local indicator files or URL feeds manually after reviewing each source's license and terms. URL refreshes download only indicator lists; connection data is never uploaded. The numeric firewall-enforcement switch is opt-in and Linux-only in this slice.",
                ),
                detail_section("Data and storage"),
                detail_row(
                    "Retention",
                    "Choose how long traffic-rate samples and connection lifetimes remain available. Older rows are pruned automatically.",
                ),
                detail_row(
                    "Backup",
                    "JSON export/import preserves history. User-catalog export/import contains only notes, overrides, custom descriptions, and local cached text.",
                ),
                detail_row(
                    "Catalog",
                    "Import a replacement offline catalog after schema and checksum validation. Data sources & licences lists every bundled source and attribution. The catalog coverage line counts observed applications with no catalog information; Export list writes that local tab-separated report where you choose, without executable paths, and never uploads it. `spacenetmon --catalog-report` prints the same report, with optional home-redacted paths when `--include-paths` is added. For uncatalogued applications only, local desktop-entry, Info.plist, or Windows version-resource text may fill the report's metadata_name/metadata_publisher columns and the details/prompt fallback section. That text is sanitized offline informational metadata, never a trust or enforcement decision; catalog entries and your edits always take precedence.",
                ),
                detail_row(
                    "Icon coverage",
                    "The Icon coverage metric counts current platform, bundled, letter-fallback, and pending entries in the bounded icon cache and names a bounded sample of applications that have used letter fallback. `spacenetmon --icon-report` prints the same coverage plus pack size/counts without starting the GUI. Icons come from local platform files or the embedded offline pack; no network access is used at runtime. The adjacent icon settings are stored locally: Prefer built-in icons tries bundled catalog/category artwork first for a uniform look, while turning Show brand logos off skips third-party brand marks and uses glyphs only. Either change clears the decoded-icon cache and refreshes rows immediately.",
                ),
                detail_row(
                    "Clear history",
                    "Deletes retained traffic and connection history. Settings, favorites, services, threat indicators, and user-catalog data are not removed.",
                ),
                detail_section("Assistant"),
                detail_row(
                    "Deterministic review",
                    "The top-bar Assistant button opens a local deterministic review of firewall, adblock, scorecard, TLS, and network-inventory facts already held by the application. Review is on by default and can be switched off in Settings → Assistant; while off, new reviews stop and stale results are hidden. When on, it runs on app start, manual Re-run, and firewall/adblock/scorecard state changes, at most once per minute. Expanded findings show What we saw evidence facts, a Low/Medium/High evidence-confidence label that never changes severity, ordering, dismissal, or approved wording, and click-only suggested next steps with matching consequences. The review uses no chat, cloud service, model, or automatic changes. If offline catalog identity is known and the destination exactly matches that entry's documented expected-domain suffix or a dot-boundary subdomain, the affected new-destination/network-owner/country threat cards are suppressed without changing Scorecard or firewall behavior. The two catalog expected-list cards also suppress exact or dot-boundary matches to cloud-service domains linked to the application entry, strictly as alarm removal only. The dual-use catalog card uses positive-only outbound evidence: a TCP row must have been observed in SYN_SENT during its continuous active lifetime, so accepted inbound rows never count, while already-established rows at startup or rows whose SYN was missed between periodic socket-table polls (slower while hidden) conservatively do not fire; the bounded 4,096-row evidence cache fails closed when full. The remote-access catalog card requires only an active off-computer connection.",
                ),
                detail_row(
                    "Dismiss and feedback",
                    "An expanded finding can be dismissed once, for 30 days, or always for that exact kind-plus-item key. Once covers only the current occurrence: it is consumed after a completed review no longer sees that finding, so a later recurrence can appear again. Merged cases store the choice for each current finding key. The suggested Mute-for-this-app choice separately stores a normalized application key and suppresses exact-key app findings across destinations; it is basename-based local correlation, not signature-proof identity. Thumbs-up/down feedback is stored locally only and never changes ordering or enforcement.",
                ),
                detail_row(
                    "Assistant local data",
                    "Settings → Assistant controls deterministic Review, learning, and local restore/reset. Learn normal behaviour is on by default. It stores first-seen application rows, up to 200 host or network-prefix destination keys per application with counts/last-seen, hourly byte totals when capture evidence already exists, executable file size/modification time, bounded application network-use/port/country history, inventory-device history, exact UTC-day DNS/threat counters, and memory-only rolling short-rate windows; it adds no network polling or hashing; bounded review-worker program-path checks use filesystem metadata only, never file contents. Baseline destinations are retained 30 days, hourly rows 14 days, application/port network history 90 days, device history 180 days, daily counters 7 days, feedback 365 days, and assistant content is bounded at 10 MiB locally. Restore dismissed findings deletes stored dismissal rows and app mutes. Confirmed Clear learned data erases baseline, network-history, daily-counter, and status-history rows plus memory-only rolling observations. Confirmed Reset assistant data erases those rows and observations plus assistant dismissals, app mutes, any residual legacy cached rows, feedback, coverage, and first-seen rows while preserving settings and unrelated user data. Baselines, network history, daily counters, status history, feedback, coverage, and other local review state never leave this device. There is no model preference, model package, helper process, or inference setting in this build.",
                ),
            ],
        ),
        6 => (
            "Adblock help",
            "Local DNS filtering, encrypted DNS, and query inspection",
            vec![
                detail_section("How filtering works"),
                detail_row(
                    "Local resolver",
                    "The privileged spacenetmond service compiles enabled lists and answers DNS locally. Filtering decisions stay on this machine; list downloads contain only blocklist data, never your query log.",
                ),
                detail_row(
                    "Protection service removal",
                    "Settings → Adblock lists enables Uninstall service only while an operating-system service installation is detected; otherwise it remains disabled with explanatory text. The confirmed uninstall stops and removes the service, removes service-owned DNS, firewall and TLS state plus the copied daemon binary, and leaves the application, local database, settings and history. Protection features stop working until the service is installed again. Recovery or removal warnings are shown rather than hidden.",
                ),
                detail_row(
                    "Test domain",
                    "Use the test field to check whether a domain is blocked, allowed by a personal exception, or passed through. The result names the matching list or pattern when known.",
                ),
                detail_row(
                    "Query log",
                    "Rows show the queried name plus its offline catalog name/category when known (\"Known as\") and the asking application (\"Asked by\"): catalog display name when the local catalog knows the process, otherwise the raw process name. The small row glyph is the offline category glyph for the domain. Client attribution is best-effort — on Linux the daemon maps the client's loopback socket to a process; other platforms record the loopback address only. Names come only from the bundled offline catalog and your local user database; no catalog lookup uses the network or the DNS path.",
                ),
                detail_row(
                    "Pause",
                    "Pausing is temporary and visible. Personal allow entries take precedence over block entries; exact matches win before broader parent-domain matches.",
                ),
                detail_section("Lists"),
                detail_row(
                    "Bundled defaults",
                    "StevenBlack unified hosts and Phishing.Database ship as small compressed starter snapshots for offline first use, then refresh from upstream. Their licence texts are in assets/adblock-lists/NOTICES.md.",
                ),
                detail_row(
                    "Community catalog",
                    "Suggested lists are grouped by purpose and are downloaded directly from their upstream only after you choose Add. Review the licence/terms shown in each row.",
                ),
                detail_row(
                    "Personal lists",
                    "The personal block and allow lists accept one domain or wildcard-style suffix per line. Import replaces only that personal list; it does not remove URL-installed lists.",
                ),
                detail_section("Encrypted DNS"),
                detail_row(
                    "Providers",
                    "Cloudflare and Quad9 presets use verified DNS-over-TLS or DNS-over-HTTPS. The chosen provider can see the lookups sent to it; custom primary and secondary resolvers are supported.",
                ),
                detail_row(
                    "Fallback",
                    "There is no silent plaintext fallback. Plain fallback is a separate explicit setting; local/corporate exceptions can use the network resolver without counting as fallback.",
                ),
                detail_row(
                    "Manual test",
                    "Test sends a bounded example.com probe through the daemon's configured resolver path. The persistent result line reports success, failure, latency, explicit plaintext fallback, or an honest skip during captive-portal mode or for a configured exception.",
                ),
                detail_row(
                    "Captive portal",
                    "The captive-portal action temporarily uses network DNS for five minutes so a sign-in page can load, then encrypted operation resumes.",
                ),
                detail_section("Limits"),
                detail_row(
                    "DNS-only filtering",
                    "DNS blocking cannot remove advertisements served from the same domain as wanted content. Applications using their own encrypted DNS can bypass it unless the optional DNS-bypass protection (Resolver options in this tab or Firewall → Encrypted DNS) is enabled; that Linux-only firewall feature refuses external DNS on ports 53/853 and well-known public DoH endpoints while the local resolver owns system DNS.",
                ),
            ],
        ),
        7 => (
            "Firewall help",
            "Overview, outbound rules, inbound services, and generated system ruleset",
            vec![
                detail_section("Internal sections"),
                detail_row(
                    "Overview",
                    "Shows daemon and backend state and contains the enforcement switch, Refresh and confirmed Disable-all actions, inbound policy, outbound mode, prompt timeout, daemon-down fail-open behavior, remote-access acknowledgement, and timed Apply/Revert buttons when a rollback is pending.",
                ),
                detail_row(
                    "Status refresh",
                    "Daemon status normally refreshes every two seconds while a SpaceNetMon window is visible. When all windows are hidden it uses a ten-second cadence outside Ask mode and wakes immediately when a window returns; Ask mode remains at two seconds because prompts can expire in as little as five seconds. Threat and DNS-bypass synchronization reacts to application changes immediately, but edits made by another process are only rechecked on slow integrity passes (30 seconds visible, 120 seconds hidden).",
                ),
                detail_row(
                    "Rules",
                    "Creates, edits, copies, enables, disables, deletes, searches and sorts firewall rules. Rule direction can be outbound, inbound, or both; destination, catalog-service expansion, ports, protocol, interface, lifetime, priority, note and group are validated by the daemon. On macOS the program picker, Prompt action, Until-app-exits lifetime and SHA-256 pin are disabled in the editor with the precise platform reason because pf cannot enforce those forms. Rule groups are created, imported, exported, renamed and enabled or disabled here.",
                ),
                detail_row(
                    "Inbound",
                    "Controls intentional service exposure: SSH/HTTP/HTTPS/mDNS/SMB/KDE Connect/ping presets, custom services, explicit anyone-exposure confirmation, and the discovered TCP listeners/UDP endpoints that can be converted into LAN-scoped allow entries. Service row glyphs are offline category icons derived at display time from the local port catalog when possible.",
                ),
                detail_row(
                    "Encrypted DNS",
                    "Shows resolver status and provides the same encrypted DNS protocol, custom resolver, failover, exception, plaintext-fallback, test and five-minute captive-portal controls as Settings → Adblock lists. The test result remains visible below the status instead of disappearing as a transient notification. The panel also contains the opt-in Linux DNS-bypass protection that refuses remote DNS on ports 53/853 and bounded well-known public DoH endpoints while the daemon resolver owns system DNS. DNS-over-QUIC is not implemented yet.",
                ),
                detail_row(
                    "Forwarding",
                    "Router-style forwarding is separate from normal outbound protection and off by default. Zones group router interfaces for kernel packet/byte counters and bounded recent per-device talker visibility. The optional LAN DNS service (off by default) answers DNS only on the exact configured interface address and only for configured client subnets. It shares adblock filtering while adblock is on, threat-domain blocking only while firewall enforcement is on, and the encrypted-DNS exception/captive-portal pipeline; clients using their own encrypted DNS are not covered. It never falls back to a broader listener, does not redirect port 53, and does not punch a hole through a restrictive inbound policy. Newly seen forwarded-device observations can raise the optional New LAN device notification; IP/MAC addresses are spoofable network identifiers, never proof of physical device identity.",
                ),
                detail_row(
                    "TLS inspection and LAN proxy",
                    "TLS inspection uses a local CA and is scoped to configured domains/applications. The optional LAN explicit CONNECT proxy is not transparent interception: clients must explicitly configure one displayed interface-address endpoint. It is off by default, requires its exposure acknowledgement, binds only exact private interface addresses, accepts only configured private source IPs/CIDRs before CONNECT, and remote clients never match local application scopes. Linux adds exact-endpoint nftables input drops for non-ACL sources as defense in depth; Windows/macOS currently rely on the exact bind plus daemon ACL. Copy endpoints for client setup; install the exported CA on a client only when inspected rather than passed-through/failed TLS is wanted. The separate UDP/443 fallback option makes configured LAN proxy sources fall back from QUIC to TCP through Linux nftables forward rules only; Windows/macOS currently store that fallback unenforced.",
                ),
                detail_row(
                    "System ruleset",
                    "Shows the read-only generated project-owned kernel objects and provides Copy for audit. Counters and live kernel state may differ from this template.",
                ),
                detail_section("Backend and isolation"),
                detail_row(
                    "Daemon required",
                    "Firewall changes are applied by the privileged spacenetmond service. Install it from the protection-service prompt; the GUI itself does not modify kernel firewall state. When the service installation is detected, Settings → Adblock lists can uninstall it after confirmation; uninstall stops protection but leaves the application and its local data.",
                ),
                detail_row(
                    "Linux nftables",
                    "Linux uses only the project-owned table inet spacenetmon. SpaceNetMon never runs flush ruleset and does not edit ufw, firewalld, Docker, or other tables. A block in one of those external tables can still make traffic fail.",
                ),
                detail_row(
                    "macOS enforcement check",
                    "On macOS the daemon rechecks the packet-filter link inside its existing 30-second maintenance pass while the firewall is enabled. If a macOS update removes the link, the daemon reruns the normal apply path at most once per minute and three times per hour, then stops and reports the failure instead of retrying forever. The decision logic is unit-tested; the macOS wiring is source-checked here but has not been runtime-validated on macOS.",
                ),
                detail_section("Inbound control"),
                detail_row(
                    "Input policy",
                    "The policy selector is in Overview. Allow all accepts unsolicited inbound traffic. Block silently drops it and Reject sends a refusal. Established traffic, loopback, DHCP client traffic, required IPv6 ICMP, and verified resolver upstreams remain allowed as protected essentials.",
                ),
                detail_row(
                    "Service scope",
                    "Presets and quick listener rules are LAN-scoped by default and cover IPv4 plus IPv6. Keep LAN selected unless wider exposure is intentional; Anyone requires its explicit confirmation box.",
                ),
                detail_row(
                    "Listening endpoints",
                    "TCP rows in Inbound are exact listeners. UDP rows are open local endpoints because UDP has no kernel LISTEN state. Allow inbound creates a LAN-scoped service rule.",
                ),
                detail_section("Outbound rules and prompts"),
                detail_row(
                    "Outbound mode",
                    "The mode selector is in Overview. Silent allow permits unmatched outbound traffic, Silent deny blocks it, and Ask holds new outbound TCP/UDP connections in NFQUEUE until a prompt decision or timeout.",
                ),
                detail_row(
                    "Ask-mode offer review",
                    "Selecting Ask opens a bounded review of recent outbound destinations. Offers are never preselected or allowed automatically; ticked entries create exact IP/port/protocol allows before the mode change. Application scope is used only after live process identity is revalidated, otherwise the offer is explicitly destination-only. Cancel leaves the previous mode unchanged and starts no safe-apply change.",
                ),
                detail_row(
                    "Timeout and queue",
                    "Prompt timeout is configurable from 15 seconds to 5 minutes in Overview. Pending packets and prompts are bounded; overflow uses the safe fallback action and is recorded in Events.",
                ),
                detail_row(
                    "Decision explanations",
                    "The prompt detail, connection Decided by row, Firewall Why expansion, Events text, and notifications use the same decision taxonomy. Recorded decisions name the exact rule/group, synchronized list, mode default, input policy, fallback, or protected Essentials accept when that evidence exists. Configuration is never guessed as proof; when kernel or resolver evidence is missing, the text explicitly says unknown/unavailable. Ordinary successful allows often have no exact per-connection kernel evidence.",
                ),
                detail_row(
                    "Full-screen / do-not-disturb",
                    "When the desktop reports full-screen or do-not-disturb, the prompt window stays hidden, the connection remains queued, and the tray icon gains a red badge plus a waiting-decision tooltip/notification. Detection is desktop-dependent best effort; unsupported platforms fall back to the normal prompt.",
                ),
                detail_section("Safe apply"),
                detail_row(
                    "Thirty-second rollback",
                    "Restrictive manual firewall rule, policy, inbound-service, and forwarding changes are first applied with a daemon-owned rollback timer. Use Confirm apply in Overview while the countdown is visible; otherwise the previous configuration returns even if the GUI closes. Opt-in synchronized threat-list revisions are derived policy and do not create a new rollback countdown for every feed refresh.",
                ),
                detail_row(
                    "Remote access",
                    "The app looks for active SSH, RDP, and VNC sessions before restrictive inbound changes. Tick the acknowledgement in Overview only after confirming an alternative management path.",
                ),
                detail_row(
                    "Forwarded device rules",
                    "Device rules can allow, block, or reject traffic from, to, or in both directions for another LAN client. Linux can use MAC or IP identity and follows DHCP/neighbor-address changes for MAC destination rules through dynamic nftables sets. MAC identity is still spoofable network-layer evidence, not physical-device proof; randomized or shared-MAC warnings must not be ignored. macOS supports IP-based device rules but not routed MAC matching. Windows supports IP plus interface scopes only; forwarded rules cannot use MACs, ports, or true reject semantics because the WFP forwarding layers do not expose those controls. Unsupported forms are refused rather than broadened.",
                ),
                detail_section("Not finished yet"),
                detail_row(
                    "Phase boundary",
                    "Ask mode now holds new outbound TCP/UDP connections in NFQUEUE and prompts can create scoped rules. Linux rule hit counters, Once rules, exact-application Until-app-exits rules, numeric threat-indicator outbound blocks, and opt-in DNS-bypass rejects on ports 53/853 are implemented with backend-specific granularity; on macOS pf label hit counters, Once rules, table-based threat enforcement, and per-entry threat-hit attribution are compile-checked but not runtime-validated. Windows classification-drop threat-hit attribution is also compile-checked but not runtime-validated, while Windows rule hit counters, lifetime backends, and DNS-bypass enforcement remain unsupported. Transparent forwarded-device TLS inspection is Linux-only: Windows forwarding-path transparent redirection needs a kernel callout driver that SpaceNetMon does not install, and macOS pf cannot preserve MAC pins or provide a public bounded original-destination lookup for redirected routed TCP. The cross-platform alternative is explicit LAN CONNECT proxy configuration, not transparent interception. Complete per-application kernel enforcement and hostname correlation for clients still bypassing the daemon resolver (VPN/relay tunnels, unenforced platforms) or using pass-through TLS and direct-IP traffic remain unfinished; unsupported rule forms are rejected rather than silently misapplied.",
                ),
            ],
        ),
        11 => (
            "Network graph help",
            "Local device topology and traffic overlay",
            vec![
                detail_section("What you are seeing"),
                detail_row(
                    "Nodes",
                    "This computer, discovered local devices, gateways, and optionally one logical Internet placeholder. IP is above the device icon and the best local name is below it. Compact text badges report open Assistant findings/severity, threat-hit evidence, new devices, unmanaged forwarded devices, and open-service counts rather than relying on color alone. Hover a node for a bounded local evidence card. Offline nodes are dimmed, use a sharper card shape, and carry an explicit offline text badge.",
                ),
                detail_row(
                    "Logical lines",
                    "Plain lines group devices behind the observed default gateway or, when no gateway is visible, behind this computer. They are logical visibility links, not physical wiring. A dashed line means existing blocked-history or pending-prompt rows reference that device. The optional thicker overlay lines are current traffic from this computer to devices; thickness uses exact captured bytes when measured and otherwise bounded connection-count evidence, and an upload-direction marker appears only when measured upload exceeds download. The Legend button shows the exact local meanings.",
                ),
                detail_section("Layout and interaction"),
                detail_row(
                    "Worker layout",
                    "Automatic placement is deterministic and computed on a worker thread. The device layout renders at most 500 nodes, including the logical Internet node when enabled; transient Internet-expansion cards are separately bounded. Drag nodes to pin positions locally; Auto layout clears pins and Fit frames the current graph. Pan with the canvas background and zoom with the −/+ buttons.",
                ),
                detail_row(
                    "Filters and list",
                    "Search checks name, IP, hostname, vendor, and MAC text case-insensitively; MAC separators are ignored. Type, online, findings, new-device, and cluster filters dim non-matching graph nodes to 25 percent without moving them or recomputing layout. The counter reports matching devices out of local inventory. Graph/List shows the same filtered devices; list headers sort deterministically, row and node selection stay synchronized, and at most 500 list rows are rendered.",
                ),
                detail_row(
                    "Internet expansion",
                    "Internet details include Show applications for a transient projection of up to 12 live off-LAN application cards; clicking one shows up to 15 owner/country destination groups. The cards use current socket rows and existing Scorecard results only, never start scoring, cannot be dragged, and are never saved as pins. A +{n} more card marks entries hidden by the caps. Destination clicks open the best matching existing Scorecard item when one exists and otherwise explain that no existing result is available. Expansion uses this computer's socket rows and does not decompose forwarded-device traffic into applications even when forwarding is enabled.",
                ),
                detail_row(
                    "Node details",
                    "Click a device for identity evidence followed by Traffic (24 h), Services, History, and Findings sections, then rename/type/copy/connections/rule/forget actions. Traffic lists at most five locally retained application or destination groups and says explicitly when no connection was seen in the last 24 hours; forwarded-device kernel rows are only recent packet/byte counters, so no application or destination breakdown is claimed there. Long lists start collapsed with Show more. When forwarding is off the rule actions remain visible but disabled next to a direct hint.",
                ),
                detail_section("Honest limits"),
                detail_row(
                    "Visibility",
                    "Only networks directly attached to and visible from this computer are represented. SpaceNetMon cannot infer physical wiring, switches, access-point topology, upstream router topology, or devices on other subnets. Type labels are evidence-based guesses, not proof of identity; MAC addresses can be randomized or spoofed.",
                ),
                detail_row(
                    "Resource use",
                    "Automatic row data refreshes are collector-driven at most once per second while the tab is visible. There is no continuous animation and hidden tabs do not run graph layout/update timers. Interactive drags update the existing Slint elements directly and persist positions only when released.",
                ),
                detail_row(
                    "Device notifications",
                    "New-device notifications are optional and off by default. When enabled, the first inventory observed while it is on establishes a baseline; later first sightings create a local Events row. Passive graph and Linux forwarded-path observations share one cooldown-deduplicated notification, so one device does not produce duplicate noise.",
                ),
                detail_row(
                    "Privacy and retention",
                    "Vendor lookup, icons, type inference, positions, labels, first/last-seen times, current-state transition time, and scan evidence are local-only; no cloud lookup or network access is used for device identity or icons. Offline devices are removed after the configured retention period, with local JSON export and clear controls. Clearing application data removes these retained rows.",
                ),
            ],
        ),
        10 => (
            "Scorecard help",
            "Local advisory scoring for application-destination activity",
            detail_rows_from_score(scorecard::scorecard_help_rows()),
        ),
        8 => (
            "Events help",
            "Persistent audit and alert log",
            vec![
                detail_section("What appears here"),
                detail_row(
                    "Events",
                    "Firewall/adblock decisions with exact available evidence, blacklist matches, favorite activity, known malware/worm-port hits, intelligence imports, GeoIP updates, and application lifecycle messages.",
                ),
                detail_row(
                    "Empty log",
                    "An empty Events tab can be normal on a clean first run before any alert or import has happened.",
                ),
            ],
        ),
        _ => (
            "Overview help",
            "System traffic and top activity",
            vec![
                detail_section("Chart"),
                detail_row(
                    "Series",
                    "Blue is download and green is upload. Drag horizontally across the chart to zoom into a time range; very small selections are expanded to the sampling resolution. Use Reset zoom to return.",
                ),
                detail_row(
                    "Time filter",
                    "Zooming filters application, destination, service, and connection summaries to sockets observed in the selected period. Exact per-connection bytes require capture mode.",
                ),
                detail_section("Top lists"),
                detail_row(
                    "Interaction",
                    "Click a row to select it. Right-click to jump to the Connections or Apps view with a matching filter.",
                ),
                detail_section("Assistant"),
                detail_row(
                    "Assistant button",
                    "The Assistant button opens the deterministic local review panel. Its badge is the number of open findings and is hidden at zero or while Review is off. Explanations and steps come from embedded playbook cards, never from chat, free-text input, a language model, a cloud service, or automatic fixes. Expanded rows show supporting What we saw facts, a confidence label that does not affect severity or ordering, and click-only suggested next steps. Settings → Assistant controls Review, local assistant-data restore/reset, and retention boundaries.",
                ),
            ],
        ),
    };
    app.set_details_title(title.into());
    app.set_details_subtitle(subtitle.into());
    app.set_details_stat_left_label("Help".into());
    app.set_details_stat_left_value("Contextual".into());
    app.set_details_stat_right_label("Privacy".into());
    app.set_details_stat_right_value("Local-first".into());
    set_model(app, "detail_rows", rows, AppWindow::set_detail_rows);
    app.set_details_icon(icon);
    app.set_details_visible(true);
}
