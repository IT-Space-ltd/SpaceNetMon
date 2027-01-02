use super::*;

fn row(
    connection: &str,
    app: &str,
    item: &str,
    owner: &str,
    country: &str,
    bytes: u64,
) -> InternetExpansionConnection {
    InternetExpansionConnection {
        connection_key: connection.to_string(),
        app_key: app.to_string(),
        app_name: format!("{app} display"),
        exe: format!("/usr/bin/{app}"),
        pid: 100,
        item_key: item.to_string(),
        network_owner: owner.to_string(),
        country: country.to_string(),
        bytes,
    }
}

fn score(item: &str, app: &str, band: i32, attention: i32) -> InternetExpansionScoreOwned {
    InternetExpansionScoreOwned {
        item_key: item.to_string(),
        app_key: app.to_string(),
        band_index: band,
        attention_score: attention,
    }
}

#[test]
fn applications_are_deterministic_capped_and_carry_existing_band_only() {
    let mut rows = Vec::new();
    for index in 0..14 {
        let app = format!("app{index:02}");
        for conn in 0..(15 - index) {
            rows.push(row(
                &format!("{app}|{conn}"),
                &app,
                &format!("{app}|host"),
                "owner",
                "country",
                index as u64,
            ));
        }
    }
    let scores = vec![
        score("app00|host", "app00", 1, 40),
        score("app01|host", "app01", 2, 70),
    ];
    let first = build_internet_expansion(&rows, &scores, None);
    let mut reversed = rows.clone();
    reversed.reverse();
    let second = build_internet_expansion(&reversed, &scores, None);
    assert_eq!(first, second);
    assert_eq!(first.applications.len(), MAX_EXPANDED_APPLICATIONS);
    assert_eq!(first.hidden_applications, 2);
    assert_eq!(first.more_count, 2);
    assert_eq!(
        expansion_click(&first, GRAPH_MORE_NODE_ID),
        InternetExpansionClick::More
    );
    assert!(
        first
            .virtual_nodes
            .iter()
            .any(|node| { node.kind == GraphVirtualKind::More && node.id == GRAPH_MORE_NODE_ID })
    );
    let top = first
        .applications
        .get(&application_node_id("app00"))
        .expect("top application");
    assert_eq!(top.connections, 15);
    assert_eq!(top.band_index, Some(1));
    let second_app = first
        .applications
        .get(&application_node_id("app01"))
        .expect("second application");
    assert_eq!(second_app.band_index, Some(2));
    let unscored = first
        .applications
        .get(&application_node_id("app02"))
        .expect("unscored application");
    assert_eq!(unscored.band_index, None);
    assert!(first.destinations.is_empty());
    assert!(!first.expanded_app_valid);
}

#[test]
fn destinations_group_owner_country_unknowns_and_cap_deterministically() {
    let app_node = application_node_id("browser");
    let mut rows = vec![
        row(
            "c1",
            "browser",
            "browser|one.example",
            "AS1 Example",
            "Finland",
            10,
        ),
        row(
            "c2",
            "browser",
            "browser|two.example",
            "AS1 Example",
            "Finland",
            20,
        ),
        row("c3", "browser", "browser|three.example", "", "", 30),
        row(
            "c4",
            "other",
            "other|other.example",
            "other owner",
            "Sweden",
            40,
        ),
    ];
    for index in 0..20 {
        rows.push(row(
            &format!("extra{index}"),
            "browser",
            &format!("browser|extra{index}"),
            &format!("owner{index}"),
            "Finland",
            1,
        ));
    }
    let scores = vec![
        score("browser|one.example", "browser", 1, 30),
        score("browser|two.example", "browser", 2, 70),
    ];
    let expansion = build_internet_expansion(&rows, &scores, Some(&app_node));
    assert!(expansion.expanded_app_valid);
    assert_eq!(expansion.destinations.len(), MAX_EXPANDED_DESTINATIONS);
    assert_eq!(expansion.hidden_destination_groups, 7);
    assert_eq!(expansion.more_count, 7);
    let grouped = expansion
        .destinations
        .values()
        .find(|destination| destination.network_owner == "AS1 Example")
        .expect("owner/country group");
    assert_eq!(grouped.connections, 2);
    assert_eq!(grouped.bytes, 30);
    assert_eq!(grouped.score_item_key, "browser|two.example");
    assert!(grouped.score_result_exists);
    let unknown = expansion
        .destinations
        .values()
        .find(|destination| destination.network_owner == "unknown network")
        .expect("unknown network group");
    assert_eq!(unknown.country, "unknown country");
    assert!(unknown.node_id.starts_with(GRAPH_DESTINATION_NODE_PREFIX));
}

#[test]
fn click_mapping_distinguishes_app_destination_more_and_physical_nodes() {
    let app_node = application_node_id("browser");
    let rows = vec![row(
        "c1",
        "browser",
        "browser|one.example",
        "owner",
        "country",
        10,
    )];
    let expansion = build_internet_expansion(&rows, &[], Some(&app_node));
    assert_eq!(
        expansion_click(&expansion, &app_node),
        InternetExpansionClick::Application {
            node_id: app_node.clone()
        }
    );
    let destination = expansion
        .destinations
        .keys()
        .next()
        .expect("destination node")
        .clone();
    assert_eq!(
        expansion_click(&expansion, &destination),
        InternetExpansionClick::Destination {
            item_key: "browser|one.example".to_string(),
            score_result_exists: false,
        }
    );
    assert_eq!(
        expansion_click(&expansion, "mac:physical"),
        InternetExpansionClick::NotVirtual
    );
    assert_eq!(
        expansion_click(&expansion, GRAPH_MORE_NODE_ID),
        InternetExpansionClick::NotVirtual
    );
}

#[test]
fn panel_note_matches_owner_exact_text() {
    assert_eq!(
        INTERNET_EXPANSION_PANEL_NOTE,
        "Shows connections this computer made. It does not show other devices' traffic unless forwarding is on."
    );
}

#[test]
fn untrusted_display_text_is_sanitized_and_bounded() {
    let app_node = application_node_id("browser");
    let rows = vec![InternetExpansionConnection {
        network_owner: "bad\u{1b}owner\nwith very long text".repeat(20),
        country: "c\u{0}ountry".to_string(),
        ..row("c1", "browser", "browser|one.example", "", "", 1)
    }];
    let expansion = build_internet_expansion(&rows, &[], Some(&app_node));
    let destination = expansion.destinations.values().next().expect("destination");
    assert!(!destination.network_owner.chars().any(char::is_control));
    assert!(!destination.country.chars().any(char::is_control));
    assert!(destination.network_owner.len() <= MAX_DISPLAY_BYTES + 3);
}

#[test]
fn expansion_tie_breakers_cover_row_application_and_destination_ordering_closures() {
    let mut rows = Vec::new();
    for app_index in 0..14 {
        let app = format!("tieapp{app_index:02}");
        rows.push(row(
            "shared-connection-key",
            &app,
            "shared-item-key",
            "shared-owner",
            "z-country",
            10,
        ));
        rows.push(row(
            "shared-connection-key",
            &app,
            "shared-item-key",
            "shared-owner",
            "a-country",
            10,
        ));
    }
    let expansion = build_internet_expansion(&rows, &[], Some(&application_node_id("tieapp00")));
    assert_eq!(expansion.applications.len(), MAX_EXPANDED_APPLICATIONS);
    assert_eq!(expansion.hidden_applications, 2);
    assert!(expansion.expanded_app_valid);
    assert!(!expansion.destinations.is_empty());
    assert!(
        expansion
            .destinations
            .values()
            .any(|destination| destination.country == "a-country")
    );
}
