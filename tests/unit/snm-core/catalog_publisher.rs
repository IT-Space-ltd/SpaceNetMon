use super::normalize_publisher_key;

#[test]
fn publisher_key_normalizes_real_world_legal_and_punctuation_forms() {
    let cases = [
        ("Microsoft Corporation", "microsoft"),
        ("Microsoft Corp.", "microsoft"),
        ("Apple Inc.", "apple"),
        ("Google LLC", "google"),
        ("Canonical Ltd.", "canonical"),
        ("Proton AG", "proton"),
        ("Mozilla Corporation", "mozilla"),
        ("Valve Corporation", "valve"),
        ("Roblox Corporation", "roblox"),
        ("Termius Corporation", "termius"),
        ("Dashlane, Inc.", "dashlane"),
        ("GitHub, Inc.", "github"),
        ("CyberGhost S.A.", "cyberghost"),
        ("Example B.V.", "example"),
        ("Example GmbH", "example"),
        ("Example Co.", "example"),
        ("Example SA", "example"),
        ("Example Corporation Inc.", "example"),
        ("AT&T Inc.", "att"),
        ("Hewlett-Packard Company", "hewlettpackard company"),
        ("  JetBrains   s.r.o.  ", "jetbrains sro"),
        ("1Password", "1password"),
        ("X.Org", "xorg"),
        ("win.rar GmbH", "winrar"),
        ("Adobe Inc.", "adobe"),
        ("Oracle Corporation", "oracle"),
        (
            "Zoom Video Communications, Inc.",
            "zoom video communications",
        ),
        ("Slack Technologies, LLC", "slack technologies"),
        ("Docker, Inc.", "docker"),
        ("Cloudflare, Inc.", "cloudflare"),
        ("Epic Games, Inc.", "epic games"),
        ("TeamViewer Germany GmbH", "teamviewer germany"),
        ("Nord Security Ltd.", "nord security"),
        ("Tailscale Inc.", "tailscale"),
        ("The Tor Project, Inc.", "the tor project"),
        ("Example–Publisher Inc.", "examplepublisher"),
        ("Publisher’s Name Ltd.", "publishers name"),
    ];
    assert_eq!(cases.len(), 37);
    for (input, expected) in cases {
        assert_eq!(normalize_publisher_key(input), expected, "input {input:?}");
    }
}

#[test]
fn publisher_key_drops_only_trailing_legal_words() {
    assert_eq!(normalize_publisher_key("Corporate Inc"), "corporate");
    assert_eq!(normalize_publisher_key("Inc Corporation"), "");
    assert_eq!(
        normalize_publisher_key("The Corporation for Digital Scholarship"),
        "the corporation for digital scholarship"
    );
    assert_eq!(normalize_publisher_key(""), "");
    assert_eq!(normalize_publisher_key(" ,,, "), "");
}
