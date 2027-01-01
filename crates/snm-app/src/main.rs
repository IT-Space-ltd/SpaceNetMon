mod adblock_ui;
mod assistant_panel;
mod background_workers;
mod connections_view;
#[cfg(test)]
mod cov05_tests;
mod details_panel;
mod feed_config;
mod firewall_catalog;
mod firewall_ui;
mod help_format;
mod network_graph_view;
mod notifications_reports;
mod render_backend;
mod rendering;
mod scorecard_panel;
mod security_feeds;
mod startup_workers;
mod tray;
mod tray_popover;
mod tray_status;
#[cfg(target_os = "linux")]
mod tray_x11;
use adblock_ui::*;
use assistant_panel::*;
use background_workers::*;
use connections_view::*;
use details_panel::*;
use feed_config::*;
use firewall_catalog::*;
use help_format::*;
use network_graph_view::*;
use notifications_reports::*;
use rendering::*;
use scorecard_panel::*;
use security_feeds::*;
use snm_app::service_install::text as service_text;
use snm_app::{
    ChangeSignal, ControlState, adblock_client, app_metadata, assistant, attention, capture,
    catalog, catalog_report, chart, collector, db, firewall_client, flags, flow, geo, icons,
    identify, map, mdns, models, network, notifier, scorecard, security, spawn_named, userdb,
};
use startup_workers::*;
use tray_popover::*;
use tray_status::*;

use crate::catalog::CatalogMatch;
use chart::{History, push_history, render_chart};
use collector::{collector_loop, fmt_rate};
use crossbeam_channel::{Receiver, Sender, bounded};
use db::Db;
use firewall_ui::FirewallUiMessage;
use geo::GeoResolver;
use icons::IconCache;
use models::{BlacklistEntry, Connection, Favorite, Snapshot};
use network::device_sections::{
    DeviceFindingCase, DeviceSectionEntry, DeviceSectionsInput, TRAFFIC_EMPTY, TRAFFIC_NOTE,
    build_device_sections, visible_entries,
};
use notifier::Notifier;
use security::{BlacklistMatcher, parse_indicators};
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel};
use snm_app_ui::{
    AdblockListRow, AdblockQueryRow, AppRow, AppWindow, AssistantFindingRow, AssistantMutedRow,
    AssistantProtectionChecklistRow, BlacklistRow, ConnRow, CountryRow, DetailRow, EventRow,
    FavoriteConnRow, FavoriteRow, FirewallPromptWindow, NetworkGraphEdgeRow, NetworkGraphListRow,
    NetworkGraphNodeRow, NetworkRow, ProtectionServiceText, ScoreMarkRow, ScoreRow,
    SecurityFeedRow, SecurityHistoryRow, SecurityMatchRow, SimpleRow, SuggestedAdblockRow,
    TrayMenu, TrayPanel,
};
use snm_core::cache::LruCache;
use snm_core::{
    EncryptedDnsConfig, EncryptedDnsProtocol, EncryptedDnsServer, FirewallPromptDecision,
    PromptDestinationScope, PromptDuration, PromptPortScope, TlsInspectionStatus,
    cloudflare_encrypted_dns_servers, quad9_encrypted_dns_servers,
};
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::error::Error;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static LAST_PANEL_FOCUS_CLOSE_MS: AtomicU64 = AtomicU64::new(0);
static PROFILE_RENDER_FRAME_COUNT: AtomicU64 = AtomicU64::new(0);
static PROFILE_RENDER_FRAME_REPORTED: AtomicU64 = AtomicU64::new(0);
static ADBLOCK_UPDATE_RUNNING: AtomicBool = AtomicBool::new(false);
static ADBLOCK_SEED_ATTEMPTED: AtomicBool = AtomicBool::new(false);
static ADBLOCK_INSTALL_RUNNING: AtomicBool = AtomicBool::new(false);
static CATALOG_REPORT_EXPORT_RUNNING: AtomicBool = AtomicBool::new(false);
static LAST_ADBLOCK_STATUS: Mutex<Option<snm_core::AdblockStatus>> = Mutex::new(None);
static LAST_FIREWALL_PROMPT_COUNT: AtomicUsize = AtomicUsize::new(0);
static LAST_FIREWALL_PROMPTS: Mutex<Vec<snm_core::FirewallPrompt>> = Mutex::new(Vec::new());
static LAST_FIREWALL_LISTEN_SOCKETS: Mutex<Vec<firewall_ui::FirewallListenSocket>> =
    Mutex::new(Vec::new());
static PENDING_SUGGESTED_ADBLOCK: LazyLock<Mutex<HashSet<usize>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static SCORECARD_REQUEST_TX: Mutex<Option<Sender<scorecard::ScorecardRunRequest>>> =
    Mutex::new(None);
static NETWORK_GRAPH_LAYOUT_TX: Mutex<Option<Sender<network::graph::GraphLayoutRequest>>> =
    Mutex::new(None);
static IDENTITY_REQUEST_TX: Mutex<Option<Sender<IdentityResolutionRequest>>> = Mutex::new(None);
static METADATA_SUBMITTER: Mutex<Option<app_metadata::MetadataSubmitter>> = Mutex::new(None);
static COLLAPSED_ADBLOCK_GROUPS: LazyLock<Mutex<HashSet<String>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static ASSISTANT_ADBLOCK_LIST_FOCUS: Mutex<Option<u32>> = Mutex::new(None);

type ScorecardPublicationContext =
    Option<(slint::Weak<AppWindow>, std::rc::Weak<RefCell<AppState>>)>;

thread_local! {
    static SCORECARD_PUBLICATION_CONTEXT: RefCell<ScorecardPublicationContext> =
        const { RefCell::new(None) };
}

#[cfg(not(test))]
struct AppFileDialog {
    inner: rfd::FileDialog,
}

#[cfg(not(test))]
impl AppFileDialog {
    fn new() -> Self {
        Self {
            inner: rfd::FileDialog::new(),
        }
    }

    fn add_filter(mut self, name: &str, extensions: &[&str]) -> Self {
        self.inner = self.inner.add_filter(name, extensions);
        self
    }

    fn set_file_name(mut self, file_name: &str) -> Self {
        self.inner = self.inner.set_file_name(file_name);
        self
    }

    fn set_title(mut self, title: &str) -> Self {
        self.inner = self.inner.set_title(title);
        self
    }

    fn pick_file(self) -> Option<std::path::PathBuf> {
        self.inner.pick_file()
    }

    fn save_file(self) -> Option<std::path::PathBuf> {
        self.inner.save_file()
    }

    fn pick_folder(self) -> Option<std::path::PathBuf> {
        self.inner.pick_folder()
    }
}

#[cfg(test)]
struct AppFileDialog {
    filters: Vec<(String, Vec<String>)>,
    file_name: Option<String>,
    title: Option<String>,
}

#[cfg(test)]
static APP_FILE_DIALOG_COUNTER: AtomicUsize = AtomicUsize::new(0);

#[cfg(test)]
impl AppFileDialog {
    fn new() -> Self {
        Self {
            filters: Vec::new(),
            file_name: None,
            title: None,
        }
    }

    fn add_filter(mut self, name: &str, extensions: &[&str]) -> Self {
        self.filters.push((
            name.to_string(),
            extensions
                .iter()
                .map(|extension| (*extension).to_string())
                .collect(),
        ));
        self
    }

    fn set_file_name(mut self, file_name: &str) -> Self {
        self.file_name = Some(file_name.to_string());
        self
    }

    fn set_title(mut self, title: &str) -> Self {
        self.title = Some(title.to_string());
        self
    }

    fn pick_file(self) -> Option<std::path::PathBuf> {
        if std::env::var_os("SPACENETMON_COV05_HEADLESS").is_none() {
            return None;
        }
        if self.title.as_deref() == Some("Choose application executable") {
            return Some(std::path::PathBuf::from("/bin/sh"));
        }
        let label = self
            .filters
            .first()
            .map(|(name, _)| name.to_ascii_lowercase())
            .unwrap_or_else(|| "selection".to_string());
        let extension = self
            .filters
            .iter()
            .flat_map(|(_, extensions)| extensions.iter())
            .find(|extension| extension.as_str() != "*")
            .map(String::as_str)
            .unwrap_or("bin");
        let sequence = APP_FILE_DIALOG_COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = app_file_dialog_test_directory().join(format!(
            "cov05-pick-{}-{sequence}.{extension}",
            app_file_dialog_slug(&label)
        ));
        let content: &[u8] = if label.contains("user catalog") {
            br#"{"notes":[],"overrides":[],"entries":[],"identifiers":[]}"#
        } else if label.contains("history") {
            br#"{"version":1,"exported_at":0,"traffic":[],"connections":[]}"#
        } else if label.contains("firewall group") {
            br#"{"format":"spacenetmon-firewall-group","version":1,"group":{"name":"COV05 imported","enabled":true,"built_in":false,"protected":false,"note":"coverage"},"rules":[{"id":"cov05-imported-rule","enabled":false,"action":"Allow","direction":"Outbound","program":null,"remote_host":"192.0.2.53","remote_port":443,"remote_ports":[],"protocol":"tcp"}]}"#
        } else if label.contains("adblock") || label.contains("blocklist") {
            b"cov05.example\n0.0.0.0 ads.cov05.example\n"
        } else {
            b"cov05 deterministic file dialog fixture\n"
        };
        let _ = std::fs::write(&path, content);
        Some(path)
    }

    fn save_file(self) -> Option<std::path::PathBuf> {
        if std::env::var_os("SPACENETMON_COV05_HEADLESS").is_none() {
            return None;
        }
        let sequence = APP_FILE_DIALOG_COUNTER.fetch_add(1, Ordering::SeqCst);
        let file_name = self
            .file_name
            .unwrap_or_else(|| format!("cov05-save-{sequence}.out"));
        Some(app_file_dialog_test_directory().join(file_name))
    }

    fn pick_folder(self) -> Option<std::path::PathBuf> {
        if std::env::var_os("SPACENETMON_COV05_HEADLESS").is_none() {
            return None;
        }
        let sequence = APP_FILE_DIALOG_COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = app_file_dialog_test_directory().join(format!("folder-{sequence}"));
        let _ = std::fs::create_dir_all(&path);
        Some(path)
    }
}

#[cfg(test)]
fn app_file_dialog_test_directory() -> std::path::PathBuf {
    let root = std::env::var_os("SPACENETMON_DATA_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let path = root.join("cov05-file-dialogs");
    let _ = std::fs::create_dir_all(&path);
    path
}

#[cfg(test)]
fn app_file_dialog_slug(text: &str) -> String {
    let slug = text
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character
            } else {
                '-'
            }
        })
        .collect::<String>();
    slug.trim_matches('-').to_string()
}

fn app_file_dialog() -> AppFileDialog {
    AppFileDialog::new()
}

#[cfg(test)]
fn cov05_offline_fixtures_enabled() -> bool {
    std::env::var_os("SPACENETMON_COV05_HEADLESS").is_some()
}

#[cfg(not(test))]
fn cov05_offline_fixtures_enabled() -> bool {
    false
}

#[derive(Clone)]
struct IdentityResolutionRequest {
    key: String,
    pid: u32,
    app_name: String,
    exe: String,
}

struct IdentityResolutionResult {
    key: String,
    identity: crate::identify::ItemIdentity,
}

struct RecommendedFeed {
    name: &'static str,
    license: &'static str,
    url: &'static str,
    bundled: Option<&'static [u8]>,
}

const DEFAULT_FEED_SEED_VERSION: &str = "2";
static PHISHING_DATABASE_SNAPSHOT: &[u8] =
    include_bytes!("../assets/adblock-lists/phishing-database-active-domains.txt.gz");

// Licenses whose terms permit the project to ship a first-run snapshot and
// select the feed automatically (MIT, BSD, Apache-2.0, ISC, Zlib, CC0, or
// public domain per the requirements table). GPL lists may only ever be
// user-selected downloads and are never bundled.
const PERMISSIVE_FEED_LICENSES: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD",
    "ISC",
    "Zlib",
    "CC0",
    "public domain",
];

// URL markers for sources whose terms were audited as not permissive enough
// for automatic loading: abuse.ch Feodo, OpenPhish, Phishunt, and the
// curbengh/malware-filter aggregates derived from them. They may only ever be
// manual user-added URLs with the user responsible for the terms.
const RESTRICTED_FEED_MARKERS: &[&str] = &[
    "feodo",
    "abuse.ch",
    "openphish",
    "phishunt",
    "malware-filter",
    "botnet-filter",
    "phishing-filter",
    "curbengh",
];

// Requirements-table default: the only automatic Security-tab feed is the
// permissively licensed Phishing.Database domain list. Botnet/IP reputation
// feeds remain manual user choices until permissively licensed terms are
// established.
const RECOMMENDED_BLOCKLISTS: &[RecommendedFeed] = &[RecommendedFeed {
    name: "Phishing.Database active domains",
    license: "MIT",
    url: "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt",
    bundled: Some(PHISHING_DATABASE_SNAPSHOT),
}];

struct AdblockDefaultFeed {
    list_id: u32,
    name: &'static str,
    license: &'static str,
    url: &'static str,
    bundled: Option<&'static [u8]>,
}

struct SuggestedAdblockFeed {
    name: &'static str,
    category: &'static str,
    license: &'static str,
    url: &'static str,
    description: &'static str,
}

const ADBLOCK_DEFAULT_FEEDS: &[AdblockDefaultFeed] = &[
    AdblockDefaultFeed {
        list_id: 1,
        name: "StevenBlack unified hosts",
        license: "MIT",
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        bundled: Some(include_bytes!(
            "../assets/adblock-lists/stevenblack-hosts.txt.gz"
        )),
    },
    AdblockDefaultFeed {
        list_id: 2,
        name: "Phishing.Database active domains",
        license: "MIT",
        url: "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt",
        bundled: Some(PHISHING_DATABASE_SNAPSHOT),
    },
];

const SUGGESTED_ADBLOCK_FEEDS: &[SuggestedAdblockFeed] = &[
    SuggestedAdblockFeed {
        name: "HaGeZi Threat Intelligence Feeds mini",
        category: "Security",
        license: "GPL-3.0",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt",
        description: "Malware, phishing, scam, cryptojacking, and C2 domain coverage.",
    },
    SuggestedAdblockFeed {
        name: "OISD big",
        category: "Multipurpose",
        license: "GPL-3.0",
        url: "https://big.oisd.nl/",
        description: "General-purpose advertising, tracker, and malware domain coverage.",
    },
    SuggestedAdblockFeed {
        name: "uBlock filters",
        category: "Core & Privacy",
        license: "GPL-3.0",
        url: "https://ublockorigin.github.io/uAssets/filters/filters.txt",
        description: "Core advertising, tracking, anti-rebinding, or site-repair network rules.",
    },
    SuggestedAdblockFeed {
        name: "EasyList",
        category: "Core & Privacy",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://easylist.to/easylist/easylist.txt",
        description: "Core advertising, tracking, anti-rebinding, or site-repair network rules.",
    },
    SuggestedAdblockFeed {
        name: "EasyPrivacy",
        category: "Core & Privacy",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://easylist.to/easylist/easyprivacy.txt",
        description: "Core advertising, tracking, anti-rebinding, or site-repair network rules.",
    },
    SuggestedAdblockFeed {
        name: "AdGuard Base",
        category: "Core & Privacy",
        license: "GPL-3.0",
        url: "https://filters.adtidy.org/extension/ublock/filters/2.txt",
        description: "Core advertising, tracking, anti-rebinding, or site-repair network rules.",
    },
    SuggestedAdblockFeed {
        name: "AdGuard Tracking Protection",
        category: "Core & Privacy",
        license: "GPL-3.0",
        url: "https://filters.adtidy.org/extension/ublock/filters/3.txt",
        description: "Core advertising, tracking, anti-rebinding, or site-repair network rules.",
    },
    SuggestedAdblockFeed {
        name: "AdGuard URL Tracking Protection",
        category: "Core & Privacy",
        license: "GPL-3.0",
        url: "https://filters.adtidy.org/extension/ublock/filters/17.txt",
        description: "Core advertising, tracking, anti-rebinding, or site-repair network rules.",
    },
    SuggestedAdblockFeed {
        name: "Block Outsider Intrusion into LAN",
        category: "Core & Privacy",
        license: "upstream terms",
        url: "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/lan-block.txt",
        description: "Core advertising, tracking, anti-rebinding, or site-repair network rules.",
    },
    SuggestedAdblockFeed {
        name: "uBlock filters – Privacy",
        category: "Core & Privacy",
        license: "GPL-3.0",
        url: "https://ublockorigin.github.io/uAssets/filters/privacy.txt",
        description: "Core advertising, tracking, anti-rebinding, or site-repair network rules.",
    },
    SuggestedAdblockFeed {
        name: "uBlock filters – Unbreak",
        category: "Core & Privacy",
        license: "GPL-3.0",
        url: "https://ublockorigin.github.io/uAssets/filters/unbreak.txt",
        description: "Core advertising, tracking, anti-rebinding, or site-repair network rules.",
    },
    SuggestedAdblockFeed {
        name: "uBlock filters – Quick fixes",
        category: "Core & Privacy",
        license: "GPL-3.0",
        url: "https://ublockorigin.github.io/uAssets/filters/quick-fixes.txt",
        description: "Core advertising, tracking, anti-rebinding, or site-repair network rules.",
    },
    SuggestedAdblockFeed {
        name: "uBlock filters – Annoyances",
        category: "Annoyances",
        license: "GPL-3.0",
        url: "https://ublockorigin.github.io/uAssets/filters/annoyances.txt",
        description: "Cookie notices, overlays, social widgets, link junk, and other annoyance rules.",
    },
    SuggestedAdblockFeed {
        name: "AdGuard Annoyances",
        category: "Annoyances",
        license: "GPL-3.0",
        url: "https://filters.adtidy.org/extension/ublock/filters/14.txt",
        description: "Cookie notices, overlays, social widgets, link junk, and other annoyance rules.",
    },
    SuggestedAdblockFeed {
        name: "AdGuard Social Media",
        category: "Annoyances",
        license: "GPL-3.0",
        url: "https://filters.adtidy.org/extension/ublock/filters/4.txt",
        description: "Cookie notices, overlays, social widgets, link junk, and other annoyance rules.",
    },
    SuggestedAdblockFeed {
        name: "Anti-Facebook",
        category: "Annoyances",
        license: "upstream terms",
        url: "https://secure.fanboy.co.nz/fanboy-antifacebook.txt",
        description: "Cookie notices, overlays, social widgets, link junk, and other annoyance rules.",
    },
    SuggestedAdblockFeed {
        name: "Dandelion Sprout's Annoyances List",
        category: "Annoyances",
        license: "GPL-3.0",
        url: "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/AnnoyancesList",
        description: "Cookie notices, overlays, social widgets, link junk, and other annoyance rules.",
    },
    SuggestedAdblockFeed {
        name: "Actually Legitimate URL Shortener",
        category: "Annoyances",
        license: "upstream terms",
        url: "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/LegitimateURLShortener.txt",
        description: "Cookie notices, overlays, social widgets, link junk, and other annoyance rules.",
    },
    SuggestedAdblockFeed {
        name: "EasyList Annoyances",
        category: "Annoyances",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://easylist.to/easylist/fanboy-annoyance.txt",
        description: "Cookie notices, overlays, social widgets, link junk, and other annoyance rules.",
    },
    SuggestedAdblockFeed {
        name: "EasyList Cookie Notices",
        category: "Annoyances",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://secure.fanboy.co.nz/fanboy-cookiemonster.txt",
        description: "Cookie notices, overlays, social widgets, link junk, and other annoyance rules.",
    },
    SuggestedAdblockFeed {
        name: "EasyList Social",
        category: "Annoyances",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://easylist.to/easylist/fanboy-social.txt",
        description: "Cookie notices, overlays, social widgets, link junk, and other annoyance rules.",
    },
    SuggestedAdblockFeed {
        name: "uBlock filters – Cookie Notices",
        category: "Annoyances",
        license: "GPL-3.0",
        url: "https://ublockorigin.github.io/uAssets/filters/annoyances-cookies.txt",
        description: "Cookie notices, overlays, social widgets, link junk, and other annoyance rules.",
    },
    SuggestedAdblockFeed {
        name: "uBlock filters – Other Annoyances",
        category: "Annoyances",
        license: "GPL-3.0",
        url: "https://ublockorigin.github.io/uAssets/filters/annoyances-others.txt",
        description: "Cookie notices, overlays, social widgets, link junk, and other annoyance rules.",
    },
    SuggestedAdblockFeed {
        name: "uBlock filters – Link shorteners",
        category: "Annoyances",
        license: "GPL-3.0",
        url: "https://ublockorigin.github.io/uAssets/filters/ubo-link-shorteners.txt",
        description: "Cookie notices, overlays, social widgets, link junk, and other annoyance rules.",
    },
    SuggestedAdblockFeed {
        name: "uBlock filters – Badware risks",
        category: "Security",
        license: "GPL-3.0",
        url: "https://ublockorigin.github.io/uAssets/filters/badware.txt",
        description: "Malware, phishing, or otherwise hostile network destinations.",
    },
    SuggestedAdblockFeed {
        name: "Online Malicious URL Blocklist",
        category: "Security",
        license: "upstream terms",
        url: "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-online.txt",
        description: "Malware, phishing, or otherwise hostile network destinations.",
    },
    SuggestedAdblockFeed {
        name: "Phishing URL Blocklist",
        category: "Security",
        license: "upstream terms",
        url: "https://malware-filter.gitlab.io/malware-filter/phishing-filter.txt",
        description: "Malware, phishing, or otherwise hostile network destinations.",
    },
    SuggestedAdblockFeed {
        name: "uBlock filters – Resource abuse",
        category: "Resource Abuse & Mining",
        license: "GPL-3.0",
        url: "https://ublockorigin.github.io/uAssets/filters/resource-abuse.txt",
        description: "Crypto-mining and resource-abuse network destinations.",
    },
    SuggestedAdblockFeed {
        name: "NoCoin",
        category: "Resource Abuse & Mining",
        license: "MIT",
        url: "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/nocoin.txt",
        description: "Crypto-mining and resource-abuse network destinations.",
    },
    SuggestedAdblockFeed {
        name: "Dan Pollock's hosts file",
        category: "Multipurpose",
        license: "upstream terms",
        url: "https://someonewhocares.org/hosts/zero/hosts",
        description: "General-purpose advertising, tracker, and malware domain coverage.",
    },
    SuggestedAdblockFeed {
        name: "MVPS HOSTS",
        category: "Multipurpose",
        license: "upstream terms",
        url: "https://winhelp2002.mvps.org/hosts.txt",
        description: "General-purpose advertising, tracker, and malware domain coverage.",
    },
    SuggestedAdblockFeed {
        name: "Peter Lowe's Ad and tracking server list",
        category: "Multipurpose",
        license: "upstream terms",
        url: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=1&mimetype=plaintext",
        description: "General-purpose advertising, tracker, and malware domain coverage.",
    },
    SuggestedAdblockFeed {
        name: "EasyList Germany",
        category: "Regional",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://easylist.to/easylistgermany/easylistgermany.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "Liste FR",
        category: "Regional",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://raw.githubusercontent.com/easylist/listefr/master/liste_fr.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "RU AdList",
        category: "Regional",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://raw.githubusercontent.com/easylist/ruadlist/master/advblock.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "AdGuard German",
        category: "Regional",
        license: "GPL-3.0",
        url: "https://filters.adtidy.org/extension/ublock/filters/6.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "AdGuard French",
        category: "Regional",
        license: "GPL-3.0",
        url: "https://filters.adtidy.org/extension/ublock/filters/16.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "EasyList Czech and Slovak",
        category: "Regional",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://raw.githubusercontent.com/tomasko126/easylistczechandslovak/master/filters.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "EasyList Lithuania",
        category: "Regional",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://raw.githubusercontent.com/EasyList-Lithuania/easylist_lithuania/master/easylistlithuania.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "hufilter",
        category: "Regional",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://hufilter.github.io/hufilter/hufilter.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "EasyList Spanish",
        category: "Regional",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://easylist-downloads.adblockplus.org/easylistspanish.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "AdGuard Spanish/Portuguese",
        category: "Regional",
        license: "GPL-3.0",
        url: "https://filters.adtidy.org/extension/ublock/filters/9.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "EasyList Italy",
        category: "Regional",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://easylist-downloads.adblockplus.org/easylistitaly.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "Liste AR",
        category: "Regional",
        license: "upstream terms",
        url: "https://easylist-downloads.adblockplus.org/Liste_AR.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "EasyList China",
        category: "Regional",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://easylist-downloads.adblockplus.org/easylistchina.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "IndianList",
        category: "Regional",
        license: "upstream terms",
        url: "https://easylist-downloads.adblockplus.org/indianlist.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "EasyDutch",
        category: "Regional",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://raw.githubusercontent.com/EasyDutch-uBO/easydutch/main/EasyDutch.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "EasyList Hebrew",
        category: "Regional",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://raw.githubusercontent.com/easylist/EasyListHebrew/master/EasyListHebrew.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "Official Polish Filters",
        category: "Regional",
        license: "upstream terms",
        url: "https://raw.githubusercontent.com/MajkiIT/polish-ads-filter/master/polish-adblock-filters/adblock.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "Adblock Bulgarian",
        category: "Regional",
        license: "upstream terms",
        url: "https://raw.githubusercontent.com/RealEnder/adblockbg/master/adblockbg.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "ABPVN",
        category: "Regional",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://raw.githubusercontent.com/abpvn/abpvn/master/filter/abpvn.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "AdGuard Chinese",
        category: "Regional",
        license: "GPL-3.0",
        url: "https://filters.adtidy.org/extension/ublock/filters/224.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "KO Classic",
        category: "Regional",
        license: "upstream terms",
        url: "https://filters.adtidy.org/extension/ublock/filters/227.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "AdGuard Japanese",
        category: "Regional",
        license: "GPL-3.0",
        url: "https://filters.adtidy.org/extension/ublock/filters/7.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "AdGuard Turkish",
        category: "Regional",
        license: "GPL-3.0",
        url: "https://filters.adtidy.org/extension/ublock/filters/13.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "Greek Adblock Filter",
        category: "Regional",
        license: "upstream terms",
        url: "https://raw.githubusercontent.com/kargig/greek-adblockplus-filter/master/void-gr-filters.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "Estonian List",
        category: "Regional",
        license: "upstream terms",
        url: "https://adblock.ee/list.php",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "Latvian List",
        category: "Regional",
        license: "upstream terms",
        url: "https://raw.githubusercontent.com/Latvian-List/adblock-latvian/master/lists/latvian-list.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "Nordic Filters",
        category: "Regional",
        license: "GPL-3.0",
        url: "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/NorwegianList.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "Icelandic ABP List",
        category: "Regional",
        license: "upstream terms",
        url: "https://adblock.gardar.net/is.abp.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "Frellwit's Swedish Filter",
        category: "Regional",
        license: "GPL-3.0",
        url: "https://raw.githubusercontent.com/lassekongo83/Frellwits-filter-lists/master/Frellwits-Swedish-Filter.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "Finnish List",
        category: "Regional",
        license: "upstream terms",
        url: "https://raw.githubusercontent.com/finnish-easylist-addition/finnish-easylist-addition/master/Finland_adb.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "EasyList Thailand",
        category: "Regional",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://raw.githubusercontent.com/easylist-thailand/easylist-thailand/master/subscription/easylist-thailand.txt",
        description: "Regional-language website coverage.",
    },
    SuggestedAdblockFeed {
        name: "ABPindo",
        category: "Regional",
        license: "GPL-3.0/CC-BY-SA",
        url: "https://raw.githubusercontent.com/ABPindo/indonesianadblockrules/master/subscriptions/abpindo.txt",
        description: "Regional-language website coverage.",
    },
];

enum AdblockUiMessage {
    Status(Result<Box<snm_core::AdblockStatus>, String>),
    ServiceInstallState(bool),
    ServiceActionNotice(String),
    Test(Result<snm_core::DomainTestResult, String>),
    EncryptedTest(String),
    PersonalImported(bool, String),
    Notice(String),
    ListUpdateSummary(String),
    ListUpdateFailed(String, String),
    UpdatesFinished(bool),
}

const FMT_LOCAL_HM: &[time::format_description::FormatItem<'static>] =
    time::macros::format_description!("[hour]:[minute]");
const FMT_LOCAL_HMS: &[time::format_description::FormatItem<'static>] =
    time::macros::format_description!("[hour]:[minute]:[second]");
const FMT_LOCAL_FULL: &[time::format_description::FormatItem<'static>] =
    time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");
const FMT_UTC_SHORT: &[time::format_description::FormatItem<'static>] =
    time::macros::format_description!("[month]-[day] [hour]:[minute]");
const FMT_UTC_FULL: &[time::format_description::FormatItem<'static>] =
    time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second] UTC");

#[derive(Clone)]
struct VisibleConn {
    is_group: bool,
    key: String,
    app: String,
    group_kind: i32,
    conn: Option<Connection>,
}

#[derive(Clone)]
struct ConnectionActivity {
    first_seen: std::time::Instant,
    last_seen: std::time::Instant,
    conn: Connection,
}

struct MapPointInfo {
    code: String,
    detail: String,
}

/// Per-feed security rows: `(source, total, enabled, matches, last_used)`.
type BlacklistFeedStatRows = Vec<(String, usize, usize, i64, i64)>;
type BlacklistFeedStats = Rc<BlacklistFeedStatRows>;
/// Cached blacklist snapshot handed to each render pass. The final entry is
/// the single canonical threat-indicator index used both for hit accounting
/// and source attribution.
type BlacklistData = (
    Rc<Vec<BlacklistEntry>>,
    Arc<BlacklistMatcher>,
    BlacklistFeedStats,
    Arc<firewall_ui::ThreatIndicatorSourceMap>,
);

const DOMAIN_CATALOG_CACHE_ENTRIES: usize = 4096;
const PROCESS_CATALOG_CACHE_ENTRIES: usize = 2048;
const PORT_CATALOG_CACHE_ENTRIES: usize = 1024;
const IDENTITY_CACHE_ENTRIES: usize = 2048;
const CONNECTION_ACTIVITY_ENTRIES: usize = 16_384;
const CONNECTION_MODEL_ROWS: usize = 2048;
const APP_MODEL_ROWS: usize = 1024;
const APP_MODEL_OVERFLOW_ENTRY: &str = "__spacenetmon_app_model_overflow__";
const SETTINGS_TAB_ID: i32 = 9;
const SETTINGS_DATA_STORAGE_CATEGORY: i32 = 4;
const METADATA_UI_CACHE_ENTRIES: usize = 2048;
const METADATA_COMPLETED_RETRY: Duration = Duration::from_secs(30);
const METADATA_PENDING_RETRY: Duration = Duration::from_secs(5);
const DEFERRED_CONNECTION_ALERT_ENTRIES: usize = 256;
const DEFERRED_THREAT_HIT_ENTRIES: usize = 4096;

struct BlacklistSnapshot {
    revision: u64,
    preview: Vec<BlacklistEntry>,
    matcher: Arc<BlacklistMatcher>,
    feed_stats: BlacklistFeedStatRows,
    threat_indicator_sources: firewall_ui::ThreatIndicatorSourceMap,
}

#[derive(Clone, Copy)]
struct MetadataUiRequestState {
    completed: bool,
    requested_at: std::time::Instant,
}

#[derive(Default)]
struct CatalogCoverageUiState {
    summary: Option<(usize, usize)>,
    running: bool,
    finished_at: Option<std::time::Instant>,
}

#[derive(Clone, Eq, PartialEq)]
struct ScorecardTableCacheKey {
    presentation_revision: u64,
    catalog_revision: u64,
    filter: String,
    selected_key: Option<String>,
    counts: (usize, usize, usize),
    mode_index: i32,
    band_filter: i32,
    needs_review_only: bool,
    new_this_week_only: bool,
    assistant_review_enabled: bool,
    background_icons_ready: bool,
    icon_preferences: icons::IconPreferences,
    new_item_flags: Vec<bool>,
    published_rows: usize,
    publication_rows: usize,
}

impl ScorecardTableCacheKey {
    // Selection is row decoration rather than table input order/content. The
    // caller handles selection-only changes by updating the bounded row model
    // in place instead of restarting chunked publication.
    fn same_inputs(&self, other: &Self) -> bool {
        self.presentation_revision == other.presentation_revision
            && self.catalog_revision == other.catalog_revision
            && self.filter == other.filter
            && self.counts == other.counts
            && self.mode_index == other.mode_index
            && self.band_filter == other.band_filter
            && self.needs_review_only == other.needs_review_only
            && self.new_this_week_only == other.new_this_week_only
            && self.assistant_review_enabled == other.assistant_review_enabled
            && self.background_icons_ready == other.background_icons_ready
            && self.icon_preferences == other.icon_preferences
            && self.new_item_flags == other.new_item_flags
    }
}

struct AppState {
    db: Arc<Db>,
    rows: HashMap<String, Connection>,
    interfaces: Vec<crate::models::NetworkInterfaceInfo>,
    lan_devices: Vec<crate::models::LanDeviceInfo>,
    activity: LruCache<String, ConnectionActivity>,
    outbound_initiations: HashSet<String>,
    visible_conns: Vec<VisibleConn>,
    visible_apps: Vec<String>,
    expanded_apps: HashSet<String>,
    last_render_signature: u64,
    snapshot_counter: u64,
    country_filter: Option<String>,
    force_render: bool,
    background_icons_ready: bool,
    last_country_click: Option<(usize, std::time::Instant)>,
    security_match_keys: Vec<String>,
    blacklist_revision: u64,
    blacklists: Rc<Vec<BlacklistEntry>>,
    blacklist_matcher: Arc<BlacklistMatcher>,
    shared_blacklist_matcher: scorecard::SharedBlacklistMatcher,
    blacklist_snapshot_tx: Sender<u64>,
    blacklist_requested_revision: Option<u64>,
    blacklist_loading: bool,
    blacklist_feed_stats: BlacklistFeedStats,
    threat_indicator_sources: Arc<firewall_ui::ThreatIndicatorSourceMap>,
    deferred_connection_alerts: VecDeque<Connection>,
    deferred_connection_alerts_dropped: usize,
    pending_threat_indicator_hits: Vec<snm_core::ThreatIndicatorHit>,
    pending_threat_indicator_hits_dropped: u64,
    group_order: Vec<String>,
    child_order: HashMap<String, Vec<String>>,
    app_order: Vec<String>,
    cloud_apps: HashMap<String, Vec<String>>,
    domain_catalog_cache: LruCache<String, Option<CatalogMatch>>,
    process_catalog_cache: RefCell<LruCache<String, Option<CatalogMatch>>>,
    port_catalog_cache: RefCell<LruCache<String, Option<CatalogMatch>>>,
    profile_geo_lookup_us: Cell<u64>,
    profile_catalog_lookup_us: Cell<u64>,
    profile_icon_lookup_us: Cell<u64>,
    identity_cache: RefCell<LruCache<String, crate::identify::ItemIdentity>>,
    identity_full_inflight: RefCell<HashSet<String>>,
    metadata_request_states: RefCell<LruCache<String, MetadataUiRequestState>>,
    ordering_signature: String,
    overview_keys: HashMap<String, Vec<String>>,
    collapsed_apps: HashSet<String>,
    known_keys: HashSet<String>,
    connection_log: VecDeque<(i64, String)>,
    first_pass: bool,
    filter: String,
    history: History,
    chart_visual_signature: Cell<Option<u64>>,
    icon_cache: IconCache,
    icon_preferences: icons::IconPreferences,
    geo: Arc<GeoResolver>,
    catalog: crate::catalog::Catalog,
    assistant_dns_lookalike_index: Arc<assistant::dns_detectors::DnsLookAlikeServiceIndex>,
    catalog_loading: bool,
    userdb: crate::userdb::UserDb,
    catalog_coverage: Arc<Mutex<CatalogCoverageUiState>>,
    selected_conn_key: Option<String>,
    selected_app: Option<String>,
    selected_overview: Option<(String, String)>,
    selected_favorite_id: Option<i64>,
    pending_selection: Option<(String, String, String)>,
    zoom_range: Option<(std::time::Instant, std::time::Instant)>,
    drag_start_fraction: Option<f64>,
    group_index: i32,
    sort_index: i32,
    last_history_persist: std::time::Instant,
    scorecard_ingest: scorecard::ScorecardIngestor,
    scorecard_history_writer: scorecard::ScorecardHistoryWriter,
    scorecard_maintain_day: i64,
    scorecard_items: Vec<scorecard::ScoredItem>,
    scorecard_display_keys: Vec<String>,
    scorecard_selected_key: Option<String>,
    scorecard_presentation_revision: u64,
    scorecard_table_cache_key: Option<ScorecardTableCacheKey>,
    scorecard_publication_active: bool,
    scorecard_publication_next_row: usize,
    scorecard_publication_rows: usize,
    scorecard_publication_plan: Option<Rc<scorecard::ScorecardTablePlan>>,
    scorecard_publication_timer_pending: bool,
    scorecard_run_counter: u64,
    scorecard_in_flight: bool,
    scorecard_learning_enabled: bool,
    scorecard_tray_enabled: bool,
    scorecard_notifications_enabled: bool,
    scorecard_notification_baseline_ready: bool,
    scorecard_review_published: bool,
    scorecard_counts: (usize, usize, usize),
    scorecard_last_submitted_at: Option<std::time::Instant>,
    scorecard_graph_navigation_suppress_once: bool,
    scorecard_graph_navigation_deferred_auto_at: Option<std::time::Instant>,
    scorecard_clear_clicked_at: Option<std::time::Instant>,
    scorecard_details_refresh_pending: bool,
    assistant_throttle: assistant::ui_glue::AssistantReviewThrottle,
    assistant_result: Option<assistant::ui_glue::AssistantReviewResult>,
    assistant_protection_rows:
        Option<[assistant::ProtectionChecklistRow; assistant::PROTECTION_CHECKLIST_ROW_COUNT]>,
    assistant_visible_rows: usize,
    assistant_expanded_keys: HashSet<String>,
    assistant_firewall_signature: Option<(bool, u64)>,
    assistant_adblock_signature: Option<(bool, u64)>,
    assistant_scorecard_signature: Option<u64>,
    assistant_firewall_state_known: bool,
    assistant_firewall_status_available: bool,
    assistant_adblock_state_known: bool,
    assistant_adblock_status_available: bool,
    assistant_review_enabled: bool,
    assistant_learn_enabled: bool,
    assistant_baseline_ingest: assistant::baseline::AssistantBaselineIngestor,
    assistant_network_history_ingest: assistant::network_history::AssistantNetworkHistoryIngestor,
    assistant_daily_counter_ingest: assistant::daily_counters::AssistantDailyCounterIngestor,
    assistant_rolling_windows: assistant::rolling_windows::AssistantRollingWindows,
    assistant_reset_clicked_at: Option<std::time::Instant>,
    assistant_clear_learned_clicked_at: Option<std::time::Instant>,
    assistant_pending_mute_key: Option<String>,
    assistant_pending_mute_display: Option<String>,
    assistant_maintain_day: i64,
    history_index: i32,
    map_points: Vec<MapPointInfo>,
    selected_map_country: Option<String>,
    mdns_inventory: crate::mdns::SharedMdnsInventory,
    network_inventory_signature: String,
    network_inventory_persisted_at: i64,
    network_inventory: Option<network::NetworkInventory>,
    network_devices: Vec<network::NetworkDevice>,
    network_device_joins: network::notifications::NetworkDeviceJoinTracker,
    network_graph_manual_positions: BTreeMap<String, network::graph::GraphPosition>,
    network_graph_assistant_highlights: HashSet<String>,
    network_graph_layout: Option<network::graph::GraphLayoutResult>,
    network_graph_layout_applied_signature: u64,
    network_graph_layout_in_flight: bool,
    network_graph_internet_expanded: bool,
    expanded_app: Option<String>,
    network_graph_expansion: network::graph_expand::InternetExpansion,
    network_graph_selected_id: Option<String>,
    network_graph_hovered_id: Option<String>,
    network_graph_filter: network::graph_filter::GraphFilter,
    network_graph_view_index: i32,
    network_graph_list_sort_column: i32,
    network_graph_list_sort_ascending: bool,
    network_device_detail_expanded: BTreeSet<String>,
    lan_discovery: network::discovery::SharedLanDiscoveryState,
    capture_state: crate::capture::SharedCaptureState,
    flow_state: crate::flow::SharedFlowCollectorState,
}

fn add_profile_micros(cell: &Cell<u64>, started: Option<std::time::Instant>) {
    if started.is_some() {
        cell.set(
            cell.get()
                .saturating_add(snm_app::profile::micros_since(started)),
        );
    }
}

fn profile_render_frames_delta() -> u64 {
    let frames = PROFILE_RENDER_FRAME_COUNT.load(Ordering::Relaxed);
    let reported = PROFILE_RENDER_FRAME_REPORTED.swap(frames, Ordering::Relaxed);
    frames.saturating_sub(reported)
}

impl AppState {
    fn new(
        filter: String,
        db: Arc<Db>,
        lan_discovery: network::discovery::SharedLanDiscoveryState,
        capture_state: crate::capture::SharedCaptureState,
        flow_state: crate::flow::SharedFlowCollectorState,
        shared_blacklist_matcher: scorecard::SharedBlacklistMatcher,
        blacklist_snapshot_tx: Sender<u64>,
    ) -> Self {
        Self {
            db,
            rows: HashMap::new(),
            interfaces: Vec::new(),
            lan_devices: Vec::new(),
            activity: LruCache::new(CONNECTION_ACTIVITY_ENTRIES),
            outbound_initiations: HashSet::new(),
            visible_conns: Vec::new(),
            visible_apps: Vec::new(),
            expanded_apps: HashSet::new(),
            last_render_signature: 0,
            snapshot_counter: 0,
            country_filter: None,
            force_render: false,
            background_icons_ready: icons::background_icons_ready(),
            last_country_click: None,
            security_match_keys: Vec::new(),
            blacklist_revision: u64::MAX,
            blacklists: Rc::new(Vec::new()),
            blacklist_matcher: Arc::new(BlacklistMatcher::default()),
            shared_blacklist_matcher,
            blacklist_snapshot_tx,
            blacklist_requested_revision: None,
            blacklist_loading: true,
            blacklist_feed_stats: Rc::new(Vec::new()),
            threat_indicator_sources: Arc::new(HashMap::new()),
            deferred_connection_alerts: VecDeque::new(),
            deferred_connection_alerts_dropped: 0,
            pending_threat_indicator_hits: Vec::new(),
            pending_threat_indicator_hits_dropped: 0,
            group_order: Vec::new(),
            child_order: HashMap::new(),
            app_order: Vec::new(),
            cloud_apps: HashMap::new(),
            domain_catalog_cache: LruCache::new(DOMAIN_CATALOG_CACHE_ENTRIES),
            process_catalog_cache: RefCell::new(LruCache::new(PROCESS_CATALOG_CACHE_ENTRIES)),
            port_catalog_cache: RefCell::new(LruCache::new(PORT_CATALOG_CACHE_ENTRIES)),
            profile_geo_lookup_us: Cell::new(0),
            profile_catalog_lookup_us: Cell::new(0),
            profile_icon_lookup_us: Cell::new(0),
            identity_cache: RefCell::new(LruCache::new(IDENTITY_CACHE_ENTRIES)),
            identity_full_inflight: RefCell::new(HashSet::new()),
            metadata_request_states: RefCell::new(LruCache::new(METADATA_UI_CACHE_ENTRIES)),
            ordering_signature: String::new(),
            overview_keys: HashMap::new(),
            collapsed_apps: HashSet::new(),
            known_keys: HashSet::new(),
            connection_log: VecDeque::new(),
            first_pass: true,
            filter,
            history: History::new(),
            chart_visual_signature: Cell::new(None),
            icon_cache: IconCache::default(),
            icon_preferences: icons::IconPreferences::default(),
            geo: Arc::new(GeoResolver::load_default()),
            catalog: crate::catalog::Catalog::loading(),
            assistant_dns_lookalike_index: Arc::new(
                assistant::dns_detectors::DnsLookAlikeServiceIndex::default(),
            ),
            catalog_loading: true,
            userdb: crate::userdb::UserDb::open().expect("user database must open"),
            catalog_coverage: Arc::new(Mutex::new(CatalogCoverageUiState::default())),
            selected_conn_key: None,
            selected_app: None,
            selected_overview: None,
            selected_favorite_id: None,
            pending_selection: None,
            zoom_range: None,
            drag_start_fraction: None,
            group_index: 0,
            sort_index: 0,
            last_history_persist: std::time::Instant::now()
                .checked_sub(Duration::from_secs(60))
                .unwrap_or_else(std::time::Instant::now),
            scorecard_ingest: scorecard::ScorecardIngestor::new(),
            scorecard_history_writer: scorecard::ScorecardHistoryWriter::default(),
            scorecard_maintain_day: now_unix().div_euclid(86_400),
            scorecard_items: Vec::new(),
            scorecard_display_keys: Vec::new(),
            scorecard_selected_key: None,
            scorecard_presentation_revision: 0,
            scorecard_table_cache_key: None,
            scorecard_publication_active: false,
            scorecard_publication_next_row: 0,
            scorecard_publication_rows: 0,
            scorecard_publication_plan: None,
            scorecard_publication_timer_pending: false,
            scorecard_run_counter: 0,
            scorecard_in_flight: false,
            scorecard_learning_enabled: false,
            scorecard_tray_enabled: false,
            scorecard_notifications_enabled: false,
            scorecard_notification_baseline_ready: false,
            scorecard_review_published: false,
            scorecard_counts: (0, 0, 0),
            scorecard_last_submitted_at: None,
            scorecard_graph_navigation_suppress_once: false,
            scorecard_graph_navigation_deferred_auto_at: None,
            scorecard_clear_clicked_at: None,
            scorecard_details_refresh_pending: false,
            assistant_throttle: assistant::ui_glue::AssistantReviewThrottle::default(),
            assistant_result: None,
            assistant_protection_rows: None,
            assistant_visible_rows: assistant::ui_glue::INITIAL_PRESENTED_CASES,
            assistant_expanded_keys: HashSet::new(),
            assistant_firewall_signature: None,
            assistant_adblock_signature: None,
            assistant_scorecard_signature: None,
            assistant_firewall_state_known: false,
            assistant_firewall_status_available: false,
            assistant_adblock_state_known: false,
            assistant_adblock_status_available: false,
            assistant_review_enabled: true,
            assistant_learn_enabled: true,
            assistant_baseline_ingest: assistant::baseline::AssistantBaselineIngestor::new(),
            assistant_network_history_ingest:
                assistant::network_history::AssistantNetworkHistoryIngestor::new(),
            assistant_daily_counter_ingest:
                assistant::daily_counters::AssistantDailyCounterIngestor::default(),
            assistant_rolling_windows: assistant::rolling_windows::AssistantRollingWindows::new(),
            assistant_reset_clicked_at: None,
            assistant_clear_learned_clicked_at: None,
            assistant_pending_mute_key: None,
            assistant_pending_mute_display: None,
            assistant_maintain_day: 0,
            history_index: 0,
            map_points: Vec::new(),
            selected_map_country: None,
            mdns_inventory: crate::mdns::start_mdns_discovery(),
            network_inventory_signature: String::new(),
            network_inventory_persisted_at: 0,
            network_inventory: None,
            network_devices: Vec::new(),
            network_device_joins: network::notifications::NetworkDeviceJoinTracker::default(),
            network_graph_manual_positions: BTreeMap::new(),
            network_graph_assistant_highlights: HashSet::new(),
            network_graph_layout: None,
            network_graph_layout_applied_signature: 0,
            network_graph_layout_in_flight: false,
            network_graph_internet_expanded: false,
            expanded_app: None,
            network_graph_expansion: network::graph_expand::InternetExpansion::default(),
            network_graph_selected_id: None,
            network_graph_hovered_id: None,
            network_graph_filter: network::graph_filter::GraphFilter::default(),
            network_graph_view_index: 0,
            network_graph_list_sort_column: 0,
            network_graph_list_sort_ascending: true,
            network_device_detail_expanded: BTreeSet::new(),
            lan_discovery,
            capture_state,
            flow_state,
        }
    }

    fn geo_lookup_profiled(&self, ip: &str) -> geo::GeoInfo {
        let profiling = snm_app::profile::phase_enabled();
        let started = snm_app::profile::start(profiling);
        let result = self.geo.lookup(ip);
        add_profile_micros(&self.profile_geo_lookup_us, started);
        result
    }

    fn mark_scorecard_presentation_changed(&mut self) {
        self.scorecard_presentation_revision = self.scorecard_presentation_revision.wrapping_add(1);
    }

    fn blacklist_data(&mut self, db: &Db) -> BlacklistData {
        let revision = db.blacklist_revision();
        if revision != self.blacklist_revision
            && self.blacklist_requested_revision != Some(revision)
            && self.blacklist_snapshot_tx.try_send(revision).is_ok()
        {
            self.blacklist_requested_revision = Some(revision);
        }
        self.blacklist_loading =
            revision != self.blacklist_revision || self.blacklist_requested_revision.is_some();
        (
            Rc::clone(&self.blacklists),
            Arc::clone(&self.blacklist_matcher),
            Rc::clone(&self.blacklist_feed_stats),
            Arc::clone(&self.threat_indicator_sources),
        )
    }

    fn install_catalog(&mut self, catalog: crate::catalog::Catalog) {
        self.assistant_dns_lookalike_index =
            Arc::new(assistant::dns_detectors::DnsLookAlikeServiceIndex::new(
                catalog.dns_behavior_domain_suffixes(),
            ));
        self.catalog = catalog;
        self.catalog_loading = false;
        self.domain_catalog_cache.clear();
        self.process_catalog_cache.borrow_mut().clear();
        self.port_catalog_cache.borrow_mut().clear();
        self.mark_scorecard_presentation_changed();
        self.force_render = true;
    }

    fn install_blacklist_snapshot(&mut self, db: &Db, snapshot: BlacklistSnapshot) {
        self.blacklists = Rc::new(snapshot.preview);
        self.blacklist_matcher = snapshot.matcher;
        self.blacklist_feed_stats = Rc::new(snapshot.feed_stats);
        self.threat_indicator_sources = Arc::new(snapshot.threat_indicator_sources);
        self.blacklist_revision = snapshot.revision;
        self.blacklist_requested_revision = None;
        let _ = self.blacklist_data(db);
        #[cfg(target_os = "linux")]
        unsafe {
            libc::malloc_trim(0);
        }
    }

    fn defer_connection_alert(&mut self, conn: &Connection) {
        if self.deferred_connection_alerts.len() < DEFERRED_CONNECTION_ALERT_ENTRIES {
            self.deferred_connection_alerts.push_back(conn.clone());
        } else {
            self.deferred_connection_alerts_dropped += 1;
        }
    }

    fn defer_threat_indicator_hits(&mut self, hits: &[snm_core::ThreatIndicatorHit]) {
        for hit in hits {
            if self.pending_threat_indicator_hits.len() < DEFERRED_THREAT_HIT_ENTRIES {
                self.pending_threat_indicator_hits.push(hit.clone());
            } else {
                self.pending_threat_indicator_hits_dropped += 1;
            }
        }
    }
}

const ASSISTANT_MUTED_LIST_MAX_ROWS: usize = 200;

fn protection_service_state_hint(install_state_known: bool, installed: bool) -> &'static str {
    service_text::ui_text(if !install_state_known {
        service_text::STATE_HINT_CHECKING_KEY
    } else if installed {
        service_text::STATE_HINT_INSTALLED_KEY
    } else {
        service_text::STATE_HINT_NOT_INSTALLED_KEY
    })
}

fn set_initial_protection_service_text(app: &AppWindow) {
    use snm_app::service_install::text::{
        ACTION_UNINSTALL_KEY, ACTION_UNINSTALLING_KEY, DIALOG_CANCEL_KEY, DIALOG_EFFECTS_KEY,
        DIALOG_RETENTION_KEY, DIALOG_SUMMARY_KEY, DIALOG_TITLE_KEY,
    };
    app.set_protection_service_text(ProtectionServiceText {
        action_uninstall: service_text::ui_text(ACTION_UNINSTALL_KEY).into(),
        action_uninstalling: service_text::ui_text(ACTION_UNINSTALLING_KEY).into(),
        dialog_title: service_text::ui_text(DIALOG_TITLE_KEY).into(),
        dialog_summary: service_text::ui_text(DIALOG_SUMMARY_KEY).into(),
        dialog_effects: service_text::ui_text(DIALOG_EFFECTS_KEY).into(),
        dialog_retention: service_text::ui_text(DIALOG_RETENTION_KEY).into(),
        cancel: service_text::ui_text(DIALOG_CANCEL_KEY).into(),
    });
    app.set_protection_service_state_hint_text(protection_service_state_hint(false, false).into());
}

fn main() -> Result<(), Box<dyn Error>> {
    let _ = assistant::status_history::process_uptime_ms();
    snm_app::http::install_rustls_ring_provider();
    let args = std::env::args().collect::<Vec<_>>();
    if args.iter().any(|arg| arg == "--catalog-report") {
        let include_paths = args.iter().any(|arg| arg == "--include-paths");
        print!(
            "{}",
            catalog_report::local_catalog_report_tsv(include_paths)?
        );
        return Ok(());
    }
    if args.iter().any(|arg| arg == "--icon-report") {
        print_icon_report();
        return Ok(());
    }
    if args.len() == 5 && args[1] == "--capture-helper" {
        let port = args[2]
            .parse::<u16>()
            .map_err(|_| "invalid capture-helper port")?;
        crate::capture::run_capture_helper(port, &args[3], &args[4])?;
        return Ok(());
    }
    notifier::initialize_platform_notifications();

    assistant::embedded_playbooks()?;

    let db = Arc::new(Db::open()?);
    let data_dir = db::db_path()
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    match assistant::cleanup::run_startup_cleanup(&db, &data_dir) {
        Ok(stats) if stats.has_notice() => {
            db.log_event("assistant", &stats.event_text());
        }
        Ok(_) => {}
        Err(error) => {
            db.log_event(
                "assistant",
                &format!("Could not complete Assistant first-start cleanup: {error}"),
            );
        }
    }
    db.seed_services()?;
    if let Err(error) = db.optimize_startup() {
        db.log_event(
            "lifecycle",
            &format!("Could not optimize SQLite statistics at startup: {error}"),
        );
    }
    scorecard::maintain(&db, now_unix());
    if let Err(error) = assistant::store::maintain_local_data(&db, now_unix()) {
        db.log_event(
            "assistant",
            &format!("Could not prune assistant local data at startup: {error}"),
        );
    }
    db.log_event("lifecycle", "Space Net Monitor started");

    let filter = db.get_setting("filter", "");
    let show_listen = db.get_setting("listen", "0") == "1";
    let dark = db.get_setting("theme", "dark") != "light";
    let refresh_index = db
        .get_setting("refresh_index", "1")
        .parse::<i32>()
        .unwrap_or(1)
        .clamp(0, 3);
    let group_index = db
        .get_setting("group_index", "0")
        .parse::<i32>()
        .unwrap_or(0)
        .clamp(0, 2);
    let history_index = db
        .get_setting("history_index", "0")
        .parse::<i32>()
        .unwrap_or(0)
        .clamp(0, 3);
    let sort_index = db
        .get_setting("sort_index", "0")
        .parse::<i32>()
        .unwrap_or(0)
        .clamp(0, 2);
    let selected_interface = db.get_setting("interface", "*");
    let interval_ms = match refresh_index {
        0 => 1000,
        1 => 2000,
        2 => 5000,
        _ => 10_000,
    };

    let capture_enabled = db.get_setting("capture_enabled", "0") == "1";
    let control = Arc::new(ControlState::new(
        show_listen,
        interval_ms,
        capture_enabled,
        selected_interface.clone(),
    ));
    #[cfg(test)]
    if std::env::var_os("SPACENETMON_COV05_HEADLESS").is_some() {
        control.paused.store(true, Ordering::Relaxed);
    }
    let capture_state = crate::capture::new_shared_state();
    crate::capture::start_capture_worker(Arc::clone(&control), Arc::clone(&capture_state));
    let flow_state = crate::flow::new_shared_state();
    let flow_control = Arc::new(ChangeSignal::new());
    crate::flow::start_flow_collector(
        Arc::clone(&db),
        Arc::clone(&flow_state),
        Arc::clone(&flow_control),
    );
    let lan_discovery_state = network::discovery::start_lan_discovery_worker(Arc::clone(&db));
    let (snapshot_tx, snapshot_source_rx) = bounded::<Snapshot>(2);
    let (snapshot_event_tx, snapshot_rx) = bounded::<Snapshot>(2);
    let (security_tx, security_source_rx) = bounded::<(String, Result<String, String>)>(8);
    let (security_event_tx, security_rx) = bounded::<(String, Result<String, String>)>(8);
    let (adblock_tx, adblock_source_rx) = bounded::<AdblockUiMessage>(32);
    let (adblock_event_tx, adblock_rx) = bounded::<AdblockUiMessage>(32);
    start_adblock_status_worker(adblock_tx.clone());
    let (firewall_tx, firewall_source_rx) = bounded::<FirewallUiMessage>(32);
    let (firewall_event_tx, firewall_rx) = bounded::<FirewallUiMessage>(32);
    firewall_ui::start_status_worker(firewall_tx.clone(), Arc::clone(&control), Arc::clone(&db));
    firewall_ui::start_threat_sync_worker(
        Arc::clone(&db),
        firewall_tx.clone(),
        Arc::clone(&control),
    );
    firewall_ui::start_dns_bypass_sync_worker(
        Arc::clone(&db),
        firewall_tx.clone(),
        Arc::clone(&control),
    );
    let (geo_tx, geo_source_rx) = bounded::<Result<String, String>>(4);
    let (geo_event_tx, geo_rx) = bounded::<Result<String, String>>(4);
    let (scorecard_tx, scorecard_source_rx) =
        scorecard::start_worker(Arc::clone(&db), Arc::clone(&capture_state));
    let (scorecard_event_tx, scorecard_rx) = bounded::<scorecard::ScorecardRunResult>(2);
    let (assistant_tx, assistant_source_rx) =
        assistant::ui_glue::start_review_worker(Arc::clone(&db));
    let (assistant_event_tx, assistant_rx) =
        bounded::<assistant::ui_glue::AssistantReviewResult>(2);
    let catalog_source_rx = start_catalog_load_worker();
    let (catalog_event_tx, catalog_rx) = bounded::<crate::catalog::Catalog>(1);
    let blacklist_seed_in_progress = Arc::new(AtomicBool::new(false));
    let shared_blacklist_matcher: scorecard::SharedBlacklistMatcher = Arc::new(Mutex::new(None));
    let (blacklist_snapshot_request_tx, blacklist_snapshot_source_rx) =
        start_blacklist_snapshot_worker(
            Arc::clone(&db),
            Arc::clone(&shared_blacklist_matcher),
            Arc::clone(&blacklist_seed_in_progress),
        );
    let (blacklist_snapshot_event_tx, blacklist_snapshot_rx) = bounded::<BlacklistSnapshot>(2);
    let (network_graph_layout_tx, network_graph_layout_source_rx) =
        network::graph::start_layout_worker();
    let (network_graph_layout_event_tx, network_graph_layout_rx) =
        bounded::<network::graph::GraphLayoutResult>(2);
    let (identity_request_tx, identity_request_rx) = bounded::<IdentityResolutionRequest>(64);
    let (identity_result_tx, identity_result_source_rx) = bounded::<IdentityResolutionResult>(64);
    let (identity_result_event_tx, identity_result_rx) = bounded::<IdentityResolutionResult>(64);
    start_identity_worker(identity_request_rx, identity_result_tx);
    let (metadata_result_tx, metadata_result_source_rx) =
        bounded::<app_metadata::MetadataReadResult>(app_metadata::METADATA_QUEUE_LIMIT);
    let (metadata_result_event_tx, metadata_result_rx) =
        bounded::<app_metadata::MetadataReadResult>(app_metadata::METADATA_QUEUE_LIMIT);
    let metadata_submitter = app_metadata::start_metadata_worker(metadata_result_tx);
    if metadata_submitter.is_none() {
        db.log_event(
            "catalog",
            "Application metadata fallback unavailable: worker thread could not start",
        );
    }
    *IDENTITY_REQUEST_TX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(identity_request_tx);
    *METADATA_SUBMITTER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = metadata_submitter;
    *NETWORK_GRAPH_LAYOUT_TX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(network_graph_layout_tx);
    *SCORECARD_REQUEST_TX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(scorecard_tx.clone());
    spawn_named("snm-collector", {
        let db = Arc::clone(&db);
        let control = Arc::clone(&control);
        move || collector_loop(db, snapshot_tx, control)
    });

    let tray_backend = tray::TrayBackendPreference::parse(&db.get_setting("tray_backend", "auto"));
    #[cfg(target_os = "linux")]
    let legacy_x11_windows = tray_backend != tray::TrayBackendPreference::Modern
        && crate::tray_x11::legacy_host_available();
    #[cfg(target_os = "linux")]
    if legacy_x11_windows && std::env::var_os("WAYLAND_DISPLAY").is_some() {
        // Wayland deliberately does not allow applications to position windows
        // next to a tray icon. The legacy tray is inherently X11, so run the
        // Slint windows through XWayland in that mode; then tray-adjacent
        // placement works even when the desktop session itself is Wayland.
        unsafe { std::env::remove_var("WAYLAND_DISPLAY") };
        eprintln!("legacy tray selected: using X11 windows for tray-adjacent positioning");
    }

    match render_backend::select_software_renderer_if_unaccelerated() {
        Ok(true) => {
            eprintln!(
                "display OpenGL appears unaccelerated: using the software renderer (set SLINT_BACKEND to override)"
            );
        }
        Ok(false) => {}
        Err(error) => {
            eprintln!(
                "software renderer selection failed; using the default Slint renderer: {error}"
            );
        }
    }

    let app = AppWindow::new()?;
    set_initial_protection_service_text(&app);
    let render_benchmark = snm_app::benchmark::enabled();
    let render_profile = snm_app::profile::phase_enabled();
    if render_benchmark || render_profile {
        match app
            .window()
            .set_rendering_notifier(move |state, _graphics_api| {
                if matches!(state, slint::RenderingState::AfterRendering) {
                    if render_benchmark {
                        eprintln!("benchmark metric=render_frame state=after_rendering");
                    }
                    if render_profile {
                        PROFILE_RENDER_FRAME_COUNT.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }) {
            Ok(()) => {
                if render_benchmark {
                    eprintln!("benchmark metric=render_notifier state=installed");
                }
                if render_profile {
                    eprintln!(
                        "profile ts_unix_ms={} subject=ui-render-notifier state=installed",
                        snm_app::profile::unix_millis()
                    );
                }
            }
            Err(error) => {
                if render_benchmark {
                    eprintln!("benchmark metric=render_notifier state=unavailable error={error}");
                }
                if render_profile {
                    eprintln!(
                        "profile ts_unix_ms={} subject=ui-render-notifier state=unavailable",
                        snm_app::profile::unix_millis()
                    );
                }
            }
        }
    }
    #[cfg(test)]
    let (
        cov05_snapshot_event_tx,
        cov05_security_event_tx,
        cov05_adblock_event_tx,
        cov05_firewall_event_tx,
        cov05_geo_event_tx,
        cov05_scorecard_event_tx,
        cov05_assistant_event_tx,
        cov05_catalog_event_tx,
        cov05_blacklist_snapshot_event_tx,
        cov05_network_graph_layout_event_tx,
        cov05_identity_result_event_tx,
        cov05_metadata_result_event_tx,
    ) = (
        snapshot_event_tx.clone(),
        security_event_tx.clone(),
        adblock_event_tx.clone(),
        firewall_event_tx.clone(),
        geo_event_tx.clone(),
        scorecard_event_tx.clone(),
        assistant_event_tx.clone(),
        catalog_event_tx.clone(),
        blacklist_snapshot_event_tx.clone(),
        network_graph_layout_event_tx.clone(),
        identity_result_event_tx.clone(),
        metadata_result_event_tx.clone(),
    );
    start_ui_event_forwarder(snapshot_source_rx, snapshot_event_tx, app.as_weak());
    start_ui_event_forwarder(security_source_rx, security_event_tx, app.as_weak());
    start_ui_event_forwarder(adblock_source_rx, adblock_event_tx, app.as_weak());
    start_ui_event_forwarder(firewall_source_rx, firewall_event_tx, app.as_weak());
    start_ui_event_forwarder(geo_source_rx, geo_event_tx, app.as_weak());
    start_ui_event_forwarder(scorecard_source_rx, scorecard_event_tx, app.as_weak());
    start_ui_event_forwarder(assistant_source_rx, assistant_event_tx, app.as_weak());
    start_ui_event_forwarder(catalog_source_rx, catalog_event_tx, app.as_weak());
    start_ui_event_forwarder(
        blacklist_snapshot_source_rx,
        blacklist_snapshot_event_tx,
        app.as_weak(),
    );
    start_ui_event_forwarder(
        network_graph_layout_source_rx,
        network_graph_layout_event_tx,
        app.as_weak(),
    );
    start_ui_event_forwarder(
        identity_result_source_rx,
        identity_result_event_tx,
        app.as_weak(),
    );
    start_ui_event_forwarder(
        metadata_result_source_rx,
        metadata_result_event_tx,
        app.as_weak(),
    );
    // Match the window to the installed spacenetmon.desktop entry so Linux
    // docks/taskbars show the application icon instead of a generic fallback.
    // This cannot be done earlier in main: the Slint context does not exist
    // before the first component is created, and it must happen before the
    // window is shown (the backend reads it when the native window is created).
    if let Err(e) = slint::set_xdg_app_id("spacenetmon") {
        eprintln!("warning: could not set xdg app id for dock icon matching: {e}");
    }
    app.set_filter_text(filter.as_str().into());
    app.set_about_version(env!("CARGO_PKG_VERSION").into());
    app.set_about_changelog(include_str!("../../../CHANGELOG.md").into());
    app.set_show_listening(show_listen);
    app.set_dark_theme(dark);
    app.set_refresh_index(refresh_index);
    app.set_group_index(group_index);
    app.set_history_index(history_index);
    app.set_sort_index(sort_index);
    app.set_chart_image(render_chart(&History::new(), dark));
    refresh_suggested_adblock_rows(&app);
    app.set_home_location_text(db.get_setting("home_location", "").into());
    app.set_process_aliases_text(db.get_setting("process_alias_rules", "").into());
    app.set_runtime_processes_text(db.get_setting("runtime_processes", "").into());
    app.set_helper_processes_text(db.get_setting("helper_processes", "").into());
    app.set_flow_collector_enabled(db.get_setting("flow_collector_enabled", "0") == "1");
    app.set_flow_collector_port(db.get_setting("flow_collector_port", "2055").into());
    app.set_lan_discovery_active(
        db.get_setting("lan_discovery_enabled", "0") == "1"
            && db.get_setting("lan_discovery_consent", "0") == "1",
    );
    app.set_lan_discovery_interval_index(
        match db
            .get_setting("lan_discovery_interval_minutes", "0")
            .as_str()
        {
            "5" => 1,
            "15" => 2,
            "30" => 3,
            "60" => 4,
            _ => 0,
        },
    );
    app.set_lan_discovery_retention_index(match network::discovery::retention_days(&db) {
        7 => 0,
        90 => 2,
        0 => 3,
        _ => 1,
    });
    app.set_lan_discovery_status_text(
        "Active LAN discovery off; passive neighbour table and mDNS only".into(),
    );
    app.set_lan_discovery_progress_text("No active scan running".into());
    app.set_network_graph_overlay_enabled(
        db.get_setting(network::graph::GRAPH_OVERLAY_SETTING, "1") != "0",
    );
    app.set_network_graph_legend_new_text(network::graph_info::LEGEND_NEW.into());
    app.set_network_graph_legend_unmanaged_text(network::graph_info::LEGEND_UNMANAGED.into());
    app.set_network_graph_legend_dashed_text(network::graph_info::LEGEND_DASHED.into());
    app.set_network_graph_legend_thickness_text(network::graph_info::LEGEND_THICKNESS.into());
    let initial_network_device_notifications = network_device_notifications_enabled(&db);
    app.set_network_graph_notify(initial_network_device_notifications);
    app.set_notify_favorites(notification_pref_enabled(&db, "notify_favorites"));
    app.set_notify_malware(notification_pref_enabled(&db, "notify_malware"));
    app.set_notify_blacklist(notification_pref_enabled(&db, "notify_blacklist"));
    app.set_threat_firewall_enabled(db.get_setting("threat_firewall_enabled", "0") == "1");
    app.set_threat_firewall_status(
        if db.get_setting("threat_firewall_enabled", "0") == "1" {
            "Threat enforcement: waiting for daemon synchronization"
        } else {
            "Threat enforcement: off; IP/CIDR/IP:port/domain indicators are detection-only"
        }
        .into(),
    );
    app.set_threat_forward_exceptions_text(db.get_setting("threat_forward_exceptions", "").into());
    app.set_dns_bypass_enabled(db.get_setting("dns_bypass_enabled", "0") == "1");
    app.set_dns_bypass_block_doh(db.get_setting("dns_bypass_block_doh", "1") != "0");
    app.set_dns_bypass_exceptions_text(db.get_setting("dns_bypass_exceptions", "").into());
    app.set_dns_bypass_status(
        if db.get_setting("dns_bypass_enabled", "0") == "1" {
            "DNS-bypass protection: waiting for daemon synchronization"
        } else {
            "DNS-bypass protection: off; applications can use any external resolver"
        }
        .into(),
    );
    app.set_notify_adblock(notification_pref_enabled(&db, "notify_adblock"));
    app.set_notify_firewall(notification_pref_enabled(&db, "notify_firewall"));
    app.set_notify_dns(notification_pref_enabled(&db, "notify_dns"));
    app.set_notify_protection(notification_pref_enabled(&db, "notify_protection"));
    app.set_notify_ads_summary(notification_pref_enabled(&db, "notify_ads_summary"));
    app.set_notify_connection_timeouts(notification_pref_enabled(
        &db,
        "notify_connection_timeouts",
    ));
    app.set_notify_program_changed(notification_pref_enabled(&db, "notify_program_changed"));
    app.set_notify_firewall_rollback(notification_pref_enabled(&db, "notify_firewall_rollback"));
    app.set_notify_forwarded_device(initial_network_device_notifications);
    app.set_notify_connection_waiting(notification_pref_enabled(&db, "notify_connection_waiting"));
    app.set_notify_inbound_blocked(notification_pref_enabled(&db, "notify_inbound_blocked"));
    app.set_notify_list_update_failed(notification_pref_enabled(&db, "notify_list_update_failed"));
    app.set_notify_adblock_pause(notification_pref_enabled(&db, "notify_adblock_pause"));
    app.set_notify_hide_names(notification_pref_enabled(&db, "notify_hide_names"));
    app.set_sound_alerts(notification_pref_enabled(&db, "sound_alerts"));
    app.set_capture_enabled(capture_enabled);
    let initial_scorecard_learning = scorecard::learning_enabled(&db);
    app.set_scorecard_learn(initial_scorecard_learning);
    app.set_scorecard_learning_status(
        if initial_scorecard_learning {
            "Learning on; waiting for local baseline scoring"
        } else {
            "Learning is off: scores use rules only"
        }
        .into(),
    );
    app.set_scorecard_days_index(match scorecard::retention_days(&db) {
        30 => 0,
        180 => 2,
        _ => 1,
    });
    app.set_scorecard_learning_disclosure(scorecard::LEARNING_STORAGE_DISCLOSURE.into());
    app.set_scorecard_newest_sort_label(scorecard::NEWEST_SORT_LABEL.into());
    app.set_scorecard_new_this_week_label(scorecard::NEW_THIS_WEEK_FILTER_LABEL.into());
    app.set_scorecard_new_tag_label(scorecard::NEW_TAG_LABEL.into());
    app.set_details_assistant_open_label(scorecard::OPEN_IN_ASSISTANT_LABEL.into());
    app.set_scorecard_tray(db.get_setting("scorecard_tray", "1") != "0");
    app.set_scorecard_notify(db.get_setting("scorecard_notify", "0") == "1");
    let initial_assistant_review_enabled = assistant::settings::review_enabled(&db);
    let initial_assistant_learn_enabled = assistant::settings::learn_normal_enabled(&db);
    app.set_assistant_review_enabled(initial_assistant_review_enabled);
    app.set_assistant_learn_enabled(initial_assistant_learn_enabled);
    app.set_assistant_settings_status_text("".into());
    app.set_assistant_reset_confirm(false);
    app.set_assistant_clear_learned_confirm(false);
    app.set_assistant_sensitivity_index(assistant::settings::sensitivity(&db).index());
    app.set_assistant_group_enabled(assistant_group_enabled_model(&db));
    refresh_assistant_local_data_status(&app, &db);
    refresh_assistant_muted_list(&app, &db);
    let initial_icon_preferences = icon_preferences_from_db(&db);
    app.set_prefer_builtin_icons(initial_icon_preferences.prefer_builtin);
    app.set_show_brand_logos(initial_icon_preferences.show_brand_logos);
    app.set_tray_backend_visible(cfg!(target_os = "linux"));
    app.set_tray_backend_index(match db.get_setting("tray_backend", "auto").as_str() {
        "modern" => 1,
        "legacy" => 2,
        _ => 0,
    });
    app.set_security_update_index(
        db.get_setting("security_update_index", "2")
            .parse::<i32>()
            .unwrap_or(2)
            .clamp(0, 3),
    );
    app.set_selected_interface_text(interface_selection_text(&selected_interface).into());
    for (key, default, apply) in [
        (
            "conn_col_connection",
            250.0_f32,
            Box::new(|app: &AppWindow, value| app.set_conn_col_connection(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "conn_col_proto",
            48.0_f32,
            Box::new(|app: &AppWindow, value| app.set_conn_col_proto(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "conn_col_local",
            64.0_f32,
            Box::new(|app: &AppWindow, value| app.set_conn_col_local(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "conn_col_ip",
            125.0_f32,
            Box::new(|app: &AppWindow, value| app.set_conn_col_ip(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "conn_col_port",
            56.0_f32,
            Box::new(|app: &AppWindow, value| app.set_conn_col_port(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "conn_col_service",
            104.0_f32,
            Box::new(|app: &AppWindow, value| app.set_conn_col_service(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "conn_col_country",
            52.0_f32,
            Box::new(|app: &AppWindow, value| app.set_conn_col_country(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "conn_col_asn",
            142.0_f32,
            Box::new(|app: &AppWindow, value| app.set_conn_col_asn(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "app_col_application",
            240.0_f32,
            Box::new(|app: &AppWindow, value| app.set_app_col_application(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "app_col_connections",
            100.0_f32,
            Box::new(|app: &AppWindow, value| app.set_app_col_connections(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "app_col_destinations",
            110.0_f32,
            Box::new(|app: &AppWindow, value| app.set_app_col_destinations(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "app_col_captured",
            105.0_f32,
            Box::new(|app: &AppWindow, value| app.set_app_col_captured(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "scorecard_col_score",
            68.0_f32,
            Box::new(|app: &AppWindow, value| app.set_scorecard_col_score(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "scorecard_col_band",
            98.0_f32,
            Box::new(|app: &AppWindow, value| app.set_scorecard_col_band(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "scorecard_col_app",
            165.0_f32,
            Box::new(|app: &AppWindow, value| app.set_scorecard_col_app(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "scorecard_col_destination",
            180.0_f32,
            Box::new(|app: &AppWindow, value| app.set_scorecard_col_destination(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "scorecard_col_reason",
            260.0_f32,
            Box::new(|app: &AppWindow, value| app.set_scorecard_col_reason(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "scorecard_col_unusual",
            62.0_f32,
            Box::new(|app: &AppWindow, value| app.set_scorecard_col_unusual(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "scorecard_col_suggestion",
            120.0_f32,
            Box::new(|app: &AppWindow, value| app.set_scorecard_col_suggestion(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "event_col_time",
            145.0_f32,
            Box::new(|app: &AppWindow, value| app.set_event_col_time(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
        (
            "event_col_type",
            110.0_f32,
            Box::new(|app: &AppWindow, value| app.set_event_col_type(value))
                as Box<dyn Fn(&AppWindow, f32)>,
        ),
    ] {
        let value = db
            .get_setting(key, "")
            .parse::<f32>()
            .unwrap_or(default)
            .clamp(40.0, 900.0);
        apply(&app, value);
    }
    app.invoke_apply_theme();
    app.set_adblock_update_index(
        db.get_setting("adblock_update_index", "1")
            .parse::<i32>()
            .unwrap_or(1)
            .clamp(0, 2),
    );

    if let (Ok(width), Ok(height)) = (
        db.get_setting("window_width", "0").parse::<f32>(),
        db.get_setting("window_height", "0").parse::<f32>(),
    ) {
        if width >= 900.0 && height >= 560.0 {
            app.window()
                .set_size(slint::LogicalSize::new(width, height));
        } else {
            // The layout is designed for full-HD-class displays; start large
            // instead of opening cramped on big monitors.
            app.window()
                .set_size(slint::LogicalSize::new(1780.0, 980.0));
        }
    }

    let state = Rc::new(RefCell::new(AppState::new(
        filter,
        Arc::clone(&db),
        Arc::clone(&lan_discovery_state),
        Arc::clone(&capture_state),
        Arc::clone(&flow_state),
        shared_blacklist_matcher,
        blacklist_snapshot_request_tx,
    )));
    SCORECARD_PUBLICATION_CONTEXT.with(|context| {
        *context.borrow_mut() = Some((app.as_weak(), Rc::downgrade(&state)));
    });
    {
        let mut state = state.borrow_mut();
        state.group_index = group_index;
        state.sort_index = sort_index;
        state.history_index = history_index;
        state.scorecard_learning_enabled = scorecard::learning_enabled(&db);
        state.scorecard_tray_enabled = db.get_setting("scorecard_tray", "1") != "0";
        state.scorecard_notifications_enabled = db.get_setting("scorecard_notify", "0") == "1";
        state.assistant_review_enabled = initial_assistant_review_enabled;
        state.assistant_learn_enabled = initial_assistant_learn_enabled;
        state.icon_preferences = initial_icon_preferences;
        state.network_graph_manual_positions = network::graph::decode_positions(
            &db.get_setting(network::graph::GRAPH_POSITIONS_SETTING, "{}"),
        );
    }
    let catalog_services = Rc::new(RefCell::new(
        Vec::<crate::catalog::CatalogServiceEntry>::new(),
    ));
    let notifier = Rc::new(Notifier::default());
    let tray_panel = Rc::new(TrayPanel::new()?);
    tray_panel.set_dark_theme(dark);
    tray_panel.invoke_apply_theme();
    let tray_menu = Rc::new(TrayMenu::new()?);
    tray_menu.set_dark_theme(dark);
    tray_menu.invoke_apply_theme();

    let _ = attention::current();
    let firewall_prompt_window = Rc::new(FirewallPromptWindow::new()?);
    let active_firewall_prompt = Rc::new(RefCell::new(Option::<String>::None));
    let decided_firewall_prompts = Rc::new(RefCell::new(HashSet::<String>::new()));
    let attention_reviewed_firewall_prompts = Rc::new(RefCell::new(HashSet::<String>::new()));
    firewall_prompt_window.set_group_model(ModelRc::new(VecModel::from(
        snm_core::builtin_firewall_rule_groups()
            .iter()
            .map(|group| SharedString::from(*group))
            .collect::<Vec<_>>(),
    )));
    firewall_prompt_window.on_decide({
        let tx = firewall_tx.clone();
        let weak = firewall_prompt_window.as_weak();
        let active = Rc::clone(&active_firewall_prompt);
        let decided = Rc::clone(&decided_firewall_prompts);
        move |allow| {
            let Some(window) = weak.upgrade() else { return };
            let id = active.borrow().clone();
            let duration = match window.get_duration_index() {
                1 => PromptDuration::UntilAppExits,
                2 => PromptDuration::FiveMinutes,
                3 => PromptDuration::OneHour,
                4 => PromptDuration::UntilReboot,
                5 => PromptDuration::Forever,
                _ => PromptDuration::Once,
            };
            let destination_scope = match window.get_scope_index() {
                1 => PromptDestinationScope::WholeDomain,
                2 => PromptDestinationScope::ThisIp,
                3 => PromptDestinationScope::AnyDestination,
                _ => PromptDestinationScope::ThisHost,
            };
            let port_scope = match window.get_port_scope_index() {
                1 => PromptPortScope::AnyPort,
                _ => PromptPortScope::ThisPort,
            };
            let group = snm_core::builtin_firewall_rule_groups()
                .get(window.get_group_index().max(0) as usize)
                .copied()
                .unwrap_or("User rules")
                .to_string();
            let decision = FirewallPromptDecision {
                allow,
                duration,
                destination_scope,
                port_scope,
                group,
            };
            if let Some(id) = id {
                decided.borrow_mut().insert(id.clone());
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let message = match firewall_client::decide_prompt(id, decision) {
                        Ok(()) => format!(
                            "Firewall prompt decision recorded: {}",
                            if allow { "allow" } else { "deny" }
                        ),
                        Err(e) => format!("Could not apply firewall prompt decision: {e}"),
                    };
                    let _ = tx.send(FirewallUiMessage::Notice(message));
                    let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                });
            }
            *active.borrow_mut() = None;
            let _ = window.hide();
        }
    });
    firewall_prompt_window.on_close_requested({
        let weak = firewall_prompt_window.as_weak();
        let active = Rc::clone(&active_firewall_prompt);
        let decided = Rc::clone(&decided_firewall_prompts);
        let tx = firewall_tx.clone();
        move || {
            if let Some(id) = active.borrow().clone() {
                decided.borrow_mut().insert(id.clone());
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let _ = firewall_client::decide_prompt(id, FirewallPromptDecision::once(false));
                    let _ = tx.send(FirewallUiMessage::Notice(
                        "Firewall prompt closed; connection blocked once".into(),
                    ));
                });
            }
            *active.borrow_mut() = None;
            if let Some(window) = weak.upgrade() {
                let _ = window.hide();
            }
        }
    });

    let (tray_command_tx, tray_command_rx) = bounded::<tray::TrayCommand>(32);
    let tray = Rc::new(tray::new_tray(tray_command_tx, tray_backend)?);
    start_tray_command_forwarder(
        tray_command_rx,
        tray_panel.as_weak(),
        tray_menu.as_weak(),
        app.as_weak(),
        Arc::clone(&db),
    );
    {
        let state = state.borrow();
        apply_scorecard_tray_review(
            &tray_panel,
            &tray,
            state.scorecard_tray_enabled && state.scorecard_review_published,
            scorecard::needs_review_count(state.scorecard_counts.1, state.scorecard_counts.2),
        );
    }

    tray_panel.on_close_requested({
        let panel = Rc::clone(&tray_panel);
        move || {
            hide_tray_panel(&panel);
        }
    });

    tray_panel.on_focus_lost({
        let panel = Rc::clone(&tray_panel);
        move || {
            if panel.window().is_visible() {
                LAST_PANEL_FOCUS_CLOSE_MS.store(epoch_millis(), Ordering::Relaxed);
                hide_tray_panel(&panel);
            }
        }
    });

    tray_menu.on_close_requested({
        let menu = Rc::clone(&tray_menu);
        move || hide_tray_menu(&menu)
    });
    tray_menu.on_quit_app({
        let db = Arc::clone(&db);
        let app_weak = app.as_weak();
        let menu = Rc::clone(&tray_menu);
        move || {
            hide_tray_menu(&menu);
            if let Some(app) = app_weak.upgrade() {
                persist_window_geometry(&app, &db);
            }
            let _ = slint::quit_event_loop();
        }
    });

    tray_menu.on_open_main({
        let weak = app.as_weak();
        let menu = Rc::clone(&tray_menu);
        move || {
            hide_tray_menu(&menu);
            if let Some(app) = weak.upgrade() {
                let _ = app.show();
                app.set_ui_wakeup_counter(app.get_ui_wakeup_counter().wrapping_add(1));
            }
        }
    });
    tray_menu.on_open_adblock_tab({
        let weak = app.as_weak();
        let menu = Rc::clone(&tray_menu);
        move || {
            hide_tray_menu(&menu);
            if let Some(app) = weak.upgrade() {
                open_main_window_at_tab(&app, 6);
            }
        }
    });
    tray_menu.on_open_firewall_tab({
        let weak = app.as_weak();
        let menu = Rc::clone(&tray_menu);
        move || {
            hide_tray_menu(&menu);
            if let Some(app) = weak.upgrade() {
                open_main_window_at_tab(&app, 7);
            }
        }
    });
    tray_menu.on_open_scorecard_tab({
        let weak = app.as_weak();
        let menu = Rc::clone(&tray_menu);
        move || {
            hide_tray_menu(&menu);
            if let Some(app) = weak.upgrade() {
                open_main_window_at_tab(&app, scorecard::SCORECARD_TAB_ID);
            }
        }
    });
    tray_menu.on_review_pending({
        let weak = app.as_weak();
        let menu = Rc::clone(&tray_menu);
        move || {
            hide_tray_menu(&menu);
            if let Some(app) = weak.upgrade() {
                open_main_window_at_tab(&app, 7);
            }
        }
    });
    tray_menu.on_toggle_adblock({
        let tx = adblock_tx.clone();
        let menu = Rc::clone(&tray_menu);
        move || {
            hide_tray_menu(&menu);
            let enabled = LAST_ADBLOCK_STATUS
                .lock()
                .ok()
                .and_then(|status| status.clone())
                .is_some_and(|status| status.enabled);
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message = match adblock_client::set_enabled(!enabled) {
                    Ok(()) => format!(
                        "Adblock resolver {}",
                        if !enabled { "enabled" } else { "disabled" }
                    ),
                    Err(e) => format!("Could not change adblock state: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });
    tray_menu.on_pause_adblock({
        let tx = adblock_tx.clone();
        let menu = Rc::clone(&tray_menu);
        move || {
            hide_tray_menu(&menu);
            let now = epoch_millis();
            let paused = LAST_ADBLOCK_STATUS
                .lock()
                .ok()
                .and_then(|status| status.clone())
                .is_some_and(|status| status.paused_until_unix_ms > now);
            let until = if paused { 0 } else { now + 5 * 60 * 1000 };
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message = match adblock_client::set_paused_until(until) {
                    Ok(()) if paused => "Adblock resumed".to_string(),
                    Ok(()) => "Adblock paused for 5 minutes".to_string(),
                    Err(e) => format!("Could not change adblock pause: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });
    tray_menu.on_update_lists({
        let db = Arc::clone(&db);
        let tx = adblock_tx.clone();
        let menu = Rc::clone(&tray_menu);
        move || {
            hide_tray_menu(&menu);
            let db = Arc::clone(&db);
            let tx = tx.clone();
            std::thread::spawn(move || {
                let (succeeded, message, failures) = match update_all_adblock_lists(&db) {
                    Ok((message, failures)) => (true, message, failures),
                    Err(e) => (false, e, Vec::new()),
                };
                if succeeded && let Ok(status) = adblock_client::status() {
                    let _ = tx.send(AdblockUiMessage::Status(Ok(Box::new(status))));
                }
                for (list, failure) in failures {
                    let _ = tx.send(AdblockUiMessage::Notice(format!("{list}: {failure}")));
                }
                let _ = tx.send(AdblockUiMessage::Notice(message));
            });
        }
    });
    tray_menu.on_toggle_firewall({
        let tx = firewall_tx.clone();
        let menu = Rc::clone(&tray_menu);
        move || {
            hide_tray_menu(&menu);
            let enabled = firewall_ui::last_firewall_status().is_some_and(|status| status.enabled);
            let tx = tx.clone();
            std::thread::spawn(move || {
                let result = firewall_client::set_enabled(!enabled);
                let _ = tx.send(FirewallUiMessage::Status(match result {
                    Ok(status) => Ok(Box::new(status)),
                    Err(_) => firewall_client::status(),
                }));
            });
        }
    });
    tray_menu.on_cycle_firewall_mode({
        let tx = firewall_tx.clone();
        let menu = Rc::clone(&tray_menu);
        move || {
            hide_tray_menu(&menu);
            let current =
                firewall_ui::last_firewall_status().map_or("ask".to_string(), |status| status.mode);
            let next = tray::next_firewall_mode_for_capabilities(
                current.as_str(),
                tray::tray_firewall_capabilities(),
            );
            let tx = tx.clone();
            std::thread::spawn(move || {
                let result = firewall_client::set_mode(next);
                let _ = tx.send(FirewallUiMessage::Status(match result {
                    Ok(status) => Ok(Box::new(status)),
                    Err(_) => firewall_client::status(),
                }));
            });
        }
    });
    tray_menu.on_cycle_input_policy({
        let tx = firewall_tx.clone();
        let menu = Rc::clone(&tray_menu);
        move || {
            hide_tray_menu(&menu);
            let current = firewall_ui::last_firewall_status()
                .map_or("allow".to_string(), |status| status.input_policy);
            let next = tray::next_input_policy_for_capabilities(
                current.as_str(),
                tray::tray_firewall_capabilities(),
            );
            let tx = tx.clone();
            std::thread::spawn(move || {
                let result = firewall_client::set_input_policy(next);
                let _ = tx.send(FirewallUiMessage::Status(match result {
                    Ok(status) => Ok(Box::new(status)),
                    Err(_) => firewall_client::status(),
                }));
            });
        }
    });
    tray_menu.on_toggle_encrypted_dns({
        let tx = adblock_tx.clone();
        let menu = Rc::clone(&tray_menu);
        move || {
            hide_tray_menu(&menu);
            let Some(mut config) = LAST_ADBLOCK_STATUS
                .lock()
                .ok()
                .and_then(|status| status.clone())
                .map(|status| status.encrypted_dns)
            else {
                return;
            };
            config.enabled = !config.enabled;
            let enabled = config.enabled;
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message = match adblock_client::set_encrypted_dns_config(config) {
                    Ok(()) => format!(
                        "Encrypted DNS {}",
                        if enabled { "enabled" } else { "disabled" }
                    ),
                    Err(e) => format!("Could not change encrypted DNS: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });
    tray_menu.on_quit_stop_protection({
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let menu = Rc::clone(&tray_menu);
        move || {
            hide_tray_menu(&menu);
            let _ = snm_ipc::request(snm_ipc::IpcCommand::DisableAll);
            if let Some(app) = weak.upgrade() {
                persist_window_geometry(&app, &db);
            }
            let _ = slint::quit_event_loop();
        }
    });

    tray_panel.on_open_main({
        let weak = app.as_weak();
        let panel = Rc::clone(&tray_panel);
        move || {
            if let Some(app) = weak.upgrade() {
                let _ = app.show();
                app.set_ui_wakeup_counter(app.get_ui_wakeup_counter().wrapping_add(1));
            }
            hide_tray_panel(&panel);
        }
    });
    tray_panel.on_protection_adblock_toggled({
        let tx = adblock_tx.clone();
        move |enabled| {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message = match adblock_client::set_enabled(enabled) {
                    Ok(()) => format!(
                        "Adblock resolver {}",
                        if enabled { "enabled" } else { "disabled" }
                    ),
                    Err(e) => format!("Could not change adblock state: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    tray_panel.on_protection_firewall_toggled({
        let tx = firewall_tx.clone();
        move |enabled| {
            let tx = tx.clone();
            std::thread::spawn(move || match firewall_client::set_enabled(enabled) {
                Ok(status) => {
                    let _ = tx.send(FirewallUiMessage::Notice(format!(
                        "Firewall enforcement {}",
                        if enabled { "enabled" } else { "disabled" }
                    )));
                    let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
                }
                Err(e) => {
                    let _ = tx.send(FirewallUiMessage::Notice(format!(
                        "Could not change firewall state: {e}"
                    )));
                    let _ = tx.send(FirewallUiMessage::Status(firewall_client::status()));
                }
            });
        }
    });

    tray_panel.on_quit_app({
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move || {
            if let Some(app) = weak.upgrade() {
                persist_window_geometry(&app, &db);
            }
            let _ = slint::quit_event_loop();
        }
    });

    app.on_hide_to_tray({
        let weak = app.as_weak();
        let control = Arc::clone(&control);
        move || {
            if let Some(app) = weak.upgrade() {
                let _ = app.hide();
                control.set_hidden(true);
                app.set_ui_wakeup_counter(app.get_ui_wakeup_counter().wrapping_add(1));
            }
        }
    });
    app.on_quit_requested({
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move || {
            if let Some(app) = weak.upgrade() {
                persist_window_geometry(&app, &db);
                let _ = app.hide();
            }
            let _ = slint::quit_event_loop();
        }
    });

    app.on_filter_changed({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move |text: SharedString| {
            let Some(app) = weak.upgrade() else { return };
            db.set_setting("filter", &text);
            let mut state = state.borrow_mut();
            state.filter = text.to_string();
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    app.on_listening_toggled({
        let db = Arc::clone(&db);
        let control = Arc::clone(&control);
        move |enabled| {
            control.show_listen.store(enabled, Ordering::Relaxed);
            db.set_setting("listen", if enabled { "1" } else { "0" });
        }
    });

    app.on_pause_toggled({
        let control = Arc::clone(&control);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move |paused| {
            control.paused.store(paused, Ordering::Relaxed);
            db.log_event(
                "lifecycle",
                if paused {
                    "Monitoring paused"
                } else {
                    "Monitoring resumed"
                },
            );
            if let Some(app) = weak.upgrade() {
                app.set_paused(paused);
                app.set_status_text(if paused {
                    "Paused".into()
                } else {
                    "Resuming…".into()
                });
            }
        }
    });

    app.on_refresh_selected({
        let db = Arc::clone(&db);
        let control = Arc::clone(&control);
        let weak = app.as_weak();
        move |index| {
            let ms = match index {
                0 => 1000,
                1 => 2000,
                2 => 5000,
                _ => 10_000,
            };
            control.interval_ms.store(ms, Ordering::Relaxed);
            db.set_setting("refresh_index", &index.to_string());
            if let Some(app) = weak.upgrade() {
                app.set_refresh_index(index.clamp(0, 3));
            }
        }
    });

    app.on_group_selected({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            db.set_setting("group_index", &index.to_string());
            let mut state = state.borrow_mut();
            let index = index.clamp(0, 2);
            app.set_group_index(index);
            state.group_index = index;
            state.selected_conn_key = None;
            state.selected_app = None;
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    app.on_sort_selected({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let index = index.clamp(0, 2);
            db.set_setting("sort_index", &index.to_string());
            app.set_sort_index(index);
            let mut state = state.borrow_mut();
            state.sort_index = index;
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    app.on_theme_changed({
        let db = Arc::clone(&db);
        let panel = Rc::clone(&tray_panel);
        move |dark| {
            db.set_setting("theme", if dark { "dark" } else { "light" });
            panel.set_dark_theme(dark);
            panel.invoke_apply_theme();
        }
    });

    app.on_chart_drag_start({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        move |position| {
            let Some(app) = weak.upgrade() else { return };
            let position = clamp_fraction(position);
            state.borrow_mut().drag_start_fraction = Some(position);
            app.set_chart_select_start(position as f32);
            app.set_chart_select_end(position as f32);
        }
    });

    app.on_chart_drag_update({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        move |position| {
            let Some(app) = weak.upgrade() else { return };
            let state = state.borrow();
            if let Some(start) = state.drag_start_fraction {
                let position = clamp_fraction(position);
                app.set_chart_select_start(start.min(position) as f32);
                app.set_chart_select_end(start.max(position) as f32);
            }
        }
    });

    app.on_chart_drag_end({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move |position| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let end_position = clamp_fraction(position);
            let Some(start_position) = state.drag_start_fraction.take() else {
                return;
            };
            clear_chart_selection(&app);
            if db
                .get_setting("chart_range_index", "0")
                .parse::<i32>()
                .unwrap_or(0)
                > 0
            {
                app.set_status_text(
                    "Drag zoom applies to the live chart; switch the range back to Live to use it"
                        .into(),
                );
                render(&app, &mut state, &db, &tray, &panel);
                return;
            }
            let start_fraction = start_position.min(end_position);
            let end_fraction = start_position.max(end_position);
            if end_fraction - start_fraction < 0.015 {
                render(&app, &mut state, &db, &tray, &panel);
                return;
            }
            if let Some((domain_start, domain_end)) = chart_time_domain(&state) {
                let span = domain_end.saturating_duration_since(domain_start);
                let start = domain_start + span.mul_f64(start_fraction);
                let end = domain_start + span.mul_f64(end_fraction);
                if end > start {
                    state.zoom_range =
                        Some(clamp_zoom_resolution(domain_start, domain_end, start, end));
                }
            }
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    app.on_chart_hover({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        move |position| {
            let Some(app) = weak.upgrade() else { return };
            let state = state.borrow();
            let Some((start, end)) = chart_time_domain(&state) else {
                return;
            };
            let span = end.saturating_duration_since(start);
            let target = start + span.mul_f64(clamp_fraction(position));
            let Some(sample) = state.history.iter().min_by_key(|sample| {
                if sample.at > target {
                    sample.at.duration_since(target)
                } else {
                    target.duration_since(sample.at)
                }
            }) else {
                return;
            };
            let ago = format_duration(target.elapsed());
            app.set_chart_hover_text(
                format!(
                    "{} ago  ▼ {}  ▲ {}",
                    ago,
                    fmt_rate(sample.rx),
                    fmt_rate(sample.tx)
                )
                .into(),
            );
        }
    });

    app.on_chart_reset_zoom({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            state.zoom_range = None;
            state.drag_start_fraction = None;
            clear_chart_selection(&app);
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    app.on_conn_clicked({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            if let Some(row) = state.visible_conns.get(index as usize).cloned() {
                if row.is_group {
                    state.selected_app = Some(row.app.clone());
                    if state.collapsed_apps.contains(&row.key) {
                        state.collapsed_apps.remove(&row.key);
                    } else {
                        state.collapsed_apps.insert(row.key.clone());
                    }
                } else if let Some(conn) = row.conn {
                    state.selected_conn_key = Some(conn.key.clone());
                    state.selected_app = Some(conn.app.clone());
                    let icon =
                        icon_for_process_cataloged(&mut state, &conn.app, &conn.exe, conn.pid);
                    let geo = state.geo_lookup_profiled(&conn.remote_ip);
                    let capture_bytes = lookup_connection_capture_bytes(&state, &conn.key);
                    let capture_metadata = lookup_connection_capture_metadata(&state, &conn.key);
                    show_connection_details(
                        &app,
                        &conn,
                        icon,
                        geo,
                        capture_bytes,
                        capture_metadata,
                        connection_observation(&state, &conn),
                        catalog_detail_rows(
                            &state,
                            &conn.app,
                            &conn.exe,
                            conn.pid,
                            &conn.remote_host,
                            &observed_hosts_for_conn(&state, &conn),
                            conn.remote_port,
                            &conn.proto,
                        ),
                        state.blacklist_matcher.match_entry(&conn),
                        score_details_for_conn(
                            &mut state,
                            &conn,
                            app.get_current_tab(),
                            app.window().is_visible(),
                        ),
                    );
                }
                render(&app, &mut state, &db, &tray, &panel);
            }
        }
    });

    app.on_conn_action({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        let firewall_tx = firewall_tx.clone();
        move |index, action| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let Some(row) = state.visible_conns.get(index as usize).cloned() else {
                return;
            };
            let mut copied = false;
            match action.as_str() {
                "details" => {
                    if row.is_group {
                        state.selected_app = Some(row.app.clone());
                        let icon = icon_for_named_app(&mut state, &row.app);
                        if row.group_kind == 0 {
                            show_app_details(&app, &mut state, &row.app, icon);
                        } else {
                            show_group_details(
                                &app,
                                &state,
                                &row.key,
                                &row.app,
                                row.group_kind,
                                icon,
                            );
                        }
                    } else if let Some(conn) = row.conn {
                        state.selected_conn_key = Some(conn.key.clone());
                        state.selected_app = Some(conn.app.clone());
                        let icon =
                            icon_for_process_cataloged(&mut state, &conn.app, &conn.exe, conn.pid);
                        let geo = state.geo_lookup_profiled(&conn.remote_ip);
                        let capture_bytes = lookup_connection_capture_bytes(&state, &conn.key);
                        let capture_metadata =
                            lookup_connection_capture_metadata(&state, &conn.key);
                        show_connection_details(
                            &app,
                            &conn,
                            icon,
                            geo,
                            capture_bytes,
                            capture_metadata,
                            connection_observation(&state, &conn),
                            catalog_detail_rows(
                                &state,
                                &conn.app,
                                &conn.exe,
                                conn.pid,
                                &conn.remote_host,
                                &observed_hosts_for_conn(&state, &conn),
                                conn.remote_port,
                                &conn.proto,
                            ),
                            state.blacklist_matcher.match_entry(&conn),
                            score_details_for_conn(
                                &mut state,
                                &conn,
                                app.get_current_tab(),
                                app.window().is_visible(),
                            ),
                        );
                    }
                }
                "fav-app" => {
                    if let Some(conn) = row.conn.as_ref() {
                        db.add_favorite("app", &conn.app, "");
                    } else if row.group_kind == 0 {
                        db.add_favorite("app", &row.app, "");
                    }
                }
                "fav-host" => {
                    if let Some(conn) = row.conn {
                        let host = if conn.remote_host != "-" && conn.remote_host != conn.remote_ip
                        {
                            conn.remote_host
                        } else {
                            conn.remote_ip
                        };
                        db.add_favorite("host", &host, "");
                    }
                }
                "fw-why" => {
                    if let Some(conn) = row.conn.as_ref() {
                        explain_connection_firewall_decision(conn, firewall_tx.clone());
                        app.set_status_text("Explaining firewall decision…".into());
                    }
                }
                "fw-allow" | "fw-block" => {
                    if let Some(conn) = row.conn.as_ref() {
                        create_firewall_rule_from_connection(
                            conn,
                            action.as_str() == "fw-allow",
                            firewall_tx.clone(),
                        );
                        app.set_status_text("Creating firewall rule…".into());
                    }
                }
                "copy-remote" | "copy-address" | "copy-path" => {
                    if let Some(conn) = row.conn.as_ref() {
                        let text = match action.as_str() {
                            "copy-remote" => format!("{}:{}", conn.remote_ip, conn.remote_port),
                            "copy-address" => {
                                if conn.remote_host != "-" && !conn.remote_host.is_empty() {
                                    conn.remote_host.clone()
                                } else {
                                    conn.remote_ip.clone()
                                }
                            }
                            _ => conn.exe.clone(),
                        };
                        copied = copy_text_to_clipboard(&text);
                    }
                }
                _ => {}
            }
            render(&app, &mut state, &db, &tray, &panel);
            if copied {
                app.set_status_text("Copied to clipboard".into());
            }
        }
    });

    app.on_security_match_clicked({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let Some(key) = state.security_match_keys.get(index as usize).cloned() else {
                return;
            };
            let Some(conn) = state.rows.get(&key).cloned() else {
                return;
            };
            state.selected_conn_key = Some(conn.key.clone());
            state.selected_app = Some(conn.app.clone());
            let icon = icon_for_process_cataloged(&mut state, &conn.app, &conn.exe, conn.pid);
            let geo = state.geo_lookup_profiled(&conn.remote_ip);
            let capture_bytes = lookup_connection_capture_bytes(&state, &conn.key);
            let capture_metadata = lookup_connection_capture_metadata(&state, &conn.key);
            show_connection_details(
                &app,
                &conn,
                icon,
                geo,
                capture_bytes,
                capture_metadata,
                connection_observation(&state, &conn),
                catalog_detail_rows(
                    &state,
                    &conn.app,
                    &conn.exe,
                    conn.pid,
                    &conn.remote_host,
                    &observed_hosts_for_conn(&state, &conn),
                    conn.remote_port,
                    &conn.proto,
                ),
                state.blacklist_matcher.match_entry(&conn),
                score_details_for_conn(
                    &mut state,
                    &conn,
                    app.get_current_tab(),
                    app.window().is_visible(),
                ),
            );
        }
    });

    app.on_app_clicked({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            if let Some(entry) = state.visible_apps.get(index as usize).cloned() {
                if entry == APP_MODEL_OVERFLOW_ENTRY {
                    return;
                }
                if let Some(conn_key) = entry.strip_prefix("child::").map(|v| v.to_string()) {
                    if let Some(conn) = state
                        .rows
                        .values()
                        .find(|conn| conn.key == conn_key)
                        .cloned()
                    {
                        state.selected_conn_key = Some(conn.key.clone());
                        state.selected_app = Some(conn.app.clone());
                        let icon =
                            icon_for_process_cataloged(&mut state, &conn.app, &conn.exe, conn.pid);
                        let geo = state.geo_lookup_profiled(&conn.remote_ip);
                        let capture_bytes = lookup_connection_capture_bytes(&state, &conn.key);
                        let capture_metadata =
                            lookup_connection_capture_metadata(&state, &conn.key);
                        show_connection_details(
                            &app,
                            &conn,
                            icon,
                            geo,
                            capture_bytes,
                            capture_metadata,
                            connection_observation(&state, &conn),
                            catalog_detail_rows(
                                &state,
                                &conn.app,
                                &conn.exe,
                                conn.pid,
                                &conn.remote_host,
                                &observed_hosts_for_conn(&state, &conn),
                                conn.remote_port,
                                &conn.proto,
                            ),
                            state.blacklist_matcher.match_entry(&conn),
                            score_details_for_conn(
                                &mut state,
                                &conn,
                                app.get_current_tab(),
                                app.window().is_visible(),
                            ),
                        );
                    }
                } else {
                    state.selected_app = Some(entry.clone());
                    if state.expanded_apps.contains(&entry) {
                        state.expanded_apps.remove(&entry);
                    } else {
                        state.expanded_apps.insert(entry.clone());
                    }
                    let icon = icon_for_named_app(&mut state, &entry);
                    show_app_details(&app, &mut state, &entry, icon);
                }
                render(&app, &mut state, &db, &tray, &panel);
            }
        }
    });

    app.on_app_action({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move |index, action| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let Some(app_name) = state.visible_apps.get(index as usize).cloned() else {
                return;
            };
            if app_name == APP_MODEL_OVERFLOW_ENTRY {
                return;
            }
            let mut copied = false;
            state.selected_app = Some(app_name.clone());
            match action.as_str() {
                "details" => {
                    let icon = icon_for_named_app(&mut state, &app_name);
                    show_app_details(&app, &mut state, &app_name, icon);
                }
                "connections" => {
                    queue_jump(&app, &mut state, &db, "app", &app_name, "connections");
                }
                "fav-app" => db.add_favorite("app", &app_name, ""),
                "copy-app" => copied = copy_text_to_clipboard(&app_name),
                "copy-path" => {
                    let exe = state
                        .rows
                        .values()
                        .find(|conn| conn.app == app_name && !conn.exe.is_empty())
                        .map(|conn| conn.exe.clone())
                        .unwrap_or_default();
                    copied = copy_text_to_clipboard(&exe);
                }
                _ => {}
            }
            render(&app, &mut state, &db, &tray, &panel);
            if copied {
                app.set_status_text("Copied to clipboard".into());
            }
        }
    });

    app.on_overview_clicked({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move |index, kind| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            if let Some(key) = overview_key(&state, &kind, index) {
                state.selected_overview = Some((kind.to_string(), key.clone()));
                // A single click opens the inspector immediately; waiting for a
                // jump through another tab made details effectively unreachable
                // on a refreshing list.
                if kind == "app" {
                    let icon = icon_for_named_app(&mut state, &key);
                    state.selected_app = Some(key.clone());
                    show_app_details(&app, &mut state, &key, icon);
                } else if let Some(conn) = state
                    .rows
                    .values()
                    .find(|conn| selection_matches(conn, &kind, &key))
                    .cloned()
                {
                    state.selected_conn_key = Some(conn.key.clone());
                    state.selected_app = Some(conn.app.clone());
                    let icon =
                        icon_for_process_cataloged(&mut state, &conn.app, &conn.exe, conn.pid);
                    let geo = state.geo_lookup_profiled(&conn.remote_ip);
                    let capture_bytes = lookup_connection_capture_bytes(&state, &conn.key);
                    let capture_metadata = lookup_connection_capture_metadata(&state, &conn.key);
                    show_connection_details(
                        &app,
                        &conn,
                        icon,
                        geo,
                        capture_bytes,
                        capture_metadata,
                        connection_observation(&state, &conn),
                        catalog_detail_rows(
                            &state,
                            &conn.app,
                            &conn.exe,
                            conn.pid,
                            &conn.remote_host,
                            &observed_hosts_for_conn(&state, &conn),
                            conn.remote_port,
                            &conn.proto,
                        ),
                        state.blacklist_matcher.match_entry(&conn),
                        score_details_for_conn(
                            &mut state,
                            &conn,
                            app.get_current_tab(),
                            app.window().is_visible(),
                        ),
                    );
                }
                render(&app, &mut state, &db, &tray, &panel);
            }
        }
    });

    app.on_overview_action({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move |index, kind, action| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            if let Some(key) = overview_key(&state, &kind, index) {
                if action == "copy" {
                    let copied = copy_text_to_clipboard(&key);
                    render(&app, &mut state, &db, &tray, &panel);
                    if copied {
                        app.set_status_text("Copied to clipboard".into());
                    }
                } else {
                    queue_jump(&app, &mut state, &db, &kind, &key, &action);
                    render(&app, &mut state, &db, &tray, &panel);
                }
            }
        }
    });

    app.on_favorite_clicked({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let rows = app.get_favorite_rows();
            if let Some(row) = rows.row_data(index as usize) {
                state.selected_favorite_id = Some(row.id as i64);
                render(&app, &mut state, &db, &tray, &panel);
            }
        }
    });

    app.on_favorite_delete({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move |id| {
            let Some(app) = weak.upgrade() else { return };
            db.delete_favorite(id as i64);
            let mut state = state.borrow_mut();
            if state.selected_favorite_id == Some(id as i64) {
                state.selected_favorite_id = None;
            }
            render(&app, &mut state, &db, &tray, &panel);
        }
    });
    app.on_download_geoip({
        let weak = app.as_weak();
        let geo_tx = geo_tx.clone();
        move || {
            let Some(app) = weak.upgrade() else { return };
            app.set_status_text("Downloading DB-IP Lite GeoIP databases…".into());
            let tx = geo_tx.clone();
            std::thread::spawn(move || {
                let result = if cov05_offline_fixtures_enabled() {
                    Err("GeoIP download disabled in the headless offline fixture".to_string())
                } else {
                    crate::geo::download_dbip_databases()
                };
                let _ = tx.send(result);
            });
        }
    });

    app.on_import_geoip_file({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(path) = app_file_dialog()
                .add_filter("MaxMind database", &["mmdb"])
                .add_filter("All files", &["*"])
                .pick_file()
            else {
                return;
            };
            let message = crate::geo::import_mmdb(&path).unwrap_or_else(|err| err);
            db.log_event("intelligence", &message);
            let mut state = state.borrow_mut();
            state.geo = Arc::new(GeoResolver::load_default());
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    app.on_import_blacklist_file({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(path) = app_file_dialog()
                .add_filter("Blocklists", &["txt", "list", "hosts", "csv"])
                .add_filter("All files", &["*"])
                .pick_file()
            else {
                return;
            };
            let source = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("imported file")
                .to_string();
            let message = match std::fs::read_to_string(&path) {
                Ok(text) => import_blacklist_text(&db, &text, &source),
                Err(err) => format!("Could not read {source}: {err}"),
            };
            db.log_event("security", &message);
            let mut state = state.borrow_mut();
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    app.on_import_blacklist_url({
        let weak = app.as_weak();
        let db = Arc::clone(&db);
        let security_tx = security_tx.clone();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let url = app.get_blacklist_url_text().trim().to_string();
            if url.is_empty() {
                return;
            }
            if let Some(marker) = restricted_feed_marker(&url) {
                db.log_event(
                    "security",
                    &format!(
                        "Adding indicator feed {url} ({marker}); its terms are not covered by the permissive default-feed policy — review the source license before use"
                    ),
                );
                app.set_status_text(format!(
                    "Downloading indicators from {url}… review the source's terms; it is not covered by the permissive default-feed policy"
                )
                .into());
            } else {
                app.set_status_text(format!("Downloading indicators from {url}…").into());
            }
            let tx = security_tx.clone();
            std::thread::spawn(move || {
                let result = snm_app::http::agent(std::time::Duration::from_secs(15))
                    .get(&url)
                    .call()
                    .map_err(|err| err.to_string())
                    .and_then(|response| snm_app::http::read_body_to_string(response).map_err(|err| err.to_string()));
                let _ = tx.send((url, result));
            });
        }
    });

    app.on_blacklist_delete({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move |id| {
            let Some(app) = weak.upgrade() else { return };
            db.delete_blacklist(id as i64);
            db.log_event("security", &format!("Removed blacklist indicator #{id}"));
            let mut state = state.borrow_mut();
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    app.on_blacklist_toggle({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move |id| {
            let Some(app) = weak.upgrade() else { return };
            if let Some(entry) = db
                .blacklists()
                .into_iter()
                .find(|entry| entry.id == id as i64)
            {
                db.set_blacklist_enabled(id as i64, !entry.enabled);
                db.log_event(
                    "security",
                    &format!(
                        "{} indicator {} {}",
                        if entry.enabled { "Disabled" } else { "Enabled" },
                        entry.kind,
                        entry.value
                    ),
                );
            }
            let mut state = state.borrow_mut();
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    app.on_load_recommended_security({
        let weak = app.as_weak();
        let security_tx = security_tx.clone();
        move || {
            let Some(app) = weak.upgrade() else { return };
            app.set_status_text("Downloading recommended threat-intelligence feeds…".into());
            let tx = security_tx.clone();
            std::thread::spawn(move || {
                for feed in RECOMMENDED_BLOCKLISTS
                    .iter()
                    .filter(|feed| PERMISSIVE_FEED_LICENSES.contains(&feed.license))
                {
                    let result =
                        download_security_feed_text(feed.url, std::time::Duration::from_secs(25));
                    let _ = tx.send((feed.url.to_string(), result));
                }
            });
        }
    });

    app.on_security_update_selected({
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move |index| {
            let index = index.clamp(0, 3);
            db.set_setting("security_update_index", &index.to_string());
            if let Some(app) = weak.upgrade() {
                app.set_security_update_index(index);
            }
        }
    });

    app.on_update_blacklists_now({
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let security_tx = security_tx.clone();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let sources = db.blacklist_url_sources();
            if sources.is_empty() {
                app.set_status_text("No URL-based indicator lists to update".into());
                return;
            }
            db.set_setting("last_blacklist_update", &now_unix().to_string());
            let count = start_blacklist_updates(sources, &security_tx);
            app.set_status_text(format!("Updating {count} threat-indicator URL lists…").into());
        }
    });

    app.on_map_entry_clicked({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let index = index.max(0) as usize;
            // Manual double-click detection: per-second refreshes can eat the
            // toolkit's native double-click, so detect rapid repeat clicks on
            // the same row here instead.
            let now = std::time::Instant::now();
            let is_double = state.last_country_click.map(|(i, t)| i == index && now.duration_since(t).as_millis() < 450).unwrap_or(false);
            state.last_country_click = Some((index, now));
            if is_double {
                let rows_model = app.get_country_rows();
                if let Some(row) = rows_model.row_data(index) {
                    let code = row.key.to_string();
                    state.country_filter = if state.country_filter.as_deref() == Some(code.as_str()) { None } else { Some(code.clone()) };
                    if state.country_filter.is_some() {
                        app.set_current_tab(1);
                        app.set_status_text(format!("Showing connections to {} — double-click the country row again to clear the filter.", code).into());
                    } else {
                        app.set_status_text("Country filter cleared.".into());
                    }
                    state.force_render = true;
                    render(&app, &mut state, &db, &tray, &panel);
                }
                return;
            }
            if let Some(point) = state.map_points.get(index) {
                let code = point.code.clone();
                state.selected_map_country = if state.selected_map_country.as_deref() == Some(code.as_str()) { None } else { Some(code) };
                render(&app, &mut state, &db, &tray, &panel);
            }
        }
    });

    {
        let state = state.clone();
        let weak = app.as_weak();
        app.on_country_row_activated(move |index| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let rows = app.get_country_rows();
            let Some(row) = rows.row_data(index as usize) else { return };
            let code = row.key.to_string();
            state.country_filter = if state.country_filter.as_deref() == Some(code.as_str()) { None } else { Some(code.clone()) };
            if state.country_filter.is_some() {
                app.set_current_tab(1);
                app.set_status_text(format!("Showing connections to {} — double-click the country row again or press Clear filters in the toolbar to reset.", code).into());
            } else {
                app.set_status_text("Country filter cleared.".into());
            }
            state.force_render = true;
        });
    }

    {
        let weak = app.as_weak();
        let state = state.clone();
        app.on_country_filter_cleared(move || {
            if let Some(app) = weak.upgrade() {
                state.borrow_mut().country_filter = None;
                state.borrow_mut().force_render = true;
                app.set_status_text("Country filter cleared.".into());
                app.invoke_refresh_ui();
            }
        });
    }

    {
        let weak = app.as_weak();
        app.on_threat_countries_toggled(move |value| {
            if let Some(app) = weak.upgrade() {
                app.set_threat_countries_only(value);
                app.invoke_refresh_ui();
            }
        });
    }

    app.on_chart_range_selected({
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move |index| {
            let index = index.clamp(0, 3);
            db.set_setting("chart_range_index", &index.to_string());
            if let Some(app) = weak.upgrade() {
                app.set_chart_range_index(index);
                app.invoke_refresh_ui();
            }
        }
    });

    app.on_help_requested({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let tab = if app.get_assistant_review_visible() {
                100
            } else {
                app.get_current_tab()
            };
            let icon = state.icon_cache.icon_for("help", "");
            show_help_details(&app, tab, icon);
        }
    });

    app.on_catalog_sources_requested({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let icon = state.icon_cache.icon_for("help", "");
            let mut rows = vec![
                detail_section("Catalog"),
                detail_row("Status", &state.catalog.status),
                detail_row("Lookup mode", "Offline only. Catalog lookups never make network requests."),
                detail_section("Data sources and licences"),
            ];
            for (source_id, licence, attribution, url, count) in state.catalog.sources() {
                rows.push(detail_link_row(&source_id, &format!("{licence}
{attribution}
{count} catalog rows"), &url));
            }
            rows.push(detail_section("User data"));
            rows.push(detail_row("Notes and overrides", "Stored locally in user.sqlite. They are never shipped or uploaded."));
            rows.push(detail_row("User database", &crate::userdb::user_db_path().display().to_string()));
            rows.push(detail_row("CC BY-SA catalog", "Wikipedia-derived Windows-service descriptions are actively queried from catalog-ccbysa.sqlite. The file remains separately licensed so CC BY-SA attribution and share-alike terms are not mixed into the primary catalog."));
            clear_catalog_panel_state(&app);
            app.set_details_title("Data sources and licences".into());
            app.set_details_subtitle("Offline service and application catalog".into());
            app.set_details_stat_left_label("Catalog".into());
            app.set_details_stat_left_value(state.catalog.status.clone().into());
            app.set_details_stat_right_label("Network".into());
            app.set_details_stat_right_value("No lookups".into());
            set_model(&app, "detail_rows", rows, AppWindow::set_detail_rows);
            app.set_details_icon(icon);
            app.set_details_visible(true);
        }
    });

    app.on_history_selected({
        let db = Arc::clone(&db);
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |index| {
            let index = index.clamp(0, 3);
            db.set_setting("history_index", &index.to_string());
            db.prune_history(history_retention_secs_for_index(index));
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            state.history_index = index;
            if submit_scorecard_run_if_possible(
                &mut state,
                app.get_current_tab(),
                app.window().is_visible(),
                app.get_details_visible(),
                false,
            ) {
                app.set_scorecard_status_text("Scoring the new history window…".into());
            }
        }
    });

    app.on_prefer_builtin_icons_changed({
        let db = Arc::clone(&db);
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |enabled| {
            db.set_setting("prefer_builtin_icons", if enabled { "1" } else { "0" });
            let Some(app) = weak.upgrade() else { return };
            {
                let mut state = state.borrow_mut();
                state.icon_preferences.prefer_builtin = enabled;
                state.icon_cache.clear_for_preference_change();
                state.force_render = true;
            }
            app.set_status_text(
                if enabled {
                    "Built-in icons are preferred; icon rows refresh immediately."
                } else {
                    "Installed application icons are preferred; icon rows refresh immediately."
                }
                .into(),
            );
            app.invoke_refresh_ui();
            app.invoke_firewall_refresh();
            app.invoke_adblock_refresh();
        }
    });

    app.on_show_brand_logos_changed({
        let db = Arc::clone(&db);
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |enabled| {
            db.set_setting("show_brand_logos", if enabled { "1" } else { "0" });
            let Some(app) = weak.upgrade() else { return };
            {
                let mut state = state.borrow_mut();
                state.icon_preferences.show_brand_logos = enabled;
                state.icon_cache.clear_for_preference_change();
                state.force_render = true;
            }
            app.set_status_text(
                if enabled {
                    "Catalog brand logos enabled; icon rows refresh immediately."
                } else {
                    "Brand logos hidden; category and process glyphs refresh immediately."
                }
                .into(),
            );
            app.invoke_refresh_ui();
            app.invoke_firewall_refresh();
            app.invoke_adblock_refresh();
        }
    });

    app.on_tab_changed({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move |tab| {
            let Some(app) = weak.upgrade() else { return };
            if tab == 9 && app.get_settings_category() == 7 {
                refresh_assistant_local_data_status(&app, &db);
            }
            let mut state = state.borrow_mut();
            if tab == network::graph::NETWORK_GRAPH_TAB_ID {
                update_network_graph_model(&app, &mut state);
            } else if tab == scorecard::SCORECARD_TAB_ID
                && !state.scorecard_graph_navigation_suppress_once
                && submit_scorecard_run_if_possible(
                    &mut state,
                    app.get_current_tab(),
                    app.window().is_visible(),
                    app.get_details_visible(),
                    false,
                )
            {
                app.set_scorecard_status_text("Scoring connections on the worker thread…".into());
            }
            if tab != scorecard::SCORECARD_TAB_ID {
                state.scorecard_graph_navigation_suppress_once = false;
            }
            drop(state);
            app.invoke_refresh_ui();
        }
    });

    app.on_settings_category_changed({
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move |category| {
            let Some(app) = weak.upgrade() else { return };
            if category == 7 && app.get_current_tab() == 9 {
                refresh_assistant_local_data_status(&app, &db);
            }
        }
    });

    app.on_scorecard_refresh_requested({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            if submit_scorecard_run_if_possible(
                &mut state,
                scorecard::SCORECARD_TAB_ID,
                true,
                app.get_details_visible(),
                true,
            ) {
                app.set_scorecard_status_text("Scoring connections on the worker thread…".into());
            } else {
                app.set_scorecard_status_text("A scoring run is already queued or running…".into());
            }
        }
    });

    app.on_scorecard_export_csv({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(path) = app_file_dialog()
                .add_filter("Comma-separated values", &["csv"])
                .set_file_name("spacenetmon-scorecard.csv")
                .save_file()
            else {
                return;
            };
            let (csv, row_count) = {
                let state = state.borrow();
                let items = scorecard_export_items(&app, &state);
                let row_count = items.len();
                (
                    scorecard::to_csv_iter(items, state.scorecard_learning_enabled),
                    row_count,
                )
            };
            match scorecard::write_csv_file(Some(path.as_path()), &csv) {
                Ok(true) => {
                    let message = format!(
                        "Exported {row_count} Scorecard row{} to {}",
                        if row_count == 1 { "" } else { "s" },
                        path.display()
                    );
                    db.log_event("settings", &message);
                    app.set_status_text(message.into());
                }
                Ok(false) => {}
                Err(error) => {
                    let message = format!("Could not export Scorecard CSV: {error}");
                    db.log_event("settings", &message);
                    app.set_status_text(message.into());
                }
            }
        }
    });

    app.on_scorecard_sort_selected({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let sort = scorecard_sort_from_index(index);
            let items = std::mem::take(&mut state.scorecard_items);
            state.scorecard_items = scorecard::merge_stable_order(&[], items, true, sort);
            state.mark_scorecard_presentation_changed();
            refresh_scorecard_table(&app, &mut state);
        }
    });

    app.on_scorecard_band_selected({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |_index| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            refresh_scorecard_table(&app, &mut state);
        }
    });
    app.on_scorecard_mode_selected({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |_index| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            refresh_scorecard_table(&app, &mut state);
        }
    });
    app.on_scorecard_review_toggled({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |_enabled| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            refresh_scorecard_table(&app, &mut state);
        }
    });
    app.on_scorecard_new_this_week_toggled({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |_enabled| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            refresh_scorecard_table(&app, &mut state);
        }
    });

    app.on_scorecard_row_clicked({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let Some(item) = scorecard_item_for_index(&state, index) else {
                return;
            };
            state.scorecard_selected_key = Some(item.item_key.clone());
            refresh_scorecard_table(&app, &mut state);
            open_scorecard_item_details(&app, &mut state, &item);
        }
    });

    app.on_scorecard_row_action({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let adblock_tx = adblock_tx.clone();
        move |index, action| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let Some(item) = scorecard_item_for_index(&state, index) else {
                return;
            };
            state.scorecard_selected_key = Some(item.item_key.clone());
            match action.as_str() {
                "details" => {
                    refresh_scorecard_table(&app, &mut state);
                    open_scorecard_item_details(&app, &mut state, &item);
                }
                "connections" => {
                    state.filter = if app.get_scorecard_mode_index() == 0 {
                        format!("app:{}", item.app_key)
                    } else {
                        format!("app:{} host:{}", item.app_key, item.host_key)
                    };
                    app.set_filter_text(state.filter.clone().into());
                    db.set_setting("filter", &state.filter);
                    app.set_current_tab(1);
                }
                "fine" => {
                    refresh_scorecard_table(&app, &mut state);
                    open_scorecard_item_details(&app, &mut state, &item);
                    open_scorecard_mark_choice(&app);
                }
                "suspicious" | "undo" => {
                    if action == "undo" {
                        undo_scorecard_decision(&app, &mut state, &db, &item);
                    } else {
                        apply_scorecard_decision(&app, &mut state, &db, &item, 1);
                    }
                }
                "favorite" => {
                    if app.get_scorecard_mode_index() == 0 {
                        db.add_favorite("app", &item.app_name, "");
                        app.set_status_text("Added application to Favorites".into());
                    } else {
                        let host = if item.destination != "-" && !item.destination.is_empty() {
                            item.destination.as_str()
                        } else {
                            item.remote_ip.as_str()
                        };
                        db.add_favorite("host", host, "");
                        app.set_status_text("Added destination to Favorites".into());
                    }
                }
                "block-domain" => {
                    if add_connection_domain_to_adblock(&item.conn, adblock_tx.clone()) {
                        apply_scorecard_decision(&app, &mut state, &db, &item, 1);
                    }
                    app.set_status_text("Adding domain to personal blocklist…".into());
                }
                _ => {}
            }
            refresh_scorecard_table(&app, &mut state);
        }
    });

    app.on_scorecard_marks_toggled({
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            if app.get_scorecard_marks_open() {
                refresh_scorecard_marks(&app, &db);
            }
        }
    });

    app.on_scorecard_mark_removed({
        let db = Arc::clone(&db);
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let Some(mark) = active_scorecard_marks(&db).get(index as usize).cloned() else {
                refresh_scorecard_marks(&app, &db);
                return;
            };
            if !scorecard::remove_mark(&db, mark.scope, &mark.key) {
                app.set_status_text("Could not remove the scorecard mark".into());
                return;
            }
            refresh_scorecard_marks(&app, &db);
            app.set_status_text(
                format!(
                    "Removed the {} mark; rescore is running",
                    mark.scope.label()
                )
                .into(),
            );
            let mut state = state.borrow_mut();
            let details_connection = app.get_details_context_kind().as_str() == "connection";
            let selected_key = state.selected_conn_key.clone();
            let mut details_decision_cleared = false;
            for item in &mut state.scorecard_items {
                let applies = match mark.scope {
                    scorecard::ScorecardMarkScope::App => {
                        item.decision_source == Some(scorecard::ScorecardFeedbackSource::App)
                            && item.app_key == mark.key
                    }
                    scorecard::ScorecardMarkScope::Destination => {
                        item.decision_source
                            == Some(scorecard::ScorecardFeedbackSource::Destination)
                            && item.host_key == mark.key
                    }
                };
                if applies {
                    item.decision = -1;
                    item.decision_source = None;
                    item.mark_not_applied_text.clear();
                    details_decision_cleared |= details_connection
                        && selected_key.as_deref() == Some(item.conn.key.as_str());
                }
            }
            state.mark_scorecard_presentation_changed();
            if details_decision_cleared {
                app.set_details_score_decision(-1);
            }
            submit_scorecard_run_if_possible(
                &mut state,
                app.get_current_tab(),
                app.window().is_visible(),
                app.get_details_visible(),
                false,
            );
        }
    });

    app.on_scorecard_learn_changed({
        let db = Arc::clone(&db);
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |enabled| {
            scorecard::set_learning_enabled(&db, enabled);
            let message = if enabled {
                "Scorecard learning enabled; behavior data stays on this computer"
            } else {
                "Scorecard learning disabled; existing learned rows remain until cleared"
            };
            db.log_event("settings", message);
            if let Some(app) = weak.upgrade() {
                let mut state = state.borrow_mut();
                state.scorecard_learning_enabled = enabled;
                if !enabled {
                    state.scorecard_ingest.discard_pending();
                }
                app.set_status_text(message.into());
                if submit_scorecard_run_if_possible(
                    &mut state,
                    app.get_current_tab(),
                    app.window().is_visible(),
                    app.get_details_visible(),
                    false,
                ) {
                    app.set_scorecard_status_text(
                        "Rescoring with the updated learning setting…".into(),
                    );
                }
            }
        }
    });

    app.on_scorecard_days_selected({
        let db = Arc::clone(&db);
        move |index| {
            let days = match index {
                0 => 30,
                2 => 180,
                _ => 90,
            };
            scorecard::set_retention_days(&db, days);
        }
    });

    app.on_scorecard_clear_learned({
        let db = Arc::clone(&db);
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let now = std::time::Instant::now();
            let armed = app.get_scorecard_clear_confirm()
                && state
                    .scorecard_clear_clicked_at
                    .is_some_and(|at| now.duration_since(at) <= Duration::from_secs(6));
            if !armed {
                state.scorecard_clear_clicked_at = Some(now);
                app.set_scorecard_clear_confirm(true);
                app.set_status_text("Click Confirm clear to erase learned scorecard data".into());
                return;
            }
            scorecard::clear_learned(&db, scorecard::ClearLearnedMode::IncludeFeedback);
            state.scorecard_ingest.discard_pending();
            state.scorecard_history_writer.clear();
            for item in &mut state.scorecard_items {
                item.decision = -1;
                item.decision_source = None;
                item.mark_not_applied_text.clear();
                item.suggestion = "-".into();
                item.history.clear();
            }
            state.mark_scorecard_presentation_changed();
            app.set_details_score_decision(-1);
            refresh_scorecard_marks(&app, &db);
            state.scorecard_clear_clicked_at = None;
            app.set_scorecard_clear_confirm(false);
            db.log_event("settings", "Cleared learned scorecard behavior data");
            app.set_status_text("Cleared learned scorecard behavior data".into());
            if submit_scorecard_run_if_possible(
                &mut state,
                app.get_current_tab(),
                app.window().is_visible(),
                app.get_details_visible(),
                false,
            ) {
                app.set_scorecard_status_text("Rescoring after clearing learned data…".into());
            }
        }
    });

    app.on_scorecard_reset_suggestions({
        let db = Arc::clone(&db);
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            scorecard::reset_suggestions(&db);
            if let Some(app) = weak.upgrade() {
                let mut state = state.borrow_mut();
                state.scorecard_history_writer.clear();
                for item in &mut state.scorecard_items {
                    if matches!(
                        item.decision_source,
                        Some(scorecard::ScorecardFeedbackSource::App)
                            | Some(scorecard::ScorecardFeedbackSource::Destination)
                    ) {
                        item.decision = -1;
                        item.decision_source = None;
                    }
                    item.mark_not_applied_text.clear();
                    item.suggestion = "-".into();
                    item.history.clear();
                }
                state.mark_scorecard_presentation_changed();
                refresh_scorecard_table(&app, &mut state);
                refresh_scorecard_marks(&app, &db);
                app.set_status_text(
                    "Reset learned scorecard suggestions and score history; item decisions were kept"
                        .into(),
                );
                submit_scorecard_run_if_possible(
                    &mut state,
                    app.get_current_tab(),
                    app.window().is_visible(),
                    app.get_details_visible(),
                    false,
                );
            }
        }
    });
    app.on_scorecard_tray_changed({
        let db = Arc::clone(&db);
        let state = Rc::clone(&state);
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        let menu = Rc::clone(&tray_menu);
        move |enabled| {
            db.set_setting("scorecard_tray", if enabled { "1" } else { "0" });
            let (visible, count) = {
                let mut state = state.borrow_mut();
                state.scorecard_tray_enabled = enabled;
                (
                    enabled && state.scorecard_review_published,
                    scorecard::needs_review_count(
                        state.scorecard_counts.1,
                        state.scorecard_counts.2,
                    ),
                )
            };
            apply_scorecard_tray_review(&panel, &tray, visible, count);
            sync_tray_menu_state(&menu);
        }
    });
    app.on_scorecard_notify_changed({
        let db = Arc::clone(&db);
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |enabled| {
            db.set_setting("scorecard_notify", if enabled { "1" } else { "0" });
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            state.scorecard_notifications_enabled = enabled;
            if enabled {
                submit_scorecard_run_if_possible(
                    &mut state,
                    app.get_current_tab(),
                    app.window().is_visible(),
                    app.get_details_visible(),
                    false,
                );
            }
        }
    });

    app.on_export_user_catalog({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(path) = app_file_dialog()
                .add_filter("Space Net Monitor user catalog", &["json"])
                .set_file_name("spacenetmon-user-catalog.json")
                .save_file()
            else {
                return;
            };
            let text = state.borrow().userdb.export_json();
            let message = match std::fs::write(&path, text) {
                Ok(()) => format!(
                    "Exported notes, overrides, and custom entries to {}",
                    path.display()
                ),
                Err(err) => format!("Could not export user catalog data: {err}"),
            };
            app.set_status_text(message.into());
        }
    });

    app.on_import_user_catalog({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(path) = app_file_dialog()
                .add_filter("Space Net Monitor user catalog", &["json"])
                .pick_file()
            else {
                return;
            };
            let message = match std::fs::read_to_string(&path)
                .map_err(|err| err.to_string())
                .and_then(|text| {
                    state
                        .borrow()
                        .userdb
                        .import_json(&text)
                        .map(|count| format!("Imported {count} user catalog records"))
                }) {
                Ok(message) => message,
                Err(err) => format!("Could not import user catalog data: {err}"),
            };
            app.set_status_text(message.into());
            invalidate_catalog_coverage(&state.borrow().catalog_coverage);
            let mut state = state.borrow_mut();
            refresh_open_details(&app, &mut state);
        }
    });

    app.on_import_catalog_file({
        let state = Rc::clone(&state);
        let catalog_services = Rc::clone(&catalog_services);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(path) = app_file_dialog()
                .add_filter("Space Net Monitor offline catalog", &["sqlite", "db"])
                .add_filter("All files", &["*"])
                .pick_file()
            else {
                return;
            };
            let message = match crate::catalog::import_catalog_file(&path) {
                Ok(destination) => {
                    let mut state = state.borrow_mut();
                    state.install_catalog(crate::catalog::Catalog::load());
                    refresh_firewall_catalog_services(
                        &app,
                        &state.catalog,
                        catalog_services.as_ref(),
                    );
                    invalidate_catalog_coverage(&state.catalog_coverage);
                    format!(
                        "Imported verified offline catalog to {}",
                        destination.display()
                    )
                }
                Err(err) => format!("Catalog import refused: {err}"),
            };
            app.set_status_text(message.into());
        }
    });

    app.on_export_history({
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(path) = app_file_dialog()
                .add_filter("Space Net Monitor history", &["json"])
                .set_file_name("spacenetmon-history.json")
                .save_file()
            else {
                return;
            };
            let retention = history_retention_secs(&db);
            let text = db.export_history(retention);
            let message = match std::fs::write(&path, text) {
                Ok(()) => format!("Exported history to {}", path.display()),
                Err(err) => format!("Could not export history: {err}"),
            };
            db.log_event("settings", &message);
            app.set_status_text(message.into());
        }
    });

    app.on_import_history({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(path) = app_file_dialog()
                .add_filter("Space Net Monitor history", &["json"])
                .pick_file()
            else {
                return;
            };
            let message = match std::fs::read_to_string(&path)
                .map_err(|err| err.to_string())
                .and_then(|text| db.import_history(&text))
            {
                Ok(message) => {
                    let mut state = state.borrow_mut();
                    load_persisted_history(&mut state, &db);
                    render(&app, &mut state, &db, &tray, &panel);
                    message
                }
                Err(err) => format!("Could not import history: {err}"),
            };
            db.log_event("settings", &message);
            app.set_status_text(message.into());
        }
    });

    app.on_export_csv_report({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(directory) = app_file_dialog().pick_folder() else {
                return;
            };
            let zoom = state.borrow().zoom_range;
            let message = export_csv_report_files(&db, &directory, zoom);
            db.log_event("settings", &message);
            app.set_status_text(message.into());
        }
    });

    app.on_export_catalog_report({
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(path) = app_file_dialog()
                .add_filter("Tab-separated values", &["tsv"])
                .set_file_name("spacenetmon-catalog-coverage.tsv")
                .save_file()
            else {
                return;
            };
            if CATALOG_REPORT_EXPORT_RUNNING
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                app.set_status_text("Catalog coverage export is already running".into());
                return;
            }
            app.set_status_text("Catalog coverage export is running in the background…".into());
            let db = Arc::clone(&db);
            let weak = weak.clone();
            std::thread::spawn(move || {
                let message = (|| -> Result<String, String> {
                    let report_db = Db::open()
                        .map_err(|err| format!("could not open local database: {err}"))?;
                    let report_userdb = userdb::UserDb::open()
                        .map_err(|err| format!("could not open user catalog database: {err}"))?;
                    let report_catalog = catalog::Catalog::load();
                    let report = catalog_report::generate_catalog_report(
                        &report_db,
                        &report_catalog,
                        &report_userdb,
                    );
                    let text = catalog_report::render_catalog_report_tsv(
                        &report,
                        false,
                        dirs::home_dir().as_deref(),
                    );
                    std::fs::write(&path, text)
                        .map_err(|err| format!("could not write report: {err}"))?;
                    Ok(format!(
                        "Catalog coverage list exported to {} (paths omitted)",
                        path.display()
                    ))
                })()
                .unwrap_or_else(|err| format!("Could not export catalog coverage list: {err}"));
                db.log_event("settings", &message);
                CATALOG_REPORT_EXPORT_RUNNING.store(false, Ordering::SeqCst);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = weak.upgrade() {
                        app.set_status_text(message.into());
                    }
                });
            });
        }
    });

    app.on_clear_history({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move || {
            let Some(app) = weak.upgrade() else { return };
            db.clear_history();
            db.log_event("settings", "Cleared traffic and connection history");
            let mut state = state.borrow_mut();
            state.history = History::new();
            state.activity.clear();
            state.zoom_range = None;
            clear_chart_selection(&app);
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    app.on_home_location_changed({
        let db = Arc::clone(&db);
        move |text| {
            let trimmed = text.trim();
            if trimmed.is_empty() || parse_home_location_text(trimmed).is_some() {
                db.set_setting("home_location", trimmed);
            }
        }
    });

    app.on_notify_favorites_changed({
        let db = Arc::clone(&db);
        move |enabled| db.set_setting("notify_favorites", if enabled { "1" } else { "0" })
    });
    app.on_notify_malware_changed({
        let db = Arc::clone(&db);
        move |enabled| db.set_setting("notify_malware", if enabled { "1" } else { "0" })
    });
    app.on_notify_blacklist_changed({
        let db = Arc::clone(&db);
        move |enabled| db.set_setting("notify_blacklist", if enabled { "1" } else { "0" })
    });
    app.on_threat_firewall_toggled({
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move |enabled| {
            db.set_setting("threat_firewall_enabled", if enabled { "1" } else { "0" });
            if let Some(app) = weak.upgrade() {
                app.set_threat_firewall_status(
                    if enabled {
                        "Threat enforcement: synchronizing indicators to daemon"
                    } else {
                        "Threat enforcement: turning off in daemon"
                    }
                    .into(),
                );
            }
        }
    });
    app.on_threat_forward_exceptions_changed({
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move |text| {
            // The raw text is stored so the field is never silently lost; the
            // threat-sync worker validates entries when building the daemon
            // snapshot and surfaces parse failures in the status text.
            db.set_setting("threat_forward_exceptions", text.trim());
            if let Some(app) = weak.upgrade()
                && db.get_setting("threat_firewall_enabled", "0") == "1"
            {
                app.set_threat_firewall_status(
                    "Threat enforcement: synchronizing routed exceptions to daemon".into(),
                );
            }
        }
    });
    app.on_dns_bypass_toggled({
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move |enabled| {
            db.set_setting("dns_bypass_enabled", if enabled { "1" } else { "0" });
            if let Some(app) = weak.upgrade() {
                app.set_dns_bypass_status(
                    if enabled {
                        "DNS-bypass protection: synchronizing to daemon"
                    } else {
                        "DNS-bypass protection: turning off in daemon"
                    }
                    .into(),
                );
            }
        }
    });
    app.on_dns_bypass_block_doh_toggled({
        let db = Arc::clone(&db);
        move |enabled| {
            db.set_setting("dns_bypass_block_doh", if enabled { "1" } else { "0" });
        }
    });
    app.on_dns_bypass_exceptions_changed({
        let db = Arc::clone(&db);
        move |text| {
            // The raw text is stored so the field is never silently lost; the
            // sync worker canonicalizes entries and surfaces parse failures in
            // the status text.
            db.set_setting("dns_bypass_exceptions", text.trim());
        }
    });
    let notification_switch_weak = app.as_weak();
    for (set_callback, key) in [
        (
            Box::new(|app: &AppWindow, f: Box<dyn Fn(bool)>| app.on_notify_adblock_changed(f))
                as Box<dyn Fn(&AppWindow, Box<dyn Fn(bool)>)>,
            "notify_adblock",
        ),
        (
            Box::new(|app: &AppWindow, f: Box<dyn Fn(bool)>| app.on_notify_firewall_changed(f))
                as Box<dyn Fn(&AppWindow, Box<dyn Fn(bool)>)>,
            "notify_firewall",
        ),
        (
            Box::new(|app: &AppWindow, f: Box<dyn Fn(bool)>| app.on_notify_dns_changed(f))
                as Box<dyn Fn(&AppWindow, Box<dyn Fn(bool)>)>,
            "notify_dns",
        ),
        (
            Box::new(|app: &AppWindow, f: Box<dyn Fn(bool)>| app.on_notify_protection_changed(f))
                as Box<dyn Fn(&AppWindow, Box<dyn Fn(bool)>)>,
            "notify_protection",
        ),
        (
            Box::new(|app: &AppWindow, f: Box<dyn Fn(bool)>| app.on_notify_ads_summary_changed(f))
                as Box<dyn Fn(&AppWindow, Box<dyn Fn(bool)>)>,
            "notify_ads_summary",
        ),
        (
            Box::new(|app: &AppWindow, f: Box<dyn Fn(bool)>| {
                app.on_notify_connection_timeouts_changed(f)
            }) as Box<dyn Fn(&AppWindow, Box<dyn Fn(bool)>)>,
            "notify_connection_timeouts",
        ),
        (
            Box::new(|app: &AppWindow, f: Box<dyn Fn(bool)>| {
                app.on_notify_program_changed_changed(f)
            }) as Box<dyn Fn(&AppWindow, Box<dyn Fn(bool)>)>,
            "notify_program_changed",
        ),
        (
            Box::new(|app: &AppWindow, f: Box<dyn Fn(bool)>| {
                app.on_notify_firewall_rollback_changed(f)
            }) as Box<dyn Fn(&AppWindow, Box<dyn Fn(bool)>)>,
            "notify_firewall_rollback",
        ),
        (
            Box::new(|app: &AppWindow, f: Box<dyn Fn(bool)>| {
                app.on_notify_forwarded_device_changed(f)
            }) as Box<dyn Fn(&AppWindow, Box<dyn Fn(bool)>)>,
            "notify_forwarded_device",
        ),
        (
            Box::new(|app: &AppWindow, f: Box<dyn Fn(bool)>| {
                app.on_notify_connection_waiting_changed(f)
            }) as Box<dyn Fn(&AppWindow, Box<dyn Fn(bool)>)>,
            "notify_connection_waiting",
        ),
        (
            Box::new(|app: &AppWindow, f: Box<dyn Fn(bool)>| {
                app.on_notify_inbound_blocked_changed(f)
            }) as Box<dyn Fn(&AppWindow, Box<dyn Fn(bool)>)>,
            "notify_inbound_blocked",
        ),
        (
            Box::new(|app: &AppWindow, f: Box<dyn Fn(bool)>| {
                app.on_notify_list_update_failed_changed(f)
            }) as Box<dyn Fn(&AppWindow, Box<dyn Fn(bool)>)>,
            "notify_list_update_failed",
        ),
        (
            Box::new(|app: &AppWindow, f: Box<dyn Fn(bool)>| app.on_notify_adblock_pause_changed(f))
                as Box<dyn Fn(&AppWindow, Box<dyn Fn(bool)>)>,
            "notify_adblock_pause",
        ),
        (
            Box::new(|app: &AppWindow, f: Box<dyn Fn(bool)>| app.on_notify_hide_names_changed(f))
                as Box<dyn Fn(&AppWindow, Box<dyn Fn(bool)>)>,
            "notify_hide_names",
        ),
    ] {
        let db = Arc::clone(&db);
        let weak = notification_switch_weak.clone();
        set_callback(
            &app,
            Box::new(move |enabled| {
                if key == "notify_forwarded_device" {
                    set_network_device_notifications_enabled(&db, enabled);
                    if let Some(app) = weak.upgrade() {
                        app.set_network_graph_notify(enabled);
                    }
                } else {
                    db.set_setting(key, if enabled { "1" } else { "0" });
                }
            }),
        );
    }

    app.on_sound_alerts_changed({
        let db = Arc::clone(&db);
        move |enabled| db.set_setting("sound_alerts", if enabled { "1" } else { "0" })
    });
    app.on_capture_enabled_changed({
        let db = Arc::clone(&db);
        let control = Arc::clone(&control);
        move |enabled| {
            control.capture_enabled.store(enabled, Ordering::Relaxed);
            control.notify_capture_changed();
            db.set_setting("capture_enabled", if enabled { "1" } else { "0" });
            db.log_event(
                "settings",
                &format!(
                    "packet capture {}",
                    if enabled { "enabled" } else { "disabled" }
                ),
            );
        }
    });

    app.on_test_alert_sound(play_alert_sound);

    app.on_tray_backend_selected({
        let db = Arc::clone(&db);
        move |index| {
            let value = match index {
                1 => "modern",
                2 => "legacy",
                _ => "auto",
            };
            db.set_setting("tray_backend", value);
            db.log_event(
                "settings",
                &format!("Tray backend set to {value}; restart required"),
            );
        }
    });

    app.on_process_aliases_changed({
        let db = Arc::clone(&db);
        move |text| db.set_setting("process_alias_rules", &text)
    });
    app.on_runtime_processes_changed({
        let db = Arc::clone(&db);
        move |text| db.set_setting("runtime_processes", &text)
    });
    app.on_helper_processes_changed({
        let db = Arc::clone(&db);
        move |text| db.set_setting("helper_processes", &text)
    });
    app.on_flow_collector_toggled({
        let db = Arc::clone(&db);
        let flow_control = Arc::clone(&flow_control);
        move |enabled| {
            db.set_setting("flow_collector_enabled", if enabled { "1" } else { "0" });
            flow_control.notify();
        }
    });
    app.on_flow_collector_port_changed({
        let db = Arc::clone(&db);
        let flow_control = Arc::clone(&flow_control);
        move |text| {
            db.set_setting("flow_collector_port", &text);
            flow_control.notify();
        }
    });

    app.on_lan_discovery_toggled({
        let db = Arc::clone(&db);
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |enabled| {
            let Some(app) = weak.upgrade() else { return };
            if enabled && db.get_setting("lan_discovery_consent", "0") != "1" {
                app.set_lan_discovery_active(false);
                app.set_lan_discovery_consent_visible(true);
                return;
            }
            db.set_setting("lan_discovery_enabled", if enabled { "1" } else { "0" });
            app.set_lan_discovery_active(enabled);
            if enabled {
                state.borrow().lan_discovery.request_scan();
            } else {
                state.borrow().lan_discovery.stop_scan();
            }
            db.log_event(
                "settings",
                &format!(
                    "active LAN discovery {}",
                    if enabled { "enabled" } else { "disabled" }
                ),
            );
        }
    });
    app.on_lan_discovery_consent_accepted({
        let db = Arc::clone(&db);
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            db.set_setting("lan_discovery_consent", "1");
            db.set_setting("lan_discovery_enabled", "1");
            app.set_lan_discovery_consent_visible(false);
            app.set_lan_discovery_active(true);
            state.borrow().lan_discovery.request_scan();
            db.log_event(
                "settings",
                "active LAN discovery consent accepted; scan limited to directly attached private ranges",
            );
        }
    });
    app.on_lan_discovery_consent_cancelled({
        let db = Arc::clone(&db);
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            db.set_setting("lan_discovery_enabled", "0");
            state.borrow().lan_discovery.notify_settings_changed();
            if let Some(app) = weak.upgrade() {
                app.set_lan_discovery_consent_visible(false);
                app.set_lan_discovery_active(false);
            }
        }
    });
    app.on_lan_discovery_interface_toggled({
        let db = Arc::clone(&db);
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move |index, enabled| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let all_names = state
                .interfaces
                .iter()
                .map(|interface| interface.name.clone())
                .collect::<Vec<_>>();
            let Some(name) = all_names.get(index as usize).cloned() else {
                return;
            };
            let raw = db.get_setting("lan_discovery_interfaces", "");
            let mut selected = if raw.trim().is_empty() || raw.trim() == "*" {
                all_names.iter().cloned().collect::<BTreeSet<_>>()
            } else if raw.trim() == "<none>" {
                BTreeSet::new()
            } else {
                raw.lines()
                    .filter(|line| !line.trim().is_empty())
                    .map(str::to_string)
                    .collect::<BTreeSet<_>>()
            };
            if enabled {
                selected.insert(name);
            } else {
                selected.remove(&name);
            }
            let encoded =
                network::discovery::encode_scan_interface_selection(&selected, all_names.len());
            db.set_setting("lan_discovery_interfaces", &encoded);
            state.lan_discovery.notify_settings_changed();
            db.log_event(
                "settings",
                &format!(
                    "active LAN discovery interfaces: {}",
                    encoded.replace('\n', ", ")
                ),
            );
            render(&app, &mut state, &db, &tray, &panel);
        }
    });
    app.on_lan_discovery_scan_now({
        let db = Arc::clone(&db);
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            if db.get_setting("lan_discovery_consent", "0") != "1" {
                app.set_lan_discovery_consent_visible(true);
                return;
            }
            if db.get_setting("lan_discovery_enabled", "0") != "1" {
                app.set_status_text("Enable active LAN discovery before scanning".into());
                return;
            }
            state.borrow().lan_discovery.request_scan();
            app.set_status_text("Active LAN scan requested".into());
        }
    });
    app.on_lan_discovery_stop_scan({
        let db = Arc::clone(&db);
        let state = Rc::clone(&state);
        move || {
            state.borrow().lan_discovery.stop_scan();
            db.log_event("settings", "active LAN scan stop requested");
        }
    });
    app.on_lan_discovery_interval_selected({
        let db = Arc::clone(&db);
        let state = Rc::clone(&state);
        move |index| {
            let minutes = match index {
                1 => "5",
                2 => "15",
                3 => "30",
                4 => "60",
                _ => "0",
            };
            db.set_setting("lan_discovery_interval_minutes", minutes);
            state.borrow().lan_discovery.notify_settings_changed();
        }
    });
    app.on_lan_discovery_retention_selected({
        let db = Arc::clone(&db);
        let state = Rc::clone(&state);
        move |index| {
            let days = match index {
                0 => "7",
                2 => "90",
                3 => "0",
                _ => "30",
            };
            db.set_setting("lan_device_retention_days", days);
            state.borrow().lan_discovery.notify_settings_changed();
        }
    });
    app.on_lan_discovery_export_devices({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(path) = app_file_dialog()
                .add_filter("Space Net Monitor LAN devices", &["json"])
                .set_file_name("spacenetmon-lan-devices.json")
                .save_file()
            else {
                return;
            };
            let text = state.borrow().userdb.export_network_devices_json();
            let message = match std::fs::write(&path, text) {
                Ok(()) => format!("Exported local LAN device inventory to {}", path.display()),
                Err(err) => format!("Could not export LAN device inventory: {err}"),
            };
            app.set_status_text(message.into());
        }
    });
    app.on_lan_discovery_clear_devices({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let removed = state.userdb.clear_network_devices();
            state.lan_discovery.clear_evidence();
            state.network_devices.clear();
            state.network_inventory_signature.clear();
            state.network_graph_manual_positions.clear();
            persist_network_graph_positions(&db, &state);
            state.network_graph_layout = None;
            state.network_graph_layout_applied_signature = 0;
            state.network_graph_selected_id = None;
            state.network_graph_assistant_highlights.clear();
            state.network_device_detail_expanded.clear();
            db.log_event(
                "settings",
                &format!("cleared {removed} local LAN device records"),
            );
            app.set_status_text(format!("Cleared {removed} local LAN device records").into());
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    app.on_network_graph_node_clicked({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |key| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let key = key.to_string();
            match network::graph_expand::expansion_click(&state.network_graph_expansion, &key) {
                network::graph_expand::InternetExpansionClick::Application { node_id } => {
                    state.network_graph_internet_expanded = true;
                    state.expanded_app = if state.expanded_app.as_deref() == Some(node_id.as_str())
                    {
                        None
                    } else {
                        Some(node_id)
                    };
                    update_network_graph_model(&app, &mut state);
                }
                network::graph_expand::InternetExpansionClick::Destination {
                    item_key,
                    score_result_exists,
                } => {
                    open_scorecard_item_from_graph(
                        &app,
                        &mut state,
                        &item_key,
                        score_result_exists,
                    );
                }
                network::graph_expand::InternetExpansionClick::More => {
                    show_internet_node_details(&app, &state);
                }
                network::graph_expand::InternetExpansionClick::NotVirtual => {
                    select_network_graph_device(&app, &mut state, key);
                }
            }
        }
    });

    app.on_network_graph_node_hover_changed({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |key, hovered| {
            let Some(app) = weak.upgrade() else { return };
            let key = key.to_string();
            let mut state = state.borrow_mut();
            if !hovered {
                if state.network_graph_hovered_id.as_deref() == Some(key.as_str()) {
                    state.network_graph_hovered_id = None;
                    app.set_network_graph_hover_card_text("".into());
                }
                return;
            }
            state.network_graph_hovered_id = Some(key.clone());
            if let Some(application) = state.network_graph_expansion.applications.get(&key) {
                let bytes = assistant::settings::format_bytes(application.bytes);
                app.set_network_graph_hover_card_text(
                    format!(
                        "{}\n{} live connection(s) · {}\nScorecard: {}\nClick to show or hide destination groups.",
                        application.app_name,
                        application.connections,
                        bytes,
                        expansion_band_label(application.band_index)
                    )
                    .into(),
                );
                return;
            }
            if let Some(destination) = state.network_graph_expansion.destinations.get(&key) {
                let bytes = assistant::settings::format_bytes(destination.bytes);
                app.set_network_graph_hover_card_text(
                    format!(
                        "{}\n{} · {} live connection(s) · {}\nClick to open the best matching existing Scorecard item; no scoring run is started.",
                        destination.network_owner,
                        destination.country,
                        destination.connections,
                        bytes
                    )
                    .into(),
                );
                return;
            }
            if key == network::graph::GRAPH_MORE_NODE_ID
                && state.network_graph_expansion.more_count > 0
            {
                app.set_network_graph_hover_card_text(
                    format!(
                        "+{} more live expansion entries are hidden by the application/destination caps.",
                        state.network_graph_expansion.more_count
                    )
                    .into(),
                );
                return;
            }
            let Some(device) = state.network_devices.iter().find(|device| device.id == key) else {
                app.set_network_graph_hover_card_text("".into());
                return;
            };
            let graph_info = network_graph_info_context(&state, &state.network_devices, true);
            app.set_network_graph_hover_card_text(
                network::graph_info::hover_text(device, &graph_info).into(),
            );
        }
    });

    app.on_network_graph_node_dragged({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |key, dx, dy| {
            if key.as_str() == network::graph::INTERNET_NODE_ID
                || network::graph::is_virtual_graph_node_id(key.as_str())
            {
                return;
            }
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let key = key.to_string();
            let mut changed = false;
            let mut dragged_position = None;
            if let Some(layout) = state.network_graph_layout.as_mut()
                && let Some(node) = layout.nodes.iter_mut().find(|node| node.id == key)
            {
                node.x = (node.x + dx).clamp(
                    -network::graph::GRAPH_WORLD_LIMIT,
                    network::graph::GRAPH_WORLD_LIMIT,
                );
                node.y = (node.y + dy).clamp(
                    -network::graph::GRAPH_WORLD_LIMIT,
                    network::graph::GRAPH_WORLD_LIMIT,
                );
                dragged_position = Some(network::graph::GraphPosition {
                    x: node.x,
                    y: node.y,
                });
            }
            if let Some(position) = dragged_position {
                state
                    .network_graph_manual_positions
                    .insert(key.clone(), position);
                changed = true;
            }
            if changed {
                let inventory_signature = network::graph::layout_device_signature(
                    &state.network_devices,
                    app.get_network_graph_overlay_enabled(),
                );
                state.network_graph_layout_applied_signature =
                    network::graph::graph_input_signature(
                        &inventory_signature,
                        &state.network_graph_manual_positions,
                        app.get_network_graph_overlay_enabled(),
                        &state.network_graph_expansion.virtual_nodes,
                    );
            }
        }
    });

    app.on_network_graph_node_drag_finished({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move |key| {
            if key.as_str() == network::graph::INTERNET_NODE_ID
                || network::graph::is_virtual_graph_node_id(key.as_str())
            {
                return;
            }
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            persist_network_graph_positions(&db, &state);
            update_network_graph_model(&app, &mut state);
        }
    });

    app.on_network_graph_auto_layout({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            state.network_graph_manual_positions.clear();
            persist_network_graph_positions(&db, &state);
            state.network_graph_layout_applied_signature = 0;
            db.log_event(
                "settings",
                "Network graph automatic layout requested; manual node pins cleared",
            );
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    app.on_network_graph_fit({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |width, height| {
            let Some(app) = weak.upgrade() else { return };
            let state = state.borrow();
            let Some(layout) = state.network_graph_layout.as_ref() else {
                return;
            };
            let (zoom, pan_x, pan_y) = network::graph::fit_view(&layout.nodes, width, height);
            app.set_network_graph_zoom(zoom);
            app.set_network_graph_pan_x(pan_x);
            app.set_network_graph_pan_y(pan_y);
        }
    });

    app.on_network_graph_overlay_toggled({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move |enabled| {
            let Some(app) = weak.upgrade() else { return };
            app.set_network_graph_overlay_enabled(enabled);
            db.set_setting(
                network::graph::GRAPH_OVERLAY_SETTING,
                if enabled { "1" } else { "0" },
            );
            let mut state = state.borrow_mut();
            state.network_graph_layout_applied_signature = 0;
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    app.on_network_graph_internet_expansion_toggled({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            state.network_graph_internet_expanded = !state.network_graph_internet_expanded;
            if !state.network_graph_internet_expanded {
                state.expanded_app = None;
            }
            app.set_network_graph_internet_expanded(state.network_graph_internet_expanded);
            update_network_graph_model(&app, &mut state);
            show_internet_node_details(&app, &state);
        }
    });

    app.on_network_graph_view_changed({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            state.network_graph_view_index = if index == 1 { 1 } else { 0 };
            update_network_graph_model(&app, &mut state);
        }
    });

    app.on_network_graph_search_edited({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |text| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            state.network_graph_filter.query = text.to_string();
            update_network_graph_model(&app, &mut state);
        }
    });

    app.on_network_graph_type_filter_selected({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            state.network_graph_filter.kinds.clear();
            if let Some(kind) = network_graph_kind_for_index(index) {
                state.network_graph_filter.kinds.insert(kind);
            }
            update_network_graph_model(&app, &mut state);
        }
    });

    app.on_network_graph_online_only_toggled({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |enabled| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            state.network_graph_filter.online_only = enabled;
            update_network_graph_model(&app, &mut state);
        }
    });

    app.on_network_graph_findings_only_toggled({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |enabled| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            state.network_graph_filter.has_findings = enabled;
            update_network_graph_model(&app, &mut state);
        }
    });

    app.on_network_graph_new_only_toggled({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |enabled| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            state.network_graph_filter.new_only = enabled;
            update_network_graph_model(&app, &mut state);
        }
    });

    app.on_network_graph_cluster_filter_selected({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            state.network_graph_filter.cluster = if index <= 0 {
                String::new()
            } else {
                network_graph_cluster_values(&state.network_devices)
                    .get(index as usize - 1)
                    .cloned()
                    .unwrap_or_default()
            };
            update_network_graph_model(&app, &mut state);
        }
    });

    app.on_network_graph_clear_filters({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            state.network_graph_filter = network::graph_filter::GraphFilter::default();
            update_network_graph_model(&app, &mut state);
        }
    });

    app.on_network_graph_list_sort_clicked({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |column| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let column = if (0..=8).contains(&column) { column } else { 0 };
            if state.network_graph_list_sort_column == column {
                state.network_graph_list_sort_ascending = !state.network_graph_list_sort_ascending;
            } else {
                state.network_graph_list_sort_column = column;
                state.network_graph_list_sort_ascending = true;
            }
            update_network_graph_model(&app, &mut state);
        }
    });

    app.on_network_graph_list_row_clicked({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |key| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            select_network_graph_device(&app, &mut state, key.to_string());
        }
    });

    app.on_network_graph_notify_changed({
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move |enabled| {
            set_network_device_notifications_enabled(&db, enabled);
            if let Some(app) = weak.upgrade() {
                app.set_notify_forwarded_device(enabled);
            }
        }
    });

    app.on_network_device_save({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let Some(device) = detail_network_device(&app, &state) else {
                return;
            };
            let id = device.id.clone();
            let name = app
                .get_network_device_edit_name()
                .trim()
                .chars()
                .take(256)
                .collect::<String>();
            let kind = network_graph_kind_for_index(app.get_network_device_edit_kind_index());
            state.userdb.set_network_device_user_label(&id, &name);
            state
                .userdb
                .set_network_device_user_kind(&id, kind.map(|kind| kind.as_str()).unwrap_or(""));
            let mut updated = None;
            if let Some(device) = state
                .network_devices
                .iter_mut()
                .find(|device| device.id == id)
            {
                device.user_label = name.clone();
                device.user_kind = kind;
                updated = Some(device.clone());
            }
            db.log_event(
                "settings",
                &format!(
                    "Network device {} renamed/type override {}",
                    id,
                    kind.map(|kind| kind.as_str()).unwrap_or("automatic")
                ),
            );
            if let Some(device) = updated {
                app.set_network_device_edit_open(false);
                show_network_device_details(&app, &mut state, &device);
            }
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    app.on_network_device_copy_ip({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let state = state.borrow();
            let Some(device) = detail_network_device(&app, &state) else {
                return;
            };
            let text = device
                .ipv4_addresses
                .iter()
                .chain(device.ipv6_addresses.iter())
                .cloned()
                .collect::<Vec<_>>()
                .join("\n");
            app.set_status_text(
                if copy_text_to_clipboard(&text) {
                    "Device IP address copied"
                } else {
                    "No device IP address available to copy"
                }
                .into(),
            );
        }
    });

    app.on_network_device_copy_mac({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let state = state.borrow();
            let Some(device) = detail_network_device(&app, &state) else {
                return;
            };
            app.set_status_text(
                if copy_text_to_clipboard(&device.mac) {
                    "Device MAC address copied"
                } else {
                    "No device MAC address available to copy"
                }
                .into(),
            );
        }
    });

    app.on_network_device_show_connections({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let Some(device) = detail_network_device(&app, &state) else {
                return;
            };
            let Some(ip) = device
                .ipv4_addresses
                .first()
                .or_else(|| device.ipv6_addresses.first())
                .cloned()
            else {
                app.set_status_text(
                    "Device has no observed IP address for a connection filter".into(),
                );
                return;
            };
            let filter = format!("ip:{ip}");
            state.filter = filter.clone();
            app.set_filter_text(filter.clone().into());
            db.set_setting("filter", &filter);
            app.set_current_tab(1);
            app.set_details_visible(false);
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    app.on_network_device_forwarding_rule({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            if !app.get_firewall_forwarding_enabled() {
                app.set_status_text(
                    "Forwarding is off; enable Firewall → Forwarding before creating routed-device policy".into(),
                );
                return;
            }
            let state = state.borrow();
            let Some(device) = detail_network_device(&app, &state) else {
                return;
            };
            if device.id == network::THIS_COMPUTER_ID {
                app.set_status_text(
                    "Traffic to or from this computer is governed by normal host rules, not forwarded-device rules".into(),
                );
                return;
            }
            let mut ips = device.ipv4_addresses.clone();
            for ip in &device.ipv6_addresses {
                if !ips.contains(ip) {
                    ips.push(ip.clone());
                }
            }
            if ips.is_empty() && device.mac.trim().is_empty() {
                app.set_status_text(
                    "Device has no observed IP or MAC address for a forwarding-device rule".into(),
                );
                return;
            }
            app.set_current_tab(7);
            app.set_firewall_section(6);
            let mac_shared_with_other_devices = !device.mac.trim().is_empty()
                && state.network_devices.iter().any(|other| {
                    other.id != device.id
                        && !other.mac.trim().is_empty()
                        && other.mac.eq_ignore_ascii_case(device.mac.trim())
                });
            firewall_ui::prepare_forwarded_device_rule_form(
                &app,
                &device.id,
                &device.display_name(),
                &device.mac,
                &ips,
                &device.interface,
                mac_shared_with_other_devices,
            );
            app.set_details_visible(false);
            app.set_status_text(
                "Forwarded-device rule editor prefilled; review the exact preview before saving. The rule stores this address snapshot and does not follow renames.".into(),
            );
        }
    });

    app.on_network_device_quarantine({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            if !app.get_firewall_forwarding_enabled() {
                app.set_status_text(
                    "Forwarding is off; enable Firewall → Forwarding before quarantining routed traffic".into(),
                );
                return;
            }
            let state = state.borrow();
            let Some(device) = detail_network_device(&app, &state) else {
                return;
            };
            if device.id == network::THIS_COMPUTER_ID {
                app.set_status_text(
                    "Traffic to or from this computer is governed by normal host rules, not forwarded-device rules".into(),
                );
                return;
            }
            let mut ips = device.ipv4_addresses.clone();
            for ip in &device.ipv6_addresses {
                if !ips.contains(ip) {
                    ips.push(ip.clone());
                }
            }
            if ips.is_empty() && device.mac.trim().is_empty() {
                app.set_status_text(
                    "Device has no observed IP or MAC address for quarantine".into(),
                );
                return;
            }
            app.set_current_tab(7);
            app.set_firewall_section(6);
            let mac_shared_with_other_devices = !device.mac.trim().is_empty()
                && state.network_devices.iter().any(|other| {
                    other.id != device.id
                        && !other.mac.trim().is_empty()
                        && other.mac.eq_ignore_ascii_case(device.mac.trim())
                });
            firewall_ui::prepare_forwarded_device_rule_form(
                &app,
                &device.id,
                &device.display_name(),
                &device.mac,
                &ips,
                &device.interface,
                mac_shared_with_other_devices,
            );
            app.invoke_firewall_quarantine_device_rule();
            app.set_details_visible(false);
        }
    });

    app.on_network_device_rule_toggled({
        let weak = app.as_weak();
        move |id, enabled| {
            if let Some(app) = weak.upgrade() {
                app.invoke_firewall_device_rule_toggled(id, enabled);
            }
        }
    });

    app.on_network_device_rule_edit({
        let weak = app.as_weak();
        move |id| {
            if let Some(app) = weak.upgrade() {
                app.set_current_tab(7);
                app.set_firewall_section(6);
                app.set_details_visible(false);
                app.invoke_firewall_edit_device_rule(id);
            }
        }
    });

    app.on_network_device_rule_remove({
        let weak = app.as_weak();
        move |id| {
            if let Some(app) = weak.upgrade() {
                app.invoke_firewall_remove_device_rule(id);
            }
        }
    });

    app.on_network_device_forget({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let Some(device) = detail_network_device(&app, &state) else {
                return;
            };
            let id = device.id.clone();
            if id == network::THIS_COMPUTER_ID {
                app.set_status_text(
                    "This computer is a required graph node and cannot be forgotten".into(),
                );
                return;
            }
            let name = device.display_name();
            state.userdb.forget_network_device(&id);
            state.network_devices.retain(|device| device.id != id);
            state.network_graph_manual_positions.remove(&id);
            persist_network_graph_positions(&db, &state);
            if let Some(layout) = state.network_graph_layout.as_mut() {
                layout.nodes.retain(|node| node.id != id);
            }
            if state.network_graph_selected_id.as_deref() == Some(id.as_str()) {
                state.network_graph_selected_id = None;
            }
            state.network_graph_assistant_highlights.remove(&id);
            let expansion_prefix = format!("{id}\u{1f}");
            state
                .network_device_detail_expanded
                .retain(|key| !key.starts_with(&expansion_prefix));
            state.network_graph_layout_applied_signature = 0;
            app.set_details_visible(false);
            db.log_event(
                "settings",
                &format!("Forgot local network device {name} ({id})"),
            );
            app.set_status_text(format!("Forgot local network device {name}").into());
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    app.on_interface_row_clicked({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let control = Arc::clone(&control);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let Some(interface) = state
                .interfaces
                .get(index as usize)
                .map(|interface| interface.name.clone())
            else {
                return;
            };
            let all_names = state
                .interfaces
                .iter()
                .map(|item| item.name.clone())
                .collect::<Vec<_>>();
            let current = db.get_setting("interface", "*");
            let mut selected = interface_selection_set(&current, &all_names);
            if selected.contains(&interface) {
                selected.remove(&interface);
            } else {
                selected.insert(interface.clone());
            }
            let raw = encode_interface_selection(&selected, all_names.len());
            db.set_setting("interface", &raw);
            if let Ok(mut control_interface) = control.interface.lock() {
                *control_interface = raw.clone();
            }
            control.notify_capture_changed();
            let text = interface_selection_text(&raw);
            app.set_selected_interface_text(text.clone().into());
            db.log_event("settings", &format!("Monitored interfaces: {text}"));
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    app.on_column_layout_changed({
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let values = [
                ("conn_col_connection", app.get_conn_col_connection()),
                ("conn_col_proto", app.get_conn_col_proto()),
                ("conn_col_local", app.get_conn_col_local()),
                ("conn_col_ip", app.get_conn_col_ip()),
                ("conn_col_port", app.get_conn_col_port()),
                ("conn_col_service", app.get_conn_col_service()),
                ("conn_col_country", app.get_conn_col_country()),
                ("conn_col_asn", app.get_conn_col_asn()),
                ("app_col_application", app.get_app_col_application()),
                ("app_col_connections", app.get_app_col_connections()),
                ("app_col_destinations", app.get_app_col_destinations()),
                ("app_col_captured", app.get_app_col_captured()),
                ("scorecard_col_score", app.get_scorecard_col_score()),
                ("scorecard_col_band", app.get_scorecard_col_band()),
                ("scorecard_col_app", app.get_scorecard_col_app()),
                (
                    "scorecard_col_destination",
                    app.get_scorecard_col_destination(),
                ),
                ("scorecard_col_reason", app.get_scorecard_col_reason()),
                ("scorecard_col_unusual", app.get_scorecard_col_unusual()),
                (
                    "scorecard_col_suggestion",
                    app.get_scorecard_col_suggestion(),
                ),
                ("event_col_time", app.get_event_col_time()),
                ("event_col_type", app.get_event_col_type()),
            ];
            for (key, value) in values {
                db.set_setting(key, &format!("{value:.1}"));
            }
        }
    });

    app.on_interface_select_all({
        let db = Arc::clone(&db);
        let control = Arc::clone(&control);
        let weak = app.as_weak();
        move || {
            db.set_setting("interface", "*");
            if let Ok(mut interface) = control.interface.lock() {
                *interface = "*".into();
            }
            control.notify_capture_changed();
            if let Some(app) = weak.upgrade() {
                app.set_selected_interface_text("All interfaces".into());
                app.invoke_refresh_ui();
            }
        }
    });

    app.on_interface_select_none({
        let db = Arc::clone(&db);
        let control = Arc::clone(&control);
        let weak = app.as_weak();
        move || {
            db.set_setting("interface", "<none>");
            if let Ok(mut interface) = control.interface.lock() {
                *interface = "<none>".into();
            }
            control.notify_capture_changed();
            if let Some(app) = weak.upgrade() {
                app.set_selected_interface_text("None".into());
                app.invoke_refresh_ui();
            }
        }
    });

    app.on_copy_detail_text({
        let weak = app.as_weak();
        move |text| {
            let Some(app) = weak.upgrade() else { return };
            let copied = copy_text_to_clipboard(&text);
            app.set_status_text(if copied {
                "Copied to clipboard".into()
            } else {
                "Clipboard unavailable".into()
            });
        }
    });

    app.on_detail_allow({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            if selected_detail_connection(&app, &state).is_some() {
                app.set_details_rule_choice_action("Allow".into());
                app.set_details_rule_destination_scope_index(0);
                app.set_details_rule_port_scope_index(0);
                app.set_details_rule_duration_index(0);
                app.set_details_rule_choice_open(true);
            }
        }
    });

    app.on_detail_block({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            if selected_detail_connection(&app, &state).is_some() {
                app.set_details_rule_choice_action("Block".into());
                app.set_details_rule_destination_scope_index(0);
                app.set_details_rule_port_scope_index(0);
                app.set_details_rule_duration_index(0);
                app.set_details_rule_choice_open(true);
            }
        }
    });

    app.on_detail_block_domain({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        let adblock_tx = adblock_tx.clone();
        let db = Arc::clone(&db);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(conn) = selected_detail_connection(&app, &state) else {
                return;
            };
            let mut state = state.borrow_mut();
            if add_connection_domain_to_adblock(&conn, adblock_tx.clone())
                && let Some(item) = scorecard_item_for_connection(&state, &conn)
            {
                apply_scorecard_decision(&app, &mut state, &db, &item, 1);
            }
            app.set_status_text("Adding domain to personal blocklist…".into());
        }
    });

    app.on_detail_score_fine({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(conn) = selected_detail_connection(&app, &state) else {
                return;
            };
            if scorecard_item_for_connection(&state.borrow(), &conn).is_some() {
                open_scorecard_mark_choice(&app);
            } else {
                app.set_status_text("Score not calculated yet; wait for the scorecard run".into());
            }
        }
    });

    app.on_detail_score_mark_confirm({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        let db = Arc::clone(&db);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(conn) = selected_detail_connection(&app, &state) else {
                app.set_details_score_mark_choice_open(false);
                return;
            };
            let mut state = state.borrow_mut();
            if let Some(item) = scorecard_item_for_connection(&state, &conn) {
                apply_scorecard_looks_fine_choice(&app, &mut state, &db, &item);
            } else {
                app.set_details_score_mark_choice_open(false);
                app.set_status_text("Score not calculated yet; wait for the scorecard run".into());
            }
        }
    });

    app.on_detail_score_mark_cancel({
        let weak = app.as_weak();
        move || {
            if let Some(app) = weak.upgrade() {
                app.set_details_score_mark_choice_open(false);
            }
        }
    });

    app.on_detail_score_suspicious({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        let db = Arc::clone(&db);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(conn) = selected_detail_connection(&app, &state) else {
                return;
            };
            let mut state = state.borrow_mut();
            if let Some(item) = scorecard_item_for_connection(&state, &conn) {
                apply_scorecard_decision(&app, &mut state, &db, &item, 1);
            } else {
                app.set_status_text("Score not calculated yet; wait for the scorecard run".into());
            }
        }
    });

    app.on_detail_score_undo({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        let db = Arc::clone(&db);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(conn) = selected_detail_connection(&app, &state) else {
                return;
            };
            let mut state = state.borrow_mut();
            if let Some(item) = scorecard_item_for_connection(&state, &conn) {
                undo_scorecard_decision(&app, &mut state, &db, &item);
            }
        }
    });

    app.on_detail_score_watch({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        let db = Arc::clone(&db);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(conn) = selected_detail_connection(&app, &state) else {
                return;
            };
            let host = if !conn.remote_host.is_empty() && conn.remote_host != "-" {
                conn.remote_host.as_str()
            } else {
                conn.remote_ip.as_str()
            };
            if host.is_empty() {
                app.set_status_text("No destination is available to watch".into());
            } else {
                db.add_favorite("host", host, "");
                app.set_status_text("Added destination to Favorites".into());
            }
        }
    });

    app.on_detail_rule_choice_cancel({
        let weak = app.as_weak();
        move || {
            if let Some(app) = weak.upgrade() {
                app.set_details_rule_choice_open(false);
            }
        }
    });

    app.on_detail_rule_choice_confirm({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        let firewall_tx = firewall_tx.clone();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let Some(conn) = selected_detail_connection(&app, &state) else {
                return;
            };
            let allow = app.get_details_rule_choice_action().as_str() == "Allow";
            let lifetime = match app.get_details_rule_duration_index() {
                1 => snm_core::RuleLifetime::Timed { seconds: 5 * 60 },
                2 => snm_core::RuleLifetime::Timed { seconds: 60 * 60 },
                3 => snm_core::RuleLifetime::UntilReboot,
                4 => snm_core::RuleLifetime::Once,
                5 => snm_core::RuleLifetime::UntilAppExits,
                _ => snm_core::RuleLifetime::Permanent,
            };
            let hostname_valid = !conn.remote_host.is_empty()
                && conn.remote_host != "-"
                && conn.remote_host.parse::<std::net::IpAddr>().is_err();
            let destination = match app.get_details_rule_destination_scope_index() {
                0 if hostname_valid => Some(crate::identify::normalize_domain(&conn.remote_host)),
                1 if hostname_valid => Some(format!(
                    "*.{}",
                    crate::identify::normalize_domain(&registrable_domain(&conn.remote_host))
                )),
                3 => None,
                _ => Some(conn.remote_ip.clone()),
            };
            spawn_firewall_rule_creation(
                &conn,
                allow,
                destination,
                app.get_details_rule_port_scope_index() == 1,
                lifetime,
                "Details",
                firewall_tx.clone(),
            );
            app.set_details_rule_choice_open(false);
            app.set_status_text("Creating firewall rule…".into());
        }
    });

    app.on_detail_create_rule({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            if let Some(conn) = selected_detail_connection(&app, &state) {
                prepare_firewall_rule_editor_for_connection(&app, &conn);
            }
        }
    });

    app.on_detail_show_rules({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let filter = selected_detail_connection(&app, &state)
                .map(|conn| conn.remote_ip)
                .unwrap_or_default();
            app.set_current_tab(7);
            app.set_firewall_section(1);
            app.set_firewall_rule_filter(filter.into());
            app.set_details_visible(false);
        }
    });

    app.on_open_detail_link({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        let firewall_tx = firewall_tx.clone();
        move |url| {
            let Some(app) = weak.upgrade() else { return };
            if let Some(case_id) = url.strip_prefix("spacenetmon://assistant/case/") {
                let mut state = state.borrow_mut();
                open_assistant_case(&app, &mut state, case_id);
                return;
            }
            if let Some(section) = url.strip_prefix("spacenetmon://network-device-section/") {
                let mut state = state.borrow_mut();
                if app.get_details_context_kind().as_str() == "network-device" {
                    let device_id = app.get_details_item_key().to_string();
                    let key = network_device_detail_expansion_key(&device_id, section);
                    if !state.network_device_detail_expanded.insert(key.clone()) {
                        state.network_device_detail_expanded.remove(&key);
                    }
                    if let Some(device) = detail_network_device(&app, &state) {
                        show_network_device_details(&app, &mut state, &device);
                    }
                }
                return;
            }
            if let Some(target) = url.strip_prefix("spacenetmon://firewall/") {
                if target == "rules/destination" || target == "rules/application" {
                    let filter = if target == "rules/destination" {
                        selected_detail_connection(&app, &state)
                            .map(|conn| conn.remote_ip)
                            .unwrap_or_default()
                    } else {
                        let state = state.borrow();
                        let app_name = state.selected_app.clone().unwrap_or_default();
                        state
                            .rows
                            .values()
                            .find(|conn| conn.app == app_name && !conn.exe.is_empty())
                            .map(|conn| conn.exe.clone())
                            .unwrap_or(app_name)
                    };
                    app.set_current_tab(7);
                    app.set_firewall_section(1);
                    app.set_firewall_rule_filter(filter.into());
                    app.set_details_visible(false);
                    app.set_status_text("Opened matching firewall rules".into());
                } else if target == "inbound" {
                    app.set_current_tab(7);
                    app.set_firewall_section(2);
                    app.set_details_visible(false);
                    app.set_status_text("Opened inbound firewall settings".into());
                } else if let Some(key) = target.strip_prefix("inbound/allow/") {
                    firewall_ui::allow_inbound_listener_key(key, firewall_tx.clone());
                    app.set_status_text("Allowing inbound listener…".into());
                }
                return;
            }
            let opened = !url.is_empty() && webbrowser::open(&url).is_ok();
            app.set_status_text(if opened {
                "Opened source link".into()
            } else {
                "No source link available".into()
            });
        }
    });

    app.on_copy_detail_identifiers({
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let copied = copy_text_to_clipboard(&app.get_details_identifiers());
            app.set_status_text(if copied {
                "Identifiers copied".into()
            } else {
                "Clipboard unavailable".into()
            });
        }
    });

    app.on_save_detail_note({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let key = app.get_details_item_key().to_string();
            if key.is_empty() {
                return;
            }
            let note = app.get_details_note().to_string();
            {
                let state = state.borrow();
                state.userdb.set_note(&key, &note);
            }
            app.set_status_text(if note.trim().is_empty() {
                "Note removed".into()
            } else {
                "Note saved".into()
            });
            {
                let mut state = state.borrow_mut();
                refresh_open_details(&app, &mut state);
            }
        }
    });

    app.on_toggle_detail_edit({
        let weak = app.as_weak();
        move || {
            if let Some(app) = weak.upgrade() {
                app.set_details_edit_open(!app.get_details_edit_open());
            }
        }
    });

    app.on_save_detail_overrides({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let key = app.get_details_item_key().to_string();
            if key.is_empty() {
                return;
            }
            let values = [
                (
                    "display_name",
                    app.get_details_edit_display_name().to_string(),
                ),
                ("category", app.get_details_edit_category().to_string()),
                ("summary", app.get_details_edit_summary().to_string()),
                (
                    "description",
                    app.get_details_edit_description().to_string(),
                ),
            ];
            {
                let state = state.borrow();
                for (field, value) in values {
                    if value.trim().is_empty() {
                        state.userdb.reset_override(&key, field);
                    } else {
                        state.userdb.set_override(&key, field, value.trim());
                    }
                }
            }
            app.set_status_text("Catalog overrides saved".into());
            {
                let mut state = state.borrow_mut();
                refresh_open_details(&app, &mut state);
            }
        }
    });

    app.on_reset_detail_overrides({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let key = app.get_details_item_key().to_string();
            if key.is_empty() {
                return;
            }
            {
                let state = state.borrow();
                state.userdb.reset_overrides(&key);
            }
            app.set_details_edit_display_name("".into());
            app.set_details_edit_category("".into());
            app.set_details_edit_summary("".into());
            app.set_details_edit_description("".into());
            app.set_status_text("Catalog overrides reset".into());
            {
                let mut state = state.borrow_mut();
                refresh_open_details(&app, &mut state);
            }
        }
    });

    app.on_add_detail_description({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let key = app.get_details_item_key().to_string();
            let display_name = app.get_details_custom_display_name().trim().to_string();
            let summary = app.get_details_custom_summary().trim().to_string();
            let description = app.get_details_custom_description().trim().to_string();
            if key.is_empty()
                || display_name.is_empty()
                || (summary.is_empty() && description.is_empty())
            {
                app.set_status_text("Enter a display name and a summary or description".into());
                return;
            }
            {
                let state = state.borrow();
                let identifiers = user_identifiers_from_text(&key, &app.get_details_identifiers());
                let (kind, platform) = if key.starts_with("domain:") {
                    ("cloud_app", "any")
                } else if key.starts_with("win_service:") {
                    ("os_service", "windows")
                } else if key.starts_with("systemd_unit:") {
                    ("os_service", "linux")
                } else if key.starts_with("launchd_label:") {
                    ("os_service", "macos")
                } else {
                    ("process", current_platform())
                };
                let name = app
                    .get_details_identifiers()
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("exe_name=")
                            .or_else(|| line.strip_prefix("domain="))
                            .map(str::to_string)
                    })
                    .unwrap_or_else(|| {
                        key.rsplit_once(':')
                            .map(|(_, value)| value.to_string())
                            .unwrap_or_else(|| key.clone())
                    });
                let entry = crate::userdb::UserEntry {
                    item_key: key.clone(),
                    kind: kind.into(),
                    platform: platform.into(),
                    name,
                    display_name,
                    summary,
                    description,
                    ..Default::default()
                };
                state.userdb.upsert_entry(&entry, &identifiers);
                invalidate_catalog_coverage(&state.catalog_coverage);
            }
            app.set_status_text("Description saved in your user catalog".into());
            {
                let mut state = state.borrow_mut();
                refresh_open_details(&app, &mut state);
            }
        }
    });

    app.on_assistant_toggle({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let visible = !app.get_assistant_review_visible();
            app.set_assistant_review_visible(visible);
            if visible {
                app.set_details_visible(false);
                app.set_details_rule_choice_open(false);
                let mut state = state.borrow_mut();
                refresh_assistant_panel(&app, &mut state);
            }
        }
    });
    app.on_assistant_close({
        let weak = app.as_weak();
        move || {
            if let Some(app) = weak.upgrade() {
                app.set_assistant_review_visible(false);
            }
        }
    });
    app.on_assistant_protection_open({
        let weak = app.as_weak();
        move |key| {
            if let Some(app) = weak.upgrade() {
                handle_assistant_protection_open(&app, key.as_str());
            }
        }
    });
    app.on_assistant_rerun({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        let tx = assistant_tx.clone();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            if !state.assistant_review_enabled {
                app.set_assistant_status_text(
                    "Review is off; enable it in Settings > Assistant before re-running.".into(),
                );
            } else if queue_assistant_review(
                &mut state,
                &tx,
                assistant::ui_glue::AssistantReviewTrigger::Manual,
            ) {
                app.set_assistant_status_text("Running deterministic review…".into());
            } else if state.assistant_throttle.in_flight() {
                app.set_assistant_status_text("A deterministic review is already running.".into());
            } else {
                app.set_assistant_status_text(
                    "Review queued; deterministic reviews are limited to one per minute.".into(),
                );
            }
            app.set_assistant_rerun_enabled(
                state.assistant_review_enabled && !state.assistant_throttle.in_flight(),
            );
        }
    });
    app.on_assistant_show_more({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            if let Some(result) = state.assistant_result.as_ref() {
                state.assistant_visible_rows =
                    assistant::ui_glue::presentation_count_after_show_more(
                        state.assistant_visible_rows,
                        result.total_cases,
                    );
            }
            refresh_assistant_panel(&app, &mut state);
        }
    });
    app.on_assistant_row_toggled({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let key = state
                .assistant_result
                .as_ref()
                .and_then(|result| result.findings.get(index.max(0) as usize))
                .map(|finding| finding.stable_key.clone());
            if let Some(key) = key {
                if !state.assistant_expanded_keys.insert(key.clone()) {
                    state.assistant_expanded_keys.remove(&key);
                }
                refresh_assistant_panel(&app, &mut state);
            }
        }
    });
    app.on_assistant_open_case({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        move |case_id| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            open_assistant_case(&app, &mut state, case_id.as_str());
        }
    });
    app.on_assistant_adjust_requested({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        move |row, slot| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            handle_assistant_adjust_request(&app, &mut state, row, slot);
        }
    });
    app.on_assistant_suggestion_requested({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let tx = assistant_tx.clone();
        move |row, slot| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            handle_assistant_suggestion_request(&app, &mut state, &db, &tx, row, slot);
        }
    });
    app.on_assistant_dismiss_requested({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let tx = assistant_tx.clone();
        move |row, scope_index| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            handle_assistant_dismiss_request(&app, &mut state, &db, &tx, row, scope_index);
        }
    });
    app.on_assistant_feedback_requested({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        move |row, vote_index| {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let Some(finding) = state
                .assistant_result
                .as_ref()
                .and_then(|result| result.findings.get(row.max(0) as usize))
                .cloned()
            else {
                app.set_assistant_status_text(
                    "The finding is no longer current; no feedback was stored.".into(),
                );
                return;
            };
            let vote = match vote_index {
                1 => assistant::FeedbackVote::Up,
                2 => assistant::FeedbackVote::Down,
                _ => {
                    app.set_assistant_status_text(
                        "Unknown feedback choice; no feedback was stored.".into(),
                    );
                    return;
                }
            };
            let keys = finding
                .finding_keys
                .iter()
                .filter_map(|key| assistant::StableKey::from_canonical(key.clone()).ok())
                .collect::<Vec<_>>();
            if keys.is_empty() {
                app.set_assistant_status_text(
                    "The finding key is invalid; no feedback was stored.".into(),
                );
                return;
            }
            let created = now_unix();
            let entries = keys
                .iter()
                .map(|finding_key| assistant::AssistantFeedback {
                    finding_key: finding_key.clone(),
                    vote,
                    created,
                })
                .collect::<Vec<_>>();
            if let Err(error) = assistant::store::record_feedback_entries(&db, &entries) {
                app.set_assistant_status_text(
                    format!("Could not store local feedback: {error}").into(),
                );
                return;
            }
            if let Some(result) = state.assistant_result.as_mut()
                && let Some(current) = result
                    .findings
                    .iter_mut()
                    .find(|candidate| candidate.stable_key == finding.stable_key)
            {
                current.feedback_vote = Some(vote);
                current.feedback_mixed = false;
            }
            refresh_assistant_local_data_status(&app, &db);
            refresh_assistant_panel(&app, &mut state);
            app.set_assistant_status_text(
                format!(
                    "Stored {} feedback locally for {} finding(s); nothing was uploaded and review ordering did not change.",
                    if vote == assistant::FeedbackVote::Up { "helpful" } else { "not-helpful" },
                    entries.len(),
                )
                .into(),
            );
        }
    });
    app.on_assistant_help_requested({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let icon = state.icon_cache.icon_for("help", "");
            show_help_details(&app, 100, icon);
        }
    });
    app.on_assistant_glossary_link_activated({
        let weak = app.as_weak();
        move |_row, link| {
            let Some(app) = weak.upgrade() else { return };
            let Some(id) = assistant::glossary::glossary_link_id(link.as_str()) else {
                return;
            };
            let Ok(glossary) = assistant::glossary::embedded_glossary() else {
                app.set_assistant_status_text(
                    "The embedded glossary failed validation; definitions are unavailable.".into(),
                );
                return;
            };
            let Some(entry) = glossary.get(id) else {
                app.set_assistant_status_text(
                    format!("Glossary term {id:?} is not in the approved table.").into(),
                );
                return;
            };
            app.set_assistant_glossary_callout_title(format!("Glossary: {}", entry.term).into());
            app.set_assistant_glossary_callout_body(entry.definition.clone().into());
            app.set_assistant_glossary_callout_visible(true);
        }
    });
    app.on_assistant_glossary_row_requested({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        move |row| {
            let Some(app) = weak.upgrade() else { return };
            let state = state.borrow();
            let Some(finding) = state
                .assistant_result
                .as_ref()
                .and_then(|result| result.findings.get(row.max(0) as usize))
            else {
                app.set_assistant_status_text(
                    "The finding is no longer current; no definitions are shown.".into(),
                );
                return;
            };
            let Ok(glossary) = assistant::glossary::embedded_glossary() else {
                app.set_assistant_status_text(
                    "The embedded glossary failed validation; definitions are unavailable.".into(),
                );
                return;
            };
            let entries = glossary.entries_for_ids(&finding.glossary_term_ids);
            if entries.is_empty() {
                app.set_assistant_status_text(
                    "This finding has no underlined glossary terms.".into(),
                );
                return;
            };
            app.set_assistant_glossary_callout_title("Glossary".into());
            app.set_assistant_glossary_callout_body(
                assistant::glossary::format_glossary_entries_plain(
                    &entries,
                    assistant::glossary::GLOSSARY_CALLOUT_ENTRY_LIMIT,
                )
                .into(),
            );
            app.set_assistant_glossary_callout_visible(true);
        }
    });

    app.on_assistant_review_changed({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let tx = assistant_tx.clone();
        move |enabled| {
            let Some(app) = weak.upgrade() else { return };
            assistant::settings::set_review_enabled(&db, enabled);
            let mut state = state.borrow_mut();
            state.assistant_review_enabled = enabled;
            let message = if enabled {
                let queued = queue_assistant_review(
                    &mut state,
                    &tx,
                    assistant::ui_glue::AssistantReviewTrigger::Manual,
                );
                if queued {
                    "Review enabled; running a deterministic local review…"
                } else if state.assistant_throttle.in_flight() {
                    "Review enabled; the deterministic review already running will refresh the panel."
                } else {
                    "Review enabled; a review is queued behind the one-minute throttle."
                }
            } else {
                state.assistant_throttle.clear_pending();
                "Review off; pending reviews are cancelled and any already-running result is discarded. No network or cloud service is involved."
            };
            refresh_assistant_panel(&app, &mut state);
            refresh_scorecard_table(&app, &mut state);
            refresh_open_details(&app, &mut state);
            app.set_assistant_settings_status_text(message.into());
        }
    });
    app.on_assistant_learn_changed({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        move |enabled| {
            let Some(app) = weak.upgrade() else { return };
            assistant::settings::set_learn_normal_enabled(&db, enabled);
            let mut state = state.borrow_mut();
            state.assistant_learn_enabled = enabled;
            if !enabled {
                state.assistant_baseline_ingest.discard_pending();
                state.assistant_network_history_ingest.discard_pending();
                state.assistant_daily_counter_ingest.discard_pending();
                state.assistant_rolling_windows.clear();
            }
            app.set_assistant_settings_status_text(
                if enabled {
                    "Learning normal behaviour is on. Observations stay local and no new network polling or hashing was added."
                } else {
                    "Learning normal behaviour is off. Pending observations were discarded; existing learned rows remain until cleared or they age out."
                }
                .into(),
            );
        }
    });
    app.on_assistant_sensitivity_selected({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let tx = assistant_tx.clone();
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let value = assistant::settings::AssistantSensitivity::from_index(index);
            assistant::settings::set_sensitivity(&db, value);
            app.set_assistant_sensitivity_index(value.index());
            app.set_assistant_settings_focus(0);
            let multiplier = match value {
                assistant::settings::AssistantSensitivity::Low => "x2",
                assistant::settings::AssistantSensitivity::Normal => "x1",
                assistant::settings::AssistantSensitivity::High => "x0.5",
            };
            let mut state = state.borrow_mut();
            let review_message = if !state.assistant_review_enabled {
                "Review is off, so the change applies when Review is enabled."
            } else if queue_assistant_review(
                &mut state,
                &tx,
                assistant::ui_glue::AssistantReviewTrigger::Manual,
            ) {
                "A deterministic review is running with the new sensitivity."
            } else if state.assistant_throttle.in_flight() {
                "A follow-up review is queued after the current review."
            } else {
                "A follow-up review is queued behind the one-minute throttle."
            };
            app.set_assistant_settings_status_text(
                format!(
                    "Sensitivity is {}: direct detection thresholds scale {multiplier}; inverse-direction thresholds adjust oppositely and fixed evidence windows do not scale. Fact collection, severity ordering, enforcement, and card wording are unchanged. {review_message}",
                    value.label(),
                )
                .into(),
            );
        }
    });
    app.on_assistant_group_toggled({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let tx = assistant_tx.clone();
        move |index, enabled| {
            let Some(app) = weak.upgrade() else { return };
            let group = assistant::settings::AssistantFindingGroup::from_index(index);
            assistant::settings::set_finding_group_enabled(&db, group, enabled);
            app.set_assistant_group_enabled(assistant_group_enabled_model(&db));
            app.set_assistant_settings_focus(0);
            let mut state = state.borrow_mut();
            let review_message = if !state.assistant_review_enabled {
                "Review is off, so the change applies when Review is enabled."
            } else if queue_assistant_review(
                &mut state,
                &tx,
                assistant::ui_glue::AssistantReviewTrigger::Manual,
            ) {
                "A deterministic review is running with the updated groups."
            } else if state.assistant_throttle.in_flight() {
                "A follow-up review is queued after the current review."
            } else {
                "A follow-up review is queued behind the one-minute throttle."
            };
            app.set_assistant_settings_status_text(
                format!(
                    "{} findings are {}. Group visibility filters evaluator emission only; facts, severity ordering, enforcement, and card wording are unchanged. {review_message}",
                    group.label(),
                    if enabled { "shown" } else { "not emitted" },
                )
                .into(),
            );
        }
    });
    app.on_assistant_unmute_requested({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let tx = assistant_tx.clone();
        move |app_key| {
            let Some(app) = weak.upgrade() else { return };
            let key = app_key.trim();
            if key.is_empty() {
                return;
            }
            match assistant::store::delete_app_mute(&db, key) {
                Ok(removed) => {
                    refresh_assistant_muted_list(&app, &db);
                    refresh_assistant_local_data_status(&app, &db);
                    let mut state = state.borrow_mut();
                    let review_message = if !state.assistant_review_enabled {
                        "Review is off, so its findings can appear after Review is enabled."
                    } else if queue_assistant_review(
                        &mut state,
                        &tx,
                        assistant::ui_glue::AssistantReviewTrigger::Manual,
                    ) {
                        "A deterministic review is running so its findings can appear again."
                    } else if state.assistant_throttle.in_flight() {
                        "A follow-up review is queued after the current review."
                    } else {
                        "A follow-up review is queued behind the one-minute throttle."
                    };
                    app.set_assistant_settings_status_text(
                        if removed {
                            format!("Unmuted {key}. Only that one stored application key was removed. {review_message}")
                        } else {
                            format!("{key} was not in the muted list; nothing was removed. {review_message}")
                        }
                        .into(),
                    );
                }
                Err(error) => {
                    app.set_assistant_settings_status_text(
                        format!("Could not unmute {key}: {error}. No other data was changed.")
                            .into(),
                    );
                }
            }
        }
    });
    app.on_assistant_confirm_pending_mute({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let tx = assistant_tx.clone();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            handle_assistant_pending_mute_confirm(&app, &mut state, &db, &tx);
        }
    });
    app.on_assistant_cancel_pending_mute({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            cancel_assistant_pending_mute(&app, &mut state);
        }
    });
    app.on_assistant_restore_dismissed({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let tx = assistant_tx.clone();
        move || {
            let Some(app) = weak.upgrade() else { return };
            match assistant::store::restore_dismissed_findings(&db) {
                Ok(restored) => {
                    refresh_assistant_local_data_status(&app, &db);
                    refresh_assistant_muted_list(&app, &db);
                    let mut state = state.borrow_mut();
                    let message = if restored == 0 {
                        "No dismissed findings or app mutes are stored.".to_string()
                    } else {
                        let review_message = if !state.assistant_review_enabled {
                            "Review is off, so they can appear after Review is enabled."
                        } else if queue_assistant_review(
                            &mut state,
                            &tx,
                            assistant::ui_glue::AssistantReviewTrigger::Manual,
                        ) {
                            "A deterministic review is running so they can appear again."
                        } else if state.assistant_throttle.in_flight() {
                            "A follow-up review is queued after the current review."
                        } else {
                            "A follow-up review is queued behind the one-minute throttle."
                        };
                        let noun = if restored == 1 {
                            "suppression row"
                        } else {
                            "suppression rows"
                        };
                        format!("Restored {restored} {noun}. {review_message}")
                    };
                    app.set_assistant_settings_status_text(message.into());
                }
                Err(error) => {
                    app.set_assistant_settings_status_text(
                        format!("Could not restore dismissed findings and app mutes: {error}")
                            .into(),
                    );
                }
            }
        }
    });
    app.on_assistant_reset_data({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let tx = assistant_tx.clone();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let now = std::time::Instant::now();
            let armed = app.get_assistant_reset_confirm()
                && state
                    .assistant_reset_clicked_at
                    .is_some_and(|at| now.duration_since(at) <= Duration::from_secs(6));
            if !armed {
                state.assistant_reset_clicked_at = Some(now);
                app.set_assistant_reset_confirm(true);
                app.set_assistant_settings_status_text(
                    "Click Confirm reset again within six seconds to erase assistant-local data; unrelated user data is kept."
                        .into(),
                );
                return;
            }
            if state.assistant_throttle.in_flight() {
                app.set_assistant_settings_status_text(
                    "A deterministic review is currently writing assistant state; wait for it to finish before resetting."
                        .into(),
                );
                return;
            }
            match assistant::store::reset_assistant_data(&db) {
                Ok(stats) => {
                    state.assistant_baseline_ingest.discard_pending();
                    state.assistant_network_history_ingest.discard_pending();
                    state.assistant_daily_counter_ingest.discard_pending();
                    state.assistant_rolling_windows.clear();
                    state.assistant_reset_clicked_at = None;
                    app.set_assistant_reset_confirm(false);
                    state.assistant_result = None;
                    state.mark_scorecard_presentation_changed();
                    state.assistant_expanded_keys.clear();
                    state.assistant_visible_rows = assistant::ui_glue::INITIAL_PRESENTED_CASES;
                    let message = format!(
                        "Reset assistant data: removed baseline apps: {}, baseline destinations: {}, baseline hours: {}, network apps: {}, network ports: {}, countries: {}, devices: {}, daily DNS rows: {}, daily threat rows: {}, dismissals: {}, app mutes: {}, legacy cache rows: {}, feedback rows: {}, coverage rows: {}, first-seen rows: {}, status-history rows: {}. Settings and unrelated user data were kept.",
                        stats.baseline_apps,
                        stats.baseline_destinations,
                        stats.baseline_hourly_rows,
                        stats.network_apps,
                        stats.network_ports,
                        stats.network_countries,
                        stats.network_devices,
                        stats.daily_domain_rows,
                        stats.daily_threat_rows,
                        stats.dismissals,
                        stats.app_mutes,
                        stats.cache_entries,
                        stats.feedback_entries,
                        stats.coverage_entries,
                        stats.finding_states,
                        stats.status_history_rows,
                    );
                    db.log_event("assistant", &message);
                    refresh_assistant_local_data_status(&app, &db);
                    refresh_assistant_muted_list(&app, &db);
                    let review_message = if !state.assistant_review_enabled {
                        "Review remains off."
                    } else if queue_assistant_review(
                        &mut state,
                        &tx,
                        assistant::ui_glue::AssistantReviewTrigger::Manual,
                    ) {
                        "A fresh deterministic review is running."
                    } else {
                        "A fresh deterministic review is queued behind the one-minute throttle."
                    };
                    refresh_assistant_panel(&app, &mut state);
                    refresh_scorecard_table(&app, &mut state);
                    refresh_open_details(&app, &mut state);
                    app.set_assistant_settings_status_text(
                        format!("{message} {review_message}").into(),
                    );
                }
                Err(error) => {
                    state.assistant_reset_clicked_at = None;
                    app.set_assistant_reset_confirm(false);
                    app.set_assistant_settings_status_text(
                        format!("Could not reset assistant data: {error}. No unrelated user data was changed.")
                            .into(),
                    );
                }
            }
        }
    });

    app.on_assistant_clear_learned({
        let weak = app.as_weak();
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            let now = std::time::Instant::now();
            let armed = app.get_assistant_clear_learned_confirm()
                && state
                    .assistant_clear_learned_clicked_at
                    .is_some_and(|at| now.duration_since(at) <= Duration::from_secs(6));
            if !armed {
                state.assistant_clear_learned_clicked_at = Some(now);
                app.set_assistant_clear_learned_confirm(true);
                app.set_assistant_settings_status_text(
                    "Click Confirm clear again within six seconds to erase learned normal-behaviour baseline rows, network history, assistant status history, daily DNS/threat counters, and memory-only rolling observations."
                        .into(),
                );
                return;
            }
            match assistant::baseline::clear_learned_data(&db) {
                Ok(stats) => {
                    state.assistant_baseline_ingest.discard_pending();
                    state.assistant_network_history_ingest.discard_pending();
                    state.assistant_daily_counter_ingest.discard_pending();
                    state.assistant_rolling_windows.clear();
                    state.assistant_clear_learned_clicked_at = None;
                    app.set_assistant_clear_learned_confirm(false);
                    let message = format!(
                        "Cleared learned normal-behaviour, network-history, assistant status-history, daily DNS/threat counters, and memory-only rolling observation data: removed baseline apps: {}, destinations: {}, hourly rows: {}, network apps: {}, network ports: {}, countries: {}, devices: {}, daily DNS rows: {}, daily threat rows: {}. Review dismissals, feedback, coverage, settings, and unrelated user data were kept.",
                        stats.apps,
                        stats.destinations,
                        stats.hourly_rows,
                        stats.network_apps,
                        stats.network_ports,
                        stats.network_countries,
                        stats.network_devices,
                        stats.daily_domain_rows,
                        stats.daily_threat_rows
                    );
                    db.log_event("assistant", &message);
                    refresh_assistant_local_data_status(&app, &db);
                    app.set_assistant_settings_status_text(message.into());
                }
                Err(error) => {
                    state.assistant_clear_learned_clicked_at = None;
                    app.set_assistant_clear_learned_confirm(false);
                    app.set_assistant_settings_status_text(
                        format!(
                            "Could not clear learned normal-behaviour data: {error}. No unrelated user data was changed."
                        )
                        .into(),
                    );
                }
            }
        }
    });

    app.on_close_details({
        let weak = app.as_weak();
        move || {
            if let Some(app) = weak.upgrade() {
                app.set_details_visible(false);
                app.set_details_score_mark_choice_open(false);
                app.set_details_rule_choice_open(false);
            }
        }
    });
    app.on_refresh_ui({
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = state.borrow_mut();
            render(&app, &mut state, &db, &tray, &panel);
        }
    });

    firewall_ui::wire(
        &app,
        firewall_tx.clone(),
        Arc::clone(&db),
        Rc::clone(&catalog_services),
    );

    app.on_adblock_install_confirmed({
        let tx = adblock_tx.clone();
        let weak = app.as_weak();
        move || {
            if ADBLOCK_INSTALL_RUNNING
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return;
            }
            if let Some(app) = weak.upgrade() {
                app.set_adblock_install_open(false);
                app.set_adblock_installing(true);
                app.set_adblock_notice_text(
                    "Installing the privileged protection service; approve the system prompt…"
                        .into(),
                );
            }
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message = match install_daemon_service() {
                    Ok(output) if output.is_empty() => {
                        "Protection service installed and started".into()
                    }
                    Ok(output) => format!("Protection service installed: {output}"),
                    Err(e) => format!("Could not install protection service: {e}"),
                };
                let installed = snm_app::service_install::daemon_service_installed();
                ADBLOCK_INSTALL_RUNNING.store(false, Ordering::SeqCst);
                let _ = tx.send(AdblockUiMessage::ServiceInstallState(installed));
                let _ = tx.send(AdblockUiMessage::ServiceActionNotice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_uninstall_confirmed({
        let tx = adblock_tx.clone();
        let weak = app.as_weak();
        move || {
            if let Some(app) = weak.upgrade()
                && !app.get_daemon_service_installed()
            {
                return;
            }
            if ADBLOCK_INSTALL_RUNNING
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return;
            }
            if let Some(app) = weak.upgrade() {
                app.set_adblock_uninstall_open(false);
                app.set_adblock_uninstalling(true);
                app.set_adblock_notice_text(
                    service_text::ui_text(service_text::NOTICE_PENDING_KEY).into(),
                );
            }
            let tx = tx.clone();
            std::thread::spawn(move || {
                let result = uninstall_daemon_service();
                let installed = snm_app::service_install::daemon_service_installed();
                let message =
                    snm_app::service_install::uninstall_result_message(&result, installed);
                ADBLOCK_INSTALL_RUNNING.store(false, Ordering::SeqCst);
                let _ = tx.send(AdblockUiMessage::ServiceInstallState(installed));
                let _ = tx.send(AdblockUiMessage::ServiceActionNotice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_refresh({
        let tx = adblock_tx.clone();
        move || {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_toggled({
        let tx = adblock_tx.clone();
        move |enabled| {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message = match adblock_client::set_enabled(enabled) {
                    Ok(()) => format!(
                        "Adblock resolver {}",
                        if enabled { "enabled" } else { "disabled" }
                    ),
                    Err(e) => format!("Could not change adblock state: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_test_requested({
        let tx = adblock_tx.clone();
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let domain = app.get_adblock_test_text().trim().to_string();
            if domain.is_empty() {
                return;
            }
            let tx = tx.clone();
            std::thread::spawn(move || {
                let _ = tx.send(AdblockUiMessage::Test(adblock_client::test_domain(domain)));
            });
        }
    });

    app.on_adblock_save_personal({
        let tx = adblock_tx.clone();
        let weak = app.as_weak();
        move |allow| {
            let Some(app) = weak.upgrade() else { return };
            let content = if allow {
                app.get_adblock_allow_text().to_string()
            } else {
                app.get_adblock_block_text().to_string()
            };
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message = match adblock_client::set_personal_list(allow, content) {
                    Ok(()) => format!(
                        "Saved personal adblock {}list",
                        if allow { "allow" } else { "block" }
                    ),
                    Err(e) => format!("Could not save personal adblock list: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_export_personal({
        let weak = app.as_weak();
        move |allow| {
            let Some(app) = weak.upgrade() else { return };
            let content = if allow {
                app.get_adblock_allow_text().to_string()
            } else {
                app.get_adblock_block_text().to_string()
            };
            let default_name = if allow {
                "spacenetmon-adblock-allowlist.txt"
            } else {
                "spacenetmon-adblock-blocklist.txt"
            };
            let Some(path) = app_file_dialog()
                .add_filter("Text list", &["txt"])
                .set_file_name(default_name)
                .save_file()
            else {
                return;
            };
            let message = match std::fs::write(&path, content) {
                Ok(()) => format!("Exported personal adblock list to {}", path.display()),
                Err(e) => format!("Could not export personal adblock list: {e}"),
            };
            app.set_status_text(message.into());
        }
    });

    app.on_adblock_import_personal({
        let tx = adblock_tx.clone();
        let weak = app.as_weak();
        move |allow| {
            let Some(_app) = weak.upgrade() else { return };
            let Some(path) = app_file_dialog()
                .add_filter("Adblock list", &["txt", "hosts", "list"])
                .pick_file()
            else {
                return;
            };
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message = (|| -> Result<String, String> {
                    let bytes = std::fs::read(&path)
                        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
                    if bytes.len() > 2 * 1024 * 1024 {
                        return Err("personal lists are limited to 2 MiB".into());
                    }
                    let content = String::from_utf8(bytes)
                        .map_err(|_| "personal list is not valid UTF-8 text".to_string())?;
                    adblock_client::set_personal_list(allow, content.clone())?;
                    let _ = tx.send(AdblockUiMessage::PersonalImported(allow, content));
                    Ok(format!(
                        "Imported personal adblock {}list from {}",
                        if allow { "allow" } else { "block" },
                        path.display()
                    ))
                })();
                let message = match message {
                    Ok(message) => message,
                    Err(e) => format!("Could not import personal adblock list: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_download_defaults({
        let tx = adblock_tx.clone();
        let db = Arc::clone(&db);
        move || {
            let db = Arc::clone(&db);
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut messages = Vec::new();
                for feed in ADBLOCK_DEFAULT_FEEDS {
                    let result = download_text_capped(feed.url, &db).and_then(|content| {
                        let Some(content) = content else {
                            return Ok(false);
                        };
                        adblock_client::replace_list(
                            feed.list_id,
                            feed.name,
                            feed.license,
                            default_adblock_category(feed.list_id),
                            Some(feed.url.into()),
                            content,
                        )?;
                        Ok(true)
                    });
                    record_adblock_list_update_result(&db, feed.list_id, &result);
                    messages.push(match result {
                        Ok(true) => format!("updated {}", feed.name),
                        Ok(false) => format!("{} unchanged", feed.name),
                        Err(e) => format!("{} failed: {e}", feed.name),
                    });
                }
                let _ = tx.send(AdblockUiMessage::Notice(format!(
                    "Adblock list update: {}",
                    messages.join("; ")
                )));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_update_all({
        let tx = adblock_tx.clone();
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move || {
            if let Some(app) = weak.upgrade() {
                app.set_status_text("Adblock list update started".into());
            }
            if !start_adblock_list_updates(tx.clone(), Arc::clone(&db)) {
                let _ = tx.send(AdblockUiMessage::Notice(
                    "An adblock list update is already running".into(),
                ));
            }
        }
    });

    app.on_adblock_import_url({
        let tx = adblock_tx.clone();
        let weak = app.as_weak();
        let db = Arc::clone(&db);
        move || {
            let db = Arc::clone(&db);
            let Some(app) = weak.upgrade() else { return };
            let url = app.get_adblock_url_text().trim().to_string();
            if !url.starts_with("https://") {
                let _ = tx.send(AdblockUiMessage::Notice(
                    "Adblock list URLs must use HTTPS".into(),
                ));
                return;
            }
            let tx = tx.clone();
            std::thread::spawn(move || {
                let id = stable_adblock_list_id(&url);
                let name = url
                    .trim_start_matches("https://")
                    .split('/')
                    .next()
                    .unwrap_or("custom list")
                    .to_string();
                let result = download_text_capped(&url, &db).and_then(|content| {
                    let Some(content) = content else {
                        return Ok(false);
                    };
                    adblock_client::replace_list(
                        id,
                        &name,
                        "user supplied",
                        "Custom",
                        Some(url.clone()),
                        content,
                    )?;
                    Ok(true)
                });
                record_adblock_list_update_result(&db, id, &result);
                let message = match result {
                    Ok(true) => format!("Updated adblock list from {name}"),
                    Ok(false) => {
                        "Could not import adblock list: list is unchanged since the cached copy"
                            .to_string()
                    }
                    Err(e) => format!("Could not import adblock list: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_suggested_group_toggled({
        let weak = app.as_weak();
        move |category| {
            let category = category.to_string();
            if let Ok(mut groups) = COLLAPSED_ADBLOCK_GROUPS.lock()
                && !groups.remove(&category)
            {
                groups.insert(category);
            }
            if let Some(app) = weak.upgrade() {
                refresh_suggested_adblock_rows(&app);
            }
        }
    });

    app.on_adblock_add_suggested({
        let tx = adblock_tx.clone();
        let db = Arc::clone(&db);
        let weak = app.as_weak();
        move |index| {
            let Some(feed) = SUGGESTED_ADBLOCK_FEEDS.get(index.max(0) as usize) else {
                return;
            };
            let feed_index = index.max(0) as usize;
            let newly_pending = PENDING_SUGGESTED_ADBLOCK
                .lock()
                .map(|mut pending| pending.insert(feed_index))
                .unwrap_or(false);
            if !newly_pending {
                return;
            }
            if let Some(app) = weak.upgrade() {
                app.set_adblock_notice_text(format!("Downloading {}…", feed.name).into());
                refresh_suggested_adblock_rows(&app);
            }
            let tx = tx.clone();
            let db = Arc::clone(&db);
            std::thread::spawn(move || {
                let list_id = stable_adblock_list_id(feed.url);
                let result = download_text_capped_fresh(feed.url, &db).and_then(|content| {
                    let Some(content) = content else {
                        return Ok(false);
                    };
                    adblock_client::replace_list(
                        list_id,
                        feed.name,
                        feed.license,
                        feed.category,
                        Some(feed.url.into()),
                        content,
                    )?;
                    Ok(true)
                });
                record_adblock_list_update_result(&db, list_id, &result);
                let message = match result {
                    Ok(true) => format!("Added adblock list {}", feed.name),
                    Ok(false) => format!(
                        "Could not add {}: list is unchanged since the cached copy",
                        feed.name
                    ),
                    Err(e) => format!("Could not add {}: {e}", feed.name),
                };
                if let Ok(mut pending) = PENDING_SUGGESTED_ADBLOCK.lock() {
                    pending.remove(&feed_index);
                }
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_import_file({
        let tx = adblock_tx.clone();
        move || {
            let Some(path) = app_file_dialog()
                .add_filter("Adblock list", &["txt", "hosts", "list"])
                .pick_file()
            else {
                return;
            };
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message = (|| -> Result<String, String> {
                    let bytes = std::fs::read(&path)
                        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
                    if bytes.len() > 50 * 1024 * 1024 {
                        return Err("list exceeds the 50 MiB safety limit".into());
                    }
                    let content = String::from_utf8(bytes)
                        .map_err(|_| "list is not valid UTF-8 text".to_string())?;
                    let name = path
                        .file_stem()
                        .and_then(|name| name.to_str())
                        .filter(|name| !name.is_empty())
                        .unwrap_or("imported-list")
                        .to_string();
                    let source = format!("file://{}", path.display());
                    let list_id = stable_adblock_list_id(&source);
                    adblock_client::replace_list(
                        list_id,
                        &name,
                        "user supplied",
                        "Custom",
                        None,
                        content,
                    )?;
                    Ok(format!("Imported adblock list {name}"))
                })();
                let message = match message {
                    Ok(message) => message,
                    Err(e) => format!("Could not import adblock file: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_remove_list({
        let tx = adblock_tx.clone();
        move |list_id| {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message = match adblock_client::remove_list(list_id as u32) {
                    Ok(()) => format!("Removed adblock list {list_id}"),
                    Err(e) => format!("Could not remove adblock list: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_list_toggled({
        let tx = adblock_tx.clone();
        move |list_id, enabled| {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message = match adblock_client::set_list_enabled(list_id as u32, enabled) {
                    Ok(()) => format!(
                        "Adblock list {list_id} {}",
                        if enabled { "enabled" } else { "disabled" }
                    ),
                    Err(e) => format!("Could not change adblock list state: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_update_list({
        let tx = adblock_tx.clone();
        let db = Arc::clone(&db);
        move |list_id| {
            let db = Arc::clone(&db);
            let tx = tx.clone();
            std::thread::spawn(move || {
                let list_id = list_id as u32;
                let mut update_attempted = false;
                let outcome: Result<String, (String, String)> = (|| {
                    let status =
                        adblock_client::status().map_err(|e| ("adblock list".to_string(), e))?;
                    let list = status
                        .lists
                        .iter()
                        .find(|list| list.list_id == list_id)
                        .cloned()
                        .ok_or_else(|| {
                            (
                                format!("list {list_id}"),
                                format!("list {list_id} is not installed"),
                            )
                        })?;
                    let url = list.url.clone().ok_or_else(|| {
                        (
                            list.name.clone(),
                            format!("{} has no remote URL", list.name),
                        )
                    })?;
                    update_attempted = true;
                    let content = match download_text_capped(&url, &db) {
                        Ok(Some(content)) => content,
                        Ok(None) => return Ok(format!("{} is unchanged", list.name)),
                        Err(e) => return Err((list.name.clone(), e)),
                    };
                    if let Err(e) = adblock_client::replace_list(
                        list_id,
                        &list.name,
                        &list.license,
                        &list.category,
                        Some(url),
                        content,
                    ) {
                        return Err((list.name.clone(), e));
                    }
                    Ok(format!("Updated adblock list {}", list.name))
                })();
                if update_attempted {
                    let (success, reason) = match &outcome {
                        Ok(_) => (
                            true,
                            snm_app::assistant::status_history::StatusReasonCode::Ok,
                        ),
                        Err((_, error)) => (
                            false,
                            snm_app::assistant::status_history::classify_list_update_error(error),
                        ),
                    };
                    let _ = snm_app::assistant::status_history::record_list_update_outcome(
                        &db,
                        list_id,
                        success,
                        reason,
                        snm_app::assistant::status_history::now_unix_ms(),
                    );
                }
                match outcome {
                    Ok(message) => {
                        let _ = tx.send(AdblockUiMessage::Notice(message));
                    }
                    Err((name, error)) => {
                        let _ = tx.send(AdblockUiMessage::ListUpdateFailed(name, error));
                    }
                }
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_pause_selected({
        let tx = adblock_tx.clone();
        let weak = app.as_weak();
        move |index| {
            if let Some(app) = weak.upgrade() {
                app.set_adblock_pause_index(0);
            }
            let until = match index {
                1 => {
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64
                        + 5 * 60_000
                }
                2 => {
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64
                        + 30 * 60_000
                }
                3 => u64::MAX,
                99 => 0,
                _ => return,
            };
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message = match adblock_client::set_paused_until(until) {
                    Ok(()) if until == 0 => "Adblock filtering resumed".into(),
                    Ok(()) => {
                        if until == u64::MAX {
                            "Adblock filtering paused until restart; DNS continues through the local resolver".into()
                        } else {
                            let minutes = until
                                .saturating_sub(epoch_millis())
                                .saturating_add(59_999)
                                / 60_000;
                            format!(
                                "Adblock filtering paused; resumes in about {minutes} minute(s); DNS continues through the local resolver"
                            )
                        }
                    }
                    Err(e) => format!("Could not change adblock pause state: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(adblock_client::status().map(Box::new)));
            });
        }
    });

    app.on_adblock_query_filter_edited({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |text| {
            let Some(app) = weak.upgrade() else { return };
            app.set_adblock_query_filter(text);
            let status = LAST_ADBLOCK_STATUS
                .lock()
                .ok()
                .and_then(|cached| cached.clone());
            if let Some(status) = status {
                let mut state = state.borrow_mut();
                apply_adblock_status(&app, &status, false, Some(&mut state));
            }
        }
    });

    app.on_adblock_query_details({
        let state = Rc::clone(&state);
        let weak = app.as_weak();
        move |index| {
            let Some(app) = weak.upgrade() else { return };
            let rows = app.get_adblock_query_rows();
            let Some(row) = rows.row_data(index as usize) else {
                return;
            };
            let mut state = state.borrow_mut();
            let wanted = crate::identify::normalize_domain(row.name.as_str());
            let Some(conn) = state
                .rows
                .values()
                .find(|conn| {
                    let host = crate::identify::normalize_domain(&conn.remote_host);
                    host == wanted
                        || host
                            .strip_suffix(&wanted)
                            .is_some_and(|prefix| prefix.ends_with('.'))
                })
                .cloned()
            else {
                app.set_status_text(
                    "No matching monitored connection is currently available for this DNS name"
                        .into(),
                );
                return;
            };
            let icon = icon_for_process_cataloged(&mut state, &conn.app, &conn.exe, conn.pid);
            let geo = state.geo_lookup_profiled(&conn.remote_ip);
            let capture_bytes = lookup_connection_capture_bytes(&state, &conn.key);
            let capture_metadata = lookup_connection_capture_metadata(&state, &conn.key);
            show_connection_details(
                &app,
                &conn,
                icon,
                geo,
                capture_bytes,
                capture_metadata,
                connection_observation(&state, &conn),
                catalog_detail_rows(
                    &state,
                    &conn.app,
                    &conn.exe,
                    conn.pid,
                    &conn.remote_host,
                    &observed_hosts_for_conn(&state, &conn),
                    conn.remote_port,
                    &conn.proto,
                ),
                state.blacklist_matcher.match_entry(&conn),
                score_details_for_conn(
                    &mut state,
                    &conn,
                    app.get_current_tab(),
                    app.window().is_visible(),
                ),
            );
        }
    });

    app.on_adblock_copy_selected({
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let domain = app.get_adblock_selected_domain().to_string();
            if copy_text_to_clipboard(&domain) {
                app.set_status_text("Copied adblock domain".into());
            } else {
                app.set_status_text("Clipboard unavailable".into());
            }
        }
    });

    app.on_adblock_add_selected_rule({
        let tx = adblock_tx.clone();
        let weak = app.as_weak();
        move |allow| {
            let Some(app) = weak.upgrade() else { return };
            let domain = app.get_adblock_selected_domain().trim().to_string();
            if domain.is_empty() {
                return;
            }
            app.set_adblock_selected_domain("".into());
            let mut content = if allow {
                app.get_adblock_allow_text().to_string()
            } else {
                app.get_adblock_block_text().to_string()
            };
            if !content.lines().any(|line| line.trim() == domain) {
                if !content.trim().is_empty() && !content.ends_with('\n') {
                    content.push('\n');
                }
                content.push_str(&domain);
                content.push('\n');
            }
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message = match adblock_client::set_personal_list(allow, content) {
                    Ok(()) => format!(
                        "Added {domain} to the personal adblock {}list",
                        if allow { "allow" } else { "block" }
                    ),
                    Err(e) => format!("Could not update the personal adblock list: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_update_selected({
        let db = Arc::clone(&db);
        move |index| {
            db.set_setting("adblock_update_index", &index.to_string());
        }
    });

    app.on_adblock_block_answer_selected({
        let tx = adblock_tx.clone();
        move |index| {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let value = if index == 1 {
                    "nxdomain"
                } else {
                    "zero_address"
                };
                let message = match adblock_client::set_resolver_options(Some(value.into()), None) {
                    Ok(()) => "Updated blocked-answer mode".into(),
                    Err(e) => format!("Could not update blocked-answer mode: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_query_log_selected({
        let tx = adblock_tx.clone();
        move |index| {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let value = match index {
                    0 => "full",
                    2 => "off",
                    _ => "blocked_only",
                };
                let message = match adblock_client::set_resolver_options(None, Some(value.into())) {
                    Ok(()) => "Updated adblock query logging".into(),
                    Err(e) => format!("Could not update query logging: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_encrypted_dns_selected({
        let tx = adblock_tx.clone();
        let weak = app.as_weak();
        move |index| {
            let custom_text = weak
                .upgrade()
                .map(|app| app.get_adblock_encrypted_custom_text().to_string())
                .unwrap_or_default();
            let base = current_encrypted_dns_config();
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message = match encrypted_config_for_index(index, &base, &custom_text).and_then(
                    |config| {
                        adblock_client::set_encrypted_dns_config(config)?;
                        Ok(())
                    },
                ) {
                    Ok(()) => "Updated encrypted DNS configuration".into(),
                    Err(e) => format!("Could not update encrypted DNS: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_encrypted_apply_custom({
        let tx = adblock_tx.clone();
        let weak = app.as_weak();
        move || {
            let Some(app) = weak.upgrade() else { return };
            let custom_text = app.get_adblock_encrypted_custom_text().to_string();
            let exceptions_text = app.get_adblock_encrypted_exceptions_text().to_string();
            let timeout_text = app.get_adblock_encrypted_timeout_text().to_string();
            let selected = app.get_adblock_encrypted_dns_index();
            let index = selected;
            let mut base = current_encrypted_dns_config();
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message =
                    match apply_encrypted_detail_text(&mut base, &exceptions_text, &timeout_text)
                        .and_then(|()| encrypted_config_for_index(index, &base, &custom_text))
                        .and_then(|config| {
                            adblock_client::set_encrypted_dns_config(config)?;
                            Ok(())
                        }) {
                        Ok(()) => "Applied encrypted DNS settings".into(),
                        Err(e) => format!("Could not apply encrypted DNS settings: {e}"),
                    };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_encrypted_fallback_toggled({
        let tx = adblock_tx.clone();
        move |enabled| {
            let mut config = current_encrypted_dns_config();
            config.allow_plain_fallback = enabled;
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message = match adblock_client::set_encrypted_dns_config(config) {
                    Ok(()) if enabled => "Explicit plaintext DNS fallback enabled".into(),
                    Ok(()) => "Plaintext DNS fallback disabled".into(),
                    Err(e) => format!("Could not update plaintext fallback: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_encrypted_test({
        let tx = adblock_tx.clone();
        move || {
            let _ = tx.send(AdblockUiMessage::EncryptedTest(
                "Encrypted DNS test running…".into(),
            ));
            let tx = tx.clone();
            std::thread::spawn(move || {
                let outcome = adblock_client::test_encrypted_dns();
                let message = encrypted_dns_test_result_message(&outcome);
                let _ = tx.send(AdblockUiMessage::EncryptedTest(message.clone()));
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    app.on_adblock_captive_portal({
        let tx = adblock_tx.clone();
        move || {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let message = match adblock_client::set_encrypted_captive_portal(true) {
                    Ok(()) => {
                        "Using plaintext network DNS for 5 minutes for captive-portal sign-in"
                            .into()
                    }
                    Err(e) => format!("Could not enable captive-portal mode: {e}"),
                };
                let _ = tx.send(AdblockUiMessage::Notice(message));
                let _ = tx.send(AdblockUiMessage::Status(
                    adblock_client::status().map(Box::new),
                ));
            });
        }
    });

    // Seed the large bundled phishing database off the UI thread. The DB
    // writer works in small committed chunks so normal rendering can interleave.
    if db.get_setting("seeded_default_feeds_version", "0") != DEFAULT_FEED_SEED_VERSION {
        db.set_setting("last_blacklist_update", &now_unix().to_string());
        blacklist_seed_in_progress.store(true, Ordering::Relaxed);
        let seed_db = Arc::clone(&db);
        let seed_in_progress = Arc::clone(&blacklist_seed_in_progress);
        std::thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                seed_bundled_default_feeds(&seed_db)
            }));
            seed_in_progress.store(false, Ordering::Relaxed);
            match result {
                Ok((seeded_feeds, indicator_count)) => {
                    seed_db.set_setting("seeded_default_feeds", "1");
                    seed_db.set_setting("seeded_default_feeds_version", DEFAULT_FEED_SEED_VERSION);
                    seed_db.log_event(
                        "security",
                        &format!(
                            "Seeded {indicator_count} bundled threat indicators from feeds: {}",
                            seeded_feeds.join(", ")
                        ),
                    );
                }
                Err(_) => {
                    seed_db.log_event(
                        "security",
                        "Bundled threat-feed seeding failed unexpectedly; existing indicators remain in use",
                    );
                }
            }
        });
    }

    let mut adblock_personal_loaded = false;
    let mut firewall_blocked_initialized = false;
    let mut seen_firewall_blocked = HashSet::<String>::new();
    let mut notified_program_changed = HashSet::<String>::new();
    let mut firewall_rollback_initialized = false;
    let mut last_firewall_rollback_count = 0_u64;
    let mut adblock_queries_initialized = false;
    let mut seen_adblock_queries = HashSet::<String>::new();
    let mut encrypted_dns_outage_notified = false;
    let mut firewall_daemon_outage_notified = false;
    let mut threat_sync_error = String::new();
    let mut dns_bypass_sync_error = String::new();
    let mut adblock_daemon_outage_notified = false;
    let mut tls_ca_notice_day: Option<i64> = None;
    let mut protection_states_initialized = false;
    let mut last_firewall_enabled = false;
    let mut last_adblock_enabled = false;
    let mut schedule_checked_at: Option<std::time::Instant> = None;
    let mut last_scorecard_tab: Option<i32> = None;
    let mut hidden_window_models_released = false;
    let process_ui_events = {
        let state = Rc::clone(&state);
        let db = Arc::clone(&db);
        let notifier = Rc::clone(&notifier);
        let weak = app.as_weak();
        let tray = Rc::clone(&tray);
        let panel = Rc::clone(&tray_panel);
        let control = Arc::clone(&control);
        let firewall_prompt_weak = firewall_prompt_window.as_weak();
        let active_firewall_prompt = Rc::clone(&active_firewall_prompt);
        let decided_firewall_prompts = Rc::clone(&decided_firewall_prompts);
        let attention_reviewed_firewall_prompts = Rc::clone(&attention_reviewed_firewall_prompts);
        let assistant_tx = assistant_tx.clone();
        let catalog_services = Rc::clone(&catalog_services);
        move || {
            let Some(app) = weak.upgrade() else { return };
            let main_window_visible = app.window().is_visible();
            let panel_visible = panel.window().is_visible();
            let window_visible = main_window_visible || panel_visible;
            control.set_hidden(!window_visible);
            if !window_visible {
                // Release immediately on the hide event rather than waiting for
                // the collector's deliberately slowed hidden snapshot cadence.
                if !hidden_window_models_released {
                    hidden_window_models_released = true;
                    release_hidden_window_models(&app);
                    let mut state = state.borrow_mut();
                    state.scorecard_table_cache_key = None;
                    state.scorecard_display_keys.clear();
                    if app.get_details_visible() {
                        state.scorecard_details_refresh_pending = true;
                    }
                    state.force_render = true;
                }
            } else {
                hidden_window_models_released = false;
            }
            // Update schedules work on hour/day granularity and persist their
            // own timestamps, so polling their settings every 150 ms only
            // repeats identical SQLite queries on the UI thread. Ten seconds
            // is far below the coarsest meaningful granularity while still
            // starting a due update promptly.
            if schedule_checked_at.is_none_or(|at| at.elapsed() >= Duration::from_secs(10)) {
                schedule_checked_at = Some(std::time::Instant::now());
                maybe_schedule_blacklist_updates(&db, &security_tx);
                maybe_schedule_adblock_updates(&db, &adblock_tx);
            }
            let mut catalog_update = None;
            while let Ok(catalog) = catalog_rx.try_recv() {
                catalog_update = Some(catalog);
            }
            if let Some(catalog) = catalog_update {
                let mut state = state.borrow_mut();
                if state.catalog_loading {
                    state.install_catalog(catalog);
                    refresh_firewall_catalog_services(
                        &app,
                        &state.catalog,
                        catalog_services.as_ref(),
                    );
                    if main_window_visible {
                        render(&app, &mut state, &db, &tray, &panel);
                    }
                }
            }
            let mut blacklist_snapshots = Vec::new();
            while let Ok(snapshot) = blacklist_snapshot_rx.try_recv() {
                blacklist_snapshots.push(snapshot);
            }
            if let Some(snapshot) = blacklist_snapshots.pop() {
                let mut state = state.borrow_mut();
                state.install_blacklist_snapshot(&db, snapshot);
                flush_pending_blacklist_work(&mut state, &db, &notifier);
                if main_window_visible {
                    render(&app, &mut state, &db, &tray, &panel);
                }
            }
            let mut identity_results = Vec::new();
            while let Ok(result) = identity_result_rx.try_recv() {
                identity_results.push(result);
            }
            if !identity_results.is_empty() {
                let mut state = state.borrow_mut();
                for result in identity_results {
                    state
                        .identity_full_inflight
                        .borrow_mut()
                        .remove(&result.key);
                    state
                        .identity_cache
                        .borrow_mut()
                        .insert(result.key, result.identity);
                }
                state.mark_scorecard_presentation_changed();
                refresh_open_details(&app, &mut state);
            }
            let mut metadata_results = Vec::new();
            while let Ok(result) = metadata_result_rx.try_recv() {
                metadata_results.push(result);
            }
            if !metadata_results.is_empty() {
                let mut state = state.borrow_mut();
                for result in metadata_results {
                    state.metadata_request_states.borrow_mut().insert(
                        result.path,
                        MetadataUiRequestState {
                            completed: true,
                            requested_at: std::time::Instant::now(),
                        },
                    );
                }
                refresh_open_details(&app, &mut state);
            }
            let mut network_graph_results = Vec::new();
            while let Ok(result) = network_graph_layout_rx.try_recv() {
                network_graph_results.push(result);
            }
            for result in network_graph_results {
                let mut state = state.borrow_mut();
                state.network_graph_layout_in_flight = false;
                state.network_graph_layout_applied_signature = result.revision;
                state.network_graph_layout = Some(result);
                if main_window_visible {
                    render(&app, &mut state, &db, &tray, &panel);
                }
            }
            let mut assistant_results = Vec::new();
            while let Ok(result) = assistant_rx.try_recv() {
                assistant_results.push(result);
            }
            for result in assistant_results {
                let mut state = state.borrow_mut();
                state.assistant_throttle.complete();
                if !state.assistant_review_enabled {
                    continue;
                }
                let current_keys = result
                    .findings
                    .iter()
                    .map(|finding| finding.stable_key.clone())
                    .collect::<HashSet<_>>();
                state
                    .assistant_expanded_keys
                    .retain(|key| current_keys.contains(key));
                let item_findings_changed = state
                    .assistant_result
                    .as_ref()
                    .is_none_or(|previous| previous.item_findings != result.item_findings);
                state.assistant_result = Some(result);
                if item_findings_changed {
                    state.mark_scorecard_presentation_changed();
                }
                refresh_assistant_panel(&app, &mut state);
                refresh_assistant_local_data_status(&app, &db);
                refresh_scorecard_table(&app, &mut state);
                refresh_open_details(&app, &mut state);
                refresh_network_graph_if_visible(&app, &mut state);
            }
            let mut geo_results = Vec::new();
            while let Ok(result) = geo_rx.try_recv() {
                geo_results.push(result);
            }
            if !geo_results.is_empty() {
                let mut state = state.borrow_mut();
                for result in geo_results {
                    let message = match result {
                        Ok(message) => {
                            state.geo = Arc::new(GeoResolver::load_default());
                            db.set_setting("geo_auto_downloaded", "1");
                            message
                        }
                        Err(err) => err,
                    };
                    db.log_event("intelligence", &message);
                }
                if main_window_visible {
                    render(&app, &mut state, &db, &tray, &panel);
                }
            }
            let mut security_results = Vec::new();
            while let Ok(result) = security_rx.try_recv() {
                security_results.push(result);
            }
            if !security_results.is_empty() {
                let mut state = state.borrow_mut();
                for (url, result) in security_results {
                    let message = match result {
                        Ok(text) => refresh_blacklist_text(&db, &text, &url),
                        Err(err) => format!("Could not download indicators from {url}: {err}"),
                    };
                    db.log_event("security", &message);
                }
                if main_window_visible {
                    render(&app, &mut state, &db, &tray, &panel);
                }
            }
            let mut scorecard_results = Vec::new();
            while let Ok(result) = scorecard_rx.try_recv() {
                scorecard_results.push(result);
            }
            for mut result in scorecard_results {
                let mut state = state.borrow_mut();
                if scorecard::is_stale_run(result.run_id, state.scorecard_run_counter) {
                    continue;
                }
                state.scorecard_in_flight = false;
                let history_rows = result
                    .items
                    .iter()
                    .map(|item| {
                        (
                            item.item_key.as_str(),
                            item.result.attention_score,
                            item.result.band,
                        )
                    })
                    .collect::<Vec<_>>();
                match state.scorecard_history_writer.write_run(
                    &db,
                    result.generated_at,
                    history_rows,
                ) {
                    Ok(written_keys) => {
                        if !written_keys.is_empty() {
                            let written_keys = written_keys.into_iter().collect::<HashSet<_>>();
                            let day = result.generated_at.div_euclid(86_400);
                            for item in &mut result.items {
                                if written_keys.contains(&item.item_key) {
                                    scorecard::upsert_history_point(
                                        &mut item.history,
                                        scorecard::ScoreHistoryPoint {
                                            day,
                                            score: item.result.attention_score,
                                            band: item.result.band,
                                        },
                                    );
                                }
                            }
                        }
                    }
                    Err(err) => db.log_event(
                        "scorecard",
                        &format!("Could not store daily scorecard history: {err}"),
                    ),
                }
                let previous_bands = state
                    .scorecard_items
                    .iter()
                    .map(|item| (item.item_key.clone(), item.result.band))
                    .collect::<HashMap<_, _>>();
                let notify_transitions = state.scorecard_notifications_enabled
                    && state.scorecard_notification_baseline_ready;
                if notify_transitions {
                    for item in &result.items {
                        if !scorecard::attention_escalated(
                            previous_bands.get(&item.item_key).copied(),
                            item.result.band,
                        ) {
                            continue;
                        }
                        let message = scorecard::scorecard_notification_message(item);
                        let hidden_message = "A scorecard application/destination row needs review; names are hidden by the notification privacy setting";
                        let body = notification_body(&db, &message, hidden_message);
                        if notifier.notify_with_cooldown(
                            &item.item_key,
                            scorecard::SCORECARD_NOTIFICATION_TITLE,
                            &body,
                            Duration::from_secs(24 * 60 * 60),
                        ) {
                            db.log_event("scorecard", &body);
                            if notification_pref_enabled(&db, "sound_alerts") {
                                play_alert_sound();
                            }
                        }
                    }
                }
                state.scorecard_notification_baseline_ready = true;
                let sort = scorecard_sort_from_index(app.get_scorecard_sort_index());
                state.scorecard_items = scorecard::merge_stable_order(
                    &state.scorecard_items,
                    result.items,
                    result.resort,
                    sort,
                );
                state.mark_scorecard_presentation_changed();
                state.scorecard_counts = (result.low_count, result.review_count, result.high_count);
                state.scorecard_learning_enabled = result.learning_enabled;
                state.scorecard_review_published = true;
                apply_scorecard_tray_review(
                    &panel,
                    &tray,
                    state.scorecard_tray_enabled,
                    scorecard::needs_review_count(result.review_count, result.high_count),
                );
                app.set_scorecard_learning_status(result.learning_status.clone().into());
                if app.get_scorecard_marks_open() {
                    refresh_scorecard_marks(&app, &db);
                }
                app.set_scorecard_status_text(
                    format!(
                        "Scored {} item rows at {}",
                        state.scorecard_items.len(),
                        format_unix_time(result.generated_at)
                    )
                    .into(),
                );
                if app.get_current_tab() == scorecard::SCORECARD_TAB_ID
                    && (app.window().is_visible() || result.resort)
                {
                    refresh_scorecard_table(&app, &mut state);
                }
                if app.window().is_visible() || result.resort {
                    refresh_open_details(&app, &mut state);
                } else if app.get_details_visible() {
                    state.scorecard_details_refresh_pending = true;
                }
            }
            let scorecard_signature = {
                let state = state.borrow();
                state
                    .scorecard_review_published
                    .then(|| assistant::ui_glue::scorecard_review_signature(&state.scorecard_items))
            };
            if let Some(signature) = scorecard_signature {
                let changed = {
                    let mut state = state.borrow_mut();
                    if state.assistant_scorecard_signature == Some(signature) {
                        false
                    } else {
                        state.assistant_scorecard_signature = Some(signature);
                        true
                    }
                };
                if changed {
                    let mut state = state.borrow_mut();
                    queue_assistant_review(
                        &mut state,
                        &assistant_tx,
                        assistant::ui_glue::AssistantReviewTrigger::ScorecardState,
                    );
                }
            }
            let current_tab = app.get_current_tab();
            {
                let visible_scorecard =
                    main_window_visible && current_tab == scorecard::SCORECARD_TAB_ID;
                let (opened, due, in_flight, notifications_enabled, suppress_graph_navigation_run) = {
                    let state = state.borrow();
                    (
                        last_scorecard_tab != Some(current_tab),
                        state
                            .scorecard_last_submitted_at
                            .is_none_or(|at| at.elapsed() >= Duration::from_secs(300))
                            && state
                                .scorecard_graph_navigation_deferred_auto_at
                                .is_none_or(|at| at.elapsed() >= Duration::from_secs(300)),
                        state.scorecard_in_flight,
                        state.scorecard_notifications_enabled,
                        state.scorecard_graph_navigation_suppress_once,
                    )
                };
                let visible_run_due = visible_scorecard && (opened || due);
                let notification_run_due = notifications_enabled && due;
                if suppress_graph_navigation_run
                    || ((visible_run_due || notification_run_due) && !in_flight)
                {
                    let mut state = state.borrow_mut();
                    if suppress_graph_navigation_run {
                        state.scorecard_graph_navigation_suppress_once = false;
                        if visible_run_due || notification_run_due {
                            state.scorecard_graph_navigation_deferred_auto_at =
                                Some(std::time::Instant::now());
                        }
                    } else if submit_scorecard_run_if_possible(
                        &mut state,
                        app.get_current_tab(),
                        main_window_visible,
                        app.get_details_visible(),
                        false,
                    ) {
                        app.set_scorecard_status_text(
                            "Scoring connections on the worker thread…".into(),
                        );
                    }
                }
            }
            last_scorecard_tab = Some(current_tab);
            if main_window_visible {
                let pending = state.borrow().scorecard_details_refresh_pending;
                if pending {
                    let mut state = state.borrow_mut();
                    state.scorecard_details_refresh_pending = false;
                    refresh_open_details(&app, &mut state);
                }
            }
            let mut firewall_messages = Vec::new();
            while let Ok(message) = firewall_rx.try_recv() {
                firewall_messages.push(message);
            }
            for message in firewall_messages {
                match message {
                    FirewallUiMessage::AskModeEnabled => {
                        db.set_setting(firewall_ui::ASK_MODE_WIZARD_KEY, "1");
                    }
                    FirewallUiMessage::Status(Ok(mut status)) => {
                        firewall_daemon_outage_notified = false;
                        let previous_overflow = app.get_firewall_prompt_overflow_count() as usize;
                        {
                            let mut state = state.borrow_mut();
                            state.assistant_firewall_state_known = true;
                            state.assistant_firewall_status_available = true;
                        }
                        {
                            let state = state.borrow();
                            for rule in &mut status.rules {
                                let annotation = firewall_rule_user_annotation(&state, rule);
                                if !annotation.is_empty() && !rule.note.contains(&annotation) {
                                    if rule.note.is_empty() {
                                        rule.note = annotation;
                                    } else {
                                        rule.note = format!("{} · {}", rule.note, annotation);
                                    }
                                }
                            }
                            firewall_ui::apply_status(
                                &app,
                                &status,
                                &state.catalog,
                                &state.threat_indicator_sources,
                                state.icon_preferences,
                            );
                        }
                        {
                            let mut state = state.borrow_mut();
                            refresh_assistant_protection_checklist(&app, &mut state);
                        }
                        app.set_threat_firewall_status(
                            if threat_sync_error.is_empty() {
                                firewall_ui::threat_firewall_status_text(&status)
                            } else {
                                format!("Firewall enforcement synchronization failed: {threat_sync_error}")
                            }
                            .into(),
                        );
                        app.set_dns_bypass_status(
                            if dns_bypass_sync_error.is_empty() {
                                firewall_ui::dns_bypass_status_text(&status)
                            } else {
                                format!(
                                    "DNS-bypass synchronization failed: {dns_bypass_sync_error}"
                                )
                            }
                            .into(),
                        );
                        {
                            let mut state = state.borrow_mut();
                            let threat_sources = Arc::clone(&state.threat_indicator_sources);
                            let learn_enabled = state.assistant_learn_enabled;
                            state
                                .assistant_daily_counter_ingest
                                .observe_inbound_blocked_history(
                                    &status.blocked,
                                    &threat_sources,
                                    learn_enabled,
                                    assistant::network_history::now_unix_ms(),
                                );
                            let _ = state
                                .assistant_daily_counter_ingest
                                .flush_if_due(&db, assistant::network_history::now_unix_ms());
                        }
                        // Kernel-attributed threat hits arrive as deltas keyed
                        // by canonical indicator value; map them through the
                        // canonical row index and batch the usage updates so
                        // feed-size traffic cannot amplify database writes.
                        if !status.threat_indicator_hits.is_empty() {
                            let mut state = state.borrow_mut();
                            let _ = state.blacklist_data(&db);
                            record_blacklist_indicator_hits(
                                &mut state,
                                &db,
                                &status.threat_indicator_hits,
                            );
                        }
                        let device_notifications_enabled =
                            network_device_notifications_enabled(&db);
                        if device_notifications_enabled && !status.new_forwarded_devices.is_empty()
                        {
                            let network_devices_snapshot = state.borrow().network_devices.clone();
                            for device in &status.new_forwarded_devices {
                                let assessment = {
                                    let mut state = state.borrow_mut();
                                    state.network_device_joins.observe_forwarded(
                                        &device.address,
                                        &device.family,
                                        &network_devices_snapshot,
                                    )
                                };
                                let Some(assessment) = assessment else {
                                    db.log_event(
                                        "firewall",
                                        &format!(
                                            "Ignored a forwarded-device observation with invalid address `{}`",
                                            device.address
                                        ),
                                    );
                                    continue;
                                };
                                if !assessment.first_forwarded {
                                    continue;
                                }
                                let message =
                                    network::notifications::forwarded_join_event_text(&assessment);
                                db.log_event("firewall", &message);
                                if assessment.notification_candidate
                                    && notify_private(
                                        &db,
                                        &notifier,
                                        &assessment.key,
                                        "Space Net Monitor new LAN device",
                                        &message,
                                        network::notifications::FORWARDED_DEVICE_JOIN_HIDDEN_MESSAGE,
                                    )
                                {
                                    state
                                        .borrow_mut()
                                        .network_device_joins
                                        .mark_notification_sent(&assessment.key);
                                }
                            }
                        }
                        for message in status.forwarded_device_rule_events.drain(..) {
                            db.log_event("firewall", &message);
                            if notification_pref_enabled(&db, "notify_firewall") {
                                notify_private(
                                    &db,
                                    &notifier,
                                    &format!("forwarded-device-rule-event:{message}"),
                                    "Space Net Monitor forwarded-device rule",
                                    &message,
                                    "A forwarded-device firewall rule event occurred",
                                );
                            }
                        }
                        if status.prompt_overflow_count > previous_overflow {
                            let message = format!(
                                "{} connection(s) have used the fallback action because the firewall prompt queue is full",
                                status.prompt_overflow_count
                            );
                            db.log_event("firewall", &message);
                            if notification_pref_enabled(&db, "notify_firewall") {
                                notify_private(
                                    &db,
                                    &notifier,
                                    "firewall-prompt-overflow",
                                    "Space Net Monitor firewall queue full",
                                    &message,
                                    "Firewall connections used the fallback action because the prompt queue is full",
                                );
                            }
                        }
                        if firewall_rollback_initialized
                            && status.rollback_count > last_firewall_rollback_count
                        {
                            let message =
                                "Firewall change was not confirmed and was undone".to_string();
                            db.log_event("firewall", &message);
                            if notification_pref_enabled(&db, "notify_firewall_rollback") {
                                notify_private(
                                    &db,
                                    &notifier,
                                    &format!("firewall-rollback:{}", status.rollback_count),
                                    "Space Net Monitor firewall rollback",
                                    &message,
                                    "A firewall change was rolled back",
                                );
                            }
                        }
                        firewall_rollback_initialized = true;
                        if protection_states_initialized
                            && last_firewall_enabled
                            && !status.enabled
                            && notification_pref_enabled(&db, "notify_protection")
                            && notify_private(
                                &db,
                                &notifier,
                                "protection-firewall-off",
                                "Space Net Monitor protection is not running",
                                "Firewall protection is off",
                                "Firewall protection is off",
                            )
                        {
                            db.log_event("firewall", "Firewall protection is off");
                        }
                        last_firewall_enabled = status.enabled;
                        last_firewall_rollback_count = status.rollback_count;
                        let current_blocked = status
                            .blocked
                            .iter()
                            .map(|event| event.id.clone())
                            .collect::<HashSet<_>>();
                        if firewall_blocked_initialized {
                            for event in &status.blocked {
                                if seen_firewall_blocked.contains(&event.id) {
                                    continue;
                                }
                                if event.direction == "inbound" {
                                    if !notification_pref_enabled(&db, "notify_inbound_blocked") {
                                        continue;
                                    }
                                    let port = event.destination_port.unwrap_or(0);
                                    let threat_sources =
                                        firewall_ui::last_threat_indicator_sources();
                                    let message = format!(
                                        "Blocked inbound connection on port {port} from {} — decided by {}",
                                        if event.source.is_empty() {
                                            "unknown peer"
                                        } else {
                                            event.source.as_str()
                                        },
                                        firewall_ui::blocked_decision_explanation(
                                            &status,
                                            event,
                                            &threat_sources,
                                        )
                                    );
                                    if notify_private(
                                        &db,
                                        &notifier,
                                        &inbound_blocked_notification_key(port),
                                        "Space Net Monitor inbound connection blocked",
                                        &message,
                                        "An inbound connection was blocked",
                                    ) {
                                        db.log_event("firewall", &message);
                                    }
                                    continue;
                                }
                                if !event.reason.contains("no firewall prompt answer")
                                    || !notification_pref_enabled(&db, "notify_connection_timeouts")
                                {
                                    continue;
                                }
                                let app_label = {
                                    let state = state.borrow();
                                    catalog_process_notification_label(
                                        &state,
                                        event.pid.unwrap_or_default(),
                                        &event.process_name,
                                        event.process_path.as_deref().unwrap_or_default(),
                                    )
                                };
                                let threat_sources = firewall_ui::last_threat_indicator_sources();
                                let message = format!(
                                    "{} → {}:{} blocked by {}",
                                    app_label,
                                    event.destination,
                                    event.destination_port.unwrap_or(0),
                                    firewall_ui::blocked_decision_explanation(
                                        &status,
                                        event,
                                        &threat_sources,
                                    )
                                );
                                if notify_private(
                                    &db,
                                    &notifier,
                                    &firewall_timeout_notification_key(&event.process_name),
                                    "Space Net Monitor connection auto-decided",
                                    &message,
                                    "A connection was blocked because its prompt timed out",
                                ) {
                                    db.log_event("firewall", &message);
                                }
                            }
                        } else {
                            firewall_blocked_initialized = true;
                        }
                        seen_firewall_blocked = current_blocked;
                    }
                    FirewallUiMessage::ListenSockets(mut sockets) => {
                        {
                            let state = state.borrow();
                            for socket in &mut sockets {
                                let Some((protocol, port_text)) = socket.key.split_once(':') else {
                                    continue;
                                };
                                let Ok(port) = port_text.parse::<u16>() else {
                                    continue;
                                };
                                let mut catalog_parts = Vec::new();
                                if let Some(port_match) =
                                    lookup_port_catalog_match(&state, port, protocol)
                                {
                                    catalog_parts.push(format!(
                                        "port {}",
                                        catalog_match_display_name(&port_match, protocol)
                                    ));
                                }
                                if let Some(process_match) = lookup_process_catalog_match(
                                    &state,
                                    socket.pid,
                                    &socket.process_name,
                                    &socket.process_path,
                                ) {
                                    catalog_parts.push(format!(
                                        "owner {}",
                                        catalog_match_display_name(
                                            &process_match,
                                            &socket.process_name
                                        )
                                    ));
                                }
                                if !catalog_parts.is_empty() {
                                    socket.detail = format!(
                                        "{} · catalog: {}",
                                        socket.detail,
                                        catalog_parts.join(" · ")
                                    );
                                }
                            }
                        }
                        if let Ok(mut cached) = LAST_FIREWALL_LISTEN_SOCKETS.lock() {
                            *cached = sockets.clone();
                        }
                        firewall_ui::apply_listen_rows(&app, &sockets);
                    }
                    FirewallUiMessage::Prompts(prompts) => {
                        LAST_FIREWALL_PROMPT_COUNT.store(prompts.len(), Ordering::Relaxed);
                        if let Ok(mut cached) = LAST_FIREWALL_PROMPTS.lock() {
                            *cached = prompts.clone();
                        }
                        for prompt in &prompts {
                            if prompt.detail.contains("Program changed")
                                && notified_program_changed.insert(prompt.id.clone())
                                && notification_pref_enabled(&db, "notify_program_changed")
                            {
                                let app_label = {
                                    let state = state.borrow();
                                    catalog_process_notification_label(
                                        &state,
                                        prompt.pid.unwrap_or_default(),
                                        &prompt.process_name,
                                        prompt.process_path.as_deref().unwrap_or_default(),
                                    )
                                };
                                let message =
                                    format!("{} changed. Review its firewall decision", app_label);
                                db.log_event("firewall", &message);
                                notify_private(
                                    &db,
                                    &notifier,
                                    &program_changed_notification_key(&prompt.process_name),
                                    "Space Net Monitor program changed",
                                    &message,
                                    "A program changed. Review its firewall decision",
                                );
                            }
                        }
                        notified_program_changed
                            .retain(|id| prompts.iter().any(|prompt| &prompt.id == id));
                        // Decision suppression is only meaningful while the daemon still
                        // reports that prompt. Retaining live IDs prevents this set from
                        // growing for the lifetime of the GUI.
                        let live_ids = prompts
                            .iter()
                            .map(|prompt| prompt.id.clone())
                            .collect::<HashSet<_>>();
                        decided_firewall_prompts
                            .borrow_mut()
                            .retain(|id| live_ids.contains(id));
                        let tray_panel_open = tray::TRAY_PANEL_OPEN.load(Ordering::Relaxed);
                        if tray_panel_open && !prompts.is_empty() {
                            let mut reviewed = attention_reviewed_firewall_prompts.borrow_mut();
                            reviewed.retain(|id| live_ids.contains(id));
                            reviewed.extend(prompts.iter().map(|prompt| prompt.id.clone()));
                        } else {
                            attention_reviewed_firewall_prompts
                                .borrow_mut()
                                .retain(|id| live_ids.contains(id));
                        }
                        let explicit_review = {
                            let reviewed = attention_reviewed_firewall_prompts.borrow();
                            prompts.iter().any(|prompt| reviewed.contains(&prompt.id))
                        };
                        let suppression = attention::current();
                        let environment_suppressed = suppression.suppressed();
                        let prompt_suppressed =
                            firewall_prompt_suppressed(environment_suppressed, explicit_review);
                        tray.set_attention(environment_suppressed && !prompts.is_empty());
                        if prompt_suppressed && !prompts.is_empty() {
                            let app_label = prompts.first().map_or_else(
                                || "An application".to_string(),
                                |prompt| {
                                    let state = state.borrow();
                                    catalog_process_notification_label(
                                        &state,
                                        prompt.pid.unwrap_or_default(),
                                        &prompt.process_name,
                                        prompt.process_path.as_deref().unwrap_or_default(),
                                    )
                                },
                            );
                            let message = format!(
                                "{} connection(s) waiting for a firewall decision ({}; latest: {})",
                                prompts.len(),
                                suppression.reason(),
                                app_label
                            );
                            if notification_pref_enabled(&db, "notify_connection_waiting")
                                && notify_private(
                                    &db,
                                    &notifier,
                                    "firewall-connection-waiting",
                                    "Space Net Monitor connection waiting",
                                    &message,
                                    "One or more applications are waiting for a firewall decision",
                                )
                            {
                                db.log_event("firewall", &message);
                            }
                        }
                        let decided = decided_firewall_prompts.borrow();
                        let prompt = if prompt_suppressed {
                            None
                        } else {
                            prompts
                                .iter()
                                .find(|prompt| !decided.contains(&prompt.id))
                                .cloned()
                        };
                        drop(decided);
                        if let (Some(prompt), Some(window)) =
                            (prompt, firewall_prompt_weak.upgrade())
                        {
                            let remaining =
                                prompt.expires_unix_ms.saturating_sub(epoch_millis()) / 1000;
                            window.set_process_text(prompt.process_name.clone().into());
                            window.set_target_text(
                                format!(
                                    "{}:{}/{}",
                                    prompt.destination,
                                    prompt.destination_port.unwrap_or(0),
                                    prompt.protocol
                                )
                                .into(),
                            );
                            window.set_path_text(
                                prompt
                                    .process_path
                                    .clone()
                                    .unwrap_or_else(|| "unknown executable path".into())
                                    .into(),
                            );
                            window.set_user_text(
                                prompt
                                    .user
                                    .clone()
                                    .unwrap_or_else(|| "unknown user".into())
                                    .into(),
                            );
                            window.set_hash_text(
                                prompt
                                    .process_sha256
                                    .clone()
                                    .unwrap_or_else(|| "unavailable".into())
                                    .into(),
                            );
                            window.set_detail_text(prompt.detail.clone().into());
                            window.set_identity_text(
                                format!(
                                    "PID {} · parent {}",
                                    prompt
                                        .pid
                                        .map(|pid| pid.to_string())
                                        .unwrap_or_else(|| "unknown".into()),
                                    prompt
                                        .parent_name
                                        .clone()
                                        .unwrap_or_else(|| "unknown".into())
                                )
                                .into(),
                            );
                            {
                                let state = state.borrow();
                                let process_match = lookup_process_catalog_match(
                                    &state,
                                    prompt.pid.unwrap_or_default(),
                                    &prompt.process_name,
                                    prompt.process_path.as_deref().unwrap_or_default(),
                                );
                                let process_key = cached_catalog_identity(
                                    &state,
                                    prompt.pid.unwrap_or_default(),
                                    &prompt.process_name,
                                    prompt.process_path.as_deref().unwrap_or_default(),
                                )
                                .strongest_key();
                                let process_note = state.userdb.note(&process_key);
                                let process_match_present = process_match.is_some();
                                window.set_app_catalog_text(
                                    catalog_prompt_line_with_note(
                                        "Application",
                                        process_match,
                                        &process_note,
                                    )
                                    .into(),
                                );
                                let prompt_metadata_text = firewall_prompt_metadata_fallback(
                                    &state,
                                    &process_key,
                                    prompt.process_path.as_deref().unwrap_or_default(),
                                    process_match_present,
                                )
                                .unwrap_or_default();
                                window.set_metadata_fallback_text(prompt_metadata_text.into());
                                let domain_match =
                                    if prompt.destination.parse::<std::net::IpAddr>().is_err() {
                                        state.catalog.lookup_domain(&prompt.destination)
                                    } else {
                                        None
                                    };
                                let port_match = prompt.destination_port.and_then(|port| {
                                    lookup_port_catalog_match(&state, port, &prompt.protocol)
                                });
                                let mut destination_text = if domain_match.is_some() {
                                    catalog_prompt_line("Destination", domain_match)
                                } else if port_match.is_some() {
                                    catalog_prompt_line("Service", port_match)
                                } else {
                                    "Destination: no offline catalog match".to_string()
                                };
                                if prompt.destination.parse::<std::net::IpAddr>().is_err() {
                                    let domain_key = format!(
                                        "domain:{}",
                                        crate::identify::normalize_domain(&prompt.destination)
                                    );
                                    let domain_note = state.userdb.note(&domain_key);
                                    if !domain_note.trim().is_empty() {
                                        destination_text = append_catalog_prompt_note(
                                            destination_text,
                                            &domain_note,
                                        );
                                    }
                                }
                                window.set_destination_catalog_text(destination_text.into());
                                let geo = state.geo_lookup_profiled(&prompt.destination);
                                let geo_text =
                                    match (geo.country_name.is_empty(), geo.asn_org.is_empty()) {
                                        (false, false) => format!(
                                            "Country/ASN: {} ({}) · {}",
                                            geo.country_name, geo.country_code, geo.asn_org
                                        ),
                                        (false, true) => format!(
                                            "Country/ASN: {} ({}) · ASN unknown",
                                            geo.country_name, geo.country_code
                                        ),
                                        (true, false) => {
                                            format!(
                                                "Country/ASN: country unknown · {}",
                                                geo.asn_org
                                            )
                                        }
                                        _ => "Country/ASN: offline data unavailable".into(),
                                    };
                                window.set_geo_text(geo_text.into());
                                let probe = Connection {
                                    key: prompt.flow_key.clone(),
                                    app: prompt.process_name.clone(),
                                    exe: prompt.process_path.clone().unwrap_or_default(),
                                    pid: prompt.pid.unwrap_or_default(),
                                    proto: prompt.protocol.clone(),
                                    local_ip: String::new(),
                                    local_port: 0,
                                    remote_ip: prompt.destination.clone(),
                                    remote_port: prompt.destination_port.unwrap_or_default(),
                                    remote_host: prompt.destination.clone(),
                                    state: String::new(),
                                    is_local: false,
                                    service: String::new(),
                                    service_category: String::new(),
                                };
                                let threat_text = if let Some(hit) =
                                    state.blacklist_matcher.match_entry(&probe)
                                {
                                    format!(
                                        "Threat lists: matched {} {} from {}",
                                        hit.kind, hit.value, hit.source
                                    )
                                } else {
                                    "Threat lists: no match".into()
                                };
                                window.set_threat_text(threat_text.into());
                            }
                            window.set_remaining_text(format!("{remaining}s").into());
                            window.set_queue_text(
                                format!("{} pending prompt(s)", prompts.len()).into(),
                            );
                            let mut active = active_firewall_prompt.borrow_mut();
                            let changed = active.as_deref() != Some(prompt.id.as_str());
                            *active = Some(prompt.id.clone());
                            drop(active);
                            if changed || !window.window().is_visible() {
                                let _ = window.show();
                            }
                        } else {
                            active_firewall_prompt.borrow_mut().take();
                            if let Some(window) = firewall_prompt_weak.upgrade()
                                && window.window().is_visible()
                            {
                                let _ = window.hide();
                            }
                        }
                    }
                    FirewallUiMessage::ThreatSyncError(error) => {
                        threat_sync_error = error;
                        if threat_sync_error.is_empty() {
                            db.log_event(
                                "security",
                                "Numeric threat firewall indicators synchronized to the daemon",
                            );
                        } else {
                            let message = format!(
                                "Firewall enforcement synchronization failed: {threat_sync_error}"
                            );
                            db.log_event("security", &message);
                            app.set_threat_firewall_status(message.into());
                        }
                    }
                    FirewallUiMessage::DnsBypassSyncError(error) => {
                        dns_bypass_sync_error = error;
                        if dns_bypass_sync_error.is_empty() {
                            db.log_event(
                                "firewall",
                                "DNS-bypass protection synchronized to the daemon",
                            );
                        } else {
                            let message = format!(
                                "DNS-bypass synchronization failed: {dns_bypass_sync_error}"
                            );
                            db.log_event("firewall", &message);
                            app.set_dns_bypass_status(message.into());
                        }
                    }
                    FirewallUiMessage::TlsStatus(Ok(status)) => {
                        firewall_ui::apply_tls_status(&app, &status);
                        {
                            let mut state = state.borrow_mut();
                            refresh_assistant_protection_checklist(&app, &mut state);
                        }
                        if status.enabled && status.ca_present && status.ca_days_remaining <= 30 {
                            // The TLS card already shows the countdown; this
                            // durable event fires at most once per day so the
                            // warning is visible without notification noise.
                            let day = epoch_millis() as i64 / 86_400_000;
                            if tls_ca_notice_day != Some(day) {
                                tls_ca_notice_day = Some(day);
                                let message = if status.ca_days_remaining < 0 {
                                    "TLS inspection local CA has expired; rotate it in the Firewall tab before relying on inspection".to_string()
                                } else {
                                    format!(
                                        "TLS inspection local CA expires in {} day(s); rotate it soon",
                                        status.ca_days_remaining
                                    )
                                };
                                db.log_event("firewall", &message);
                                if notification_pref_enabled(&db, "notify_protection") {
                                    notify_private(
                                        &db,
                                        &notifier,
                                        "tls-ca-expiry",
                                        "Space Net Monitor TLS CA",
                                        &message,
                                        "The TLS inspection local CA needs rotation",
                                    );
                                }
                            }
                        }
                    }
                    FirewallUiMessage::TlsStatus(Err(e)) => {
                        firewall_ui::clear_tls_status();
                        {
                            let mut state = state.borrow_mut();
                            refresh_assistant_protection_checklist(&app, &mut state);
                        }
                        app.set_tls_status_text("TLS inspection daemon unavailable".into());
                        app.set_tls_error_text(e.into());
                    }
                    FirewallUiMessage::Status(Err(e)) => {
                        {
                            let mut state = state.borrow_mut();
                            state.assistant_firewall_state_known = true;
                            state.assistant_firewall_status_available = false;
                            refresh_assistant_protection_checklist(&app, &mut state);
                        }
                        if !firewall_daemon_outage_notified {
                            firewall_daemon_outage_notified = true;
                            let technical_message = format!("Firewall daemon unavailable: {e}");
                            db.log_event("firewall", &technical_message);
                            if notification_pref_enabled(&db, "notify_protection") {
                                let message = firewall_ui::firewall_error_message_for_display(&e);
                                notify_private(
                                    &db,
                                    &notifier,
                                    "firewall-daemon-unavailable",
                                    "Space Net Monitor protection service",
                                    &message,
                                    "Firewall protection is unavailable",
                                );
                            }
                        }
                        app.set_firewall_status_text("Protection service unavailable".into());
                        app.set_firewall_backend_text("unknown".into());
                        app.set_firewall_error_text(
                            firewall_ui::firewall_error_message_for_display(&e).into(),
                        );
                        app.set_firewall_active(false);
                        app.set_firewall_enabled(false);
                        app.set_firewall_pending_confirmation(false);
                        if threat_sync_error.is_empty()
                            && db.get_setting("threat_firewall_enabled", "0") == "1"
                        {
                            app.set_threat_firewall_status(
                                "Threat enforcement: daemon unavailable; stored daemon policy may still apply until synchronization succeeds"
                                    .into(),
                            );
                        }
                        if dns_bypass_sync_error.is_empty()
                            && db.get_setting("dns_bypass_enabled", "0") == "1"
                        {
                            app.set_dns_bypass_status(
                                "DNS-bypass protection: daemon unavailable; stored daemon policy may still apply until synchronization succeeds"
                                    .into(),
                            );
                        }
                    }
                    FirewallUiMessage::Notice(message) => {
                        db.log_event("firewall", &message);
                        let lower = message.to_lowercase();
                        let firewall_event = lower.contains("rolled back")
                            || lower.contains("program changed")
                            || lower.contains("blocked once")
                            || lower.contains("prompt closed");
                        if firewall_event && notification_pref_enabled(&db, "notify_firewall") {
                            notify_private(
                                &db,
                                &notifier,
                                &format!("firewall-notice:{message}"),
                                "Space Net Monitor firewall",
                                &message,
                                "A firewall protection event occurred",
                            );
                        }
                        app.set_status_text(message.into());
                    }
                    FirewallUiMessage::CustomServiceAdded => {
                        app.set_firewall_custom_name("".into());
                        app.set_firewall_custom_ports("".into());
                        app.set_firewall_custom_cidr("".into());
                        app.set_firewall_custom_interface("".into());
                        app.set_firewall_custom_anyone_confirmed(false);
                    }
                    FirewallUiMessage::LanDnsSaved => {
                        app.set_firewall_lan_dns_dirty(false);
                    }
                    FirewallUiMessage::DeviceRuleSaved => {
                        app.set_firewall_device_rule_edit_id("".into());
                        app.set_firewall_device_rule_device_ref("".into());
                        app.set_firewall_device_rule_label("".into());
                        app.set_firewall_device_rule_identity("No device selected".into());
                        app.set_firewall_device_rule_mac("".into());
                        app.set_firewall_device_rule_ips("".into());
                        app.set_firewall_device_rule_scope("".into());
                        app.set_firewall_device_rule_ports("".into());
                        app.set_firewall_device_rule_interface("".into());
                        app.set_firewall_device_rule_zone_index(0);
                        app.set_firewall_device_rule_group("Devices".into());
                        app.set_firewall_device_rule_expiry_index(0);
                        app.set_firewall_device_rule_note("".into());
                        app.set_firewall_device_rule_preview("".into());
                    }
                    FirewallUiMessage::ForwardingZoneSaved => {
                        app.set_firewall_forwarding_zone_edit_id("".into());
                        app.set_firewall_forwarding_zone_name("".into());
                        app.set_firewall_forwarding_zone_interfaces("".into());
                        app.set_firewall_forwarding_zone_note("".into());
                        app.set_firewall_forwarding_zone_enabled(true);
                    }
                    FirewallUiMessage::RuleSaved => {
                        app.set_firewall_rule_edit_id("".into());
                        app.set_firewall_rule_action_index(1);
                        app.set_firewall_rule_direction_index(0);
                        app.set_firewall_rule_protocol_index(1);
                        app.set_firewall_rule_destination("".into());
                        app.set_firewall_rule_ports("".into());
                        app.set_firewall_rule_interface("".into());
                        app.set_firewall_rule_group("User rules".into());
                        app.set_firewall_rule_note("".into());
                        app.set_firewall_rule_priority_high(false);
                        app.set_firewall_rule_lifetime_index(0);
                    }
                }
            }
            let (firewall_state_known, firewall_status_available) = {
                let state = state.borrow();
                (
                    state.assistant_firewall_state_known,
                    state.assistant_firewall_status_available,
                )
            };
            let firewall_signature = firewall_state_known.then(|| {
                let hash = if firewall_status_available {
                    firewall_ui::last_firewall_review_signature().unwrap_or(0)
                } else {
                    0
                };
                (firewall_status_available, hash)
            });
            if let Some(signature) = firewall_signature {
                let changed = {
                    let mut state = state.borrow_mut();
                    if state.assistant_firewall_signature == Some(signature) {
                        false
                    } else {
                        state.assistant_firewall_signature = Some(signature);
                        true
                    }
                };
                if changed {
                    let mut state = state.borrow_mut();
                    queue_assistant_review(
                        &mut state,
                        &assistant_tx,
                        assistant::ui_glue::AssistantReviewTrigger::FirewallState,
                    );
                }
            }
            let mut adblock_messages = Vec::new();
            while let Ok(message) = adblock_rx.try_recv() {
                adblock_messages.push(message);
            }
            for message in adblock_messages {
                match message {
                    AdblockUiMessage::ServiceInstallState(installed) => {
                        app.set_daemon_service_install_state_known(true);
                        app.set_daemon_service_installed(installed);
                        app.set_protection_service_state_hint_text(
                            protection_service_state_hint(true, installed).into(),
                        );
                    }
                    AdblockUiMessage::ServiceActionNotice(message) => {
                        db.log_event("adblock", &message);
                        app.set_adblock_notice_text(message.clone().into());
                        app.set_adblock_installing(false);
                        app.set_adblock_uninstalling(false);
                        app.set_status_text(message.into());
                    }
                    AdblockUiMessage::Status(Ok(status)) => {
                        adblock_daemon_outage_notified = false;
                        let load_personal = !adblock_personal_loaded;
                        let mut app_state = state.borrow_mut();
                        app_state.assistant_adblock_state_known = true;
                        app_state.assistant_adblock_status_available = true;
                        apply_adblock_status(&app, &status, load_personal, Some(&mut app_state));
                        let assistant_learn_enabled = app_state.assistant_learn_enabled;
                        app_state
                            .assistant_daily_counter_ingest
                            .observe_adblock_status(&status, assistant_learn_enabled);
                        let _ = app_state
                            .assistant_daily_counter_ingest
                            .flush_if_due(&db, assistant::network_history::now_unix_ms());
                        refresh_assistant_protection_checklist(&app, &mut app_state);
                        drop(app_state);
                        let dns_error = status.encrypted_dns_status.last_error.clone();
                        if status.encrypted_dns.enabled && !dns_error.is_empty() {
                            if !encrypted_dns_outage_notified {
                                encrypted_dns_outage_notified = true;
                                let message = format!("Encrypted DNS unreachable: {dns_error}");
                                db.log_event("adblock", &message);
                                if notification_pref_enabled(&db, "notify_dns") {
                                    notify_private(
                                        &db,
                                        &notifier,
                                        "encrypted-dns-outage",
                                        "Space Net Monitor encrypted DNS",
                                        &message,
                                        "Encrypted DNS is unreachable",
                                    );
                                }
                            }
                        } else {
                            encrypted_dns_outage_notified = false;
                        }
                        let current_queries = status
                            .recent_queries
                            .iter()
                            .map(|query| {
                                format!(
                                    "{}:{}:{}",
                                    query.time_unix_ms, query.name, query.query_type
                                )
                            })
                            .collect::<HashSet<_>>();
                        if adblock_queries_initialized {
                            for query in &status.recent_queries {
                                let query_key = format!(
                                    "{}:{}:{}",
                                    query.time_unix_ms, query.name, query.query_type
                                );
                                if seen_adblock_queries.contains(&query_key)
                                    || query.result != "blocked"
                                    || !notification_pref_enabled(&db, "notify_malware")
                                {
                                    continue;
                                }
                                let list = query.list_id.and_then(|id| {
                                    status.lists.iter().find(|list| list.list_id == id)
                                });
                                let classification = list
                                    .map(|list| {
                                        format!("{} {}", list.name, list.category).to_lowercase()
                                    })
                                    .unwrap_or_default();
                                let harmful =
                                    ["malware", "phishing", "scam", "c2", "security", "threat"]
                                        .iter()
                                        .any(|term| classification.contains(term));
                                if !harmful {
                                    continue;
                                }
                                let kind = if classification.contains("phishing") {
                                    "phishing"
                                } else {
                                    "malware"
                                };
                                let requester = query.client_process_name.as_deref().map_or_else(
                                    || "this machine".to_string(),
                                    |name| {
                                        let state = state.borrow();
                                        catalog_process_notification_label(
                                            &state,
                                            query.client_pid.unwrap_or_default(),
                                            name,
                                            query.client_exe.as_deref().unwrap_or_default(),
                                        )
                                    },
                                );
                                let list_text = list
                                    .map(|list| {
                                        format!(
                                            " by adblock list \"{}\" ({}){}",
                                            list.name,
                                            list.category,
                                            query
                                                .matched_pattern
                                                .as_ref()
                                                .map(|pattern| format!(", pattern {pattern}"))
                                                .unwrap_or_default()
                                        )
                                    })
                                    .unwrap_or_else(|| {
                                        " by adblock protection (exact list unavailable)"
                                            .to_string()
                                    });
                                let message = format!(
                                    "Blocked {kind} domain {} requested by {}{}",
                                    query.name, requester, list_text
                                );
                                if notify_private(
                                    &db,
                                    &notifier,
                                    &harmful_domain_notification_key(&query.name),
                                    "Space Net Monitor malware or phishing block",
                                    &message,
                                    "A malware or phishing domain was blocked",
                                ) {
                                    db.log_event("adblock", &message);
                                }
                            }
                        } else {
                            adblock_queries_initialized = true;
                        }
                        seen_adblock_queries = current_queries;
                        if notification_pref_enabled(&db, "notify_ads_summary") {
                            let now_local = time::OffsetDateTime::now_local()
                                .unwrap_or_else(|_| time::OffsetDateTime::now_utc());
                            let today = now_local.date().to_string();
                            if db.get_setting("last_ads_summary_date", "") != today
                                && now_local.hour() >= 20
                            {
                                let message = format!(
                                    "{} ads and trackers blocked today",
                                    status.stats.blocked_total
                                );
                                if notify_private(
                                    &db,
                                    &notifier,
                                    "adblock-daily-summary",
                                    "Space Net Monitor adblock summary",
                                    &message,
                                    "The daily adblock summary is available",
                                ) {
                                    db.log_event("adblock", &message);
                                    db.set_setting("last_ads_summary_date", &today);
                                }
                            }
                        }
                        if protection_states_initialized
                            && last_adblock_enabled
                            && !status.enabled
                            && notification_pref_enabled(&db, "notify_protection")
                            && notify_private(
                                &db,
                                &notifier,
                                "protection-adblock-off",
                                "Space Net Monitor protection is not running",
                                "Adblock protection is off",
                                "Adblock protection is off",
                            )
                        {
                            db.log_event("adblock", "Adblock protection is off");
                        }
                        last_adblock_enabled = status.enabled;
                        protection_states_initialized = true;
                        app.set_adblock_daemon_available(true);
                        adblock_personal_loaded = true;
                        app.set_status_text("Adblock daemon status updated".into());
                    }
                    AdblockUiMessage::Status(Err(e)) => {
                        {
                            let mut state = state.borrow_mut();
                            state.assistant_adblock_state_known = true;
                            state.assistant_adblock_status_available = false;
                            refresh_assistant_protection_checklist(&app, &mut state);
                        }
                        if !adblock_daemon_outage_notified {
                            adblock_daemon_outage_notified = true;
                            let message = format!("Adblock daemon unavailable: {e}");
                            db.log_event("adblock", &message);
                            if notification_pref_enabled(&db, "notify_protection") {
                                notify_private(
                                    &db,
                                    &notifier,
                                    "adblock-daemon-unavailable",
                                    "Space Net Monitor protection is not running",
                                    &message,
                                    "Adblock protection is not running",
                                );
                            }
                        }
                        app.set_adblock_status_text("Daemon unavailable".into());
                        app.set_adblock_error_text(e.clone().into());
                        app.set_adblock_running(false);
                        app.set_adblock_daemon_available(false);
                        refresh_suggested_adblock_rows(&app);
                    }
                    AdblockUiMessage::Test(Ok(result)) => {
                        let detail = match (result.matched_pattern, result.list_id) {
                            (Some(pattern), Some(list)) => {
                                format!("{} — matched {pattern} in list {list}", result.decision)
                            }
                            _ => result.decision.clone(),
                        };
                        app.set_adblock_test_result(detail.into());
                    }
                    AdblockUiMessage::Test(Err(e)) => {
                        app.set_adblock_test_result(format!("test failed: {e}").into());
                    }
                    AdblockUiMessage::EncryptedTest(message) => {
                        app.set_adblock_encrypted_test_result_text(message.into());
                    }
                    AdblockUiMessage::PersonalImported(allow, content) => {
                        if allow {
                            app.set_adblock_allow_text(content.into());
                        } else {
                            app.set_adblock_block_text(content.into());
                        }
                    }
                    AdblockUiMessage::ListUpdateFailed(name, error) => {
                        let message =
                            format!("{name} could not update. Previous version in use. {error}");
                        db.log_event("adblock", &message);
                        if notification_pref_enabled(&db, "notify_list_update_failed") {
                            notify_private(
                                &db,
                                &notifier,
                                &adblock_list_update_failed_key(&name),
                                "Space Net Monitor list update failed",
                                &message,
                                "An adblock list could not update; the previous version remains in use",
                            );
                        }
                        app.set_adblock_notice_text(message.clone().into());
                        app.set_adblock_installing(false);
                        app.set_status_text(message.into());
                    }
                    AdblockUiMessage::ListUpdateSummary(message) => {
                        db.log_event("adblock", &message);
                        app.set_adblock_notice_text(message.clone().into());
                        app.set_adblock_installing(false);
                        app.set_status_text(message.into());
                    }
                    AdblockUiMessage::Notice(message) => {
                        db.log_event("adblock", &message);
                        let lower = message.to_lowercase();
                        let pause_resume = lower.contains("paused") || lower.contains("resumed");
                        let update_failed = lower.contains("could not update adblock list");
                        let (enabled, title, private) = if pause_resume {
                            (
                                notification_pref_enabled(&db, "notify_adblock_pause"),
                                "Space Net Monitor adblock state",
                                "Adblock pause state changed",
                            )
                        } else if update_failed {
                            (
                                notification_pref_enabled(&db, "notify_list_update_failed"),
                                "Space Net Monitor list update failed",
                                "An adblock list could not update; the previous version remains in use",
                            )
                        } else {
                            (
                                notification_pref_enabled(&db, "notify_adblock")
                                    && (lower.contains("could not update")
                                        || lower.contains("update failed")),
                                "Space Net Monitor adblock",
                                "An adblock protection event occurred",
                            )
                        };
                        if enabled {
                            let notification_message = if update_failed {
                                format!("{message}. Previous version remains in use")
                            } else {
                                message.clone()
                            };
                            notify_private(
                                &db,
                                &notifier,
                                &format!("adblock-notice:{message}"),
                                title,
                                &notification_message,
                                private,
                            );
                        }
                        app.set_adblock_notice_text(message.clone().into());
                        app.set_adblock_installing(false);
                        app.set_status_text(message.into());
                    }
                    AdblockUiMessage::UpdatesFinished(succeeded) => {
                        if succeeded {
                            db.set_setting("last_adblock_update", &now_unix().to_string());
                            db.set_setting("next_adblock_update", "0");
                        } else {
                            db.set_setting(
                                "next_adblock_update",
                                &(now_unix() + 15 * 60).to_string(),
                            );
                        }
                    }
                }
            }
            let (adblock_state_known, adblock_status_available) = {
                let state = state.borrow();
                (
                    state.assistant_adblock_state_known,
                    state.assistant_adblock_status_available,
                )
            };
            let adblock_hash = if adblock_status_available {
                LAST_ADBLOCK_STATUS.lock().ok().and_then(|status| {
                    status
                        .as_ref()
                        .map(assistant::ui_glue::adblock_review_signature)
                })
            } else {
                None
            };
            let adblock_signature =
                adblock_state_known.then(|| (adblock_status_available, adblock_hash.unwrap_or(0)));
            if let Some(signature) = adblock_signature {
                let changed = {
                    let mut state = state.borrow_mut();
                    if state.assistant_adblock_signature == Some(signature) {
                        false
                    } else {
                        state.assistant_adblock_signature = Some(signature);
                        true
                    }
                };
                if changed {
                    let mut state = state.borrow_mut();
                    queue_assistant_review(
                        &mut state,
                        &assistant_tx,
                        assistant::ui_glue::AssistantReviewTrigger::AdblockState,
                    );
                }
            }
            let mut latest = None;
            while let Ok(snapshot) = snapshot_rx.try_recv() {
                latest = Some(snapshot);
            }
            if let Some(snapshot) = latest {
                let mut state = state.borrow_mut();
                crate::capture::update_socket_map(&state.capture_state, &snapshot.rows);
                let mdns_inventory = std::sync::Arc::clone(&state.mdns_inventory);
                let mut rows = snapshot.rows;
                crate::capture::apply_passive_dns_names(&mut rows, &state.capture_state);
                crate::capture::apply_capture_hostnames(&mut rows, &state.capture_state);
                crate::mdns::apply_mdns_connection_names(&mut rows, &mdns_inventory);
                scorecard::refresh_outbound_initiation_evidence(
                    &mut state.outbound_initiations,
                    &rows,
                );
                let mdns_evidence = network::mdns_evidence(&mdns_inventory);
                let active_evidence = state.lan_discovery.evidence_snapshot();
                let inventory_signature = network_inventory_signature(
                    &snapshot.neighbor_entries,
                    &snapshot.gateways,
                    &snapshot.interfaces,
                    &mdns_evidence,
                    active_evidence.as_slice(),
                );
                let now = now_unix();
                if inventory_signature != state.network_inventory_signature
                    || now.saturating_sub(state.network_inventory_persisted_at) >= 60
                {
                    let retention = network::discovery::retention_days(&db);
                    state.userdb.prune_offline_network_devices(retention, now);
                    let prior_devices = state.userdb.network_devices();
                    let inventory = network::build_inventory_with_active(
                        &snapshot.neighbor_entries,
                        &snapshot.gateways,
                        &snapshot.interfaces,
                        &mdns_evidence,
                        active_evidence.as_slice(),
                        &prior_devices,
                        now,
                    );
                    state.network_devices = inventory.devices.clone();
                    state.network_inventory = Some(inventory.clone());
                    assistant::network_history::observe_network_inventory(
                        &mut state.assistant_network_history_ingest,
                        &db,
                        &inventory,
                        now.saturating_mul(1000),
                    );
                    assistant::network_history::flush_if_due(
                        &mut state.assistant_network_history_ingest,
                        &db,
                        now.saturating_mul(1000),
                    );
                    let _ = state
                        .assistant_daily_counter_ingest
                        .flush_if_due(&db, now.saturating_mul(1000));
                    {
                        let state = &mut *state;
                        prune_network_graph_manual_positions(
                            &mut state.network_graph_manual_positions,
                            &state.network_devices,
                        );
                    }
                    if network_device_notifications_enabled(&db) {
                        let join_events = state.network_device_joins.observe_inventory(&inventory);
                        for event in join_events {
                            let message =
                                network::notifications::inventory_join_event_text(&event.device);
                            db.log_event("intelligence", &message);
                            if event.notification_candidate
                                && notify_private(
                                    &db,
                                    &notifier,
                                    &event.key,
                                    "Space Net Monitor new LAN device",
                                    &message,
                                    network::notifications::NETWORK_DEVICE_JOIN_HIDDEN_MESSAGE,
                                )
                            {
                                state
                                    .network_device_joins
                                    .mark_notification_sent(&event.key);
                            }
                        }
                    }
                    let persist_devices = inventory
                        .devices
                        .iter()
                        .filter(|device| {
                            inventory.observed_ids.binary_search(&device.id).is_ok()
                                || (!device.online
                                    && prior_devices
                                        .iter()
                                        .any(|prior| prior.id == device.id && prior.online))
                        })
                        .cloned()
                        .collect::<Vec<_>>();
                    state.userdb.upsert_network_devices(&persist_devices);
                    state.network_inventory_signature = inventory_signature;
                    state.network_inventory_persisted_at = now;
                }
                detect_events(&mut state, &rows, &db, &notifier);
                for anomaly in crate::capture::drain_anomalies(&state.capture_state) {
                    db.log_event("anomaly", &anomaly);
                    if notification_pref_enabled(&db, "notify_malware") {
                        let key = format!("anomaly:{anomaly}");
                        let _ = notify_private(
                            &db,
                            &notifier,
                            &key,
                            "Space Net Monitor anomaly",
                            &anomaly,
                            "A network anomaly was detected",
                        );
                    }
                }
                update_connection_activity(&mut state, &rows);
                {
                    let state_ref = &mut *state;
                    let learn_enabled = state_ref.assistant_learn_enabled;
                    let activity = &state_ref.activity;
                    let rolling_windows = &mut state_ref.assistant_rolling_windows;
                    assistant::rolling_windows::observe_connections(
                        rolling_windows,
                        rows.values(),
                        learn_enabled,
                        |key| {
                            activity
                                .peek(key)
                                .map(|item| instant_to_unix(item.first_seen))
                        },
                        now.saturating_mul(1000),
                    );
                }
                state.rows = rows;
                state.interfaces = snapshot.interfaces;
                state.lan_devices = snapshot.lan_devices;
                crate::mdns::merge_lan_devices(&mut state.lan_devices, &mdns_inventory);
                push_history(&mut state.history, snapshot.rx_rate, snapshot.tx_rate);
                persist_history_if_due(&mut state, &db);
                state.snapshot_counter = state.snapshot_counter.wrapping_add(1);
                let background_icons_ready = icons::background_icons_ready();
                if background_icons_ready && !state.background_icons_ready {
                    // Linux icon/theme indexing completes asynchronously. Rebuild
                    // row models once when it becomes ready instead of waiting for
                    // the coarse five-snapshot table refresh.
                    state.force_render = true;
                }
                state.background_icons_ready = background_icons_ready;
                if !window_visible {
                    // Hidden-to-tray operation must not rebuild window models,
                    // hash the rendered rows, or repaint invisible charts once
                    // per collector tick. Keep the tiny tray icon/state fresh
                    // and force one rebuild when the window becomes visible again.
                    state.force_render = true;
                    refresh_tray_protection_state();
                    tray.update(&state.history);
                } else {
                    let bandwidth_text = format!(
                        "▼ {}   ▲ {}",
                        fmt_rate(snapshot.rx_rate),
                        fmt_rate(snapshot.tx_rate)
                    );
                    if app.get_bandwidth_text().as_str() != bandwidth_text.as_str() {
                        app.set_bandwidth_text(bandwidth_text.into());
                    }
                    let download_text = format!("▼ {}", fmt_rate(snapshot.rx_rate));
                    if app.get_download_text().as_str() != download_text.as_str() {
                        app.set_download_text(download_text.into());
                    }
                    let upload_text = format!("▲ {}", fmt_rate(snapshot.tx_rate));
                    if app.get_upload_text().as_str() != upload_text.as_str() {
                        app.set_upload_text(upload_text.into());
                    }
                    let signature = render_signature(&state);
                    let structural_change = signature != state.last_render_signature;
                    if structural_change
                        || state.force_render
                        || state.snapshot_counter.is_multiple_of(5)
                    {
                        state.force_render = false;
                        state.last_render_signature = signature;
                        render(&app, &mut state, &db, &tray, &panel);
                    } else {
                        // Light refresh: live chart and rate readouts update every
                        // tick, but the expensive table/model rebuild only runs on
                        // structural change or every fifth collector snapshot.
                        let chart_range_index = db
                            .get_setting("chart_range_index", "0")
                            .parse::<i32>()
                            .unwrap_or(0)
                            .clamp(0, 3);
                        let chart_history = if chart_range_index > 0 {
                            Cow::Owned(longterm_chart_history(&db, chart_range_index))
                        } else {
                            chart_visible_history(&state)
                        };
                        publish_chart_if_changed(
                            &app,
                            &panel,
                            &state.chart_visual_signature,
                            chart_history.as_ref(),
                        );
                        let panel_bandwidth = app.get_bandwidth_text();
                        if panel.get_bandwidth_text().as_str() != panel_bandwidth.as_str() {
                            panel.set_bandwidth_text(panel_bandwidth);
                        }
                        let panel_download = app
                            .get_download_text()
                            .trim_start_matches('▼')
                            .trim()
                            .to_string();
                        if panel.get_download_rate_text().as_str() != panel_download.as_str() {
                            panel.set_download_rate_text(panel_download.into());
                        }
                        let panel_upload = app
                            .get_upload_text()
                            .trim_start_matches('▲')
                            .trim()
                            .to_string();
                        if panel.get_upload_rate_text().as_str() != panel_upload.as_str() {
                            panel.set_upload_rate_text(panel_upload.into());
                        }
                        refresh_tray_protection_state();
                        tray.update(&state.history);
                    }
                }
            }
            let assistant_reset_expired = {
                let state = state.borrow();
                app.get_assistant_reset_confirm()
                    && state.assistant_reset_clicked_at.is_some_and(|at| {
                        std::time::Instant::now().duration_since(at) > Duration::from_secs(6)
                    })
            };
            if assistant_reset_expired {
                let mut state = state.borrow_mut();
                state.assistant_reset_clicked_at = None;
                app.set_assistant_reset_confirm(false);
                app.set_assistant_settings_status_text(
                    "Assistant reset confirmation expired; no assistant data was erased.".into(),
                );
            }
            let assistant_clear_expired = {
                let state = state.borrow();
                app.get_assistant_clear_learned_confirm()
                    && state.assistant_clear_learned_clicked_at.is_some_and(|at| {
                        std::time::Instant::now().duration_since(at) > Duration::from_secs(6)
                    })
            };
            if assistant_clear_expired {
                let mut state = state.borrow_mut();
                state.assistant_clear_learned_clicked_at = None;
                app.set_assistant_clear_learned_confirm(false);
                app.set_assistant_settings_status_text(
                    "Clear learned-data confirmation expired; no assistant data was erased.".into(),
                );
            }
            let assistant_maintenance_day = now_unix().div_euclid(86_400);
            let assistant_maintenance_due = {
                let state = state.borrow();
                state.assistant_maintain_day != assistant_maintenance_day
            };
            if assistant_maintenance_due {
                if let Err(error) = assistant::store::maintain_local_data(&db, now_unix()) {
                    db.log_event(
                        "assistant",
                        &format!("Could not prune assistant local data: {error}"),
                    );
                }
                state.borrow_mut().assistant_maintain_day = assistant_maintenance_day;
                if app.get_current_tab() == 9 && app.get_settings_category() == 7 {
                    refresh_assistant_local_data_status(&app, &db);
                }
            }
            let due_assistant_trigger = {
                let mut state = state.borrow_mut();
                state
                    .assistant_throttle
                    .pending_trigger_if_due(std::time::Instant::now())
            };
            if let Some(trigger) = due_assistant_trigger {
                let mut state = state.borrow_mut();
                send_assistant_review(&mut state, &assistant_tx, trigger);
            }
        }
    };
    let process_ui_events = Rc::new(RefCell::new(process_ui_events));
    app.on_ui_wakeup({
        let process_ui_events = Rc::clone(&process_ui_events);
        move || {
            let profiling = snm_app::profile::phase_enabled();
            let started = snm_app::profile::start(profiling);
            (process_ui_events.borrow_mut())();
            if profiling {
                eprintln!(
                    "profile ts_unix_ms={} subject=ui-drain trigger=event total_us={} frames={}",
                    snm_app::profile::unix_millis(),
                    snm_app::profile::micros_since(started),
                    profile_render_frames_delta()
                );
            }
        }
    });
    // Channel events invoke `ui_wakeup` directly. This ten-second timer is only
    // housekeeping for hour/day-granularity update schedules and time-dependent
    // prompt/notification state that have no operating-system event source. It
    // replaces the former fixed 150 ms drain loop; visible rendering is driven
    // by collector/status messages rather than this timer.
    let timer = Timer::default();
    timer.start(TimerMode::Repeated, Duration::from_secs(10), {
        let process_ui_events = Rc::clone(&process_ui_events);
        move || {
            let profiling = snm_app::profile::phase_enabled();
            let started = snm_app::profile::start(profiling);
            (process_ui_events.borrow_mut())();
            if profiling {
                eprintln!(
                    "profile ts_unix_ms={} subject=ui-drain trigger=housekeeping total_us={} frames={}",
                    snm_app::profile::unix_millis(),
                    snm_app::profile::micros_since(started),
                    profile_render_frames_delta()
                );
            }
        }
    });

    {
        let mut state = state.borrow_mut();
        load_persisted_history(&mut state, &db);
    }

    {
        let needs_geo =
            !state.borrow().geo.country_available() || !state.borrow().geo.asn_available();
        if needs_geo && db.get_setting("geo_auto_downloaded", "0") != "1" {
            app.set_status_text("Downloading default DB-IP Lite GeoIP/ASN databases…".into());
            let tx = geo_tx.clone();
            std::thread::spawn(move || {
                let _ = tx.send(crate::geo::download_dbip_databases());
            });
        }
    }

    {
        let mut state = state.borrow_mut();
        render(&app, &mut state, &db, &tray, &tray_panel);
        queue_assistant_review(
            &mut state,
            &assistant_tx,
            assistant::ui_glue::AssistantReviewTrigger::Startup,
        );
        refresh_assistant_panel(&app, &mut state);
    }
    // Let the first visible startup render and worker startup work reach the
    // event loop before the one-shot Scorecard resource warm-up. The delay is
    // fixed and single-shot: it is not a polling loop, and if the Scorecard is
    // never opened the bounded read-only work simply becomes unused cache warmth.
    Timer::single_shot(Duration::from_millis(1500), {
        let scorecard_tx = scorecard_tx.clone();
        move || {
            icons::prepare_icon_index_async();
            submit_scorecard_resource_warmup(&scorecard_tx);
        }
    });
    app.show()?;
    #[cfg(test)]
    cov05_tests::exercise_main_ui_before_event_loop(
        &app,
        &tray,
        &tray_panel,
        &tray_menu,
        &firewall_prompt_window,
        &state,
        &cov05_snapshot_event_tx,
        &cov05_security_event_tx,
        &cov05_adblock_event_tx,
        &cov05_firewall_event_tx,
        &cov05_geo_event_tx,
        &cov05_scorecard_event_tx,
        &cov05_assistant_event_tx,
        &cov05_catalog_event_tx,
        &cov05_blacklist_snapshot_event_tx,
        &cov05_network_graph_layout_event_tx,
        &cov05_identity_result_event_tx,
        &cov05_metadata_result_event_tx,
    );
    // The StatusNotifier item is not a Slint SystemTrayIcon, so Slint cannot
    // use it as a reason to keep the event loop alive while every window is hidden.
    slint::run_event_loop_until_quit()?;
    drop(timer);
    {
        let mut state = state.borrow_mut();
        scorecard::flush_on_exit(&mut state.scorecard_ingest, &db);
        assistant::baseline::flush_on_exit(&mut state.assistant_baseline_ingest, &db);
        assistant::network_history::flush_on_exit(
            &mut state.assistant_network_history_ingest,
            &db,
            assistant::network_history::now_unix_ms(),
        );
        let _ = state
            .assistant_daily_counter_ingest
            .flush(&db, assistant::network_history::now_unix_ms());
        let _ = assistant::status_history::flush_status_history_now(
            &db,
            assistant::status_history::now_unix_ms(),
        );
    }
    Ok(())
}

struct ScoreDetailsPresentation {
    rows: Vec<DetailRow>,
    attention_first: bool,
    score_visible: bool,
    decision: i32,
    assistant_case_id: String,
}

struct ObservedProgramIdentity {
    program: String,
    program_sha256: Option<String>,
    script: Option<String>,
    script_sha256: Option<String>,
}

struct FirewallRuleCreationSpec {
    allow: bool,
    destination: Option<String>,
    any_port: bool,
    lifetime: snm_core::RuleLifetime,
    origin: String,
}

#[derive(Clone, Default)]
struct ConnectionObservation {
    first_seen: String,
    last_seen: String,
    active_minutes: usize,
    measurement: String,
}

#[derive(Clone, Default)]
struct CatalogPresentation {
    rows: Vec<DetailRow>,
    item_key: String,
    identifiers: String,
    note: String,
    has_match: bool,
    has_overrides: bool,
    edit_display_name: String,
    edit_category: String,
    edit_summary: String,
    edit_description: String,
    kind: String,
    platform: String,
}

type ModelCacheMap =
    std::collections::HashMap<(std::any::TypeId, &'static str), std::rc::Rc<dyn std::any::Any>>;

thread_local! {
    static MODEL_CACHE: std::cell::RefCell<ModelCacheMap> = std::cell::RefCell::new(ModelCacheMap::new());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_connection() -> Connection {
        Connection {
            key: "test".into(),
            app: "Firefox".into(),
            exe: "/usr/lib/firefox/firefox".into(),
            pid: 1234,
            proto: "TCP".into(),
            local_ip: "192.168.1.10".into(),
            local_port: 51234,
            remote_ip: "93.184.216.34".into(),
            remote_port: 443,
            remote_host: "example.com".into(),
            state: "ESTABLISHED".into(),
            is_local: false,
            service: "https".into(),
            service_category: "web".into(),
        }
    }

    fn encrypted_status_for_test(
        config: EncryptedDnsConfig,
        runtime: snm_core::EncryptedDnsRuntimeStatus,
    ) -> snm_core::AdblockStatus {
        snm_core::AdblockStatus {
            enabled: true,
            resolver_running: true,
            paused_until_unix_ms: 0,
            listen_port: 53,
            bound_addresses: vec!["127.0.0.1:53".into()],
            upstreams: vec!["192.0.2.53:53".into()],
            blocked_answer: "zero".into(),
            query_log_mode: "full".into(),
            encrypted_dns: config,
            encrypted_dns_status: runtime,
            lan_dns: Default::default(),
            domain_rule_count: 0,
            network_rule_count: 0,
            unsupported_lines: 0,
            lists: Vec::new(),
            stats: Default::default(),
            recent_queries: Vec::new(),
            personal_allow_content: String::new(),
            personal_block_content: String::new(),
            last_error: None,
        }
    }

    #[test]
    fn dt29_protection_checklist_golden_slint_property_values() {
        let firewall = snm_core::FirewallDaemonStatus {
            enabled: true,
            active: true,
            input_policy: "drop".into(),
            mode: "silent_deny".into(),
            threat_firewall_enabled: true,
            threat_firewall_active: true,
            threat_firewall_indicators: 1,
            ..Default::default()
        };
        let adblock = encrypted_status_for_test(
            EncryptedDnsConfig {
                enabled: true,
                ..Default::default()
            },
            snm_core::EncryptedDnsRuntimeStatus {
                active: true,
                ..Default::default()
            },
        );
        let tls = running_tls_status(snm_core::TlsInspectionConfig {
            enabled: true,
            ..Default::default()
        });
        let rows =
            assistant::evaluate_protection_checklist(Some(&firewall), Some(&adblock), Some(&tls));
        let ui_rows = assistant_protection_ui_rows(&rows);
        let mut actual = format!(
            "title_key={}\ntitle={}\n",
            assistant::protection_checklist::TITLE_KEY,
            assistant::checklist_text(assistant::protection_checklist::TITLE_KEY)
                .expect("checklist title is registered")
        );
        for (index, row) in ui_rows.iter().enumerate() {
            actual.push_str(&format!(
                "row={}\nrow_key={}\nlabel_key={}\nlabel={}\nstate_key={}\nstate={}\nstate_rank={}\naction_key={}\naction={}\nnavigation={}\n",
                index + 1,
                row.row_key,
                row.label_key,
                row.label,
                row.state_key,
                row.state_label,
                row.state_rank,
                row.action_key,
                row.action_label,
                row.navigation_key,
            ));
        }
        assert_eq!(
            actual,
            include_str!("../../../.devin/dt29-protection-checklist-golden.txt")
        );
    }

    #[test]
    fn connection_model_cap_retains_bounded_rows_with_explicit_overflow() {
        let row = ConnRow {
            key: "row".into(),
            label: "row".into(),
            proto: "".into(),
            local: "".into(),
            ip: "".into(),
            port: "".into(),
            service: "".into(),
            country: "".into(),
            asn: "".into(),
            state: "".into(),
            depth: 0,
            is_group: false,
            group_kind: -1,
            expanded: false,
            count: 0,
            tone: 0,
            selected: false,
            icon: icons::letter_tile_icon("row"),
            category_icon: icons::category_icon("other"),
        };
        let mut rows = vec![row; CONNECTION_MODEL_ROWS + 3];
        let mut visible = vec![
            VisibleConn {
                is_group: false,
                key: "row".into(),
                app: String::new(),
                group_kind: -1,
                conn: None,
            };
            CONNECTION_MODEL_ROWS + 3
        ];
        cap_connection_model_rows(&mut rows, &mut visible);
        assert_eq!(rows.len(), CONNECTION_MODEL_ROWS);
        assert_eq!(visible.len(), CONNECTION_MODEL_ROWS);
        assert!(rows.last().is_some_and(|row| row.service == "memory cap"));
        assert!(
            rows.last()
                .is_some_and(|row| row.label.contains("4 row(s) hidden"))
        );
    }

    #[test]
    fn application_model_cap_retains_bounded_rows_with_explicit_overflow() {
        let row = AppRow {
            app: "row".into(),
            conns: "".into(),
            dests: "".into(),
            ports: "".into(),
            volume: "".into(),
            selected: false,
            icon: icons::letter_tile_icon("row"),
            is_child: false,
            expandable: false,
            expanded: false,
        };
        let mut rows = vec![row; APP_MODEL_ROWS + 3];
        let mut visible = vec!["row".to_string(); APP_MODEL_ROWS + 3];
        cap_app_model_rows(&mut rows, &mut visible);
        assert_eq!(rows.len(), APP_MODEL_ROWS);
        assert_eq!(visible.len(), APP_MODEL_ROWS);
        assert!(rows.last().is_some_and(|row| row.ports == "memory cap"));
        assert!(
            rows.last()
                .is_some_and(|row| row.app.contains("4 row(s) hidden"))
        );
        assert_eq!(
            visible.last().map(String::as_str),
            Some(APP_MODEL_OVERFLOW_ENTRY)
        );
    }

    #[test]
    fn network_graph_manual_positions_are_pruned_with_device_retention() {
        let position = network::graph::GraphPosition { x: 10.0, y: 20.0 };
        let mut positions = BTreeMap::from([
            ("active".to_string(), position),
            ("stale".to_string(), position),
            (network::graph::INTERNET_NODE_ID.to_string(), position),
        ]);
        let devices = vec![network::NetworkDevice {
            id: "active".into(),
            ..Default::default()
        }];
        prune_network_graph_manual_positions(&mut positions, &devices);
        assert!(positions.contains_key("active"));
        assert!(positions.contains_key(network::graph::INTERNET_NODE_ID));
        assert!(!positions.contains_key("stale"));
    }

    #[test]
    fn icon_settings_have_safe_defaults_and_persisted_values() {
        let db = Db::open_in_memory().expect("in-memory settings db");
        let defaults = icon_preferences_from_db(&db);
        assert!(!defaults.prefer_builtin);
        assert!(defaults.show_brand_logos);

        db.set_setting("prefer_builtin_icons", "1");
        db.set_setting("show_brand_logos", "0");
        let stored = icon_preferences_from_db(&db);
        assert!(stored.prefer_builtin);
        assert!(!stored.show_brand_logos);

        db.set_setting("prefer_builtin_icons", "0");
        db.set_setting("show_brand_logos", "1");
        let restored = icon_preferences_from_db(&db);
        assert!(!restored.prefer_builtin);
        assert!(restored.show_brand_logos);
    }

    #[test]
    fn search_tokens_are_specific_and_composable() {
        let conn = test_connection();
        assert!(matches_filter(
            &conn,
            "app:firefox host:example port:443 proto:tcp"
        ));
        assert!(matches_filter(
            &conn,
            "service:https pid:1234 path:/usr/lib"
        ));
        assert!(!matches_filter(&conn, "app:firefox host:other"));
        assert!(matches_filter(&conn, "firefox example.com"));
        let mut keyed = conn.clone();
        keyed.app = "Firefox Web".into();
        keyed.exe = "/usr/lib/firefox/firefox-bin".into();
        assert!(matches_filter(&keyed, "app:firefox-bin"));
    }

    #[test]
    fn host_filter_accepts_scorecard_network_keys() {
        let mut conn = test_connection();
        conn.remote_host = "-".into();
        conn.remote_ip = "203.0.113.44".into();
        assert!(matches_filter(&conn, "host:203.0.113.0/24"));
        assert!(!matches_filter(&conn, "host:203.0.114.0/24"));
        conn.remote_ip = "2001:db8:abcd::44".into();
        assert!(matches_filter(&conn, "host:2001:db8:abcd::/48"));
    }

    #[test]
    fn csv_values_are_escaped() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
    }
    #[test]
    fn tray_popover_is_above_bottom_anchor_and_below_top_anchor() {
        let (_, bottom_y) = tray_popover_position(tray::TrayAnchor::new(1000.0, 1048.0), 1.0);
        assert_eq!(bottom_y, 394);
        let (_, top_y) = tray_popover_position(tray::TrayAnchor::new(1000.0, 22.0), 1.0);
        assert_eq!(top_y, 36);
    }

    #[test]
    fn tray_popover_is_clamped_to_work_area() {
        let mut anchor = tray::TrayAnchor::new(1880.0, 1056.0);
        anchor.screen = Some((0.0, 0.0, 1920.0, 1032.0));
        assert_eq!(tray_popover_position(anchor, 1.0), (1484, 386));

        anchor.y = 24.0;
        anchor.screen = Some((0.0, 48.0, 1920.0, 1032.0));
        assert_eq!(tray_popover_position(anchor, 1.0), (1484, 54));
    }

    #[test]
    fn encrypted_dns_test_result_message_preserves_explicit_daemon_outcomes() {
        let skipped = Ok(
            "Encrypted DNS test not run: captive-portal mode is using plaintext network DNS"
                .to_string(),
        );
        assert_eq!(
            encrypted_dns_test_result_message(&skipped),
            skipped.as_ref().unwrap().as_str()
        );

        let fallback = Ok(
            "Encrypted DNS test used explicit plaintext fallback: plaintext fallback answered in 12 ms"
                .to_string(),
        );
        assert_eq!(
            encrypted_dns_test_result_message(&fallback),
            fallback.as_ref().unwrap().as_str()
        );

        let legacy_success = Ok("Cloudflare primary via tls in 31 ms".to_string());
        assert_eq!(
            encrypted_dns_test_result_message(&legacy_success),
            "Encrypted DNS test succeeded: Cloudflare primary via tls in 31 ms"
        );

        let failed = Err("encrypted DNS test timed out after 1800 ms".to_string());
        assert_eq!(
            encrypted_dns_test_result_message(&failed),
            "Encrypted DNS test failed: encrypted DNS test timed out after 1800 ms"
        );
    }

    #[test]
    fn encrypted_dns_status_text_includes_server_protocol_latency_and_failure_state() {
        let config = EncryptedDnsConfig {
            enabled: true,
            protocol: EncryptedDnsProtocol::Https,
            ..Default::default()
        };
        let runtime = snm_core::EncryptedDnsRuntimeStatus {
            active: true,
            last_server: "Cloudflare primary".into(),
            last_protocol: "https".into(),
            last_latency_ms: 42,
            encrypted_failures_total: 2,
            plain_fallback_total: 1,
            ..Default::default()
        };
        assert_eq!(
            encrypted_dns_status_text(&encrypted_status_for_test(config, runtime)),
            "configured Cloudflare primary · DoH · +1 backup · last Cloudflare primary · DoH · 42 ms · 2 failures · 1 plaintext fallback"
        );
    }

    #[test]
    fn encrypted_dns_status_text_reports_inactive_and_error_states_explicitly() {
        let config = EncryptedDnsConfig {
            enabled: true,
            ..Default::default()
        };
        let inactive = encrypted_dns_status_text(&encrypted_status_for_test(
            config.clone(),
            snm_core::EncryptedDnsRuntimeStatus::default(),
        ));
        assert_eq!(
            inactive,
            "Cloudflare primary · DoT · +1 backup configured · resolver not running"
        );

        let runtime = snm_core::EncryptedDnsRuntimeStatus {
            active: true,
            encrypted_failures_total: 1,
            last_error: "connect timeout".into(),
            ..Default::default()
        };
        let errored = encrypted_dns_status_text(&encrypted_status_for_test(config, runtime));
        assert!(errored.contains("no successful encrypted query yet"));
        assert!(errored.contains("1 failure"));
        assert!(errored.contains("error: connect timeout"));
    }

    #[test]
    fn encrypted_dns_status_text_keeps_captive_portal_state_explicit() {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let config = EncryptedDnsConfig {
            enabled: true,
            captive_portal_until_unix_ms: now_ms + 61_000,
            ..Default::default()
        };
        let text = encrypted_dns_status_text(&encrypted_status_for_test(
            config,
            snm_core::EncryptedDnsRuntimeStatus::default(),
        ));
        assert!(text.contains("Captive-portal mode"));
        assert!(text.contains("plaintext network DNS"));
        assert!(text.contains("Cloudflare primary · DoT"));
        assert!(text.contains("bypassed"));
    }

    #[test]
    fn encrypted_custom_servers_parse_and_preserve_custom_ports() {
        let servers = parse_encrypted_custom_servers(
            "Primary | dns.example.net | 192.0.2.10:4443 | /dns-query; Backup | backup.example.net | 192.0.2.11:8853",
        )
        .unwrap();
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].address.port(), 4443);
        assert_eq!(servers[1].address.port(), 8853);
        assert_eq!(servers[1].path, "/dns-query");
        assert!(parse_encrypted_custom_servers("bad entry").is_err());
    }

    #[test]
    fn encrypted_detail_text_validates_exceptions_and_timeout() {
        let mut config = EncryptedDnsConfig::default();
        apply_encrypted_detail_text(&mut config, "lan, corp.example", "1200").unwrap();
        assert_eq!(config.exceptions, vec!["lan", "corp.example"]);
        assert_eq!(config.failover_timeout_ms, 1200);
        assert!(apply_encrypted_detail_text(&mut config, "bad name", "1200").is_err());
        assert!(apply_encrypted_detail_text(&mut config, "lan", "50").is_err());
    }

    #[test]
    fn bundled_default_feeds_contain_supported_indicators() {
        let mut bundled_count = 0;
        for feed in RECOMMENDED_BLOCKLISTS {
            let Some(compressed) = feed.bundled else {
                continue;
            };
            bundled_count += 1;
            let text = decode_embedded_feed(compressed).expect(feed.name);
            // Keep the unit test bounded in debug builds: validating a prefix
            // catches corruption/format regressions without parsing hundreds
            // of thousands of live feed rows on every test run.
            let mut prefix_len = text.len().min(256 * 1024);
            while !text.is_char_boundary(prefix_len) {
                prefix_len -= 1;
            }
            let prefix_end = text[..prefix_len].rfind('\n').unwrap_or(prefix_len);
            assert!(
                !parse_indicators(&text[..prefix_end]).is_empty(),
                "{} has no supported indicators in its first rows",
                feed.name
            );
        }
        assert_eq!(bundled_count, 1);
    }

    #[test]
    fn automatic_feeds_use_only_permissively_licensed_sources() {
        // The automatic load is the first-run bundled seed plus the
        // Security-tab Recommended button (RECOMMENDED_BLOCKLISTS) and the
        // daemon adblock bundled defaults (ADBLOCK_DEFAULT_FEEDS). Every
        // entry must carry a license that permits redistribution/automatic
        // selection, and no audited restricted source may reappear.
        for feed in RECOMMENDED_BLOCKLISTS {
            assert!(
                PERMISSIVE_FEED_LICENSES.contains(&feed.license),
                "automatic threat feed {} carries non-permissive license {}",
                feed.name,
                feed.license
            );
            assert!(
                restricted_feed_marker(feed.url).is_none(),
                "automatic threat feed {} reintroduces a restricted source",
                feed.name
            );
        }
        for feed in ADBLOCK_DEFAULT_FEEDS {
            assert!(
                PERMISSIVE_FEED_LICENSES.contains(&feed.license),
                "bundled adblock default {} carries non-permissive license {}",
                feed.name,
                feed.license
            );
            assert!(
                restricted_feed_marker(feed.url).is_none(),
                "bundled adblock default {} reintroduces a restricted source",
                feed.name
            );
        }
        assert_eq!(
            restricted_feed_marker("https://feodotracker.abuse.ch/downloads/ipblocklist.txt"),
            Some("feodo")
        );
        // Every bundled snapshot must ship its upstream license text.
        let assets = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/adblock-lists");
        for license_text in ["StevenBlack-LICENSE.txt", "Phishing.Database-LICENSE.txt"] {
            assert!(
                assets.join(license_text).is_file(),
                "{license_text} missing from bundled assets"
            );
        }
    }

    fn prompt_catalog_match(confidence: &str, category: &str) -> CatalogMatch {
        CatalogMatch {
            kind: "process".into(),
            platform: "linux".into(),
            name: "example-entry".into(),
            display_name: "Example Service".into(),
            summary: "example summary".into(),
            description: String::new(),
            publisher: "Example publisher".into(),
            category: category.into(),
            homepage_url: String::new(),
            os_versions: String::new(),
            default_startup: String::new(),
            recommendation: "review before allowing".into(),
            source_id: "SRC-TEST".into(),
            source_label: "Test source".into(),
            source_url: String::new(),
            attribution: String::new(),
            licence: "CC0".into(),
            icon: String::new(),
            confidence: confidence.into(),
            alternative_descriptions: 0,
            alternative_text: String::new(),
            user_overridden: false,
        }
    }

    #[test]
    fn prompt_catalog_line_shows_name_only_confidence_warning() {
        let text = catalog_prompt_line(
            "Application",
            Some(prompt_catalog_match("probable", "application")),
        );
        assert!(text.contains("confidence: name only"));
        assert!(text.contains("can imitate"));
    }

    #[test]
    fn prompt_catalog_line_describes_protected_path_without_signature_claim() {
        let text = catalog_prompt_line(
            "Application",
            Some(prompt_catalog_match("protected_path", "application")),
        );
        assert!(text.contains("matches the protected system file path"));
        assert!(text.contains("no signature check"));
        assert!(!text.contains("verified identity"));
    }

    #[test]
    fn prompt_catalog_line_describes_service_match_without_signature_claim() {
        let text = catalog_prompt_line(
            "Application",
            Some(prompt_catalog_match("exact", "application")),
        );
        assert!(text.contains("exact service or catalog identifier"));
        assert!(text.contains("no signature check"));
        assert!(!text.contains("verified identity"));
    }

    #[test]
    fn prompt_catalog_domain_line_is_associative_and_warns_about_shared_clouds() {
        let text = catalog_prompt_line(
            "Destination",
            Some(prompt_catalog_match("exact", "cloud service")),
        );
        assert!(text.contains("associated with Example Service"));
        assert!(text.contains("not a safety verdict"));
        assert!(text.contains("shared cloud/CDN infrastructure"));
    }

    /// CAT-14: display text never presents user-edited values as catalog
    /// provenance; an explicit marker keeps the distinction visible.
    #[test]
    fn prompt_catalog_line_marks_user_overridden_provenance() {
        let mut found = prompt_catalog_match("exact", "application");
        let catalog_text = catalog_prompt_line("Application", Some(found.clone()));
        assert!(!catalog_text.contains("edited by you"));
        found.user_overridden = true;
        let overridden_text = catalog_prompt_line("Application", Some(found));
        assert!(overridden_text.contains("edited by you"));
        assert!(overridden_text.contains("Example Service"));
    }

    /// CAT-10: the asking-application cell shows catalog name plus category,
    /// keeps the technical process name, and marks name-only matches.
    #[test]
    fn adblock_client_label_shows_name_category_and_confidence() {
        let found = prompt_catalog_match("exact", "application");
        assert_eq!(
            adblock_client_label_text(Some(&found), "examplesvc"),
            "Example Service (examplesvc) · application"
        );
        let probable = prompt_catalog_match("probable", "application");
        assert_eq!(
            adblock_client_label_text(Some(&probable), "examplesvc"),
            "Example Service (examplesvc) · application · name only"
        );
        // A match whose display equals the technical name stays unadorned,
        // and an unknown process shows its raw name.
        let mut same = prompt_catalog_match("exact", "");
        same.display_name = "examplesvc".into();
        assert_eq!(
            adblock_client_label_text(Some(&same), "examplesvc"),
            "examplesvc"
        );
        assert_eq!(adblock_client_label_text(None, "examplesvc"), "examplesvc");
    }
    #[test]
    fn explicit_attention_review_overrides_environment_prompt_suppression() {
        assert!(firewall_prompt_suppressed(true, false));
        assert!(!firewall_prompt_suppressed(true, true));
        assert!(!firewall_prompt_suppressed(false, false));
    }
    #[test]
    fn prompt_note_is_flattened_and_appended() {
        let text = catalog_prompt_line_with_note("Application", None, "mine\ntrusted tool");
        assert!(text.contains("your note: mine trusted tool"));
    }
    #[test]
    fn catalog_match_prompt_keeps_match_text_when_note_is_appended() {
        let base = catalog_prompt_line(
            "Application",
            Some(prompt_catalog_match("exact", "application")),
        );
        let text = append_catalog_prompt_note(base, "approved for updates");
        assert!(text.contains("Application: Example Service"));
        assert!(text.contains("your note: approved for updates"));
    }
    #[test]
    fn user_rule_text_is_flattened_and_bounded() {
        let text = truncate_user_text("alpha\n beta gamma", 12);
        assert_eq!(text, "alpha beta …");
    }
    #[test]
    fn tray_protection_state_prioritizes_error_pause_off_and_normal() {
        let adblock = snm_core::AdblockStatus {
            enabled: true,
            resolver_running: true,
            paused_until_unix_ms: 20_000,
            listen_port: 53,
            bound_addresses: Vec::new(),
            upstreams: Vec::new(),
            blocked_answer: String::new(),
            query_log_mode: String::new(),
            encrypted_dns: EncryptedDnsConfig::default(),
            encrypted_dns_status: Default::default(),
            domain_rule_count: 0,
            network_rule_count: 0,
            unsupported_lines: 0,
            lists: Vec::new(),
            stats: Default::default(),
            recent_queries: Vec::new(),
            personal_allow_content: String::new(),
            personal_block_content: String::new(),
            lan_dns: Default::default(),
            last_error: None,
        };
        let firewall = snm_core::FirewallDaemonStatus {
            enabled: true,
            active: true,
            ..Default::default()
        };
        assert_eq!(
            tray_protection_state_for(Some(&adblock), Some(&firewall), 10_000),
            tray::TrayProtectionState::Paused
        );
        assert_eq!(
            tray_protection_state_for(Some(&adblock), Some(&firewall), 30_000),
            tray::TrayProtectionState::Normal
        );
        let mut off_adblock = adblock.clone();
        off_adblock.enabled = false;
        off_adblock.resolver_running = false;
        off_adblock.paused_until_unix_ms = 0;
        let off_firewall = snm_core::FirewallDaemonStatus::default();
        assert_eq!(
            tray_protection_state_for(Some(&off_adblock), Some(&off_firewall), 30_000),
            tray::TrayProtectionState::Off
        );
        assert_eq!(
            tray_protection_state_for(None, None, 30_000),
            tray::TrayProtectionState::Unknown
        );
    }
    #[test]
    fn notification_text_never_contains_full_urls() {
        assert_eq!(
            strip_notification_urls("list failed https://example.com/private/path?x=1; retry"),
            "list failed [link] retry"
        );
        assert_eq!(
            strip_notification_urls(
                "wrapped (HTTPS://example.com/private/path) and plain host example.com"
            ),
            "wrapped [link] and plain host example.com"
        );
    }

    #[test]
    fn notification_category_defaults_match_the_documented_switches() {
        let db = Db::open_in_memory().unwrap();
        for key in [
            "notify_favorites",
            "notify_malware",
            "notify_blacklist",
            "notify_adblock",
            "notify_firewall",
            "notify_connection_waiting",
            "notify_connection_timeouts",
            "notify_firewall_rollback",
            "notify_program_changed",
            "notify_dns",
            "notify_protection",
            "notify_list_update_failed",
            "notify_adblock_pause",
        ] {
            assert!(
                notification_pref_enabled(&db, key),
                "{key} should default on"
            );
            db.set_setting(key, "0");
            assert!(!notification_pref_enabled(&db, key));
        }
        for key in [
            "notify_ads_summary",
            "notify_forwarded_device",
            "notify_network_devices",
            "notify_inbound_blocked",
            "notify_hide_names",
            "sound_alerts",
        ] {
            assert!(
                !notification_pref_enabled(&db, key),
                "{key} should default off"
            );
            db.set_setting(key, "1");
            assert!(notification_pref_enabled(&db, key));
        }
        assert!(!notification_pref_enabled(&db, "notify_unknown_future_key"));
    }

    #[test]
    fn network_device_notification_switches_are_default_off_compatible_aliases() {
        let db = Db::open_in_memory().unwrap();
        assert!(!network_device_notifications_enabled(&db));
        db.set_setting("notify_forwarded_device", "1");
        assert!(network_device_notifications_enabled(&db));
        db.set_setting("notify_forwarded_device", "0");
        db.set_setting(network::graph::GRAPH_NOTIFY_SETTING, "1");
        assert!(network_device_notifications_enabled(&db));

        set_network_device_notifications_enabled(&db, false);
        assert!(!network_device_notifications_enabled(&db));
        assert_eq!(db.get_setting("notify_forwarded_device", "missing"), "0");
        assert_eq!(
            db.get_setting(network::graph::GRAPH_NOTIFY_SETTING, "missing"),
            "0"
        );
        set_network_device_notifications_enabled(&db, true);
        assert!(network_device_notifications_enabled(&db));
        assert_eq!(db.get_setting("notify_forwarded_device", "missing"), "1");
        assert_eq!(
            db.get_setting(network::graph::GRAPH_NOTIFY_SETTING, "missing"),
            "1"
        );
    }

    #[test]
    fn hidden_notification_body_is_generic_and_still_redacts_urls() {
        let db = Db::open_in_memory().unwrap();
        assert_eq!(
            notification_body(
                &db,
                "Blocked malware domain evil.example requested by browser",
                "A malware or phishing domain was blocked",
            ),
            "Blocked malware domain evil.example requested by browser"
        );
        db.set_setting("notify_hide_names", "1");
        assert_eq!(
            notification_body(
                &db,
                "Blocked malware domain evil.example requested by browser",
                "A malware or phishing domain was blocked: https://evil.example/path",
            ),
            "A malware or phishing domain was blocked: [link]"
        );
    }

    #[test]
    fn notification_keys_encode_the_documented_grouping() {
        assert_eq!(
            harmful_domain_notification_key("evil.example"),
            "adblock-harmful-domain:evil.example"
        );
        assert_eq!(
            adblock_list_update_failed_key("phishing feed"),
            "adblock-list-update-failed:phishing feed"
        );
        assert_eq!(
            program_changed_notification_key("browser"),
            "program-changed:browser"
        );
        assert_eq!(
            firewall_timeout_notification_key("browser"),
            "firewall-timeout:browser"
        );
        assert_eq!(inbound_blocked_notification_key(22), "inbound-blocked:22");
    }

    #[test]
    fn utc_time_formats_match_previous_chrono_layouts() {
        // 2024-06-15 08:44:07 UTC
        let ts = 1_718_441_047;
        assert_eq!(format_ts(ts), "2024-06-15 08:44:07 UTC");
        assert_eq!(format_short_ts(ts), "06-15 08:44");
        assert_eq!(format_unix_time(0), "—");
        assert_eq!(format_unix_time(-5), "—");
        assert_eq!(format_short_ts(i64::MAX), i64::MAX.to_string());
    }

    #[test]
    fn local_day_start_is_a_midnight_boundary() {
        let day_start = local_day_start_unix_ms();
        assert!(day_start <= epoch_millis());
        assert!(day_start > epoch_millis().saturating_sub(24 * 60 * 60 * 1000));
        let Ok(now) = time::OffsetDateTime::now_local() else {
            return;
        };
        let expected = now
            .date()
            .midnight()
            .assume_offset(now.offset())
            .unix_timestamp_nanos()
            .div_euclid(1_000_000) as u64;
        assert_eq!(day_start, expected);
    }

    fn running_tls_status(config: snm_core::TlsInspectionConfig) -> TlsInspectionStatus {
        TlsInspectionStatus {
            implementation_available: true,
            enabled: config.enabled,
            proxy_running: true,
            config,
            ..Default::default()
        }
    }

    #[test]
    fn connection_tls_text_reports_recorded_daemon_decisions() {
        let conn = test_connection();
        let mut status = running_tls_status(snm_core::TlsInspectionConfig {
            enabled: true,
            ..Default::default()
        });
        status.recent_flows.push(snm_core::TlsFlowDecision {
            remote: "93.184.216.34:443".into(),
            host: "example.com".into(),
            port: 443,
            state: "inspected".into(),
            detail: "transparent redirect".into(),
            time_unix_ms: 1,
        });
        assert_eq!(
            connection_tls_text(&conn, Some(&status)),
            "Inspected by Space Net Monitor (transparent redirect)"
        );
        status.recent_flows[0].state = "blocked".into();
        status.recent_flows[0].detail = "TLS inspection scope block".into();
        assert_eq!(
            connection_tls_text(&conn, Some(&status)),
            "Blocked — TLS inspection scope block"
        );
        status.recent_flows[0].state = "passed-through".into();
        status.recent_flows[0].detail = "never-intercept list".into();
        assert_eq!(
            connection_tls_text(&conn, Some(&status)),
            "Passed through — never-intercept list"
        );
        // Host-keyed records (CONNECT flows without a resolved remote) match
        // through the row's resolved remote hostname.
        status.recent_flows[0].remote.clear();
        assert_eq!(
            connection_tls_text(&conn, Some(&status)),
            "Passed through — never-intercept list"
        );
        // A record for another destination does not leak onto this row.
        status.recent_flows[0].port = 8443;
        assert_eq!(
            connection_tls_text(&conn, Some(&status)),
            "Not in TLS inspection scope — pass-through"
        );
    }

    #[test]
    fn connection_tls_text_is_explicit_about_unobserved_states() {
        let conn = test_connection();
        assert_eq!(
            connection_tls_text(&conn, None),
            "Unknown — TLS inspection status is unavailable"
        );
        assert_eq!(
            connection_tls_text(&conn, Some(&TlsInspectionStatus::default())),
            "Not inspected — TLS inspection is off"
        );
        let unavailable = TlsInspectionStatus {
            implementation_available: false,
            ..Default::default()
        };
        assert_eq!(
            connection_tls_text(&conn, Some(&unavailable)),
            "Unavailable — the connected daemon was built without TLS inspection"
        );
        let mut stopped = running_tls_status(snm_core::TlsInspectionConfig {
            enabled: true,
            ..Default::default()
        });
        stopped.proxy_running = false;
        assert_eq!(
            connection_tls_text(&conn, Some(&stopped)),
            "Not inspected — TLS inspection is enabled but the proxy is not running"
        );
        // Enabled and running, no scope match and no recorded decision.
        let status = running_tls_status(snm_core::TlsInspectionConfig {
            enabled: true,
            ..Default::default()
        });
        assert_eq!(
            connection_tls_text(&conn, Some(&status)),
            "Not in TLS inspection scope — pass-through"
        );
        // UDP rows are never decrypted; the scoped QUIC gate is Initial-only.
        let mut udp = test_connection();
        udp.proto = "UDP".into();
        udp.remote_ip.clear();
        udp.remote_port = 0;
        assert_eq!(
            connection_tls_text(&udp, Some(&status)),
            "Not inspected — TLS inspection applies to TCP only"
        );
        let mut quic = running_tls_status(snm_core::TlsInspectionConfig {
            enabled: true,
            quic_mode: snm_core::TlsQuicMode::Block,
            ..Default::default()
        });
        assert!(connection_tls_text(&udp, Some(&quic)).starts_with("Not decrypted"));
        // In-scope rows without a recorded decision stay honest.
        quic.config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "example".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: snm_core::TlsInspectionAction::Inspect,
            value: "example.com".into(),
            ports: Vec::new(),
            note: String::new(),
            ..Default::default()
        });
        let text = connection_tls_text(&conn, Some(&quic));
        assert!(
            text.starts_with("In inspect scope — "),
            "unexpected scope text: {text}"
        );
        // Never-intercept rows are labeled as deliberate pass-through.
        quic.config.extra_never_intercept.push("example.com".into());
        assert_eq!(
            connection_tls_text(&conn, Some(&quic)),
            "Passed through — never-intercept list"
        );
    }

    #[test]
    fn hidden_release_replaces_cached_row_model_allocation() {
        let key = "test_hidden_release_model_cache";
        let original = Rc::new(VecModel::<i32>::default());
        original.push(1);
        original.push(2);
        MODEL_CACHE.with(|cache| {
            cache.borrow_mut().insert(
                (std::any::TypeId::of::<i32>(), key),
                Rc::new(Rc::clone(&original)) as Rc<dyn std::any::Any>,
            );
        });
        assert_eq!(
            cached_vec_model::<i32>(key).map(|model| model.row_count()),
            Some(2)
        );
        let replacement = replace_cached_vec_model::<i32>(key);
        assert_eq!(replacement.row_count(), 0);
        assert!(!Rc::ptr_eq(&original, &replacement));
        assert!(Rc::ptr_eq(
            &cached_vec_model::<i32>(key).expect("replacement is cached"),
            &replacement
        ));
        assert_eq!(original.row_count(), 2);
        MODEL_CACHE.with(|cache| {
            cache
                .borrow_mut()
                .remove(&(std::any::TypeId::of::<i32>(), key));
        });
    }

    #[test]
    fn panel_domain_blocking_validation_keeps_existing_registrable_domain_rules() {
        let mut conn = Connection {
            remote_host: "WWW.Sub.Example.COM".into(),
            ..Default::default()
        };
        assert_eq!(
            adblock_domain_for_connection(&conn).as_deref(),
            Some("example.com")
        );
        conn.remote_host = "192.0.2.10".into();
        assert_eq!(adblock_domain_for_connection(&conn), None);
        conn.remote_host = "-".into();
        assert_eq!(adblock_domain_for_connection(&conn), None);
        conn.remote_host.clear();
        assert_eq!(adblock_domain_for_connection(&conn), None);
    }

    #[test]
    fn metadata_fallback_prompt_and_detail_rows_have_explicit_non_trust_wording() {
        let metadata = app_metadata::AppMetadata {
            display_name: "Example Tool".into(),
            publisher: "Example Publisher".into(),
            version: "1.2".into(),
            description: "Local example description".into(),
            copyright: "Copyright Example".into(),
            category_hint: "development".into(),
            origin: app_metadata::AppMetadataOrigin::LinuxDesktop,
        };
        assert_eq!(
            firewall_prompt_metadata_line(&metadata),
            "Application: not in the offline catalog · from the app itself: Example Tool, Example Publisher"
        );
        let mut rows = Vec::new();
        append_metadata_detail_rows(&mut rows, &metadata);
        assert!(
            rows.iter()
                .any(|row| row.is_section && row.label == "About this app (from the app itself)")
        );
        for label in [
            "Name (not verified)",
            "Publisher (not verified)",
            "Version (not verified)",
            "Description (not verified)",
            "Copyright (not verified)",
            "Category hint (not verified)",
            "Source (not verified)",
        ] {
            assert!(rows.iter().any(|row| row.label == label), "missing {label}");
        }
        assert_eq!(
            detail_row_value(&rows, "Name (not verified)"),
            "Example Tool"
        );
        assert_eq!(
            detail_row_value(&rows, "Publisher (not verified)"),
            "Example Publisher"
        );
        assert_eq!(
            detail_row_value(&rows, "Category hint (not verified)"),
            "development"
        );
        assert_eq!(
            detail_row_value(&rows, "Source (not verified)"),
            "Linux desktop entry"
        );
    }

    #[test]
    fn fw04_context_rule_creation_keeps_exact_destination_port_and_rejects_script_app_scope() {
        let mut conn = Connection {
            app: "tool".into(),
            exe: "/opt/tool.py".into(),
            pid: 0,
            proto: "TCP".into(),
            remote_ip: "192.0.2.10".into(),
            remote_port: 443,
            ..Default::default()
        };
        let rule = firewall_rule_from_connection_creation(
            &conn,
            FirewallRuleCreationSpec {
                allow: true,
                destination: Some(conn.remote_ip.clone()),
                any_port: false,
                lifetime: snm_core::RuleLifetime::Permanent,
                origin: "Connections".into(),
            },
            &HashSet::new(),
            1,
        )
        .unwrap();
        assert!(matches!(rule.action, snm_core::RuleAction::Allow));
        assert_eq!(rule.remote_host.as_deref(), Some("192.0.2.10"));
        assert_eq!(rule.remote_ports, vec![snm_core::PortRange::single(443)]);
        assert_eq!(rule.protocol.as_deref(), Some("tcp"));
        assert!(rule.program.is_none());
        assert!(rule.note.contains("destination-scoped"));

        conn.exe = "/usr/bin/example".into();
        let rule = firewall_rule_from_connection_creation(
            &conn,
            FirewallRuleCreationSpec {
                allow: false,
                destination: Some(conn.remote_ip.clone()),
                any_port: false,
                lifetime: snm_core::RuleLifetime::Permanent,
                origin: "Connections".into(),
            },
            &HashSet::new(),
            1,
        )
        .unwrap();
        assert!(matches!(rule.action, snm_core::RuleAction::Block));
        assert_eq!(rule.program.as_deref(), Some("/usr/bin/example"));
        assert!(rule.program_script.is_none());
    }
    #[test]
    fn score_detail_history_models_cap_at_thirty_and_scale_heights() {
        let mut history = (0..30)
            .map(|day| scorecard::ScoreHistoryPoint {
                day,
                score: 0,
                band: scorecard::ScoreBand::Low,
            })
            .collect::<Vec<_>>();
        history.push(scorecard::ScoreHistoryPoint {
            day: 30,
            score: 100,
            band: scorecard::ScoreBand::HighAttention,
        });
        let rows = detail_rows_from_score(vec![scorecard::ScoreDetailRow {
            is_section: false,
            label: "Trend".into(),
            value: "Score 0 to 100. High attention since 2025-12-20.".into(),
            history,
        }]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].history_heights.row_count(), 30);
        assert_eq!(rows[0].history_bands.row_count(), 30);
        assert_eq!(rows[0].history_heights.row_data(0), Some(3));
        assert_eq!(rows[0].history_heights.row_data(29), Some(32));
        assert_eq!(rows[0].history_bands.row_data(0), Some(0));
        assert_eq!(rows[0].history_bands.row_data(29), Some(2));
    }

    #[test]
    fn blacklist_snapshot_compile_produces_matcher_stats_and_hit_index() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        assert_eq!(
            db.add_blacklist_entries(
                &[
                    ("domain".to_string(), "example.com".to_string()),
                    ("ip".to_string(), "192.0.2.10".to_string()),
                ],
                "fixture"
            ),
            2
        );
        let shared: scorecard::SharedBlacklistMatcher = Arc::new(Mutex::new(None));
        let seed_in_progress = AtomicBool::new(false);
        let snapshot = compile_blacklist_snapshot(&db, &shared, &seed_in_progress);
        assert_eq!(snapshot.revision, db.blacklist_revision());
        let conn = Connection {
            remote_host: "example.com".into(),
            ..Default::default()
        };
        assert_eq!(
            snapshot.matcher.match_entry(&conn).map(|hit| hit.value),
            Some("example.com".to_string())
        );
        assert_eq!(snapshot.preview.len(), 2);
        assert_eq!(
            snapshot.feed_stats,
            vec![("fixture".to_string(), 2, 2, 0, 0)]
        );
        let indicator = snapshot
            .threat_indicator_sources
            .get(&("ip".to_string(), "192.0.2.10".to_string()))
            .expect("canonical ip hit row is indexed");
        assert_eq!(indicator.row_ids.len(), 1);
        assert_eq!(indicator.sources.len(), 1);
    }

    #[test]
    fn pf09_chart_image_comparison_uses_pixels_not_allocation_identity() {
        let history = (0..5)
            .map(|_| chart::TrafficSample {
                rx: 0.0,
                tx: 0.0,
                at: std::time::Instant::now(),
            })
            .collect::<History>();
        let first = render_chart(&history, true);
        let second = render_chart(&history, true);
        assert!(chart_images_equal(&first, &second));

        let mut changed = history.clone();
        changed[2].rx = 10_000.0;
        assert!(!chart_images_equal(&first, &render_chart(&changed, true)));
    }

    #[test]
    fn pf09_uniform_chart_input_has_length_independent_visual_signature() {
        fn history(len: usize, rx: f64) -> History {
            (0..len)
                .map(|_| chart::TrafficSample {
                    rx,
                    tx: 0.0,
                    at: std::time::Instant::now(),
                })
                .collect()
        }

        assert_eq!(
            chart_visual_signature(&history(2, 0.0), true),
            chart_visual_signature(&history(20, 0.0), true)
        );
        assert_ne!(
            chart_visual_signature(&history(20, 0.0), true),
            chart_visual_signature(&history(20, 1.0), true)
        );
        assert_ne!(
            chart_visual_signature(&history(20, 0.0), true),
            chart_visual_signature(&history(20, 0.0), false)
        );

        let mut varied = history(20, 0.0);
        varied[10].rx = 20.0;
        assert_ne!(
            chart_visual_signature(&varied, true),
            chart_visual_signature(&history(20, 0.0), true)
        );
        assert_eq!(
            chart_visual_signature(&History::new(), true),
            chart_visual_signature(&history(1, 100.0), true)
        );
    }

    #[test]
    fn blacklist_snapshot_worker_waits_for_seed_completion_before_compiling() {
        let db = Arc::new(Db::open_in_memory().expect("in-memory database opens"));
        let shared: scorecard::SharedBlacklistMatcher = Arc::new(Mutex::new(None));
        let seed_in_progress = Arc::new(AtomicBool::new(true));
        let (request_tx, result_rx) =
            start_blacklist_snapshot_worker(Arc::clone(&db), shared, Arc::clone(&seed_in_progress));
        request_tx.try_send(0).expect("snapshot request queues");
        assert!(matches!(
            result_rx.recv_timeout(Duration::from_millis(75)),
            Err(crossbeam_channel::RecvTimeoutError::Timeout)
        ));
        assert_eq!(
            db.add_blacklist_entries(
                &[("domain".to_string(), "deferred.example".to_string())],
                "fixture"
            ),
            1
        );
        seed_in_progress.store(false, Ordering::Relaxed);
        let snapshot = result_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("snapshot arrives after seed completion");
        let conn = Connection {
            remote_host: "deferred.example".into(),
            ..Default::default()
        };
        assert_eq!(
            snapshot.matcher.match_entry(&conn).map(|hit| hit.value),
            Some("deferred.example".to_string())
        );
        drop(request_tx);
    }
}
