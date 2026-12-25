mod firewall_ui;
mod render_backend;
mod tray;
#[cfg(target_os = "linux")]
mod tray_x11;
use snm_app::{
    ChangeSignal, ControlState, adblock_client, app_metadata, assistant, attention, capture,
    catalog, catalog_report, chart, collector, db, firewall_client, flags, flow, geo, icons,
    identify, map, mdns, models, network, notifier, scorecard, security, spawn_named, userdb,
};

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
    BlacklistRow, ConnRow, CountryRow, DetailRow, EventRow, FavoriteConnRow, FavoriteRow,
    FirewallPromptWindow, NetworkGraphEdgeRow, NetworkGraphListRow, NetworkGraphNodeRow,
    NetworkRow, ScoreMarkRow, ScoreRow, SecurityFeedRow, SecurityHistoryRow, SecurityMatchRow,
    SimpleRow, SuggestedAdblockRow, TrayMenu, TrayPanel,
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

thread_local! {
    static SCORECARD_PUBLICATION_CONTEXT: RefCell<
        Option<(slint::Weak<AppWindow>, std::rc::Weak<RefCell<AppState>>)>,
    > = RefCell::new(None);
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

fn restricted_feed_marker(url: &str) -> Option<&'static str> {
    let url = url.to_ascii_lowercase();
    RESTRICTED_FEED_MARKERS
        .iter()
        .copied()
        .find(|marker| url.contains(marker))
}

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
    Test(Result<snm_core::DomainTestResult, String>),
    EncryptedTest(String),
    PersonalImported(bool, String),
    Notice(String),
    ListUpdateSummary(String),
    ListUpdateFailed(String, String),
    UpdatesFinished(bool),
}

fn stable_adblock_list_id(url: &str) -> u32 {
    // FNV-1a; stable across releases so refreshing the same URL replaces the
    // same user-imported list.
    let mut hash = 0xcbf29ce484222325_u64;
    for byte in url.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    // Keep user imports outside the small built-in ID range.
    1000 + (hash % 2_000_000_000) as u32
}

fn adblock_http_cache_key(url: &str, kind: &str) -> String {
    format!("adblock_http_{kind}:{url}")
}

/// Download a list with a hard byte/time cap. `Ok(None)` means the remote
/// server confirmed the unchanged copy with HTTP 304; callers keep the
/// existing daemon-side version in that case.
fn download_text_capped(url: &str, db: &Db) -> Result<Option<String>, String> {
    download_text_capped_with_cache(url, db, true)
}

fn download_text_capped_fresh(url: &str, db: &Db) -> Result<Option<String>, String> {
    download_text_capped_with_cache(url, db, false)
}

fn download_text_capped_with_cache(
    url: &str,
    db: &Db,
    use_cache: bool,
) -> Result<Option<String>, String> {
    use std::io::Read;
    const MAX_LIST_BYTES: u64 = 50 * 1024 * 1024;
    let mut request = snm_app::http::agent(Duration::from_secs(45)).get(url);
    let etag_key = adblock_http_cache_key(url, "etag");
    let modified_key = adblock_http_cache_key(url, "last_modified");
    let etag = if use_cache {
        db.get_setting(&etag_key, "")
    } else {
        String::new()
    };
    let last_modified = if use_cache {
        db.get_setting(&modified_key, "")
    } else {
        String::new()
    };
    if !etag.is_empty() {
        request = request.header("If-None-Match", &etag);
    }
    if !last_modified.is_empty() {
        request = request.header("If-Modified-Since", &last_modified);
    }
    let response = match request.call() {
        Ok(response) if response.status().as_u16() == 304 => return Ok(None),
        Ok(response) => response,
        Err(e) => return Err(e.to_string()),
    };
    let new_etag = response
        .headers()
        .get("ETag")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let new_modified = response
        .headers()
        .get("Last-Modified")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let mut body = String::new();
    response
        .into_body()
        .into_reader()
        .take(MAX_LIST_BYTES + 1)
        .read_to_string(&mut body)
        .map_err(|e| e.to_string())?;
    if body.len() as u64 > MAX_LIST_BYTES {
        return Err("list exceeds the 50 MiB safety limit".into());
    }
    if let Some(value) = new_etag.filter(|value| !value.is_empty()) {
        db.set_setting(&etag_key, &value);
    }
    if let Some(value) = new_modified.filter(|value| !value.is_empty()) {
        db.set_setting(&modified_key, &value);
    }
    Ok(Some(body))
}

fn default_adblock_category(list_id: u32) -> &'static str {
    match list_id {
        1 => "Ads & trackers",
        2 => "Malware & phishing",
        _ => "Custom",
    }
}

fn seed_missing_bundled_adblock_lists(status: &snm_core::AdblockStatus) -> Result<usize, String> {
    let mut inserted = 0usize;
    for feed in ADBLOCK_DEFAULT_FEEDS {
        if status.lists.iter().any(|list| list.list_id == feed.list_id) {
            continue;
        }
        let Some(compressed) = feed.bundled else {
            continue;
        };
        let content = decode_embedded_feed(compressed)
            .map_err(|e| format!("embedded {} snapshot is invalid: {e}", feed.name))?;
        adblock_client::replace_list(
            feed.list_id,
            feed.name,
            feed.license,
            default_adblock_category(feed.list_id),
            Some(feed.url.into()),
            content,
        )?;
        inserted += 1;
    }
    Ok(inserted)
}

fn daemon_binary_path() -> Result<std::path::PathBuf, String> {
    if let Ok(path) = std::env::var("SPACENETMON_DAEMON_BINARY") {
        let path = std::path::PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!(
            "SPACENETMON_DAEMON_BINARY does not exist: {}",
            path.display()
        ));
    }
    let current = std::env::current_exe()
        .map_err(|e| format!("cannot locate the application executable: {e}"))?;
    let binary_name = if cfg!(windows) {
        "spacenetmond.exe"
    } else {
        "spacenetmond"
    };
    let mut candidates = Vec::new();
    if let Some(parent) = current.parent() {
        candidates.push(parent.join(binary_name));
        candidates.push(parent.join("../sbin").join(binary_name));
        candidates.push(parent.join("../libexec").join(binary_name));
    }
    #[cfg(target_os = "linux")]
    candidates.push(std::path::PathBuf::from("/usr/local/sbin/spacenetmond"));
    #[cfg(target_os = "macos")]
    candidates.push(std::path::PathBuf::from("/usr/local/libexec/spacenetmond"));
    candidates
        .into_iter()
        .find(|path| path.is_file())
        .ok_or_else(|| {
            "spacenetmond was not found beside the application; install or rebuild the complete package".into()
        })
}

#[cfg(target_os = "linux")]
fn run_daemon_installer(daemon: &std::path::Path) -> Result<String, String> {
    let output = std::process::Command::new("pkexec")
        .arg(daemon)
        .arg("install")
        .output()
        .map_err(|e| format!("cannot start the system authorization prompt (pkexec): {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(format!(
            "service installation was not completed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(target_os = "macos")]
fn run_daemon_installer(daemon: &std::path::Path) -> Result<String, String> {
    fn shell_single_quote(value: &str) -> String {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
    fn applescript_escape(value: &str) -> String {
        value.replace('\\', "\\\\").replace('"', "\\\"")
    }
    let command = format!("{} install", shell_single_quote(&daemon.to_string_lossy()));
    let script = format!(
        "do shell script \"{}\" with administrator privileges",
        applescript_escape(&command)
    );
    let output = std::process::Command::new("osascript")
        .arg("-e")
        .arg(script)
        .output()
        .map_err(|e| format!("cannot start the macOS administrator prompt: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(format!(
            "service installation was not completed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(windows)]
fn run_daemon_installer(daemon: &std::path::Path) -> Result<String, String> {
    let path = daemon.to_string_lossy().replace('\'', "''");
    let script = format!(
        "Start-Process -FilePath '{}' -ArgumentList 'install' -Verb RunAs -Wait",
        path
    );
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| format!("cannot start the Windows UAC prompt: {e}"))?;
    if output.status.success() {
        Ok("service installation finished".into())
    } else {
        Err(format!(
            "service installation was not completed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn run_daemon_installer(_daemon: &std::path::Path) -> Result<String, String> {
    Err("service installation is not supported on this platform".into())
}

fn install_daemon_service() -> Result<String, String> {
    let daemon = daemon_binary_path()?;
    run_daemon_installer(&daemon)
}

fn encrypted_dns_custom_text(config: &EncryptedDnsConfig) -> String {
    config
        .servers
        .iter()
        .map(|server| {
            format!(
                "{} | {} | {} | {}",
                server.name, server.server_name, server.address, server.path
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn encrypted_dns_index(config: &EncryptedDnsConfig) -> i32 {
    if !config.enabled {
        return 0;
    }
    let provider = config
        .servers
        .first()
        .map(|server| server.server_name.as_str())
        .unwrap_or_default();
    match (provider, config.protocol) {
        ("cloudflare-dns.com", EncryptedDnsProtocol::Tls) => 1,
        ("cloudflare-dns.com", EncryptedDnsProtocol::Https) => 2,
        ("dns.quad9.net", EncryptedDnsProtocol::Tls) => 3,
        ("dns.quad9.net", EncryptedDnsProtocol::Https) => 4,
        (_, EncryptedDnsProtocol::Tls) => 5,
        (_, EncryptedDnsProtocol::Https) => 6,
    }
}

fn parse_encrypted_custom_servers(text: &str) -> Result<Vec<EncryptedDnsServer>, String> {
    let mut servers = Vec::new();
    for (index, raw) in text
        .split([';', '\n'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .enumerate()
    {
        let parts = raw.split('|').map(str::trim).collect::<Vec<_>>();
        if parts.len() < 3 || parts.len() > 4 {
            return Err(format!(
                "custom resolver {} must use name | TLS host | IP:port | /dns-query",
                index + 1
            ));
        }
        let address = parts[2].parse().map_err(|_| {
            format!(
                "custom resolver {} has invalid IP:port {}",
                index + 1,
                parts[2]
            )
        })?;
        servers.push(EncryptedDnsServer {
            name: parts[0].into(),
            server_name: parts[1].into(),
            address,
            path: parts.get(3).copied().unwrap_or("/dns-query").into(),
        });
    }
    if servers.len() > 2 {
        servers.truncate(2);
    }
    if servers.is_empty() {
        Err("enter at least one custom encrypted resolver".into())
    } else {
        Ok(servers)
    }
}

fn encrypted_config_for_index(
    index: i32,
    base: &EncryptedDnsConfig,
    custom_text: &str,
) -> Result<EncryptedDnsConfig, String> {
    let mut config = base.clone();
    config.enabled = index != 0;
    let (protocol, mut servers, preset_ports) = match index {
        0 => return Ok(config),
        1 => (
            EncryptedDnsProtocol::Tls,
            cloudflare_encrypted_dns_servers(),
            true,
        ),
        2 => (
            EncryptedDnsProtocol::Https,
            cloudflare_encrypted_dns_servers(),
            true,
        ),
        3 => (
            EncryptedDnsProtocol::Tls,
            quad9_encrypted_dns_servers(),
            true,
        ),
        4 => (
            EncryptedDnsProtocol::Https,
            quad9_encrypted_dns_servers(),
            true,
        ),
        5 => (
            EncryptedDnsProtocol::Tls,
            parse_encrypted_custom_servers(custom_text)?,
            false,
        ),
        6 => (
            EncryptedDnsProtocol::Https,
            parse_encrypted_custom_servers(custom_text)?,
            false,
        ),
        _ => return Err("unsupported encrypted DNS selection".into()),
    };
    if preset_ports {
        for server in &mut servers {
            server
                .address
                .set_port(if protocol == EncryptedDnsProtocol::Https {
                    443
                } else {
                    853
                });
        }
    }
    config.protocol = protocol;
    config.servers = servers;
    Ok(config)
}

fn apply_encrypted_detail_text(
    config: &mut EncryptedDnsConfig,
    exceptions_text: &str,
    timeout_text: &str,
) -> Result<(), String> {
    let exceptions = exceptions_text
        .split([',', ';'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| {
            part.trim_start_matches('.')
                .trim_end_matches('.')
                .to_string()
        })
        .collect::<Vec<_>>();
    if exceptions
        .iter()
        .any(|part| part.len() > 253 || part.contains(char::is_whitespace))
    {
        return Err("encrypted DNS exceptions must be domain suffixes".into());
    }
    let timeout = timeout_text
        .trim()
        .parse::<u32>()
        .map_err(|_| "encrypted DNS failover timeout must be milliseconds".to_string())?;
    if !(250..=10_000).contains(&timeout) {
        return Err("encrypted DNS failover timeout must be 250–10000 ms".into());
    }
    config.exceptions = exceptions;
    config.failover_timeout_ms = timeout;
    Ok(())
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

fn local_offset() -> time::UtcOffset {
    time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC)
}

fn local_day_start_unix_ms() -> u64 {
    let Ok(now) = time::OffsetDateTime::now_local() else {
        return epoch_millis().saturating_sub(24 * 60 * 60 * 1000);
    };
    let ms = now
        .date()
        .midnight()
        .assume_offset(now.offset())
        .unix_timestamp_nanos()
        .div_euclid(1_000_000);
    ms.max(0) as u64
}

fn current_tray_menu_text_state() -> tray::TrayMenuTextState {
    let adblock = LAST_ADBLOCK_STATUS
        .lock()
        .ok()
        .and_then(|status| status.clone());
    let firewall = firewall_ui::last_firewall_status();
    let pending = LAST_FIREWALL_PROMPT_COUNT.load(Ordering::Relaxed);
    let now = epoch_millis();

    let adblock_active = adblock
        .as_ref()
        .is_some_and(|status| status.enabled && status.resolver_running);
    let firewall_active = firewall
        .as_ref()
        .is_some_and(|status| status.enabled && status.active);
    let protection_title = if adblock_active && firewall_active {
        "Space Net Monitor — Protected"
    } else if adblock_active || firewall_active {
        "Space Net Monitor — Partial protection"
    } else {
        "Space Net Monitor — Protection off"
    }
    .to_string();

    let adblock_paused = adblock.as_ref().is_some_and(|status| {
        status.paused_until_unix_ms != 0 && status.paused_until_unix_ms > now
    });
    let adblock_state = if adblock_active {
        "Adblock: On"
    } else {
        "Adblock: Off"
    }
    .to_string();
    let adblock_detail = adblock.as_ref().map_or_else(
        || "daemon unavailable".to_string(),
        |status| {
            if adblock_paused {
                "paused".to_string()
            } else {
                format!("{} blocked today", status.stats.blocked_total)
            }
        },
    );
    let pause_title = if adblock_paused {
        "Resume Adblock"
    } else {
        "Pause Adblock"
    }
    .to_string();

    let firewall_state = if firewall_active {
        "Firewall: On"
    } else {
        "Firewall: Off"
    }
    .to_string();
    let firewall_detail = firewall.as_ref().map_or_else(
        || "daemon unavailable".to_string(),
        |status| format!("{} rules", status.rule_count),
    );
    let mode = firewall
        .as_ref()
        .map_or("ask", |status| status.mode.as_str());
    let firewall_mode_detail = match mode {
        "silent_allow" => "Silent allow",
        "silent_deny" => "Silent deny",
        _ => "Ask",
    }
    .to_string();
    let input_policy_detail = match firewall
        .as_ref()
        .map_or("allow", |status| status.input_policy.as_str())
    {
        "drop" => "Block",
        "reject" => "Reject",
        _ => "Allow all",
    }
    .to_string();
    let pending_detail = pending.to_string();

    let encrypted_enabled = adblock
        .as_ref()
        .is_some_and(|status| status.encrypted_dns.enabled);
    let encrypted_dns_state = if encrypted_enabled {
        "Encrypted DNS: On"
    } else {
        "Encrypted DNS: Off"
    }
    .to_string();
    let encrypted_dns_detail = adblock.as_ref().map_or_else(
        || "daemon unavailable".to_string(),
        |status| {
            if status.encrypted_dns.enabled {
                let server = status.encrypted_dns_status.last_server.trim();
                if server.is_empty() {
                    "configured".to_string()
                } else {
                    server.to_string()
                }
            } else {
                "plain upstream".to_string()
            }
        },
    );

    let (scorecard_review_visible, scorecard_review_count) = tray::tray_scorecard_review_state();
    tray::TrayMenuTextState {
        protection_title,
        adblock_state,
        adblock_detail,
        pause_title,
        firewall_state,
        firewall_detail,
        firewall_mode_detail,
        input_policy_detail,
        pending_detail,
        encrypted_dns_state,
        encrypted_dns_detail,
        scorecard_review_visible,
        scorecard_review_detail: tray::scorecard_review_label(scorecard_review_count),
    }
}

fn sync_tray_menu_state(menu: &TrayMenu) {
    let text = current_tray_menu_text_state();
    menu.set_protection_title(text.protection_title.into());
    menu.set_adblock_state(text.adblock_state.into());
    menu.set_adblock_detail(text.adblock_detail.into());
    menu.set_pause_title(text.pause_title.into());
    menu.set_firewall_state(text.firewall_state.into());
    menu.set_firewall_detail(text.firewall_detail.into());
    menu.set_firewall_mode_detail(text.firewall_mode_detail.into());
    menu.set_input_policy_detail(text.input_policy_detail.into());
    menu.set_pending_detail(text.pending_detail.into());
    menu.set_encrypted_dns_state(text.encrypted_dns_state.into());
    menu.set_encrypted_dns_detail(text.encrypted_dns_detail.into());
    menu.set_scorecard_review_visible(text.scorecard_review_visible);
    menu.set_scorecard_review_text(text.scorecard_review_detail.into());
}

fn apply_scorecard_tray_review(
    panel: &TrayPanel,
    tray: &tray::AppTray,
    visible: bool,
    count: usize,
) {
    panel.set_scorecard_review_visible(visible);
    panel.set_scorecard_review_text(tray::scorecard_review_label(count).into());
    tray.set_scorecard_review(visible, count);
}

fn open_main_window_at_tab(app: &AppWindow, tab: i32) {
    app.set_current_tab(tab);
    let _ = app.show();
    app.set_ui_wakeup_counter(app.get_ui_wakeup_counter().wrapping_add(1));
}

fn apply_tray_panel_protection(panel: &TrayPanel, state: &mut AppState) {
    let adblock = LAST_ADBLOCK_STATUS
        .lock()
        .ok()
        .and_then(|status| status.clone());
    let firewall = firewall_ui::last_firewall_status();
    let pending = LAST_FIREWALL_PROMPT_COUNT.load(Ordering::Relaxed);
    panel.set_protection_adblock_enabled(
        adblock
            .as_ref()
            .is_some_and(|status| status.enabled && status.resolver_running),
    );
    panel.set_protection_firewall_enabled(
        firewall
            .as_ref()
            .is_some_and(|status| status.enabled && status.active),
    );
    let adblock_text = adblock.as_ref().map_or_else(
        || "Adblock daemon unavailable".to_string(),
        |status| {
            let state = if status.paused_until_unix_ms != 0
                && status.paused_until_unix_ms > epoch_millis()
            {
                "paused"
            } else if status.enabled && status.resolver_running {
                "on"
            } else if status.enabled {
                "degraded"
            } else {
                "off"
            };
            format!(
                "Adblock {state} · {} blocked today",
                status.stats.blocked_total
            )
        },
    );
    let firewall_today = firewall.as_ref().map_or(0_u32, |status| {
        let day_start = local_day_start_unix_ms();
        status
            .blocked
            .iter()
            .filter(|event| event.time_unix_ms >= day_start)
            .map(|event| event.count)
            .sum()
    });
    let firewall_text = firewall.as_ref().map_or_else(
        || "firewall daemon unavailable".to_string(),
        |status| {
            format!(
                "firewall {} · {} mode · {} conn blocked today",
                if status.active { "enforcing" } else { "off" },
                status.mode.replace('_', " "),
                firewall_today
            )
        },
    );
    let tls_active = firewall_ui::tls_inspection_active();
    tray::set_tray_tls_active(tls_active);
    let tls_text = if tls_active {
        " · TLS inspection on (scoped)"
    } else {
        ""
    };
    panel.set_protection_detail_text(format!("{adblock_text} · {firewall_text}{tls_text}").into());
    panel.set_protection_pending_text(if pending == 0 {
        "".into()
    } else {
        format!("{pending} prompt(s)").into()
    });
    let mut blocks = Vec::<(u64, String)>::new();
    if let Some(status) = adblock.as_ref() {
        for query in status
            .recent_queries
            .iter()
            .filter(|query| query.result == "blocked")
        {
            // CAT-11: tray rows use the catalog display name where a local
            // match exists while keeping the queried name alongside.
            let label = cached_domain_lookup(state, &query.name)
                .map(|found| {
                    format!(
                        "{} ({})",
                        catalog_match_display_name(&found, &query.name),
                        query.name
                    )
                })
                .unwrap_or_else(|| query.name.clone());
            blocks.push((
                query.time_unix_ms,
                format!(
                    "{}  DNS {}",
                    format_unix_time((query.time_unix_ms / 1000) as i64),
                    label
                ),
            ));
        }
    }
    if let Some(status) = firewall.as_ref() {
        for event in &status.blocked {
            // CAT-11: tray text uses the catalog display name while keeping
            // the technical process name for disambiguation.
            let process_label = catalog_process_notification_label(
                state,
                event.pid.unwrap_or_default(),
                &event.process_name,
                event.process_path.as_deref().unwrap_or_default(),
            );
            blocks.push((
                event.time_unix_ms,
                format!(
                    "{}  FW {} → {}:{}",
                    format_unix_time((event.time_unix_ms / 1000) as i64),
                    process_label,
                    event.destination,
                    event.destination_port.unwrap_or(0)
                ),
            ));
        }
    }
    blocks.sort_by_key(|(time, _)| std::cmp::Reverse(*time));
    let rows = blocks
        .into_iter()
        .take(5)
        .map(|(_, text)| text.into())
        .collect::<Vec<SharedString>>();
    panel.set_protection_block_rows(ModelRc::new(VecModel::from(rows)));
}

fn tray_protection_state_for(
    adblock: Option<&snm_core::AdblockStatus>,
    firewall: Option<&snm_core::FirewallDaemonStatus>,
    now_ms: u64,
) -> tray::TrayProtectionState {
    if adblock.is_none() && firewall.is_none() {
        return tray::TrayProtectionState::Unknown;
    }
    let adblock_error = adblock.is_some_and(|status| {
        status.last_error.is_some() || (status.enabled && !status.resolver_running)
    });
    let firewall_error = firewall
        .is_some_and(|status| !status.last_error.is_empty() || (status.enabled && !status.active));
    let paused = adblock.is_some_and(|status| {
        status.paused_until_unix_ms != 0 && status.paused_until_unix_ms > now_ms
    });
    let adblock_protected = adblock.is_some_and(|status| status.enabled && status.resolver_running);
    let firewall_protected = firewall.is_some_and(|status| status.enabled && status.active);
    if adblock_error || firewall_error {
        tray::TrayProtectionState::Error
    } else if paused {
        tray::TrayProtectionState::Paused
    } else if !adblock_protected && !firewall_protected {
        tray::TrayProtectionState::Off
    } else {
        tray::TrayProtectionState::Normal
    }
}

fn refresh_tray_protection_state() {
    let adblock = LAST_ADBLOCK_STATUS
        .lock()
        .ok()
        .and_then(|status| status.clone());
    let firewall = firewall_ui::last_firewall_status();
    tray::set_tray_protection_state(tray_protection_state_for(
        adblock.as_ref(),
        firewall.as_ref(),
        epoch_millis(),
    ));
}

fn current_encrypted_dns_config() -> EncryptedDnsConfig {
    LAST_ADBLOCK_STATUS
        .lock()
        .ok()
        .and_then(|status| status.as_ref().map(|status| status.encrypted_dns.clone()))
        .unwrap_or_default()
}

fn encrypted_dns_protocol_display(protocol: EncryptedDnsProtocol) -> &'static str {
    match protocol {
        EncryptedDnsProtocol::Tls => "DoT",
        EncryptedDnsProtocol::Https => "DoH",
    }
}

fn encrypted_dns_configured_summary(config: &EncryptedDnsConfig) -> String {
    let Some(primary) = config.servers.first() else {
        return format!(
            "no encrypted resolver · {}",
            encrypted_dns_protocol_display(config.protocol)
        );
    };
    let label = if primary.name.trim().is_empty() {
        primary.server_name.as_str()
    } else {
        primary.name.as_str()
    };
    let backups = match config.servers.len().saturating_sub(1) {
        0 => String::new(),
        1 => " · +1 backup".to_string(),
        count => format!(" · +{count} backups"),
    };
    format!(
        "{label} · {}{backups}",
        encrypted_dns_protocol_display(config.protocol)
    )
}

fn count_text(count: u64, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("1 {singular}")
    } else {
        format!("{count} {plural}")
    }
}

fn encrypted_dns_test_result_message(result: &Result<String, String>) -> String {
    match result {
        Ok(message) if message.starts_with("Encrypted DNS test") => message.clone(),
        Ok(message) => format!("Encrypted DNS test succeeded: {message}"),
        Err(error) => format!("Encrypted DNS test failed: {error}"),
    }
}

fn encrypted_dns_status_text(status: &snm_core::AdblockStatus) -> String {
    let config = &status.encrypted_dns;
    if !config.enabled {
        return "Encrypted DNS off".into();
    }
    let configured = encrypted_dns_configured_summary(config);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    if config.captive_portal_until_unix_ms > now_ms {
        let remaining_seconds = (config.captive_portal_until_unix_ms - now_ms) / 1000;
        return format!(
            "Captive-portal mode: plaintext network DNS for another {}m{:02}s · configured {} bypassed",
            remaining_seconds / 60,
            remaining_seconds % 60,
            configured
        );
    }
    let runtime = &status.encrypted_dns_status;
    if !runtime.active {
        return format!("{configured} configured · resolver not running");
    }

    let mut parts = vec![format!("configured {configured}")];
    if runtime.last_server.is_empty() {
        parts.push("no successful encrypted query yet".into());
    } else {
        parts.push(format!(
            "last {} · {} · {} ms",
            runtime.last_server,
            if runtime.last_protocol == "https" {
                "DoH"
            } else {
                "DoT"
            },
            runtime.last_latency_ms
        ));
    }
    parts.push(count_text(
        runtime.encrypted_failures_total,
        "failure",
        "failures",
    ));
    if runtime.plain_fallback_total > 0 {
        parts.push(count_text(
            runtime.plain_fallback_total,
            "plaintext fallback",
            "plaintext fallbacks",
        ));
    }
    if !runtime.last_error.is_empty() {
        parts.push(format!("error: {}", runtime.last_error));
    }
    parts.join(" · ")
}

fn start_adblock_status_worker(tx: crossbeam_channel::Sender<AdblockUiMessage>) {
    spawn_named("snm-adblock-ui", move || {
        loop {
            let mut status = adblock_client::status();
            // The two permissively licensed defaults ship compressed with the
            // application so first-run filtering works offline. Install them
            // exactly once; later refresh jobs replace them from upstream.
            if !ADBLOCK_SEED_ATTEMPTED.swap(true, Ordering::SeqCst)
                && let Ok(existing) = &status
                && let Ok(inserted) = seed_missing_bundled_adblock_lists(existing)
                && inserted > 0
            {
                status = adblock_client::status();
            }
            let _ = tx.send(AdblockUiMessage::Status(status.map(Box::new)));
            std::thread::sleep(Duration::from_secs(5));
        }
    });
}

fn update_all_adblock_lists(db: &Db) -> Result<(String, Vec<(String, String)>), String> {
    let status = adblock_client::status()?;
    struct Job {
        list_id: u32,
        name: String,
        license: String,
        category: String,
        url: String,
    }
    let mut jobs = Vec::new();
    for feed in ADBLOCK_DEFAULT_FEEDS {
        if !status.lists.iter().any(|list| list.list_id == feed.list_id) {
            jobs.push(Job {
                list_id: feed.list_id,
                name: feed.name.into(),
                license: feed.license.into(),
                category: default_adblock_category(feed.list_id).into(),
                url: feed.url.into(),
            });
        }
    }
    for list in status.lists {
        if let Some(url) = list.url {
            jobs.push(Job {
                list_id: list.list_id,
                name: list.name,
                license: list.license,
                category: list.category,
                url,
            });
        }
    }
    if jobs.is_empty() {
        return Ok(("No remote adblock lists are configured".into(), Vec::new()));
    }
    let mut updated = 0usize;
    let mut unchanged = 0usize;
    let mut errors = Vec::new();
    for job in jobs {
        let result = download_text_capped(&job.url, db).and_then(|content| {
            let Some(content) = content else {
                return Ok(false);
            };
            adblock_client::replace_list(
                job.list_id,
                &job.name,
                &job.license,
                &job.category,
                Some(job.url.clone()),
                content,
            )?;
            Ok(true)
        });
        match result {
            Ok(true) => updated += 1,
            Ok(false) => unchanged += 1,
            Err(e) => errors.push((job.name.clone(), e)),
        }
    }
    let failure_text = errors
        .iter()
        .map(|(name, error)| format!("{name}: {error}"))
        .collect::<Vec<_>>()
        .join("; ");
    if errors.is_empty() {
        Ok((
            format!("Updated {updated} adblock lists; {unchanged} unchanged"),
            errors,
        ))
    } else if updated > 0 {
        Ok((
            format!("Updated {updated} adblock lists; {failure_text}"),
            errors,
        ))
    } else {
        Err(failure_text)
    }
}

fn start_adblock_list_updates(
    tx: crossbeam_channel::Sender<AdblockUiMessage>,
    db: Arc<Db>,
) -> bool {
    if ADBLOCK_UPDATE_RUNNING.swap(true, Ordering::SeqCst) {
        return false;
    }
    std::thread::spawn(move || {
        let (succeeded, message, failures) = match update_all_adblock_lists(&db) {
            Ok((message, failures)) => (failures.is_empty(), message, failures),
            Err(e) => (
                false,
                format!("Adblock list update failed: {e}"),
                vec![("adblock lists".into(), e)],
            ),
        };
        let _ = tx.send(AdblockUiMessage::ListUpdateSummary(message));
        for (name, error) in failures {
            let _ = tx.send(AdblockUiMessage::ListUpdateFailed(name, error));
        }
        let _ = tx.send(AdblockUiMessage::UpdatesFinished(succeeded));
        let _ = tx.send(AdblockUiMessage::Status(
            adblock_client::status().map(Box::new),
        ));
        ADBLOCK_UPDATE_RUNNING.store(false, Ordering::SeqCst);
    });
    true
}

fn maybe_schedule_adblock_updates(db: &Arc<Db>, tx: &crossbeam_channel::Sender<AdblockUiMessage>) {
    let index = db
        .get_setting("adblock_update_index", "1")
        .parse::<i32>()
        .unwrap_or(1);
    let interval = match index {
        1 => 24 * 60 * 60,
        2 => 7 * 24 * 60 * 60,
        _ => return,
    };
    let now = now_unix();
    let last = db
        .get_setting("last_adblock_update", "0")
        .parse::<i64>()
        .unwrap_or(0);
    if now.saturating_sub(last) < interval {
        return;
    }
    // Spread update requests without coordinating with any remote service. The
    // first run uses a short delay; later daily/weekly runs use up to thirty
    // minutes, as required for feed operators.
    let maximum_jitter = if last == 0 { 120 } else { 30 * 60 };
    let not_before = db
        .get_setting("next_adblock_update", "0")
        .parse::<i64>()
        .unwrap_or(0);
    if not_before == 0 {
        let jitter = (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos()
            % (maximum_jitter as u32 + 1)) as i64;
        db.set_setting("next_adblock_update", &(now + jitter).to_string());
        return;
    }
    if now < not_before {
        return;
    }
    start_adblock_list_updates(tx.clone(), Arc::clone(db));
}

fn suggested_category_rank(category: &str) -> usize {
    match category {
        "Core & Privacy" => 0,
        "Security" => 1,
        "Multipurpose" => 2,
        "Annoyances" => 3,
        "Resource Abuse & Mining" => 4,
        "Regional" => 5,
        _ => 6,
    }
}

fn suggested_adblock_rows() -> Vec<SuggestedAdblockRow> {
    let installed_urls = LAST_ADBLOCK_STATUS
        .lock()
        .ok()
        .and_then(|status| {
            status.as_ref().map(|status| {
                status
                    .lists
                    .iter()
                    .filter_map(|list| list.url.clone())
                    .collect::<HashSet<_>>()
            })
        })
        .unwrap_or_default();
    let pending = PENDING_SUGGESTED_ADBLOCK
        .lock()
        .map(|pending| pending.clone())
        .unwrap_or_default();
    let mut rows = SUGGESTED_ADBLOCK_FEEDS
        .iter()
        .enumerate()
        .map(|(index, feed)| SuggestedAdblockRow {
            feed_index: index as i32,
            name: feed.name.into(),
            url: feed.url.into(),
            category: feed.category.into(),
            license: feed.license.into(),
            description: feed.description.into(),
            installed: installed_urls.contains(feed.url),
            pending: pending.contains(&index),
            is_header: false,
            collapsed: false,
        })
        .collect::<Vec<_>>();
    rows.sort_by_key(|row| suggested_category_rank(&row.category));
    let collapsed_groups = COLLAPSED_ADBLOCK_GROUPS
        .lock()
        .map(|groups| groups.clone())
        .unwrap_or_default();
    let mut grouped = Vec::with_capacity(rows.len() + 8);
    let mut index = 0usize;
    while index < rows.len() {
        let category = rows[index].category.clone();
        let end = rows[index..]
            .iter()
            .position(|row| row.category != category)
            .map(|offset| index + offset)
            .unwrap_or(rows.len());
        let collapsed = collapsed_groups.contains(category.as_str());
        grouped.push(SuggestedAdblockRow {
            feed_index: -1,
            name: category.clone(),
            url: "".into(),
            category: category.clone(),
            license: "".into(),
            description: format!("{} lists", end - index).into(),
            installed: false,
            pending: false,
            is_header: true,
            collapsed,
        });
        if !collapsed {
            grouped.extend(rows[index..end].iter().cloned());
        }
        index = end;
    }
    grouped
}

fn refresh_suggested_adblock_rows(app: &AppWindow) {
    app.set_suggested_adblock_rows(ModelRc::new(VecModel::from(suggested_adblock_rows())));
}

fn apply_adblock_status(
    app: &AppWindow,
    status: &snm_core::AdblockStatus,
    load_personal: bool,
    state: Option<&mut AppState>,
) {
    if let Ok(mut cached) = LAST_ADBLOCK_STATUS.lock() {
        *cached = Some(status.clone());
    }
    app.set_adblock_enabled(status.enabled);
    app.set_adblock_running(status.resolver_running);
    app.set_adblock_paused(status.paused_until_unix_ms != 0);
    app.set_adblock_error_text(status.last_error.clone().unwrap_or_default().into());
    app.set_adblock_encrypted_status_text(encrypted_dns_status_text(status).into());
    if load_personal {
        app.set_adblock_encrypted_dns_index(encrypted_dns_index(&status.encrypted_dns));
        app.set_adblock_encrypted_custom_text(
            encrypted_dns_custom_text(&status.encrypted_dns).into(),
        );
        app.set_adblock_encrypted_exceptions_text(
            status.encrypted_dns.exceptions.join(", ").into(),
        );
        app.set_adblock_encrypted_timeout_text(
            status.encrypted_dns.failover_timeout_ms.to_string().into(),
        );
        app.set_adblock_encrypted_fallback(status.encrypted_dns.allow_plain_fallback);
    }
    let blocked_percent = if status.stats.queries_total > 0 {
        (status.stats.blocked_total as f64 * 100.0) / status.stats.queries_total as f64
    } else {
        0.0
    };
    app.set_adblock_status_text(
        format!(
            "{} · {} domain + {} network rules",
            if status.paused_until_unix_ms != 0 {
                "paused"
            } else if status.resolver_running {
                "active"
            } else {
                "stopped"
            },
            status.domain_rule_count,
            status.network_rule_count,
        )
        .into(),
    );
    app.set_adblock_queries_text(status.stats.queries_total.to_string().into());
    app.set_adblock_blocked_text(status.stats.blocked_total.to_string().into());
    app.set_adblock_percent_text(format!("{blocked_percent:.1}%").into());
    app.set_adblock_rules_text(
        format!(
            "{} domain + {} network",
            status.domain_rule_count, status.network_rule_count
        )
        .into(),
    );
    app.set_adblock_listen_text(status.bound_addresses.join(", ").into());
    app.set_adblock_active_domains_text(status.stats.active_unique_domains.to_string().into());
    let mut blocked_counts = HashMap::<&str, u32>::new();
    for query in &status.recent_queries {
        if query.result == "blocked" {
            *blocked_counts.entry(query.name.as_str()).or_insert(0) += 1;
        }
    }
    let mut top_blocked = blocked_counts.into_iter().collect::<Vec<_>>();
    top_blocked.sort_by(|(name_a, count_a), (name_b, count_b)| {
        count_b.cmp(count_a).then_with(|| name_a.cmp(name_b))
    });
    app.set_adblock_top_blocked_text(if top_blocked.is_empty() {
        "none".into()
    } else {
        top_blocked
            .iter()
            .take(2)
            .map(|(name, count)| format!("{name} ×{count}"))
            .collect::<Vec<_>>()
            .join(", ")
            .into()
    });
    let last_update = status
        .lists
        .iter()
        .map(|list| list.updated_unix_ms)
        .max()
        .unwrap_or(0);
    app.set_adblock_last_update_text(
        if last_update == 0 {
            "never".into()
        } else {
            format_unix_time((last_update / 1000) as i64)
        }
        .into(),
    );
    app.set_adblock_block_answer_index(if status.blocked_answer == "Nxdomain" {
        1
    } else {
        0
    });
    app.set_adblock_query_log_index(match status.query_log_mode.as_str() {
        "Full" => 0,
        "Off" => 2,
        _ => 1,
    });
    if load_personal {
        app.set_adblock_allow_text(status.personal_allow_content.clone().into());
        app.set_adblock_block_text(status.personal_block_content.clone().into());
    }

    let lists = status
        .lists
        .iter()
        .map(|list| AdblockListRow {
            list_id: list.list_id as i32,
            name: list.name.clone().into(),
            url: list.url.clone().unwrap_or_else(|| "built in".into()).into(),
            category: if list.category.is_empty() {
                "Custom".into()
            } else {
                list.category.clone().into()
            },
            license: list.license.clone().into(),
            rules: (list.domain_rules + list.network_rules).to_string().into(),
            unsupported: list.unsupported_lines.to_string().into(),
            updated: {
                let updated = format_unix_time((list.updated_unix_ms / 1000) as i64);
                let age_ms =
                    ((now_unix().max(0) as u64) * 1000).saturating_sub(list.updated_unix_ms);
                if age_ms > 30 * 86_400_000 {
                    format!("{updated} · stale").into()
                } else {
                    updated.into()
                }
            },
            enabled: list.enabled,
            assistant_highlighted: ASSISTANT_ADBLOCK_LIST_FOCUS
                .lock()
                .ok()
                .and_then(|focus| *focus)
                == Some(list.list_id),
        })
        .collect::<Vec<_>>();
    app.set_adblock_list_rows(ModelRc::new(VecModel::from(lists)));

    refresh_suggested_adblock_rows(app);

    let filter = app.get_adblock_query_filter().trim().to_lowercase();
    let icon_preferences = state
        .as_deref()
        .map(|state| state.icon_preferences)
        .unwrap_or_default();
    let mut state = state;
    let queries = status
        .recent_queries
        .iter()
        .rev()
        .filter(|query| {
            filter.is_empty()
                || query.name.to_lowercase().contains(&filter)
                || query.query_type.to_lowercase().contains(&filter)
                || query.result.to_lowercase().contains(&filter)
                || query
                    .matched_pattern
                    .as_deref()
                    .unwrap_or_default()
                    .to_lowercase()
                    .contains(&filter)
                || query
                    .client_process_name
                    .as_deref()
                    .unwrap_or_default()
                    .to_lowercase()
                    .contains(&filter)
        })
        .map(|query| {
            // CAT-10/CAT-12: the "asking application" and the domain's catalog
            // name are resolved only at display time, from the GUI's own
            // catalog and session caches — the daemon records raw facts only.
            let client = state
                .as_deref()
                .map(|s| adblock_query_client_label(s, query))
                .unwrap_or_else(|| {
                    query
                        .client_process_name
                        .clone()
                        .unwrap_or_else(|| "—".into())
                });
            let catalog_match = state
                .as_deref_mut()
                .and_then(|s| cached_domain_lookup(s, &query.name));
            let list_category = query
                .list_id
                .and_then(|list_id| status.lists.iter().find(|list| list.list_id == list_id))
                .map(|list| list.category.as_str())
                .filter(|category| !category.trim().is_empty());
            let catalog_brand_icon = catalog_match
                .as_ref()
                .filter(|found| icon_preferences.show_brand_logos && !found.icon.trim().is_empty())
                .map(|found| {
                    icons::catalog_or_category_icon(&found.icon, &found.category, icon_preferences)
                });
            let catalog_icon = catalog_match
                .as_ref()
                .map(|found| icons::category_icon(&found.category));
            let icon = catalog_brand_icon
                .or_else(|| list_category.map(icons::category_icon))
                .or(catalog_icon)
                .unwrap_or_else(|| icons::category_icon("domain"));
            let catalog = catalog_match
                .map(|found| {
                    let display = catalog_match_display_name(&found, &query.name);
                    if found.category.is_empty() {
                        display
                    } else {
                        format!("{display} · {}", found.category)
                    }
                })
                .unwrap_or_else(|| "—".into());
            AdblockQueryRow {
                time: format_unix_time((query.time_unix_ms / 1000) as i64).into(),
                name: query.name.clone().into(),
                query_type: query.query_type.clone().into(),
                result: query.result.clone().into(),
                pattern: query
                    .matched_pattern
                    .clone()
                    .or_else(|| query.list_id.map(|id| format!("list {id}")))
                    .unwrap_or_else(|| "—".into())
                    .into(),
                client: client.into(),
                catalog: catalog.into(),
                icon,
            }
        })
        .collect::<Vec<_>>();
    app.set_adblock_query_rows(ModelRc::new(VecModel::from(queries)));
}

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

fn compile_blacklist_snapshot(
    db: &Db,
    shared: &scorecard::SharedBlacklistMatcher,
    seed_in_progress: &AtomicBool,
) -> BlacklistSnapshot {
    while seed_in_progress.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(25));
    }
    loop {
        let revision = db.blacklist_revision();
        let mut matcher = BlacklistMatcher::default();
        let mut preview = Vec::new();
        let mut feed_stats = BTreeMap::<String, (usize, usize, i64, i64)>::new();
        let mut threat_indicator_sources = firewall_ui::ThreatIndicatorSourceMap::new();
        let mut threat_source_interner = HashMap::<String, Arc<str>>::new();
        let shared_current = {
            let guard = shared
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.as_ref().and_then(|(shared_revision, matcher)| {
                (*shared_revision == revision).then(|| Arc::clone(matcher))
            })
        };
        let mut after_id = 0_i64;
        loop {
            let entries = db.blacklists_after_id(after_id, db::BLACKLIST_SCAN_BATCH_ROWS);
            let Some(last) = entries.last() else {
                break;
            };
            after_id = last.id;
            let count = entries.len();
            if preview.len() < 500 {
                let needed = 500 - preview.len();
                preview.extend(entries.iter().take(needed).cloned());
            }
            for entry in entries {
                let stat = match feed_stats.get_mut(&entry.source) {
                    Some(stat) => stat,
                    None => feed_stats.entry(entry.source.clone()).or_default(),
                };
                stat.0 += 1;
                if entry.enabled {
                    stat.1 += 1;
                    // Kernel-attributed hits report the canonical enforcement
                    // value, so index enabled numeric rows by that form rather
                    // than the stored text.
                    if let Some(key) = security::threat_indicator_key(&entry.kind, &entry.value) {
                        let indicator = threat_indicator_sources
                            .entry((entry.kind.clone(), key))
                            .or_default();
                        indicator.row_ids.push(entry.id);
                        let interned =
                            if let Some(existing) = threat_source_interner.get(&entry.source) {
                                Arc::clone(existing)
                            } else {
                                let interned: Arc<str> = Arc::from(entry.source.as_str());
                                threat_source_interner
                                    .insert(entry.source.clone(), Arc::clone(&interned));
                                interned
                            };
                        if !indicator
                            .sources
                            .iter()
                            .any(|source| &**source == entry.source.as_str())
                        {
                            indicator.sources.push(interned);
                        }
                    }
                }
                stat.2 += entry.usage_count;
                stat.3 = stat.3.max(entry.last_used);
                if shared_current.is_none() {
                    matcher.add_entry(entry);
                }
            }
            if count < db::BLACKLIST_SCAN_BATCH_ROWS {
                break;
            }
        }
        if db.blacklist_revision() != revision || seed_in_progress.load(Ordering::Relaxed) {
            continue;
        }
        let (matcher, newly_compiled) = if let Some(matcher) = shared_current {
            (matcher, false)
        } else {
            (Arc::new(matcher.finish()), true)
        };
        if db.blacklist_revision() != revision || seed_in_progress.load(Ordering::Relaxed) {
            continue;
        }
        if newly_compiled {
            let mut guard = shared
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let replace = guard
                .as_ref()
                .is_none_or(|(shared_revision, _)| *shared_revision <= revision);
            if replace {
                *guard = Some((revision, Arc::clone(&matcher)));
            }
        }
        return BlacklistSnapshot {
            revision,
            preview,
            matcher,
            feed_stats: feed_stats
                .into_iter()
                .map(|(source, (total, enabled, matches, last_used))| {
                    (source, total, enabled, matches, last_used)
                })
                .collect(),
            threat_indicator_sources,
        };
    }
}

fn start_catalog_load_worker() -> Receiver<crate::catalog::Catalog> {
    let (result_tx, result_rx) = bounded::<crate::catalog::Catalog>(1);
    spawn_named("snm-catalog", move || {
        let _ = result_tx.send(crate::catalog::Catalog::load());
    });
    result_rx
}

fn refresh_firewall_catalog_services(
    app: &AppWindow,
    catalog: &crate::catalog::Catalog,
    catalog_services: &RefCell<Vec<crate::catalog::CatalogServiceEntry>>,
) {
    let entries = catalog.service_entries_with_domains();
    catalog_services.replace(entries);
    let borrowed = catalog_services.borrow();
    firewall_ui::set_firewall_catalog_service_choices(app, borrowed.as_slice());
}

fn start_blacklist_snapshot_worker(
    db: Arc<Db>,
    shared: scorecard::SharedBlacklistMatcher,
    seed_in_progress: Arc<AtomicBool>,
) -> (Sender<u64>, Receiver<BlacklistSnapshot>) {
    let (request_tx, request_rx) = bounded::<u64>(8);
    let (result_tx, result_rx) = bounded::<BlacklistSnapshot>(2);
    spawn_named("snm-blacklist", move || {
        while request_rx.recv().is_ok() {
            while request_rx.try_recv().is_ok() {}
            let snapshot = compile_blacklist_snapshot(&db, &shared, &seed_in_progress);
            if result_tx.send(snapshot).is_err() {
                break;
            }
        }
    });
    (request_tx, result_rx)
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
    assistant_reset_clicked_at: Option<std::time::Instant>,
    assistant_clear_learned_clicked_at: Option<std::time::Instant>,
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
            assistant_reset_clicked_at: None,
            assistant_clear_learned_clicked_at: None,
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

fn assistant_review_request(
    state: &AppState,
    trigger: assistant::ui_glue::AssistantReviewTrigger,
) -> assistant::ui_glue::AssistantReviewRequest {
    let adblock_status = LAST_ADBLOCK_STATUS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    assistant::ui_glue::AssistantReviewRequest {
        trigger,
        firewall_status: if state.assistant_firewall_status_available {
            firewall_ui::last_firewall_status()
        } else {
            None
        },
        adblock_status: if state.assistant_adblock_status_available {
            adblock_status
        } else {
            None
        },
        daemon_status: None,
        tls_status: firewall_ui::last_tls_status(),
        scorecard_items: state
            .scorecard_review_published
            .then(|| state.scorecard_items.clone()),
        network_inventory: state.network_inventory.clone(),
    }
}

fn send_assistant_review(
    state: &mut AppState,
    tx: &Sender<assistant::ui_glue::AssistantReviewRequest>,
    trigger: assistant::ui_glue::AssistantReviewTrigger,
) -> bool {
    if !state.assistant_review_enabled {
        state.assistant_throttle.clear_pending();
        return false;
    }
    let request = assistant_review_request(state, trigger);
    if tx.try_send(request).is_ok() {
        true
    } else {
        state.assistant_throttle.cancel_in_flight(trigger);
        false
    }
}

fn queue_assistant_review(
    state: &mut AppState,
    tx: &Sender<assistant::ui_glue::AssistantReviewRequest>,
    trigger: assistant::ui_glue::AssistantReviewTrigger,
) -> bool {
    if !state.assistant_review_enabled {
        state.assistant_throttle.clear_pending();
        return false;
    }
    state
        .assistant_throttle
        .request(std::time::Instant::now(), trigger)
        && send_assistant_review(state, tx, trigger)
}

fn assistant_adjust_runtime_unavailable(
    state: &AppState,
    adjust: &assistant::ui_glue::AssistantAdjustView,
) -> Option<String> {
    if let Some(reason) = adjust.unavailable_reason.as_ref() {
        return Some(reason.clone());
    }
    let plan = assistant::adjust::plan_adjustment(&adjust.target, &adjust.prefill, &adjust.actions);
    let plan = match plan {
        Ok(plan) => plan,
        Err(error) => return Some(error.user_message()),
    };
    match plan {
        assistant::adjust::AssistantAdjustPlan::FirewallRuleEditor(prefill) => {
            let Some(status) = firewall_ui::last_firewall_status() else {
                return Some("firewall status is unavailable".to_string());
            };
            if let Some(rule_id) = prefill.rule_id.as_deref()
                && !status.rules.iter().any(|rule| rule.id == rule_id)
            {
                return Some(format!("firewall rule {rule_id} is no longer present"));
            }
            None
        }
        assistant::adjust::AssistantAdjustPlan::AdblockListSettings { list_id, list_name } => {
            let Some(status) = LAST_ADBLOCK_STATUS.lock().ok().and_then(|cached| cached.clone()) else {
                return Some("adblock status is unavailable".to_string());
            };
            let found = list_id
                .as_deref()
                .and_then(|value| value.parse::<u32>().ok())
                .and_then(|list_id| status.lists.iter().find(|list| list.list_id == list_id))
                .or_else(|| {
                    list_name.as_deref().and_then(|name| {
                        status.lists.iter().find(|list| list.name == name)
                    })
                });
            (found.is_none()).then(|| {
                "the adblock list referenced by the finding is no longer installed".to_string()
            })
        }
        assistant::adjust::AssistantAdjustPlan::NetworkDeviceDetails(prefill)
        | assistant::adjust::AssistantAdjustPlan::NetworkGraphHighlightDevices(prefill) => {
            resolve_assistant_network_devices(state, &prefill).is_empty().then(|| {
                "the network device referenced by the finding is no longer in local inventory"
                    .to_string()
            })
        }
        assistant::adjust::AssistantAdjustPlan::ScorecardDetails { item_key } => {
            (!state.scorecard_items.iter().any(|item| item.item_key == item_key)).then(|| {
                "the scorecard item referenced by the finding is not in the current scorecard result"
                    .to_string()
            })
        }
        assistant::adjust::AssistantAdjustPlan::AppDetails { app } => {
            (!state.rows.values().any(|conn| conn.app == app)).then(|| {
                format!(
                    "application {app:?} has no currently observed connection, so app details are unavailable"
                )
            })
        }
        _ => None,
    }
}

/// Builds the StyledText model value for one glossary-decorated markdown
/// string. Generation is deterministic and validated by focused tests, so
/// parsing should never fail; if it ever does, the row degrades to the exact
/// plain text rather than dropping the finding content.
fn assistant_styled_text(markdown: &str, plain_fallback: &str) -> slint::StyledText {
    slint::StyledText::from_markdown(markdown)
        .unwrap_or_else(|_| slint::StyledText::from_plain_text(plain_fallback))
}

fn refresh_assistant_panel(app: &AppWindow, state: &mut AppState) {
    // Row indices are rebuilt by every refresh, so a definition callout tied
    // to the previous row set is closed rather than left dangling.
    app.set_assistant_glossary_callout_visible(false);
    if !state.assistant_review_enabled {
        app.set_assistant_rerun_enabled(false);
        app.set_assistant_badge_text("".into());
        app.set_assistant_rows(ModelRc::new(VecModel::from(
            Vec::<AssistantFindingRow>::new(),
        )));
        app.set_assistant_last_review_text("Review is off".into());
        app.set_assistant_status_text(
            "Review is off; no new deterministic reviews are running.".into(),
        );
        app.set_assistant_empty_title_text("Review is off".into());
        app.set_assistant_empty_detail_text(
            "Enable Review in Settings > Assistant to evaluate local firewall, adblock, scorecard, TLS, and network facts. Stored results are hidden while Review is off."
                .into(),
        );
        app.set_assistant_show_more_visible(false);
        return;
    }
    app.set_assistant_rerun_enabled(!state.assistant_throttle.in_flight());
    let Some(result) = state.assistant_result.clone() else {
        app.set_assistant_badge_text("".into());
        app.set_assistant_rows(ModelRc::new(VecModel::from(
            Vec::<AssistantFindingRow>::new(),
        )));
        app.set_assistant_last_review_text("No review yet".into());
        app.set_assistant_status_text(
            if state.assistant_throttle.in_flight() {
                "Running the first deterministic review…"
            } else {
                "The first deterministic review has not completed yet."
            }
            .into(),
        );
        app.set_assistant_empty_title_text("No review yet".into());
        app.set_assistant_empty_detail_text(
            "The first deterministic review has not completed yet.".into(),
        );
        app.set_assistant_show_more_visible(false);
        return;
    };

    let finished = format_unix_time(result.finished_unix_ms / 1000);
    let last_review = format!("Last review: {finished}");
    let visible_count = state.assistant_visible_rows.min(result.findings.len());
    let expanded_keys = state.assistant_expanded_keys.clone();
    let rows = result
        .findings
        .iter()
        .take(visible_count)
        .map(|finding| {
            let adjust = |slot: usize| {
                finding
                    .adjusts
                    .get(slot)
                    .map(|adjust| {
                        let unavailable_reason =
                            assistant_adjust_runtime_unavailable(state, adjust);
                        let (instruction, instruction_styled) =
                            if let Some(reason) = unavailable_reason.as_ref() {
                                let mut styled = adjust.instruction_styled.clone();
                                styled.push_str(&assistant::glossary::markdown_escape_plain(
                                    &format!(" Unavailable: {reason}."),
                                ));
                                (
                                    format!("{} Unavailable: {reason}.", adjust.instruction),
                                    styled,
                                )
                            } else {
                                (
                                    adjust.instruction.clone(),
                                    adjust.instruction_styled.clone(),
                                )
                            };
                        (
                            SharedString::from(adjust.label.as_str()),
                            assistant_styled_text(&instruction_styled, &instruction),
                            unavailable_reason.is_none(),
                        )
                    })
                    .unwrap_or_else(|| {
                        (SharedString::default(), slint::StyledText::default(), false)
                    })
            };
            let suggestion = |slot: usize| {
                finding
                    .suggestions
                    .get(slot)
                    .map(|suggestion| {
                        let enabled = match &suggestion.action {
                            assistant::AssistantSuggestionAction::Adjust(adjust_index) => {
                                finding.adjusts.get(*adjust_index).is_some_and(|adjust| {
                                    assistant_adjust_runtime_unavailable(state, adjust).is_none()
                                })
                            }
                            assistant::AssistantSuggestionAction::KeepWatching
                            | assistant::AssistantSuggestionAction::MuteApp => true,
                        };
                        (
                            SharedString::from(suggestion.label.as_str()),
                            SharedString::from(suggestion.consequence_label.as_str()),
                            assistant_styled_text(
                                &suggestion.consequence_styled,
                                &suggestion.consequence,
                            ),
                            enabled,
                        )
                    })
                    .unwrap_or_else(|| {
                        (
                            SharedString::default(),
                            SharedString::default(),
                            slint::StyledText::default(),
                            false,
                        )
                    })
            };
            let (adjust1_label, adjust1_instruction, adjust1_enabled) = adjust(0);
            let (adjust2_label, adjust2_instruction, adjust2_enabled) = adjust(1);
            let (adjust3_label, adjust3_instruction, adjust3_enabled) = adjust(2);
            let (
                suggest1_label,
                suggest1_consequence_label,
                suggest1_consequence,
                suggest1_enabled,
            ) = suggestion(0);
            let (
                suggest2_label,
                suggest2_consequence_label,
                suggest2_consequence,
                suggest2_enabled,
            ) = suggestion(1);
            let (
                suggest3_label,
                suggest3_consequence_label,
                suggest3_consequence,
                suggest3_enabled,
            ) = suggestion(2);
            AssistantFindingRow {
                stable_key: finding.stable_key.as_str().into(),
                severity_rank: finding.severity_rank,
                severity_label: finding.severity_label.as_str().into(),
                confidence_label: finding.confidence_label.as_str().into(),
                title: finding.title.as_str().into(),
                context: finding.context.as_str().into(),
                plain_words: assistant_styled_text(
                    &finding.plain_words_styled,
                    &finding.plain_words,
                ),
                what_saw: finding.what_saw.as_str().into(),
                why: assistant_styled_text(&finding.why_styled, &finding.why),
                if_allowed_label: finding.if_allowed_label.as_str().into(),
                if_allowed: assistant_styled_text(&finding.if_allowed_styled, &finding.if_allowed),
                if_blocked_label: finding.if_blocked_label.as_str().into(),
                if_blocked: assistant_styled_text(&finding.if_blocked_styled, &finding.if_blocked),
                if_ignored_label: finding.if_ignored_label.as_str().into(),
                if_ignored: assistant_styled_text(&finding.if_ignored_styled, &finding.if_ignored),
                steps_text: assistant_styled_text(&finding.steps_text_styled, &finding.steps_text),
                has_glossary: !finding.glossary_term_ids.is_empty(),
                suggest_check_details_first: finding.check_details_first,
                suggest1_label,
                suggest1_consequence_label,
                suggest1_consequence,
                suggest1_enabled,
                suggest2_label,
                suggest2_consequence_label,
                suggest2_consequence,
                suggest2_enabled,
                suggest3_label,
                suggest3_consequence_label,
                suggest3_consequence,
                suggest3_enabled,
                adjust1_label,
                adjust1_instruction,
                adjust1_enabled,
                adjust2_label,
                adjust2_instruction,
                adjust2_enabled,
                adjust3_label,
                adjust3_instruction,
                adjust3_enabled,
                feedback_vote: match finding.feedback_vote {
                    Some(assistant::FeedbackVote::Up) => 1,
                    Some(assistant::FeedbackVote::Down) => 2,
                    None => 0,
                },
                feedback_mixed: finding.feedback_mixed,
                expanded: expanded_keys.contains(&finding.stable_key),
            }
        })
        .collect::<Vec<_>>();
    app.set_assistant_rows(ModelRc::new(VecModel::from(rows)));
    app.set_assistant_badge_text(result.badge_text().into());
    app.set_assistant_last_review_text(last_review.clone().into());
    let mut status_parts = vec![format!(
        "{} open finding(s), {} case(s); showing {} of the top {}",
        result.total_findings,
        result.total_cases,
        visible_count,
        result.findings.len()
    )];
    if result.dismissed_findings > 0 {
        status_parts.push(format!(
            "{} finding(s) hidden by local dismissals or app mutes",
            result.dismissed_findings
        ));
    }
    if result.retained_findings < result.active_findings {
        status_parts.push(format!(
            "storage capped at {} findings",
            result.retained_findings
        ));
    }
    if !result.unavailable_sources.is_empty() {
        let mut unavailable = result
            .unavailable_sources
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        if result.unavailable_sources.len() > 3 {
            unavailable.push_str(&format!(" +{} more", result.unavailable_sources.len() - 3));
        }
        status_parts.push(format!("evidence unavailable: {unavailable}"));
    }
    if let Some(error) = result.errors.first() {
        status_parts.push(format!("review warning: {error}"));
    }
    let empty_detail = if result.errors.is_empty() && result.unavailable_sources.is_empty() {
        last_review
    } else {
        format!("{last_review} · {}", status_parts[1..].join(" · "))
    };
    app.set_assistant_empty_title_text("No issues found".into());
    app.set_assistant_empty_detail_text(empty_detail.into());
    app.set_assistant_status_text(status_parts.join(" · ").into());
    app.set_assistant_show_more_visible(visible_count < result.findings.len());
    app.set_assistant_show_more_text(
        format!("Show more ({} of {})", visible_count, result.findings.len()).into(),
    );
}

fn refresh_assistant_local_data_status(app: &AppWindow, db: &Db) {
    match assistant::store::assistant_local_data_summary(db) {
        Ok(summary) => {
            app.set_assistant_data_status_text(
                format!(
                    "{} used of {} · baseline apps: {} · baseline destinations: {} · baseline hours: {} · dismissals: {} · app mutes: {} · legacy cache rows: {} · feedback rows: {} · coverage rows: {} · first-seen rows: {}",
                    assistant::settings::format_bytes(summary.logical_size_bytes),
                    assistant::settings::format_bytes(summary.size_limit_bytes),
                    summary.baseline_apps,
                    summary.baseline_destinations,
                    summary.baseline_hourly_rows,
                    summary.dismissals,
                    summary.app_mutes,
                    summary.cache_entries,
                    summary.feedback_entries,
                    summary.coverage_entries,
                    summary.finding_states,
                )
                .into(),
            );
            app.set_assistant_restore_dismissed_enabled(
                summary.dismissals > 0 || summary.app_mutes > 0,
            );
        }
        Err(error) => {
            app.set_assistant_data_status_text(
                format!("Assistant local data status is unavailable: {error}").into(),
            );
            app.set_assistant_restore_dismissed_enabled(false);
        }
    }
}

const ASSISTANT_MUTED_LIST_MAX_ROWS: usize = 200;

fn assistant_group_enabled_model(db: &Db) -> ModelRc<bool> {
    let values = assistant::settings::AssistantFindingGroup::ALL
        .iter()
        .map(|group| assistant::settings::finding_group_enabled(db, *group))
        .collect::<Vec<_>>();
    ModelRc::new(VecModel::from(values))
}

fn refresh_assistant_muted_list(app: &AppWindow, db: &Db) {
    match assistant::store::app_mutes(db) {
        Ok(mutes) => {
            let total = mutes.len();
            let mut rows = Vec::new();
            for mute in mutes.iter().take(ASSISTANT_MUTED_LIST_MAX_ROWS) {
                rows.push(AssistantMutedRow {
                    display: SharedString::from(if mute.display.trim().is_empty() {
                        mute.app_key.clone()
                    } else {
                        format!("{} ({})", mute.display, mute.app_key)
                    }),
                    app_key: SharedString::from(mute.app_key.clone()),
                });
            }
            if total > ASSISTANT_MUTED_LIST_MAX_ROWS {
                rows.push(AssistantMutedRow {
                    display: SharedString::from(format!(
                        "and {} more not shown; Restore dismissed clears every mute",
                        total - ASSISTANT_MUTED_LIST_MAX_ROWS
                    )),
                    app_key: SharedString::from(""),
                });
            }
            app.set_assistant_muted_rows(ModelRc::new(VecModel::from(rows)));
        }
        Err(error) => {
            app.set_assistant_muted_rows(ModelRc::new(VecModel::from(
                Vec::<AssistantMutedRow>::new(),
            )));
            app.set_assistant_settings_status_text(
                format!("Could not load the muted application list: {error}").into(),
            );
        }
    }
}

fn assistant_navigation_status(message: &str) -> String {
    format!("{message} Nothing was applied by the Assistant.")
}

fn executable_path_fact(value: &str) -> bool {
    let value = value.trim();
    value.starts_with('/')
        || value.starts_with('\\')
        || (value.len() > 2 && value.as_bytes()[1] == b':' && value.as_bytes()[2] == b'\\')
}

fn prefill_new_firewall_rule_form(
    app: &AppWindow,
    prefill: &assistant::adjust::FirewallRulePrefill,
) {
    app.invoke_firewall_clear_rule_form();
    if prefill.create_block_rule || prefill.create_inbound_block_rule {
        app.set_firewall_rule_action_index(1);
    } else if let Some(action) = prefill.action.as_deref() {
        app.set_firewall_rule_action_index(match action.trim().to_ascii_lowercase().as_str() {
            "allow" => 0,
            "reject" => 2,
            "prompt" | "ask" => 3,
            _ => 1,
        });
    }
    let direction = prefill
        .direction
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase);
    app.set_firewall_rule_direction_index(
        if prefill.create_inbound_block_rule || direction.as_deref() == Some("inbound") {
            1
        } else if direction.as_deref() == Some("both") {
            2
        } else {
            0
        },
    );
    if let Some(protocol) = prefill.protocol.as_deref() {
        app.set_firewall_rule_protocol_index(match protocol.trim().to_ascii_lowercase().as_str() {
            "tcp" => 1,
            "udp" => 2,
            "icmp" | "icmpv6" | "icmp6" => 3,
            _ => 0,
        });
    }
    if let Some(destination) = prefill.destination.as_deref() {
        app.set_firewall_rule_destination(destination.trim().into());
    }
    if let Some(port) = prefill.port.as_deref() {
        app.set_firewall_rule_ports(port.trim().into());
    }
    let mut note_parts = vec!["Prefilled from Assistant review".to_string()];
    if let Some(app_fact) = prefill
        .app
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        if executable_path_fact(app_fact) {
            app.set_firewall_rule_program(app_fact.into());
        } else {
            note_parts.push(format!("application context: {app_fact}"));
        }
    }
    if let Some(interface) = prefill.interface.as_deref() {
        firewall_ui::prefill_firewall_rule_interface(app, interface);
    }
    app.set_firewall_rule_note(
        note_parts
            .join(" · ")
            .chars()
            .take(240)
            .collect::<String>()
            .into(),
    );
    app.set_firewall_rule_lifetime_index(0);
    app.set_firewall_rule_priority_high(false);
}

fn network_device_has_address(device: &network::NetworkDevice, address: &str) -> bool {
    let address = address.trim();
    !address.is_empty()
        && (device
            .ipv4_addresses
            .iter()
            .chain(device.ipv6_addresses.iter())
            .any(|candidate| candidate.eq_ignore_ascii_case(address))
            || device.mac.eq_ignore_ascii_case(address))
}

fn resolve_assistant_network_devices(
    state: &AppState,
    prefill: &assistant::adjust::NetworkDevicePrefill,
) -> Vec<network::NetworkDevice> {
    let mut devices = Vec::new();
    for id in [
        prefill.device_id.as_deref(),
        prefill.other_device_id.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(device) = state.network_devices.iter().find(|device| device.id == id)
            && !devices
                .iter()
                .any(|existing: &network::NetworkDevice| existing.id == device.id)
        {
            devices.push(device.clone());
        }
    }
    if devices.is_empty() {
        for address in [prefill.address.as_deref(), prefill.mac.as_deref()]
            .into_iter()
            .flatten()
        {
            if let Some(device) = state
                .network_devices
                .iter()
                .find(|device| network_device_has_address(device, address))
            {
                devices.push(device.clone());
                break;
            }
        }
    }
    if devices.is_empty()
        && let Some(name) = prefill.device_name.as_deref()
    {
        let mut matches = state
            .network_devices
            .iter()
            .filter(|device| device.display_name() == name || device.user_label == name)
            .take(2);
        if let (Some(device), None) = (matches.next(), matches.next()) {
            devices.push(device.clone());
        }
    }
    devices
}

fn forwarded_device_ips(device: Option<&network::NetworkDevice>, fallback: &str) -> Vec<String> {
    let mut ips = device
        .map(|device| {
            device
                .ipv4_addresses
                .iter()
                .chain(device.ipv6_addresses.iter())
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if ips.is_empty() && !fallback.trim().is_empty() {
        ips.push(fallback.trim().to_string());
    }
    ips.sort();
    ips.dedup();
    ips
}

fn handle_assistant_adjust_request(app: &AppWindow, state: &mut AppState, row: i32, slot: i32) {
    let Some((target, prefill, actions, unavailable)) = state
        .assistant_result
        .as_ref()
        .and_then(|result| result.findings.get(row.max(0) as usize))
        .and_then(|finding| finding.adjusts.get(slot.max(0) as usize))
        .map(|adjust| {
            (
                adjust.target.clone(),
                adjust.prefill.clone(),
                adjust.actions.clone(),
                adjust.unavailable_reason.clone(),
            )
        })
    else {
        app.set_assistant_status_text(
            "That Assistant adjust action is no longer available; no editor was opened.".into(),
        );
        return;
    };
    if let Some(reason) = unavailable {
        app.set_assistant_status_text(format!("{reason}; no editor was opened.").into());
        return;
    }
    let plan = match assistant::adjust::plan_adjustment(&target, &prefill, &actions) {
        Ok(plan) => plan,
        Err(error) => {
            app.set_assistant_status_text(error.user_message().into());
            return;
        }
    };

    let outcome: Result<String, String> = (|| -> Result<String, String> {
        match plan {
            assistant::adjust::AssistantAdjustPlan::FirewallRuleEditor(prefill) => {
                app.set_current_tab(7);
                app.set_firewall_section(1);
                if let Some(rule_id) = prefill.rule_id.as_deref() {
                    let Some(status) = firewall_ui::last_firewall_status() else {
                        return Err(
                            "firewall status is unavailable, so the exact rule cannot be resolved"
                                .to_string(),
                        );
                    };
                    if !status.rules.iter().any(|rule| rule.id == rule_id) {
                        return Err(format!("firewall rule {rule_id} is no longer present"));
                    }
                    app.invoke_firewall_edit_rule(rule_id.into());
                    let mut message = format!("Firewall rule editor opened for {rule_id}");
                    if let Some(other) = prefill
                        .other_rule_id
                        .as_deref()
                        .or(prefill.shadow_rule_id.as_deref())
                    {
                        message.push_str(&format!("; compare it with {other} before saving"));
                    }
                    Ok(message)
                } else {
                    prefill_new_firewall_rule_form(app, &prefill);
                    Ok("Firewall rule editor opened with a deterministic draft".to_string())
                }
            }
            assistant::adjust::AssistantAdjustPlan::FirewallRuleGroupAssignment => {
                app.set_current_tab(7);
                app.set_firewall_section(1);
                app.set_firewall_rule_filter("".into());
                Ok(
                    "Firewall rules opened; edit each ungrouped rule and assign a group manually"
                        .to_string(),
                )
            }
            assistant::adjust::AssistantAdjustPlan::FirewallRuleListExpired => {
                app.set_current_tab(7);
                app.set_firewall_section(1);
                app.set_firewall_rule_filter("".into());
                Ok("Firewall rules opened. Expired rules are removed by the daemon, so there is no expired-only filter; inspect lifetimes manually".to_string())
            }
            assistant::adjust::AssistantAdjustPlan::FirewallControlSettings => {
                app.set_current_tab(7);
                app.set_firewall_section(0);
                Ok(
                    "Firewall overview settings opened without changing the current controls"
                        .to_string(),
                )
            }
            assistant::adjust::AssistantAdjustPlan::FirewallDefaultPolicySettings { direction } => {
                app.set_current_tab(7);
                app.set_firewall_section(0);
                Ok(format!(
                    "Firewall policy controls opened for the {} direction without changing the current policy",
                    direction.as_deref().unwrap_or("relevant")
                ))
            }
            assistant::adjust::AssistantAdjustPlan::FirewallServiceStatusSettings => {
                app.set_current_tab(9);
                app.set_settings_category(0);
                Ok("General service settings opened without changing service state".to_string())
            }
            assistant::adjust::AssistantAdjustPlan::ForwardedDeviceRuleEditor(prefill) => {
                let device_prefill = assistant::adjust::NetworkDevicePrefill {
                    device_id: prefill.device_id.clone(),
                    other_device_id: None,
                    address: Some(prefill.address.clone()),
                    device_name: prefill.device_name.clone(),
                    mac: prefill.mac.clone(),
                };
                let device = resolve_assistant_network_devices(state, &device_prefill)
                    .into_iter()
                    .next();
                let ips = forwarded_device_ips(device.as_ref(), &prefill.address);
                if ips.is_empty() && prefill.mac.as_deref().unwrap_or("").trim().is_empty() {
                    return Err("the finding no longer has an IP or MAC address suitable for a forwarded-device rule".to_string());
                }
                let device_ref = device
                    .as_ref()
                    .map(|device| device.id.clone())
                    .or_else(|| prefill.device_id.clone())
                    .unwrap_or_else(|| format!("forwarded:{}", prefill.address));
                let label = device
                    .as_ref()
                    .map(|device| device.display_name())
                    .or_else(|| prefill.device_name.clone())
                    .unwrap_or_else(|| prefill.address.clone());
                let mac = device
                    .as_ref()
                    .map(|device| device.mac.clone())
                    .or_else(|| prefill.mac.clone())
                    .unwrap_or_default();
                let interface = device
                    .as_ref()
                    .map(|device| device.interface.clone())
                    .or_else(|| prefill.interface.clone())
                    .unwrap_or_default();
                let mac_shared = device.as_ref().is_some_and(|device| {
                    !device.mac.trim().is_empty()
                        && state.network_devices.iter().any(|other| {
                            other.id != device.id
                                && !other.mac.trim().is_empty()
                                && other.mac.eq_ignore_ascii_case(device.mac.trim())
                        })
                });
                app.set_current_tab(7);
                app.set_firewall_section(6);
                firewall_ui::prepare_forwarded_device_rule_form(
                    app,
                    &device_ref,
                    &label,
                    &mac,
                    &ips,
                    &interface,
                    mac_shared,
                );
                if prefill.quarantine {
                    app.invoke_firewall_quarantine_device_rule();
                }
                Ok("Forwarded-device rule editor prefilled; inspect the exact preview and use Save only if it is correct".to_string())
            }
            assistant::adjust::AssistantAdjustPlan::AdblockPersonalList(prefill) => {
                app.set_current_tab(9);
                app.set_settings_category(3);
                let existing = if prefill.allow_list {
                    app.get_adblock_allow_text().to_string()
                } else {
                    app.get_adblock_block_text().to_string()
                };
                let draft = assistant::adjust::prefill_personal_list_draft(
                    &existing,
                    &prefill.entry,
                    prefill.add_if_missing,
                )?;
                if prefill.allow_list {
                    app.set_adblock_allow_text(draft.into());
                } else {
                    app.set_adblock_block_text(draft.into());
                }
                Ok(format!(
                    "Adblock {}list opened with {:?} presented in the unsaved editor draft; use Save only after reviewing it",
                    if prefill.allow_list { "allow" } else { "block" },
                    prefill.entry
                ))
            }
            assistant::adjust::AssistantAdjustPlan::AdblockListSettings { list_id, list_name } => {
                let Some(status) = LAST_ADBLOCK_STATUS
                    .lock()
                    .ok()
                    .and_then(|cached| cached.clone())
                else {
                    return Err(
                        "adblock status is unavailable, so the exact list row cannot be resolved"
                            .to_string(),
                    );
                };
                let list = if let Some(list_id) = list_id
                    .as_deref()
                    .and_then(|value| value.parse::<u32>().ok())
                {
                    status.lists.iter().find(|list| list.list_id == list_id)
                } else {
                    list_name
                        .as_deref()
                        .and_then(|name| status.lists.iter().find(|list| list.name == name))
                };
                let Some(list) = list.cloned() else {
                    return Err(
                        "the adblock list referenced by the finding is no longer installed"
                            .to_string(),
                    );
                };
                if let Ok(mut focus) = ASSISTANT_ADBLOCK_LIST_FOCUS.lock() {
                    *focus = Some(list.list_id);
                }
                app.set_current_tab(9);
                app.set_settings_category(3);
                apply_adblock_status(app, &status, false, Some(state));
                Ok(format!(
                    "Adblock list settings opened with {:?} highlighted; use its existing Update/enable controls after reviewing it",
                    list.name
                ))
            }
            assistant::adjust::AssistantAdjustPlan::DnsSettings {
                target,
                resolver,
                app: app_name,
            } => {
                app.set_current_tab(9);
                app.set_settings_category(3);
                let label = match target {
                    assistant::adjust::DnsSettingsTarget::Bypass => "DNS bypass controls",
                    assistant::adjust::DnsSettingsTarget::Encrypted => "encrypted DNS controls",
                    assistant::adjust::DnsSettingsTarget::Resolver => "resolver controls",
                };
                let context = resolver
                    .as_deref()
                    .map(|value| format!(" for resolver {value:?}"))
                    .or_else(|| {
                        app_name
                            .as_deref()
                            .map(|value| format!(" for application {value:?}"))
                    })
                    .unwrap_or_default();
                Ok(format!(
                    "{label} opened{context}; immediate-apply controls were deliberately not prefilled or changed"
                ))
            }
            assistant::adjust::AssistantAdjustPlan::TlsInspectionExclusions { domain } => {
                app.set_current_tab(7);
                app.set_firewall_section(7);
                if let Some(domain) = domain.as_deref() {
                    let existing = app.get_tls_never_intercept_text().to_string();
                    let draft = assistant::adjust::prefill_comma_list_draft(&existing, domain)?;
                    app.set_tls_never_intercept_text(draft.into());
                    Ok(format!(
                        "TLS inspection exclusions opened with {domain:?} in the unsaved editor field; use Apply TLS settings only after review"
                    ))
                } else {
                    Ok("TLS inspection exclusions opened without changing the draft".to_string())
                }
            }
            assistant::adjust::AssistantAdjustPlan::TlsInspectionSettings => {
                app.set_current_tab(7);
                app.set_firewall_section(7);
                Ok("TLS inspection settings opened without changing consent, scope, or enforcement".to_string())
            }
            assistant::adjust::AssistantAdjustPlan::NetworkDeviceDetails(prefill) => {
                let devices = resolve_assistant_network_devices(state, &prefill);
                let Some(device) = devices.first().cloned() else {
                    return Err("the network device referenced by the finding is no longer in local inventory".to_string());
                };
                app.set_current_tab(network::graph::NETWORK_GRAPH_TAB_ID);
                state.network_graph_selected_id = Some(device.id.clone());
                update_network_graph_model(app, state);
                show_network_device_details(app, state, &device);
                if actions.iter().any(|action| action == "name_device") {
                    app.set_network_device_edit_open(true);
                }
                Ok(format!(
                    "Network device details opened for {}",
                    device.display_name()
                ))
            }
            assistant::adjust::AssistantAdjustPlan::NetworkGraphHighlightDevices(prefill) => {
                let devices = resolve_assistant_network_devices(state, &prefill);
                if devices.is_empty() {
                    return Err("the network device referenced by the finding is no longer in local inventory".to_string());
                }
                state.network_graph_assistant_highlights.clear();
                for device in &devices {
                    state
                        .network_graph_assistant_highlights
                        .insert(device.id.clone());
                }
                state.network_graph_selected_id = devices.first().map(|device| device.id.clone());
                app.set_current_tab(network::graph::NETWORK_GRAPH_TAB_ID);
                update_network_graph_model(app, state);
                Ok(format!(
                    "Network graph opened with {} device(s) highlighted",
                    devices.len()
                ))
            }
            assistant::adjust::AssistantAdjustPlan::ScorecardDetails { item_key } => {
                let Some(item) = state
                    .scorecard_items
                    .iter()
                    .find(|item| item.item_key == item_key)
                    .cloned()
                else {
                    return Err("the scorecard item referenced by the finding is not in the current scorecard result".to_string());
                };
                app.set_current_tab(scorecard::SCORECARD_TAB_ID);
                state.scorecard_selected_key = Some(item.item_key.clone());
                refresh_scorecard_table(app, state);
                open_scorecard_item_details(app, state, &item);
                Ok("Scorecard details opened for the referenced item".to_string())
            }
            assistant::adjust::AssistantAdjustPlan::AppDetails { app: app_name } => {
                if !state.rows.values().any(|conn| conn.app == app_name) {
                    return Err(format!(
                        "application {app_name:?} has no currently observed connection, so its existing app details cannot be opened"
                    ));
                }
                state.selected_app = Some(app_name.clone());
                let icon = icon_for_named_app(state, &app_name);
                show_app_details(app, state, &app_name, icon);
                Ok("Application details opened for the referenced application".to_string())
            }
        }
    })();

    match outcome {
        Ok(message) => {
            let message = assistant_navigation_status(&message);
            app.set_assistant_review_visible(false);
            app.set_details_rule_choice_open(false);
            app.set_assistant_status_text(message.clone().into());
            app.set_status_text(message.into());
        }
        Err(error) => {
            app.set_assistant_status_text(
                format!("Assistant target unavailable: {error}; no change was applied.").into(),
            );
        }
    }
}

fn open_assistant_case(app: &AppWindow, state: &mut AppState, case_id: &str) {
    app.set_details_visible(false);
    app.set_details_rule_choice_open(false);
    app.set_assistant_review_visible(true);
    let target = state.assistant_result.as_ref().and_then(|result| {
        result
            .findings
            .iter()
            .position(|finding| finding.stable_key.as_str() == case_id)
            .map(|index| (index, result.findings.len()))
    });
    let Some((index, visible_case_count)) = target else {
        refresh_assistant_panel(app, state);
        if state.assistant_review_enabled && state.assistant_result.is_some() {
            app.set_assistant_status_text(scorecard::ASSISTANT_CASE_UNAVAILABLE_STATUS.into());
        }
        return;
    };
    state.assistant_visible_rows = state
        .assistant_visible_rows
        .max(index.saturating_add(1))
        .min(visible_case_count);
    state.assistant_expanded_keys.insert(case_id.to_string());
    refresh_assistant_panel(app, state);
}

fn assistant_followup_review_message(
    state: &mut AppState,
    tx: &Sender<assistant::ui_glue::AssistantReviewRequest>,
) -> String {
    if !state.assistant_review_enabled {
        "Review is off, so no follow-up review was queued.".to_string()
    } else if queue_assistant_review(
        state,
        tx,
        assistant::ui_glue::AssistantReviewTrigger::Manual,
    ) {
        "A deterministic review is refreshing the remaining results.".to_string()
    } else if state.assistant_throttle.in_flight() {
        "A follow-up review is queued after the current review.".to_string()
    } else {
        "A follow-up review is queued behind the one-minute throttle.".to_string()
    }
}

fn handle_assistant_dismiss_request(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    tx: &Sender<assistant::ui_glue::AssistantReviewRequest>,
    row: i32,
    scope_index: i32,
) {
    let Some(finding) = state
        .assistant_result
        .as_ref()
        .and_then(|result| result.findings.get(row.max(0) as usize))
        .cloned()
    else {
        app.set_assistant_status_text(
            "The finding is no longer current; no dismissal was stored.".into(),
        );
        return;
    };
    let keys = finding
        .finding_keys
        .iter()
        .filter_map(|key| assistant::StableKey::from_canonical(key.clone()).ok())
        .collect::<Vec<_>>();
    if keys.is_empty() {
        app.set_assistant_status_text(
            "The finding key is invalid; no dismissal was stored.".into(),
        );
        return;
    }
    let (scope, until, label) = match scope_index {
        0 => (assistant::DismissalScope::Once, None, "this once"),
        1 => (
            assistant::DismissalScope::ThirtyDays,
            Some(now_unix().saturating_add(30 * 24 * 60 * 60)),
            "for 30 days",
        ),
        2 => (
            assistant::DismissalScope::AlwaysForItem,
            None,
            "always for this item",
        ),
        _ => {
            app.set_assistant_status_text(
                "Unknown dismissal choice; no dismissal was stored.".into(),
            );
            return;
        }
    };
    let dismissals = keys
        .iter()
        .map(|finding_key| assistant::AssistantDismissal {
            finding_key: finding_key.clone(),
            scope,
            until,
        })
        .collect::<Vec<_>>();
    if let Err(error) = assistant::store::save_dismissals(db, &dismissals) {
        app.set_assistant_status_text(
            format!("Could not store the local dismissal: {error}. Nothing was hidden.").into(),
        );
        return;
    }
    let hidden_count = dismissals.len().max(1);
    if let Some(result) = state.assistant_result.as_mut()
        && let Some(position) = result
            .findings
            .iter()
            .position(|candidate| candidate.stable_key == finding.stable_key)
    {
        result.findings.remove(position);
        assistant::review::prune_removed_cases_from_findings_indexes(
            &mut result.item_findings,
            &mut result.device_findings,
            &BTreeSet::from([finding.stable_key.clone()]),
        );
        result.total_findings = result.total_findings.saturating_sub(hidden_count);
        result.total_cases = result.total_cases.saturating_sub(1);
        result.dismissed_findings = result.dismissed_findings.saturating_add(hidden_count);
    }
    state.mark_scorecard_presentation_changed();
    state.assistant_expanded_keys.remove(&finding.stable_key);
    refresh_assistant_local_data_status(app, db);
    let review_message = assistant_followup_review_message(state, tx);
    refresh_assistant_panel(app, state);
    refresh_scorecard_table(app, state);
    refresh_open_details(app, state);
    refresh_network_graph_if_visible(app, state);
    app.set_assistant_status_text(
        format!(
            "Dismissed {hidden_count} finding(s) {label}; stored only on this device. Restore is available in Settings > Assistant. {review_message}"
        )
        .into(),
    );
}

fn handle_assistant_mute_request(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    tx: &Sender<assistant::ui_glue::AssistantReviewRequest>,
    finding: &assistant::ui_glue::AssistantFindingView,
) {
    let Some(stored_key) = finding
        .app_mute_key
        .as_deref()
        .map(assistant::canonical_app_mute_key)
        .filter(|key| !key.is_empty())
    else {
        app.set_assistant_status_text(
            "No deterministic application key is available for this case, so the app mute was not stored. Nothing was hidden."
                .into(),
        );
        return;
    };
    let display = stored_key.clone();
    let mute = assistant::AssistantAppMute {
        app_key: stored_key.clone(),
        display: display.clone(),
        created: now_unix(),
    };
    if let Err(error) = assistant::store::save_app_mute(db, &mute) {
        app.set_assistant_status_text(
            format!("Could not store the local app mute: {error}. Nothing was hidden.").into(),
        );
        return;
    }

    let mut hidden_count = 0_usize;
    let mut removed_cases = 0_usize;
    if let Some(result) = state.assistant_result.as_mut() {
        let matches_mute = |candidate: &assistant::ui_glue::AssistantFindingView| {
            candidate
                .app_mute_keys
                .iter()
                .any(|key| assistant::canonical_app_mute_key(key) == stored_key)
        };
        let removed_stable_keys = result
            .findings
            .iter()
            .filter(|candidate| matches_mute(candidate))
            .map(|candidate| candidate.stable_key.clone())
            .collect::<Vec<_>>();
        result.findings.retain(|candidate| {
            let remove = matches_mute(candidate);
            if remove {
                hidden_count += candidate.finding_keys.len().max(1);
                removed_cases += 1;
            }
            !remove
        });
        let removed_stable_keys = removed_stable_keys.into_iter().collect::<BTreeSet<_>>();
        for stable_key in &removed_stable_keys {
            state.assistant_expanded_keys.remove(stable_key);
        }
        assistant::review::prune_removed_cases_from_findings_indexes(
            &mut result.item_findings,
            &mut result.device_findings,
            &removed_stable_keys,
        );
        result.total_findings = result.total_findings.saturating_sub(hidden_count);
        result.total_cases = result.total_cases.saturating_sub(removed_cases);
        result.dismissed_findings = result.dismissed_findings.saturating_add(hidden_count);
    }
    state.mark_scorecard_presentation_changed();
    refresh_assistant_local_data_status(app, db);
    refresh_assistant_muted_list(app, db);
    let review_message = assistant_followup_review_message(state, tx);
    refresh_assistant_panel(app, state);
    refresh_scorecard_table(app, state);
    refresh_open_details(app, state);
    refresh_network_graph_if_visible(app, state);
    app.set_assistant_status_text(
        format!(
            "Muted Assistant findings for {display} on this device. Future findings with the same normalized basename key are hidden across destinations; this is not signature-proof identity. Unmute individual keys in Settings > Assistant under Muted applications; Restore dismissed there still clears every dismissal and app mute. {review_message}"
        )
        .into(),
    );
}

fn handle_assistant_suggestion_request(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    tx: &Sender<assistant::ui_glue::AssistantReviewRequest>,
    row: i32,
    slot: i32,
) {
    let Some((finding, action, app_wide_mute)) = state
        .assistant_result
        .as_ref()
        .and_then(|result| result.findings.get(row.max(0) as usize))
        .and_then(|finding| {
            finding
                .suggestions
                .get(slot.max(0) as usize)
                .map(|suggestion| {
                    (
                        finding.clone(),
                        suggestion.action.clone(),
                        suggestion.app_wide,
                    )
                })
        })
    else {
        app.set_assistant_status_text(
            "That suggested next step is no longer available; nothing was changed.".into(),
        );
        return;
    };
    match action {
        assistant::AssistantSuggestionAction::Adjust(adjust_index) => {
            handle_assistant_adjust_request(app, state, row, adjust_index as i32);
        }
        assistant::AssistantSuggestionAction::KeepWatching => {
            handle_assistant_dismiss_request(app, state, db, tx, row, 0);
        }
        assistant::AssistantSuggestionAction::MuteApp if app_wide_mute => {
            handle_assistant_mute_request(app, state, db, tx, &finding);
        }
        assistant::AssistantSuggestionAction::MuteApp => {
            handle_assistant_dismiss_request(app, state, db, tx, row, 2);
        }
    }
}

/// Move one worker message into the UI drain channel and wake the Slint event
/// loop. This keeps channel delivery event-driven; the slow housekeeping timer
/// is not responsible for noticing fresh worker results.
fn start_ui_event_forwarder<T>(
    source: crossbeam_channel::Receiver<T>,
    events: crossbeam_channel::Sender<T>,
    app: slint::Weak<AppWindow>,
) where
    T: Send + 'static,
{
    std::thread::Builder::new()
        .name("snm-ui-forward".into())
        .spawn(move || {
            while let Ok(message) = source.recv() {
                if events.send(message).is_err() {
                    break;
                }
                let app = app.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = app.upgrade() {
                        app.set_ui_wakeup_counter(app.get_ui_wakeup_counter().wrapping_add(1));
                    }
                });
            }
        })
        .expect("cannot start UI forwarding worker thread");
}

fn start_identity_worker(
    requests: crossbeam_channel::Receiver<IdentityResolutionRequest>,
    results: crossbeam_channel::Sender<IdentityResolutionResult>,
) {
    std::thread::Builder::new()
        .name("snm-identity".into())
        .spawn(move || {
            while let Ok(request) = requests.recv() {
                let identity =
                    crate::identify::collect_identity(request.pid, &request.app_name, &request.exe);
                if results
                    .send(IdentityResolutionResult {
                        key: request.key,
                        identity,
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .expect("cannot start identity worker thread");
}

fn icon_preferences_from_db(db: &Db) -> icons::IconPreferences {
    icons::IconPreferences {
        prefer_builtin: db.get_setting("prefer_builtin_icons", "0") == "1",
        show_brand_logos: db.get_setting("show_brand_logos", "1") != "0",
    }
}

fn print_icon_report() {
    let index_ready = icons::prepare_icon_index_blocking(Duration::from_secs(15));
    let mut cache = IconCache::default();
    let process_kind = sysinfo::ProcessRefreshKind::nothing()
        .with_exe(sysinfo::UpdateKind::OnlyIfNotSet)
        .with_cmd(sysinfo::UpdateKind::OnlyIfNotSet);
    let mut system = sysinfo::System::new().expect("sysinfo system initialization failed");
    system.refresh_processes_specifics(sysinfo::ProcessesToUpdate::All, true, process_kind);
    let catalog = catalog::Catalog::load();
    let mut hint_cache = HashMap::<(String, String), (Option<String>, Option<String>)>::new();
    let mut seen = HashSet::new();
    for (pid, process) in system.processes() {
        let app = process.name().to_string_lossy().into_owned();
        let exe = process
            .exe()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        if seen.insert((app.clone(), exe.clone())) {
            let hint_key = (app.to_lowercase(), exe.clone());
            let (catalog_icon, category) = hint_cache
                .entry(hint_key)
                .or_insert_with(|| {
                    catalog
                        .lookup_process(&app, &exe)
                        .map(|found| {
                            (
                                Some(found.icon).filter(|icon| !icon.trim().is_empty()),
                                Some(found.category).filter(|category| !category.trim().is_empty()),
                            )
                        })
                        .unwrap_or((None, None))
                })
                .clone();
            let hints = icons::IconLookupHints {
                catalog_icon,
                category,
                service_name: None,
                preferences: icons::IconPreferences::default(),
            };
            let _ = cache.icon_for_process_with_hints(&app, &exe, pid.as_u32(), &hints);
        }
    }
    print!("{}", icons::format_icon_coverage_report(&cache.coverage()));
    println!("Platform icon index ready: {index_ready}");
    println!(
        "Icon runtime inputs: embedded offline pack and local platform icon files only; no network access"
    );
}

fn main() -> Result<(), Box<dyn Error>> {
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
    if args.len() == 4 && args[1] == "--capture-helper" {
        let port = args[2]
            .parse::<u16>()
            .map_err(|_| "invalid capture-helper port")?;
        crate::capture::run_capture_helper(port, &args[3])?;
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
    firewall_ui::start_status_worker(firewall_tx.clone(), Arc::clone(&control));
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
                let _ = tx.send(crate::geo::download_dbip_databases());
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
            let Some(path) = rfd::FileDialog::new()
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
            let Some(path) = rfd::FileDialog::new()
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
                    let result = snm_app::http::agent(std::time::Duration::from_secs(25))
                        .get(feed.url)
                        .call()
                        .map_err(|err| err.to_string())
                        .and_then(|response| {
                            snm_app::http::read_body_to_string(response)
                                .map_err(|err| err.to_string())
                        });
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
            let Some(path) = rfd::FileDialog::new()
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
            let Some(path) = rfd::FileDialog::new()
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
            let Some(path) = rfd::FileDialog::new()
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
            let Some(path) = rfd::FileDialog::new()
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
            let Some(path) = rfd::FileDialog::new()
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
            let Some(path) = rfd::FileDialog::new()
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
            let Some(directory) = rfd::FileDialog::new().pick_folder() else {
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
            let Some(path) = rfd::FileDialog::new()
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
            let Some(path) = rfd::FileDialog::new()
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
                    state.assistant_reset_clicked_at = None;
                    app.set_assistant_reset_confirm(false);
                    state.assistant_result = None;
                    state.mark_scorecard_presentation_changed();
                    state.assistant_expanded_keys.clear();
                    state.assistant_visible_rows = assistant::ui_glue::INITIAL_PRESENTED_CASES;
                    let message = format!(
                        "Reset assistant data: removed baseline apps: {}, baseline destinations: {}, baseline hours: {}, dismissals: {}, app mutes: {}, legacy cache rows: {}, feedback rows: {}, coverage rows: {}, first-seen rows: {}. Settings and unrelated user data were kept.",
                        stats.baseline_apps,
                        stats.baseline_destinations,
                        stats.baseline_hourly_rows,
                        stats.dismissals,
                        stats.app_mutes,
                        stats.cache_entries,
                        stats.feedback_entries,
                        stats.coverage_entries,
                        stats.finding_states,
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
                    "Click Confirm clear again within six seconds to erase only learned normal-behaviour baseline rows."
                        .into(),
                );
                return;
            }
            match assistant::baseline::clear_learned_data(&db) {
                Ok(stats) => {
                    state.assistant_baseline_ingest.discard_pending();
                    state.assistant_clear_learned_clicked_at = None;
                    app.set_assistant_clear_learned_confirm(false);
                    let message = format!(
                        "Cleared learned normal-behaviour baseline data: removed baseline apps: {}, destinations: {}, hourly rows: {}. Review dismissals, feedback, coverage, settings, and unrelated user data were kept.",
                        stats.apps, stats.destinations, stats.hourly_rows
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
                ADBLOCK_INSTALL_RUNNING.store(false, Ordering::SeqCst);
                let _ = tx.send(AdblockUiMessage::Notice(message));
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
            let Some(path) = rfd::FileDialog::new()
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
            let Some(path) = rfd::FileDialog::new()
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
                let message = match download_text_capped(&url, &db).and_then(|content| {
                    let content = content
                        .ok_or_else(|| "list is unchanged since the cached copy".to_string())?;
                    adblock_client::replace_list(
                        id,
                        &name,
                        "user supplied",
                        "Custom",
                        Some(url.clone()),
                        content,
                    )
                }) {
                    Ok(()) => format!("Updated adblock list from {name}"),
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
                let message = match download_text_capped_fresh(feed.url, &db).and_then(|content| {
                    let content = content
                        .ok_or_else(|| "list is unchanged since the cached copy".to_string())?;
                    adblock_client::replace_list(
                        stable_adblock_list_id(feed.url),
                        feed.name,
                        feed.license,
                        feed.category,
                        Some(feed.url.into()),
                        content,
                    )
                }) {
                    Ok(()) => format!("Added adblock list {}", feed.name),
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
            let Some(path) = rfd::FileDialog::new()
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
                        app.set_tls_status_text("TLS inspection daemon unavailable".into());
                        app.set_tls_error_text(e.into());
                    }
                    FirewallUiMessage::Status(Err(e)) => {
                        {
                            let mut state = state.borrow_mut();
                            state.assistant_firewall_state_known = true;
                            state.assistant_firewall_status_available = false;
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
                    AdblockUiMessage::Status(Ok(status)) => {
                        adblock_daemon_outage_notified = false;
                        let load_personal = !adblock_personal_loaded;
                        let mut app_state = state.borrow_mut();
                        app_state.assistant_adblock_state_known = true;
                        app_state.assistant_adblock_status_available = true;
                        apply_adblock_status(&app, &status, load_personal, Some(&mut app_state));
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
    // The StatusNotifier item is not a Slint SystemTrayIcon, so Slint cannot
    // use it as a reason to keep the event loop alive while every window is hidden.
    slint::run_event_loop_until_quit()?;
    drop(timer);
    {
        let mut state = state.borrow_mut();
        scorecard::flush_on_exit(&mut state.scorecard_ingest, &db);
        assistant::baseline::flush_on_exit(&mut state.assistant_baseline_ingest, &db);
    }
    Ok(())
}

fn notification_pref_default(key: &str) -> Option<bool> {
    match key {
        "notify_favorites"
        | "notify_malware"
        | "notify_blacklist"
        | "notify_adblock"
        | "notify_firewall"
        | "notify_dns"
        | "notify_protection"
        | "notify_connection_timeouts"
        | "notify_program_changed"
        | "notify_firewall_rollback"
        | "notify_connection_waiting"
        | "notify_list_update_failed"
        | "notify_adblock_pause" => Some(true),
        "notify_ads_summary"
        | "notify_forwarded_device"
        | "notify_network_devices"
        | "notify_inbound_blocked"
        | "notify_hide_names"
        | "sound_alerts" => Some(false),
        _ => None,
    }
}

fn notification_pref_enabled(db: &Db, key: &str) -> bool {
    let Some(default) = notification_pref_default(key) else {
        return false;
    };
    let value = db.get_setting(key, if default { "1" } else { "0" });
    if default { value != "0" } else { value == "1" }
}

fn network_device_notifications_enabled(db: &Db) -> bool {
    notification_pref_enabled(db, network::graph::GRAPH_NOTIFY_SETTING)
        || notification_pref_enabled(db, "notify_forwarded_device")
}

fn set_network_device_notifications_enabled(db: &Db, enabled: bool) {
    let value = if enabled { "1" } else { "0" };
    db.set_setting(network::graph::GRAPH_NOTIFY_SETTING, value);
    db.set_setting("notify_forwarded_device", value);
}

fn strip_notification_urls(text: &str) -> String {
    text.split_whitespace()
        .map(|word| {
            let lower = word.to_ascii_lowercase();
            if lower.contains("http://") || lower.contains("https://") {
                "[link]"
            } else {
                word
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn notification_body(db: &Db, message: &str, hidden_message: &str) -> String {
    if notification_pref_enabled(db, "notify_hide_names") {
        strip_notification_urls(hidden_message)
    } else {
        strip_notification_urls(message)
    }
}

fn harmful_domain_notification_key(domain: &str) -> String {
    format!("adblock-harmful-domain:{domain}")
}

fn adblock_list_update_failed_key(name: &str) -> String {
    format!("adblock-list-update-failed:{name}")
}

fn program_changed_notification_key(process: &str) -> String {
    format!("program-changed:{process}")
}

fn firewall_timeout_notification_key(process: &str) -> String {
    format!("firewall-timeout:{process}")
}

fn inbound_blocked_notification_key(port: u16) -> String {
    format!("inbound-blocked:{port}")
}

fn notify_private(
    db: &Db,
    notifier: &Notifier,
    key: &str,
    title: &str,
    message: &str,
    hidden_message: &str,
) -> bool {
    let body = notification_body(db, message, hidden_message);
    let shown = notifier.notify(key, title, &body);
    if shown && notification_pref_enabled(db, "sound_alerts") {
        play_alert_sound();
    }
    shown
}

fn play_alert_sound() {
    std::thread::spawn(|| {
        let Some(path) = ensure_alert_sound() else {
            return;
        };
        #[cfg(target_os = "linux")]
        {
            for command in ["paplay", "aplay"] {
                if std::process::Command::new(command)
                    .arg(&path)
                    .spawn()
                    .is_ok()
                {
                    return;
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let _ = std::process::Command::new("afplay").arg(&path).spawn();
        }
        #[cfg(target_os = "windows")]
        {
            let script = format!(
                "(New-Object Media.SoundPlayer '{}').PlaySync()",
                path.to_string_lossy().replace('\'', "''")
            );
            let _ = std::process::Command::new("powershell")
                .args(["-NoProfile", "-Command", &script])
                .spawn();
        }
    });
}

fn ensure_alert_sound() -> Option<std::path::PathBuf> {
    let path = crate::db::db_path().parent()?.join("alert.wav");
    if path.exists() {
        return Some(path);
    }
    let sample_rate = 44_100u32;
    let duration = sample_rate as usize / 5;
    let mut samples = Vec::with_capacity(duration * 2);
    for index in 0..duration {
        let t = index as f32 / sample_rate as f32;
        let envelope = (1.0 - index as f32 / duration as f32).min(index as f32 / 900.0);
        let value = ((2.0 * std::f32::consts::PI * 880.0 * t).sin() * envelope * 10_000.0) as i16;
        samples.extend_from_slice(&value.to_le_bytes());
    }
    let data_len = samples.len() as u32;
    let mut wav = Vec::with_capacity(44 + samples.len());
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + data_len).to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&(sample_rate * 2).to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    wav.extend_from_slice(&samples);
    std::fs::write(&path, wav).ok()?;
    Some(path)
}

fn instant_to_unix(instant: std::time::Instant) -> i64 {
    let now_instant = std::time::Instant::now();
    let now = now_unix();
    if instant <= now_instant {
        now.saturating_sub(now_instant.duration_since(instant).as_secs() as i64)
    } else {
        now.saturating_add(instant.duration_since(now_instant).as_secs() as i64)
    }
}

fn firewall_prompt_suppressed(environment_suppressed: bool, explicit_review: bool) -> bool {
    environment_suppressed && !explicit_review
}

fn csv_escape(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn csv_row(values: &[String]) -> String {
    values
        .iter()
        .map(|value| csv_escape(value))
        .collect::<Vec<_>>()
        .join(",")
}

fn export_csv_report_files(
    db: &Db,
    directory: &std::path::Path,
    zoom_range: Option<(std::time::Instant, std::time::Instant)>,
) -> String {
    let retention_secs = history_retention_secs(db);
    let cutoff = now_unix() - retention_secs;
    let stamp = now_unix();
    let zoom_unix = zoom_range.map(|(start, end)| (instant_to_unix(start), instant_to_unix(end)));
    let suffix = if zoom_unix.is_some() {
        format!("{stamp}-zoomed")
    } else {
        stamp.to_string()
    };
    let traffic_path = directory.join(format!("spacenetmon-traffic-{suffix}.csv"));
    let connections_path = directory.join(format!("spacenetmon-connections-{suffix}.csv"));
    let events_path = directory.join(format!("spacenetmon-events-{suffix}.csv"));
    let hourly_path = directory.join(format!("spacenetmon-hourly-longterm-{suffix}.csv"));
    let flows_path = directory.join(format!("spacenetmon-router-flows-{suffix}.csv"));

    let mut traffic =
        String::from("timestamp,unix_time,download_bytes_per_second,upload_bytes_per_second\n");
    for sample in db
        .traffic_samples_since(cutoff)
        .into_iter()
        .filter(|sample| {
            zoom_unix.is_none_or(|(start, end)| sample.ts >= start && sample.ts <= end)
        })
    {
        traffic.push_str(&csv_row(&[
            format_ts(sample.ts),
            sample.ts.to_string(),
            format!("{:.2}", sample.rx),
            format!("{:.2}", sample.tx),
        ]));
        traffic.push('\n');
    }

    let mut connections = String::from(
        "first_seen,last_seen,duration_seconds,application,executable,pid,protocol,local_ip,local_port,remote_host,remote_ip,remote_port,service,service_category,state,is_local\n",
    );
    for item in db
        .connection_activity_since(cutoff)
        .into_iter()
        .filter(|item| {
            zoom_unix.is_none_or(|(start, end)| item.last_seen >= start && item.first_seen <= end)
        })
    {
        let conn = &item.conn;
        connections.push_str(&csv_row(&[
            format_ts(item.first_seen),
            format_ts(item.last_seen),
            item.last_seen.saturating_sub(item.first_seen).to_string(),
            conn.app.clone(),
            conn.exe.clone(),
            conn.pid.to_string(),
            conn.proto.clone(),
            conn.local_ip.clone(),
            conn.local_port.to_string(),
            conn.remote_host.clone(),
            conn.remote_ip.clone(),
            conn.remote_port.to_string(),
            conn.service.clone(),
            conn.service_category.clone(),
            conn.state.clone(),
            conn.is_local.to_string(),
        ]));
        connections.push('\n');
    }

    let mut events = String::from("timestamp,unix_time,kind,text\n");
    for event in db.events(5000) {
        events.push_str(&csv_row(&[
            format_ts(event.ts),
            event.ts.to_string(),
            event.kind,
            event.text,
        ]));
        events.push('\n');
    }

    let mut hourly = String::from(
        "hour_timestamp,unix_time,estimated_download_bytes,estimated_upload_bytes,samples,peak_download_bytes_per_second,peak_upload_bytes_per_second\n",
    );
    for row in db.traffic_hourly_since(0) {
        hourly.push_str(&csv_row(&[
            format_ts(row.hour),
            row.hour.to_string(),
            format!("{:.0}", row.rx_bytes),
            format!("{:.0}", row.tx_bytes),
            row.samples.to_string(),
            format!("{:.2}", row.peak_rx),
            format!("{:.2}", row.peak_tx),
        ]));
        hourly.push('\n');
    }

    let mut flows = String::from(
        "timestamp,unix_time,exporter,source_ip,source_port,destination_ip,destination_port,protocol,bytes,packets\n",
    );
    for row in db.flow_records_since(cutoff, 20000) {
        flows.push_str(&csv_row(&[
            format_ts(row.ts),
            row.ts.to_string(),
            row.exporter,
            row.src_ip,
            row.src_port.to_string(),
            row.dst_ip,
            row.dst_port.to_string(),
            row.proto,
            row.bytes.to_string(),
            row.packets.to_string(),
        ]));
        flows.push('\n');
    }

    let write_results = [
        std::fs::write(&traffic_path, traffic),
        std::fs::write(&connections_path, connections),
        std::fs::write(&events_path, events),
        std::fs::write(&hourly_path, hourly),
        std::fs::write(&flows_path, flows),
    ];
    if let Some(err) = write_results.into_iter().find_map(|result| result.err()) {
        return format!("Could not write CSV report: {err}");
    }
    format!("CSV report written to {}", directory.display())
}

fn persist_window_geometry(app: &AppWindow, db: &Db) {
    let size = app.window().size();
    let scale = app.window().scale_factor();
    db.set_setting("window_width", &(size.width as f32 / scale).to_string());
    db.set_setting("window_height", &(size.height as f32 / scale).to_string());
}

fn current_platform() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

fn user_identifiers_from_text(item_key: &str, text: &str) -> Vec<crate::userdb::UserIdentifier> {
    text.lines()
        .filter_map(|line| {
            let (kind, value) = line.split_once('=')?;
            if matches!(kind, "pid" | "publisher" | "package") || value.trim().is_empty() {
                return None;
            }
            Some(crate::userdb::UserIdentifier {
                item_key: item_key.to_string(),
                id_type: kind.to_string(),
                value: value.trim().to_string(),
                ..Default::default()
            })
        })
        .collect()
}

fn scorecard_sort_from_index(index: i32) -> scorecard::ScoreSort {
    match index {
        1 => scorecard::ScoreSort::Name,
        2 => scorecard::ScoreSort::LastSeen,
        3 => scorecard::ScoreSort::Newest,
        _ => scorecard::ScoreSort::Score,
    }
}

/// Resolve the scorecard rows exactly as the tab currently presents them. The
/// logical item list is already in the current stable/sorted order; rebuilding
/// the bounded presentation applies the live mode, query, band, review, and
/// New-this-week controls without cloning the underlying scored items.
fn scorecard_export_items<'a>(
    app: &AppWindow,
    state: &'a AppState,
) -> Vec<&'a scorecard::ScoredItem> {
    let mode = if app.get_scorecard_mode_index() == 0 {
        scorecard::PresentationMode::Applications
    } else {
        scorecard::PresentationMode::Destinations
    };
    let (rows, _) = scorecard::build_table_rows(
        &state.scorecard_items,
        &state.filter,
        app.get_scorecard_band_filter(),
        app.get_scorecard_needs_review_only(),
        app.get_scorecard_new_this_week_only(),
        now_unix(),
        mode,
    );
    let items_by_key = state
        .scorecard_items
        .iter()
        .map(|item| (item.item_key.as_str(), item))
        .collect::<HashMap<_, _>>();
    rows.iter()
        .filter_map(|row| items_by_key.get(row.item_key.as_str()).copied())
        .collect()
}

/// Queue a bounded worker-local resource warm-up without scoring or emitting
/// a Scorecard result. This preserves the explicit hidden-window scoring
/// boundary: the worker opens/validates its catalog and touches small read-only
/// scoring metadata tables, but no item is scored merely because the window is
/// hidden or notifications are disabled.
fn submit_scorecard_resource_warmup(tx: &Sender<scorecard::ScorecardRunRequest>) {
    let now = now_unix();
    let _ = tx.try_send(scorecard::ScorecardRunRequest {
        run_id: 0,
        cutoff_unix: now,
        now_unix: now,
        live_connections: Vec::new(),
        blacklist: Arc::new(Mutex::new(None)),
        geo: Arc::new(GeoResolver::empty()),
        resort: false,
        warmup_only: true,
    });
}

fn submit_scorecard_run(
    tx: &Sender<scorecard::ScorecardRunRequest>,
    state: &mut AppState,
    current_tab: i32,
    window_visible: bool,
    details_visible: bool,
    resort: bool,
) -> bool {
    if !scorecard::should_request_run_with_notifications(
        current_tab,
        window_visible,
        details_visible,
        state.scorecard_notifications_enabled,
    ) {
        return false;
    }
    state.scorecard_run_counter = state.scorecard_run_counter.wrapping_add(1);
    let now = now_unix();
    let retention = history_retention_secs_for_index(state.history_index);
    let live_connections = state
        .rows
        .values()
        .map(|conn| {
            let (first_seen, last_seen) = state
                .activity
                .peek(&conn.key)
                .map(|activity| {
                    (
                        instant_to_unix(activity.first_seen),
                        instant_to_unix(activity.last_seen),
                    )
                })
                .unwrap_or((now, now));
            scorecard::LiveScorecardConnection {
                conn: conn.clone(),
                first_seen,
                last_seen,
                outbound_initiation_observed: state.outbound_initiations.contains(&conn.key),
            }
        })
        .collect();
    let request = scorecard::ScorecardRunRequest {
        run_id: state.scorecard_run_counter,
        cutoff_unix: now.saturating_sub(retention),
        now_unix: now,
        live_connections,
        blacklist: Arc::clone(&state.shared_blacklist_matcher),
        geo: Arc::clone(&state.geo),
        resort,
        warmup_only: false,
    };
    if tx.try_send(request).is_ok() {
        state.scorecard_in_flight = true;
        state.scorecard_last_submitted_at = Some(std::time::Instant::now());
        true
    } else {
        false
    }
}

fn submit_scorecard_run_if_possible(
    state: &mut AppState,
    current_tab: i32,
    window_visible: bool,
    details_visible: bool,
    resort: bool,
) -> bool {
    let tx = SCORECARD_REQUEST_TX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let Some(tx) = tx else { return false };
    submit_scorecard_run(
        &tx,
        state,
        current_tab,
        window_visible,
        details_visible,
        resort,
    )
}

fn detail_rows_from_score(rows: Vec<scorecard::ScoreDetailRow>) -> Vec<DetailRow> {
    rows.into_iter()
        .map(|row| {
            let mut detail = if row.is_section {
                detail_section(&row.label)
            } else {
                detail_row(&row.label, &row.value)
            };
            if !row.history.is_empty() {
                let skip = row
                    .history
                    .len()
                    .saturating_sub(scorecard::SCORECARD_HISTORY_DAYS as usize);
                let points = row.history.iter().skip(skip).collect::<Vec<_>>();
                detail.history_heights = ModelRc::new(VecModel::from(
                    points
                        .iter()
                        .map(|point| 3 + (point.score.clamp(0, 100) * 29 + 50) / 100)
                        .collect::<Vec<_>>(),
                ));
                detail.history_bands = ModelRc::new(VecModel::from(
                    points
                        .iter()
                        .map(|point| scorecard::band_index(point.band))
                        .collect::<Vec<_>>(),
                ));
            }
            detail
        })
        .collect()
}

struct ScoreDetailsPresentation {
    rows: Vec<DetailRow>,
    attention_first: bool,
    score_visible: bool,
    decision: i32,
    assistant_case_id: String,
}

fn score_details_for_conn(
    state: &mut AppState,
    conn: &Connection,
    current_tab: i32,
    window_visible: bool,
) -> ScoreDetailsPresentation {
    let key = scorecard::item_key_for_connection(conn);
    let item = key.as_deref().and_then(|key| {
        state
            .scorecard_items
            .iter()
            .find(|item| item.item_key == key)
    });
    let attention_first = item.is_some_and(|item| item.result.attention_score >= 25);
    let score_visible = item.is_some();
    let decision = item.map(|item| item.decision).unwrap_or(-1);
    let missing = item.is_none();
    let assistant_case_id = key
        .as_deref()
        .and_then(|item_key| {
            scorecard::badge_for_item(
                state
                    .assistant_result
                    .as_ref()
                    .map(|result| &result.item_findings),
                state.assistant_review_enabled,
                item_key,
            )
        })
        .map(|badge| badge.case_id)
        .unwrap_or_default();
    let rows = detail_rows_from_score(scorecard::score_detail_rows(
        item,
        state.scorecard_learning_enabled,
    ));
    if missing && key.is_some() && !state.scorecard_in_flight {
        submit_scorecard_run_if_possible(state, current_tab, window_visible, true, false);
    }
    ScoreDetailsPresentation {
        rows,
        attention_first,
        score_visible,
        decision,
        assistant_case_id,
    }
}

fn score_details_for_app(
    state: &mut AppState,
    conns: &[Connection],
    current_tab: i32,
    window_visible: bool,
) -> Vec<DetailRow> {
    let app_keys = conns
        .iter()
        .filter_map(scorecard::item_key_for_connection)
        .filter_map(|key| key.split_once('|').map(|(app, _)| app.to_string()))
        .collect::<HashSet<_>>();
    let items = state
        .scorecard_items
        .iter()
        .filter(|item| app_keys.contains(&item.app_key))
        .collect::<Vec<_>>();
    let missing = items.is_empty();
    let rows = detail_rows_from_score(scorecard::app_score_rows(
        &items,
        state.scorecard_learning_enabled,
    ));
    if missing && !app_keys.is_empty() && !state.scorecard_in_flight {
        submit_scorecard_run_if_possible(state, current_tab, window_visible, true, false);
    }
    rows
}

fn scorecard_item_for_connection(
    state: &AppState,
    conn: &Connection,
) -> Option<scorecard::ScoredItem> {
    let key = scorecard::item_key_for_connection(conn)?;
    state
        .scorecard_items
        .iter()
        .find(|item| item.item_key == key)
        .cloned()
}

fn details_show_scorecard_item(
    app: &AppWindow,
    state: &AppState,
    item: &scorecard::ScoredItem,
) -> bool {
    app.get_details_visible()
        && app.get_details_context_kind().as_str() == "connection"
        && state.selected_conn_key.as_deref() == Some(item.conn.key.as_str())
}

fn active_scorecard_marks(db: &Db) -> Vec<scorecard::ScorecardMark> {
    let now = now_unix();
    scorecard::load_marks(db)
        .into_iter()
        .filter(|mark| mark.is_active(now))
        .collect()
}

fn refresh_scorecard_marks(app: &AppWindow, db: &Db) {
    let rows = active_scorecard_marks(db)
        .into_iter()
        .map(|mark| ScoreMarkRow {
            scope: mark.scope.as_str().into(),
            key: mark.key.into(),
            decision: if mark.decision == 0 {
                "Looks fine".into()
            } else {
                "Suspicious".into()
            },
            expires: mark
                .expires_at
                .map(format_unix_time)
                .unwrap_or_else(|| "never".into())
                .into(),
        })
        .collect::<Vec<_>>();
    set_model(
        app,
        "scorecard_mark_rows",
        rows,
        AppWindow::set_scorecard_mark_rows,
    );
}

fn scorecard_mark_expiry_for_index(index: i32) -> scorecard::ScorecardMarkExpiry {
    match index {
        0 => scorecard::ScorecardMarkExpiry::ThirtyDays,
        1 => scorecard::ScorecardMarkExpiry::OneYear,
        _ => scorecard::ScorecardMarkExpiry::Never,
    }
}

fn open_scorecard_mark_choice(app: &AppWindow) {
    app.set_details_score_mark_scope_index(0);
    app.set_details_score_mark_expiry_index(0);
    app.set_details_score_mark_choice_open(true);
}

fn apply_scorecard_looks_fine_choice(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    item: &scorecard::ScoredItem,
) -> bool {
    app.set_details_score_mark_choice_open(false);
    let scope_index = app.get_details_score_mark_scope_index();
    if scope_index == 0 {
        return apply_scorecard_decision(app, state, db, item, 0);
    }
    let (scope, key) = if scope_index == 1 {
        (scorecard::ScorecardMarkScope::App, item.app_key.as_str())
    } else {
        (
            scorecard::ScorecardMarkScope::Destination,
            item.host_key.as_str(),
        )
    };
    if key.is_empty() {
        app.set_status_text("This scorecard item has no usable app or destination key".into());
        return false;
    }
    let expiry = scorecard_mark_expiry_for_index(app.get_details_score_mark_expiry_index());
    if !scorecard::save_mark(db, scope, key, 0, expiry, now_unix()) {
        app.set_status_text("Could not store the scorecard mark locally".into());
        return false;
    }
    refresh_scorecard_marks(app, db);
    app.set_status_text(
        format!(
            "Marked this {} as looking fine; rescore is running",
            scope.label()
        )
        .into(),
    );
    submit_scorecard_run_if_possible(
        state,
        app.get_current_tab(),
        app.window().is_visible(),
        app.get_details_visible(),
        false,
    );
    true
}

fn apply_scorecard_decision(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    item: &scorecard::ScoredItem,
    label: u8,
) -> bool {
    let changed = scorecard::save_decision(
        db,
        &item.item_key,
        &item.app_key,
        &item.host_key,
        label,
        &item.features,
        now_unix(),
    );
    if !changed {
        app.set_status_text("Could not store the scorecard decision locally".into());
        return false;
    }
    let new_decision = i32::from(label);
    if let Some(stored) = state
        .scorecard_items
        .iter_mut()
        .find(|stored| stored.item_key == item.item_key)
    {
        stored.decision = new_decision;
        stored.decision_source = Some(scorecard::ScorecardFeedbackSource::Item);
        stored.mark_not_applied_text.clear();
    }
    state.mark_scorecard_presentation_changed();
    if details_show_scorecard_item(app, state, item) {
        app.set_details_score_decision(new_decision);
    }
    let message = if label == 0 {
        "Marked item as looking fine; rescore is running"
    } else {
        "Marked item as suspicious; rescore is running"
    };
    app.set_status_text(message.into());
    submit_scorecard_run_if_possible(
        state,
        app.get_current_tab(),
        app.window().is_visible(),
        app.get_details_visible(),
        false,
    );
    true
}

fn undo_scorecard_decision(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    item: &scorecard::ScoredItem,
) -> bool {
    let removed = match item.decision_source {
        Some(scorecard::ScorecardFeedbackSource::App) => {
            scorecard::remove_mark(db, scorecard::ScorecardMarkScope::App, &item.app_key)
        }
        Some(scorecard::ScorecardFeedbackSource::Destination) => scorecard::remove_mark(
            db,
            scorecard::ScorecardMarkScope::Destination,
            &item.host_key,
        ),
        _ => scorecard::delete_decision(db, &item.item_key),
    };
    if !removed {
        app.set_status_text("Could not remove the scorecard decision".into());
        return false;
    }
    refresh_scorecard_marks(app, db);
    if let Some(stored) = state
        .scorecard_items
        .iter_mut()
        .find(|stored| stored.item_key == item.item_key)
    {
        stored.decision = -1;
        stored.decision_source = None;
        stored.mark_not_applied_text.clear();
    }
    state.mark_scorecard_presentation_changed();
    if details_show_scorecard_item(app, state, item) {
        app.set_details_score_decision(-1);
    }
    app.set_status_text("Removed the scorecard decision; rescore is running".into());
    submit_scorecard_run_if_possible(
        state,
        app.get_current_tab(),
        app.window().is_visible(),
        app.get_details_visible(),
        false,
    );
    true
}

fn scorecard_table_cache_key(
    app: &AppWindow,
    state: &AppState,
    now: i64,
    published_rows: usize,
    publication_rows: usize,
) -> ScorecardTableCacheKey {
    ScorecardTableCacheKey {
        presentation_revision: state.scorecard_presentation_revision,
        catalog_revision: state.userdb.catalog_revision(),
        filter: state.filter.clone(),
        selected_key: state.scorecard_selected_key.clone(),
        counts: state.scorecard_counts,
        mode_index: app.get_scorecard_mode_index(),
        band_filter: app.get_scorecard_band_filter(),
        needs_review_only: app.get_scorecard_needs_review_only(),
        new_this_week_only: app.get_scorecard_new_this_week_only(),
        assistant_review_enabled: state.assistant_review_enabled,
        background_icons_ready: state.background_icons_ready,
        icon_preferences: state.icon_preferences,
        new_item_flags: state
            .scorecard_items
            .iter()
            .map(|item| scorecard::is_new_within_days(item.first_seen, now))
            .collect(),
        published_rows,
        publication_rows,
    }
}

fn update_scorecard_selection_rows(state: &AppState) {
    let Some(model) = cached_vec_model::<ScoreRow>("scorecard_rows") else {
        return;
    };
    for index in 0..model.row_count() {
        let Some(mut row) = model.row_data(index) else {
            continue;
        };
        let selected = state.scorecard_selected_key.as_deref() == Some(row.item_key.as_str());
        if row.selected != selected {
            row.selected = selected;
            model.set_row_data(index, row);
        }
    }
}

fn reset_scorecard_publication_progress(state: &mut AppState) {
    state.scorecard_publication_active = false;
    state.scorecard_publication_next_row = 0;
    state.scorecard_publication_rows = 0;
    state.scorecard_publication_plan = None;
}

fn schedule_scorecard_publication_continuation(state: &mut AppState) {
    if state.scorecard_publication_timer_pending {
        return;
    }
    let context = SCORECARD_PUBLICATION_CONTEXT.with(|context| context.borrow().clone());
    let Some((app_weak, state_weak)) = context else {
        state.scorecard_publication_active = false;
        return;
    };
    state.scorecard_publication_timer_pending = true;
    Timer::single_shot(Duration::from_millis(1), move || {
        let (Some(app), Some(state)) = (app_weak.upgrade(), state_weak.upgrade()) else {
            return;
        };
        let mut state = state.borrow_mut();
        state.scorecard_publication_timer_pending = false;
        if state.scorecard_publication_active {
            refresh_scorecard_table(&app, &mut state);
        }
    });
}

/// Publish one contiguous slice of the current filtered/ordered/capped logical
/// table. Returning the capped publication total as well as the contiguous
/// published count lets the caller distinguish incomplete publication from the
/// unrelated "narrow the filter" row cap.
fn publish_scorecard_table_slice(
    app: &AppWindow,
    state: &mut AppState,
    row_start: usize,
    row_end: usize,
) -> (usize, usize) {
    let benchmark_started = snm_app::benchmark::timer();
    let now = now_unix();
    let mode = if app.get_scorecard_mode_index() == 0 {
        scorecard::PresentationMode::Applications
    } else {
        scorecard::PresentationMode::Destinations
    };
    let logical_rows_started = snm_app::benchmark::timer();
    let plan = if let Some(plan) = state.scorecard_publication_plan.as_ref().cloned() {
        plan
    } else {
        let plan = Rc::new(scorecard::plan_table_rows(
            &state.scorecard_items,
            &state.filter,
            app.get_scorecard_band_filter(),
            app.get_scorecard_needs_review_only(),
            app.get_scorecard_new_this_week_only(),
            now,
            mode,
        ));
        state.scorecard_publication_plan = Some(plan.clone());
        plan
    };
    let total = plan.total_rows();
    let publication_rows = plan.publication_rows();
    let rows =
        scorecard::build_table_rows_from_plan(&state.scorecard_items, &plan, row_start, row_end);
    snm_app::benchmark::log_elapsed(
        "scorecard_table_logical_rows",
        || format!("rows={} total={total} chunk_start={row_start}", rows.len()),
        logical_rows_started,
    );
    let chunk_row_count = rows.len();
    if row_start == 0 {
        state.scorecard_display_keys.clear();
    } else {
        state.scorecard_display_keys.truncate(row_start);
    }
    state
        .scorecard_display_keys
        .extend(rows.iter().map(|row| row.item_key.clone()));
    let selected_key = state.scorecard_selected_key.clone();
    let assistant_badges = {
        let assistant_item_findings = state
            .assistant_result
            .as_ref()
            .map(|result| &result.item_findings);
        rows.iter()
            .map(|row| {
                scorecard::badge_for_item(
                    assistant_item_findings,
                    state.assistant_review_enabled,
                    &row.item_key,
                )
            })
            .collect::<Vec<_>>()
    };
    let mut ui_rows = if row_start > 0 {
        cached_vec_model::<ScoreRow>("scorecard_rows")
            .map(|model| {
                (0..model.row_count())
                    .filter_map(|index| model.row_data(index))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    ui_rows.truncate(row_start);
    ui_rows.reserve(chunk_row_count);
    let ui_rows_started = snm_app::benchmark::timer();
    let mut icon_lookup_us = 0_u64;
    for (row, assistant_badge) in rows.into_iter().zip(assistant_badges) {
        let item = state
            .scorecard_items
            .get(row.source_item_index)
            .filter(|item| item.item_key == row.item_key);
        let icon_started = snm_app::benchmark::timer();
        let icon = match item {
            Some(item) => {
                let hints = process_icon_hints(state, item.conn.pid, &item.app_name, &item.exe);
                state.icon_cache.icon_for_process_with_hints(
                    &item.app_name,
                    &item.exe,
                    item.conn.pid,
                    &hints,
                )
            }
            None => icons::letter_tile_icon(&row.item_key),
        };
        icon_lookup_us =
            icon_lookup_us.saturating_add(snm_app::benchmark::micros_since(icon_started));
        ui_rows.push(ScoreRow {
            item_key: row.item_key.clone().into(),
            score: row.score,
            band: row.band,
            app: row.app.into(),
            destination: row.destination.into(),
            reason: row.reason.into(),
            unusual: row.unusual.into(),
            suggestion: row.suggestion.into(),
            icon,
            decided: row.decided,
            review_text: row.review_text.into(),
            findings_text: assistant_badge
                .as_ref()
                .map(|badge| badge.count_text.clone())
                .unwrap_or_default()
                .into(),
            findings_severity_text: assistant_badge
                .as_ref()
                .map(|badge| badge.severity_text.clone())
                .unwrap_or_default()
                .into(),
            findings_severity_rank: assistant_badge
                .as_ref()
                .map(|badge| badge.severity_rank)
                .unwrap_or_default(),
            is_new: row.is_new,
            selected: selected_key.as_deref() == Some(row.item_key.as_str()),
        });
    }
    let shown = chunk_row_count;
    let published_rows = row_start.saturating_add(shown);
    snm_app::benchmark::log_elapsed(
        "scorecard_table_ui_rows",
        || format!("chunk_rows={shown} chunk_start={row_start} icon_lookup_us={icon_lookup_us}"),
        ui_rows_started,
    );
    let model_publish_started = snm_app::benchmark::timer();
    set_model(
        app,
        "scorecard_rows",
        ui_rows,
        AppWindow::set_scorecard_rows,
    );
    snm_app::benchmark::log_elapsed(
        "scorecard_model_publish",
        || format!("rows={published_rows} chunk_rows={shown} chunk_start={row_start}"),
        model_publish_started,
    );
    state.scorecard_table_cache_key = Some(scorecard_table_cache_key(
        app,
        state,
        now,
        published_rows,
        publication_rows,
    ));
    app.set_scorecard_more_text(if published_rows < publication_rows {
        scorecard::publication_progress_text(published_rows, publication_rows).into()
    } else if total > publication_rows {
        format!("{} more, narrow the filter", total - publication_rows).into()
    } else {
        "".into()
    });
    let (low, review, high) = state.scorecard_counts;
    app.set_scorecard_low_count(low.to_string().into());
    app.set_scorecard_review_count(review.to_string().into());
    app.set_scorecard_high_count(high.to_string().into());
    snm_app::benchmark::log_elapsed(
        "scorecard_table_update",
        || {
            format!(
                "rows={published_rows} chunk_rows={shown} total={total} publication_rows={publication_rows} chunk_start={row_start} state=visible"
            )
        },
        benchmark_started,
    );
    (published_rows, publication_rows)
}

fn publish_next_scorecard_table_chunk(app: &AppWindow, state: &mut AppState) {
    let row_start = state.scorecard_publication_next_row;
    let Some((row_start, row_end)) =
        scorecard::next_publication_chunk(scorecard::MAX_SCORECARD_ROWS, row_start)
    else {
        state.scorecard_publication_active = false;
        return;
    };
    let (published_rows, publication_rows) =
        publish_scorecard_table_slice(app, state, row_start, row_end);
    state.scorecard_publication_next_row = published_rows;
    state.scorecard_publication_rows = publication_rows;
    if published_rows >= publication_rows {
        state.scorecard_publication_active = false;
        state.scorecard_publication_plan = None;
    } else {
        state.scorecard_publication_active = true;
        schedule_scorecard_publication_continuation(state);
    }
}

fn refresh_scorecard_table(app: &AppWindow, state: &mut AppState) {
    let benchmark_started = snm_app::benchmark::timer();
    // The bounded scorecard table is the only tab model the baseline profile
    // showed as material. Keep scorecard's logical result/cache state intact,
    // but do not retain a duplicate decoded UI row model while the tab/window
    // is not visible; rebuilding it from ScoredItem state is bounded and uses
    // the same deterministic first-chunk publication path on reopening.
    let scorecard_rows_visible =
        app.window().is_visible() && app.get_current_tab() == scorecard::SCORECARD_TAB_ID;
    if !scorecard_rows_visible {
        reset_scorecard_publication_progress(state);
        let had_visible_model = state.scorecard_table_cache_key.take().is_some();
        state.scorecard_display_keys.clear();
        clear_model(app, "scorecard_rows", AppWindow::set_scorecard_rows);
        app.set_scorecard_more_text("".into());
        let (low, review, high) = state.scorecard_counts;
        app.set_scorecard_low_count(low.to_string().into());
        app.set_scorecard_review_count(review.to_string().into());
        app.set_scorecard_high_count(high.to_string().into());
        if had_visible_model {
            snm_app::benchmark::log_elapsed(
                "scorecard_table_update",
                || "rows=0 total=0 state=hidden".to_string(),
                benchmark_started,
            );
        }
        return;
    }

    let now = now_unix();
    let probe_key = scorecard_table_cache_key(
        app,
        state,
        now,
        state.scorecard_publication_next_row,
        state.scorecard_publication_rows,
    );
    if !state.scorecard_publication_active
        && state.scorecard_table_cache_key.as_ref() == Some(&probe_key)
    {
        snm_app::benchmark::log_elapsed(
            "scorecard_table_cache",
            || {
                format!(
                    "state=hit rows={} publication_rows={}",
                    state.scorecard_publication_next_row, state.scorecard_publication_rows
                )
            },
            benchmark_started,
        );
        return;
    }
    if !state.scorecard_publication_active {
        let selection_only_change = state.scorecard_table_cache_key.as_ref().is_some_and(|key| {
            key.same_inputs(&probe_key)
                && key.published_rows == probe_key.published_rows
                && key.publication_rows == probe_key.publication_rows
        });
        if selection_only_change {
            update_scorecard_selection_rows(state);
            state.scorecard_table_cache_key = Some(probe_key);
            snm_app::benchmark::log_elapsed(
                "scorecard_table_cache",
                || "state=selection_update".to_string(),
                benchmark_started,
            );
            return;
        }
    }
    if state.scorecard_publication_active {
        let inputs_unchanged = state
            .scorecard_table_cache_key
            .as_ref()
            .is_some_and(|key| key.same_inputs(&probe_key));
        if inputs_unchanged {
            update_scorecard_selection_rows(state);
            // Collector-driven renders may happen while a one-millisecond
            // continuation is pending. They must not collapse all chunks back
            // into one event-loop burst; only the continuation advances rows.
            if !state.scorecard_publication_timer_pending {
                publish_next_scorecard_table_chunk(app, state);
            }
            return;
        }
    }
    snm_app::benchmark::log_elapsed(
        "scorecard_table_cache",
        || {
            if state.scorecard_publication_active {
                "state=input_changed".to_string()
            } else {
                "state=miss".to_string()
            }
        },
        benchmark_started,
    );
    reset_scorecard_publication_progress(state);
    publish_next_scorecard_table_chunk(app, state);
}

fn scorecard_item_for_index(state: &AppState, index: i32) -> Option<scorecard::ScoredItem> {
    let key = state.scorecard_display_keys.get(index as usize)?;
    state
        .scorecard_items
        .iter()
        .find(|item| &item.item_key == key)
        .cloned()
}

fn open_scorecard_item_details(
    app: &AppWindow,
    state: &mut AppState,
    item: &scorecard::ScoredItem,
) {
    let conn = item.conn.clone();
    state.selected_conn_key = Some(conn.key.clone());
    state.selected_app = Some(conn.app.clone());
    let icon = icon_for_process_cataloged(state, &conn.app, &conn.exe, conn.pid);
    let geo = state.geo_lookup_profiled(&conn.remote_ip);
    let capture_bytes = lookup_connection_capture_bytes(state, &conn.key);
    let capture_metadata = lookup_connection_capture_metadata(state, &conn.key);
    let capture = state
        .capture_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let measurement = if capture.conn_bytes.contains_key(&conn.key) {
        "exact packet capture".to_string()
    } else if capture.status.starts_with("Capture disabled")
        || capture.status.starts_with("Capture unavailable")
        || capture.status.starts_with("Capture permission")
    {
        format!("socket table only — {}", capture.status)
    } else {
        "packet capture active; no packets attributed to this socket yet".to_string()
    };
    let active_minutes = capture
        .conn_minute_activity
        .peek(&conn.key)
        .map(|minutes| minutes.len())
        .unwrap_or(0);
    drop(capture);
    let observation = ConnectionObservation {
        first_seen: format_unix_time(item.first_seen),
        last_seen: format_unix_time(item.last_seen),
        active_minutes,
        measurement,
    };
    let score_details = score_details_for_conn(
        state,
        &conn,
        app.get_current_tab(),
        app.window().is_visible(),
    );
    show_connection_details(
        app,
        &conn,
        icon,
        geo,
        capture_bytes,
        capture_metadata,
        observation,
        catalog_detail_rows(
            state,
            &conn.app,
            &conn.exe,
            conn.pid,
            &conn.remote_host,
            &observed_hosts_for_conn(state, &conn),
            conn.remote_port,
            &conn.proto,
        ),
        state.blacklist_matcher.match_entry(&conn),
        score_details,
    );
}

fn refresh_open_details(app: &AppWindow, state: &mut AppState) {
    if !app.get_details_visible() {
        return;
    }
    if !app.window().is_visible() {
        state.scorecard_details_refresh_pending = true;
        return;
    }
    match app.get_details_context_kind().as_str() {
        "connection" => {
            let Some(key) = state.selected_conn_key.as_ref() else {
                return;
            };
            let Some(conn) = state.rows.get(key).cloned() else {
                return;
            };
            let icon = icon_for_process_cataloged(state, &conn.app, &conn.exe, conn.pid);
            let geo = state.geo_lookup_profiled(&conn.remote_ip);
            let capture_bytes = lookup_connection_capture_bytes(state, &conn.key);
            let capture_metadata = lookup_connection_capture_metadata(state, &conn.key);
            show_connection_details(
                app,
                &conn,
                icon,
                geo,
                capture_bytes,
                capture_metadata,
                connection_observation(state, &conn),
                catalog_detail_rows(
                    state,
                    &conn.app,
                    &conn.exe,
                    conn.pid,
                    &conn.remote_host,
                    &observed_hosts_for_conn(state, &conn),
                    conn.remote_port,
                    &conn.proto,
                ),
                state.blacklist_matcher.match_entry(&conn),
                score_details_for_conn(
                    state,
                    &conn,
                    app.get_current_tab(),
                    app.window().is_visible(),
                ),
            );
        }
        "application" => {
            let Some(app_name) = state.selected_app.clone() else {
                return;
            };
            let icon = icon_for_named_app(state, &app_name);
            show_app_details(app, state, &app_name, icon);
        }
        "internet-node" => {
            show_internet_node_details(app, state);
        }
        "network-device" => {
            let Some(device) = detail_network_device(app, state) else {
                return;
            };
            show_network_device_details(app, state, &device);
        }
        _ => {}
    }
}

fn process_icon_hints(
    state: &AppState,
    pid: u32,
    app_name: &str,
    exe: &str,
) -> icons::IconLookupHints {
    let found = lookup_process_catalog_match(state, pid, app_name, exe);
    let (catalog_icon, category) = found
        .map(|found| {
            (
                Some(found.icon).filter(|icon| !icon.trim().is_empty()),
                Some(found.category).filter(|category| !category.trim().is_empty()),
            )
        })
        .unwrap_or((None, None));
    icons::IconLookupHints {
        catalog_icon,
        category,
        service_name: None,
        preferences: state.icon_preferences,
    }
}

fn icon_for_process_cataloged(
    state: &mut AppState,
    app_name: &str,
    exe: &str,
    pid: u32,
) -> slint::Image {
    let profiling = snm_app::profile::phase_enabled();
    let started = snm_app::profile::start(profiling);
    let hints = process_icon_hints(state, pid, app_name, exe);
    let result = state
        .icon_cache
        .icon_for_process_with_hints(app_name, exe, pid, &hints);
    add_profile_micros(&state.profile_icon_lookup_us, started);
    result
}

fn icon_for_named_app(state: &mut AppState, app_name: &str) -> slint::Image {
    let source = state
        .rows
        .values()
        .filter(|conn| conn.app == app_name)
        .max_by_key(|conn| u8::from(!conn.exe.is_empty()))
        .map(|conn| (conn.exe.clone(), conn.pid));
    let (exe, pid) = source.unwrap_or_default();
    icon_for_process_cataloged(state, app_name, &exe, pid)
}

fn copy_text_to_clipboard(text: &str) -> bool {
    !text.is_empty()
        && arboard::Clipboard::new()
            .and_then(|mut clipboard| clipboard.set_text(text.to_string()))
            .is_ok()
}

fn overview_key(state: &AppState, kind: &str, index: i32) -> Option<String> {
    state.overview_keys.get(kind)?.get(index as usize).cloned()
}

fn queue_jump(app: &AppWindow, state: &mut AppState, db: &Db, kind: &str, key: &str, target: &str) {
    state.selected_overview = Some((kind.to_string(), key.to_string()));
    state.pending_selection = Some((kind.to_string(), key.to_string(), target.to_string()));
    if kind == "app" {
        state.group_index = 0;
        app.set_group_index(0);
        db.set_setting("group_index", "0");
    }
    state.filter = key.to_string();
    app.set_filter_text(key.into());
    db.set_setting("filter", key);
    app.set_current_tab(if target == "apps" { 2 } else { 1 });
}

fn apply_pending_selection(state: &mut AppState) {
    let Some((kind, key, _target)) = state.pending_selection.clone() else {
        return;
    };
    if let Some(conn) = state
        .rows
        .values()
        .find(|conn| selection_matches(conn, &kind, &key))
    {
        state.selected_conn_key = Some(conn.key.clone());
        state.selected_app = Some(conn.app.clone());
        state.pending_selection = None;
    }
}

fn selection_matches(conn: &Connection, kind: &str, key: &str) -> bool {
    match kind {
        "app" => conn.app == key,
        "host" => conn.remote_host == key || conn.remote_ip == key,
        "service" => conn.remote_port.to_string() == key || conn.service == key,
        _ => false,
    }
}

fn clamp_fraction(value: f32) -> f64 {
    (value as f64).clamp(0.0, 1.0)
}

fn clamp_zoom_resolution(
    domain_start: std::time::Instant,
    domain_end: std::time::Instant,
    selected_start: std::time::Instant,
    selected_end: std::time::Instant,
) -> (std::time::Instant, std::time::Instant) {
    let domain_span = domain_end.saturating_duration_since(domain_start);
    let minimum = Duration::from_secs(35).min(domain_span);
    if minimum.is_zero() {
        return (domain_start, domain_end);
    }
    let selected_span = selected_end.saturating_duration_since(selected_start);
    if selected_span >= minimum {
        return (selected_start, selected_end);
    }
    let center = selected_start + selected_span.mul_f64(0.5);
    let half = minimum.mul_f64(0.5);
    let mut start = center
        .checked_sub(half)
        .unwrap_or(domain_start)
        .max(domain_start);
    let mut end = start + minimum;
    if end > domain_end {
        end = domain_end;
        start = end.checked_sub(minimum).unwrap_or(domain_start);
    }
    (start, end)
}

fn clear_chart_selection(app: &AppWindow) {
    app.set_chart_select_start(0.0);
    app.set_chart_select_end(-1.0);
}

fn network_inventory_signature(
    neighbor_entries: &[network::NeighborEntry],
    gateways: &[network::GatewayInfo],
    interfaces: &[models::NetworkInterfaceInfo],
    mdns_evidence: &[network::MdnsEvidence],
    active_evidence: &[network::discovery::ActiveEvidence],
) -> String {
    use std::fmt::Write;
    let mut signature = String::new();
    for neighbor in neighbor_entries {
        let _ = write!(
            signature,
            "n:{}:{}:{}:{};",
            neighbor.ip, neighbor.mac, neighbor.interface, neighbor.state
        );
    }
    for gateway in gateways {
        let _ = write!(
            signature,
            "g:{}:{}:{};",
            gateway.address, gateway.interface, gateway.metric
        );
    }
    for interface in interfaces {
        let _ = write!(
            signature,
            "i:{}:{}:{};",
            interface.name, interface.mac, interface.addresses
        );
    }
    for evidence in mdns_evidence {
        let _ = write!(
            signature,
            "m:{}:{}:{}:{};",
            evidence.ip,
            evidence.name,
            evidence.model,
            evidence.services.join(",")
        );
    }
    for evidence in active_evidence {
        let ports = evidence
            .open_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let _ = write!(
            signature,
            "a:{}:{}:{}:{}:{}:{}:{};",
            evidence.ip,
            evidence.interface,
            ports,
            evidence.tcp_reachable,
            evidence.icmp_reachable,
            evidence.ssdp_server,
            evidence.ssdp_type
        );
    }
    signature
}

fn update_connection_activity(state: &mut AppState, rows: &HashMap<String, Connection>) {
    let now = std::time::Instant::now();
    for conn in rows.values() {
        if let Some(activity) = state.activity.get_mut(&conn.key) {
            activity.last_seen = now;
            activity.conn = conn.clone();
        } else {
            state.activity.insert(
                conn.key.clone(),
                ConnectionActivity {
                    first_seen: now,
                    last_seen: now,
                    conn: conn.clone(),
                },
            );
        }
    }
    let cutoff = std::time::Duration::from_secs(2 * 60 * 60 + 300);
    state
        .activity
        .retain(|_, activity| now.duration_since(activity.last_seen) <= cutoff);
}

fn connection_active_in_zoom(state: &AppState, conn: &Connection) -> bool {
    let Some((start, end)) = state.zoom_range else {
        return true;
    };
    let start_unix = instant_to_unix(start);
    let end_unix = instant_to_unix(end);
    {
        let capture = state
            .capture_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(minutes) = capture.conn_minute_activity.peek(&conn.key) {
            return minutes.keys().any(|minute| {
                let minute_start = (*minute * 60) as i64;
                minute_start <= end_unix && minute_start + 60 >= start_unix
            });
        }
    }
    state
        .activity
        .peek(&conn.key)
        .is_some_and(|activity| activity.first_seen <= end && activity.last_seen >= start)
}

fn chart_time_domain(state: &AppState) -> Option<(std::time::Instant, std::time::Instant)> {
    if let Some(range) = state.zoom_range {
        return Some(range);
    }
    let first = state.history.front()?.at;
    let last = state.history.back()?.at;
    (last > first).then_some((first, last))
}

fn longterm_chart_history(db: &Db, range_index: i32) -> History {
    let hours = match range_index {
        1 => 24,
        2 => 24 * 7,
        _ => 24 * 30,
    };
    let now_ts = now_unix();
    let cutoff = now_ts - hours * 3600;
    let now_instant = std::time::Instant::now();
    let mut history = History::new();
    for bucket in db.traffic_hourly_since(cutoff) {
        let age_secs = (now_ts - bucket.hour).max(0) as u64;
        let Some(at) = now_instant.checked_sub(Duration::from_secs(age_secs)) else {
            continue;
        };
        // Buckets store bytes per hour; show average rates so the shape is
        // directly comparable to the live per-second chart.
        history.push_back(crate::chart::TrafficSample {
            at,
            rx: bucket.rx_bytes / 3600.0,
            tx: bucket.tx_bytes / 3600.0,
        });
    }
    history
}

fn chart_visual_signature(history: &History, dark: bool) -> u64 {
    use std::hash::{Hash, Hasher};

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    dark.hash(&mut hasher);
    if history.len() < 2 {
        0_u8.hash(&mut hasher);
        return hasher.finish();
    }
    let first = history.front().copied().unwrap_or_default();
    let uniform = history.iter().all(|sample| {
        sample.rx.to_bits() == first.rx.to_bits() && sample.tx.to_bits() == first.tx.to_bits()
    });
    if uniform {
        1_u8.hash(&mut hasher);
        first.rx.to_bits().hash(&mut hasher);
        first.tx.to_bits().hash(&mut hasher);
    } else {
        2_u8.hash(&mut hasher);
        history.len().hash(&mut hasher);
        for sample in history {
            sample.rx.to_bits().hash(&mut hasher);
            sample.tx.to_bits().hash(&mut hasher);
        }
    }
    hasher.finish()
}

fn chart_images_equal(left: &slint::Image, right: &slint::Image) -> bool {
    let (Some(left), Some(right)) = (left.to_rgba8(), right.to_rgba8()) else {
        return false;
    };
    left.width() == right.width()
        && left.height() == right.height()
        && left.as_bytes() == right.as_bytes()
}

fn publish_chart_if_changed(
    app: &AppWindow,
    panel: &TrayPanel,
    cached_signature: &Cell<Option<u64>>,
    history: &History,
) {
    let signature = chart_visual_signature(history, app.get_dark_theme());
    if cached_signature.get() == Some(signature) {
        return;
    }
    let chart = render_chart(history, app.get_dark_theme());
    if !chart_images_equal(&app.get_chart_image(), &chart) {
        app.set_chart_image(chart.clone());
    }
    if !chart_images_equal(&panel.get_chart_image(), &chart) {
        panel.set_chart_image(chart);
    }
    cached_signature.set(Some(signature));
}

fn chart_visible_history(state: &AppState) -> Cow<'_, History> {
    if let Some((start, end)) = state.zoom_range {
        let mut history = History::new();
        for sample in state
            .history
            .iter()
            .filter(|sample| sample.at >= start && sample.at <= end)
        {
            history.push_back(*sample);
        }
        if history.len() == 1
            && let Some(sample) = history.front().copied()
        {
            history.push_back(sample);
        }
        Cow::Owned(history)
    } else {
        // The unzoomed live chart can render directly from the canonical
        // bounded ring. Cloning up to ten thousand samples on every UI pass
        // was pure transient allocator churn.
        Cow::Borrowed(&state.history)
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn history_retention_secs_for_index(index: i32) -> i64 {
    match index {
        1 => 24 * 60 * 60,
        2 => 7 * 24 * 60 * 60,
        3 => 30 * 24 * 60 * 60,
        _ => 2 * 60 * 60,
    }
}

fn history_retention_secs(db: &Db) -> i64 {
    let index = db
        .get_setting("history_index", "0")
        .parse::<i32>()
        .unwrap_or(0)
        .clamp(0, 3);
    history_retention_secs_for_index(index)
}

fn instant_from_unix(ts: i64) -> std::time::Instant {
    let age = now_unix().saturating_sub(ts).max(0) as u64;
    std::time::Instant::now()
        .checked_sub(Duration::from_secs(age))
        .unwrap_or_else(std::time::Instant::now)
}

fn load_persisted_history(state: &mut AppState, db: &Db) {
    let retention = history_retention_secs(db);
    let cutoff = now_unix().saturating_sub(retention);
    state.history = History::new();
    // The live in-memory ring is deliberately a two-hour chart cache even
    // when connection/activity persistence retains weeks of samples. Loading
    // the whole retained per-second series here only created a startup spike;
    // the first live push would immediately discard everything older than
    // the ring window. Long-term chart ranges read hourly buckets on demand.
    let live_chart_cutoff = now_unix().saturating_sub(2 * 60 * 60 + 300);
    for sample in db.traffic_samples_since(cutoff.max(live_chart_cutoff)) {
        state.history.push_back(crate::chart::TrafficSample {
            rx: sample.rx,
            tx: sample.tx,
            at: instant_from_unix(sample.ts),
        });
    }
    state.activity.clear();
    for item in db.connection_activity_since(cutoff) {
        state.activity.insert(
            item.conn.key.clone(),
            ConnectionActivity {
                first_seen: instant_from_unix(item.first_seen),
                last_seen: instant_from_unix(item.last_seen),
                conn: item.conn,
            },
        );
    }
}

fn ingest_scorecard_activity(state: &mut AppState, db: &Db, connections: &[Connection], ts: i64) {
    state.assistant_learn_enabled = assistant::settings::learn_normal_enabled(db);
    let assistant_learn_enabled = state.assistant_learn_enabled;
    let activity = &state.activity;
    let geo = &state.geo;
    let capture_state = &state.capture_state;
    let ingestor = &mut state.scorecard_ingest;
    let capture_bytes = {
        let capture = capture_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        connections
            .iter()
            .filter_map(|conn| {
                capture
                    .conn_bytes
                    .peek(&conn.key)
                    .map(|bytes| (conn.key.clone(), bytes.clone()))
            })
            .collect::<HashMap<String, crate::capture::ByteCounts>>()
    };
    scorecard::ingest(
        ingestor,
        db,
        connections,
        |key| {
            activity
                .peek(key)
                .map(|item| instant_to_unix(item.first_seen))
        },
        Some(&capture_bytes),
        |ip| {
            let info = geo.lookup(ip);
            (info.country_code, info.asn_org)
        },
        ts,
    );
    scorecard::flush_if_due(ingestor, db);

    let baseline_ingestor = &mut state.assistant_baseline_ingest;
    if assistant_learn_enabled {
        assistant::baseline::ingest(
            baseline_ingestor,
            db,
            connections,
            |key| {
                activity
                    .peek(key)
                    .map(|item| instant_to_unix(item.first_seen))
            },
            Some(&capture_bytes),
            assistant::baseline::executable_file_stamp,
            ts,
        );
        assistant::baseline::flush_if_due(baseline_ingestor, db);
    } else {
        baseline_ingestor.discard_pending();
    }
}

fn persist_history_if_due(state: &mut AppState, db: &Db) {
    if state.last_history_persist.elapsed() < Duration::from_secs(5) {
        return;
    }
    let ts = now_unix();
    let maintenance_day = ts.div_euclid(86_400);
    if state.scorecard_maintain_day != maintenance_day {
        if let Err(error) = db.optimize_periodic() {
            db.log_event(
                "lifecycle",
                &format!("Could not optimize SQLite statistics during daily maintenance: {error}"),
            );
        }
        scorecard::maintain(db, ts);
        state.scorecard_maintain_day = maintenance_day;
    }
    let retention = history_retention_secs(db);
    if let Some(sample) = state.history.back() {
        db.record_traffic_sample(ts, sample.rx, sample.tx, retention);
    }
    let connections = state.rows.values().cloned().collect::<Vec<_>>();
    db.record_connection_activity(&connections, ts, retention);
    ingest_scorecard_activity(state, db, &connections, ts);
    state.last_history_persist = std::time::Instant::now();
}

fn parse_home_location_text(text: &str) -> Option<(f64, f64)> {
    let parts = text.split(',').map(str::trim).collect::<Vec<_>>();
    if parts.len() != 2 {
        return None;
    }
    let lat = parts[0].parse::<f64>().ok()?;
    let lon = parts[1].parse::<f64>().ok()?;
    ((-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon)).then_some((lat, lon))
}

fn home_location(db: &Db) -> Option<(f64, f64)> {
    parse_home_location_text(&db.get_setting("home_location", ""))
}

fn update_intelligence_map(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    public_connections: &[&Connection],
    blacklist_matcher: &BlacklistMatcher,
) {
    let mut countries: HashMap<String, (usize, bool, String, String)> = HashMap::new();
    let mut incoming_countries: HashMap<String, bool> = HashMap::new();
    let mut country_times: HashMap<String, (i64, i64, u64)> = HashMap::new(); // first, last, conn-seconds
    for conn in public_connections {
        let geo = state.geo_lookup_profiled(&conn.remote_ip);
        if geo.country_code.is_empty() || crate::map::country_centroid(&geo.country_code).is_none()
        {
            continue;
        }
        let malicious = blacklist_matcher.match_entry(conn).is_some()
            || matches!(conn.service_category.as_str(), "trojan" | "worm");
        let entry = countries
            .entry(geo.country_code.clone())
            .or_insert_with(|| (0, false, geo.country_name.clone(), geo.asn_org.clone()));
        entry.0 += 1;
        let (first, last) = state
            .activity
            .peek(&conn.key)
            .map(|a| {
                let now_inst = std::time::Instant::now();
                let now_ts = now_unix();
                (
                    now_ts - now_inst.duration_since(a.first_seen).as_secs() as i64,
                    now_ts - now_inst.duration_since(a.last_seen).as_secs() as i64,
                )
            })
            .unwrap_or((0, 0));
        let secs = (last - first).max(1) as u64;
        let times = country_times
            .entry(geo.country_code.clone())
            .or_insert((first, last, 0));
        if first > 0 {
            times.0 = if times.0 == 0 {
                first
            } else {
                times.0.min(first)
            };
        }
        times.1 = times.1.max(last);
        times.2 += secs;
        entry.1 |= malicious;
        // Incoming when the local side carries the service port (we are the
        // server); outgoing when we connect out to a service port.
        if conn.local_port != 0 && conn.local_port <= 1024 && conn.remote_port >= 1024 {
            incoming_countries.insert(geo.country_code.clone(), true);
        }
        if entry.3.is_empty() && !geo.asn_org.is_empty() {
            entry.3 = geo.asn_org.clone();
        }
    }
    let mut home = home_location(db);
    let mut ranked = countries.iter().collect::<Vec<_>>();
    ranked.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(b.0)));
    ranked.truncate(24);
    if home.is_none() {
        // Without a configured home, anchor arcs at the busiest endpoint so
        // the direction visualization still reads correctly; the user can set
        // an exact home location in Settings.
        home = ranked
            .first()
            .and_then(|(code, _)| crate::map::country_centroid(code));
    }
    state.map_points = ranked
        .iter()
        .filter_map(|(code, (count, malicious, name, asn))| {
            crate::map::country_centroid(code)?;
            let mut detail = format!(
                "{} ({}) — {} public connection{}",
                if name.is_empty() { code } else { name },
                code,
                count,
                if *count == 1 { "" } else { "s" }
            );
            if !asn.is_empty() {
                detail.push_str(&format!("\nASN: {asn}"));
            }
            if *malicious {
                detail.push_str("\nSecurity: at least one current endpoint matches the local threat/service intelligence.");
            }
            detail.push_str("\nPosition: country-level centroid, not an exact city. Click empty ocean to return to the summary.");
            Some(MapPointInfo { code: (*code).clone(), detail })
        })
        .collect();
    // The endpoint-country table replaced the raster map; no map image is rendered.

    let detail = if let Some(selected_code) = state.selected_map_country.as_deref() {
        state.map_points
            .iter()
            .find(|point| point.code == selected_code)
            .map(|point| point.detail.clone())
            .unwrap_or_else(|| "Selected country no longer has enriched public endpoints. Click the map to inspect current endpoints.".to_string())
    } else if ranked.is_empty() {
        "No enriched public endpoints yet. Install the GeoIP databases and wait for outbound traffic. Natural Earth map geometry is public domain; positions use country-level centroids.".to_string()
    } else {
        let summary = ranked
            .iter()
            .take(3)
            .map(|(code, (count, malicious, name, asn))| {
                let mut text = format!(
                    "{} ({}) — {} connection{}",
                    if name.is_empty() { code } else { name },
                    code,
                    count,
                    if *count == 1 { "" } else { "s" }
                );
                if !asn.is_empty() {
                    text.push_str(&format!(" · {asn}"));
                }
                if *malicious {
                    text.push_str(" · threat match");
                }
                text
            })
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        if home.is_some() {
            format!(
                "{summary}
Click a blue endpoint for details. Positions use country-level centroids."
            )
        } else {
            format!(
                "{summary}
Click a blue endpoint for details. Positions use country-level centroids, not exact cities."
            )
        }
    };
    app.set_map_detail_text(detail.clone().into());
    app.set_map_popover_visible(false);

    let rows = ranked
        .iter()
        .take(30)
        .map(|(code, (count, _malicious, name, asn))| {
            let country = if name.is_empty() {
                (*code).clone()
            } else {
                format!("{name} ({code})")
            };
            let mut sub = format!("{} connection{}", count, if *count == 1 { "" } else { "s" });
            if !asn.is_empty() {
                sub.push_str(&format!("  ·  {asn}"));
            }
            SimpleRow {
                key: (*code).clone().into(),
                name: country.into(),
                count: sub.into(),
                detail: "".into(),
                selected: state.selected_map_country.as_deref() == Some(code.as_str()),
                ratio: 0.0,
                icon: icons::globe_icon(),
                flag_x: flag_coordinates(code).0,
                flag_y: flag_coordinates(code).1,
            }
        })
        .collect::<Vec<_>>();
    app.set_map_rows(Rc::new(VecModel::from(rows)).into());

    // New-country anomaly detection: countries never contacted before are
    // logged as events (first run seeds silently).
    let current_codes = countries.keys().cloned().collect::<Vec<_>>();
    let stored_raw = db.get_setting("seen_countries", "");
    if stored_raw.is_empty() {
        db.set_setting(
            "seen_countries",
            &serde_json::to_string(&current_codes).unwrap_or_default(),
        );
    } else if let Ok(mut seen) = serde_json::from_str::<Vec<String>>(&stored_raw) {
        let mut changed = false;
        for code in &current_codes {
            if !seen.contains(code) {
                let name = countries.get(code).map(|c| c.2.clone()).unwrap_or_default();
                db.log_event(
                    "new-country",
                    &format!(
                        "New country contacted: {} ({})",
                        if name.is_empty() {
                            code.as_str()
                        } else {
                            &name
                        },
                        code
                    ),
                );
                seen.push(code.clone());
                changed = true;
            }
        }
        if changed {
            db.set_setting(
                "seen_countries",
                &serde_json::to_string(&seen).unwrap_or_default(),
            );
        }
    }

    // Estimated per-country volume: distribute today's measured bytes by each
    // country's share of active connection-seconds (honest estimate, not a
    // measurement — capture mode provides exact per-flow volumes).
    let midnight = (local_day_start_unix_ms() / 1000) as i64;
    let today_bytes = db
        .traffic_hourly_since(midnight)
        .iter()
        .map(|h| (h.rx_bytes + h.tx_bytes) as u64)
        .sum::<u64>();
    let total_secs = country_times.values().map(|t| t.2).sum::<u64>().max(1);
    let fmt_time = |ts: i64| -> String {
        if ts <= 0 {
            return "—".into();
        }
        let offset = local_offset();
        time::OffsetDateTime::from_unix_timestamp(ts)
            .ok()
            .and_then(|d| d.to_offset(offset).format(FMT_LOCAL_HM).ok())
            .unwrap_or_else(|| "—".into())
    };
    let fmt_vol = |bytes: u64| -> String {
        if bytes >= 1_073_741_824 {
            format!("{:.1} GB", bytes as f64 / 1_073_741_824.0)
        } else if bytes >= 1_048_576 {
            format!("{:.1} MB", bytes as f64 / 1_048_576.0)
        } else if bytes >= 1024 {
            format!("{:.0} KB", bytes as f64 / 1024.0)
        } else {
            format!("{} B", bytes)
        }
    };
    let threat_only = app.get_threat_countries_only();
    let mut country_rows = ranked
        .iter()
        .filter(|(_, (_, malicious, _, _))| !threat_only || *malicious)
        .map(|(code, (count, malicious, name, asn))| {
            let incoming = incoming_countries
                .get(code.as_str())
                .copied()
                .unwrap_or(false);
            let (first, last, secs) = country_times
                .get(code.as_str())
                .copied()
                .unwrap_or((0, 0, 0));
            let est = today_bytes.saturating_mul(secs) / total_secs;
            CountryRow {
                key: (*code).clone().into(),
                icon: icons::globe_icon(),
                volume: fmt_vol(est).into(),
                first_seen: fmt_time(first).into(),
                last_seen: fmt_time(last).into(),
                country: if name.is_empty() {
                    (*code).clone().into()
                } else {
                    name.clone().into()
                },
                code: (*code).clone().into(),
                connections: format!("{}", count).into(),
                asn: if asn.is_empty() {
                    "—".into()
                } else {
                    asn.clone().into()
                },
                direction: if incoming {
                    "incoming".into()
                } else {
                    "outgoing".into()
                },
                threat: *malicious,
                selected: state.selected_map_country.as_deref() == Some(code.as_str()),
                flag_x: {
                    let idx = crate::flags::flag_index(code);
                    if idx < 0 {
                        -1
                    } else {
                        (idx % crate::flags::FLAG_COLS) * 24
                    }
                },
                flag_y: {
                    let idx = crate::flags::flag_index(code);
                    if idx < 0 {
                        -1
                    } else {
                        (idx / crate::flags::FLAG_COLS) * 18
                    }
                },
            }
        })
        .collect::<Vec<_>>();

    // LAN pseudo-row: ties local/private destinations into the same view.
    let source = visible_source_connections(state);
    let lan_conns: Vec<_> = source.iter().filter(|c| c.is_local).collect();
    if !lan_conns.is_empty() {
        let now_inst = std::time::Instant::now();
        let now_ts = now_unix();
        let acts: Vec<_> = lan_conns
            .iter()
            .filter_map(|c| state.activity.peek(&c.key))
            .collect();
        let first = acts
            .iter()
            .map(|a| now_ts - now_inst.duration_since(a.first_seen).as_secs() as i64)
            .min()
            .unwrap_or(0);
        let last = acts
            .iter()
            .map(|a| now_ts - now_inst.duration_since(a.last_seen).as_secs() as i64)
            .max()
            .unwrap_or(0);
        country_rows.push(CountryRow {
            key: "LAN".into(),
            icon: icons::globe_icon(),
            flag_x: -1,
            flag_y: -1,
            country: "Local network".into(),
            code: "LAN".into(),
            connections: format!("{}", lan_conns.len()).into(),
            asn: "private / LAN destinations".into(),
            direction: "local".into(),
            volume: "—".into(),
            first_seen: fmt_time(first).into(),
            last_seen: fmt_time(last).into(),
            threat: false,
            selected: state.selected_map_country.as_deref() == Some("LAN"),
        });
    }
    app.set_country_rows(Rc::new(VecModel::from(country_rows)).into());
    app.set_country_filter_text(
        state
            .country_filter
            .as_ref()
            .map(|c| format!("Country: {}", c))
            .unwrap_or_default()
            .into(),
    );
}

fn database_size_text() -> String {
    let path = crate::db::db_path();
    let mut bytes = std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
    for suffix in ["-wal", "-shm"] {
        let sidecar = path.with_file_name(format!(
            "{}{}",
            path.file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("spacenetmon.db"),
            suffix
        ));
        bytes += std::fs::metadata(sidecar)
            .map(|meta| meta.len())
            .unwrap_or(0);
    }
    let text = fmt_rate(bytes as f64);
    text.trim_end_matches("/s").trim().to_string()
}

fn filter_connections_by_interface(
    conns: Vec<Connection>,
    state: &AppState,
    db: &Db,
) -> Vec<Connection> {
    let raw = db.get_setting("interface", "*");
    if raw == "*" || raw.is_empty() {
        return conns;
    }
    // Map each interface address (without CIDR prefix) to its interface name.
    let mut ip_owner: HashMap<String, String> = HashMap::new();
    for interface in &state.interfaces {
        for address in interface.addresses.split(',') {
            let ip = address.trim().split('/').next().unwrap_or_default();
            if !ip.is_empty() {
                ip_owner.insert(ip.to_string(), interface.name.clone());
            }
        }
    }
    conns
        .into_iter()
        .filter(|conn| {
            let ip = conn.local_ip.trim();
            // Wildcard-bound listeners span every interface, so interface
            // filtering cannot meaningfully exclude them.
            if ip.is_empty() || ip == "0.0.0.0" || ip == "::" {
                return true;
            }
            match ip_owner.get(ip) {
                Some(name) => crate::collector::interface_is_selected(&raw, name),
                // Unknown ownership (unusual binds) stays visible rather than
                // being hidden by a heuristic guess.
                None => true,
            }
        })
        .collect()
}

fn visible_source_connections(state: &AppState) -> Vec<Connection> {
    let country_filter = state.country_filter.clone();
    let base: Vec<Connection> = if state.zoom_range.is_some() {
        state
            .activity
            .values()
            .filter(|activity| connection_active_in_zoom(state, &activity.conn))
            .map(|activity| activity.conn.clone())
            .collect()
    } else {
        state.rows.values().cloned().collect()
    };
    if let Some(filter) = country_filter {
        base.into_iter()
            .filter(|conn| state.geo_lookup_profiled(&conn.remote_ip).country_code == filter)
            .collect()
    } else {
        base
    }
}

fn connection_group(state: &AppState, conn: &Connection) -> (String, String, i32) {
    match state.group_index {
        1 => {
            let label = registrable_domain(&conn.remote_host);
            (format!("domain::{label}"), label, 1)
        }
        2 => {
            let geo = state.geo_lookup_profiled(&conn.remote_ip);
            let label = if conn.is_local {
                "Local/private networks".to_string()
            } else if geo.country_code.is_empty() {
                "Unknown country".to_string()
            } else if geo.country_name.is_empty() {
                geo.country_code
            } else {
                format!("{} ({})", geo.country_name, geo.country_code)
            };
            (format!("country::{label}"), label, 2)
        }
        _ => (format!("app::{}", conn.app), conn.app.clone(), 0),
    }
}

fn registrable_domain(host: &str) -> String {
    let host = host.trim_end_matches('.').trim();
    if host.is_empty() || host == "-" {
        return "Unknown destination".to_string();
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return host.to_string();
    }
    let labels = host
        .split('.')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    if labels.len() <= 2 {
        return host.to_ascii_lowercase();
    }
    let common_second_level = matches!(
        labels[labels.len() - 2],
        "co" | "com" | "org" | "net" | "ac" | "gov" | "edu"
    );
    let take = if labels[labels.len() - 1].len() == 2 && common_second_level && labels.len() >= 3 {
        3
    } else {
        2
    };
    labels[labels.len() - take..].join(".").to_ascii_lowercase()
}

fn decode_embedded_feed(compressed: &[u8]) -> Result<String, String> {
    use std::io::Read;
    let mut text = String::new();
    flate2::read::GzDecoder::new(compressed)
        .read_to_string(&mut text)
        .map_err(|err| err.to_string())?;
    Ok(text)
}

fn seed_embedded_blacklist_feed(
    db: &Db,
    compressed: &[u8],
    source: &str,
) -> Result<(bool, usize), String> {
    use std::io::BufRead;

    const INSERT_BATCH_ROWS: usize = 8192;

    let mut reader = std::io::BufReader::new(flate2::read::GzDecoder::new(compressed));
    let mut parser = security::IndicatorParser::default();
    let mut line = String::new();
    let mut entries = Vec::with_capacity(INSERT_BATCH_ROWS);
    let mut saw_indicators = false;
    let mut inserted = 0usize;
    loop {
        line.clear();
        let bytes = reader.read_line(&mut line).map_err(|err| err.to_string())?;
        if bytes == 0 {
            break;
        }
        parser.parse_line_unduplicated(&line, &mut entries);
        if entries.len() >= INSERT_BATCH_ROWS {
            saw_indicators = true;
            inserted += db.add_blacklist_entries_deferred_revision(&entries, source);
            entries.clear();
            std::thread::yield_now();
        }
    }
    if !entries.is_empty() {
        saw_indicators = true;
        inserted += db.add_blacklist_entries_deferred_revision(&entries, source);
    }
    Ok((saw_indicators, inserted))
}

fn seed_bundled_default_feeds(db: &Db) -> (Vec<String>, usize) {
    let mut seeded_feeds = Vec::new();
    let mut indicator_count = 0;
    for feed in RECOMMENDED_BLOCKLISTS
        .iter()
        .filter(|feed| PERMISSIVE_FEED_LICENSES.contains(&feed.license))
    {
        let Some(compressed) = feed.bundled else {
            continue;
        };
        match seed_embedded_blacklist_feed(db, compressed, feed.url) {
            Ok((saw_indicators, inserted)) => {
                indicator_count += inserted;
                if !saw_indicators {
                    db.log_event(
                        "security",
                        &format!(
                            "Bundled {} feed contained no supported indicators",
                            feed.name
                        ),
                    );
                    continue;
                }
                seeded_feeds.push(format!("{} ({})", feed.name, feed.license));
            }
            Err(error) => {
                db.log_event(
                    "security",
                    &format!("Could not decode bundled {} feed: {error}", feed.name),
                );
            }
        }
    }
    if indicator_count > 0 {
        db.touch_blacklist_revision();
    }
    (seeded_feeds, indicator_count)
}

fn import_blacklist_text(db: &Db, text: &str, source: &str) -> String {
    let entries = parse_indicators(text);
    if entries.is_empty() {
        return format!("No supported indicators found in {source}");
    }
    let parsed = entries.len();
    let added = db.add_blacklist_entries(&entries, source);
    format!("Imported {added} new indicators from {source} ({parsed} supported entries)")
}

fn parse_indicators_streaming(text: &str) -> impl Iterator<Item = security::ParsedIndicator> + '_ {
    let mut lines = text.lines();
    let mut parser = security::IndicatorParser::default();
    let mut pending = Vec::new();
    std::iter::from_fn(move || {
        loop {
            if let Some(row) = pending.pop() {
                return Some(row);
            }
            let line = lines.next()?;
            parser.parse_line_unduplicated(line, &mut pending);
            pending.reverse();
        }
    })
}

fn refresh_blacklist_text(db: &Db, text: &str, source: &str) -> String {
    let mut entries = parse_indicators_streaming(text).peekable();
    if entries.peek().is_none() {
        return format!("No supported indicators found in {source}; existing entries were kept");
    }
    let added = db.replace_blacklist_source(entries, source);
    format!("Updated {added} indicators from {source} ({added} supported entries)")
}

fn start_blacklist_updates(
    sources: Vec<String>,
    security_tx: &crossbeam_channel::Sender<(String, Result<String, String>)>,
) -> usize {
    let count = sources.len();
    if count == 0 {
        return 0;
    }
    let tx = security_tx.clone();
    std::thread::spawn(move || {
        for url in sources {
            let result = snm_app::http::agent(std::time::Duration::from_secs(25))
                .get(&url)
                .call()
                .map_err(|err| err.to_string())
                .and_then(|response| {
                    snm_app::http::read_body_to_string(response).map_err(|err| err.to_string())
                });
            let _ = tx.send((url, result));
        }
    });
    count
}

fn blacklist_update_interval(index: i32) -> Option<i64> {
    match index {
        1 => Some(60 * 60),
        2 => Some(24 * 60 * 60),
        3 => Some(7 * 24 * 60 * 60),
        _ => None,
    }
}

fn maybe_schedule_blacklist_updates(
    db: &Db,
    security_tx: &crossbeam_channel::Sender<(String, Result<String, String>)>,
) {
    let index = db
        .get_setting("security_update_index", "2")
        .parse::<i32>()
        .unwrap_or(2);
    let Some(interval) = blacklist_update_interval(index) else {
        return;
    };
    let now = now_unix();
    let last = db
        .get_setting("last_blacklist_update", "0")
        .parse::<i64>()
        .unwrap_or(0);
    if now.saturating_sub(last) < interval {
        return;
    }
    let sources = db.blacklist_url_sources();
    if sources.is_empty() {
        return;
    }
    db.set_setting("last_blacklist_update", &now.to_string());
    start_blacklist_updates(sources, security_tx);
}

fn record_ready_blacklist_indicator_hits(
    state: &AppState,
    db: &Db,
    hits: &[snm_core::ThreatIndicatorHit],
) {
    if hits.is_empty() {
        return;
    }
    let indicator_rows = Arc::clone(&state.threat_indicator_sources);
    let mut uses = Vec::new();
    for hit in hits {
        if let Some(indicator) = indicator_rows.get(&(hit.kind.clone(), hit.value.clone())) {
            for id in &indicator.row_ids {
                uses.push((*id, hit.count, (hit.last_unix_ms / 1000) as i64));
            }
        }
    }
    db.record_blacklist_indicator_uses(&uses);
}

fn record_blacklist_indicator_hits(
    state: &mut AppState,
    db: &Db,
    hits: &[snm_core::ThreatIndicatorHit],
) {
    if hits.is_empty() {
        return;
    }
    if state.blacklist_loading {
        state.defer_threat_indicator_hits(hits);
        return;
    }
    record_ready_blacklist_indicator_hits(state, db, hits);
}

fn flush_pending_blacklist_work(state: &mut AppState, db: &Db, notifier: &Notifier) {
    if state.blacklist_loading {
        return;
    }
    let hits = std::mem::take(&mut state.pending_threat_indicator_hits);
    record_ready_blacklist_indicator_hits(state, db, &hits);
    if state.pending_threat_indicator_hits_dropped > 0 {
        db.log_event(
            "security",
            &format!(
                "Dropped {} kernel threat-hit attribution updates while the indicator index was loading because the bounded queue was full",
                state.pending_threat_indicator_hits_dropped
            ),
        );
        state.pending_threat_indicator_hits_dropped = 0;
    }

    let favorites = db.favorites();
    let matcher = Arc::clone(&state.blacklist_matcher);
    while let Some(conn) = state.deferred_connection_alerts.pop_front() {
        process_connection_alert(state, &conn, &favorites, &matcher, db, notifier);
    }
    if state.deferred_connection_alerts_dropped > 0 {
        db.log_event(
            "security",
            &format!(
                "Dropped {} deferred connection classifications while the indicator index was loading because the bounded queue was full",
                state.deferred_connection_alerts_dropped
            ),
        );
        state.deferred_connection_alerts_dropped = 0;
    }
}

fn process_connection_alert(
    state: &mut AppState,
    conn: &Connection,
    favorites: &[Favorite],
    blacklist_matcher: &BlacklistMatcher,
    db: &Db,
    notifier: &Notifier,
) {
    if !conn.remote_ip.is_empty() {
        let app_label = catalog_process_display_label(state, conn.pid, &conn.app, &conn.exe);
        state.connection_log.push_front((
            now_unix(),
            format!(
                "{} started {} {}:{} ({}/{})",
                app_label, conn.proto, conn.remote_host, conn.remote_port, conn.service, conn.state
            ),
        ));
        while state.connection_log.len() > 200 {
            state.connection_log.pop_back();
        }
    }
    let app_label = catalog_process_display_label(state, conn.pid, &conn.app, &conn.exe);
    let mut hits = Vec::new();
    let mut favorite_hit = false;
    let mut malware_hit = false;
    let mut blacklist_hit = false;
    if favorites
        .iter()
        .any(|f| f.kind == "host" && (f.value == conn.remote_host || f.value == conn.remote_ip))
    {
        favorite_hit = true;
        hits.push(format!("favorite host {}", conn.remote_host));
    }
    if favorites
        .iter()
        .any(|f| f.kind == "app" && f.value == conn.app)
    {
        favorite_hit = true;
        hits.push(format!("favorite app {}", conn.app));
    }
    if matches!(conn.service_category.as_str(), "trojan" | "worm") {
        malware_hit = true;
        hits.push(format!(
            "known {} port {} ({})",
            conn.service_category, conn.remote_port, conn.service
        ));
    }
    if let Some(indicator) = blacklist_matcher.match_entry(conn) {
        blacklist_hit = true;
        db.record_blacklist_use(indicator.id);
        hits.push(format!(
            "blacklist match: {} {} ({})",
            indicator.kind, indicator.value, indicator.source
        ));
    }
    if !hits.is_empty() {
        let text = format!(
            "{} -> {}:{} — {}",
            app_label,
            conn.remote_host,
            conn.remote_port,
            hits.join("; ")
        );
        db.log_event("alert", &text);
        let notify = (favorite_hit && notification_pref_enabled(db, "notify_favorites"))
            || (malware_hit && notification_pref_enabled(db, "notify_malware"))
            || (blacklist_hit && notification_pref_enabled(db, "notify_blacklist"));
        let hidden_text = if malware_hit {
            "A malware-related network destination was detected"
        } else if blacklist_hit {
            "A threat-list network destination was detected"
        } else {
            "A favorite network destination was detected"
        };
        if notify {
            let _ = notify_private(
                db,
                notifier,
                &conn.key,
                "Space Net Monitor alert",
                &text,
                hidden_text,
            );
        }
    }
}

fn detect_events(
    state: &mut AppState,
    rows: &HashMap<String, Connection>,
    db: &Db,
    notifier: &Notifier,
) {
    let new_keys: Vec<String> = rows
        .keys()
        .filter(|key| !state.known_keys.contains(*key))
        .cloned()
        .collect();
    if state.first_pass {
        state.known_keys = rows.keys().cloned().collect();
        state.first_pass = false;
        return;
    }
    if new_keys.is_empty() {
        // Nothing new to classify; only drop tracking for vanished rows so
        // favorites/blacklist tables are not re-queried on every snapshot.
        state.known_keys.retain(|key| rows.contains_key(key));
        return;
    }
    let favorites = db.favorites();
    let (_blacklists, blacklist_matcher, ..) = state.blacklist_data(db);
    for key in new_keys.into_iter().take(20) {
        let Some(conn) = rows.get(&key) else { continue };
        if state.blacklist_loading {
            state.defer_connection_alert(conn);
        } else {
            process_connection_alert(state, conn, &favorites, &blacklist_matcher, db, notifier);
        }
    }
    state.known_keys = rows.keys().cloned().collect();
}

fn is_lan_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            (v4.is_private() || v4.is_link_local())
                && !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_multicast()
        }
        std::net::IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            ((first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80)
                && !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
        }
    }
}

fn is_lan_endpoint(ip: &str) -> bool {
    ip.parse::<std::net::IpAddr>()
        .map(is_lan_ip)
        .unwrap_or(false)
}

fn is_internet_expansion_endpoint(ip: &str) -> bool {
    let Ok(ip) = ip.parse::<std::net::IpAddr>() else {
        return false;
    };
    if is_lan_ip(ip) {
        return false;
    }
    match ip {
        std::net::IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified() && !v4.is_multicast(),
        std::net::IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast(),
    }
}

fn interface_selection_set(raw: &str, all_names: &[String]) -> HashSet<String> {
    if raw == "*" {
        return all_names.iter().cloned().collect();
    }
    raw.lines()
        .filter(|line| !line.is_empty())
        .map(|line| line.to_string())
        .collect()
}

fn encode_interface_selection(selected: &HashSet<String>, total_interfaces: usize) -> String {
    if selected.is_empty() {
        return "<none>".into();
    }
    if total_interfaces > 0 && selected.len() >= total_interfaces {
        return "*".into();
    }
    let mut values = selected.iter().cloned().collect::<Vec<_>>();
    values.sort();
    values.join("\n")
}

fn interface_selection_text(raw: &str) -> String {
    if raw == "*" {
        "All interfaces".into()
    } else if raw == "<none>" {
        "None".into()
    } else if raw.is_empty() {
        "All interfaces".into()
    } else {
        let count = raw.lines().filter(|line| !line.is_empty()).count();
        if count == 1 {
            raw.lines().next().unwrap_or_default().to_string()
        } else {
            format!("{count} interfaces")
        }
    }
}

fn lan_scan_target_summary(interface: &models::NetworkInterfaceInfo) -> (usize, String) {
    let mut targets = BTreeSet::new();
    let mut rejections = Vec::new();
    for part in interface.addresses.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (address_text, prefix_text) = part.split_once('/').unwrap_or((part, ""));
        let Ok(address) = address_text.trim().parse::<std::net::IpAddr>() else {
            continue;
        };
        let prefix = prefix_text.trim().parse::<u8>().unwrap_or(match address {
            std::net::IpAddr::V4(_) => 24,
            std::net::IpAddr::V6(_) => 64,
        });
        match network::discovery::targets_for_network(&interface.name, address, prefix, 0) {
            Ok(found) => targets.extend(found.into_iter().map(|target| target.ip)),
            Err(rejection) => rejections.push(rejection.explanation()),
        }
    }
    let count = targets
        .len()
        .min(network::discovery::MAX_TARGETS_PER_INTERFACE);
    if count == 0 {
        (
            0,
            rejections
                .first()
                .copied()
                .unwrap_or("no directly attached private scan target range")
                .to_string(),
        )
    } else {
        (
            count,
            format!(
                "{count} bounded target(s); RFC1918/ULA/link-local only, public ranges refused"
            ),
        )
    }
}

fn network_graph_kind_label(kind: network::DeviceKind) -> &'static str {
    match kind {
        network::DeviceKind::Laptop => "laptop",
        network::DeviceKind::Desktop => "desktop",
        network::DeviceKind::Phone => "phone",
        network::DeviceKind::Tablet => "tablet",
        network::DeviceKind::Tv => "TV",
        network::DeviceKind::Speaker => "speaker",
        network::DeviceKind::Printer => "printer",
        network::DeviceKind::Router => "router",
        network::DeviceKind::SwitchAccessPoint => "switch/AP",
        network::DeviceKind::Nas => "NAS",
        network::DeviceKind::Camera => "camera",
        network::DeviceKind::GameConsole => "game console",
        network::DeviceKind::SmartHome => "smart home",
        network::DeviceKind::ThisComputer => "this computer",
        network::DeviceKind::Unknown => "unknown",
    }
}

fn network_graph_kind_index(kind: Option<network::DeviceKind>) -> i32 {
    match kind {
        None => 0,
        Some(network::DeviceKind::Unknown) => 1,
        Some(network::DeviceKind::Laptop) => 2,
        Some(network::DeviceKind::Desktop) => 3,
        Some(network::DeviceKind::Phone) => 4,
        Some(network::DeviceKind::Tablet) => 5,
        Some(network::DeviceKind::Tv) => 6,
        Some(network::DeviceKind::Speaker) => 7,
        Some(network::DeviceKind::Printer) => 8,
        Some(network::DeviceKind::Router) => 9,
        Some(network::DeviceKind::SwitchAccessPoint) => 10,
        Some(network::DeviceKind::Nas) => 11,
        Some(network::DeviceKind::Camera) => 12,
        Some(network::DeviceKind::GameConsole) => 13,
        Some(network::DeviceKind::SmartHome) => 14,
        Some(network::DeviceKind::ThisComputer) => 15,
    }
}

fn network_graph_kind_for_index(index: i32) -> Option<network::DeviceKind> {
    match index {
        1 => Some(network::DeviceKind::Unknown),
        2 => Some(network::DeviceKind::Laptop),
        3 => Some(network::DeviceKind::Desktop),
        4 => Some(network::DeviceKind::Phone),
        5 => Some(network::DeviceKind::Tablet),
        6 => Some(network::DeviceKind::Tv),
        7 => Some(network::DeviceKind::Speaker),
        8 => Some(network::DeviceKind::Printer),
        9 => Some(network::DeviceKind::Router),
        10 => Some(network::DeviceKind::SwitchAccessPoint),
        11 => Some(network::DeviceKind::Nas),
        12 => Some(network::DeviceKind::Camera),
        13 => Some(network::DeviceKind::GameConsole),
        14 => Some(network::DeviceKind::SmartHome),
        15 => Some(network::DeviceKind::ThisComputer),
        _ => None,
    }
}

fn network_graph_cluster_values(devices: &[network::NetworkDevice]) -> Vec<String> {
    devices
        .iter()
        .map(|device| device.cluster.trim())
        .filter(|cluster| !cluster.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(str::to_string)
        .collect()
}

fn network_graph_filter_type_index(filter: &network::graph_filter::GraphFilter) -> i32 {
    if filter.kinds.len() == 1 {
        network_graph_kind_index(filter.kinds.iter().next().copied())
    } else {
        0
    }
}

fn network_graph_filter_cluster_index(
    devices: &[network::NetworkDevice],
    filter: &network::graph_filter::GraphFilter,
) -> i32 {
    if filter.cluster.trim().is_empty() {
        return 0;
    }
    network_graph_cluster_values(devices)
        .iter()
        .position(|cluster| cluster == filter.cluster.trim())
        .map(|index| index as i32 + 1)
        .unwrap_or(0)
}

fn sync_network_graph_view_properties(app: &AppWindow, state: &AppState) {
    app.set_network_graph_view_index(state.network_graph_view_index);
    app.set_network_graph_internet_expanded(state.network_graph_internet_expanded);
    app.set_network_graph_search_text(state.network_graph_filter.query.clone().into());
    app.set_network_graph_type_filter_index(network_graph_filter_type_index(
        &state.network_graph_filter,
    ));
    app.set_network_graph_online_only(state.network_graph_filter.online_only);
    app.set_network_graph_findings_only(state.network_graph_filter.has_findings);
    app.set_network_graph_new_only(state.network_graph_filter.new_only);
    app.set_network_graph_cluster_filter_index(network_graph_filter_cluster_index(
        &state.network_devices,
        &state.network_graph_filter,
    ));
    app.set_network_graph_list_sort_column(state.network_graph_list_sort_column);
    app.set_network_graph_list_sort_ascending(state.network_graph_list_sort_ascending);
    let mut cluster_model = vec![SharedString::from("All clusters")];
    cluster_model.extend(
        network_graph_cluster_values(&state.network_devices)
            .into_iter()
            .map(SharedString::from),
    );
    set_model(
        app,
        "network_graph_cluster_filter_model",
        cluster_model,
        AppWindow::set_network_graph_cluster_filter_model,
    );
}

fn network_graph_list_row(
    item: network::graph_filter::GraphListItem,
    selected_id: Option<&str>,
) -> NetworkGraphListRow {
    let traffic = item
        .traffic_last_hour
        .map(|volume| {
            format!(
                "↓ {} · ↑ {}",
                assistant::settings::format_bytes(volume.rx),
                assistant::settings::format_bytes(volume.tx)
            )
        })
        .unwrap_or_else(|| "not measured".to_string());
    NetworkGraphListRow {
        key: item.id.clone().into(),
        name: item.name.into(),
        ip: if item.ip.is_empty() {
            "no IP".into()
        } else {
            item.ip.into()
        },
        mac: if item.mac.is_empty() {
            "unknown".into()
        } else {
            item.mac.into()
        },
        vendor: if item.vendor.is_empty() {
            "unknown".into()
        } else {
            item.vendor.into()
        },
        kind_label: network_graph_kind_label(item.kind).into(),
        status: if item.online { "online" } else { "offline" }.into(),
        last_seen: if item.last_seen > 0 {
            format_ts(item.last_seen).into()
        } else {
            "unknown".into()
        },
        findings: item.findings.to_string().into(),
        traffic: traffic.into(),
        selected: selected_id == Some(item.id.as_str()),
    }
}

fn build_network_graph_list_rows(
    devices: &[network::NetworkDevice],
    filter: &network::graph_filter::GraphFilter,
    graph_info: &network::graph_info::GraphInfoContext,
    sort_column: i32,
    ascending: bool,
    selected_id: Option<&str>,
) -> (Vec<NetworkGraphListRow>, usize, usize) {
    let mut items = network::graph_filter::list_items(devices, filter, graph_info);
    let matched = items.len();
    network::graph_filter::sort_list_items(
        &mut items,
        network::graph_filter::GraphListColumn::from_index(sort_column),
        ascending,
    );
    let omitted = network::graph_filter::cap_list_items(&mut items);
    let rows = items
        .into_iter()
        .map(|item| network_graph_list_row(item, selected_id))
        .collect();
    (rows, matched, omitted)
}

fn select_network_graph_device(app: &AppWindow, state: &mut AppState, key: String) {
    if key == network::graph::INTERNET_NODE_ID {
        show_internet_node_details(app, state);
        return;
    }
    state.network_graph_selected_id = Some(key.clone());
    state.network_graph_assistant_highlights.clear();
    let device = state
        .network_devices
        .iter()
        .find(|device| device.id == key)
        .cloned();
    update_network_graph_model(app, state);
    if let Some(device) = device {
        show_network_device_details(app, state, &device);
    }
}

fn network_graph_traffic_last_hour(
    state: &AppState,
    devices: &[network::NetworkDevice],
) -> BTreeMap<String, network::graph_info::TrafficVolume> {
    let capture = state
        .capture_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let now_minute = now_unix().max(0) as u64 / 60;
    let oldest_minute = now_minute.saturating_sub(59);
    let mut by_ip = HashMap::<String, network::graph_info::TrafficVolume>::new();
    for (key, minutes) in capture.conn_minute_activity.iter() {
        let Some(remote_ip) = network::graph_info::connection_key_remote_ip(key) else {
            continue;
        };
        let Ok(parsed_ip) = remote_ip.parse::<std::net::IpAddr>() else {
            continue;
        };
        let mut total = network::graph_info::TrafficVolume::default();
        for (minute, bytes) in minutes {
            if *minute < oldest_minute {
                continue;
            }
            total.rx = total.rx.saturating_add(bytes.rx);
            total.tx = total.tx.saturating_add(bytes.tx);
        }
        if total.total() > 0 {
            let entry = by_ip.entry(parsed_ip.to_string()).or_default();
            entry.rx = entry.rx.saturating_add(total.rx);
            entry.tx = entry.tx.saturating_add(total.tx);
        }
    }
    drop(capture);

    let mut by_device = BTreeMap::new();
    for device in devices {
        let mut total = network::graph_info::TrafficVolume::default();
        for address in device
            .ipv4_addresses
            .iter()
            .chain(device.ipv6_addresses.iter())
        {
            let Ok(parsed_ip) = address.parse::<std::net::IpAddr>() else {
                continue;
            };
            if let Some(bytes) = by_ip.get(&parsed_ip.to_string()) {
                total.rx = total.rx.saturating_add(bytes.rx);
                total.tx = total.tx.saturating_add(bytes.tx);
            }
        }
        if total.total() > 0 {
            by_device.insert(device.id.clone(), total);
        }
    }
    by_device
}

fn network_graph_info_context(
    state: &AppState,
    devices: &[network::NetworkDevice],
    include_traffic: bool,
) -> network::graph_info::GraphInfoContext {
    let traffic_last_hour = if include_traffic {
        network_graph_traffic_last_hour(state, devices)
    } else {
        BTreeMap::new()
    };
    let prompts = LAST_FIREWALL_PROMPTS
        .lock()
        .map(|prompts| prompts.clone())
        .unwrap_or_default();
    let evidence = firewall_ui::with_last_firewall_status(|status| {
        network::graph_info::collect_device_evidence(devices, status, &prompts, &traffic_last_hour)
    });
    network::graph_info::GraphInfoContext {
        now_unix: now_unix(),
        device_findings: if state.assistant_review_enabled {
            state
                .assistant_result
                .as_ref()
                .map(|result| result.device_findings.clone())
                .unwrap_or_default()
        } else {
            BTreeMap::new()
        },
        evidence,
    }
}

fn live_internet_expansion_connections(
    state: &AppState,
) -> Vec<network::graph_expand::InternetExpansionConnection> {
    let capture = state
        .capture_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    state
        .rows
        .values()
        .filter(|conn| {
            !conn.is_local
                && !conn.remote_ip.trim().is_empty()
                && is_internet_expansion_endpoint(&conn.remote_ip)
                && conn.remote_port != 0
                && !conn.state.eq_ignore_ascii_case("LISTEN")
        })
        .filter_map(|conn| {
            let item_key = scorecard::item_key_for_connection(conn)?;
            let app_key = scorecard::app_key(conn);
            if app_key.is_empty() {
                return None;
            }
            let bytes = capture
                .conn_bytes
                .peek(&conn.key)
                .map(|bytes| bytes.rx.saturating_add(bytes.tx))
                .unwrap_or_default();
            let geo = state.geo_lookup_profiled(&conn.remote_ip);
            Some(network::graph_expand::InternetExpansionConnection {
                connection_key: conn.key.clone(),
                app_key,
                app_name: conn.app.clone(),
                exe: conn.exe.clone(),
                pid: conn.pid,
                item_key,
                network_owner: geo.asn_org,
                country: if geo.country_name.is_empty() {
                    geo.country_code
                } else {
                    geo.country_name
                },
                bytes,
            })
        })
        .collect()
}

fn build_current_internet_expansion(
    state: &AppState,
    expanded_app: Option<&str>,
) -> network::graph_expand::InternetExpansion {
    let connections = live_internet_expansion_connections(state);
    let scores = state
        .scorecard_items
        .iter()
        .map(|item| network::graph_expand::InternetExpansionScoreOwned {
            item_key: item.item_key.clone(),
            app_key: item.app_key.clone(),
            band_index: item.band_index(),
            attention_score: item.result.attention_score,
        })
        .collect::<Vec<_>>();
    network::graph_expand::build_internet_expansion(&connections, &scores, expanded_app)
}

fn refresh_network_graph_expansion(app: &AppWindow, state: &mut AppState) {
    if !state.network_graph_internet_expanded || !app.get_network_graph_overlay_enabled() {
        state.network_graph_expansion = network::graph_expand::InternetExpansion::default();
        return;
    }
    let expansion = build_current_internet_expansion(state, state.expanded_app.as_deref());
    if state.expanded_app.is_some() && !expansion.expanded_app_valid {
        // A transient application expansion is meaningful only while that
        // application remains one of the twelve visible live-traffic nodes.
        // Drop the selection instead of retaining a hidden parent forever.
        state.expanded_app = None;
        state.network_graph_expansion = build_current_internet_expansion(state, None);
    } else {
        state.network_graph_expansion = expansion;
    }
}

fn expansion_band_label(band_index: Option<i32>) -> &'static str {
    match band_index {
        Some(2) => "High attention",
        Some(1) => "Review",
        Some(0) => "Low",
        _ => "not scored",
    }
}

fn compact_connection_count(count: u32) -> String {
    if count == 1 {
        "1 conn".to_string()
    } else {
        format!("{count} conn")
    }
}

fn open_scorecard_item_from_graph(
    app: &AppWindow,
    state: &mut AppState,
    item_key: &str,
    score_result_exists: bool,
) {
    state.scorecard_graph_navigation_suppress_once = true;
    app.set_current_tab(scorecard::SCORECARD_TAB_ID);
    let Some(item) = state
        .scorecard_items
        .iter()
        .find(|item| item.item_key == item_key)
        .cloned()
    else {
        let message = if score_result_exists {
            "The Scorecard result referenced by this graph node is stale; the expansion did not start a new scoring run"
        } else {
            "No existing Scorecard result is available for this destination group; the expansion did not start a scoring run"
        };
        app.set_status_text(message.into());
        app.set_scorecard_status_text(message.into());
        return;
    };
    app.set_scorecard_mode_index(1);
    state.scorecard_selected_key = Some(item.item_key.clone());
    refresh_scorecard_table(app, state);
    open_scorecard_item_details(app, state, &item);
    app.set_scorecard_status_text(
        "Opened the existing Scorecard item without starting a scoring run".into(),
    );
}

fn ensure_network_graph_layout(app: &AppWindow, state: &mut AppState) {
    let include_internet = app.get_network_graph_overlay_enabled();
    let inventory_signature =
        network::graph::layout_device_signature(&state.network_devices, include_internet);
    let signature = network::graph::graph_input_signature(
        &inventory_signature,
        &state.network_graph_manual_positions,
        include_internet,
        &state.network_graph_expansion.virtual_nodes,
    );
    if !network::graph::should_request_layout(
        app.get_current_tab(),
        app.window().is_visible(),
        signature,
        state.network_graph_layout_applied_signature,
        state.network_graph_layout_in_flight,
    ) {
        return;
    }
    let request = network::graph::GraphLayoutRequest {
        revision: signature,
        devices: state.network_devices.clone(),
        manual_positions: state.network_graph_manual_positions.clone(),
        include_internet,
        virtual_nodes: state.network_graph_expansion.virtual_nodes.clone(),
    };
    let sender = NETWORK_GRAPH_LAYOUT_TX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    if let Some(sender) = sender
        && sender.try_send(request).is_ok()
    {
        state.network_graph_layout_in_flight = true;
        app.set_network_graph_status_text(
            "Computing deterministic layout on the worker thread…".into(),
        );
    }
}

fn graph_edge_row(
    geometry: network::graph::GraphEdgeGeometry,
    thickness: f32,
    kind: i32,
    style: i32,
    upload_dominant: bool,
) -> NetworkGraphEdgeRow {
    NetworkGraphEdgeRow {
        x1: geometry.x1,
        y1: geometry.y1,
        x2: geometry.x2,
        y2: geometry.y2,
        center_x: geometry.center_x,
        center_y: geometry.center_y,
        length: geometry.length.max(1.0),
        angle: geometry.angle_degrees,
        thickness,
        kind,
        style,
        upload_dominant,
    }
}

fn refresh_network_graph_if_visible(app: &AppWindow, state: &mut AppState) {
    if app.get_current_tab() == network::graph::NETWORK_GRAPH_TAB_ID && app.window().is_visible() {
        update_network_graph_model(app, state);
    }
}

fn update_network_graph_model(app: &AppWindow, state: &mut AppState) {
    let benchmark_started = snm_app::benchmark::timer();
    refresh_network_graph_expansion(app, state);
    ensure_network_graph_layout(app, state);
    sync_network_graph_view_properties(app, state);
    let devices = state.network_devices.as_slice();
    let include_traffic = state.network_graph_view_index == 1;
    let graph_info = network_graph_info_context(state, devices, include_traffic);
    let (list_rows, matched_devices, omitted_list_rows) = build_network_graph_list_rows(
        devices,
        &state.network_graph_filter,
        &graph_info,
        state.network_graph_list_sort_column,
        state.network_graph_list_sort_ascending,
        state.network_graph_selected_id.as_deref(),
    );
    let list_row_count = list_rows.len();
    set_model(
        app,
        "network_graph_list_rows",
        list_rows,
        AppWindow::set_network_graph_list_rows,
    );
    app.set_network_graph_list_more_text(
        if omitted_list_rows > 0 {
            format!(
                "First {} matching rows shown; {omitted_list_rows} more matches are hidden by the row cap",
                network::graph_filter::MAX_GRAPH_LIST_ROWS
            )
        } else {
            String::new()
        }
        .into(),
    );
    let Some(layout) = state.network_graph_layout.as_ref() else {
        set_model(
            app,
            "network_graph_nodes",
            Vec::<NetworkGraphNodeRow>::new(),
            AppWindow::set_network_graph_nodes,
        );
        set_model(
            app,
            "network_graph_edges",
            Vec::<NetworkGraphEdgeRow>::new(),
            AppWindow::set_network_graph_edges,
        );
        app.set_network_graph_counts_text(
            format!(
                "{matched_devices} of {} devices match · layout pending",
                devices.len()
            )
            .into(),
        );
        snm_app::benchmark::log_elapsed(
            "network_graph_update",
            || format!("nodes=0 edges=0 list_rows={list_row_count} state=layout-pending"),
            benchmark_started,
        );
        return;
    };
    let device_by_id = devices
        .iter()
        .map(|device| (device.id.as_str(), device))
        .collect::<HashMap<_, _>>();
    let expansion = &state.network_graph_expansion;
    let mut rows = Vec::with_capacity(layout.nodes.len());
    for node in &layout.nodes {
        let is_virtual = node.virtual_kind != network::graph::GraphVirtualKind::None;
        if !node.internet && !is_virtual && !device_by_id.contains_key(node.id.as_str()) {
            continue;
        }
        if is_virtual
            && !expansion.applications.contains_key(&node.id)
            && !expansion.destinations.contains_key(&node.id)
            && !(node.id == network::graph::GRAPH_MORE_NODE_ID && expansion.more_count > 0)
        {
            // A layout worker result can be one refresh behind live expansion
            // state. Never render stale transient nodes as fake physical inventory.
            continue;
        }
        let (ip, name, kind, confidence, icon, band): (
            String,
            String,
            String,
            String,
            slint::Image,
            i32,
        ) = if node.internet {
            (
                "outside".to_string(),
                "Internet".to_string(),
                "Internet".to_string(),
                "".to_string(),
                icons::internet_node_icon(),
                -1,
            )
        } else if let Some(application) = expansion.applications.get(&node.id) {
            (
                compact_connection_count(application.connections),
                application.app_name.clone(),
                expansion_band_label(application.band_index).to_string(),
                assistant::settings::format_bytes(application.bytes),
                {
                    let hints = process_icon_hints(
                        state,
                        application.pid,
                        &application.app_name,
                        &application.exe,
                    );
                    state.icon_cache.icon_for_process_with_hints(
                        &application.app_name,
                        &application.exe,
                        application.pid,
                        &hints,
                    )
                },
                application.band_index.unwrap_or(-1),
            )
        } else if let Some(destination) = expansion.destinations.get(&node.id) {
            (
                destination.country.clone(),
                destination.network_owner.clone(),
                compact_connection_count(destination.connections),
                assistant::settings::format_bytes(destination.bytes),
                icons::globe_icon(),
                -1,
            )
        } else if node.virtual_kind == network::graph::GraphVirtualKind::More {
            (
                "cap".to_string(),
                format!("+{} more", expansion.more_count.max(1)),
                "hidden".to_string(),
                "".to_string(),
                icons::letter_tile_icon("+"),
                -1,
            )
        } else if let Some(device) = device_by_id.get(node.id.as_str()) {
            let effective_kind = device.effective_kind();
            (
                device
                    .ipv4_addresses
                    .first()
                    .or_else(|| device.ipv6_addresses.first())
                    .cloned()
                    .unwrap_or_else(|| "no IP".into()),
                device.display_name(),
                network_graph_kind_label(effective_kind).to_string(),
                if device.user_kind.is_some() {
                    "user".to_string()
                } else {
                    format!("{}%", device.confidence)
                },
                icons::network_device_icon(effective_kind),
                -1,
            )
        } else {
            (
                "stale".to_string(),
                node.id.clone(),
                "unknown".to_string(),
                "0%".to_string(),
                icons::network_device_icon(network::DeviceKind::Unknown),
                -1,
            )
        };
        let row_offline = !node.internet
            && !is_virtual
            && device_by_id
                .get(node.id.as_str())
                .is_some_and(|device| !device.online);
        let visuals = network::graph::node_visuals(row_offline);
        let badges = device_by_id
            .get(node.id.as_str())
            .map(|device| network::graph_info::node_badges(device, &graph_info))
            .unwrap_or_default();
        let filtered_out = if node.internet || is_virtual {
            !state.network_graph_filter.is_empty()
        } else {
            device_by_id
                .get(node.id.as_str())
                .is_some_and(|device| !state.network_graph_filter.matches(device, &graph_info))
        };
        let virtual_kind_index = match node.virtual_kind {
            network::graph::GraphVirtualKind::None => 0,
            network::graph::GraphVirtualKind::Application => 1,
            network::graph::GraphVirtualKind::Destination => 2,
            network::graph::GraphVirtualKind::More => 3,
        };
        let visual_opacity = if filtered_out { 0.25 } else { visuals.opacity };
        rows.push(NetworkGraphNodeRow {
            key: node.id.clone().into(),
            ip: ip.into(),
            name: name.into(),
            kind_label: kind.into(),
            confidence: confidence.into(),
            icon,
            x: node.x,
            y: node.y,
            offline: row_offline,
            gateway: node.gateway,
            this_computer: node.this_computer,
            internet: node.internet,
            manual: !is_virtual && state.network_graph_manual_positions.contains_key(&node.id),
            selected: state.network_graph_selected_id.as_deref() == Some(node.id.as_str())
                || state.expanded_app.as_deref() == Some(node.id.as_str()),
            assistant_highlighted: state
                .network_graph_assistant_highlights
                .contains(node.id.as_str()),
            visual_opacity,
            corner_radius: visuals.corner_radius,
            offline_label: visuals.offline_label.into(),
            badge_findings: badges.findings as i32,
            badge_severity: badges.severity as i32,
            badge_threat: badges.threat,
            badge_new: badges.is_new,
            badge_unmanaged: badges.unmanaged,
            badge_services: badges.services as i32,
            virtual_kind: virtual_kind_index,
            band,
        });
    }

    let node_positions = layout
        .nodes
        .iter()
        .filter(|node| {
            node.internet
                || node.virtual_kind != network::graph::GraphVirtualKind::None
                || device_by_id.contains_key(node.id.as_str())
        })
        .map(|node| {
            (
                node.id.as_str(),
                (
                    node.x,
                    node.y,
                    node.gateway,
                    node.this_computer,
                    node.internet,
                ),
            )
        })
        .collect::<HashMap<_, _>>();
    let edge_style = |device_id: &str| -> i32 {
        if graph_info
            .evidence
            .get(device_id)
            .is_some_and(|evidence| evidence.blocked_or_prompt)
        {
            1
        } else {
            0
        }
    };
    let mut edges = Vec::new();
    let gateway_ids = layout
        .nodes
        .iter()
        .filter(|node| node.gateway)
        .map(|node| node.id.as_str())
        .collect::<Vec<_>>();
    let this_position = node_positions.get(network::THIS_COMPUTER_ID).copied();
    if let Some(gateway_id) = gateway_ids.first()
        && let Some((x1, y1, ..)) = node_positions.get(gateway_id).copied()
        && let Some((x2, y2, ..)) = this_position
    {
        edges.push(graph_edge_row(
            network::graph::edge_geometry(x1, y1, x2, y2),
            1.0,
            0,
            edge_style(gateway_id),
            false,
        ));
    }
    for node in &layout.nodes {
        if node.gateway
            || node.this_computer
            || node.internet
            || node.virtual_kind != network::graph::GraphVirtualKind::None
        {
            continue;
        }
        let Some((x2, y2, ..)) = node_positions.get(node.id.as_str()).copied() else {
            continue;
        };
        let matching_gateway = gateway_ids.iter().find(|id| {
            device_by_id
                .get(*id)
                .is_some_and(|gateway| gateway.cluster == node.cluster)
        });
        let gateway_id = matching_gateway.or_else(|| {
            if gateway_ids.len() == 1 {
                gateway_ids.first()
            } else {
                None
            }
        });
        if let Some(gateway_id) = gateway_id
            && let Some((x1, y1, ..)) = node_positions.get(gateway_id).copied()
        {
            edges.push(graph_edge_row(
                network::graph::edge_geometry(x1, y1, x2, y2),
                0.8,
                0,
                edge_style(&node.id),
                false,
            ));
        } else if let Some((x1, y1, ..)) = this_position {
            // Without a gateway the only honest topology statement is that this
            // computer observed the device; the UI text explicitly says these
            // logical lines are not physical wiring.
            edges.push(graph_edge_row(
                network::graph::edge_geometry(x1, y1, x2, y2),
                0.65,
                0,
                edge_style(&node.id),
                false,
            ));
        }
    }
    if app.get_network_graph_overlay_enabled() {
        if let Some((internet_x, internet_y, ..)) = node_positions
            .get(network::graph::INTERNET_NODE_ID)
            .copied()
        {
            let upstream = gateway_ids
                .first()
                .and_then(|id| node_positions.get(id).copied())
                .or(this_position);
            if let Some((x1, y1, ..)) = upstream {
                edges.push(graph_edge_row(
                    network::graph::edge_geometry(x1, y1, internet_x, internet_y),
                    1.25,
                    1,
                    0,
                    false,
                ));
            }
        }
        if let Some((internet_x, internet_y, ..)) = node_positions
            .get(network::graph::INTERNET_NODE_ID)
            .copied()
        {
            for application in expansion.applications.values() {
                if let Some((x2, y2, ..)) =
                    node_positions.get(application.node_id.as_str()).copied()
                {
                    edges.push(graph_edge_row(
                        network::graph::edge_geometry(internet_x, internet_y, x2, y2),
                        network::graph::traffic_thickness(
                            application.connections,
                            application.bytes,
                        ),
                        2,
                        0,
                        false,
                    ));
                }
            }
            for destination in expansion.destinations.values() {
                if let Some((x1, y1, ..)) = node_positions
                    .get(destination.parent_node_id.as_str())
                    .copied()
                    && let Some((x2, y2, ..)) =
                        node_positions.get(destination.node_id.as_str()).copied()
                {
                    edges.push(graph_edge_row(
                        network::graph::edge_geometry(x1, y1, x2, y2),
                        network::graph::traffic_thickness(
                            destination.connections,
                            destination.bytes,
                        ),
                        2,
                        0,
                        false,
                    ));
                }
            }
            if expansion.more_count > 0
                && let Some((x2, y2, ..)) = node_positions
                    .get(network::graph::GRAPH_MORE_NODE_ID)
                    .copied()
            {
                edges.push(graph_edge_row(
                    network::graph::edge_geometry(internet_x, internet_y, x2, y2),
                    0.5,
                    0,
                    0,
                    false,
                ));
            }
        }
        if let Some((this_x, this_y, ..)) = this_position {
            let capture = state
                .capture_state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut observations =
                HashMap::<&str, (u32, u64, network::graph_info::TrafficVolume)>::new();
            for conn in state.rows.values() {
                if conn.remote_ip.is_empty() {
                    continue;
                }
                let bytes = capture
                    .conn_bytes
                    .peek(&conn.key)
                    .cloned()
                    .unwrap_or_default();
                let total_bytes = bytes.rx.saturating_add(bytes.tx);
                let entry = observations.entry(conn.remote_ip.as_str()).or_default();
                entry.0 = entry.0.saturating_add(1);
                entry.1 = entry.1.saturating_add(total_bytes);
                entry.2.rx = entry.2.rx.saturating_add(bytes.rx);
                entry.2.tx = entry.2.tx.saturating_add(bytes.tx);
            }
            drop(capture);
            let mut device_traffic =
                BTreeMap::<&str, (u32, u64, network::graph_info::TrafficVolume)>::new();
            for device in devices {
                let mut total = (0_u32, 0_u64, network::graph_info::TrafficVolume::default());
                for address in device
                    .ipv4_addresses
                    .iter()
                    .chain(device.ipv6_addresses.iter())
                {
                    if let Some((connections, bytes, volume)) = observations.get(address.as_str()) {
                        total.0 = total.0.saturating_add(*connections);
                        total.1 = total.1.saturating_add(*bytes);
                        total.2.rx = total.2.rx.saturating_add(volume.rx);
                        total.2.tx = total.2.tx.saturating_add(volume.tx);
                    }
                }
                if total.0 > 0 {
                    device_traffic.insert(device.id.as_str(), total);
                }
            }
            for (device_id, (connections, bytes, volume)) in device_traffic {
                let Some((x2, y2, ..)) = node_positions.get(device_id).copied() else {
                    continue;
                };
                edges.push(graph_edge_row(
                    network::graph::edge_geometry(this_x, this_y, x2, y2),
                    network::graph::traffic_thickness(connections, bytes),
                    2,
                    edge_style(device_id),
                    volume.upload_dominant(),
                ));
            }
        }
    }

    let node_row_count = rows.len();
    let edge_row_count = edges.len();
    set_model(
        app,
        "network_graph_nodes",
        rows,
        AppWindow::set_network_graph_nodes,
    );
    set_model(
        app,
        "network_graph_edges",
        edges,
        AppWindow::set_network_graph_edges,
    );
    let online = devices.iter().filter(|device| device.online).count();
    let mut counts = format!(
        "{matched_devices} of {} devices match · {} nodes · {} online",
        devices.len(),
        layout.nodes.len(),
        online
    );
    if layout.truncated_devices > 0 {
        counts.push_str(&format!(
            " · {} entries omitted at the 500-node cap",
            layout.truncated_devices
        ));
    }
    app.set_network_graph_counts_text(counts.into());
    if !state.network_graph_layout_in_flight {
        app.set_network_graph_status_text(
            "Drag nodes to pin positions locally; Auto layout clears pins. Search/type/online/findings/new/cluster filters dim non-matching nodes at 25 percent without moving them or recomputing layout. Graph/List uses the same filters and selection; list rows are capped at 500. Hover builds the evidence card on demand, and Legend explains badges plus dashed/thickness semantics. Traffic overlay and list traffic use exact captured bytes when measured and otherwise only connection-count or not-measured evidence. Internet details can expand live off-LAN applications and owner/country destination groups; those transient nodes reuse existing Scorecard results without starting scoring and are never saved as pins. Automatic model refreshes are collector-driven at most once per second; no graph timer runs while this tab is hidden."
                .into(),
        );
    }
    snm_app::benchmark::log_elapsed(
        "network_graph_update",
        || {
            format!(
                "nodes={node_row_count} edges={edge_row_count} list_rows={list_row_count} state=visible"
            )
        },
        benchmark_started,
    );
}

fn prune_network_graph_manual_positions(
    positions: &mut BTreeMap<String, network::graph::GraphPosition>,
    devices: &[network::NetworkDevice],
) {
    let valid_count = devices.len().saturating_add(1);
    let mut valid_ids = HashSet::with_capacity(valid_count);
    valid_ids.insert(network::graph::INTERNET_NODE_ID);
    valid_ids.extend(devices.iter().map(|device| device.id.as_str()));
    positions.retain(|id, _| valid_ids.contains(id.as_str()));
}

fn persist_network_graph_positions(db: &Db, state: &AppState) {
    db.set_setting(
        network::graph::GRAPH_POSITIONS_SETTING,
        &network::graph::encode_positions(&state.network_graph_manual_positions),
    );
}

fn show_internet_node_details(app: &AppWindow, state: &AppState) {
    clear_catalog_panel_state(app);
    app.set_network_graph_internet_expanded(state.network_graph_internet_expanded);
    app.set_details_context_kind("internet-node".into());
    app.set_details_item_key(network::graph::INTERNET_NODE_ID.into());
    app.set_details_title("Internet".into());
    app.set_details_subtitle("logical upstream placeholder".into());
    app.set_details_kind("internet".into());
    app.set_details_platform("logical".into());
    app.set_details_stat_left_label("Type".into());
    app.set_details_stat_left_value("Placeholder".into());
    app.set_details_stat_right_label("Topology".into());
    app.set_details_stat_right_value("Not physical".into());
    set_model(
        app,
        "detail_rows",
        vec![
            detail_section("Meaning"),
            detail_row(
                "Node",
                "A single logical Internet placeholder shown behind the observed default gateway when the traffic overlay is enabled. It is not a discovered device.",
            ),
            detail_row(
                "Limits",
                "SpaceNetMon cannot see upstream routers, switches, access-point topology, physical wiring, or other subnets. Only directly attached networks visible to this computer are represented.",
            ),
            detail_row(
                "Expansion",
                "Show applications adds bounded transient cards for live off-LAN remote connections. Cards are grouped deterministically, use existing Scorecard results only, never start a scoring run, and are never saved as node pins.",
            ),
        ],
        AppWindow::set_detail_rows,
    );
    app.set_details_icon(icons::internet_node_icon());
    app.set_details_visible(true);
}

fn detail_network_device(app: &AppWindow, state: &AppState) -> Option<network::NetworkDevice> {
    if app.get_details_context_kind().as_str() != "network-device" {
        return None;
    }
    let id = app.get_details_item_key().to_string();
    state
        .network_devices
        .iter()
        .find(|device| device.id == id)
        .cloned()
}

fn network_device_ip_strings(device: &network::NetworkDevice) -> Vec<String> {
    device
        .ipv4_addresses
        .iter()
        .chain(device.ipv6_addresses.iter())
        .filter_map(|address| {
            address
                .trim()
                .parse::<std::net::IpAddr>()
                .ok()
                .map(|parsed| parsed.to_string())
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn assistant_severity_text(severity: assistant::findings::Severity) -> &'static str {
    match severity {
        assistant::findings::Severity::Low => "Low",
        assistant::findings::Severity::Medium => "Medium",
        assistant::findings::Severity::High => "High",
    }
}

fn network_device_finding_input(
    state: &AppState,
    device_id: &str,
) -> (usize, String, Vec<DeviceFindingCase>) {
    if !state.assistant_review_enabled {
        return (0, String::new(), Vec::new());
    }
    let Some(result) = state.assistant_result.as_ref() else {
        return (0, String::new(), Vec::new());
    };
    let Some(summary) = result.device_findings.get(device_id) else {
        return (0, String::new(), Vec::new());
    };
    let severity = assistant_severity_text(summary.max_severity).to_string();
    let case_ids = if summary.case_ids.is_empty() {
        vec![summary.first_case_id.clone()]
    } else {
        summary.case_ids.clone()
    };
    let cases = case_ids
        .into_iter()
        .filter(|case_id| !case_id.is_empty())
        .map(|case_id| {
            if let Some(view) = result.findings.iter().find(|view| {
                view.stable_key == case_id
                    || view
                        .finding_keys
                        .iter()
                        .any(|finding_key| finding_key == &case_id)
            }) {
                DeviceFindingCase {
                    open_key: view.stable_key.clone(),
                    severity_label: view.severity_label.clone(),
                    title: view.title.clone(),
                    present_in_review_panel: true,
                }
            } else {
                DeviceFindingCase {
                    open_key: case_id,
                    severity_label: severity.clone(),
                    title: String::new(),
                    present_in_review_panel: false,
                }
            }
        })
        .collect();
    (summary.count, severity, cases)
}

fn network_device_sections_input(
    state: &AppState,
    device: &network::NetworkDevice,
) -> DeviceSectionsInput {
    let addresses = network_device_ip_strings(device);
    let activity_groups = state.db.connection_activity_groups_for_remote_ips_since(
        &addresses,
        now_unix().saturating_sub(24 * 60 * 60),
    );
    let (forwarded_talkers, forwarded_sample_pending, forwarded_idle_timeout_seconds): (
        Vec<snm_core::ForwardedDeviceTrafficCounter>,
        bool,
        u32,
    ) = firewall_ui::with_last_firewall_status(|status| {
        status
            .map(|status| {
                (
                    status.forwarding_traffic.top_talkers.clone(),
                    status.forwarding_traffic.sample_pending,
                    status.forwarding_traffic.top_talker_idle_timeout_seconds,
                )
            })
            .unwrap_or_default()
    });
    let port_names = device
        .open_ports
        .iter()
        .filter_map(|port| {
            assistant::evidence::port_service_name(*port, "tcp")
                .map(|name| (*port, name.to_string()))
        })
        .collect();
    let (findings_count, findings_max_severity, findings) =
        network_device_finding_input(state, &device.id);
    DeviceSectionsInput {
        activity_groups,
        forwarded_talkers,
        forwarded_sample_pending,
        forwarded_idle_timeout_seconds,
        port_names,
        findings_count,
        findings_max_severity,
        findings,
    }
}

fn network_device_detail_expansion_key(device_id: &str, section: &str) -> String {
    format!("{device_id}\u{1f}{section}")
}

fn append_network_device_section_entries(
    rows: &mut Vec<DetailRow>,
    state: &AppState,
    device_id: &str,
    section: &str,
    label: &str,
    entries: &[DeviceSectionEntry],
    empty_text: &str,
) {
    if entries.is_empty() {
        rows.push(detail_row(label, empty_text));
        return;
    }
    let key = network_device_detail_expansion_key(device_id, section);
    let expanded = state.network_device_detail_expanded.contains(&key);
    let (visible, hidden) = visible_entries(entries, expanded);
    for entry in visible {
        let mut row = detail_row(label, &entry.text);
        if let Some(case_key) = entry.assistant_case_key {
            row.action_url = format!("spacenetmon://assistant/case/{case_key}").into();
            row.action_label = scorecard::OPEN_IN_ASSISTANT_LABEL.into();
        }
        rows.push(row);
    }
    let toggle_url = format!("spacenetmon://network-device-section/{section}");
    if hidden > 0 {
        let value = if expanded {
            format!("{hidden} more outside the 50-entry detail cap")
        } else {
            format!("{hidden} more")
        };
        rows.push(detail_action_row(
            label,
            &value,
            &toggle_url,
            if expanded { "Show less" } else { "Show more" },
        ));
    } else if expanded && entries.len() > 5 {
        rows.push(detail_action_row(
            label,
            &format!("Showing all {} entries", entries.len()),
            &toggle_url,
            "Show less",
        ));
    }
}

fn show_network_device_details(
    app: &AppWindow,
    state: &mut AppState,
    device: &network::NetworkDevice,
) {
    let keep_edit_open = app.get_details_context_kind().as_str() == "network-device"
        && app.get_details_item_key().as_str() == device.id.as_str()
        && app.get_network_device_edit_open();
    clear_catalog_panel_state(app);
    app.set_details_context_kind("network-device".into());
    app.set_details_item_key(device.id.clone().into());
    let effective_kind = device.effective_kind();
    let automatic = format!(
        "{} · {}% confidence",
        network_graph_kind_label(device.kind),
        device.confidence
    );
    let user_kind = device
        .user_kind
        .map(network_graph_kind_label)
        .unwrap_or("automatic");
    let input = network_device_sections_input(state, device);
    let sections = build_device_sections(device, &input);
    let mut rows = vec![
        detail_section("Identity"),
        detail_row("Stable id", &device.id),
        detail_row("IPv4", &device.ipv4_addresses.join("\n")),
        detail_row("IPv6", &device.ipv6_addresses.join("\n")),
        detail_row("MAC", &device.mac),
        detail_row("Vendor", &device.vendor),
        detail_row("Hostname", &device.hostname),
        detail_row("mDNS name", &device.mdns_name),
        detail_row("mDNS model", &device.mdns_model),
        detail_row("Interface", &device.interface),
        detail_row("Cluster", &device.cluster),
        detail_row("Gateway", if device.gateway { "yes" } else { "no" }),
        detail_section("Type evidence"),
        detail_row("Automatic guess", &automatic),
        detail_row("Reason", &device.kind_reason),
        detail_row(
            "User label",
            if device.user_label.trim().is_empty() {
                "automatic"
            } else {
                device.user_label.trim()
            },
        ),
        detail_row("User type", user_kind),
    ];

    rows.push(detail_section("Traffic (24h)"));
    rows.push(detail_row("Scope", TRAFFIC_NOTE));
    rows.push(detail_row(
        "Count basis",
        "Counts group distinct stored local connection rows, not repeated connect attempts.",
    ));
    let history_retention = history_retention_secs_for_index(state.history_index);
    if history_retention < 24 * 60 * 60 {
        rows.push(detail_row(
            "History coverage",
            &format!(
                "Only {} hours of connection history are retained; older activity is unavailable.",
                history_retention / 3600
            ),
        ));
    }
    if let Some(summary) = &sections.forwarded_summary {
        rows.push(detail_row("Forwarded traffic", summary));
    }
    if let Some(limit) = &sections.forwarded_limit {
        rows.push(detail_row("Forwarded limits", limit));
    }
    if sections.applications.is_empty() && sections.destinations.is_empty() {
        rows.push(detail_row("Connections", TRAFFIC_EMPTY));
    } else {
        append_network_device_section_entries(
            &mut rows,
            state,
            &device.id,
            "traffic-applications",
            "Applications",
            &sections.applications,
            "none in local 24-hour connection history",
        );
        append_network_device_section_entries(
            &mut rows,
            state,
            &device.id,
            "traffic-destinations",
            "Destinations",
            &sections.destinations,
            "none in local 24-hour connection history",
        );
    }

    rows.push(detail_section("Services"));
    append_network_device_section_entries(
        &mut rows,
        state,
        &device.id,
        "service-open-ports",
        "Open ports",
        &sections.open_ports,
        "none observed by active discovery",
    );
    append_network_device_section_entries(
        &mut rows,
        state,
        &device.id,
        "service-mdns",
        "mDNS services",
        &sections.mdns_services,
        "none observed",
    );
    rows.push(detail_row("SSDP server", &sections.ssdp_server));
    rows.push(detail_row("SSDP type", &sections.ssdp_type));

    rows.push(detail_section("History"));
    rows.push(detail_row("First seen", &sections.first_seen));
    rows.push(detail_row("Last seen", &sections.last_seen));
    rows.push(detail_row(
        "Online/offline since",
        &sections.online_offline_since,
    ));
    rows.push(detail_row("Address history", &sections.address_history));

    rows.push(detail_section("Findings"));
    if let Some(summary) = &sections.findings_summary {
        rows.push(detail_row("Open findings", summary));
    }
    append_network_device_section_entries(
        &mut rows,
        state,
        &device.id,
        "findings",
        "Assistant cases",
        &sections.findings,
        "No open Assistant findings for this device.",
    );

    rows.push(detail_section("Presence and privacy"));
    rows.push(detail_row(
        "Online",
        if device.online { "yes" } else { "no" },
    ));
    rows.push(detail_row(
        "Limits",
        "Visibility is limited to directly attached networks this computer can observe. The graph cannot show physical wiring, switches, access points, or other subnets. Vendor/type evidence is a guess, not proof of identity; MACs can be randomized or spoofed. Device data remains local.",
    ));
    app.set_details_title(device.display_name().into());
    app.set_details_subtitle(
        format!(
            "{} · {}{}",
            network_graph_kind_label(effective_kind),
            if device.online { "online" } else { "offline" },
            if device.gateway { " · gateway" } else { "" }
        )
        .into(),
    );
    app.set_details_stat_left_label("Presence".into());
    app.set_details_stat_left_value(if device.online { "Online" } else { "Offline" }.into());
    app.set_details_stat_right_label("Type confidence".into());
    app.set_details_stat_right_value(if device.user_kind.is_some() {
        "user".into()
    } else {
        format!("{}%", device.confidence).into()
    });
    app.set_details_kind(network_graph_kind_label(effective_kind).into());
    app.set_details_platform(if device.online { "online" } else { "offline" }.into());
    if !keep_edit_open {
        app.set_network_device_edit_name(device.user_label.clone().into());
        app.set_network_device_edit_kind_index(network_graph_kind_index(device.user_kind));
    }
    app.set_network_device_edit_open(keep_edit_open);
    app.set_network_device_forwarding_available(app.get_firewall_forwarding_enabled());
    set_model(
        app,
        "network_device_rule_rows",
        firewall_ui::forwarded_device_rule_rows_for_device(&device.id),
        AppWindow::set_network_device_rule_rows,
    );
    set_model(app, "detail_rows", rows, AppWindow::set_detail_rows);
    app.set_details_icon(icons::network_device_icon(effective_kind));
    app.set_details_visible(true);
}

fn render_signature(state: &AppState) -> u64 {
    // Cheap structural hash of everything that can affect the rendered frame.
    // Rates are quantized so sub-pixel jitter does not force repaints.
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for conn in state.rows.values() {
        conn.key.hash(&mut hasher);
        conn.state.hash(&mut hasher);
        conn.remote_host.hash(&mut hasher);
    }
    state.filter.hash(&mut hasher);
    state.group_index.hash(&mut hasher);
    state.sort_index.hash(&mut hasher);
    state.interfaces.len().hash(&mut hasher);
    state.lan_devices.len().hash(&mut hasher);
    state.network_devices.len().hash(&mut hasher);
    state.network_inventory_signature.hash(&mut hasher);
    let discovery = state.lan_discovery.status();
    discovery.running.hash(&mut hasher);
    discovery.probes_done.hash(&mut hasher);
    discovery.probes_total.hash(&mut hasher);
    discovery.probes_in_flight.hash(&mut hasher);
    discovery.last_finished_at.hash(&mut hasher);
    discovery.text.hash(&mut hasher);
    state.geo.country_available().hash(&mut hasher);
    state.geo.asn_available().hash(&mut hasher);
    state.selected_conn_key.hash(&mut hasher);
    state.selected_app.hash(&mut hasher);
    state.selected_map_country.hash(&mut hasher);
    state.selected_overview.hash(&mut hasher);
    state.collapsed_apps.len().hash(&mut hasher);
    state.expanded_apps.len().hash(&mut hasher);
    state.zoom_range.is_some().hash(&mut hasher);
    hasher.finish()
}

fn connection_firewall_rule_matches(rule: &snm_core::FirewallRule, conn: &Connection) -> bool {
    if !rule.enabled
        || matches!(rule.direction, snm_core::RuleDirection::Inbound)
        || rule.remote_host.as_deref().is_some_and(|host| {
            let host = host.trim();
            if host.is_empty() || host.eq_ignore_ascii_case("any") || host == conn.remote_ip {
                false
            } else if let Ok(network) = host.parse::<ipnet::IpNet>() {
                conn.remote_ip
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| !network.contains(&ip))
            } else {
                true
            }
        })
    {
        return false;
    }
    if let Some(protocol) = rule.protocol.as_deref()
        && protocol != "any"
        && protocol != conn.proto
    {
        return false;
    }
    let mut ports = rule.remote_ports.clone();
    if let Some(port) = rule.remote_port {
        ports.push(snm_core::PortRange::single(port));
    }
    if !ports.is_empty()
        && !ports
            .iter()
            .any(|range| conn.remote_port >= range.start && conn.remote_port <= range.end)
    {
        return false;
    }
    rule.program.is_none() && rule.program_sha256.is_none() && rule.user.is_none()
}

fn selected_detail_connection(
    app: &AppWindow,
    state: &Rc<RefCell<AppState>>,
) -> Option<Connection> {
    if app.get_details_context_kind().as_str() != "connection" {
        return None;
    }
    let state = state.borrow();
    let key = state.selected_conn_key.as_ref()?;
    state.rows.get(key).cloned().or_else(|| {
        state
            .scorecard_items
            .iter()
            .map(|item| &item.conn)
            .find(|conn| &conn.key == key)
            .cloned()
    })
}

fn adblock_domain_for_connection(conn: &Connection) -> Option<String> {
    let host = conn.remote_host.trim().trim_end_matches('.');
    if host.is_empty() || host == "-" || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let domain = crate::identify::normalize_domain(&registrable_domain(host));
    if domain.is_empty() {
        None
    } else {
        Some(domain)
    }
}

fn add_connection_domain_to_adblock(
    conn: &Connection,
    tx: crossbeam_channel::Sender<AdblockUiMessage>,
) -> bool {
    let Some(domain) = adblock_domain_for_connection(conn) else {
        let _ = tx.send(AdblockUiMessage::Notice(
            "This connection does not have a DNS name suitable for domain blocking".into(),
        ));
        return false;
    };
    std::thread::spawn(move || {
        let outcome = (|| -> Result<String, String> {
            let status = adblock_client::status()?;
            let mut lines = status
                .personal_block_content
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>();
            let normalized_lines = lines
                .iter()
                .map(|line| crate::identify::normalize_domain(line))
                .collect::<Vec<_>>();
            if !normalized_lines.iter().any(|line| line == &domain) {
                lines.push(domain.clone());
            }
            adblock_client::set_personal_list(false, lines.join("\n"))?;
            Ok(format!(
                "Added {domain} and its subdomains to the personal adblock blocklist"
            ))
        })();
        let message = match outcome {
            Ok(message) => message,
            Err(e) => format!("Could not block domain: {e}"),
        };
        let _ = tx.send(AdblockUiMessage::Notice(message));
        let _ = tx.send(AdblockUiMessage::Status(
            adblock_client::status().map(Box::new),
        ));
    });
    true
}

fn prepare_firewall_rule_editor_for_connection(app: &AppWindow, conn: &Connection) {
    app.set_current_tab(7);
    app.set_firewall_section(1);
    app.set_firewall_rule_edit_id("".into());
    app.set_firewall_rule_action_index(1);
    app.set_firewall_rule_direction_index(0);
    app.set_firewall_rule_protocol_index(match conn.proto.as_str() {
        "tcp" => 1,
        "udp" => 2,
        _ => 0,
    });
    // Seed the numeric destination because it is the fact directly observed
    // for this connection. The user can deliberately broaden it to a hostname
    // or wildcard domain in the editor; those forms are correlated through
    // the local resolver rather than resolved independently by the firewall.
    app.set_firewall_rule_destination(conn.remote_ip.as_str().into());
    app.set_firewall_rule_ports(if conn.remote_port == 0 {
        "".into()
    } else {
        conn.remote_port.to_string().into()
    });
    app.set_firewall_rule_program(conn.exe.as_str().into());
    app.set_firewall_rule_program_pinned(!conn.exe.is_empty());
    app.set_firewall_rule_interface("".into());
    app.set_firewall_rule_interface_index(0);
    app.set_firewall_rule_group("User rules".into());
    app.set_firewall_rule_note(
        format!(
            "Created from {} connection to {}:{}",
            conn.app, conn.remote_ip, conn.remote_port
        )
        .into(),
    );
    app.set_firewall_rule_priority_high(false);
    app.set_firewall_rule_lifetime_index(0);
    app.set_details_visible(false);
    app.set_status_text(
        "Firewall rule editor prepared; review scope, action and lifetime, then save".into(),
    );
}

fn explain_connection_firewall_decision(
    conn: &Connection,
    tx: crossbeam_channel::Sender<FirewallUiMessage>,
) {
    let conn = conn.clone();
    std::thread::spawn(move || {
        let message = match firewall_client::status() {
            Ok(status) => {
                let threat_sources = firewall_ui::last_threat_indicator_sources();
                if !status.enabled {
                    format!(
                        "Firewall decision for {}:{}/{}: enforcement is off; no firewall decision was made",
                        conn.remote_ip, conn.remote_port, conn.proto
                    )
                } else if let Some(event) =
                    firewall_ui::exact_blocked_event_for_connection(&status, &conn)
                {
                    format!(
                        "Firewall decision for {}:{}/{}: {}. Evidence: {}",
                        conn.remote_ip,
                        conn.remote_port,
                        conn.proto,
                        firewall_ui::blocked_decision_explanation(&status, event, &threat_sources,),
                        event.decision_source
                    )
                } else if let Some(essential) =
                    firewall_ui::protected_essential_decision(&status, &conn)
                {
                    format!(
                        "Firewall decision for {}:{}/{}: allowed by {}",
                        conn.remote_ip, conn.remote_port, conn.proto, essential
                    )
                } else {
                    format!(
                        "Firewall decision for {}:{}/{}: unknown; no exact recorded enforcement evidence is available for this live socket. The current unmatched-outbound mode is {:?}, but configuration inspection alone cannot prove which rule, list, policy, fallback, or protected essential admitted this flow.",
                        conn.remote_ip, conn.remote_port, conn.proto, status.mode
                    )
                }
            }
            Err(e) => format!("Could not explain firewall decision: {e}"),
        };
        let _ = tx.send(FirewallUiMessage::Notice(message));
    });
}

#[cfg(target_os = "linux")]
fn interpreter_script_argument(args: &[String]) -> Option<String> {
    if args.len() < 2 {
        return None;
    }
    for arg in args.iter().skip(1) {
        if matches!(arg.as_str(), "-m" | "-c" | "-e" | "--eval") {
            return None;
        }
        if arg.starts_with('-') {
            continue;
        }
        return Some(arg.clone());
    }
    None
}

fn path_looks_interpreted_script(path: &str) -> bool {
    matches!(
        std::path::Path::new(path)
            .extension()
            .and_then(|ext| ext.to_str()),
        Some("py" | "pyw" | "js" | "mjs" | "cjs" | "rb" | "pl" | "php" | "lua" | "ps1")
    )
}

struct ObservedProgramIdentity {
    program: String,
    program_sha256: Option<String>,
    script: Option<String>,
    script_sha256: Option<String>,
}

#[cfg(target_os = "linux")]
fn observed_program_identity(pid: u32, fallback_exe: &str) -> Option<ObservedProgramIdentity> {
    if pid == 0 {
        return None;
    }
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| path.to_string_lossy().into_owned())
        .map(|path| path.strip_suffix(" (deleted)").unwrap_or(&path).to_string())?;
    let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let args = bytes
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect::<Vec<_>>();
    let runtime = std::path::Path::new(&exe)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or_default()
        .trim_end_matches(".exe")
        .to_ascii_lowercase();
    let script_candidate = (args.len() >= 2
        && matches!(
            runtime.as_str(),
            "python"
                | "python3"
                | "pypy"
                | "pypy3"
                | "node"
                | "nodejs"
                | "ruby"
                | "perl"
                | "php"
                | "lua"
                | "deno"
                | "bun"
                | "pwsh"
                | "powershell"
        ))
    .then(|| interpreter_script_argument(&args))
    .flatten();
    let script = script_candidate.map(|arg| {
        let path = std::path::PathBuf::from(arg);
        let absolute = if path.is_absolute() {
            path
        } else {
            std::fs::read_link(format!("/proc/{pid}/cwd"))
                .unwrap_or_else(|_| std::path::PathBuf::from("/"))
                .join(path)
        };
        std::fs::canonicalize(&absolute)
            .unwrap_or(absolute)
            .to_string_lossy()
            .into_owned()
    });
    use sha2::{Digest, Sha256};
    let program_sha256 = std::fs::read(format!("/proc/{pid}/exe"))
        .ok()
        .map(|bytes| snm_core::hex_lower(Sha256::digest(bytes)));
    let script_sha256 = script.as_deref().and_then(|path| {
        std::fs::read(path)
            .ok()
            .map(|bytes| snm_core::hex_lower(Sha256::digest(bytes)))
    });
    // If procfs is gone or does not match the row anymore, fall back to the
    // already normalized executable only when it does not look like a script.
    let looks_script = path_looks_interpreted_script(fallback_exe);
    if looks_script && script.is_none() {
        return None;
    }
    Some(ObservedProgramIdentity {
        program: exe,
        program_sha256,
        script,
        script_sha256,
    })
}

#[cfg(not(target_os = "linux"))]
fn observed_program_identity(_pid: u32, _fallback_exe: &str) -> Option<ObservedProgramIdentity> {
    None
}

struct FirewallRuleCreationSpec {
    allow: bool,
    destination: Option<String>,
    any_port: bool,
    lifetime: snm_core::RuleLifetime,
    origin: String,
}

fn firewall_rule_from_connection_creation(
    conn: &Connection,
    spec: FirewallRuleCreationSpec,
    existing_ids: &HashSet<String>,
    now: u64,
) -> Result<snm_core::FirewallRule, String> {
    let FirewallRuleCreationSpec {
        allow,
        destination,
        any_port,
        lifetime,
        origin,
    } = spec;
    if destination.is_none() && conn.remote_ip.is_empty() {
        return Err("the connection has no usable observed destination".into());
    }
    let mut id = format!("conn-{now:x}");
    while existing_ids.contains(&id) {
        id.push('x');
    }
    let action = if allow {
        snm_core::RuleAction::Allow
    } else {
        snm_core::RuleAction::Block
    };
    let observed_identity = observed_program_identity(conn.pid, &conn.exe);
    let program = observed_identity
        .as_ref()
        .map(|identity| identity.program.clone())
        .or_else(|| {
            (!conn.exe.is_empty() && !path_looks_interpreted_script(&conn.exe)).then(|| {
                std::fs::canonicalize(&conn.exe)
                    .ok()
                    .map(|path| path.to_string_lossy().into_owned())
                    .unwrap_or_else(|| conn.exe.clone())
            })
        });
    let program_sha256 = observed_identity
        .as_ref()
        .and_then(|identity| identity.program_sha256.clone())
        .or_else(|| {
            program.as_deref().and_then(|path| {
                use sha2::{Digest, Sha256};
                std::fs::read(path)
                    .ok()
                    .map(|bytes| snm_core::hex_lower(Sha256::digest(bytes)))
            })
        });
    let program_script = observed_identity
        .as_ref()
        .and_then(|identity| identity.script.clone());
    let program_script_sha256 = observed_identity
        .as_ref()
        .and_then(|identity| identity.script_sha256.clone());
    Ok(snm_core::FirewallRule {
        id,
        enabled: true,
        action,
        direction: snm_core::RuleDirection::Outbound,
        program: program.clone(),
        program_sha256,
        program_script,
        program_script_sha256,
        remote_host: destination,
        remote_port: None,
        remote_ports: (!any_port && conn.remote_port != 0)
            .then_some(snm_core::PortRange::single(conn.remote_port))
            .into_iter()
            .collect(),
        protocol: matches!(conn.proto.to_ascii_lowercase().as_str(), "tcp" | "udp")
            .then(|| conn.proto.to_ascii_lowercase()),
        user: None,
        interface: None,
        lifetime,
        priority: snm_core::RulePriority::Normal,
        group: "User rules".into(),
        note: format!(
            "Created from {origin} for {} to {}:{}{}",
            conn.app,
            conn.remote_ip,
            conn.remote_port,
            if program.is_some() {
                "; scoped to the observed executable"
            } else {
                "; application identity unavailable, so destination-scoped"
            }
        ),
        created_unix_ms: now,
        hit_count: 0,
        lifetime_hit_baseline: 0,
        last_hit_unix_ms: 0,
    })
}

fn spawn_firewall_rule_creation(
    conn: &Connection,
    allow: bool,
    destination: Option<String>,
    any_port: bool,
    lifetime: snm_core::RuleLifetime,
    origin: &str,
    tx: crossbeam_channel::Sender<FirewallUiMessage>,
) {
    let conn = conn.clone();
    let origin = origin.to_string();
    std::thread::spawn(move || {
        let outcome = (|| -> Result<String, String> {
            let mut status = firewall_client::status()?;
            let now = epoch_millis();
            let existing_ids = status
                .rules
                .iter()
                .map(|rule| rule.id.clone())
                .collect::<HashSet<_>>();
            let rule = firewall_rule_from_connection_creation(
                &conn,
                FirewallRuleCreationSpec {
                    allow,
                    destination: destination.clone(),
                    any_port,
                    lifetime,
                    origin: origin.clone(),
                },
                &existing_ids,
                now,
            )?;
            status.rules.push(rule);
            let status = firewall_client::replace_rules(status.rules)?;
            let _ = tx.send(FirewallUiMessage::Status(Ok(Box::new(status))));
            Ok(format!(
                "Firewall {} rule created for {}",
                if allow { "allow" } else { "block" },
                destination
                    .as_deref()
                    .map(str::to_string)
                    .unwrap_or_else(|| "any destination".to_string())
            ))
        })();
        let message = match outcome {
            Ok(message) => message,
            Err(e) => format!("Could not create firewall rule from connection: {e}"),
        };
        let _ = tx.send(FirewallUiMessage::Notice(message));
    });
}

fn create_firewall_rule_from_connection(
    conn: &Connection,
    allow: bool,
    tx: crossbeam_channel::Sender<FirewallUiMessage>,
) {
    spawn_firewall_rule_creation(
        conn,
        allow,
        Some(conn.remote_ip.clone()),
        false,
        snm_core::RuleLifetime::Permanent,
        "Connections",
        tx,
    );
}

fn truncate_user_text(text: &str, max_chars: usize) -> String {
    let flattened = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flattened.chars().count() <= max_chars {
        return flattened;
    }
    let mut output = flattened
        .chars()
        .take(max_chars.saturating_sub(1))
        .collect::<String>();
    output.push('…');
    output
}

fn firewall_rule_user_annotation(state: &AppState, rule: &snm_core::FirewallRule) -> String {
    let mut parts = Vec::new();
    if let Some(program) = rule
        .program
        .as_deref()
        .filter(|program| !program.is_empty())
    {
        let process_name = std::path::Path::new(program)
            .file_stem()
            .and_then(|name| name.to_str())
            .unwrap_or(program);
        if let Some(found) = lookup_process_catalog_match(state, 0, process_name, program) {
            parts.push(format!(
                "application {}",
                catalog_match_display_name(&found, process_name)
            ));
        }
        let identity = cached_catalog_identity(state, 0, process_name, program);
        let note = state.userdb.note(&identity.strongest_key());
        if !note.trim().is_empty() {
            parts.push(format!(
                "application note: {}",
                truncate_user_text(&note, 80)
            ));
        }
    }
    if let Some(host) = rule.remote_host.as_deref().map(str::trim)
        && !host.is_empty()
        && !host.eq_ignore_ascii_case("any")
        && host.parse::<std::net::IpAddr>().is_err()
        && !host.contains('/')
    {
        let domain = crate::identify::normalize_domain(host);
        let key = format!("domain:{domain}");
        let overrides = state.userdb.overrides(&key);
        let entry = state.userdb.lookup_identifier("domain", &domain);
        let label = overrides
            .get("display_name")
            .cloned()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| {
                entry.as_ref().and_then(|entry| {
                    let value = if entry.display_name.is_empty() {
                        entry.name.clone()
                    } else {
                        entry.display_name.clone()
                    };
                    (!value.trim().is_empty()).then_some(value)
                })
            });
        if let Some(label) = label {
            parts.push(format!("destination {label}"));
        }
        let description = overrides
            .get("description")
            .or_else(|| overrides.get("summary"))
            .cloned()
            .or_else(|| {
                entry.as_ref().map(|entry| {
                    if entry.description.is_empty() {
                        entry.summary.clone()
                    } else {
                        entry.description.clone()
                    }
                })
            })
            .filter(|value| !value.trim().is_empty());
        if let Some(description) = description {
            parts.push(format!(
                "destination note: {}",
                truncate_user_text(&description, 90)
            ));
        }
        let note = state.userdb.note(&key);
        if !note.trim().is_empty() {
            parts.push(format!("your note: {}", truncate_user_text(&note, 80)));
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("user catalog: {}", parts.join(" · "))
    }
}

fn catalog_match_display_name(found: &CatalogMatch, fallback: &str) -> String {
    let display = if found.display_name.is_empty() {
        found.name.as_str()
    } else {
        found.display_name.as_str()
    };
    if display.trim().is_empty() {
        fallback.to_string()
    } else {
        display.to_string()
    }
}

fn catalog_process_display_label(state: &AppState, pid: u32, app_name: &str, exe: &str) -> String {
    lookup_process_catalog_match(state, pid, app_name, exe)
        .as_ref()
        .map(|found| catalog_match_display_name(found, app_name))
        .unwrap_or_else(|| app_name.to_string())
}

/// Notification text shows the catalog display name with the technical
/// process name kept alongside for disambiguation (CAT-11).
fn catalog_process_notification_label(
    state: &AppState,
    pid: u32,
    app_name: &str,
    exe: &str,
) -> String {
    let display = catalog_process_display_label(state, pid, app_name, exe);
    if display == app_name {
        display
    } else {
        format!("{display} ({app_name})")
    }
}

/// CAT-10: the adblock query-log "Asked by" cell shows the catalog display
/// name and category for the asking application when a local catalog match
/// exists, keeping the technical process name for disambiguation. Name-only
/// matches are marked so a low-confidence label never reads as verified.
fn adblock_query_client_label(state: &AppState, query: &snm_core::AdblockQueryLogEntry) -> String {
    let Some(name) = query.client_process_name.as_deref() else {
        return "—".into();
    };
    let found = lookup_process_catalog_match(
        state,
        query.client_pid.unwrap_or_default(),
        name,
        query.client_exe.as_deref().unwrap_or_default(),
    );
    adblock_client_label_text(found.as_ref(), name)
}

/// Pure formatting for `adblock_query_client_label` so the label can be
/// tested without a catalog or user database.
fn adblock_client_label_text(found: Option<&CatalogMatch>, process_name: &str) -> String {
    let Some(found) = found else {
        return process_name.to_string();
    };
    let display = catalog_match_display_name(found, process_name);
    let mut label = if display == process_name {
        display
    } else {
        format!("{display} ({process_name})")
    };
    if !found.category.is_empty() {
        label.push_str(" · ");
        label.push_str(&found.category);
    }
    if found.confidence == "probable" {
        label.push_str(" · name only");
    }
    label
}

fn catalog_app_display_label(state: &AppState, app_name: &str) -> String {
    let Some(conn) = state.rows.values().find(|conn| conn.app == app_name) else {
        return app_name.to_string();
    };
    catalog_process_display_label(state, conn.pid, &conn.app, &conn.exe)
}

fn catalog_prompt_confidence(label: &str, found: &CatalogMatch) -> String {
    if label == "Application" {
        if found.confidence == "probable" {
            "confidence: name only; another program can imitate this name".into()
        } else if found.confidence == "protected_path" {
            "confidence: matches the protected system file path; no signature check".into()
        } else {
            "confidence: exact service or catalog identifier; no signature check".into()
        }
    } else if label == "Destination" {
        "confidence: offline domain match; not a safety verdict".into()
    } else {
        "confidence: port/protocol match".into()
    }
}

fn catalog_prompt_line(label: &str, found: Option<CatalogMatch>) -> String {
    let Some(found) = found else {
        return format!("{label}: no offline catalog match");
    };
    let summary = if found.summary.is_empty() {
        found.description.clone()
    } else {
        found.summary.clone()
    };
    let publisher = if found.publisher.is_empty() {
        "publisher unknown".to_string()
    } else {
        found.publisher.clone()
    };
    let recommendation = if found.recommendation.is_empty() {
        "no recommendation".to_string()
    } else {
        found.recommendation.clone()
    };
    let confidence = catalog_prompt_confidence(label, &found);
    let display = if found.display_name.is_empty() {
        found.name.clone()
    } else {
        found.display_name.clone()
    };
    let overridden = if found.user_overridden {
        " · name/details edited by you"
    } else {
        ""
    };
    if label == "Destination" {
        let shared_infrastructure = found.category.to_lowercase();
        let infrastructure =
            if shared_infrastructure.contains("cloud") || shared_infrastructure.contains("cdn") {
                " · shared cloud/CDN infrastructure can host unrelated content"
            } else {
                ""
            };
        format!(
            "{label}: associated with {} — {} · {} · {} · {}{}{}",
            display, summary, publisher, recommendation, confidence, infrastructure, overridden
        )
    } else {
        format!(
            "{label}: {} — {} · {} · {} · {}{}",
            display, summary, publisher, recommendation, confidence, overridden
        )
    }
}

fn append_catalog_prompt_note(base: String, note: &str) -> String {
    let note = note.split_whitespace().collect::<Vec<_>>().join(" ");
    if note.is_empty() {
        base
    } else {
        format!("{base} · your note: {note}")
    }
}

fn catalog_prompt_line_with_note(label: &str, found: Option<CatalogMatch>, note: &str) -> String {
    append_catalog_prompt_note(catalog_prompt_line(label, found), note)
}

fn epoch_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn start_tray_command_forwarder(
    receiver: crossbeam_channel::Receiver<tray::TrayCommand>,
    panel: slint::Weak<TrayPanel>,
    menu: slint::Weak<TrayMenu>,
    app: slint::Weak<AppWindow>,
    db: Arc<Db>,
) {
    std::thread::spawn(move || {
        while let Ok(command) = receiver.recv() {
            match command {
                tray::TrayCommand::TogglePanel {
                    activation_token,
                    position,
                } => {
                    let panel = panel.clone();
                    let menu = menu.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(menu) = menu.upgrade() {
                            hide_tray_menu(&menu);
                        }
                        if let Some(panel) = panel.upgrade() {
                            if panel.window().is_visible() {
                                hide_tray_panel(&panel);
                            } else if epoch_millis()
                                .saturating_sub(LAST_PANEL_FOCUS_CLOSE_MS.load(Ordering::Relaxed))
                                > 300
                            {
                                show_tray_panel(&panel, activation_token.as_deref(), position);
                            }
                        }
                    });
                }
                tray::TrayCommand::ShowMenu { position } => {
                    let menu = menu.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(menu) = menu.upgrade() {
                            show_tray_menu(&menu, position);
                        }
                    });
                }
                tray::TrayCommand::HidePanel => {
                    let panel = panel.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(panel) = panel.upgrade() {
                            hide_tray_panel(&panel);
                        }
                    });
                }
                tray::TrayCommand::HideMenu => {
                    let menu = menu.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(menu) = menu.upgrade() {
                            hide_tray_menu(&menu);
                        }
                    });
                }
                tray::TrayCommand::OpenMain
                | tray::TrayCommand::OpenAdblockTab
                | tray::TrayCommand::OpenFirewallTab
                | tray::TrayCommand::OpenScorecardTab
                | tray::TrayCommand::ToggleAdblock
                | tray::TrayCommand::PauseAdblock
                | tray::TrayCommand::UpdateLists
                | tray::TrayCommand::ToggleFirewall
                | tray::TrayCommand::CycleFirewallMode
                | tray::TrayCommand::CycleInputPolicy
                | tray::TrayCommand::ReviewPending
                | tray::TrayCommand::ToggleEncryptedDns
                | tray::TrayCommand::QuitStopProtection => {
                    let menu = menu.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(menu) = menu.upgrade() {
                            match command {
                                tray::TrayCommand::OpenMain => menu.invoke_open_main(),
                                tray::TrayCommand::OpenAdblockTab => menu.invoke_open_adblock_tab(),
                                tray::TrayCommand::OpenFirewallTab => {
                                    menu.invoke_open_firewall_tab()
                                }
                                tray::TrayCommand::OpenScorecardTab => {
                                    menu.invoke_open_scorecard_tab()
                                }
                                tray::TrayCommand::ToggleAdblock => menu.invoke_toggle_adblock(),
                                tray::TrayCommand::PauseAdblock => menu.invoke_pause_adblock(),
                                tray::TrayCommand::UpdateLists => menu.invoke_update_lists(),
                                tray::TrayCommand::ToggleFirewall => menu.invoke_toggle_firewall(),
                                tray::TrayCommand::CycleFirewallMode => {
                                    menu.invoke_cycle_firewall_mode()
                                }
                                tray::TrayCommand::CycleInputPolicy => {
                                    menu.invoke_cycle_input_policy()
                                }
                                tray::TrayCommand::ReviewPending => menu.invoke_review_pending(),
                                tray::TrayCommand::ToggleEncryptedDns => {
                                    menu.invoke_toggle_encrypted_dns()
                                }
                                tray::TrayCommand::QuitStopProtection => {
                                    menu.invoke_quit_stop_protection()
                                }
                                _ => {}
                            }
                        }
                    });
                }
                tray::TrayCommand::Quit => {
                    let app = app.clone();
                    let db = Arc::clone(&db);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = app.upgrade() {
                            persist_window_geometry(&app, &db);
                        }
                        let _ = slint::quit_event_loop();
                    });
                }
            }
        }
    });
}

#[cfg(target_os = "linux")]
fn configure_x11_popup(window: &slint::Window, window_type: &str) -> Option<u32> {
    use slint::winit_030::WinitWindowAccessor;
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use x11rb::connection::Connection;
    use x11rb::protocol::xproto::{
        AtomEnum, ChangeWindowAttributesAux, ConnectionExt, InputFocus, PropMode,
    };
    use x11rb::wrapper::ConnectionExt as _;

    let configured = window.with_winit_window(|winit_window| {
        let Ok(handle) = winit_window.window_handle() else {
            return None;
        };
        let RawWindowHandle::Xlib(xlib) = handle.as_raw() else {
            return None;
        };
        let Ok((conn, _)) = x11rb::connect(None) else {
            return None;
        };
        let window = xlib.window as u32;
        let values = ChangeWindowAttributesAux::new().override_redirect(1);
        if conn.change_window_attributes(window, &values).is_err() {
            return None;
        }
        let _ = conn.set_input_focus(InputFocus::POINTER_ROOT, window, x11rb::CURRENT_TIME);
        let intern = |name: &str| {
            conn.intern_atom(false, name.as_bytes())
                .ok()?
                .reply()
                .ok()
                .map(|reply| reply.atom)
        };
        if let (Some(type_atom), Some(value_atom)) =
            (intern("_NET_WM_WINDOW_TYPE"), intern(window_type))
        {
            let _ = conn.change_property32(
                PropMode::REPLACE,
                window,
                type_atom,
                AtomEnum::ATOM,
                &[value_atom],
            );
        }
        conn.flush().ok().map(|_| window)
    });
    match configured {
        Some(Some(window)) => Some(window),
        _ => {
            eprintln!("warning: could not configure X11 popup window behavior before first show");
            None
        }
    }
}

fn tray_menu_position(
    anchor: tray::TrayAnchor,
    scale_factor: f32,
    scorecard_review_visible: bool,
) -> (i32, i32) {
    let scale = if scale_factor.is_finite() && scale_factor > 0.0 {
        scale_factor
    } else {
        1.0
    };
    let width = 292.0 * scale;
    let height = tray::tray_menu_height(scorecard_review_visible) * scale;
    let margin = 4.0 * scale;
    let icon_half = 8.0 * scale;
    let mut x = anchor.x - width / 2.0;
    let lower_half = if let Some((_, screen_y, _, screen_height)) = anchor.screen {
        anchor.y >= screen_y + screen_height / 2.0
    } else {
        anchor.y >= height + margin * 2.0
    };
    let mut y = if lower_half {
        anchor.y - icon_half - height - margin
    } else {
        anchor.y + icon_half + margin
    };
    if let Some((screen_x, screen_y, screen_width, screen_height)) = anchor.screen {
        x = x.clamp(
            screen_x + margin,
            (screen_x + screen_width - width - margin).max(screen_x + margin),
        );
        y = y.clamp(
            screen_y + margin,
            (screen_y + screen_height - height - margin).max(screen_y + margin),
        );
    }
    (x.round() as i32, y.round() as i32)
}

fn show_tray_menu(menu: &TrayMenu, anchor: tray::TrayAnchor) {
    tray::TRAY_MENU_OPEN.store(true, Ordering::Relaxed);
    sync_tray_menu_state(menu);
    let (x, y) = tray_menu_position(
        anchor,
        menu.window().scale_factor(),
        menu.get_scorecard_review_visible(),
    );
    menu.window()
        .set_position(slint::PhysicalPosition::new(x, y));
    let _ = menu.show();
    #[cfg(target_os = "linux")]
    if let Some(window) = configure_x11_popup(menu.window(), "_NET_WM_WINDOW_TYPE_POPUP_MENU") {
        tray_x11::register_menu_window(window);
    }
    menu.window()
        .set_position(slint::PhysicalPosition::new(x, y));
    menu.invoke_grab_focus();
}

fn hide_tray_menu(menu: &TrayMenu) {
    tray::TRAY_MENU_OPEN.store(false, Ordering::Relaxed);
    #[cfg(target_os = "linux")]
    {
        use slint::winit_030::WinitWindowAccessor;
        use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
        if let Some(Some(xid)) = menu.window().with_winit_window(|window| {
            window
                .window_handle()
                .ok()
                .and_then(|handle| match handle.as_raw() {
                    RawWindowHandle::Xlib(xlib) => Some(xlib.window as u32),
                    _ => None,
                })
        }) {
            tray_x11::clear_menu_window(xid);
        }
    }
    let _ = menu.hide();
}

fn tray_popover_position(anchor: tray::TrayAnchor, scale_factor: f32) -> (i32, i32) {
    let scale = if scale_factor.is_finite() && scale_factor > 0.0 {
        scale_factor
    } else {
        1.0
    };
    let panel_width = 430.0 * scale;
    let panel_height = 640.0 * scale;
    let margin = 6.0 * scale;
    let icon_half = 8.0 * scale;

    let mut x = anchor.x - panel_width / 2.0;
    let lower_half = if let Some((_, screen_y, _, screen_height)) = anchor.screen {
        anchor.y >= screen_y + screen_height / 2.0
    } else {
        anchor.y >= panel_height + margin * 2.0
    };
    let mut y = if lower_half {
        anchor.y - icon_half - panel_height - margin
    } else {
        anchor.y + icon_half + margin
    };

    if let Some((screen_x, screen_y, screen_width, screen_height)) = anchor.screen {
        let min_x = screen_x + margin;
        let max_x = screen_x + screen_width - panel_width - margin;
        if min_x <= max_x {
            x = x.clamp(min_x, max_x);
        } else {
            x = screen_x + (screen_width - panel_width).max(0.0) / 2.0;
        }
        let min_y = screen_y + margin;
        let max_y = screen_y + screen_height - panel_height - margin;
        if min_y <= max_y {
            y = y.clamp(min_y, max_y);
        }
    } else {
        x = x.max(margin);
    }
    (x.round() as i32, y.round() as i32)
}

fn show_tray_panel(
    panel: &TrayPanel,
    activation_token: Option<&str>,
    position: Option<tray::TrayAnchor>,
) {
    tray::TRAY_PANEL_OPEN.store(true, Ordering::Relaxed);
    // Slint/winit consumes Linux startup activation environment variables while
    // creating the native window.
    if let Some(token) = activation_token {
        unsafe {
            std::env::set_var("XDG_ACTIVATION_TOKEN", token);
            std::env::set_var("DESKTOP_STARTUP_ID", token);
        }
    }
    if let Some(anchor) = position {
        let (x, y) = tray_popover_position(anchor, panel.window().scale_factor());
        panel
            .window()
            .set_position(slint::PhysicalPosition::new(x, y));
    }
    // The progress is reset to 0 whenever the panel closes, so setting it to 1
    // here plays the popover opening animation from a hidden state each time.
    let _ = panel.show();
    #[cfg(target_os = "linux")]
    if let Some(window) = configure_x11_popup(panel.window(), "_NET_WM_WINDOW_TYPE_MENU") {
        tray_x11::register_panel_window(window);
    }
    if let Some(anchor) = position {
        let (x, y) = tray_popover_position(anchor, panel.window().scale_factor());
        panel
            .window()
            .set_position(slint::PhysicalPosition::new(x, y));
    }
    if activation_token.is_some() {
        // On Wayland the hidden window is recreated asynchronously when the
        // event loop reaches about_to_wait. Keep the token until that creation
        // had a chance to consume it; Slint also clears both variables there.
        slint::Timer::single_shot(Duration::from_millis(250), || unsafe {
            std::env::remove_var("XDG_ACTIVATION_TOKEN");
            std::env::remove_var("DESKTOP_STARTUP_ID");
        });
    }
    panel.invoke_grab_focus();
    panel.set_open_progress(1.0);
}

fn hide_tray_panel(panel: &TrayPanel) {
    tray::TRAY_PANEL_OPEN.store(false, Ordering::Relaxed);
    #[cfg(target_os = "linux")]
    {
        use slint::winit_030::WinitWindowAccessor;
        use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
        if let Some(Some(xid)) = panel.window().with_winit_window(|window| {
            window
                .window_handle()
                .ok()
                .and_then(|handle| match handle.as_raw() {
                    RawWindowHandle::Xlib(xlib) => Some(xlib.window as u32),
                    _ => None,
                })
        }) {
            tray_x11::clear_panel_window(xid);
        }
    }
    let _ = panel.hide();
    // Reset while invisible so the next opening animates from 0 to 1.
    panel.set_open_progress(0.0);
}

fn cap_connection_model_rows(conn_rows: &mut Vec<ConnRow>, visible: &mut Vec<VisibleConn>) {
    if conn_rows.len() <= CONNECTION_MODEL_ROWS {
        return;
    }
    let hidden = conn_rows.len() - (CONNECTION_MODEL_ROWS - 1);
    conn_rows.truncate(CONNECTION_MODEL_ROWS - 1);
    visible.truncate(CONNECTION_MODEL_ROWS - 1);
    conn_rows.push(ConnRow {
        key: "__spacenetmon_connection_model_overflow__".into(),
        label: format!("+{hidden} row(s) hidden by the bounded connection model").into(),
        proto: "".into(),
        local: "".into(),
        ip: "".into(),
        port: "".into(),
        service: "memory cap".into(),
        country: "".into(),
        asn: "".into(),
        state: format!("first {} rows retained", CONNECTION_MODEL_ROWS - 1).into(),
        depth: 0,
        is_group: false,
        group_kind: -1,
        expanded: false,
        count: 0,
        tone: 2,
        selected: false,
        icon: icons::letter_tile_icon("more connections"),
        category_icon: icons::category_icon("other"),
    });
    visible.push(VisibleConn {
        is_group: false,
        key: "__spacenetmon_connection_model_overflow__".into(),
        app: String::new(),
        group_kind: -1,
        conn: None,
    });
}

fn cap_app_model_rows(app_rows: &mut Vec<AppRow>, visible_entries: &mut Vec<String>) {
    if app_rows.len() <= APP_MODEL_ROWS {
        return;
    }
    let hidden = app_rows.len() - (APP_MODEL_ROWS - 1);
    app_rows.truncate(APP_MODEL_ROWS - 1);
    visible_entries.truncate(APP_MODEL_ROWS - 1);
    app_rows.push(AppRow {
        app: format!("+{hidden} row(s) hidden by the bounded application model").into(),
        conns: "".into(),
        dests: "".into(),
        ports: "memory cap".into(),
        volume: format!("first {} rows retained", APP_MODEL_ROWS - 1).into(),
        selected: false,
        icon: icons::letter_tile_icon("more applications"),
        is_child: false,
        expandable: false,
        expanded: false,
    });
    visible_entries.push(APP_MODEL_OVERFLOW_ENTRY.into());
}

fn invalidate_catalog_coverage(shared_state: &Arc<Mutex<CatalogCoverageUiState>>) {
    shared_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .finished_at = None;
}

fn refresh_catalog_coverage(
    shared_state: &Arc<Mutex<CatalogCoverageUiState>>,
    app: slint::Weak<AppWindow>,
) {
    let should_start = {
        let mut coverage = shared_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let due = coverage
            .finished_at
            .is_none_or(|finished| finished.elapsed() >= Duration::from_secs(30));
        if due && !coverage.running {
            coverage.running = true;
            true
        } else {
            false
        }
    };
    if !should_start {
        return;
    }
    let worker_state = Arc::clone(shared_state);
    std::thread::spawn(move || {
        let summary = Db::open().ok().and_then(|report_db| {
            userdb::UserDb::open().ok().map(|report_userdb| {
                let report_catalog = catalog::Catalog::load();
                let groups = report_db.connection_activity_app_groups();
                let report = catalog_report::build_catalog_report(
                    groups,
                    catalog_report::current_platform(),
                    |app_name, exe, _bundle_id| {
                        catalog_report::process_has_catalog_information(
                            &report_catalog,
                            &report_userdb,
                            app_name,
                            exe,
                        )
                    },
                );
                (report.rows.len(), report.total_apps)
            })
        });
        let mut coverage = worker_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(summary) = summary {
            coverage.summary = Some(summary);
        }
        coverage.finished_at = Some(std::time::Instant::now());
        coverage.running = false;
        drop(coverage);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = app.upgrade() {
                app.invoke_refresh_ui();
            }
        });
    });
}

fn catalog_coverage_summary(
    shared_state: &Arc<Mutex<CatalogCoverageUiState>>,
) -> Option<(usize, usize)> {
    shared_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .summary
}

fn render(app: &AppWindow, state: &mut AppState, db: &Db, tray: &tray::AppTray, panel: &TrayPanel) {
    let profiling = snm_app::profile::phase_enabled();
    if profiling {
        state.profile_geo_lookup_us.set(0);
        state.profile_catalog_lookup_us.set(0);
        state.profile_icon_lookup_us.set(0);
    }
    let started = snm_app::profile::start(profiling);
    render_inner(app, state, db, tray, panel);
    if profiling {
        eprintln!(
            "profile ts_unix_ms={} subject=ui-model total_us={} geo_lookup_us={} catalog_lookup_us={} icon_lookup_us={} visible_connections={}",
            snm_app::profile::unix_millis(),
            snm_app::profile::micros_since(started),
            state.profile_geo_lookup_us.get(),
            state.profile_catalog_lookup_us.get(),
            state.profile_icon_lookup_us.get(),
            state.visible_conns.len(),
        );
    }
}

fn render_inner(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    tray: &tray::AppTray,
    panel: &TrayPanel,
) {
    apply_pending_selection(state);
    state.last_render_signature = render_signature(state);
    let favorites = db.favorites();
    let (blacklists, blacklist_matcher, blacklist_feed_stats, ..) = state.blacklist_data(db);
    let query = state.filter.trim().to_lowercase();
    let source_conns =
        filter_connections_by_interface(visible_source_connections(state), state, db);
    let mut groups: BTreeMap<String, Vec<Connection>> = BTreeMap::new();
    for conn in &source_conns {
        if !query.is_empty() && !matches_filter(conn, &query) {
            continue;
        }
        let (key, _, _) = connection_group(state, conn);
        groups.entry(key).or_default().push(conn.clone());
    }

    let mut conn_rows = Vec::new();
    let mut visible = Vec::new();
    let mut total_connections = 0usize;
    let mut destinations = HashSet::new();
    let ordering_signature = format!("{}:{}", state.group_index, state.sort_index);
    if state.ordering_signature != ordering_signature {
        state.ordering_signature = ordering_signature;
        state.group_order.clear();
        state.child_order.clear();
        state.app_order.clear();
    }

    let mut grouped_entries = groups.into_iter().collect::<Vec<_>>();
    grouped_entries.sort_by(
        |(key_a, conns_a), (key_b, conns_b)| match state.sort_index {
            1 => group_label(state, key_a, conns_a).cmp(&group_label(state, key_b, conns_b)),
            2 => conns_b.len().cmp(&conns_a.len()).then_with(|| {
                group_label(state, key_a, conns_a).cmp(&group_label(state, key_b, conns_b))
            }),
            _ => group_last_seen(state, conns_b)
                .cmp(&group_last_seen(state, conns_a))
                .then_with(|| {
                    group_label(state, key_a, conns_a).cmp(&group_label(state, key_b, conns_b))
                }),
        },
    );
    let current_group_keys = grouped_entries
        .iter()
        .map(|(key, _)| key.clone())
        .collect::<HashSet<_>>();
    state
        .group_order
        .retain(|key| current_group_keys.contains(key));
    for (key, _) in &grouped_entries {
        if !state.group_order.contains(key) {
            state.group_order.push(key.clone());
        }
    }
    state
        .child_order
        .retain(|key, _| current_group_keys.contains(key));
    // Expansion state is useful only while its group still exists. Retiring
    // stale keys here keeps these UI indexes proportional to the visible
    // model instead of accumulating ephemeral destinations indefinitely.
    state
        .collapsed_apps
        .retain(|key| current_group_keys.contains(key));
    let group_positions = state
        .group_order
        .iter()
        .enumerate()
        .map(|(index, key)| (key.clone(), index))
        .collect::<HashMap<_, _>>();
    grouped_entries.sort_by_key(|(key, _)| group_positions.get(key).copied().unwrap_or(usize::MAX));

    for (group_key, mut conns) in grouped_entries {
        conns.sort_by(|a, b| {
            if state.sort_index == 1 {
                a.endpoint_label()
                    .cmp(&b.endpoint_label())
                    .then(a.local_port.cmp(&b.local_port))
            } else {
                connection_last_seen(state, b)
                    .cmp(&connection_last_seen(state, a))
                    .then_with(|| a.endpoint_label().cmp(&b.endpoint_label()))
            }
        });
        let current_child_keys = conns
            .iter()
            .map(|conn| conn.key.clone())
            .collect::<HashSet<_>>();
        let child_order = state.child_order.entry(group_key.clone()).or_default();
        child_order.retain(|key| current_child_keys.contains(key));
        for conn in &conns {
            if !child_order.contains(&conn.key) {
                child_order.push(conn.key.clone());
            }
        }
        let child_positions = child_order
            .iter()
            .enumerate()
            .map(|(index, key)| (key.clone(), index))
            .collect::<HashMap<_, _>>();
        conns.sort_by_key(|conn| {
            child_positions
                .get(&conn.key)
                .copied()
                .unwrap_or(usize::MAX)
        });
        total_connections += conns.len();
        for conn in &conns {
            if !conn.remote_ip.is_empty() {
                destinations.insert(conn.remote_ip.clone());
            }
        }
        let (canonical_key, group_label, group_kind) = connection_group(state, &conns[0]);
        debug_assert_eq!(canonical_key, group_key);
        let group_tone = conns
            .iter()
            .map(|conn| conn_tone(conn, &favorites, &blacklist_matcher))
            .max()
            .unwrap_or(0);
        let expanded = !state.collapsed_apps.contains(&group_key);
        let icon_source = conns
            .iter()
            .find(|conn| !conn.exe.is_empty())
            .or_else(|| conns.first());
        let exe = icon_source.map(|conn| conn.exe.clone()).unwrap_or_default();
        let icon_pid = icon_source.map(|conn| conn.pid).unwrap_or(0);
        let icon = if group_kind == 0 {
            icon_for_process_cataloged(state, &group_label, &exe, icon_pid)
        } else {
            // Domain/country groups have no desktop identity of their own; use
            // the dominant application's icon so rows are visually identifiable.
            let mut app_freq: HashMap<&str, usize> = HashMap::new();
            for conn in &conns {
                *app_freq.entry(conn.app.as_str()).or_default() += 1;
            }
            let dominant = app_freq
                .into_iter()
                .max_by_key(|(_, count)| *count)
                .map(|(name, _)| name)
                .unwrap_or(group_label.as_str());
            let dominant_conn = conns
                .iter()
                .find(|conn| conn.app == dominant && !conn.exe.is_empty())
                .or_else(|| conns.iter().find(|conn| conn.app == dominant));
            let dominant_exe = dominant_conn.map(|conn| conn.exe.as_str()).unwrap_or("");
            let dominant_pid = dominant_conn.map(|conn| conn.pid).unwrap_or(0);
            icon_for_process_cataloged(state, dominant, dominant_exe, dominant_pid)
        };
        let group_category_icon = connection_category_icon(state, &conns[0]);
        let group_selected = state.selected_app.as_deref() == Some(group_label.as_str())
            && state.selected_conn_key.is_none();
        conn_rows.push(ConnRow {
            key: group_key.clone().into(),
            label: group_label.clone().into(),
            proto: "".into(),
            local: "".into(),
            ip: "".into(),
            port: "".into(),
            service: "".into(),
            country: "".into(),
            asn: "".into(),
            state: "".into(),
            depth: 0,
            is_group: true,
            group_kind,
            expanded,
            count: conns.len() as i32,
            tone: group_tone,
            selected: group_selected,
            icon: icon.clone(),
            category_icon: group_category_icon,
        });
        visible.push(VisibleConn {
            is_group: true,
            key: group_key.clone(),
            app: group_label.clone(),
            group_kind,
            conn: None,
        });
        if expanded {
            for conn in conns {
                let key = conn.key.clone();
                let geo = state.geo_lookup_profiled(&conn.remote_ip);
                let country = if conn.is_local {
                    "LAN".to_string()
                } else if geo.country_code.is_empty() {
                    "—".to_string()
                } else {
                    geo.country_code.clone()
                };
                let asn = if conn.is_local || geo.asn_org.is_empty() {
                    "—".to_string()
                } else {
                    geo.asn_org.clone()
                };
                let row_category_icon = connection_category_icon(state, &conn);
                let row_icon = icon_for_process_cataloged(state, &conn.app, &conn.exe, conn.pid);
                let row = ConnRow {
                    key: key.clone().into(),
                    label: conn.endpoint_label().into(),
                    proto: conn.proto.clone().into(),
                    local: conn.local_port.to_string().into(),
                    ip: conn.remote_ip.clone().into(),
                    port: if conn.remote_port == 0 {
                        SharedString::from("")
                    } else {
                        conn.remote_port.to_string().into()
                    },
                    service: conn.service.clone().into(),
                    country: country.into(),
                    asn: asn.into(),
                    state: conn.state.clone().into(),
                    depth: 1,
                    is_group: false,
                    group_kind: -1,
                    expanded: false,
                    count: 0,
                    tone: conn_tone(&conn, &favorites, &blacklist_matcher),
                    selected: state.selected_conn_key.as_deref() == Some(key.as_str()),
                    icon: row_icon,
                    category_icon: row_category_icon,
                };
                conn_rows.push(row);
                visible.push(VisibleConn {
                    is_group: false,
                    key,
                    app: conn.app.clone(),
                    group_kind: -1,
                    conn: Some(conn),
                });
            }
        }
    }
    cap_connection_model_rows(&mut conn_rows, &mut visible);
    state.visible_conns = visible;
    set_model(app, "conn_rows", conn_rows, AppWindow::set_conn_rows);

    let mut grouped_for_apps: BTreeMap<String, Vec<Connection>> = BTreeMap::new();
    for conn in &source_conns {
        if !query.is_empty() && !matches_filter(conn, &query) {
            continue;
        }
        grouped_for_apps
            .entry(conn.app.clone())
            .or_default()
            .push(conn.clone());
    }

    let mut summaries = Vec::new();
    let mut top_apps = Vec::new();
    let mut host_counts: HashMap<String, usize> = HashMap::new();
    let mut host_ips: HashMap<String, String> = HashMap::new();
    let mut service_counts: HashMap<(String, String), usize> = HashMap::new();
    for (app_name, conns) in grouped_for_apps {
        let dests: HashSet<String> = conns
            .iter()
            .filter(|&c| !c.remote_ip.is_empty())
            .map(|c| c.remote_ip.clone())
            .collect();
        let ports: Vec<String> = conns
            .iter()
            .filter(|c| c.remote_port != 0)
            .map(|c| c.remote_port.to_string())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        for conn in &conns {
            if !conn.remote_host.is_empty() && conn.remote_host != "-" {
                *host_counts.entry(conn.remote_host.clone()).or_default() += 1;
                host_ips
                    .entry(conn.remote_host.clone())
                    .or_insert_with(|| conn.remote_ip.clone());
            }
            let port_key = if conn.remote_port == 0 {
                String::new()
            } else {
                conn.remote_port.to_string()
            };
            let service = if conn.service.is_empty() {
                if conn.remote_port == 0 {
                    "unidentified".into()
                } else {
                    format!("unidentified ({})", conn.remote_port)
                }
            } else {
                format!("{} ({})", conn.service, conn.remote_port)
            };
            *service_counts.entry((service, port_key)).or_default() += 1;
        }
        top_apps.push((app_name.clone(), conns.len()));
        let mut ports = ports;
        ports.sort_by_key(|p| p.parse::<u16>().unwrap_or(0));
        let exe = conns
            .iter()
            .find_map(|conn| (!conn.exe.is_empty()).then(|| conn.exe.clone()))
            .unwrap_or_default();
        summaries.push((
            app_name,
            conns.len(),
            dests.len(),
            ports.join(", "),
            exe,
            conns,
        ));
    }
    state.cloud_apps.clear();
    let mut cloud_groups: BTreeMap<String, Vec<Connection>> = BTreeMap::new();
    for conn in &source_conns {
        if !query.is_empty() && !matches_filter(conn, &query) {
            continue;
        }
        if conn.remote_host.is_empty() || conn.remote_host == "-" {
            continue;
        }
        if let Some(found) = cached_domain_lookup(state, &conn.remote_host)
            && found.kind == "cloud_app"
            && !found.name.starts_with("category-")
        {
            let name = if found.display_name.is_empty() {
                found.name.clone()
            } else {
                found.display_name.clone()
            };
            cloud_groups.entry(name).or_default().push(conn.clone());
        }
    }
    for (cloud_name, conns) in cloud_groups {
        let keys = conns
            .iter()
            .map(|conn| conn.key.clone())
            .collect::<Vec<_>>();
        state.cloud_apps.insert(cloud_name.clone(), keys);
        let dests: HashSet<String> = conns
            .iter()
            .filter(|conn| !conn.remote_ip.is_empty())
            .map(|conn| conn.remote_ip.clone())
            .collect();
        let mut ports = conns
            .iter()
            .filter(|conn| conn.remote_port != 0)
            .map(|conn| conn.remote_port)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        ports.sort_unstable();
        let ports = ports
            .into_iter()
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        summaries.push((
            cloud_name,
            conns.len(),
            dests.len(),
            ports,
            String::new(),
            conns,
        ));
    }
    summaries.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
    });
    let current_app_names = summaries
        .iter()
        .map(|item| item.0.clone())
        .collect::<HashSet<_>>();
    state
        .app_order
        .retain(|name| current_app_names.contains(name));
    state
        .expanded_apps
        .retain(|name| current_app_names.contains(name));
    for item in &summaries {
        if !state.app_order.contains(&item.0) {
            state.app_order.push(item.0.clone());
        }
    }
    let app_positions = state
        .app_order
        .iter()
        .enumerate()
        .map(|(index, name)| (name.clone(), index))
        .collect::<HashMap<_, _>>();
    summaries.sort_by_key(|item| app_positions.get(&item.0).copied().unwrap_or(usize::MAX));
    let mut app_rows: Vec<AppRow> = Vec::new();
    let mut visible_app_entries: Vec<String> = Vec::new();
    for (app_name, conn_count, dests, ports, exe, conns) in summaries {
        let icon_pid = conns
            .iter()
            .find(|conn| !conn.exe.is_empty())
            .or_else(|| conns.first())
            .map(|conn| conn.pid)
            .unwrap_or(0);
        let icon = icon_for_process_cataloged(state, &app_name, &exe, icon_pid);
        let capture_bytes = lookup_app_capture_bytes(state, &app_name);
        let expandable = conn_count > 1;
        let expanded = expandable && state.expanded_apps.contains(&app_name);
        app_rows.push(AppRow {
            app: app_name.clone().into(),
            conns: conn_count.to_string().into(),
            dests: dests.to_string().into(),
            ports: ports.clone().into(),
            volume: if capture_bytes.rx == 0 && capture_bytes.tx == 0 {
                "—".into()
            } else {
                format!(
                    "↓{} ↑{}",
                    fmt_volume(capture_bytes.rx as f64),
                    fmt_volume(capture_bytes.tx as f64)
                )
                .into()
            },
            selected: state.selected_app.as_deref() == Some(app_name.as_str()),
            icon,
            is_child: false,
            expandable,
            expanded,
        });
        visible_app_entries.push(app_name.clone());
        if expanded {
            for conn in &conns {
                app_rows.push(AppRow {
                    app: conn.endpoint_label().into(),
                    conns: conn.proto.clone().into(),
                    dests: conn.remote_ip.clone().into(),
                    ports: format!("{} {}", conn.service, conn.state).into(),
                    volume: "".into(),
                    selected: state.selected_conn_key.as_deref() == Some(conn.key.as_str()),
                    icon: icon_for_process_cataloged(state, &conn.app, &conn.exe, conn.pid),
                    is_child: true,
                    expandable: false,
                    expanded: false,
                });
                visible_app_entries.push(format!("child::{}", conn.key));
            }
        }
    }
    cap_app_model_rows(&mut app_rows, &mut visible_app_entries);
    state.visible_apps = visible_app_entries;
    set_model(app, "app_rows", app_rows, AppWindow::set_app_rows);

    state.overview_keys.clear();
    top_apps.sort_by_key(|item| std::cmp::Reverse(item.1));
    let top_app_values = top_apps.into_iter().take(8).collect::<Vec<_>>();
    state.overview_keys.insert(
        "app".into(),
        top_app_values
            .iter()
            .map(|(name, _)| name.clone())
            .collect(),
    );
    let mut top_app_rows = Vec::new();
    for (name, count) in &top_app_values {
        let mut row = simple_row(state, "app", name, name, *count);
        let icon_conn = source_conns
            .iter()
            .find(|conn| conn.app == *name && !conn.exe.is_empty())
            .or_else(|| source_conns.iter().find(|conn| conn.app == *name));
        let exe = icon_conn.map(|conn| conn.exe.clone()).unwrap_or_default();
        row.icon = icon_for_process_cataloged(
            state,
            name,
            &exe,
            icon_conn.map(|conn| conn.pid).unwrap_or(0),
        );
        top_app_rows.push(row);
    }

    let mut top_hosts = host_counts.into_iter().collect::<Vec<_>>();
    top_hosts.sort_by_key(|item| std::cmp::Reverse(item.1));
    let top_host_values = top_hosts.into_iter().take(8).collect::<Vec<_>>();
    state.overview_keys.insert(
        "host".into(),
        top_host_values
            .iter()
            .map(|(name, _)| name.clone())
            .collect(),
    );
    let mut top_host_rows = Vec::new();
    for (name, count) in &top_host_values {
        let mut row = simple_row(state, "host", name, name, *count);
        if let Some(ip) = host_ips.get(name) {
            let geo = state.geo_lookup_profiled(ip);
            let (flag_x, flag_y) = flag_coordinates(&geo.country_code);
            row.flag_x = flag_x;
            row.flag_y = flag_y;
        }
        top_host_rows.push(row);
    }

    let mut top_services = service_counts.into_iter().collect::<Vec<_>>();
    top_services.sort_by_key(|item| std::cmp::Reverse(item.1));
    let top_service_values = top_services.into_iter().take(8).collect::<Vec<_>>();
    state.overview_keys.insert(
        "service".into(),
        top_service_values
            .iter()
            .map(|((_, key), _)| {
                if key.is_empty() {
                    "unidentified".into()
                } else {
                    key.clone()
                }
            })
            .collect(),
    );
    let top_service_rows = top_service_values
        .iter()
        .map(|((name, key), count)| {
            let filter_key = if key.is_empty() { "unidentified" } else { key };
            simple_row(state, "service", filter_key, name, *count)
        })
        .collect::<Vec<_>>();

    let panel_top_rows = top_app_rows
        .iter()
        .take(4)
        .map(|row| {
            let mut row = row.clone();
            row.name = catalog_app_display_label(state, row.key.as_str()).into();
            row
        })
        .collect::<Vec<_>>();
    set_model(
        app,
        "top_app_rows",
        top_app_rows,
        AppWindow::set_top_app_rows,
    );
    set_model(
        app,
        "top_host_rows",
        top_host_rows,
        AppWindow::set_top_host_rows,
    );
    set_model(
        app,
        "top_service_rows",
        top_service_rows,
        AppWindow::set_top_service_rows,
    );

    if state.selected_favorite_id.is_none()
        || !favorites
            .iter()
            .any(|favorite| Some(favorite.id) == state.selected_favorite_id)
    {
        state.selected_favorite_id = favorites.first().map(|favorite| favorite.id);
    }
    let mut favorite_rows = Vec::new();
    let mut favorite_conn_rows = Vec::new();
    let mut selected_favorite: Option<&Favorite> = None;
    for favorite in &favorites {
        let mut matches = state
            .rows
            .values()
            .filter(|conn| favorite_matches(favorite, conn))
            .cloned()
            .collect::<Vec<_>>();
        matches.sort_by(|a, b| {
            a.app
                .to_lowercase()
                .cmp(&b.app.to_lowercase())
                .then_with(|| {
                    a.endpoint_label()
                        .to_lowercase()
                        .cmp(&b.endpoint_label().to_lowercase())
                })
        });
        let destinations = matches
            .iter()
            .map(|conn| {
                if conn.remote_host.is_empty() || conn.remote_host == "-" {
                    conn.remote_ip.clone()
                } else {
                    conn.remote_host.clone()
                }
            })
            .collect::<HashSet<_>>()
            .len();
        let mut ports = matches
            .iter()
            .filter(|conn| conn.remote_port != 0)
            .map(|conn| conn.remote_port)
            .collect::<Vec<_>>();
        ports.sort_unstable();
        ports.dedup();
        let (rx, tx) = matches.iter().fold((0_u64, 0_u64), |(rx, tx), conn| {
            let bytes = lookup_connection_capture_bytes(state, &conn.key);
            (rx + bytes.rx, tx + bytes.tx)
        });
        let volume = if rx == 0 && tx == 0 {
            "—".to_string()
        } else {
            format!("↓{} ↑{}", fmt_volume(rx as f64), fmt_volume(tx as f64))
        };
        let icon = if favorite.kind == "app" {
            let icon_conn = matches
                .iter()
                .max_by_key(|conn| u8::from(!conn.exe.is_empty()));
            icon_for_process_cataloged(
                state,
                &favorite.value,
                &icon_conn.map(|conn| conn.exe.clone()).unwrap_or_default(),
                icon_conn.map(|conn| conn.pid).unwrap_or(0),
            )
        } else {
            let catalog_match = cached_domain_lookup(state, &favorite.value);
            let category = catalog_match
                .as_ref()
                .map(|found| found.category.clone())
                .filter(|category| !category.trim().is_empty())
                .unwrap_or_else(|| "domain".into());
            if let Some(found) = catalog_match
                && state.icon_preferences.show_brand_logos
                && !found.icon.trim().is_empty()
            {
                icons::catalog_or_category_icon(&found.icon, &category, state.icon_preferences)
            } else {
                icons::category_icon(&category)
            }
        };
        let selected = state.selected_favorite_id == Some(favorite.id);
        if selected {
            selected_favorite = Some(favorite);
            for conn in &matches {
                let geo = state.geo_lookup_profiled(&conn.remote_ip);
                let bytes = lookup_connection_capture_bytes(state, &conn.key);
                favorite_conn_rows.push(FavoriteConnRow {
                    key: conn.key.clone().into(),
                    endpoint: conn.endpoint_label().into(),
                    app: conn.app.clone().into(),
                    proto: conn.proto.clone().into(),
                    ip: conn.remote_ip.clone().into(),
                    port: if conn.remote_port == 0 {
                        "".into()
                    } else {
                        conn.remote_port.to_string().into()
                    },
                    service: conn.service.clone().into(),
                    country: if conn.is_local {
                        "LAN".into()
                    } else if geo.country_code.is_empty() {
                        "—".into()
                    } else {
                        geo.country_code.clone().into()
                    },
                    asn: if conn.is_local || geo.asn_org.is_empty() {
                        "—".into()
                    } else {
                        geo.asn_org.clone().into()
                    },
                    state: conn.state.clone().into(),
                    volume: if bytes.rx == 0 && bytes.tx == 0 {
                        "—".into()
                    } else {
                        format!(
                            "↓{} ↑{}",
                            fmt_volume(bytes.rx as f64),
                            fmt_volume(bytes.tx as f64)
                        )
                        .into()
                    },
                    icon: icon_for_process_cataloged(state, &conn.app, &conn.exe, conn.pid),
                });
            }
        }
        favorite_rows.push(FavoriteRow {
            id: favorite.id as i32,
            kind: favorite.kind.clone().into(),
            value: favorite.value.clone().into(),
            note: favorite.note.clone().into(),
            icon,
            connections: matches.len().to_string().into(),
            destinations: destinations.to_string().into(),
            ports: if ports.is_empty() {
                "—".into()
            } else {
                ports
                    .iter()
                    .take(8)
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
                    .into()
            },
            volume: volume.into(),
            selected,
        });
    }
    if let Some(favorite) = selected_favorite {
        app.set_favorite_group_title(
            format!("{}  ·  {} favorite", favorite.value, favorite.kind).into(),
        );
        app.set_favorite_group_subtitle("Live matching connections are grouped below; select another favorite above to inspect it.".into());
    } else {
        app.set_favorite_group_title("No favorite selected".into());
        app.set_favorite_group_subtitle(
            "Add favorites from connection or app context menus.".into(),
        );
    }
    set_model(
        app,
        "favorite_rows",
        favorite_rows,
        AppWindow::set_favorite_rows,
    );
    set_model(
        app,
        "favorite_conn_rows",
        favorite_conn_rows,
        AppWindow::set_favorite_conn_rows,
    );

    // Large permissive feeds can contain hundreds of thousands of rows.
    // They are matched through the compiled in-memory index, but rendering
    // every row would make the UI itself the expensive part. Individual-row
    // management is therefore capped; aggregate feed counts remain complete.
    let blacklist_rows = blacklists
        .iter()
        .take(500)
        .map(|entry| BlacklistRow {
            id: entry.id as i32,
            kind: entry.kind.clone().into(),
            value: entry.value.clone().into(),
            source: entry.source.clone().into(),
            enabled: entry.enabled,
            usage: if entry.usage_count == 0 {
                "unused".into()
            } else {
                format!("{}×", entry.usage_count).into()
            },
            last_used: if entry.last_used == 0 {
                "never".into()
            } else {
                format_ts(entry.last_used).into()
            },
        })
        .collect::<Vec<_>>();
    set_model(
        app,
        "blacklist_rows",
        blacklist_rows,
        AppWindow::set_blacklist_rows,
    );

    let security_feed_rows = blacklist_feed_stats
        .iter()
        .map(
            |(source, total, enabled, matches, last_used)| SecurityFeedRow {
                source: source.clone().into(),
                indicators: total.to_string().into(),
                enabled: format!("{enabled}/{total}").into(),
                matches: matches.to_string().into(),
                last_used: if *last_used == 0 {
                    "never".into()
                } else {
                    format_short_ts(*last_used).into()
                },
            },
        )
        .collect::<Vec<_>>();
    set_model(
        app,
        "security_feed_rows",
        security_feed_rows,
        AppWindow::set_security_feed_rows,
    );

    let security_history_rows = db
        .events(120)
        .into_iter()
        .filter(|event| {
            event.kind == "alert"
                && (event.text.contains("blacklist match:")
                    || event.text.contains("known trojan port")
                    || event.text.contains("known worm port"))
        })
        .take(3)
        .map(|event| SecurityHistoryRow {
            time: format_short_ts(event.ts).into(),
            text: event.text.into(),
        })
        .collect::<Vec<_>>();
    set_model(
        app,
        "security_history_rows",
        security_history_rows,
        AppWindow::set_security_history_rows,
    );

    let mut lan_endpoints: BTreeMap<String, (String, usize, HashSet<String>)> = BTreeMap::new();
    for conn in state
        .rows
        .values()
        .filter(|conn| is_lan_endpoint(&conn.remote_ip))
    {
        let entry = lan_endpoints
            .entry(conn.remote_ip.clone())
            .or_insert_with(|| (conn.remote_host.clone(), 0, HashSet::new()));
        entry.1 += 1;
        entry.2.insert(conn.app.clone());
    }
    let lan_rows = lan_endpoints
        .into_iter()
        .take(8)
        .map(|(ip, (host, count, apps))| {
            let display_host = if host.is_empty() || host == "-" || host == ip {
                ip.clone()
            } else {
                host
            };
            let app_text = apps.into_iter().take(2).collect::<Vec<_>>().join(", ");
            SimpleRow {
                key: ip.into(),
                name: display_host.into(),
                count: format!("{} conn", count).into(),
                detail: app_text.into(),
                selected: false,
                ratio: 0.0,
                icon: icons::globe_icon(),
                flag_x: -1,
                flag_y: -1,
            }
        })
        .collect::<Vec<_>>();
    set_model(app, "lan_rows", lan_rows, AppWindow::set_lan_rows);
    let lan_device_rows = state
        .network_devices
        .iter()
        .filter(|device| device.online && device.id != network::THIS_COMPUTER_ID)
        .map(|device| {
            let addresses = device
                .ipv4_addresses
                .iter()
                .chain(device.ipv6_addresses.iter())
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            let kind_label = device.effective_kind().as_str().replace('_', " ");
            let kind_text = if device.user_kind.is_some() {
                format!("{kind_label} (user override)")
            } else if matches!(device.kind, network::DeviceKind::Unknown) {
                "type unknown".to_string()
            } else {
                format!("{kind_label} ({}% confidence)", device.confidence)
            };
            let vendor_text = if device.vendor.is_empty() {
                "vendor unknown"
            } else {
                device.vendor.as_str()
            };
            let mut facts = vec![vendor_text.to_string(), kind_text];
            if device.gateway {
                facts.push("gateway".into());
            }
            if !device.interface.is_empty() {
                facts.push(device.interface.clone());
            }
            if device.user_kind.is_none() && !device.kind_reason.is_empty() {
                facts.push(device.kind_reason.clone());
            }
            if !device.open_ports.is_empty() {
                facts.push(format!(
                    "open TCP {}",
                    device
                        .open_ports
                        .iter()
                        .take(6)
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
            if !device.ssdp_server.is_empty() {
                facts.push(format!("SSDP {}", device.ssdp_server));
            }
            NetworkRow {
                name: device.display_name().into(),
                addresses: if addresses.is_empty() {
                    "no address".into()
                } else {
                    addresses.into()
                },
                mac: if device.mac.is_empty() {
                    "unknown".into()
                } else {
                    device.mac.clone().into()
                },
                mtu: device.interface.clone().into(),
                speed: device.kind.as_str().into(),
                rate: facts.join(" · ").into(),
                selected: false,
            }
        })
        .collect::<Vec<_>>();
    set_model(
        app,
        "lan_device_rows",
        lan_device_rows,
        AppWindow::set_lan_device_rows,
    );

    let selected_interface = db.get_setting("interface", "*");
    let network_rows = state
        .interfaces
        .iter()
        .map(|interface| NetworkRow {
            name: interface.name.clone().into(),
            addresses: if interface.addresses.is_empty() {
                "no address".into()
            } else {
                interface.addresses.clone().into()
            },
            mac: interface.mac.clone().into(),
            mtu: interface.mtu.to_string().into(),
            speed: interface.speed.clone().into(),
            rate: format!(
                "↓ {}  ↑ {}",
                fmt_rate(interface.rx_rate),
                fmt_rate(interface.tx_rate)
            )
            .into(),
            selected: collector::interface_is_selected(&selected_interface, &interface.name),
        })
        .collect::<Vec<_>>();
    set_model(
        app,
        "network_rows",
        network_rows,
        AppWindow::set_network_rows,
    );
    let scan_selection = db.get_setting("lan_discovery_interfaces", "");
    let lan_discovery_interface_rows = state
        .interfaces
        .iter()
        .map(|interface| {
            let (target_count, target_detail) = lan_scan_target_summary(interface);
            NetworkRow {
                name: interface.name.clone().into(),
                addresses: if interface.addresses.is_empty() {
                    "no address".into()
                } else {
                    interface.addresses.clone().into()
                },
                mac: interface.mac.clone().into(),
                mtu: network::interface_cluster_kind(&interface.name).into(),
                speed: if target_count == 0 {
                    "not eligible".into()
                } else {
                    format!(
                        "≤ {} targets",
                        network::discovery::MAX_TARGETS_PER_INTERFACE
                    )
                    .into()
                },
                rate: target_detail.into(),
                selected: network::discovery::scan_interface_enabled(
                    &scan_selection,
                    &interface.name,
                ),
            }
        })
        .collect::<Vec<_>>();
    set_model(
        app,
        "lan_discovery_interface_rows",
        lan_discovery_interface_rows,
        AppWindow::set_lan_discovery_interface_rows,
    );
    let mut security_match_rows = Vec::new();
    state.security_match_keys.clear();
    for conn in &source_conns {
        let indicator_text;
        let source_text;
        if let Some(indicator) = blacklist_matcher.match_entry(conn) {
            indicator_text = format!("{} {}", indicator.kind, indicator.value);
            source_text = indicator.source;
        } else if matches!(conn.service_category.as_str(), "trojan" | "worm") {
            indicator_text = format!("known {} service port", conn.service_category);
            source_text = "built-in service database".to_string();
        } else {
            continue;
        }
        state.security_match_keys.push(conn.key.clone());
        security_match_rows.push(SecurityMatchRow {
            key: conn.key.clone().into(),
            app: conn.app.clone().into(),
            endpoint: conn.endpoint_label().into(),
            indicator: indicator_text.into(),
            source: source_text.into(),
            service: conn.service.clone().into(),
        });
        if security_match_rows.len() >= 200 {
            break;
        }
    }
    let live_matches = security_match_rows.len();
    set_model(
        app,
        "security_match_rows",
        security_match_rows,
        AppWindow::set_security_match_rows,
    );
    app.set_security_indicators_loading(state.blacklist_loading);
    if state.blacklist_loading {
        app.set_security_indicator_count("loading".into());
        app.set_security_match_count("loading".into());
        app.set_security_source_count("loading".into());
    } else {
        let indicator_total = blacklist_feed_stats
            .iter()
            .map(|(_source, total, _enabled, _matches, _last_used)| *total)
            .sum::<usize>();
        app.set_security_indicator_count(indicator_total.to_string().into());
        app.set_security_match_count(live_matches.to_string().into());
        app.set_security_source_count(blacklist_feed_stats.len().to_string().into());
    }
    app.set_geo_country_status(if state.geo.country_available() {
        "Ready".into()
    } else {
        "Missing".into()
    });
    app.set_geo_asn_status(if state.geo.asn_available() {
        "Ready".into()
    } else {
        "Missing".into()
    });
    let public_connections = source_conns
        .iter()
        .filter(|conn| !conn.is_local && !conn.remote_ip.is_empty())
        .collect::<Vec<_>>();
    let enriched_connections = public_connections
        .iter()
        .filter(|conn| {
            let geo = state.geo_lookup_profiled(&conn.remote_ip);
            !geo.country_code.is_empty() || !geo.asn_org.is_empty()
        })
        .count();
    let coverage = if public_connections.is_empty() {
        0
    } else {
        enriched_connections * 100 / public_connections.len()
    };
    app.set_geo_coverage(format!("{coverage}%").into());
    update_intelligence_map(app, state, db, &public_connections, &blacklist_matcher);
    let (traffic_count, connection_count) = db.history_counts();
    app.set_history_sample_count(traffic_count.to_string().into());
    app.set_history_connection_count(connection_count.to_string().into());
    app.set_history_size_text(database_size_text().into());
    if app.get_current_tab() == SETTINGS_TAB_ID
        && app.get_settings_category() == SETTINGS_DATA_STORAGE_CATEGORY
    {
        refresh_catalog_coverage(&state.catalog_coverage, app.as_weak());
    }
    let (catalog_missing, catalog_seen) =
        catalog_coverage_summary(&state.catalog_coverage).unwrap_or((0, 0));
    app.set_catalog_coverage_text(
        format!("{catalog_missing} of {catalog_seen} apps seen have no catalog information").into(),
    );
    let icon_coverage = state.icon_cache.coverage();
    app.set_icon_coverage_value(
        format!(
            "{} platform · {} bundled",
            icon_coverage.platform, icon_coverage.bundled
        )
        .into(),
    );
    let fallback_entries = if icon_coverage.fallback_entries.is_empty() {
        "none".to_string()
    } else {
        let shown = icon_coverage
            .fallback_entries
            .iter()
            .take(4)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        if icon_coverage.fallback_entries.len() > 4 {
            format!(
                "{shown}, +{} more",
                icon_coverage.fallback_entries.len() - 4
            )
        } else {
            shown
        }
    };
    app.set_icon_coverage_text(
        format!(
            "{} letter fallback · {} pending. Fallback entries: {}.",
            icon_coverage.letter_fallback, icon_coverage.pending, fallback_entries
        )
        .into(),
    );

    let mut event_rows = state
        .connection_log
        .iter()
        .map(|(ts, text)| EventRow {
            time: format_ts(*ts).into(),
            kind: "connection".into(),
            text: text.clone().into(),
        })
        .collect::<Vec<_>>();
    event_rows.extend(db.events(300).into_iter().map(|event| EventRow {
        time: format_ts(event.ts).into(),
        kind: event.kind.into(),
        text: event.text.into(),
    }));
    event_rows.sort_by(|a, b| b.time.cmp(&a.time));
    event_rows.truncate(350);
    let panel_event_rows = event_rows.iter().take(3).cloned().collect::<Vec<_>>();
    set_model(app, "event_rows", event_rows, AppWindow::set_event_rows);

    let chart_range_index = db
        .get_setting("chart_range_index", "0")
        .parse::<i32>()
        .unwrap_or(0)
        .clamp(0, 3);
    let chart_history = if chart_range_index > 0 {
        Cow::Owned(longterm_chart_history(db, chart_range_index))
    } else {
        chart_visible_history(state)
    };
    let max_rate = chart_history
        .iter()
        .map(|sample| sample.rx.max(sample.tx))
        .fold(1.0_f64, f64::max);
    app.set_chart_max_text(fmt_rate(max_rate).into());
    app.set_chart_mid_text(fmt_rate(max_rate / 2.0).into());
    let (rx_total, tx_total) = traffic_volume_totals(&chart_history);
    app.set_chart_totals_text(
        format!(
            "total ↓ {}  ↑ {}",
            fmt_volume(rx_total),
            fmt_volume(tx_total)
        )
        .into(),
    );
    app.set_zoom_active(state.zoom_range.is_some());
    if let Some((start, end)) = state.zoom_range {
        app.set_zoom_text(format!(
            "Time filter active: {} – {}. Showing capture-minute activity where packet capture is available, otherwise socket-lifetime observations.",
            format_instant_clock(start),
            format_instant_clock(end)
        ).into());
    } else {
        app.set_zoom_text("".into());
    }
    app.set_chart_range_index(chart_range_index);
    app.set_stats_scope_text(if chart_range_index > 0 {
        format!("Long-term hourly averages · {} — connection statistics still reflect the live snapshot", match chart_range_index { 1 => "last 24 hours", 2 => "last 7 days", _ => "last 30 days" }).into()
    } else if state.zoom_range.is_some() {
        "Statistics are filtered to the selected chart period".into()
    } else {
        "Statistics reflect the current socket snapshot; zoom the chart for a historical period".into()
    });
    if chart_range_index > 0 {
        if let (Some(first), Some(last)) = (chart_history.front(), chart_history.back()) {
            if last.at > first.at {
                let span = last.at.duration_since(first.at);
                app.set_chart_time_left(format_instant_clock(first.at).into());
                app.set_chart_time_mid(format_instant_clock(first.at + span / 2).into());
                app.set_chart_time_right(format_instant_clock(last.at).into());
            }
        } else {
            app.set_chart_time_left("".into());
            app.set_chart_time_mid("no long-term data yet".into());
            app.set_chart_time_right("".into());
        }
    } else {
        update_time_axis(app, state);
    }

    publish_chart_if_changed(
        app,
        panel,
        &state.chart_visual_signature,
        chart_history.as_ref(),
    );
    {
        let (hours, rx_bytes, tx_bytes, oldest) = db.traffic_hourly_summary();
        app.set_history_hourly_count(hours.to_string().into());
        app.set_longterm_stats_text(if hours == 0 {
            "Long-term hourly statistics start accumulating after samples are recorded.".into()
        } else {
            format!(
                "{} hourly buckets since {} · estimated ↓ {} ↑ {} · retained for about 400 days independent of raw-history retention",
                hours,
                format_ts(oldest),
                fmt_volume(rx_bytes),
                fmt_volume(tx_bytes)
            ).into()
        });
    }
    {
        let flow = state
            .flow_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (stored_records, stored_bytes, stored_packets) = db.flow_summary();
        app.set_flow_status_text(flow.status.clone().into());
        app.set_flow_stats_text(format!(
            "{} datagrams · {} decoded records · {} stored router flows · {} bytes · {} packets",
            flow.datagrams,
            flow.records,
            stored_records,
            fmt_volume(stored_bytes as f64),
            stored_packets
        ).into());
        app.set_flow_recent_text(
            flow.recent
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
                .into(),
        );
    }
    {
        let capture = state
            .capture_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        app.set_capture_status_text(capture.status.clone().into());
        let mut capture_stats = format!(
            "{} packets · {} attributed · {} passive DNS answers · {}",
            capture.packets,
            capture.matched_packets,
            capture.dns_answers,
            if capture.library_version.is_empty() {
                "capture library not loaded".to_string()
            } else {
                capture.library_version.clone()
            }
        );
        if capture.kernel_stats_available {
            capture_stats.push_str(&format!(
                " · pcap {} received / {} dropped / {} interface-dropped",
                capture.kernel_received, capture.kernel_dropped, capture.kernel_interface_dropped
            ));
        }
        app.set_capture_stats_text(capture_stats.into());
    }
    {
        let discovery = state.lan_discovery.status();
        app.set_lan_discovery_status_text(discovery.text.clone().into());
        app.set_lan_discovery_progress_text(
            if discovery.running {
                format!(
                    "running · {}/{} probes · {} in flight · {} targets · caps {} in flight/{} per second",
                    discovery.probes_done,
                    discovery.probes_total,
                    discovery.probes_in_flight,
                    discovery.targets,
                    network::discovery::MAX_PROBES_IN_FLIGHT,
                    network::discovery::MAX_PROBES_PER_SECOND
                )
            } else if discovery.last_finished_at > 0 {
                format!(
                    "not running · last scan {} · {} targets · {} probes",
                    format_ts(discovery.last_finished_at),
                    discovery.targets,
                    discovery.probes_total
                )
            } else {
                "not running · passive neighbour table and mDNS remain the default".to_string()
            }
            .into(),
        );
    }
    let mut status = format!(
        "{} connections · {} apps · {} destinations",
        total_connections,
        count_app_names(&source_conns, &query),
        destinations.len()
    );
    if state.catalog_loading {
        status.push_str(" · offline catalog validating");
    }
    app.set_status_text(status.as_str().into());
    panel.set_status_text(status.as_str().into());
    panel.set_bandwidth_text(app.get_bandwidth_text());
    panel.set_download_rate_text(
        app.get_download_text()
            .trim_start_matches('▼')
            .trim()
            .into(),
    );
    panel.set_upload_rate_text(app.get_upload_text().trim_start_matches('▲').trim().into());
    let max_top_count = panel_top_rows
        .iter()
        .filter_map(|row| row.count.parse::<f32>().ok())
        .fold(0.0f32, f32::max);
    let panel_rows_with_bars = panel_top_rows
        .iter()
        .map(|row| {
            let mut row = row.clone();
            let count = row.count.parse::<f32>().unwrap_or(0.0);
            row.ratio = if max_top_count > 0.0 {
                count / max_top_count
            } else {
                0.0
            };
            row
        })
        .collect::<Vec<_>>();
    panel.set_top_rows(ModelRc::new(VecModel::from(panel_rows_with_bars)));
    panel.set_event_rows(ModelRc::new(VecModel::from(panel_event_rows)));
    panel.set_insight_connections(total_connections.to_string().into());
    panel.set_insight_threats(live_matches.to_string().into());
    {
        let (_, rx_bytes, tx_bytes, _) = db.traffic_hourly_summary();
        panel.set_insight_volume(
            format!("↓{} ↑{}", fmt_volume(rx_bytes), fmt_volume(tx_bytes)).into(),
        );
    }

    refresh_network_graph_if_visible(app, state);
    refresh_scorecard_table(app, state);
    apply_tray_panel_protection(panel, state);
    refresh_tray_protection_state();
    tray.update(&state.history);
}

fn simple_row(state: &AppState, kind: &str, key: &str, name: &str, count: usize) -> SimpleRow {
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

fn flag_coordinates(code: &str) -> (i32, i32) {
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

fn traffic_volume_totals(history: &History) -> (f64, f64) {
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

fn fmt_volume(bytes: f64) -> String {
    fmt_rate(bytes).trim_end_matches("/s").trim().to_string()
}

fn update_time_axis(app: &AppWindow, state: &AppState) {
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

fn format_instant_clock(instant: std::time::Instant) -> String {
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

fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    if seconds >= 120 {
        format!("{} min", seconds / 60)
    } else if seconds >= 60 {
        "1 min".into()
    } else {
        format!("{seconds} s")
    }
}

fn show_help_details(app: &AppWindow, tab: i32, icon: slint::Image) {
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
                    "When the offline catalog identifies the application and the destination exactly matches one of that entry's documented expected-domain suffixes, or a subdomain at a dot boundary, the affected new-destination, network-owner, and country threat cards do not fire. Unknown applications, entries without expected-domain rows, and nonmatching destinations still review normally. This evaluator-only suppression never changes the Scorecard, catalog, firewall, or approved card text.",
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
                    "The ordered suggestions are click-only choices built from the card's adjust actions plus Keep watching and Mute. Each row shows the matching allowed or blocked consequence. Adjust choices only open existing editors; Keep watching stores a local dismiss-once row, while Mute for this app stores a separate normalized application mute key after your click; Mute this item remains exact-item dismissal. Protected system or security-sensitive apps do not offer restrictive choices first, and a prior Scorecard decision for the same app and destination is disclosed under What we saw.",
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
                    "Adjust buttons navigate to the existing editor with deterministic playbook/fact prefill only. The Assistant never saves or applies the change itself. Use the editor's normal preview, Save, Apply, or safe-apply confirmation; immediate-apply pages are labelled honestly rather than pretending to have a draft.",
                ),
                detail_row(
                    "Local-only boundary",
                    "Review uses facts already held by this application and embedded playbook text. It does not start a model helper, infer with a language model, download model files, use a network service, or send finding data anywhere. Learn normal behaviour is on by default and records, locally, each application's first-seen time, up to 200 host or network-prefix destination keys with counts and last-seen time, hourly byte totals only when the already enabled capture evidence supplies them, and executable file size plus modification time. It does not add network polling or executable hashing. Destinations age out after 30 days and hourly totals after 14 days; a baseline is treated as mature only after at least seven days and 200 connections. Local baselines, dismissals, feedback, coverage, and first-seen state remain bounded in the application database and can be reset in Settings → Assistant. On the first startup of the deterministic Assistant, obsolete generated-text cache rows are removed and only the exact app-owned FLAN-T5 package directory is deleted if it exists.",
                ),
                detail_row(
                    "Coverage and deferred cards",
                    "The machine-checked inventory contains 160 embedded owner-approved cards: 136 implemented deterministic kinds and 24 original cards still deferred because current facts cannot prove their conditions honestly. docs/assistant-coverage-report.md lists exact implemented/deferred kinds and input hashes; docs/assistant-fact-report.md explains the original fact gaps. The Catalog group has five implemented owner-approved cards, the Baseline group has PB-B03/PB-B04, and the Purpose group has PB-U01/PB-U02/PB-U03. Protocol and Hygiene groups remain no-op filters because their deterministic evaluators or required fact plumbing are not implemented in this build, or their rows are explicitly deferred. Baseline findings require learning enabled plus the seven-day and 200-connection maturity gate; executable-change evidence uses size/modification metadata only, never hashing. Missing evidence is reported as unavailable rather than treated as safe.",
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
                    "The top-bar Assistant button opens a local deterministic review of firewall, adblock, scorecard, TLS, and network-inventory facts already held by the application. Review is on by default and can be switched off in Settings → Assistant; while off, new reviews stop and stale results are hidden. When on, it runs on app start, manual Re-run, and firewall/adblock/scorecard state changes, at most once per minute. Expanded findings show What we saw evidence facts, a Low/Medium/High evidence-confidence label that never changes severity, ordering, dismissal, or approved wording, and click-only suggested next steps with matching consequences. The review uses no chat, cloud service, model, or automatic changes. If offline catalog identity is known and the destination exactly matches that entry's documented expected-domain suffix or a dot-boundary subdomain, the affected new-destination/network-owner/country threat cards are suppressed without changing Scorecard or firewall behavior. The dual-use catalog card uses positive-only outbound evidence: a TCP row must have been observed in SYN_SENT during its continuous active lifetime, so accepted inbound rows never count, while already-established rows at startup or rows whose SYN was missed between periodic socket-table polls (slower while hidden) conservatively do not fire; the bounded 4,096-row evidence cache fails closed when full. The remote-access catalog card requires only an active off-computer connection.",
                ),
                detail_row(
                    "Dismiss and feedback",
                    "An expanded finding can be dismissed once, for 30 days, or always for that exact kind-plus-item key. Once covers only the current occurrence: it is consumed after a completed review no longer sees that finding, so a later recurrence can appear again. Merged cases store the choice for each current finding key. The suggested Mute-for-this-app choice separately stores a normalized application key and suppresses exact-key app findings across destinations; it is basename-based local correlation, not signature-proof identity. Thumbs-up/down feedback is stored locally only and never changes ordering or enforcement.",
                ),
                detail_row(
                    "Assistant local data",
                    "Settings → Assistant controls deterministic Review, learning, and local restore/reset. Learn normal behaviour is on by default. It stores first-seen application rows, up to 200 host or network-prefix destination keys per application with counts/last-seen, hourly byte totals when capture evidence already exists, and executable file size/modification time; it adds no network polling or hashing. Baseline destinations are retained 30 days, hourly rows 14 days, feedback 365 days, and assistant content is bounded at 10 MiB locally. Restore dismissed findings deletes stored dismissal rows and app mutes. Confirmed Clear learned data erases only baseline rows. Confirmed Reset assistant data erases baselines plus assistant dismissals, app mutes, any residual legacy cached rows, feedback, coverage, and first-seen rows while preserving settings and unrelated user data. Baselines, feedback, coverage, and other local review state never leave this device. There is no model preference, model package, helper process, or inference setting in this build.",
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
                    "Creates, edits, copies, enables, disables, deletes, searches and sorts firewall rules. Rule direction can be outbound, inbound, or both; destination, catalog-service expansion, ports, protocol, interface, lifetime, priority, note and group are validated by the daemon. Rule groups are created, imported, exported, renamed and enabled or disabled here.",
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
                    "Firewall changes are applied by the privileged spacenetmond service. Install it from the protection-service prompt; the GUI itself does not modify kernel firewall state.",
                ),
                detail_row(
                    "Linux nftables",
                    "Linux uses only the project-owned table inet spacenetmon. SpaceNetMon never runs flush ruleset and does not edit ufw, firewalld, Docker, or other tables. A block in one of those external tables can still make traffic fail.",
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

#[derive(Clone, Default)]
struct ConnectionObservation {
    first_seen: String,
    last_seen: String,
    active_minutes: usize,
    measurement: String,
}

fn format_unix_time(ts: i64) -> String {
    if ts <= 0 {
        return "—".into();
    }
    let offset = local_offset();
    time::OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|dt| dt.to_offset(offset).format(FMT_LOCAL_FULL).ok())
        .unwrap_or_else(|| "—".into())
}

fn connection_observation(state: &AppState, conn: &Connection) -> ConnectionObservation {
    let (first_seen, last_seen) = state
        .activity
        .peek(&conn.key)
        .map(|activity| {
            (
                format_unix_time(instant_to_unix(activity.first_seen)),
                format_unix_time(instant_to_unix(activity.last_seen)),
            )
        })
        .unwrap_or_else(|| ("—".into(), "—".into()));
    let capture = state
        .capture_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let exact = capture.conn_bytes.contains_key(&conn.key);
    let active_minutes = capture
        .conn_minute_activity
        .peek(&conn.key)
        .map(|minutes| minutes.len())
        .unwrap_or(0);
    let measurement = if exact {
        "exact packet capture".to_string()
    } else if capture.status.starts_with("Capture disabled")
        || capture.status.starts_with("Capture unavailable")
        || capture.status.starts_with("Capture permission")
    {
        format!("socket table only — {}", capture.status)
    } else {
        "packet capture active; no packets attributed to this socket yet".to_string()
    };
    ConnectionObservation {
        first_seen,
        last_seen,
        active_minutes,
        measurement,
    }
}

fn lookup_connection_capture_bytes(state: &AppState, key: &str) -> crate::capture::ByteCounts {
    state
        .capture_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .conn_bytes
        .peek(key)
        .cloned()
        .unwrap_or_default()
}

fn cached_domain_lookup(state: &mut AppState, host: &str) -> Option<CatalogMatch> {
    let profiling = snm_app::profile::phase_enabled();
    let started = snm_app::profile::start(profiling);
    let result = cached_domain_lookup_inner(state, host);
    add_profile_micros(&state.profile_catalog_lookup_us, started);
    result
}

fn cached_domain_lookup_inner(state: &mut AppState, host: &str) -> Option<CatalogMatch> {
    let normalized = crate::identify::normalize_domain(host);
    if normalized.is_empty() || normalized == "-" {
        return None;
    }
    if let Some(cached) = state.domain_catalog_cache.get_cloned(&normalized) {
        return cached;
    }
    let found = state.catalog.lookup_domain(&normalized);
    // Catalog lookups are negative-cache heavy because most destinations are
    // unknown. Incremental LRU eviction keeps hot names resident without the
    // periodic hit-loss caused by clearing the whole cache.
    state.domain_catalog_cache.insert(normalized, found.clone());
    found
}

fn connection_category_icon(state: &mut AppState, conn: &Connection) -> slint::Image {
    let mut catalog_match = if conn.remote_host.is_empty() || conn.remote_host == "-" {
        None
    } else {
        cached_domain_lookup(state, &conn.remote_host)
    };
    let mut category = catalog_match
        .as_ref()
        .map(|found| found.category.clone())
        .filter(|category| !category.trim().is_empty());
    if category.is_none() && conn.remote_port != 0 {
        catalog_match = lookup_port_catalog_match(state, conn.remote_port, &conn.proto);
        category = catalog_match
            .as_ref()
            .map(|found| found.category.clone())
            .filter(|category| !category.trim().is_empty());
    }
    if category.is_none() && !conn.service_category.trim().is_empty() {
        category = Some(conn.service_category.clone());
    }
    let category = category.unwrap_or_else(|| {
        if conn.is_local {
            "local".into()
        } else if !conn.remote_host.is_empty() && conn.remote_host != "-" {
            "domain".into()
        } else if !conn.service.trim().is_empty() {
            "service".into()
        } else {
            "unknown".into()
        }
    });
    if let Some(found) = catalog_match
        && state.icon_preferences.show_brand_logos
        && !found.icon.trim().is_empty()
    {
        return icons::catalog_or_category_icon(&found.icon, &category, state.icon_preferences);
    }
    icons::category_icon(&category)
}

fn lookup_app_capture_bytes(state: &AppState, app_name: &str) -> crate::capture::ByteCounts {
    state
        .capture_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .app_bytes
        .get(app_name)
        .cloned()
        .unwrap_or_default()
}

fn lookup_connection_capture_metadata(state: &AppState, key: &str) -> crate::capture::FlowMetadata {
    state
        .capture_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .conn_metadata
        .peek(key)
        .cloned()
        .unwrap_or_default()
}

fn identity_cache_key(full: bool, pid: u32, exe: &str) -> String {
    format!(
        "{}:{pid}:{}",
        if full { "full" } else { "fast" },
        exe.trim()
    )
}

fn cached_identity_fast(
    state: &AppState,
    pid: u32,
    app_name: &str,
    exe: &str,
) -> crate::identify::ItemIdentity {
    let exe = exe.trim();
    let key = identity_cache_key(false, pid, exe);
    if pid == 0 && exe.is_empty() {
        return crate::identify::collect_identity_fast(pid, app_name, exe);
    }
    if let Some(identity) = state.identity_cache.borrow_mut().get_cloned(&key) {
        return identity;
    }
    let identity = crate::identify::collect_identity_fast(pid, app_name, exe);
    // Process IDs and executable paths churn on long-running systems. Identity
    // data is only a lookup accelerator, so incremental LRU eviction keeps it
    // bounded without dropping every warm process entry at once.
    state
        .identity_cache
        .borrow_mut()
        .insert(key, identity.clone());
    identity
}

fn schedule_full_identity(state: &AppState, pid: u32, app_name: &str, exe: &str) {
    let exe = exe.trim();
    if exe.is_empty() {
        return;
    }
    let key = identity_cache_key(true, pid, exe);
    if state.identity_cache.borrow_mut().get_cloned(&key).is_some() {
        return;
    }
    let tx = IDENTITY_REQUEST_TX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let Some(tx) = tx else { return };
    if !state
        .identity_full_inflight
        .borrow_mut()
        .insert(key.clone())
    {
        return;
    }
    let request = IdentityResolutionRequest {
        key,
        pid,
        app_name: app_name.to_string(),
        exe: exe.to_string(),
    };
    if tx.try_send(request).is_err() {
        state
            .identity_full_inflight
            .borrow_mut()
            .remove(&identity_cache_key(true, pid, exe));
    }
}

fn cached_detail_identity(
    state: &AppState,
    pid: u32,
    app_name: &str,
    exe: &str,
) -> crate::identify::ItemIdentity {
    let key = identity_cache_key(true, pid, exe);
    if let Some(identity) = state.identity_cache.borrow_mut().get_cloned(&key) {
        return identity;
    }
    schedule_full_identity(state, pid, app_name, exe);
    cached_identity_fast(state, pid, app_name, exe)
}

fn cached_catalog_identity(
    state: &AppState,
    pid: u32,
    app_name: &str,
    exe: &str,
) -> crate::identify::ItemIdentity {
    let full_key = identity_cache_key(true, pid, exe.trim());
    if let Some(identity) = state.identity_cache.borrow_mut().get_cloned(&full_key) {
        return identity;
    }
    cached_identity_fast(state, pid, app_name, exe)
}

fn lookup_process_catalog_match(
    state: &AppState,
    pid: u32,
    app_name: &str,
    exe: &str,
) -> Option<CatalogMatch> {
    let profiling = snm_app::profile::phase_enabled();
    let started = snm_app::profile::start(profiling);
    let result = lookup_process_catalog_match_inner(state, pid, app_name, exe);
    add_profile_micros(&state.profile_catalog_lookup_us, started);
    result
}

fn lookup_process_catalog_match_inner(
    state: &AppState,
    pid: u32,
    app_name: &str,
    exe: &str,
) -> Option<CatalogMatch> {
    let identity = cached_catalog_identity(state, pid, app_name, exe);
    let item_key = identity.strongest_key();
    let key = format!(
        "user_catalog={}|{}|exe_path={}|enriched={}",
        state.userdb.catalog_revision(),
        item_key,
        identity.exe_path,
        identity.enriched
    );
    if let Some(cached) = state.process_catalog_cache.borrow_mut().get_cloned(&key) {
        return cached;
    }
    let found = if let Some((entry, confidence)) =
        crate::catalog::find_user_match_with_confidence(&state.userdb, &identity)
    {
        let mut found = crate::catalog::user_entry_as_match(&entry);
        found.confidence = confidence.into();
        Some(found)
    } else {
        crate::catalog::lookup_process_catalog_only(&state.catalog, &identity, app_name, exe).map(
            |mut found| {
                let overrides = state.userdb.overrides(&item_key);
                if let Some(value) = overrides.get("display_name") {
                    found.display_name = value.clone();
                    found.user_overridden = true;
                }
                if let Some(value) = overrides.get("summary") {
                    found.summary = value.clone();
                    found.user_overridden = true;
                }
                if let Some(value) = overrides.get("description") {
                    found.description = value.clone();
                    found.user_overridden = true;
                }
                if let Some(value) = overrides.get("category") {
                    found.category = value.clone();
                    found.user_overridden = true;
                }
                found
            },
        )
    };
    state
        .process_catalog_cache
        .borrow_mut()
        .insert(key, found.clone());
    found
}

fn schedule_metadata_lookup(state: &AppState, exe: &str) {
    let exe = exe.trim();
    if exe.is_empty() || !std::path::Path::new(exe).is_absolute() {
        return;
    }
    let now = std::time::Instant::now();
    {
        let mut requests = state.metadata_request_states.borrow_mut();
        if let Some(existing) = requests.get(exe) {
            let retry_after = if existing.completed {
                METADATA_COMPLETED_RETRY
            } else {
                METADATA_PENDING_RETRY
            };
            if existing.requested_at.elapsed() < retry_after {
                return;
            }
        }
        let submitter = METADATA_SUBMITTER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let Some(submitter) = submitter else {
            return;
        };
        match submitter.submit(exe) {
            app_metadata::MetadataSubmitOutcome::Queued
            | app_metadata::MetadataSubmitOutcome::Duplicate => {
                requests.insert(
                    exe.to_string(),
                    MetadataUiRequestState {
                        completed: false,
                        requested_at: now,
                    },
                );
            }
            app_metadata::MetadataSubmitOutcome::Full
            | app_metadata::MetadataSubmitOutcome::InvalidPath => {}
        }
    }
}

fn uncataloged_process_metadata(state: &AppState, exe: &str) -> Option<app_metadata::AppMetadata> {
    let exe = exe.trim();
    if exe.is_empty() {
        return None;
    }
    schedule_metadata_lookup(state, exe);
    app_metadata::cached_metadata_for_path(exe).flatten()
}

fn firewall_prompt_metadata_line(metadata: &app_metadata::AppMetadata) -> String {
    let publisher = if metadata.publisher.is_empty() {
        "publisher unknown"
    } else {
        metadata.publisher.as_str()
    };
    format!(
        "Application: not in the offline catalog · from the app itself: {}, {}",
        metadata.display_name, publisher
    )
}

fn firewall_prompt_metadata_fallback(
    state: &AppState,
    process_key: &str,
    exe: &str,
    process_has_catalog_match: bool,
) -> Option<String> {
    let exe = exe.trim();
    if exe.is_empty()
        || process_has_catalog_match
        || !state.userdb.overrides(process_key).is_empty()
    {
        return None;
    }
    uncataloged_process_metadata(state, exe)
        .filter(|metadata| !metadata.display_name.is_empty())
        .map(|metadata| firewall_prompt_metadata_line(&metadata))
}

fn lookup_port_catalog_match(state: &AppState, port: u16, protocol: &str) -> Option<CatalogMatch> {
    let profiling = snm_app::profile::phase_enabled();
    let started = snm_app::profile::start(profiling);
    let result = lookup_port_catalog_match_inner(state, port, protocol);
    add_profile_micros(&state.profile_catalog_lookup_us, started);
    result
}

fn lookup_port_catalog_match_inner(
    state: &AppState,
    port: u16,
    protocol: &str,
) -> Option<CatalogMatch> {
    let key = format!("{port}/{}", protocol.to_lowercase());
    if let Some(cached) = state.port_catalog_cache.borrow_mut().get_cloned(&key) {
        return cached;
    }
    let found = state.catalog.lookup_port(port, protocol);
    state
        .port_catalog_cache
        .borrow_mut()
        .insert(key, found.clone());
    found
}

fn observed_hosts_for_conn(state: &AppState, selected: &Connection) -> Vec<String> {
    let mut hosts = state
        .rows
        .values()
        .filter(|conn| conn.pid == selected.pid && conn.app == selected.app)
        .map(|conn| conn.remote_host.clone())
        .filter(|host| !host.is_empty() && host != "-")
        .collect::<Vec<_>>();
    if hosts.is_empty() && !selected.remote_host.is_empty() && selected.remote_host != "-" {
        hosts.push(selected.remote_host.clone());
    }
    hosts.sort();
    hosts.dedup();
    hosts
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

#[allow(clippy::too_many_arguments)]
fn catalog_detail_rows(
    state: &AppState,
    app_name: &str,
    exe: &str,
    pid: u32,
    host: &str,
    seen_hosts: &[String],
    remote_port: u16,
    proto: &str,
) -> CatalogPresentation {
    let cloud_only = exe.is_empty() && !host.trim().is_empty() && host != "-";
    let identity = if cloud_only {
        cached_identity_fast(state, pid, app_name, exe)
    } else {
        cached_detail_identity(state, pid, app_name, exe)
    };
    let item_key = if cloud_only {
        format!("domain:{}", crate::identify::normalize_domain(host))
    } else {
        identity.strongest_key()
    };
    let identifiers = if cloud_only {
        format!(
            "domain={}
{}",
            crate::identify::normalize_domain(host),
            identity.identifiers_text()
        )
    } else {
        identity.identifiers_text()
    };
    let note = state.userdb.note(&item_key);
    let overrides = state.userdb.overrides(&item_key);
    let mut presentation = CatalogPresentation {
        item_key: item_key.clone(),
        identifiers,
        note,
        has_overrides: !overrides.is_empty(),
        edit_display_name: overrides.get("display_name").cloned().unwrap_or_default(),
        edit_category: overrides.get("category").cloned().unwrap_or_default(),
        edit_summary: overrides.get("summary").cloned().unwrap_or_default(),
        edit_description: overrides.get("description").cloned().unwrap_or_default(),
        ..Default::default()
    };
    let rows = &mut presentation.rows;

    if state.catalog.status != "ready" {
        rows.push(detail_section("Catalog status"));
        rows.push(detail_row(
            "Offline catalog",
            &format!("Limited matching ({})", state.catalog.status),
        ));
    }

    let user_match = if cloud_only {
        state
            .userdb
            .lookup_identifier("domain", &crate::identify::normalize_domain(host))
    } else {
        crate::catalog::find_user_match(&state.userdb, &identity)
    };
    let mut matches = Vec::new();
    let mut user_source = false;
    if let Some(entry) = user_match {
        matches.push(crate::catalog::user_entry_as_match(&entry));
        user_source = true;
    } else {
        let bundle_id = crate::catalog::identity_catalog_bundle_id(&identity);
        if let Some(found) = (!identity.exe_path.is_empty())
            .then(|| state.catalog.lookup_exe_path(&identity.exe_path))
            .flatten()
        {
            matches.push(found);
        } else if let Some(found) = bundle_id
            .as_deref()
            .and_then(|value| state.catalog.lookup_bundle_id_name_only(value))
        {
            matches.push(found);
        } else if !identity.signing_identity.is_empty()
            && let Some(found) = state
                .catalog
                .lookup_bundle_id_name_only(&identity.signing_identity)
        {
            matches.push(found);
        }
        if matches.is_empty() {
            for (kind, value) in &identity.service_identifiers {
                if kind == "bundle_id" {
                    continue;
                }
                let mut all = state.catalog.lookup_service_identifier_all(kind, value);
                if let Some(mut first) = all.first().cloned() {
                    first.alternative_descriptions = all.len().saturating_sub(1);
                    first.alternative_text = all
                        .iter()
                        .skip(1)
                        .take(5)
                        .map(|item| {
                            let text = if item.description.is_empty() {
                                item.summary.clone()
                            } else {
                                item.description.clone()
                            };
                            format!("{}: {}", item.source_label, text)
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    all.clear();
                    if !matches
                        .iter()
                        .any(|existing: &CatalogMatch| existing.name == first.name)
                    {
                        matches.push(first);
                    }
                }
            }
        }
        if matches.is_empty()
            && let Some(found) =
                state
                    .catalog
                    .lookup_process_with_bundle_id(app_name, exe, bundle_id.as_deref())
        {
            matches.push(found);
        }
        if matches.is_empty()
            && !host.trim().is_empty()
            && host != "-"
            && let Some(found) = state.catalog.lookup_domain(host)
        {
            matches.push(found);
        }
    }

    let metadata_fallback = if !cloud_only && matches.is_empty() && overrides.is_empty() {
        uncataloged_process_metadata(state, exe)
    } else {
        None
    };

    presentation.has_match = !matches.is_empty();
    if let Some(first) = matches.first() {
        presentation.kind = first.kind.replace('_', " ");
        presentation.platform = first.platform.clone();
    } else {
        presentation.kind = "process".into();
        presentation.platform = current_platform().into();
    }
    let has_signature_warning = identity.enriched
        && matches.iter().any(|found| {
            (((cfg!(windows) && found.publisher == "Microsoft")
                || (cfg!(target_os = "macos") && found.publisher == "Apple"))
                && identity.publisher.is_empty())
                || (!found.publisher.is_empty()
                    && !identity.publisher.is_empty()
                    && !identity
                        .publisher
                        .to_lowercase()
                        .contains(&found.publisher.to_lowercase()))
        });
    if identity.unexpected_location || has_signature_warning {
        rows.push(detail_section("Warnings"));
    }
    if identity.unexpected_location {
        rows.push(detail_row(
            "Unexpected location",
            "This executable is not in the usual operating-system location",
        ));
    }
    for found in &matches {
        let vendor_signed_platform = (cfg!(windows) && found.publisher == "Microsoft")
            || (cfg!(target_os = "macos") && found.publisher == "Apple");
        if identity.enriched && vendor_signed_platform && identity.publisher.is_empty() {
            rows.push(detail_row(
                "Signature warning",
                "Signature missing, invalid, or unavailable for a vendor system binary",
            ));
        } else if identity.enriched
            && !found.publisher.is_empty()
            && !identity.publisher.is_empty()
            && !identity
                .publisher
                .to_lowercase()
                .contains(&found.publisher.to_lowercase())
        {
            rows.push(detail_row(
                "Publisher warning",
                &format!(
                    "Catalog expects {}; this item reports {}",
                    found.publisher, identity.publisher
                ),
            ));
        }
    }

    if matches.is_empty() {
        let port_only = remote_port != 0 && state.catalog.lookup_port(remote_port, proto).is_some();
        if !port_only {
            rows.push(detail_section("About this item"));
            rows.push(detail_row("Catalog", "No description in the catalog"));
        }
        append_local_system_rows(state, rows, &identity);
    } else {
        let multiple_services = matches.len() > 1;
        for found in &matches {
            rows.push(detail_section(if multiple_services {
                "About this service"
            } else {
                "About this item"
            }));
            append_match_rows(state, rows, found, &overrides, user_source);
        }
    }

    if let Some(metadata) = metadata_fallback.as_ref() {
        append_metadata_detail_rows(rows, metadata);
    }

    append_network_rows(state, rows, &matches, host, seen_hosts, remote_port, proto);

    if !matches.is_empty() || remote_port != 0 {
        rows.push(detail_section("Source and licence"));
        let mut attributions = Vec::new();
        for found in &matches {
            if !found.source_label.trim().is_empty() && !attributions.contains(&found.source_label)
            {
                attributions.push(found.source_label.clone());
            }
        }
        if attributions.is_empty() {
            attributions.push("User entry".to_string());
        }
        if remote_port != 0
            && let Some(port) = state.catalog.lookup_port(remote_port, proto)
            && !attributions.contains(&port.source_label)
        {
            attributions.push(format!("Ports: {}", port.source_label));
        }
        rows.push(detail_row("Information", &attributions.join("\n")));
    }
    presentation
}

fn append_metadata_detail_rows(rows: &mut Vec<DetailRow>, metadata: &app_metadata::AppMetadata) {
    rows.push(detail_section("About this app (from the app itself)"));
    if !metadata.display_name.is_empty() {
        rows.push(detail_row("Name (not verified)", &metadata.display_name));
    }
    if !metadata.publisher.is_empty() {
        rows.push(detail_row("Publisher (not verified)", &metadata.publisher));
    }
    if !metadata.version.is_empty() {
        rows.push(detail_row("Version (not verified)", &metadata.version));
    }
    if !metadata.description.is_empty() {
        rows.push(detail_row(
            "Description (not verified)",
            &metadata.description,
        ));
    }
    if !metadata.copyright.is_empty() {
        rows.push(detail_row("Copyright (not verified)", &metadata.copyright));
    }
    rows.push(detail_row(
        "Category hint (not verified)",
        &metadata.category_hint,
    ));
    rows.push(detail_row(
        "Source (not verified)",
        metadata_origin_label(metadata.origin),
    ));
}

fn metadata_origin_label(origin: app_metadata::AppMetadataOrigin) -> &'static str {
    match origin {
        app_metadata::AppMetadataOrigin::MacosPlist => "macOS Info.plist",
        app_metadata::AppMetadataOrigin::WindowsVersionInfo => "Windows version resource",
        app_metadata::AppMetadataOrigin::LinuxDesktop => "Linux desktop entry",
    }
}

fn append_match_rows(
    state: &AppState,
    rows: &mut Vec<DetailRow>,
    found: &CatalogMatch,
    overrides: &std::collections::HashMap<String, String>,
    user_source: bool,
) {
    if found.confidence == "probable" {
        rows.push(detail_row("Match confidence", "Matched by file name only"));
    }
    let value_for = |field: &str, original: &str| {
        overrides
            .get(field)
            .cloned()
            .unwrap_or_else(|| original.to_string())
    };
    let edited = |field: &str| {
        if overrides.contains_key(field) {
            " (edited by you)"
        } else {
            ""
        }
    };
    let display_name = value_for(
        "display_name",
        if found.display_name.is_empty() {
            &found.name
        } else {
            &found.display_name
        },
    );
    rows.push(detail_row(
        &format!("Display name{}", edited("display_name")),
        &display_name,
    ));
    rows.push(detail_row("Identifier", &found.name));
    let summary = value_for("summary", &found.summary);
    if !summary.trim().is_empty() {
        rows.push(detail_row(
            &format!("Summary{}", edited("summary")),
            &summary,
        ));
    }
    let description = value_for("description", &found.description);
    if !description.trim().is_empty() && description != summary {
        rows.push(detail_row(
            &format!("Description{}", edited("description")),
            &description,
        ));
    }
    if !found.publisher.is_empty() {
        rows.push(detail_row("Publisher", &found.publisher));
    }
    let category = value_for("category", &found.category);
    if !category.trim().is_empty() {
        rows.push(detail_row(
            &format!("Category{}", edited("category")),
            &category,
        ));
    }
    if !found.kind.is_empty() {
        rows.push(detail_row("Item kind", &found.kind.replace('_', " ")));
    }
    if !found.os_versions.is_empty() {
        rows.push(detail_row("Applies to", &found.os_versions));
    }
    if !found.default_startup.is_empty() {
        rows.push(detail_row("Default startup", &found.default_startup));
    }
    if !found.recommendation.is_empty() {
        rows.push(detail_row(
            "Vendor recommendation",
            &format!(
                "{}: {}",
                found.source_label.split(',').next().unwrap_or("Vendor"),
                found.recommendation
            ),
        ));
    }
    if found.alternative_descriptions != 0 {
        rows.push(detail_row(
            "Other descriptions",
            &format!(
                "{} additional source description(s):\n{}",
                found.alternative_descriptions, found.alternative_text
            ),
        ));
    }
    if !found.homepage_url.is_empty() {
        rows.push(detail_link_row(
            "Homepage",
            &found.homepage_url,
            &found.homepage_url,
        ));
    }
    let hosted_by = state.catalog.related_names(&found.name, "hosted_by");
    if !hosted_by.is_empty() {
        rows.push(detail_row("Hosted in / related", &hosted_by.join("\n")));
    }
    if !user_source {
        rows.push(detail_link_row(
            "Source",
            &found.source_label,
            &found.source_url,
        ));
        rows.push(detail_row("Licence", &found.licence));
        if !found.attribution.is_empty() {
            rows.push(detail_row("Attribution", &found.attribution));
        }
    }
}

fn append_local_system_rows(
    state: &AppState,
    rows: &mut Vec<DetailRow>,
    identity: &crate::identify::ItemIdentity,
) {
    if identity.service_identifiers.is_empty() && identity.exe_name.is_empty() {
        return;
    }
    let key = identity.strongest_key();
    let cached_local = state.userdb.local_cache(&key);
    let systemd_description = if identity.system_description.is_empty() {
        cached_local
            .as_ref()
            .map(|(value, _)| value.clone())
            .unwrap_or_default()
    } else {
        identity.system_description.clone()
    };
    let man_summary = if identity.manual_summary.is_empty() {
        cached_local
            .as_ref()
            .map(|(_, value)| value.clone())
            .unwrap_or_default()
    } else {
        identity.manual_summary.clone()
    };
    if identity.enriched
        && cached_local.is_none()
        && (!systemd_description.is_empty() || !man_summary.is_empty())
    {
        state
            .userdb
            .cache_local(&key, &systemd_description, &man_summary);
    }
    if systemd_description.is_empty()
        && man_summary.is_empty()
        && identity.package_summary.is_empty()
        && identity.desktop_comment.is_empty()
        && identity.desktop_name.is_empty()
        && identity.service_descriptions.is_empty()
        && identity.service_documentation.is_empty()
        && identity.service_file.is_empty()
        && identity.package.is_empty()
        && identity.signing_identity.is_empty()
    {
        return;
    }
    rows.push(detail_section("From this system"));
    if let Some((kind, unit)) = identity.service_identifiers.first() {
        rows.push(detail_row(
            if kind == "systemd_unit" {
                "systemd unit"
            } else {
                "Service"
            },
            unit,
        ));
        if kind == "systemd_unit" {
            if !identity.service_documentation.is_empty() {
                rows.push(detail_row("Documentation", &identity.service_documentation));
            }
            if !identity.service_file.is_empty() {
                rows.push(detail_row("Unit file", &identity.service_file));
            }
        }
    }
    if !identity.desktop_name.is_empty() {
        rows.push(detail_row("Desktop application", &identity.desktop_name));
    }
    if !identity.desktop_comment.is_empty() {
        rows.push(detail_row(
            "Application description",
            &identity.desktop_comment,
        ));
    }
    if !identity.package_summary.is_empty() && identity.package_summary != identity.desktop_comment
    {
        rows.push(detail_row("Package description", &identity.package_summary));
    }
    if !systemd_description.is_empty() {
        rows.push(detail_row("Unit description", &systemd_description));
    }
    for (service, description) in &identity.service_descriptions {
        rows.push(detail_row(&format!("{service} description"), description));
    }
    if !man_summary.is_empty() {
        rows.push(detail_row("Manual page", &man_summary));
    }
    if !identity.package.is_empty() {
        rows.push(detail_row("Package", &identity.package));
    }
    if !identity.signing_identity.is_empty() {
        rows.push(detail_row("Signing identity", &identity.signing_identity));
    }
}

fn append_network_rows(
    state: &AppState,
    rows: &mut Vec<DetailRow>,
    matches: &[CatalogMatch],
    host: &str,
    seen_hosts: &[String],
    remote_port: u16,
    proto: &str,
) {
    let host_normalized = crate::identify::normalize_domain(host);
    let mut known_domains = Vec::<String>::new();
    for found in matches {
        for domain in state.catalog.domains_for_entry(&found.name) {
            if !known_domains.contains(&domain) {
                known_domains.push(domain);
            }
        }
    }
    if !known_domains.is_empty() || (!host_normalized.is_empty() && host_normalized != "-") {
        rows.push(detail_section("Network details"));
    }
    if !known_domains.is_empty() {
        let normalized_seen = seen_hosts
            .iter()
            .map(|host| crate::identify::normalize_domain(host))
            .filter(|host| !host.is_empty() && host != "-")
            .collect::<Vec<_>>();
        let text = known_domains
            .iter()
            .take(12)
            .map(|domain| {
                if normalized_seen
                    .iter()
                    .any(|seen| seen == domain || seen.ends_with(&format!(".{domain}")))
                {
                    format!("{domain} (seen this session)")
                } else {
                    domain.clone()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        rows.push(detail_row("Known domains", &text));
        let mut unknown = Vec::new();
        for seen in normalized_seen
            .iter()
            .filter(|seen| *seen != &host_normalized || host_normalized.is_empty())
        {
            if seen.is_empty() || seen == "-" {
                continue;
            }
            let belongs_to_known = known_domains
                .iter()
                .any(|domain| seen == domain || seen.ends_with(&format!(".{domain}")));
            if !belongs_to_known
                && !unknown
                    .iter()
                    .any(|(existing, _): &(String, String)| existing == seen)
            {
                let label = if let Some(other) = state.catalog.lookup_domain(seen) {
                    format!(
                        "{seen} belongs to {}",
                        if other.display_name.is_empty() {
                            other.name
                        } else {
                            other.display_name
                        }
                    )
                } else {
                    seen.clone()
                };
                unknown.push((seen.clone(), label));
            }
        }
        if !host_normalized.is_empty() && host_normalized != "-" {
            let belongs_to_known = known_domains.iter().any(|domain| {
                host_normalized == *domain || host_normalized.ends_with(&format!(".{domain}"))
            });
            if !belongs_to_known
                && !unknown
                    .iter()
                    .any(|(existing, _)| existing == &host_normalized)
            {
                let label = if let Some(other) = state.catalog.lookup_domain(&host_normalized) {
                    format!(
                        "{host_normalized} belongs to {}",
                        if other.display_name.is_empty() {
                            other.name
                        } else {
                            other.display_name
                        }
                    )
                } else {
                    host_normalized.clone()
                };
                unknown.push((host_normalized.clone(), label));
            }
        }
        if !unknown.is_empty() {
            rows.push(detail_row(
                "Not in catalog entry",
                &unknown
                    .into_iter()
                    .take(8)
                    .map(|(_, label)| label)
                    .collect::<Vec<_>>()
                    .join("\n"),
            ));
        }
    }
    if remote_port != 0
        && let Some(port) = state.catalog.lookup_port(remote_port, proto)
    {
        rows.push(detail_section("Port information"));
        rows.push(detail_row(
            "IANA service",
            &format!(
                "{}/{} — {}",
                remote_port,
                proto.to_lowercase(),
                if port.display_name.is_empty() {
                    port.name.clone()
                } else {
                    port.display_name.clone()
                }
            ),
        ));
        if !port.summary.is_empty() {
            rows.push(detail_row("Description", &port.summary));
        }
        if !port.description.is_empty() && port.description != port.summary {
            rows.push(detail_row("Details", &port.description));
        }
        rows.push(detail_link_row(
            "Source",
            &port.source_label,
            &port.source_url,
        ));
    }
}

fn set_catalog_panel_state(
    app: &AppWindow,
    catalog_rows: &CatalogPresentation,
    context_kind: &str,
) {
    app.set_details_item_key(catalog_rows.item_key.clone().into());
    app.set_details_identifiers(catalog_rows.identifiers.clone().into());
    app.set_details_note(catalog_rows.note.clone().into());
    app.set_details_has_match(catalog_rows.has_match);
    app.set_details_has_overrides(catalog_rows.has_overrides);
    app.set_details_context_kind(context_kind.into());
    app.set_details_kind(catalog_rows.kind.clone().into());
    app.set_details_platform(catalog_rows.platform.clone().into());
    app.set_details_edit_display_name(catalog_rows.edit_display_name.clone().into());
    app.set_details_edit_category(catalog_rows.edit_category.clone().into());
    app.set_details_edit_summary(catalog_rows.edit_summary.clone().into());
    app.set_details_edit_description(catalog_rows.edit_description.clone().into());
    app.set_details_custom_display_name("".into());
    app.set_details_custom_summary("".into());
    app.set_details_custom_description("".into());
}

fn clear_catalog_panel_state(app: &AppWindow) {
    app.set_details_item_key("".into());
    app.set_details_identifiers("".into());
    app.set_details_note("".into());
    app.set_details_has_match(false);
    app.set_details_has_overrides(false);
    app.set_details_context_kind("".into());
    app.set_details_protection_visible(false);
    app.set_details_protection_verdict("".into());
    app.set_details_score_visible(false);
    app.set_details_score_decision(-1);
    app.set_details_score_assistant_visible(false);
    app.set_details_score_assistant_case_id("".into());
    app.set_details_score_mark_choice_open(false);
    app.set_details_show_domain_action(false);
    app.set_details_rule_choice_open(false);
    app.set_details_kind("".into());
    app.set_details_platform("".into());
    app.set_details_edit_open(false);
    app.set_network_device_edit_open(false);
    app.set_network_device_forwarding_available(false);
}

/// Correlate a socket-table row with a recorded daemon TLS decision. The
/// daemon keys records by canonical remote `ip:port` when it knows it and by
/// CONNECT/SNI host otherwise.
fn tls_flow_decision_matches(conn: &Connection, flow: &snm_core::TlsFlowDecision) -> bool {
    if !flow.remote.is_empty()
        && let Ok(addr) = flow.remote.parse::<std::net::SocketAddr>()
    {
        return conn.remote_port == addr.port() && conn.remote_ip == addr.ip().to_string();
    }
    !flow.host.is_empty()
        && conn.remote_port == flow.port
        && crate::identify::normalize_domain(&conn.remote_host) == flow.host
}

/// Real per-connection TLS inspection state for the detail sidebar. Only
/// decisions recorded by the daemon are reported as inspected/blocked/passed
/// through; everything else is an honest scope/platform/unknown statement.
fn connection_tls_text(conn: &Connection, status: Option<&TlsInspectionStatus>) -> String {
    let Some(status) = status else {
        return "Unknown — TLS inspection status is unavailable".into();
    };
    if !status.implementation_available {
        return "Unavailable — the connected daemon was built without TLS inspection".into();
    }
    if !status.enabled {
        return "Not inspected — TLS inspection is off".into();
    }
    if conn.proto.eq_ignore_ascii_case("udp") {
        return if status.config.quic_mode == snm_core::TlsQuicMode::Block {
            "Not decrypted — the scoped QUIC/HTTP3 gate only reads the Initial SNI; UDP payloads are never intercepted"
                .into()
        } else {
            "Not inspected — TLS inspection applies to TCP only".into()
        };
    }
    if conn.remote_port == 0 || conn.remote_ip.is_empty() {
        return "Not inspected — no remote endpoint (listener or unconnected socket)".into();
    }
    if !status.proxy_running {
        return "Not inspected — TLS inspection is enabled but the proxy is not running".into();
    }
    if let Some(flow) = status
        .recent_flows
        .iter()
        .find(|flow| tls_flow_decision_matches(conn, flow))
    {
        return match flow.state.as_str() {
            "inspected" => {
                if flow.detail.is_empty() {
                    "Inspected by Space Net Monitor".into()
                } else {
                    format!("Inspected by Space Net Monitor ({})", flow.detail)
                }
            }
            "blocked" => {
                if flow.detail.is_empty() {
                    "Blocked by TLS inspection".into()
                } else {
                    format!("Blocked — {}", flow.detail)
                }
            }
            _ => {
                if flow.detail.is_empty() {
                    "Passed through uninspected".into()
                } else {
                    format!("Passed through — {}", flow.detail)
                }
            }
        };
    }
    // No recorded decision: report what the configured scope says, marked
    // clearly as configuration rather than an observed outcome.
    let normalized = crate::identify::normalize_domain(&conn.remote_host);
    let host = if normalized.is_empty() || normalized == "-" {
        conn.remote_ip.clone()
    } else {
        normalized
    };
    let application = (!conn.exe.is_empty()).then(|| snm_core::TlsApplicationIdentity {
        executable_path: conn.exe.clone(),
        ..Default::default()
    });
    let action = snm_core::tls_scope_action(
        &status.config,
        &host,
        conn.remote_port,
        application.as_ref(),
    );
    match action {
        snm_core::TlsInspectionAction::Block => {
            "Not inspected — a block-scope TLS entry covers this destination; no decision was recorded"
                .into()
        }
        snm_core::TlsInspectionAction::Inspect => {
            if snm_core::tls_never_intercept_matches(
                &host,
                &status.config.effective_never_intercept(),
            ) {
                "Passed through — never-intercept list".into()
            } else if !cfg!(target_os = "linux") {
                "In inspect scope — transparent redirection is unsupported on this platform; only explicit CONNECT-proxy connections are inspected"
                    .into()
            } else if !status.transparent_active {
                "In inspect scope — no recorded decision; only explicit CONNECT-proxy connections are inspected"
                    .into()
            } else {
                "In inspect scope — no recorded decision (flow may predate tracking or use another path)"
                    .into()
            }
        }
        snm_core::TlsInspectionAction::PassThrough => {
            "Not in TLS inspection scope — pass-through".into()
        }
    }
}

fn connection_protection_rows(
    conn: &Connection,
    security_indicator: Option<&crate::security::BlacklistMatch>,
) -> Vec<DetailRow> {
    let mut rows = vec![detail_section("Protection")];
    let firewall = firewall_ui::last_firewall_status();
    let adblock = LAST_ADBLOCK_STATUS
        .lock()
        .ok()
        .and_then(|cached| cached.clone());
    let normalized_host = crate::identify::normalize_domain(&conn.remote_host);
    let dns_query = adblock.as_ref().and_then(|status| {
        if normalized_host.is_empty() || normalized_host == "-" {
            None
        } else {
            status
                .recent_queries
                .iter()
                .rev()
                .find(|query| crate::identify::normalize_domain(&query.name) == normalized_host)
        }
    });
    let dns_blocked = dns_query.is_some_and(|query| query.result == "blocked");

    let mut verdict = "Not enforced".to_string();
    let mut decided_by = "No enforcement decision is available".to_string();
    let mut rule_count = 0_usize;
    let mut blocked_attempts = 0_u64;
    let mut last_blocked_unix_ms = 0_u64;

    if let Some(status) = firewall.as_ref() {
        blocked_attempts = status
            .blocked
            .iter()
            .filter(|event| {
                event.destination == conn.remote_ip
                    && (conn.remote_port == 0 || event.destination_port == Some(conn.remote_port))
            })
            .map(|event| {
                last_blocked_unix_ms = last_blocked_unix_ms.max(event.time_unix_ms);
                u64::from(event.count)
            })
            .sum();
        if !status.enabled {
            verdict = "Not enforced".into();
            decided_by = "Firewall enforcement is off".into();
        } else {
            let enabled_groups = status
                .rule_groups
                .iter()
                .filter(|group| group.enabled)
                .map(|group| group.name.clone())
                .collect::<HashSet<_>>();
            rule_count = status
                .rules
                .iter()
                .filter(|rule| enabled_groups.contains(&rule.group))
                .filter(|rule| connection_firewall_rule_matches(rule, conn))
                .count();
            let threat_sources = firewall_ui::last_threat_indicator_sources();
            if let Some(event) = firewall_ui::exact_blocked_event_for_connection(status, conn) {
                verdict = "Blocked".into();
                decided_by =
                    firewall_ui::blocked_decision_explanation(status, event, &threat_sources);
            } else if let Some(essential) = firewall_ui::protected_essential_decision(status, conn)
            {
                verdict = "Allowed".into();
                decided_by = essential;
            } else {
                verdict = if status.active {
                    "Allowed"
                } else {
                    "Not enforced"
                }
                .into();
                decided_by = format!(
                    "unknown; no exact enforcement decision evidence is available for this live socket. Compatible configured rule(s): {rule_count}, but configuration alone is not decision evidence"
                );
            }
        }
    }

    if dns_blocked {
        verdict = "Blocked".into();
        if let Some(query) = dns_query {
            decided_by = query
                .list_id
                .and_then(|id| {
                    adblock.as_ref().and_then(|status| {
                        status
                            .lists
                            .iter()
                            .find(|list| list.list_id == id)
                            .map(|list| {
                                format!(
                                    "adblock DNS block by list \"{}\" ({}){}",
                                    list.name,
                                    list.category,
                                    query
                                        .matched_pattern
                                        .as_ref()
                                        .map(|pattern| format!(", matched pattern {pattern}"))
                                        .unwrap_or_default()
                                )
                            })
                    })
                })
                .unwrap_or_else(|| {
                    "adblock DNS block (exact list unavailable in the resolver evidence)".into()
                });
        } else {
            decided_by = "adblock DNS block (no exact resolver query evidence is available)".into();
        }
    }
    if security_indicator.is_some() && matches!(verdict.as_str(), "Allowed" | "Not enforced") {
        verdict = "Listed".into();
    }

    rows.push(detail_row("Verdict", &verdict));
    rows.push(detail_row("Path", "Local"));
    rows.push(detail_row(
        "TLS",
        &connection_tls_text(conn, firewall_ui::last_tls_status().as_ref()),
    ));
    rows.push(detail_row("Decided by", &decided_by));
    let mut listed_entries = Vec::new();
    if let Some(query) = dns_query {
        let category = query
            .list_id
            .and_then(|list_id| {
                adblock.as_ref().and_then(|status| {
                    status
                        .lists
                        .iter()
                        .find(|list| list.list_id == list_id)
                        .map(|list| list.category.as_str())
                })
            })
            .unwrap_or("adblock");
        let listed = match (&query.matched_pattern, query.list_id) {
            (Some(pattern), Some(list)) => {
                format!("{pattern} in adblock list {list} ({category})")
            }
            (Some(pattern), None) => format!("{pattern} in adblock data ({category})"),
            (None, Some(list)) => format!("adblock list {list} ({category})"),
            _ => "no adblock list match".into(),
        };
        listed_entries.push(listed);
    }
    if let Some(indicator) = security_indicator {
        let source_lower = indicator.source.to_lowercase();
        let category = if source_lower.contains("phish") {
            "phishing"
        } else if source_lower.contains("malware") || source_lower.contains("feodo") {
            "malware"
        } else if source_lower.contains("track") {
            "tracker"
        } else if source_lower.contains("ad") {
            "ad"
        } else {
            "threat intelligence"
        };
        listed_entries.push(format!(
            "{} {} in {} ({category})",
            indicator.kind, indicator.value, indicator.source
        ));
    }
    if !listed_entries.is_empty() {
        rows.push(detail_row("Listed in", &listed_entries.join("\n")));
    }
    rows.push(detail_link_row(
        "Rules for this destination",
        &rule_count.to_string(),
        "spacenetmon://firewall/rules/destination",
    ));
    rows.push(detail_row("Direction", "Outbound"));
    let blocked_text = if blocked_attempts == 0 {
        "0".into()
    } else {
        format!(
            "{} · last {}",
            blocked_attempts,
            format_unix_time((last_blocked_unix_ms / 1000) as i64)
        )
    };
    rows.push(detail_row("Blocked attempts", &blocked_text));
    let dns_text = if let Some(query) = dns_query {
        let upstream = adblock
            .as_ref()
            .map(|status| {
                if status.encrypted_dns.enabled {
                    format!(
                        "; encrypted DNS {} via {}",
                        status.encrypted_dns_status.last_protocol,
                        if status.encrypted_dns_status.last_server.is_empty() {
                            "configured upstream"
                        } else {
                            status.encrypted_dns_status.last_server.as_str()
                        }
                    )
                } else {
                    "; plaintext upstream".into()
                }
            })
            .unwrap_or_default();
        format!("{} by the local resolver{upstream}", query.result)
    } else {
        "No recent local resolver log entry for this name".into()
    };
    rows.push(detail_row("DNS", &dns_text));
    if let Ok(prompts) = LAST_FIREWALL_PROMPTS.lock()
        && let Some(prompt) = prompts.iter().find(|prompt| {
            (prompt.destination == conn.remote_ip || prompt.destination == conn.remote_host)
                && (conn.remote_port == 0 || prompt.destination_port == Some(conn.remote_port))
                && prompt.protocol == conn.proto
        })
    {
        let remaining = prompt.expires_unix_ms.saturating_sub(epoch_millis()) / 1000;
        rows.push(detail_row(
            "Waiting",
            &format!("firewall prompt; {remaining}s before fallback"),
        ));
    }
    rows
}

fn detail_row_value(rows: &[DetailRow], label: &str) -> String {
    rows.iter()
        .find(|row| !row.is_section && row.label.as_str() == label)
        .map(|row| row.value.to_string().replace('\n', " "))
        .unwrap_or_default()
}

fn firewall_rule_matches_application(
    rule: &snm_core::FirewallRule,
    app_name: &str,
    executables: &[String],
) -> bool {
    let Some(program) = rule.program.as_deref() else {
        return false;
    };
    let program_name = std::path::Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(program);
    executables.iter().any(|exe| exe == program)
        || program_name.eq_ignore_ascii_case(app_name)
        || program.eq_ignore_ascii_case(app_name)
}

fn sha256_file_text(path: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(snm_core::hex_lower(hasher.finalize()))
}

fn inbound_service_allows_port(
    service: &snm_core::InboundService,
    port: u16,
    protocol: &str,
) -> bool {
    service.enabled
        && (service.protocol == protocol
            || service.protocol == "tcp_udp" && matches!(protocol, "tcp" | "udp"))
        && service
            .ports
            .iter()
            .any(|range| range.start <= port && port <= range.end)
}

fn app_protection_rows(conns: &[Connection]) -> (Vec<DetailRow>, String) {
    let app_name = conns
        .first()
        .map(|conn| conn.app.as_str())
        .unwrap_or_default();
    let mut executables = conns
        .iter()
        .map(|conn| conn.exe.clone())
        .filter(|exe| !exe.is_empty())
        .collect::<Vec<_>>();
    executables.sort();
    executables.dedup();
    let pids = conns
        .iter()
        .map(|conn| conn.pid)
        .filter(|pid| *pid != 0)
        .collect::<HashSet<_>>();

    // Preserve the per-endpoint aggregate verdict for the header badge. The
    // rows themselves follow the application-specific requirement layout.
    let per_connection = conns
        .iter()
        .map(|conn| connection_protection_rows(conn, None))
        .collect::<Vec<_>>();
    let mut verdict_counts: BTreeMap<String, usize> = BTreeMap::new();
    for rows in &per_connection {
        let verdict = detail_row_value(rows, "Verdict");
        if !verdict.is_empty() {
            *verdict_counts.entry(verdict).or_insert(0) += 1;
        }
    }
    let badge = if verdict_counts.contains_key("Blocked") {
        "Blocked"
    } else if verdict_counts.contains_key("Ask") {
        "Ask"
    } else if verdict_counts.contains_key("Allowed") {
        "Allowed"
    } else {
        "Not enforced"
    }
    .to_string();

    let firewall = firewall_ui::last_firewall_status();
    let (rule_total, rule_enabled) = firewall
        .as_ref()
        .map(|status| {
            let matching = status
                .rules
                .iter()
                .filter(|rule| firewall_rule_matches_application(rule, app_name, &executables))
                .collect::<Vec<_>>();
            (
                matching.len(),
                matching.iter().filter(|rule| rule.enabled).count(),
            )
        })
        .unwrap_or((0, 0));

    let listen_sockets = LAST_FIREWALL_LISTEN_SOCKETS
        .lock()
        .map(|sockets| {
            sockets
                .iter()
                .filter(|socket| {
                    pids.contains(&socket.pid)
                        || socket.process_name == app_name
                        || executables.iter().any(|exe| exe == &socket.process_path)
                })
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let inbound_text = if listen_sockets.is_empty() {
        "No listening ports observed for this application".to_string()
    } else if let Some(status) = firewall.as_ref() {
        let mut lines = listen_sockets
            .iter()
            .take(8)
            .map(|socket| {
                let Some((protocol, port_text)) = socket.key.split_once(':') else {
                    return format!("{} · policy unknown", socket.endpoint);
                };
                let Ok(port) = port_text.parse::<u16>() else {
                    return format!("{} · policy unknown", socket.endpoint);
                };
                let allowed = if status.input_policy == "allow_all" {
                    true
                } else {
                    status
                        .inbound_services
                        .iter()
                        .any(|service| inbound_service_allows_port(service, port, protocol))
                };
                format!(
                    "{} · {} by input policy{}",
                    socket.endpoint,
                    if allowed { "allowed" } else { "not allowed" },
                    if allowed { "" } else { "; use Allow inbound" }
                )
            })
            .collect::<Vec<_>>();
        if listen_sockets.len() > 8 {
            lines.push(format!("… {} more", listen_sockets.len() - 8));
        }
        lines.join("\n")
    } else {
        "Firewall daemon unavailable; inbound policy cannot be evaluated".to_string()
    };

    let today_start = (epoch_millis() / 86_400_000) * 86_400_000;
    let mut recent_blocked = firewall
        .as_ref()
        .map(|status| {
            status
                .blocked
                .iter()
                .filter(|event| {
                    event.process_name == app_name
                        || event
                            .process_path
                            .as_ref()
                            .is_some_and(|path| executables.iter().any(|exe| exe == path))
                })
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    recent_blocked.sort_by_key(|event| event.time_unix_ms);
    recent_blocked.reverse();
    let blocked_today_count = recent_blocked
        .iter()
        .filter(|event| event.time_unix_ms >= today_start)
        .map(|event| u64::from(event.count))
        .sum::<u64>();
    let blocked_today = format!(
        "{blocked_today_count} outbound block(s); DNS blocks cannot currently be attributed to an application"
    );

    let executable_pin = firewall
        .as_ref()
        .map(|status| {
            let pinned = status
                .rules
                .iter()
                .filter(|rule| firewall_rule_matches_application(rule, app_name, &executables))
                .filter_map(|rule| rule.program_sha256.as_deref())
                .collect::<Vec<_>>();
            if pinned.is_empty() {
                "not pinned".to_string()
            } else if let Some(hash) = executables.first().and_then(|exe| sha256_file_text(exe)) {
                if pinned.iter().any(|pinned| *pinned == hash) {
                    "unchanged".to_string()
                } else {
                    "changed since the pinned rule was created".to_string()
                }
            } else {
                "pinned, but the current executable hash is unavailable".to_string()
            }
        })
        .unwrap_or_else(|| "unknown; firewall daemon unavailable".to_string());

    let recent_decisions = if recent_blocked.is_empty() {
        "No recorded decisions yet; successful allows are not currently kept as decision history"
            .to_string()
    } else {
        let threat_sources = firewall_ui::last_threat_indicator_sources();
        recent_blocked
            .iter()
            .take(5)
            .map(|event| {
                format!(
                    "{} · blocked · {}:{} {} · decided by {}",
                    format_unix_time((event.time_unix_ms / 1000) as i64),
                    event.destination,
                    event.destination_port.unwrap_or(0),
                    event.protocol,
                    firewall
                        .as_ref()
                        .map(|status| {
                            firewall_ui::blocked_decision_explanation(
                                status,
                                event,
                                &threat_sources,
                            )
                        })
                        .unwrap_or_else(|| {
                            "unknown; firewall status is unavailable".to_string()
                        }),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let inbound_allow_key = firewall.as_ref().and_then(|status| {
        listen_sockets.iter().find_map(|socket| {
            let (protocol, port_text) = socket.key.split_once(':')?;
            let port = port_text.parse::<u16>().ok()?;
            let allowed = if status.input_policy == "allow_all" {
                true
            } else {
                status
                    .inbound_services
                    .iter()
                    .any(|service| inbound_service_allows_port(service, port, protocol))
            };
            (!allowed).then(|| socket.key.clone())
        })
    });
    let inbound_row = if let Some(key) = inbound_allow_key {
        let mut row = detail_link_row(
            "Inbound",
            &inbound_text,
            &format!("spacenetmon://firewall/inbound/allow/{key}"),
        );
        row.action_label = "allow".into();
        row
    } else {
        detail_row("Inbound", &inbound_text)
    };
    let rows = vec![
        detail_section("Protection"),
        detail_link_row(
            "Rules",
            &if firewall.is_some() {
                format!(
                    "{rule_enabled} enabled / {rule_total} total application-scoped rules; destination-only rules are not counted"
                )
            } else {
                "unknown; firewall daemon unavailable".into()
            },
            "spacenetmon://firewall/rules/application",
        ),
        inbound_row,
        detail_row("Blocked today", &blocked_today),
        detail_row("Executable pin", &executable_pin),
        detail_row("Recent decisions", &recent_decisions),
    ];
    (rows, badge)
}

#[allow(clippy::too_many_arguments)]
fn show_connection_details(
    app: &AppWindow,
    conn: &Connection,
    icon: slint::Image,
    geo: crate::geo::GeoInfo,
    capture_bytes: crate::capture::ByteCounts,
    capture_metadata: crate::capture::FlowMetadata,
    observation: ConnectionObservation,
    catalog_rows: CatalogPresentation,
    security_indicator: Option<crate::security::BlacklistMatch>,
    score_details: ScoreDetailsPresentation,
) {
    let scope = if conn.is_local {
        "local/private network"
    } else {
        "remote/public network"
    };
    let service = if conn.service.is_empty() {
        "unidentified".to_string()
    } else {
        conn.service.clone()
    };
    let mut rows = vec![
        detail_section("Process"),
        detail_row("Application", &conn.app),
        detail_row("PID", &conn.pid.to_string()),
        detail_row("Executable", &conn.exe),
    ];
    set_catalog_panel_state(app, &catalog_rows, "connection");
    rows.extend(vec![
        detail_section("Connection"),
        detail_row("Protocol", &conn.proto),
        detail_row("State", &conn.state),
        detail_row("Local", &format!("{}:{}", conn.local_ip, conn.local_port)),
        detail_row("First seen", &observation.first_seen),
        detail_row("Last seen", &observation.last_seen),
        detail_section("Remote endpoint"),
        detail_row("Hostname", &conn.remote_host),
        detail_row("IP address", &conn.remote_ip),
        detail_row(
            "Country",
            format!("{} {}", geo.country_code, geo.country_name).trim(),
        ),
        detail_row("ASN", &geo.asn_org),
        detail_row("Port", &conn.remote_port.to_string()),
        detail_section("Service"),
        detail_row("Name", &service),
        detail_row("Category", &conn.service_category),
        detail_row("Network scope", scope),
        detail_section("Captured network data"),
        detail_row("Measurement", &observation.measurement),
        detail_row(
            "Download",
            &if observation.measurement.starts_with("socket table only") {
                "not measured".to_string()
            } else {
                fmt_volume(capture_bytes.rx as f64)
            },
        ),
        detail_row(
            "Upload",
            &if observation.measurement.starts_with("socket table only") {
                "not measured".to_string()
            } else {
                fmt_volume(capture_bytes.tx as f64)
            },
        ),
        detail_row("Capture minutes", &observation.active_minutes.to_string()),
    ]);
    let score_attention_first = score_details.attention_first;
    let score_row_count = score_details.rows.len();
    app.set_details_score_visible(score_details.score_visible);
    app.set_details_score_decision(score_details.decision);
    app.set_details_score_assistant_visible(!score_details.assistant_case_id.is_empty());
    app.set_details_score_assistant_case_id(score_details.assistant_case_id.clone().into());
    if score_attention_first {
        rows.splice(0..0, score_details.rows.clone());
    } else if let Some(position) = rows
        .iter()
        .position(|row| row.is_section && row.label.as_str() == "Captured network data")
    {
        rows.splice(position..position, score_details.rows.clone());
    } else {
        rows.extend(score_details.rows.clone());
    }
    let protection_rows = connection_protection_rows(conn, security_indicator.as_ref());
    let protection_verdict = protection_rows
        .iter()
        .find(|row| !row.is_section && row.label.as_str() == "Verdict")
        .map(|row| row.value.to_string())
        .unwrap_or_default();
    app.set_details_protection_visible(cfg!(any(target_os = "linux", target_os = "windows")));
    app.set_details_protection_verdict(protection_verdict.clone().into());
    app.set_details_show_domain_action(
        !conn.remote_host.is_empty()
            && conn.remote_host != "-"
            && conn.remote_host.parse::<std::net::IpAddr>().is_err(),
    );
    let protection_first = matches!(protection_verdict.as_str(), "Blocked" | "Listed");
    if protection_first {
        if score_attention_first {
            rows.splice(score_row_count..score_row_count, protection_rows);
        } else {
            rows.splice(0..0, protection_rows);
        }
    } else if let Some(position) = rows
        .iter()
        .position(|row| row.is_section && row.label.as_str() == "Captured network data")
    {
        rows.splice(position..position, protection_rows);
    } else {
        rows.extend(protection_rows);
    }
    if !capture_metadata.tls_sni.is_empty()
        || !capture_metadata.http_host.is_empty()
        || !capture_metadata.user_agent.is_empty()
    {
        rows.push(detail_section("Observed connection metadata"));
        rows.push(detail_row("TLS server name", &capture_metadata.tls_sni));
        rows.push(detail_row("HTTP host", &capture_metadata.http_host));
        rows.push(detail_row("User-Agent", &capture_metadata.user_agent));
    }
    rows.extend(catalog_rows.rows);
    app.set_details_title(conn.app.clone().into());
    app.set_details_subtitle(conn.endpoint_label().into());
    app.set_details_stat_left_label("Protocol".into());
    app.set_details_stat_left_value(conn.proto.clone().into());
    app.set_details_stat_right_label("State".into());
    app.set_details_stat_right_value(conn.state.clone().into());
    set_model(app, "detail_rows", rows, AppWindow::set_detail_rows);
    app.set_details_icon(icon);
    app.set_details_visible(true);
}

fn compact_middle_text(value: &str, max_chars: usize) -> String {
    let chars = value.chars().collect::<Vec<_>>();
    if chars.len() <= max_chars || max_chars < 8 {
        return value.to_string();
    }
    let left = (max_chars - 1) / 2;
    let right = max_chars - 1 - left;
    format!(
        "{}…{}",
        chars[..left].iter().collect::<String>(),
        chars[chars.len() - right..].iter().collect::<String>()
    )
}

fn show_app_details(app: &AppWindow, state: &mut AppState, app_name: &str, icon: slint::Image) {
    let conns = if let Some(keys) = state.cloud_apps.get(app_name) {
        keys.iter()
            .filter_map(|key| state.rows.get(key).cloned())
            .collect::<Vec<_>>()
    } else {
        state
            .rows
            .values()
            .filter(|conn| conn.app == app_name)
            .cloned()
            .collect::<Vec<_>>()
    };
    let mut pids = conns
        .iter()
        .map(|conn| conn.pid)
        .filter(|pid| *pid != 0)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    pids.sort_unstable();
    let pids = pids
        .into_iter()
        .map(|pid| pid.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let exes = conns
        .iter()
        .map(|conn| conn.exe.as_str())
        .filter(|exe| !exe.is_empty())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join("\n");
    let destinations_vec = conns
        .iter()
        .filter(|conn| !conn.remote_ip.is_empty())
        .map(|conn| format!("{} ({})", conn.remote_host, conn.remote_ip))
        .collect::<HashSet<_>>()
        .into_iter()
        .take(12)
        .collect::<Vec<_>>();
    let destinations = destinations_vec.join("\n");
    let mut port_numbers = conns
        .iter()
        .filter(|conn| conn.remote_port != 0)
        .map(|conn| conn.remote_port)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    port_numbers.sort_unstable();
    let ports = port_numbers
        .into_iter()
        .map(|port| port.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let services = conns
        .iter()
        .filter(|conn| !conn.service.is_empty())
        .map(|conn| conn.service.as_str())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ");
    let executable = exes.lines().next().unwrap_or("");
    let (exact_flows, active_capture_minutes, tls_names, http_hosts, user_agents, capture_status) = {
        let capture = state
            .capture_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut tls_names = Vec::new();
        let mut http_hosts = Vec::new();
        let mut user_agents = Vec::new();
        let mut exact_flows = 0usize;
        let mut active_capture_minutes = 0usize;
        for conn in &conns {
            exact_flows += usize::from(capture.conn_bytes.contains_key(&conn.key));
            active_capture_minutes += capture
                .conn_minute_activity
                .peek(&conn.key)
                .map(|minutes| minutes.len())
                .unwrap_or(0);
            if let Some(metadata) = capture.conn_metadata.peek(&conn.key) {
                for (target, value) in [
                    (&mut tls_names, &metadata.tls_sni),
                    (&mut http_hosts, &metadata.http_host),
                    (&mut user_agents, &metadata.user_agent),
                ] {
                    if !value.is_empty() && !target.contains(value) {
                        target.push(value.clone());
                    }
                }
            }
        }
        tls_names.sort();
        http_hosts.sort();
        user_agents.sort();
        (
            exact_flows,
            active_capture_minutes,
            tls_names,
            http_hosts,
            user_agents,
            capture.status.clone(),
        )
    };
    let mut local_endpoints = conns
        .iter()
        .filter(|conn| conn.local_port != 0)
        .map(|conn| format!("{}:{}", conn.local_ip, conn.local_port))
        .collect::<Vec<_>>();
    local_endpoints.sort();
    local_endpoints.dedup();
    let mut states = conns
        .iter()
        .map(|conn| conn.state.clone())
        .filter(|state| !state.is_empty())
        .collect::<Vec<_>>();
    states.sort();
    states.dedup();
    let activity_times = conns
        .iter()
        .filter_map(|conn| state.activity.peek(&conn.key))
        .flat_map(|activity| {
            [
                instant_to_unix(activity.first_seen),
                instant_to_unix(activity.last_seen),
            ]
        })
        .collect::<Vec<_>>();
    let first_seen = activity_times.iter().min().copied().unwrap_or(0);
    let last_seen = activity_times.iter().max().copied().unwrap_or(0);
    let mut rows = vec![
        detail_section("Process"),
        detail_row("Application", app_name),
        detail_row("Connections", &conns.len().to_string()),
        detail_row("PIDs", &pids),
        detail_row("Executable", &exes),
        detail_section("Endpoints"),
        detail_row("Destinations", &destinations),
        detail_row("Remote ports", &ports),
        detail_row(
            "Local endpoints",
            &local_endpoints
                .iter()
                .take(10)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        detail_row("Connection states", &states.join(", ")),
        detail_section("Services"),
        detail_row("Names", &services),
    ];
    rows.extend(score_details_for_app(
        state,
        &conns,
        app.get_current_tab(),
        app.window().is_visible(),
    ));
    let (app_protection_rows, app_protection_verdict) = app_protection_rows(&conns);
    if let Some(position) = rows
        .iter()
        .position(|row| row.is_section && row.label.as_str() == "Endpoints")
    {
        rows.splice(position..position, app_protection_rows);
    } else {
        rows.extend(app_protection_rows);
    }
    rows.push(detail_section("Captured network data"));
    rows.push(detail_row(
        "Measurement",
        &if exact_flows == 0 {
            "socket table only; exact per-flow byte volumes are unavailable".to_string()
        } else {
            format!(
                "exact packet capture for {exact_flows} of {} observed sockets",
                conns.len()
            )
        },
    ));
    if exact_flows == 0 && !capture_status.is_empty() {
        rows.push(detail_row("Capture status", &capture_status));
    }
    let app_capture_bytes = lookup_app_capture_bytes(state, app_name);
    rows.push(detail_row(
        "Download",
        &if exact_flows == 0 {
            "not measured".to_string()
        } else {
            fmt_volume(app_capture_bytes.rx as f64)
        },
    ));
    rows.push(detail_row(
        "Upload",
        &if exact_flows == 0 {
            "not measured".to_string()
        } else {
            fmt_volume(app_capture_bytes.tx as f64)
        },
    ));
    rows.push(detail_row(
        "Capture minutes",
        &active_capture_minutes.to_string(),
    ));
    rows.push(detail_row("First seen", &format_unix_time(first_seen)));
    rows.push(detail_row("Last seen", &format_unix_time(last_seen)));
    if !tls_names.is_empty() {
        rows.push(detail_row(
            "TLS server names",
            &tls_names
                .into_iter()
                .take(10)
                .collect::<Vec<_>>()
                .join("\n"),
        ));
    }
    if !http_hosts.is_empty() {
        rows.push(detail_row(
            "HTTP hosts",
            &http_hosts
                .into_iter()
                .take(10)
                .collect::<Vec<_>>()
                .join("\n"),
        ));
    }
    if !user_agents.is_empty() {
        rows.push(detail_row(
            "User agents",
            &user_agents
                .into_iter()
                .take(5)
                .collect::<Vec<_>>()
                .join("\n"),
        ));
    }
    if let Some(conn) = conns.first() {
        let cloud_item = state.cloud_apps.contains_key(app_name);
        let seen_hosts = conns
            .iter()
            .map(|item| item.remote_host.clone())
            .filter(|host| !host.is_empty() && host != "-")
            .collect::<Vec<_>>();
        let mut catalog_rows = if cloud_item {
            catalog_detail_rows(
                state,
                app_name,
                "",
                0,
                &conn.remote_host,
                &seen_hosts,
                conn.remote_port,
                &conn.proto,
            )
        } else {
            catalog_detail_rows(state, app_name, &conn.exe, conn.pid, "", &seen_hosts, 0, "")
        };
        let mut seen_ports = HashSet::new();
        let mut port_lines = Vec::new();
        for item in &conns {
            if item.remote_port == 0
                || !seen_ports.insert((item.remote_port, item.proto.to_lowercase()))
            {
                continue;
            }
            if let Some(port) = state.catalog.lookup_port(item.remote_port, &item.proto) {
                let name = if port.display_name.is_empty() {
                    port.name.clone()
                } else {
                    port.display_name.clone()
                };
                port_lines.push(format!(
                    "{}/{} — {}: {}",
                    item.remote_port,
                    item.proto.to_lowercase(),
                    name,
                    port.summary
                ));
            }
        }
        if !port_lines.is_empty() {
            catalog_rows.rows.push(detail_section("Port information"));
            catalog_rows
                .rows
                .push(detail_row("IANA services", &port_lines.join("\n")));
        }
        set_catalog_panel_state(app, &catalog_rows, "application");
        rows.extend(catalog_rows.rows);
    }
    app.set_details_title(app_name.into());
    app.set_details_subtitle(if executable.is_empty() {
        "Application activity".into()
    } else {
        compact_middle_text(executable, 58).into()
    });
    app.set_details_stat_left_label("Connections".into());
    app.set_details_stat_left_value(conns.len().to_string().into());
    app.set_details_stat_right_label("Destinations".into());
    app.set_details_stat_right_value(destinations_vec.len().to_string().into());
    app.set_details_protection_verdict(app_protection_verdict.into());
    app.set_details_score_visible(false);
    app.set_details_score_decision(-1);
    app.set_details_score_assistant_visible(false);
    app.set_details_score_assistant_case_id("".into());
    set_model(app, "detail_rows", rows, AppWindow::set_detail_rows);
    app.set_details_icon(icon);
    app.set_details_visible(true);
}

fn show_group_details(
    app: &AppWindow,
    state: &AppState,
    group_key: &str,
    group_label: &str,
    group_kind: i32,
    icon: slint::Image,
) {
    clear_catalog_panel_state(app);
    let kind_name = if group_kind == 1 { "Domain" } else { "Country" };
    let conns = visible_source_connections(state)
        .into_iter()
        .filter(|conn| connection_group(state, conn).0 == group_key)
        .collect::<Vec<_>>();
    let apps = conns
        .iter()
        .map(|conn| conn.app.as_str())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ");
    let destinations = conns
        .iter()
        .filter(|conn| !conn.remote_ip.is_empty())
        .map(|conn| format!("{} ({})", conn.remote_host, conn.remote_ip))
        .collect::<HashSet<_>>()
        .into_iter()
        .take(12)
        .collect::<Vec<_>>()
        .join(
            "
",
        );
    let countries = conns
        .iter()
        .filter_map(|conn| {
            let geo = state.geo_lookup_profiled(&conn.remote_ip);
            (!geo.country_code.is_empty())
                .then(|| format!("{} {}", geo.country_code, geo.country_name))
        })
        .collect::<HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ");
    let rows = vec![
        detail_section(kind_name),
        detail_row("Group", group_label),
        detail_row("Connections", &conns.len().to_string()),
        detail_section("Applications"),
        detail_row("Applications", &apps),
        detail_section("Endpoints"),
        detail_row("Destinations", &destinations),
        detail_row("Countries", &countries),
    ];
    app.set_details_title(group_label.into());
    app.set_details_subtitle(format!("Connections grouped by {}", kind_name.to_lowercase()).into());
    app.set_details_stat_left_label("Connections".into());
    app.set_details_stat_left_value(conns.len().to_string().into());
    app.set_details_stat_right_label("Applications".into());
    app.set_details_stat_right_value(
        apps.split(", ")
            .filter(|value| !value.is_empty())
            .count()
            .to_string()
            .into(),
    );
    set_model(app, "detail_rows", rows, AppWindow::set_detail_rows);
    app.set_details_icon(icon);
    app.set_details_visible(true);
}

fn detail_section(label: &str) -> DetailRow {
    DetailRow {
        is_section: true,
        label: label.into(),
        value: "".into(),
        lines: 1,
        action_url: "".into(),
        action_label: "open".into(),
        history_heights: ModelRc::default(),
        history_bands: ModelRc::default(),
    }
}

fn detail_row(label: &str, value: &str) -> DetailRow {
    let value = if value.trim().is_empty() {
        "-"
    } else {
        value.trim()
    };
    let wrapped = wrap_detail_value(value, 42);
    let lines = wrapped.lines().count().max(1) as i32;
    DetailRow {
        is_section: false,
        label: label.into(),
        value: wrapped.into(),
        lines,
        action_url: "".into(),
        action_label: "open".into(),
        history_heights: ModelRc::default(),
        history_bands: ModelRc::default(),
    }
}

fn detail_link_row(label: &str, value: &str, url: &str) -> DetailRow {
    let mut row = detail_row(label, value);
    row.action_url = url.into();
    row
}

fn detail_action_row(label: &str, value: &str, url: &str, action_label: &str) -> DetailRow {
    let mut row = detail_row(label, value);
    row.action_url = url.into();
    row.action_label = action_label.into();
    row
}

fn wrap_detail_value(value: &str, width: usize) -> String {
    fn wrap_long_word(word: &str, width: usize) -> Vec<String> {
        word.chars()
            .collect::<Vec<_>>()
            .chunks(width)
            .map(|chunk| chunk.iter().collect())
            .collect()
    }
    value
        .lines()
        .flat_map(|line| {
            let mut output = Vec::new();
            let mut current = String::new();
            for word in line.split_whitespace() {
                let words = if word.chars().count() > width {
                    wrap_long_word(word, width)
                } else {
                    vec![word.to_string()]
                };
                for part in words {
                    if part.chars().count() > width {
                        if !current.is_empty() {
                            output.push(std::mem::take(&mut current));
                        }
                        output.push(part);
                        continue;
                    }
                    let candidate_len = if current.is_empty() {
                        part.chars().count()
                    } else {
                        current.chars().count() + 1 + part.chars().count()
                    };
                    if candidate_len > width && !current.is_empty() {
                        output.push(std::mem::take(&mut current));
                    }
                    if !current.is_empty() {
                        current.push(' ');
                    }
                    current.push_str(&part);
                }
            }
            if !current.is_empty() || output.is_empty() {
                output.push(current);
            }
            output
        })
        .collect::<Vec<_>>()
        .join("\n")
}

type ModelCacheMap =
    std::collections::HashMap<(std::any::TypeId, &'static str), std::rc::Rc<dyn std::any::Any>>;

thread_local! {
    static MODEL_CACHE: std::cell::RefCell<ModelCacheMap> = std::cell::RefCell::new(ModelCacheMap::new());
}

/// Per-row diffing model sync: keeps a persistent VecModel per call site and
/// mutates only rows that changed, so Slint re-layouts/repaints minimally
/// instead of rebuilding entire lists on every refresh.
fn set_model<T, F>(app: &AppWindow, key: &'static str, rows: Vec<T>, setter: F)
where
    T: Clone + PartialEq + std::fmt::Debug + 'static,
    F: FnOnce(&AppWindow, ModelRc<T>),
{
    let model = MODEL_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        let entry = cache
            .entry((std::any::TypeId::of::<T>(), key))
            .or_insert_with(|| Rc::new(Rc::new(VecModel::<T>::default())) as Rc<dyn std::any::Any>);
        entry.downcast_ref::<Rc<VecModel<T>>>().unwrap().clone()
    });
    let row_count = rows.len();
    for (index, row) in rows.into_iter().enumerate() {
        if index < model.row_count() {
            let changed = model.row_data(index).as_ref() != Some(&row);
            if changed {
                model.set_row_data(index, row);
            }
        } else {
            model.push(row);
        }
    }
    while model.row_count() > row_count {
        model.remove(model.row_count() - 1);
    }
    setter(app, ModelRc::from(model));
}

fn cached_vec_model<T>(key: &'static str) -> Option<Rc<VecModel<T>>>
where
    T: Clone + PartialEq + std::fmt::Debug + 'static,
{
    MODEL_CACHE.with(|cache| {
        cache
            .borrow()
            .get(&(std::any::TypeId::of::<T>(), key))
            .and_then(|entry| entry.downcast_ref::<Rc<VecModel<T>>>())
            .cloned()
    })
}

/// Replace one persistent row model with a newly allocated empty model. The
/// diffing cache intentionally keeps Vec capacity for normal visible refreshes;
/// hidden-window release must instead drop that capacity and every row object.
fn replace_cached_vec_model<T>(key: &'static str) -> Rc<VecModel<T>>
where
    T: Clone + PartialEq + std::fmt::Debug + 'static,
{
    let model = Rc::new(VecModel::<T>::default());
    MODEL_CACHE.with(|cache| {
        cache.borrow_mut().insert(
            (std::any::TypeId::of::<T>(), key),
            Rc::new(Rc::clone(&model)) as Rc<dyn std::any::Any>,
        );
    });
    model
}

fn clear_model_inner<T, F>(app: &AppWindow, key: &'static str, setter: F, force: bool)
where
    T: Clone + PartialEq + std::fmt::Debug + 'static,
    F: FnOnce(&AppWindow, ModelRc<T>),
{
    let has_rows = cached_vec_model::<T>(key).is_some_and(|model| model.row_count() > 0);
    if !force && !has_rows {
        return;
    }
    let model = replace_cached_vec_model::<T>(key);
    setter(app, ModelRc::from(model));
}

fn clear_model<T, F>(app: &AppWindow, key: &'static str, setter: F)
where
    T: Clone + PartialEq + std::fmt::Debug + 'static,
    F: FnOnce(&AppWindow, ModelRc<T>),
{
    clear_model_inner(app, key, setter, false);
}

/// Force replacement even when the visible row count is already zero: VecModel
/// removal during ordinary refreshes can retain spare Vec capacity. Hidden
/// release runs only once per hide transition, so this does not create churn.
fn force_clear_model<T, F>(app: &AppWindow, key: &'static str, setter: F)
where
    T: Clone + PartialEq + std::fmt::Debug + 'static,
    F: FnOnce(&AppWindow, ModelRc<T>),
{
    clear_model_inner(app, key, setter, true);
}

/// Hidden windows do not need tabular row data. Rebuilding these bounded models
/// from the already retained collector snapshot is much cheaper than keeping
/// every hidden tab's rows, decoded row strings, and Vec spare capacity resident
/// indefinitely. Logical state (selection, scorecard results, matcher/catalog
/// snapshots, capture/history state) deliberately remains intact.
fn release_hidden_window_models(app: &AppWindow) {
    force_clear_model(app, "scorecard_rows", AppWindow::set_scorecard_rows);
    force_clear_model(
        app,
        "network_graph_nodes",
        AppWindow::set_network_graph_nodes,
    );
    force_clear_model(
        app,
        "network_graph_edges",
        AppWindow::set_network_graph_edges,
    );
    force_clear_model(
        app,
        "network_device_rule_rows",
        AppWindow::set_network_device_rule_rows,
    );
    force_clear_model(app, "detail_rows", AppWindow::set_detail_rows);
    force_clear_model(app, "conn_rows", AppWindow::set_conn_rows);
    force_clear_model(app, "app_rows", AppWindow::set_app_rows);
    force_clear_model(app, "top_app_rows", AppWindow::set_top_app_rows);
    force_clear_model(app, "top_host_rows", AppWindow::set_top_host_rows);
    force_clear_model(app, "top_service_rows", AppWindow::set_top_service_rows);
    force_clear_model(app, "favorite_rows", AppWindow::set_favorite_rows);
    force_clear_model(app, "favorite_conn_rows", AppWindow::set_favorite_conn_rows);
    force_clear_model(app, "blacklist_rows", AppWindow::set_blacklist_rows);
    force_clear_model(app, "security_feed_rows", AppWindow::set_security_feed_rows);
    force_clear_model(
        app,
        "security_history_rows",
        AppWindow::set_security_history_rows,
    );
    force_clear_model(app, "lan_rows", AppWindow::set_lan_rows);
    force_clear_model(app, "lan_device_rows", AppWindow::set_lan_device_rows);
    force_clear_model(app, "network_rows", AppWindow::set_network_rows);
    force_clear_model(
        app,
        "lan_discovery_interface_rows",
        AppWindow::set_lan_discovery_interface_rows,
    );
    force_clear_model(
        app,
        "security_match_rows",
        AppWindow::set_security_match_rows,
    );
    force_clear_model(app, "event_rows", AppWindow::set_event_rows);
    #[cfg(target_os = "linux")]
    unsafe {
        libc::malloc_trim(0);
    }
}

fn host_filter_matches(conn: &Connection, value: &str) -> bool {
    if conn.remote_host.to_lowercase().contains(value) || conn.remote_ip.contains(value) {
        return true;
    }
    if !value.contains('/') {
        return false;
    }
    let Ok(network) = value.parse::<ipnet::IpNet>() else {
        return false;
    };
    let Ok(address) = conn.remote_ip.parse::<std::net::IpAddr>() else {
        return false;
    };
    network.contains(&address)
}

fn matches_filter(conn: &Connection, query: &str) -> bool {
    query.split_whitespace().all(|token| {
        let token = token.to_lowercase();
        let Some((field, value)) = token.split_once(':') else {
            return conn.app.to_lowercase().contains(&token)
                || conn.remote_host.to_lowercase().contains(&token)
                || conn.remote_ip.to_lowercase().contains(&token)
                || conn.remote_port.to_string().contains(&token)
                || conn.local_port.to_string().contains(&token)
                || conn.proto.to_lowercase().contains(&token)
                || conn.state.to_lowercase().contains(&token)
                || conn.service.to_lowercase().contains(&token)
                || conn.exe.to_lowercase().contains(&token);
        };
        if value.is_empty() {
            return true;
        }
        match field {
            "app" | "process" => {
                conn.app.to_lowercase().contains(value) || scorecard::app_key(conn).contains(value)
            }
            "host" | "domain" | "server" => host_filter_matches(conn, value),
            "ip" | "address" => conn.remote_ip.contains(value) || conn.local_ip.contains(value),
            "remote" => {
                conn.remote_host.to_lowercase().contains(value) || conn.remote_ip.contains(value)
            }
            "port" => conn.remote_port.to_string() == value || conn.local_port.to_string() == value,
            "rport" | "remoteport" => conn.remote_port.to_string() == value,
            "lport" | "localport" => conn.local_port.to_string() == value,
            "proto" | "protocol" => conn.proto.to_lowercase() == value,
            "state" => conn.state.to_lowercase().contains(value),
            "service" => conn.service.to_lowercase().contains(value),
            "path" | "exe" | "executable" => conn.exe.to_lowercase().contains(value),
            "pid" => conn.pid.to_string() == value,
            "lan" | "local" => matches!(value, "1" | "yes" | "true") == conn.is_local,
            _ => {
                conn.app.to_lowercase().contains(&token)
                    || conn.remote_host.to_lowercase().contains(&token)
                    || conn.remote_ip.contains(&token)
                    || conn.exe.to_lowercase().contains(&token)
            }
        }
    })
}

fn favorite_matches(favorite: &Favorite, conn: &Connection) -> bool {
    match favorite.kind.as_str() {
        "app" => conn.app == favorite.value,
        "host" => conn.remote_host == favorite.value || conn.remote_ip == favorite.value,
        _ => false,
    }
}

fn conn_tone(
    conn: &Connection,
    favorites: &[Favorite],
    blacklist_matcher: &BlacklistMatcher,
) -> i32 {
    if matches!(conn.service_category.as_str(), "trojan" | "worm")
        || blacklist_matcher.match_entry(conn).is_some()
    {
        1
    } else if favorites.iter().any(|f| {
        (f.kind == "host" && (f.value == conn.remote_host || f.value == conn.remote_ip))
            || (f.kind == "app" && f.value == conn.app)
    }) {
        2
    } else if conn.is_local {
        3
    } else {
        0
    }
}

fn group_label(state: &AppState, fallback_key: &str, conns: &[Connection]) -> String {
    conns
        .first()
        .map(|conn| connection_group(state, conn).1)
        .unwrap_or_else(|| fallback_key.to_string())
}

fn connection_last_seen(state: &AppState, conn: &Connection) -> std::time::Instant {
    state
        .activity
        .peek(&conn.key)
        .map(|activity| activity.last_seen)
        .unwrap_or_else(std::time::Instant::now)
}

fn group_last_seen(state: &AppState, conns: &[Connection]) -> std::time::Instant {
    conns
        .iter()
        .map(|conn| connection_last_seen(state, conn))
        .max()
        .unwrap_or_else(std::time::Instant::now)
}

fn count_app_names(rows: &[Connection], query: &str) -> usize {
    rows.iter()
        .filter(|conn| query.is_empty() || matches_filter(conn, query))
        .map(|conn| conn.app.as_str())
        .collect::<HashSet<_>>()
        .len()
}

fn format_short_ts(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|dt| dt.format(FMT_UTC_SHORT).ok())
        .unwrap_or_else(|| ts.to_string())
}

fn format_ts(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|dt| dt.format(FMT_UTC_FULL).ok())
        .unwrap_or_else(|| ts.to_string())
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
