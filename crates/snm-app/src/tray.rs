use crossbeam_channel::Sender;
use std::collections::hash_map::DefaultHasher;
use std::error::Error;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize};

use crate::chart::{History, make_tray_icon_rgba};
use crate::collector::fmt_rate;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TrayAnchor {
    pub x: f32,
    pub y: f32,
    // Physical screen/work-area rectangle as x, y, width, height when the
    // platform exposes it. Used only to clamp the popover inside the monitor.
    pub screen: Option<(f32, f32, f32, f32)>,
}

impl TrayAnchor {
    pub fn new(x: f32, y: f32) -> Self {
        Self { x, y, screen: None }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TrayMenuTextState {
    pub protection_title: String,
    pub adblock_state: String,
    pub adblock_detail: String,
    pub pause_title: String,
    pub firewall_state: String,
    pub firewall_detail: String,
    pub firewall_mode_detail: String,
    pub input_policy_detail: String,
    pub pending_detail: String,
    pub encrypted_dns_state: String,
    pub encrypted_dns_detail: String,
    pub scorecard_review_visible: bool,
    pub scorecard_review_detail: String,
}

#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq)]
pub enum TrayCommand {
    TogglePanel {
        activation_token: Option<String>,
        position: Option<TrayAnchor>,
    },
    ShowMenu {
        position: TrayAnchor,
    },
    HideMenu,
    HidePanel,
    OpenMain,
    OpenAdblockTab,
    OpenFirewallTab,
    OpenScorecardTab,
    ToggleAdblock,
    PauseAdblock,
    UpdateLists,
    ToggleFirewall,
    CycleFirewallMode,
    CycleInputPolicy,
    ReviewPending,
    ToggleEncryptedDns,
    QuitStopProtection,
    Quit,
}

#[cfg(any(test, not(target_os = "linux")))]
const PROTECTION_MENU_ID: &str = "spacenetmon-protection-state";
#[cfg(any(test, not(target_os = "linux")))]
const OPEN_QUICK_MENU_ID: &str = "spacenetmon-open-quick";
#[cfg(any(test, not(target_os = "linux")))]
const OPEN_MAIN_MENU_ID: &str = "spacenetmon-open-main";
#[cfg(any(test, not(target_os = "linux")))]
const TOGGLE_ADBLOCK_MENU_ID: &str = "spacenetmon-toggle-adblock";
#[cfg(any(test, not(target_os = "linux")))]
const PAUSE_ADBLOCK_MENU_ID: &str = "spacenetmon-pause-adblock";
#[cfg(any(test, not(target_os = "linux")))]
const UPDATE_LISTS_MENU_ID: &str = "spacenetmon-update-lists";
#[cfg(any(test, not(target_os = "linux")))]
const TOGGLE_FIREWALL_MENU_ID: &str = "spacenetmon-toggle-firewall";
#[cfg(any(test, not(target_os = "linux")))]
const FIREWALL_MODE_MENU_ID: &str = "spacenetmon-firewall-mode";
#[cfg(any(test, not(target_os = "linux")))]
const INPUT_POLICY_MENU_ID: &str = "spacenetmon-input-policy";
#[cfg(any(test, not(target_os = "linux")))]
const REVIEW_PENDING_MENU_ID: &str = "spacenetmon-review-pending";
#[cfg(any(test, not(target_os = "linux")))]
const TOGGLE_ENCRYPTED_DNS_MENU_ID: &str = "spacenetmon-toggle-encrypted-dns";
#[cfg(any(test, not(target_os = "linux")))]
const OPEN_ADBLOCK_MENU_ID: &str = "spacenetmon-open-adblock";
#[cfg(any(test, not(target_os = "linux")))]
const OPEN_FIREWALL_MENU_ID: &str = "spacenetmon-open-firewall";
#[cfg(any(test, not(target_os = "linux")))]
const QUIT_MENU_ID: &str = "spacenetmon-quit";
#[cfg(any(test, not(target_os = "linux")))]
const QUIT_STOP_MENU_ID: &str = "spacenetmon-quit-stop-protection";

#[cfg(any(test, not(target_os = "linux")))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NativeTrayMenuElement {
    Item {
        id: &'static str,
        label: &'static str,
        enabled: bool,
    },
    Separator,
}

#[cfg(any(test, not(target_os = "linux")))]
const NATIVE_TRAY_MENU_ELEMENTS: &[NativeTrayMenuElement] = &[
    NativeTrayMenuElement::Item {
        id: PROTECTION_MENU_ID,
        label: "Space Net Monitor",
        enabled: false,
    },
    NativeTrayMenuElement::Item {
        id: OPEN_QUICK_MENU_ID,
        label: "Open quick activity",
        enabled: true,
    },
    NativeTrayMenuElement::Item {
        id: OPEN_MAIN_MENU_ID,
        label: "Open Space Net Monitor",
        enabled: true,
    },
    NativeTrayMenuElement::Separator,
    NativeTrayMenuElement::Item {
        id: TOGGLE_ADBLOCK_MENU_ID,
        label: "Adblock on/off",
        enabled: true,
    },
    NativeTrayMenuElement::Item {
        id: PAUSE_ADBLOCK_MENU_ID,
        label: "Pause/resume Adblock",
        enabled: true,
    },
    NativeTrayMenuElement::Item {
        id: UPDATE_LISTS_MENU_ID,
        label: "Update lists now",
        enabled: true,
    },
    NativeTrayMenuElement::Separator,
    NativeTrayMenuElement::Item {
        id: TOGGLE_FIREWALL_MENU_ID,
        label: "Firewall on/off",
        enabled: true,
    },
    NativeTrayMenuElement::Item {
        id: FIREWALL_MODE_MENU_ID,
        label: "Firewall mode",
        enabled: true,
    },
    NativeTrayMenuElement::Item {
        id: INPUT_POLICY_MENU_ID,
        label: "Inbound policy",
        enabled: true,
    },
    NativeTrayMenuElement::Item {
        id: REVIEW_PENDING_MENU_ID,
        label: "Pending connections",
        enabled: true,
    },
    NativeTrayMenuElement::Separator,
    NativeTrayMenuElement::Item {
        id: TOGGLE_ENCRYPTED_DNS_MENU_ID,
        label: "Encrypted DNS on/off",
        enabled: true,
    },
    NativeTrayMenuElement::Item {
        id: OPEN_ADBLOCK_MENU_ID,
        label: "Open Adblock tab",
        enabled: true,
    },
    NativeTrayMenuElement::Item {
        id: OPEN_FIREWALL_MENU_ID,
        label: "Open Firewall tab",
        enabled: true,
    },
    NativeTrayMenuElement::Separator,
    NativeTrayMenuElement::Item {
        id: QUIT_MENU_ID,
        label: "Quit (protection keeps running)",
        enabled: true,
    },
    NativeTrayMenuElement::Item {
        id: QUIT_STOP_MENU_ID,
        label: "Quit and stop protection",
        enabled: true,
    },
];

#[cfg(any(test, not(target_os = "linux")))]
fn native_tray_menu_command(id: &str) -> Option<TrayCommand> {
    match id {
        OPEN_QUICK_MENU_ID => Some(TrayCommand::TogglePanel {
            activation_token: None,
            position: None,
        }),
        OPEN_MAIN_MENU_ID => Some(TrayCommand::OpenMain),
        TOGGLE_ADBLOCK_MENU_ID => Some(TrayCommand::ToggleAdblock),
        PAUSE_ADBLOCK_MENU_ID => Some(TrayCommand::PauseAdblock),
        UPDATE_LISTS_MENU_ID => Some(TrayCommand::UpdateLists),
        TOGGLE_FIREWALL_MENU_ID => Some(TrayCommand::ToggleFirewall),
        FIREWALL_MODE_MENU_ID => Some(TrayCommand::CycleFirewallMode),
        INPUT_POLICY_MENU_ID => Some(TrayCommand::CycleInputPolicy),
        REVIEW_PENDING_MENU_ID => Some(TrayCommand::ReviewPending),
        TOGGLE_ENCRYPTED_DNS_MENU_ID => Some(TrayCommand::ToggleEncryptedDns),
        OPEN_ADBLOCK_MENU_ID => Some(TrayCommand::OpenAdblockTab),
        OPEN_FIREWALL_MENU_ID => Some(TrayCommand::OpenFirewallTab),
        QUIT_MENU_ID => Some(TrayCommand::Quit),
        QUIT_STOP_MENU_ID => Some(TrayCommand::QuitStopProtection),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TrayFirewallCapabilities {
    ask_mode: bool,
    input_reject: bool,
}

pub(crate) fn tray_firewall_capabilities() -> TrayFirewallCapabilities {
    TrayFirewallCapabilities {
        ask_mode: cfg!(target_os = "linux"),
        input_reject: cfg!(target_os = "linux") || cfg!(target_os = "macos"),
    }
}

pub(crate) fn next_firewall_mode_for_capabilities(
    current: &str,
    capabilities: TrayFirewallCapabilities,
) -> &'static str {
    if capabilities.ask_mode {
        match current {
            "ask" => "silent_allow",
            "silent_allow" => "silent_deny",
            _ => "ask",
        }
    } else {
        match current {
            "silent_allow" => "silent_deny",
            _ => "silent_allow",
        }
    }
}

pub(crate) fn next_input_policy_for_capabilities(
    current: &str,
    capabilities: TrayFirewallCapabilities,
) -> &'static str {
    if capabilities.input_reject {
        match current {
            "allow" | "allow_all" => "drop",
            "drop" => "reject",
            _ => "allow_all",
        }
    } else {
        match current {
            "allow" | "allow_all" => "drop",
            _ => "allow_all",
        }
    }
}

/// Magnifier badge in the top-left corner marking that TLS inspection is
/// enabled and the proxy is running. It is intentionally a neutral
/// inspection glyph: the badge says the feature is on, not that every
/// connection is intercepted — scope still decides per flow.
fn add_tls_overlay(mut rgba: Vec<u8>, width: u32, height: u32) -> Vec<u8> {
    if width < 18 || height < 18 || rgba.len() != (width * height * 4) as usize {
        return rgba;
    }
    let cx = 9.5_f32;
    let cy = 9.5_f32;
    let (ax, ay, bx, by) = (13.4_f32, 13.4_f32, 17.6_f32, 17.6_f32);
    for y in 0..height.min(19) {
        for x in 0..width.min(19) {
            let px = x as f32 + 0.5;
            let py = y as f32 + 0.5;
            let ring = ((px - cx).hypot(py - cy) - 4.4).abs() - 1.15;
            let vx = bx - ax;
            let vy = by - ay;
            let t = (((px - ax) * vx + (py - ay) * vy) / (vx * vx + vy * vy)).clamp(0.0, 1.0);
            let handle = (px - (ax + t * vx)).hypot(py - (ay + t * vy)) - 1.35;
            let distance = ring.min(handle);
            let color = if distance <= 0.0 {
                Some((45, 224, 190, 255))
            } else if distance <= 1.4 {
                Some((246, 248, 252, 255))
            } else {
                None
            };
            if let Some((r, g, b, a)) = color {
                let offset = ((y * width + x) * 4) as usize;
                rgba[offset] = r;
                rgba[offset + 1] = g;
                rgba[offset + 2] = b;
                rgba[offset + 3] = a;
            }
        }
    }
    rgba
}

fn add_attention_overlay(mut rgba: Vec<u8>, width: u32, height: u32) -> Vec<u8> {
    if width < 12 || height < 12 || rgba.len() != (width * height * 4) as usize {
        return rgba;
    }
    let center_x = width as f32 - 8.0;
    let center_y = 8.0;
    let radius = 6.0_f32;
    for y in 0..height {
        for x in 0..width {
            let dx = x as f32 + 0.5 - center_x;
            let dy = y as f32 + 0.5 - center_y;
            let distance = (dx * dx + dy * dy).sqrt();
            let color = if distance <= radius - 1.2 {
                Some((224, 72, 82, 255))
            } else if distance <= radius + 0.8 {
                Some((246, 248, 252, 255))
            } else {
                None
            };
            if let Some((r, g, b, a)) = color {
                let offset = ((y * width + x) * 4) as usize;
                rgba[offset] = r;
                rgba[offset + 1] = g;
                rgba[offset + 2] = b;
                rgba[offset + 3] = a;
            }
        }
    }
    rgba
}

fn add_protection_overlay(
    mut rgba: Vec<u8>,
    width: u32,
    height: u32,
    state: TrayProtectionState,
) -> Vec<u8> {
    if width < 14 || height < 14 || rgba.len() != (width * height * 4) as usize {
        return rgba;
    }
    let put = |rgba: &mut Vec<u8>, x: i32, y: i32, color: (u8, u8, u8, u8)| {
        if x >= 0 && y >= 0 && x < width as i32 && y < height as i32 {
            let offset = ((y as u32 * width + x as u32) * 4) as usize;
            rgba[offset] = color.0;
            rgba[offset + 1] = color.1;
            rgba[offset + 2] = color.2;
            rgba[offset + 3] = color.3;
        }
    };
    let cx = 8_i32;
    let cy = height as i32 - 8;
    match state {
        TrayProtectionState::Unknown | TrayProtectionState::Normal => {}
        TrayProtectionState::Off => {
            for y in 0..height as i32 {
                for x in 0..14_i32 {
                    let dx = x - cx;
                    let dy = y - cy;
                    let distance = (dx * dx + dy * dy).isqrt();
                    if (5..=6).contains(&distance) {
                        put(&mut rgba, x, y, (145, 154, 164, 255));
                    }
                    if (x - y + cy - cx).abs() <= 1 && dx.abs() <= 5 && dy.abs() <= 5 {
                        put(&mut rgba, x, y, (145, 154, 164, 255));
                    }
                }
            }
        }
        TrayProtectionState::Paused => {
            for y in cy - 6..=cy + 6 {
                for x in cx - 6..=cx + 6 {
                    let border = x == cx - 6 || x == cx + 6 || y == cy - 6 || y == cy + 6;
                    put(
                        &mut rgba,
                        x,
                        y,
                        if border {
                            (246, 248, 252, 255)
                        } else {
                            (95, 120, 148, 255)
                        },
                    );
                }
            }
            for y in cy - 3..=cy + 3 {
                for x in [cx - 2, cx - 1, cx + 1, cx + 2] {
                    put(&mut rgba, x, y, (241, 234, 199, 255));
                }
            }
        }
        TrayProtectionState::Error => {
            for y in cy - 6..=cy + 6 {
                let half_width = (y - (cy - 6)).min(12) / 2;
                for x in cx - half_width..=cx + half_width {
                    let edge = x == cx - half_width || x == cx + half_width || y == cy + 6;
                    put(
                        &mut rgba,
                        x,
                        y,
                        if edge {
                            (246, 248, 252, 255)
                        } else {
                            (241, 207, 110, 255)
                        },
                    );
                }
            }
            for y in cy - 2..=cy + 2 {
                put(&mut rgba, cx, y, (0, 37, 53, 255));
            }
            put(&mut rgba, cx, cy + 4, (0, 37, 53, 255));
        }
    }
    rgba
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrayBackendPreference {
    Auto,
    Modern,
    Legacy,
}

pub static TRAY_PANEL_OPEN: AtomicBool = AtomicBool::new(false);
pub static TRAY_MENU_OPEN: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum TrayProtectionState {
    #[default]
    Unknown = 0,
    Normal = 1,
    Off = 2,
    Paused = 3,
    Error = 4,
}

impl TrayProtectionState {
    fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Normal,
            2 => Self::Off,
            3 => Self::Paused,
            4 => Self::Error,
            _ => Self::Unknown,
        }
    }

    fn tooltip(self) -> &'static str {
        match self {
            Self::Unknown | Self::Normal => "",
            Self::Off => " · protection off",
            Self::Paused => " · protection paused",
            Self::Error => " · protection error",
        }
    }
}

static TRAY_PROTECTION_STATE: AtomicU8 = AtomicU8::new(TrayProtectionState::Unknown as u8);
static TRAY_TLS_ACTIVE: AtomicBool = AtomicBool::new(false);
static TRAY_SCORECARD_REVIEW_VISIBLE: AtomicBool = AtomicBool::new(false);
static TRAY_SCORECARD_REVIEW_COUNT: AtomicUsize = AtomicUsize::new(0);

pub fn set_tray_protection_state(state: TrayProtectionState) {
    TRAY_PROTECTION_STATE.store(state as u8, std::sync::atomic::Ordering::Relaxed);
}

fn tray_protection_state() -> TrayProtectionState {
    TrayProtectionState::from_u8(TRAY_PROTECTION_STATE.load(std::sync::atomic::Ordering::Relaxed))
}

/// Mark whether TLS inspection is enabled with a running proxy. The tray
/// shows a scoped "on" indication only — never a claim that every
/// connection is intercepted.
pub fn set_tray_tls_active(active: bool) {
    TRAY_TLS_ACTIVE.store(active, std::sync::atomic::Ordering::Relaxed);
}

fn tray_tls_active() -> bool {
    TRAY_TLS_ACTIVE.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn tray_scorecard_review_state() -> (bool, usize) {
    (
        TRAY_SCORECARD_REVIEW_VISIBLE.load(std::sync::atomic::Ordering::Relaxed),
        TRAY_SCORECARD_REVIEW_COUNT.load(std::sync::atomic::Ordering::Relaxed),
    )
}

fn set_tray_scorecard_review_state(visible: bool, count: usize) -> bool {
    let ordering = std::sync::atomic::Ordering::Relaxed;
    let old_visible = TRAY_SCORECARD_REVIEW_VISIBLE.swap(visible, ordering);
    let old_count = TRAY_SCORECARD_REVIEW_COUNT.swap(count, ordering);
    old_visible != visible || old_count != count
}

pub fn scorecard_review_label(count: usize) -> String {
    format!("Review: {count}")
}

pub fn tray_menu_height(scorecard_review_visible: bool) -> f32 {
    if scorecard_review_visible {
        544.0
    } else {
        515.0
    }
}

impl TrayBackendPreference {
    pub fn parse(value: &str) -> Self {
        match value {
            "modern" => Self::Modern,
            "legacy" => Self::Legacy,
            _ => Self::Auto,
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::{
        DefaultHasher, Hash, Hasher, History, Sender, TrayAnchor, TrayBackendPreference,
        TrayCommand, add_attention_overlay, add_protection_overlay, add_tls_overlay, fmt_rate,
        make_tray_icon_rgba, scorecard_review_label, set_tray_scorecard_review_state,
        tray_protection_state, tray_scorecard_review_state, tray_tls_active,
    };
    use crate::tray_x11::LegacyTray;
    use ksni::blocking::TrayMethods;
    use std::cell::RefCell;

    struct KsniTray {
        command_tx: Sender<TrayCommand>,
        icon: ksni::Icon,
        tooltip: String,
    }

    impl KsniTray {
        fn new(command_tx: Sender<TrayCommand>, history: &History) -> Self {
            let (rgba, width, height) = make_tray_icon_rgba(history);
            Self {
                command_tx,
                icon: ksni::Icon {
                    width: width as i32,
                    height: height as i32,
                    data: rgba_to_argb_network(rgba),
                },
                tooltip: "No traffic yet".into(),
            }
        }

        fn send_command(&self, command: TrayCommand) {
            let _ = self.command_tx.send(command);
        }

        fn toggle_panel(&self, position: Option<(i32, i32)>) {
            // GNOME provides the XDG activation token immediately before calling
            // Activate, while KDE can deliver it a moment later. ksni exposes it
            // only while this tray event is being handled, so poll briefly here.
            let mut activation_token = ksni::current_xdg_activation_token();
            for _ in 0..20 {
                if activation_token.is_some() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
                activation_token = ksni::current_xdg_activation_token();
            }
            self.send_command(TrayCommand::TogglePanel {
                activation_token,
                position: position.map(|(x, y)| TrayAnchor::new(x as f32, y as f32)),
            });
        }
    }

    impl ksni::Tray for KsniTray {
        fn id(&self) -> String {
            "spacenetmon".into()
        }

        fn title(&self) -> String {
            "Space Net Monitor".into()
        }

        fn activate(&mut self, x: i32, y: i32) {
            self.toggle_panel(Some((x, y)));
        }

        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            vec![self.icon.clone()]
        }

        fn tool_tip(&self) -> ksni::ToolTip {
            ksni::ToolTip {
                title: "Space Net Monitor".into(),
                description: self.tooltip.clone(),
                icon_pixmap: vec![self.icon.clone()],
                ..Default::default()
            }
        }

        fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
            let item = |label: &str, command: TrayCommand| -> ksni::MenuItem<Self> {
                ksni::menu::StandardItem {
                    label: label.into(),
                    activate: Box::new(move |tray: &mut Self| tray.send_command(command.clone())),
                    ..Default::default()
                }
                .into()
            };
            let mut entries = vec![
                ksni::menu::StandardItem {
                    label: "Open quick activity".into(),
                    icon_name: "view-statistics".into(),
                    activate: Box::new(|tray: &mut Self| tray.toggle_panel(None)),
                    ..Default::default()
                }
                .into(),
                item("Open Space Net Monitor", TrayCommand::OpenMain),
                item("Adblock on/off", TrayCommand::ToggleAdblock),
                item("Pause/resume Adblock", TrayCommand::PauseAdblock),
                item("Update lists now", TrayCommand::UpdateLists),
                item("Firewall on/off", TrayCommand::ToggleFirewall),
                item("Firewall mode", TrayCommand::CycleFirewallMode),
                item("Inbound policy", TrayCommand::CycleInputPolicy),
                item("Pending connections", TrayCommand::ReviewPending),
                item("Encrypted DNS on/off", TrayCommand::ToggleEncryptedDns),
            ];
            let (scorecard_visible, scorecard_count) = tray_scorecard_review_state();
            if scorecard_visible {
                entries.push(
                    ksni::menu::StandardItem {
                        label: scorecard_review_label(scorecard_count),
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                );
            }
            entries.extend([
                item("Open Adblock tab", TrayCommand::OpenAdblockTab),
                item("Open Firewall tab", TrayCommand::OpenFirewallTab),
                item("Open Scorecard tab", TrayCommand::OpenScorecardTab),
                item("Quit (protection keeps running)", TrayCommand::Quit),
                item("Quit and stop protection", TrayCommand::QuitStopProtection),
            ]);
            entries
        }

        fn watcher_offline(&self, reason: ksni::OfflineReason) -> bool {
            eprintln!(
                "StatusNotifier watcher is offline ({reason:?}); tray will appear when the watcher returns"
            );
            true
        }
    }

    enum LinuxBackend {
        Modern(ksni::blocking::Handle<KsniTray>),
        Legacy(LegacyTray),
    }

    pub struct AppTray {
        backend: Option<LinuxBackend>,
        last_signature: RefCell<Option<u64>>,
        attention: RefCell<bool>,
    }

    impl AppTray {
        pub fn new(command_tx: Sender<TrayCommand>, preference: TrayBackendPreference) -> Self {
            let backend = if preference != TrayBackendPreference::Modern {
                match LegacyTray::start(command_tx.clone()) {
                    Ok(legacy) => {
                        eprintln!("using legacy XEmbed tray backend");
                        Some(LinuxBackend::Legacy(legacy))
                    }
                    Err(error) => {
                        if preference == TrayBackendPreference::Legacy {
                            eprintln!(
                                "legacy XEmbed tray unavailable: {error}; continuing without a tray icon"
                            );
                            None
                        } else {
                            eprintln!(
                                "legacy XEmbed tray unavailable: {error}; using StatusNotifier backend"
                            );
                            spawn_modern(command_tx).map(LinuxBackend::Modern)
                        }
                    }
                }
            } else {
                spawn_modern(command_tx).map(LinuxBackend::Modern)
            };
            Self {
                backend,
                last_signature: RefCell::new(None),
                attention: RefCell::new(false),
            }
        }

        pub fn set_attention(&self, attention: bool) {
            if self.attention.replace(attention) != attention {
                self.last_signature.replace(None);
            }
        }

        pub fn set_scorecard_review(&self, visible: bool, count: usize) {
            if !set_tray_scorecard_review_state(visible, count) {
                return;
            }
            if let Some(LinuxBackend::Modern(handle)) = &self.backend {
                handle.update(|_| {});
            }
        }

        pub fn update(&self, history: &History) {
            let Some(backend) = &self.backend else { return };
            let latest = history.back().copied().unwrap_or_default();
            let mut tooltip = format!("↓ {}  ↑ {}", fmt_rate(latest.rx), fmt_rate(latest.tx));
            let protection = tray_protection_state();
            tooltip.push_str(protection.tooltip());
            let tls_active = tray_tls_active();
            if tls_active {
                tooltip.push_str(" · TLS inspection on (scoped)");
            }
            if *self.attention.borrow() {
                tooltip.push_str(" · firewall decision waiting");
            }
            let (mut rgba, width, height) = make_tray_icon_rgba(history);
            rgba = add_protection_overlay(rgba, width, height, protection);
            if tls_active {
                rgba = add_tls_overlay(rgba, width, height);
            }
            if *self.attention.borrow() {
                rgba = add_attention_overlay(rgba, width, height);
            }
            let mut hasher = DefaultHasher::new();
            rgba.hash(&mut hasher);
            tooltip.hash(&mut hasher);
            let signature = hasher.finish();
            if *self.last_signature.borrow() == Some(signature) {
                return;
            }
            self.last_signature.replace(Some(signature));
            match backend {
                LinuxBackend::Modern(handle) => {
                    let data = rgba_to_argb_network(rgba);
                    handle.update(move |tray| {
                        tray.icon = ksni::Icon {
                            width: width as i32,
                            height: height as i32,
                            data,
                        };
                        tray.tooltip = tooltip;
                    });
                }
                LinuxBackend::Legacy(legacy) => {
                    legacy.update_icon(rgba, width, height);
                }
            }
        }
    }

    fn spawn_modern(command_tx: Sender<TrayCommand>) -> Option<ksni::blocking::Handle<KsniTray>> {
        match KsniTray::new(command_tx, &History::new())
            .assume_sni_available(true)
            .spawn()
        {
            Ok(handle) => {
                eprintln!("using StatusNotifier tray backend");
                Some(handle)
            }
            Err(error) => {
                eprintln!(
                    "StatusNotifier tray unavailable: {error}; continuing without a tray icon"
                );
                None
            }
        }
    }

    fn rgba_to_argb_network(mut rgba: Vec<u8>) -> Vec<u8> {
        // StatusNotifierIcon pixmaps are ARGB32 in network byte order. Slint's
        // raster buffer is RGBA, so rotating each pixel right yields A,R,G,B.
        for pixel in rgba.as_chunks_mut::<4>().0 {
            pixel.rotate_right(1);
        }
        rgba
    }

    #[cfg(test)]
    mod tests {
        use super::rgba_to_argb_network;

        #[test]
        fn rgba_converts_to_network_argb() {
            assert_eq!(
                rgba_to_argb_network(vec![0x11, 0x22, 0x33, 0x44]),
                vec![0x44, 0x11, 0x22, 0x33]
            );
        }
    }
}

#[cfg(target_os = "linux")]
pub use platform::AppTray;

#[cfg(not(target_os = "linux"))]
pub use platform::AppTray;

#[cfg(target_os = "linux")]
pub fn new_tray(
    command_tx: Sender<TrayCommand>,
    preference: TrayBackendPreference,
) -> Result<AppTray, Box<dyn Error>> {
    Ok(AppTray::new(command_tx, preference))
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::{
        DefaultHasher, FIREWALL_MODE_MENU_ID, Hash, Hasher, History, INPUT_POLICY_MENU_ID,
        NATIVE_TRAY_MENU_ELEMENTS, NativeTrayMenuElement, PAUSE_ADBLOCK_MENU_ID,
        PROTECTION_MENU_ID, REVIEW_PENDING_MENU_ID, Sender, TOGGLE_ADBLOCK_MENU_ID,
        TOGGLE_ENCRYPTED_DNS_MENU_ID, TOGGLE_FIREWALL_MENU_ID, TrayAnchor, TrayCommand,
        TrayMenuTextState, add_attention_overlay, add_protection_overlay, add_tls_overlay,
        fmt_rate, make_tray_icon_rgba, native_tray_menu_command, set_tray_scorecard_review_state,
        tray_protection_state, tray_tls_active,
    };
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::time::Duration;
    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

    struct NativeMenuItems {
        protection: MenuItem,
        adblock: MenuItem,
        pause_adblock: MenuItem,
        firewall: MenuItem,
        firewall_mode: MenuItem,
        input_policy: MenuItem,
        pending: MenuItem,
        encrypted_dns: MenuItem,
    }

    impl NativeMenuItems {
        fn update_text(&self, text: &TrayMenuTextState) {
            self.protection.set_text(&text.protection_title);
            self.adblock
                .set_text(menu_text(&text.adblock_state, &text.adblock_detail));
            self.pause_adblock.set_text(&text.pause_title);
            self.firewall
                .set_text(menu_text(&text.firewall_state, &text.firewall_detail));
            self.firewall_mode
                .set_text(menu_text("Firewall mode", &text.firewall_mode_detail));
            self.input_policy
                .set_text(menu_text("Inbound policy", &text.input_policy_detail));
            self.pending
                .set_text(menu_text("Pending connections", &text.pending_detail));
            self.encrypted_dns.set_text(menu_text(
                &text.encrypted_dns_state,
                &text.encrypted_dns_detail,
            ));
        }
    }

    fn menu_text(title: &str, detail: &str) -> String {
        if detail.is_empty() {
            title.to_string()
        } else {
            format!("{title} · {detail}")
        }
    }

    pub struct AppTray {
        tray: Rc<RefCell<Option<TrayIcon>>>,
        menu_items: Rc<RefCell<Option<NativeMenuItems>>>,
        last_signature: RefCell<Option<u64>>,
        last_menu_text: RefCell<Option<TrayMenuTextState>>,
        attention: RefCell<bool>,
    }

    impl AppTray {
        pub fn new(command_tx: Sender<TrayCommand>) -> Self {
            install_event_handlers(&command_tx);

            let tray_slot = Rc::new(RefCell::new(None));
            let menu_items_slot = Rc::new(RefCell::new(None));
            let timer_slot = Rc::clone(&tray_slot);
            let timer_menu_items = Rc::clone(&menu_items_slot);
            // Windows and macOS tray backends require a running platform event
            // loop. Defer creation into the Slint loop rather than constructing
            // the status item while the application is still initializing.
            slint::Timer::single_shot(Duration::from_millis(100), move || {
                let (rgba, width, height) = make_tray_icon_rgba(&History::new());
                let icon = match native_icon(rgba, width, height) {
                    Ok(icon) => icon,
                    Err(error) => {
                        eprintln!("native tray icon unavailable: {error}");
                        return;
                    }
                };
                let (menu, menu_items) = build_native_menu();
                menu_items.update_text(&crate::current_tray_menu_text_state());
                timer_menu_items.borrow_mut().replace(menu_items);
                match TrayIconBuilder::new()
                    .with_id("spacenetmon")
                    .with_menu(Box::new(menu))
                    .with_menu_on_left_click(false)
                    .with_menu_on_right_click(true)
                    .with_tooltip("Space Net Monitor")
                    .with_icon(icon)
                    .with_autosave_name("spacenetmon")
                    .build()
                {
                    Ok(tray) => {
                        timer_slot.borrow_mut().replace(tray);
                    }
                    Err(error) => {
                        eprintln!(
                            "native tray unavailable: {error}; continuing without a tray icon"
                        );
                    }
                }
            });

            Self {
                tray: tray_slot,
                menu_items: menu_items_slot,
                last_signature: RefCell::new(None),
                last_menu_text: RefCell::new(None),
                attention: RefCell::new(false),
            }
        }

        fn update_menu_text(&self) {
            let text = crate::current_tray_menu_text_state();
            let menu_items = self.menu_items.borrow();
            let Some(items) = menu_items.as_ref() else {
                return;
            };
            if self.last_menu_text.borrow().as_ref() == Some(&text) {
                return;
            }
            items.update_text(&text);
            self.last_menu_text.replace(Some(text));
        }

        pub fn set_attention(&self, attention: bool) {
            if self.attention.replace(attention) != attention {
                self.last_signature.replace(None);
            }
        }

        pub fn set_scorecard_review(&self, visible: bool, count: usize) {
            let _ = set_tray_scorecard_review_state(visible, count);
        }

        pub fn update(&self, history: &History) {
            self.update_menu_text();
            let latest = history.back().copied().unwrap_or_default();
            let mut tooltip = format!("↓ {}  ↑ {}", fmt_rate(latest.rx), fmt_rate(latest.tx));
            let protection = tray_protection_state();
            tooltip.push_str(protection.tooltip());
            let tls_active = tray_tls_active();
            if tls_active {
                tooltip.push_str(" · TLS inspection on (scoped)");
            }
            if *self.attention.borrow() {
                tooltip.push_str(" · firewall decision waiting");
            }
            let (mut rgba, width, height) = make_tray_icon_rgba(history);
            rgba = add_protection_overlay(rgba, width, height, protection);
            if tls_active {
                rgba = add_tls_overlay(rgba, width, height);
            }
            if *self.attention.borrow() {
                rgba = add_attention_overlay(rgba, width, height);
            }
            let mut hasher = DefaultHasher::new();
            rgba.hash(&mut hasher);
            tooltip.hash(&mut hasher);
            let signature = hasher.finish();
            if *self.last_signature.borrow() == Some(signature) {
                return;
            }
            self.last_signature.replace(Some(signature));

            let tray = self.tray.borrow();
            let Some(tray) = tray.as_ref() else { return };
            if let Ok(icon) = native_icon(rgba, width, height) {
                let _ = tray.set_icon(Some(icon));
            }
            let _ = tray.set_tooltip(Some(tooltip.as_str()));
        }
    }

    #[cfg(target_os = "windows")]
    fn screen_bounds_containing(x: f64, y: f64) -> Option<(f32, f32, f32, f32)> {
        use windows_sys::Win32::Foundation::POINT;
        use windows_sys::Win32::Graphics::Gdi::{
            GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromPoint,
        };

        unsafe {
            let monitor = MonitorFromPoint(
                POINT {
                    x: x.round() as i32,
                    y: y.round() as i32,
                },
                MONITOR_DEFAULTTONEAREST,
            );
            if monitor.is_null() {
                return None;
            }
            let mut info = MONITORINFO::default();
            info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
            if GetMonitorInfoW(monitor, &mut info) == 0 {
                return None;
            }
            let work = info.rcWork;
            Some((
                work.left as f32,
                work.top as f32,
                (work.right - work.left) as f32,
                (work.bottom - work.top) as f32,
            ))
        }
    }

    #[cfg(target_os = "macos")]
    fn screen_bounds_containing(_x: f64, _y: f64) -> Option<(f32, f32, f32, f32)> {
        // CGDisplayBounds uses points while tray-icon events are physical
        // pixels. pixels_wide/pixels_high keep Retina displays aligned with
        // the event coordinates used by the popover placement code.
        let display = core_graphics::display::CGDisplay::main();
        let bounds = display.bounds();
        let scale = if bounds.size.width > 0.0 {
            display.pixels_wide() as f64 / bounds.size.width
        } else {
            1.0
        };
        Some((
            (bounds.origin.x * scale) as f32,
            (bounds.origin.y * scale) as f32,
            display.pixels_wide() as f32,
            display.pixels_high() as f32,
        ))
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    fn screen_bounds_containing(_x: f64, _y: f64) -> Option<(f32, f32, f32, f32)> {
        None
    }

    #[cfg(target_os = "macos")]
    fn tray_icon_scale_factor() -> f64 {
        let display = core_graphics::display::CGDisplay::main();
        let bounds = display.bounds();
        if bounds.size.width > 0.0 {
            display.pixels_wide() as f64 / bounds.size.width
        } else {
            1.0
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn tray_icon_scale_factor() -> f64 {
        1.0
    }

    fn native_icon(
        rgba: Vec<u8>,
        width: u32,
        height: u32,
    ) -> Result<tray_icon::Icon, tray_icon::BadIcon> {
        tray_icon::Icon::from_rgba_with_scale(rgba, width, height, tray_icon_scale_factor())
    }

    fn append_menu_item(
        menu: &Menu,
        id: &'static str,
        label: &'static str,
        enabled: bool,
    ) -> MenuItem {
        let item = MenuItem::with_id(id, label, enabled, None);
        if let Err(error) = menu.append(&item) {
            eprintln!("native tray menu item '{label}' unavailable: {error}");
        }
        item
    }

    fn append_menu_separator(menu: &Menu) {
        let separator = PredefinedMenuItem::separator();
        if let Err(error) = menu.append(&separator) {
            eprintln!("native tray menu separator unavailable: {error}");
        }
    }

    fn build_native_menu() -> (Menu, NativeMenuItems) {
        let menu = Menu::new();
        let mut protection = None;
        let mut adblock = None;
        let mut pause_adblock = None;
        let mut firewall = None;
        let mut firewall_mode = None;
        let mut input_policy = None;
        let mut pending = None;
        let mut encrypted_dns = None;
        for element in NATIVE_TRAY_MENU_ELEMENTS {
            match *element {
                NativeTrayMenuElement::Separator => append_menu_separator(&menu),
                NativeTrayMenuElement::Item { id, label, enabled } => {
                    let item = append_menu_item(&menu, id, label, enabled);
                    match id {
                        PROTECTION_MENU_ID => protection = Some(item),
                        TOGGLE_ADBLOCK_MENU_ID => adblock = Some(item),
                        PAUSE_ADBLOCK_MENU_ID => pause_adblock = Some(item),
                        TOGGLE_FIREWALL_MENU_ID => firewall = Some(item),
                        FIREWALL_MODE_MENU_ID => firewall_mode = Some(item),
                        INPUT_POLICY_MENU_ID => input_policy = Some(item),
                        REVIEW_PENDING_MENU_ID => pending = Some(item),
                        TOGGLE_ENCRYPTED_DNS_MENU_ID => encrypted_dns = Some(item),
                        _ => {}
                    }
                }
            }
        }
        (
            menu,
            NativeMenuItems {
                protection: protection.expect("native tray menu specification missing protection"),
                adblock: adblock.expect("native tray menu specification missing adblock"),
                pause_adblock: pause_adblock
                    .expect("native tray menu specification missing pause adblock"),
                firewall: firewall.expect("native tray menu specification missing firewall"),
                firewall_mode: firewall_mode
                    .expect("native tray menu specification missing firewall mode"),
                input_policy: input_policy
                    .expect("native tray menu specification missing input policy"),
                pending: pending.expect("native tray menu specification missing pending"),
                encrypted_dns: encrypted_dns
                    .expect("native tray menu specification missing encrypted DNS"),
            },
        )
    }

    fn install_event_handlers(command_tx: &Sender<TrayCommand>) {
        TrayIconEvent::set_event_handler(Some({
            let command_tx = command_tx.clone();
            move |event: TrayIconEvent| {
                if let TrayIconEvent::Click {
                    position,
                    rect,
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                {
                    let (x, y) = if rect.size.width > 0 && rect.size.height > 0 {
                        (
                            rect.position.x + rect.size.width as f64 / 2.0,
                            rect.position.y + rect.size.height as f64 / 2.0,
                        )
                    } else {
                        (position.x, position.y)
                    };
                    let mut anchor = TrayAnchor::new(x as f32, y as f32);
                    anchor.screen = screen_bounds_containing(x, y);
                    let _ = command_tx.send(TrayCommand::TogglePanel {
                        activation_token: None,
                        position: Some(anchor),
                    });
                }
            }
        }));

        MenuEvent::set_event_handler(Some(Arc::new({
            let command_tx = command_tx.clone();
            move |event: MenuEvent| {
                if let Some(command) = native_tray_menu_command(event.id.0.as_str()) {
                    let _ = command_tx.send(command);
                }
            }
        })));
    }
}

#[cfg(not(target_os = "linux"))]
pub fn new_tray(
    command_tx: Sender<TrayCommand>,
    _preference: TrayBackendPreference,
) -> Result<AppTray, Box<dyn Error>> {
    Ok(AppTray::new(command_tx))
}

#[cfg(test)]
mod tests {
    use super::{
        FIREWALL_MODE_MENU_ID, INPUT_POLICY_MENU_ID, NATIVE_TRAY_MENU_ELEMENTS,
        NativeTrayMenuElement, OPEN_ADBLOCK_MENU_ID, OPEN_FIREWALL_MENU_ID, OPEN_MAIN_MENU_ID,
        OPEN_QUICK_MENU_ID, PAUSE_ADBLOCK_MENU_ID, PROTECTION_MENU_ID, QUIT_MENU_ID,
        QUIT_STOP_MENU_ID, REVIEW_PENDING_MENU_ID, TOGGLE_ADBLOCK_MENU_ID,
        TOGGLE_ENCRYPTED_DNS_MENU_ID, TOGGLE_FIREWALL_MENU_ID, TrayCommand,
        TrayFirewallCapabilities, TrayProtectionState, UPDATE_LISTS_MENU_ID, add_attention_overlay,
        add_protection_overlay, add_tls_overlay, native_tray_menu_command,
        next_firewall_mode_for_capabilities, next_input_policy_for_capabilities,
        scorecard_review_label, set_tray_scorecard_review_state, tray_scorecard_review_state,
    };

    #[test]
    fn native_menu_structure_contains_full_parity_set() {
        let items: Vec<(&str, &str, bool)> = NATIVE_TRAY_MENU_ELEMENTS
            .iter()
            .filter_map(|element| match element {
                NativeTrayMenuElement::Item { id, label, enabled } => Some((*id, *label, *enabled)),
                NativeTrayMenuElement::Separator => None,
            })
            .collect();
        assert_eq!(
            items,
            vec![
                (PROTECTION_MENU_ID, "Space Net Monitor", false),
                (OPEN_QUICK_MENU_ID, "Open quick activity", true),
                (OPEN_MAIN_MENU_ID, "Open Space Net Monitor", true),
                (TOGGLE_ADBLOCK_MENU_ID, "Adblock on/off", true),
                (PAUSE_ADBLOCK_MENU_ID, "Pause/resume Adblock", true),
                (UPDATE_LISTS_MENU_ID, "Update lists now", true),
                (TOGGLE_FIREWALL_MENU_ID, "Firewall on/off", true),
                (FIREWALL_MODE_MENU_ID, "Firewall mode", true),
                (INPUT_POLICY_MENU_ID, "Inbound policy", true),
                (REVIEW_PENDING_MENU_ID, "Pending connections", true),
                (TOGGLE_ENCRYPTED_DNS_MENU_ID, "Encrypted DNS on/off", true),
                (OPEN_ADBLOCK_MENU_ID, "Open Adblock tab", true),
                (OPEN_FIREWALL_MENU_ID, "Open Firewall tab", true),
                (QUIT_MENU_ID, "Quit (protection keeps running)", true),
                (QUIT_STOP_MENU_ID, "Quit and stop protection", true),
            ]
        );
        assert_eq!(
            NATIVE_TRAY_MENU_ELEMENTS
                .iter()
                .filter(|element| matches!(element, NativeTrayMenuElement::Separator))
                .count(),
            4
        );
    }

    #[test]
    fn native_menu_ids_map_to_shared_tray_commands() {
        let expected = [
            (
                OPEN_QUICK_MENU_ID,
                TrayCommand::TogglePanel {
                    activation_token: None,
                    position: None,
                },
            ),
            (OPEN_MAIN_MENU_ID, TrayCommand::OpenMain),
            (TOGGLE_ADBLOCK_MENU_ID, TrayCommand::ToggleAdblock),
            (PAUSE_ADBLOCK_MENU_ID, TrayCommand::PauseAdblock),
            (UPDATE_LISTS_MENU_ID, TrayCommand::UpdateLists),
            (TOGGLE_FIREWALL_MENU_ID, TrayCommand::ToggleFirewall),
            (FIREWALL_MODE_MENU_ID, TrayCommand::CycleFirewallMode),
            (INPUT_POLICY_MENU_ID, TrayCommand::CycleInputPolicy),
            (REVIEW_PENDING_MENU_ID, TrayCommand::ReviewPending),
            (
                TOGGLE_ENCRYPTED_DNS_MENU_ID,
                TrayCommand::ToggleEncryptedDns,
            ),
            (OPEN_ADBLOCK_MENU_ID, TrayCommand::OpenAdblockTab),
            (OPEN_FIREWALL_MENU_ID, TrayCommand::OpenFirewallTab),
            (QUIT_MENU_ID, TrayCommand::Quit),
            (QUIT_STOP_MENU_ID, TrayCommand::QuitStopProtection),
        ];
        for (id, command) in expected {
            assert_eq!(native_tray_menu_command(id), Some(command), "id {id}");
        }
        assert!(native_tray_menu_command(PROTECTION_MENU_ID).is_none());
        assert!(native_tray_menu_command("unknown").is_none());
    }

    #[test]
    fn scorecard_review_state_is_bounded_to_visibility_and_count() {
        assert!(set_tray_scorecard_review_state(true, 3));
        assert_eq!(tray_scorecard_review_state(), (true, 3));
        assert!(!set_tray_scorecard_review_state(true, 3));
        assert!(set_tray_scorecard_review_state(true, 4));
        assert_eq!(scorecard_review_label(4), "Review: 4");
        assert!(set_tray_scorecard_review_state(false, 0));
        assert_eq!(tray_scorecard_review_state(), (false, 0));
    }

    #[test]
    fn native_windows_macos_menu_specification_has_no_scorecard_entries() {
        assert!(
            !NATIVE_TRAY_MENU_ELEMENTS
                .iter()
                .any(|element| match element {
                    NativeTrayMenuElement::Item { label, .. } => {
                        label.contains("Scorecard") || label.starts_with("Review:")
                    }
                    NativeTrayMenuElement::Separator => false,
                })
        );
    }

    #[test]
    fn tray_firewall_mode_cycle_matches_backend_capabilities() {
        let linux = TrayFirewallCapabilities {
            ask_mode: true,
            input_reject: true,
        };
        assert_eq!(
            next_firewall_mode_for_capabilities("ask", linux),
            "silent_allow"
        );
        assert_eq!(
            next_firewall_mode_for_capabilities("silent_allow", linux),
            "silent_deny"
        );
        assert_eq!(
            next_firewall_mode_for_capabilities("silent_deny", linux),
            "ask"
        );
        for capabilities in [
            TrayFirewallCapabilities {
                ask_mode: false,
                input_reject: false,
            },
            TrayFirewallCapabilities {
                ask_mode: false,
                input_reject: true,
            },
        ] {
            assert_eq!(
                next_firewall_mode_for_capabilities("silent_allow", capabilities),
                "silent_deny"
            );
            assert_eq!(
                next_firewall_mode_for_capabilities("silent_deny", capabilities),
                "silent_allow"
            );
            assert_eq!(
                next_firewall_mode_for_capabilities("ask", capabilities),
                "silent_allow"
            );
        }
    }

    #[test]
    fn tray_input_policy_cycle_matches_backend_capabilities() {
        let reject_capable = TrayFirewallCapabilities {
            ask_mode: true,
            input_reject: true,
        };
        assert_eq!(
            next_input_policy_for_capabilities("allow_all", reject_capable),
            "drop"
        );
        assert_eq!(
            next_input_policy_for_capabilities("drop", reject_capable),
            "reject"
        );
        assert_eq!(
            next_input_policy_for_capabilities("reject", reject_capable),
            "allow_all"
        );

        let reject_incapable = TrayFirewallCapabilities {
            ask_mode: false,
            input_reject: false,
        };
        assert_eq!(
            next_input_policy_for_capabilities("allow_all", reject_incapable),
            "drop"
        );
        assert_eq!(
            next_input_policy_for_capabilities("drop", reject_incapable),
            "allow_all"
        );
        assert_eq!(
            next_input_policy_for_capabilities("reject", reject_incapable),
            "allow_all"
        );
    }

    #[test]
    fn attention_overlay_marks_top_right() {
        let rgba = add_attention_overlay(vec![0; 32 * 32 * 4], 32, 32);
        let center = ((8 * 32 + 24) * 4) as usize;
        assert_eq!(&rgba[center..center + 4], &[224, 72, 82, 255]);
        assert_eq!(rgba.len(), 32 * 32 * 4);
    }

    #[test]
    fn tls_overlay_marks_top_left() {
        let rgba = add_tls_overlay(vec![0; 32 * 32 * 4], 32, 32);
        // Ring pixel of the magnifier.
        let ring = ((9 * 32 + 5) * 4) as usize;
        assert_eq!(&rgba[ring..ring + 4], &[45, 224, 190, 255]);
        // Pixels far outside the glyph stay untouched.
        let far = ((28 * 32 + 28) * 4) as usize;
        assert_eq!(&rgba[far..far + 4], &[0, 0, 0, 0]);
        // Small or malformed buffers pass through unchanged.
        assert_eq!(add_tls_overlay(vec![7; 8], 2, 2), vec![7; 8]);
    }

    #[test]
    fn protection_overlay_marks_bottom_left_with_distinct_shape() {
        let off = add_protection_overlay(vec![0; 32 * 32 * 4], 32, 32, TrayProtectionState::Off);
        let paused =
            add_protection_overlay(vec![0; 32 * 32 * 4], 32, 32, TrayProtectionState::Paused);
        let error =
            add_protection_overlay(vec![0; 32 * 32 * 4], 32, 32, TrayProtectionState::Error);
        assert_ne!(off, paused);
        assert_ne!(paused, error);
        assert!(off.iter().any(|value| *value != 0));
    }
}
