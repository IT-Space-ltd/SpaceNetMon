use crossbeam_channel::Sender;
use std::collections::hash_map::DefaultHasher;
use std::error::Error;
use std::hash::{Hash, Hasher};
use std::sync::atomic::AtomicBool;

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
    Quit,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrayBackendPreference {
    Auto,
    Modern,
    Legacy,
}

pub static TRAY_PANEL_OPEN: AtomicBool = AtomicBool::new(false);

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
        TrayCommand, add_attention_overlay, fmt_rate, make_tray_icon_rgba,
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
            vec![
                ksni::menu::StandardItem {
                    label: "Open quick activity".into(),
                    icon_name: "view-statistics".into(),
                    activate: Box::new(|tray: &mut Self| tray.toggle_panel(None)),
                    ..Default::default()
                }
                .into(),
                ksni::menu::StandardItem {
                    label: "Quit Space Net Monitor".into(),
                    icon_name: "application-exit".into(),
                    activate: Box::new(|tray: &mut Self| tray.send_command(TrayCommand::Quit)),
                    ..Default::default()
                }
                .into(),
            ]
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

        pub fn update(&self, history: &History) {
            let Some(backend) = &self.backend else { return };
            let latest = history.back().copied().unwrap_or_default();
            let mut tooltip = format!("↓ {}  ↑ {}", fmt_rate(latest.rx), fmt_rate(latest.tx));
            if *self.attention.borrow() {
                tooltip.push_str(" · firewall decision waiting");
            }
            let (mut rgba, width, height) = make_tray_icon_rgba(history);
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
        for pixel in rgba.chunks_exact_mut(4) {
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

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::{
        DefaultHasher, Hash, Hasher, History, Sender, TrayAnchor, TrayCommand,
        add_attention_overlay, fmt_rate, make_tray_icon_rgba,
    };
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::time::Duration;
    use tray_icon::menu::{Menu, MenuEvent, MenuItem};
    use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

    const QUIT_MENU_ID: &str = "spacenetmon-quit";

    pub struct AppTray {
        tray: Rc<RefCell<Option<TrayIcon>>>,
        last_signature: RefCell<Option<u64>>,
        attention: RefCell<bool>,
    }

    impl AppTray {
        pub fn new(command_tx: Sender<TrayCommand>) -> Self {
            install_event_handlers(&command_tx);

            let tray_slot = Rc::new(RefCell::new(None));
            let timer_slot = Rc::clone(&tray_slot);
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
                let menu = Menu::new();
                let quit = MenuItem::with_id(QUIT_MENU_ID, "Quit Space Net Monitor", true, None);
                if let Err(error) = menu.append(&quit) {
                    eprintln!("native tray quit menu unavailable: {error}");
                }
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
                last_signature: RefCell::new(None),
                attention: RefCell::new(false),
            }
        }

        pub fn set_attention(&self, attention: bool) {
            if self.attention.replace(attention) != attention {
                self.last_signature.replace(None);
            }
        }

        pub fn update(&self, history: &History) {
            let latest = history.back().copied().unwrap_or_default();
            let mut tooltip = format!("↓ {}  ↑ {}", fmt_rate(latest.rx), fmt_rate(latest.tx));
            if *self.attention.borrow() {
                tooltip.push_str(" · firewall decision waiting");
            }
            let (mut rgba, width, height) = make_tray_icon_rgba(history);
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
                if event.id.0 == QUIT_MENU_ID {
                    let _ = command_tx.send(TrayCommand::Quit);
                }
            }
        })));
    }
}

#[cfg(test)]
mod tests {
    use super::add_attention_overlay;

    #[test]
    fn attention_overlay_marks_top_right() {
        let rgba = add_attention_overlay(vec![0; 32 * 32 * 4], 32, 32);
        let center = ((8 * 32 + 24) * 4) as usize;
        assert_eq!(&rgba[center..center + 4], &[224, 72, 82, 255]);
        assert_eq!(rgba.len(), 32 * 32 * 4);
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
pub fn new_tray(
    command_tx: Sender<TrayCommand>,
    _preference: TrayBackendPreference,
) -> Result<AppTray, Box<dyn Error>> {
    Ok(AppTray::new(command_tx))
}
