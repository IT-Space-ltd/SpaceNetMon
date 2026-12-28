use crate::*;

pub(crate) fn start_tray_command_forwarder(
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
pub(crate) fn configure_x11_popup(window: &slint::Window, window_type: &str) -> Option<u32> {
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

pub(crate) fn tray_menu_position(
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

pub(crate) fn show_tray_menu(menu: &TrayMenu, anchor: tray::TrayAnchor) {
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

pub(crate) fn hide_tray_menu(menu: &TrayMenu) {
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

pub(crate) fn tray_popover_position(anchor: tray::TrayAnchor, scale_factor: f32) -> (i32, i32) {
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

pub(crate) fn show_tray_panel(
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

pub(crate) fn hide_tray_panel(panel: &TrayPanel) {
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

pub(crate) fn cap_connection_model_rows(
    conn_rows: &mut Vec<ConnRow>,
    visible: &mut Vec<VisibleConn>,
) {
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

pub(crate) fn cap_app_model_rows(app_rows: &mut Vec<AppRow>, visible_entries: &mut Vec<String>) {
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

pub(crate) fn invalidate_catalog_coverage(shared_state: &Arc<Mutex<CatalogCoverageUiState>>) {
    shared_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .finished_at = None;
}

pub(crate) fn refresh_catalog_coverage(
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

pub(crate) fn catalog_coverage_summary(
    shared_state: &Arc<Mutex<CatalogCoverageUiState>>,
) -> Option<(usize, usize)> {
    shared_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .summary
}
