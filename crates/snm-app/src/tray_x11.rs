use crossbeam_channel::{Receiver, Sender, bounded};
use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::JoinHandle;
use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::xinput::{self, ConnectionExt as XInputConnectionExt};
use x11rb::protocol::xproto::{
    Atom, AtomEnum, ClientMessageEvent, ConnectionExt, CreateGCAux, CreateWindowAux, EventMask,
    ImageFormat, PropMode, Window, WindowClass,
};
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;

use crate::tray::{
    TRAY_MENU_OPEN, TRAY_PANEL_OPEN, TrayAnchor, TrayCommand, tray_menu_height,
    tray_scorecard_review_state,
};

const ICON_SIZE: u16 = 24;
const ICON_BACKGROUND: (u8, u8, u8) = (23, 26, 33);

static TRAY_MENU_XID: AtomicU32 = AtomicU32::new(x11rb::NONE);
static TRAY_PANEL_XID: AtomicU32 = AtomicU32::new(x11rb::NONE);

pub(crate) fn register_menu_window(window: Window) {
    TRAY_MENU_XID.store(window, Ordering::Relaxed);
}

pub(crate) fn register_panel_window(window: Window) {
    TRAY_PANEL_XID.store(window, Ordering::Relaxed);
}

pub(crate) fn clear_menu_window(window: Window) {
    let _ =
        TRAY_MENU_XID.compare_exchange(window, x11rb::NONE, Ordering::Relaxed, Ordering::Relaxed);
}

pub(crate) fn clear_panel_window(window: Window) {
    let _ =
        TRAY_PANEL_XID.compare_exchange(window, x11rb::NONE, Ordering::Relaxed, Ordering::Relaxed);
}

fn point_inside_window(
    conn: &RustConnection,
    root: Window,
    window: Window,
    root_x: i16,
    root_y: i16,
) -> bool {
    if window == x11rb::NONE {
        return false;
    }
    let geometry = conn
        .get_geometry(window)
        .ok()
        .and_then(|cookie| cookie.reply().ok());
    let translated = conn
        .translate_coordinates(window, root, 0, 0)
        .ok()
        .and_then(|cookie| cookie.reply().ok());
    if let (Some(geometry), Some(translated)) = (geometry, translated) {
        root_x >= translated.dst_x
            && root_x < translated.dst_x + geometry.width as i16
            && root_y >= translated.dst_y
            && root_y < translated.dst_y + geometry.height as i16
    } else {
        false
    }
}

type XResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

#[derive(Clone)]
pub struct LegacyIconFrame {
    pub rgba: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Copy)]
struct Atoms {
    tray_opcode: Atom,
    xembed_info: Atom,
    wake: Atom,
}

pub struct LegacyTray {
    frame_tx: Sender<LegacyIconFrame>,
    conn: Arc<RustConnection>,
    icon: Window,
    wake_atom: Atom,
    _thread: JoinHandle<()>,
}

pub fn legacy_host_available() -> bool {
    let Ok((conn, screen_num)) = x11rb::connect(None) else {
        return false;
    };
    let selection = format!("_NET_SYSTEM_TRAY_S{screen_num}");
    let Ok(selection) = conn.intern_atom(false, selection.as_bytes()) else {
        return false;
    };
    let Ok(selection) = selection.reply() else {
        return false;
    };
    let Ok(owner) = conn.get_selection_owner(selection.atom) else {
        return false;
    };
    owner
        .reply()
        .map(|reply| reply.owner != x11rb::NONE)
        .unwrap_or(false)
}

impl LegacyTray {
    pub fn start(command_tx: Sender<TrayCommand>) -> XResult<Self> {
        let (conn, screen_num) = x11rb::connect(None)?;
        let conn = Arc::new(conn);
        let screen = conn.setup().roots[screen_num].clone();
        let atoms = Atoms {
            tray_opcode: intern_atom(&conn, "_NET_SYSTEM_TRAY_OPCODE")?,
            xembed_info: intern_atom(&conn, "_XEMBED_INFO")?,
            wake: intern_atom(&conn, "SPACENETMON_TRAY_WAKE")?,
        };
        let selection = intern_atom(&conn, &format!("_NET_SYSTEM_TRAY_S{screen_num}"))?;
        let owner = conn.get_selection_owner(selection)?.reply()?.owner;
        if owner == x11rb::NONE {
            return Err("no legacy XEmbed system-tray selection owner".into());
        }

        let icon = conn.generate_id()?;
        let window_values = CreateWindowAux::new()
            .background_pixel(screen.black_pixel)
            .event_mask(
                EventMask::EXPOSURE
                    | EventMask::STRUCTURE_NOTIFY
                    | EventMask::BUTTON_PRESS
                    | EventMask::BUTTON_RELEASE,
            );
        conn.create_window(
            x11rb::COPY_DEPTH_FROM_PARENT,
            icon,
            screen.root,
            0,
            0,
            ICON_SIZE,
            ICON_SIZE,
            0,
            WindowClass::INPUT_OUTPUT,
            screen.root_visual,
            &window_values,
        )?
        .check()?;
        conn.change_property8(
            PropMode::REPLACE,
            icon,
            AtomEnum::WM_NAME,
            AtomEnum::STRING,
            b"Space Net Monitor",
        )?
        .check()?;
        conn.change_property8(
            PropMode::REPLACE,
            icon,
            AtomEnum::WM_CLASS,
            AtomEnum::STRING,
            b"spacenetmon\0spacenetmon\0",
        )?
        .check()?;
        let cardinal = intern_atom(&conn, "CARDINAL")?;
        let pid_atom = intern_atom(&conn, "_NET_WM_PID")?;
        conn.change_property32(
            PropMode::REPLACE,
            icon,
            pid_atom,
            cardinal,
            &[std::process::id()],
        )?
        .check()?;
        // XEmbed version 0, XEMBED_MAPPED (1): the tray embedder owns mapping.
        conn.change_property32(
            PropMode::REPLACE,
            icon,
            atoms.xembed_info,
            atoms.xembed_info,
            &[0, 1],
        )?
        .check()?;

        let gc = conn.generate_id()?;
        conn.create_gc(gc, icon, &CreateGCAux::new())?.check()?;
        // SYSTEM_TRAY_REQUEST_DOCK is opcode 0; data[2] is the client window.
        let dock = ClientMessageEvent::new(
            32,
            owner,
            atoms.tray_opcode,
            [x11rb::CURRENT_TIME, 0, icon, 0, 0],
        );
        conn.send_event(false, owner, EventMask::NO_EVENT, dock)?
            .check()?;
        conn.flush()?;

        let (frame_tx, frame_rx) = bounded(2);
        let thread_conn = Arc::clone(&conn);
        let thread = std::thread::Builder::new()
            .name("spacenetmon-xembed-tray".into())
            .spawn(move || {
                if let Err(error) =
                    event_loop(thread_conn, screen, icon, gc, atoms, frame_rx, command_tx)
                {
                    eprintln!("legacy tray event loop stopped: {error}");
                }
            })?;

        Ok(Self {
            frame_tx,
            conn,
            icon,
            wake_atom: atoms.wake,
            _thread: thread,
        })
    }

    pub fn update_icon(&self, rgba: Vec<u8>, width: u32, height: u32) {
        // Icon frames are replaceable. If the X event thread is congested,
        // dropping this frame is better than buffering a growing sequence of
        // stale images; a later frame carries the complete current icon.
        if self
            .frame_tx
            .try_send(LegacyIconFrame {
                rgba,
                width,
                height,
            })
            .is_err()
        {
            return;
        }
        let wake = ClientMessageEvent::new(32, self.icon, self.wake_atom, [0, 0, 0, 0, 0]);
        if self
            .conn
            .send_event(false, self.icon, EventMask::NO_EVENT, wake)
            .is_ok()
        {
            let _ = self.conn.flush();
        }
    }
}

fn intern_atom(conn: &RustConnection, name: &str) -> XResult<Atom> {
    Ok(conn.intern_atom(false, name.as_bytes())?.reply()?.atom)
}

fn event_loop(
    conn: Arc<RustConnection>,
    screen: x11rb::protocol::xproto::Screen,
    icon: Window,
    gc: u32,
    atoms: Atoms,
    frame_rx: Receiver<LegacyIconFrame>,
    command_tx: Sender<TrayCommand>,
) -> XResult<()> {
    let mut icon_width = ICON_SIZE;
    let mut icon_height = ICON_SIZE;
    let mut frame = None;
    let mut menu_open: Option<(i16, i16, u16, u16, std::time::Instant)> = None;
    let mut panel_rect: Option<(i16, i16, u16, u16, std::time::Instant)> = None;
    let mut icon_center: Option<(i16, i16)> = None;
    if conn
        .xinput_xi_query_version(2, 0)
        .ok()
        .and_then(|cookie| cookie.reply().ok())
        .is_some()
    {
        let mask = xinput::EventMask {
            deviceid: 1, // XIAllMasterDevices
            mask: vec![xinput::XIEventMask::RAW_BUTTON_PRESS | xinput::XIEventMask::RAW_KEY_PRESS],
        };
        let _ = conn.xinput_xi_select_events(screen.root, &[mask]);
        let _ = conn.flush();
    }

    loop {
        match conn.wait_for_event()? {
            Event::ConfigureNotify(event) if event.window == icon => {
                icon_width = event.width.max(1);
                icon_height = event.height.max(1);
                draw_icon(
                    &conn,
                    &screen,
                    icon,
                    gc,
                    icon_width,
                    icon_height,
                    frame.as_ref(),
                );
            }
            Event::Expose(event) if event.window == icon && event.count == 0 => {
                draw_icon(
                    &conn,
                    &screen,
                    icon,
                    gc,
                    icon_width,
                    icon_height,
                    frame.as_ref(),
                );
            }
            Event::ClientMessage(event) if event.window == icon && event.type_ == atoms.wake => {
                while let Ok(next) = frame_rx.try_recv() {
                    frame = Some(next);
                }
                draw_icon(
                    &conn,
                    &screen,
                    icon,
                    gc,
                    icon_width,
                    icon_height,
                    frame.as_ref(),
                );
            }
            Event::DestroyNotify(event) if event.window == icon => return Ok(()),
            Event::ButtonPress(event) if event.event == icon => {
                let anchor = icon_anchor(&conn, &screen, icon);
                if event.detail == 1 {
                    icon_center = Some((anchor.x as i16, anchor.y as i16));
                    let rect = panel_rectangle(anchor, &screen);
                    panel_rect = Some((rect.0, rect.1, rect.2, rect.3, std::time::Instant::now()));
                    let _ = command_tx.send(TrayCommand::TogglePanel {
                        activation_token: None,
                        position: Some(anchor),
                    });
                } else if event.detail == 3 {
                    menu_open = Some((menu_rectangle(anchor, &screen), std::time::Instant::now()))
                        .map(|(rect, opened)| (rect.0, rect.1, rect.2, rect.3, opened));
                    let _ = command_tx.send(TrayCommand::ShowMenu { position: anchor });
                }
            }
            Event::XinputRawButtonPress(_event) => {
                let pointer = conn
                    .query_pointer(screen.root)
                    .ok()
                    .and_then(|cookie| cookie.reply().ok());
                if let Some(pointer) = pointer {
                    let on_tray_icon = icon_center.is_some_and(|(x, y)| {
                        (pointer.root_x - x).abs() <= 14 && (pointer.root_y - y).abs() <= 14
                    });
                    let menu_xid = TRAY_MENU_XID.load(Ordering::Relaxed);
                    let inside_menu_window = point_inside_window(
                        &conn,
                        screen.root,
                        menu_xid,
                        pointer.root_x,
                        pointer.root_y,
                    );
                    if TRAY_MENU_OPEN.load(Ordering::Relaxed)
                        && let Some((x, y, width, height, opened)) = menu_open
                        && opened.elapsed() > std::time::Duration::from_millis(300)
                        && !inside_menu_window
                        && (pointer.root_x < x
                            || pointer.root_x >= x + width as i16
                            || pointer.root_y < y
                            || pointer.root_y >= y + height as i16)
                    {
                        menu_open = None;
                        let _ = command_tx.send(TrayCommand::HideMenu);
                    }
                    let panel_xid = TRAY_PANEL_XID.load(Ordering::Relaxed);
                    let inside_panel_window = point_inside_window(
                        &conn,
                        screen.root,
                        panel_xid,
                        pointer.root_x,
                        pointer.root_y,
                    );
                    if !on_tray_icon
                        && TRAY_PANEL_OPEN.load(Ordering::Relaxed)
                        && let Some((x, y, width, height, opened)) = panel_rect
                        && opened.elapsed() > std::time::Duration::from_millis(300)
                        && !inside_panel_window
                        && (pointer.root_x < x
                            || pointer.root_x >= x + width as i16
                            || pointer.root_y < y
                            || pointer.root_y >= y + height as i16)
                    {
                        let _ = command_tx.send(TrayCommand::HidePanel);
                    }
                }
            }
            Event::XinputRawKeyPress(event) if event.detail == 9 => {
                if menu_open.take().is_some() && TRAY_MENU_OPEN.load(Ordering::Relaxed) {
                    let _ = command_tx.send(TrayCommand::HideMenu);
                } else if TRAY_PANEL_OPEN.load(Ordering::Relaxed) {
                    let _ = command_tx.send(TrayCommand::HidePanel);
                }
            }
            _ => {}
        }
    }
}

pub(crate) fn panel_rectangle(
    anchor: TrayAnchor,
    screen: &x11rb::protocol::xproto::Screen,
) -> (i16, i16, u16, u16) {
    let width = 430u16;
    let height = 640u16;
    let margin = 6i16;
    let icon_half = 8i16;
    let x =
        (anchor.x as i16 - width as i16 / 2).clamp(0, screen.width_in_pixels as i16 - width as i16);
    let lower_half = anchor.y >= screen.height_in_pixels as f32 / 2.0;
    let y = if lower_half {
        anchor.y as i16 - icon_half - height as i16 - margin
    } else {
        anchor.y as i16 + icon_half + margin
    };
    (x, y, width, height)
}

pub(crate) fn menu_rectangle(
    anchor: TrayAnchor,
    screen: &x11rb::protocol::xproto::Screen,
) -> (i16, i16, u16, u16) {
    let width = 292u16;
    let height = tray_menu_height(tray_scorecard_review_state().0)
        .round()
        .max(1.0) as u16;
    let margin = 4i16;
    let icon_half = 8i16;
    let x =
        (anchor.x as i16 - width as i16 / 2).clamp(0, screen.width_in_pixels as i16 - width as i16);
    let lower_half = anchor.y >= screen.height_in_pixels as f32 / 2.0;
    let y = if lower_half {
        anchor.y as i16 - icon_half - height as i16 - margin
    } else {
        anchor.y as i16 + icon_half + margin
    };
    (x, y, width, height)
}

fn icon_anchor(
    conn: &RustConnection,
    screen: &x11rb::protocol::xproto::Screen,
    icon: Window,
) -> TrayAnchor {
    let geometry = conn
        .get_geometry(icon)
        .ok()
        .and_then(|cookie| cookie.reply().ok());
    let translated = conn
        .translate_coordinates(icon, screen.root, 0, 0)
        .ok()
        .and_then(|cookie| cookie.reply().ok());
    let (mut x, mut y) = (
        screen.width_in_pixels as f32 / 2.0,
        screen.height_in_pixels as f32 / 2.0,
    );
    if let (Some(geometry), Some(translated)) = (geometry, translated) {
        x = translated.dst_x as f32 + geometry.width as f32 / 2.0;
        y = translated.dst_y as f32 + geometry.height as f32 / 2.0;
    }
    let mut anchor = TrayAnchor::new(x, y);
    anchor.screen = Some((
        0.0,
        0.0,
        screen.width_in_pixels as f32,
        screen.height_in_pixels as f32,
    ));
    anchor
}

fn draw_icon(
    conn: &RustConnection,
    screen: &x11rb::protocol::xproto::Screen,
    icon: Window,
    gc: u32,
    width: u16,
    height: u16,
    frame: Option<&LegacyIconFrame>,
) {
    let width = width.clamp(1, 128);
    let height = height.clamp(1, 128);
    let data = frame
        .map(|frame| rgba_to_scaled_bgrx(frame, width.into(), height.into(), ICON_BACKGROUND))
        .unwrap_or_else(|| vec![0; usize::from(width) * usize::from(height) * 4]);
    if conn
        .put_image(
            ImageFormat::Z_PIXMAP,
            icon,
            gc,
            width,
            height,
            0,
            0,
            0,
            screen.root_depth,
            &data,
        )
        .is_ok()
    {
        let _ = conn.flush();
    }
}

fn rgba_to_scaled_bgrx(
    frame: &LegacyIconFrame,
    width: u32,
    height: u32,
    background: (u8, u8, u8),
) -> Vec<u8> {
    let mut out = Vec::with_capacity(width as usize * height as usize * 4);
    for y in 0..height {
        let source_y = ((u64::from(y) * u64::from(frame.height)) / u64::from(height.max(1))) as u32;
        for x in 0..width {
            let source_x =
                ((u64::from(x) * u64::from(frame.width)) / u64::from(width.max(1))) as u32;
            let offset = ((source_y.min(frame.height.saturating_sub(1)) * frame.width
                + source_x.min(frame.width.saturating_sub(1)))
                * 4) as usize;
            let r = frame.rgba.get(offset).copied().unwrap_or(0);
            let g = frame.rgba.get(offset + 1).copied().unwrap_or(0);
            let b = frame.rgba.get(offset + 2).copied().unwrap_or(0);
            let a = u32::from(frame.rgba.get(offset + 3).copied().unwrap_or(255));
            let inv = 255 - a;
            let r = ((u32::from(r) * a + u32::from(background.0) * inv) / 255) as u8;
            let g = ((u32::from(g) * a + u32::from(background.1) * inv) / 255) as u8;
            let b = ((u32::from(b) * a + u32::from(background.2) * inv) / 255) as u8;
            // A 24-bit TrueColor pixel 0xRRGGBB is B,G,R,X in memory on the
            // little-endian X11 connections used by Linux desktop systems.
            out.extend_from_slice(&[b, g, r, 0]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{LegacyIconFrame, rgba_to_scaled_bgrx};

    #[test]
    fn transparent_pixels_are_composited_to_tray_background() {
        let frame = LegacyIconFrame {
            rgba: vec![0, 0, 0, 0],
            width: 1,
            height: 1,
        };
        assert_eq!(
            rgba_to_scaled_bgrx(&frame, 1, 1, (23, 26, 33)),
            vec![33, 26, 23, 0]
        );
    }

    #[test]
    fn opaque_pixels_scale_without_color_channel_swap() {
        let frame = LegacyIconFrame {
            rgba: vec![200, 100, 50, 255, 1, 2, 3, 255, 4, 5, 6, 255, 7, 8, 9, 255],
            width: 2,
            height: 2,
        };
        assert_eq!(
            &rgba_to_scaled_bgrx(&frame, 1, 1, (0, 0, 0))[..4],
            &[50, 100, 200, 0]
        );
    }
}
