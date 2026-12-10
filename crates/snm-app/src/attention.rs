//! Best-effort full-screen/do-not-disturb detection for firewall prompts.
//!
//! Detection is deliberately asynchronous. Desktop probes can involve X11 or
//! desktop-specific command-line settings tools, and the 150 ms UI timer must
//! never block on them.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

const REFRESH_AFTER: Duration = Duration::from_millis(1500);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PromptSuppression {
    #[default]
    None,
    Fullscreen,
    DoNotDisturb,
}

impl PromptSuppression {
    pub fn suppressed(self) -> bool {
        !matches!(self, Self::None)
    }

    pub fn reason(self) -> &'static str {
        match self {
            Self::None => "interactive",
            Self::Fullscreen => "a full-screen application is active",
            Self::DoNotDisturb => "do-not-disturb appears to be enabled",
        }
    }
}

struct CachedSuppression {
    checked: Instant,
    suppression: PromptSuppression,
}

static CACHE: Mutex<Option<CachedSuppression>> = Mutex::new(None);
static REFRESHING: AtomicBool = AtomicBool::new(false);

fn cache_lock() -> MutexGuard<'static, Option<CachedSuppression>> {
    CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn current() -> PromptSuppression {
    let now = Instant::now();
    let cached = cache_lock().as_ref().map(|cached| {
        if now.duration_since(cached.checked) < REFRESH_AFTER {
            (cached.suppression, true)
        } else {
            (cached.suppression, false)
        }
    });
    let (current, fresh) = cached.unwrap_or((PromptSuppression::None, false));
    if !fresh && !REFRESHING.swap(true, Ordering::SeqCst) {
        let spawned = std::thread::Builder::new()
            .name("spacenetmon-attention".into())
            .spawn(move || {
                let suppression = detect_platform();
                *cache_lock() = Some(CachedSuppression {
                    checked: Instant::now(),
                    suppression,
                });
                REFRESHING.store(false, Ordering::SeqCst);
            });
        if spawned.is_err() {
            REFRESHING.store(false, Ordering::SeqCst);
        }
    }
    current
}

#[cfg(target_os = "windows")]
fn detect_platform() -> PromptSuppression {
    use windows_sys::Win32::UI::Shell::{
        QUNS_BUSY, QUNS_PRESENTATION_MODE, QUNS_QUIET_TIME, QUNS_RUNNING_D3D_FULL_SCREEN,
        SHQueryUserNotificationState,
    };

    let mut state = 0;
    if unsafe { SHQueryUserNotificationState(&mut state) } < 0 {
        return PromptSuppression::None;
    }
    match state {
        QUNS_BUSY | QUNS_RUNNING_D3D_FULL_SCREEN => PromptSuppression::Fullscreen,
        QUNS_PRESENTATION_MODE | QUNS_QUIET_TIME => PromptSuppression::DoNotDisturb,
        _ => PromptSuppression::None,
    }
}

#[cfg(target_os = "linux")]
fn detect_platform() -> PromptSuppression {
    if linux_do_not_disturb() {
        return PromptSuppression::DoNotDisturb;
    }
    if linux_x11_fullscreen() {
        return PromptSuppression::Fullscreen;
    }
    PromptSuppression::None
}

#[cfg(target_os = "linux")]
fn command_stdout(program: &str, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(target_os = "linux")]
fn linux_do_not_disturb() -> bool {
    let desktop = std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if desktop.contains("gnome")
        && command_stdout(
            "gsettings",
            &["get", "org.gnome.desktop.notifications", "show-banners"],
        )
        .is_some_and(|value| value == "false")
    {
        return true;
    }
    if desktop.contains("xfce")
        && command_stdout(
            "xfconf-query",
            &["-c", "xfce4-notifyd", "-p", "/do-not-disturb"],
        )
        .is_some_and(|value| value.eq_ignore_ascii_case("true"))
    {
        return true;
    }
    // KDE does not expose a stable cross-version command for inhibition. The
    // qdbus probe below is intentionally optional and absence simply means
    // "unknown", never a blocking error for the desktop UI.
    if desktop.contains("kde")
        && command_stdout(
            "qdbus",
            &[
                "org.freedesktop.Notifications",
                "/org/freedesktop/Notifications",
                "org.freedesktop.Notifications.Inhibited",
            ],
        )
        .is_some_and(|value| value.eq_ignore_ascii_case("true"))
    {
        return true;
    }
    false
}

#[cfg(target_os = "linux")]
fn linux_x11_fullscreen() -> bool {
    use x11rb::connection::Connection;
    use x11rb::protocol::xproto::{AtomEnum, ConnectionExt};

    fn inner() -> Option<bool> {
        let (conn, screen_num) = x11rb::connect(None).ok()?;
        let screen = conn.setup().roots.get(screen_num)?;
        let intern = |name: &str| {
            conn.intern_atom(false, name.as_bytes())
                .ok()?
                .reply()
                .ok()
                .map(|reply| reply.atom)
        };
        let active_atom = intern("_NET_ACTIVE_WINDOW")?;
        let state_atom = intern("_NET_WM_STATE")?;
        let fullscreen_atom = intern("_NET_WM_STATE_FULLSCREEN")?;
        let active = conn
            .get_property(false, screen.root, active_atom, AtomEnum::WINDOW, 0, 1)
            .ok()?
            .reply()
            .ok()?;
        let window = active.value32()?.next().unwrap_or(x11rb::NONE);
        if window == x11rb::NONE {
            return Some(false);
        }
        let states = conn
            .get_property(false, window, state_atom, AtomEnum::ATOM, 0, 1024)
            .ok()?
            .reply()
            .ok()?;
        Some(
            states
                .value32()
                .into_iter()
                .flatten()
                .any(|atom| atom == fullscreen_atom),
        )
    }

    inner().unwrap_or(false)
}

#[cfg(target_os = "macos")]
fn detect_platform() -> PromptSuppression {
    // macOS Focus state is intentionally not fully exposed through a stable
    // public API. The legacy notification-center keys are a safe best-effort
    // probe; absence means unknown rather than a false positive. Full-screen
    // detection is not guessed from window size because that would confuse
    // ordinary maximized windows with full-screen spaces.
    for keys in [
        &["read", "com.apple.notificationcenterui", "doNotDisturb"][..],
        &[
            "-currentHost",
            "read",
            "com.apple.notificationcenterui",
            "doNotDisturb",
        ][..],
    ] {
        if std::process::Command::new("defaults")
            .args(keys)
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
            .is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        {
            return PromptSuppression::DoNotDisturb;
        }
    }
    PromptSuppression::None
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
fn detect_platform() -> PromptSuppression {
    PromptSuppression::None
}

#[cfg(test)]
mod tests {
    use super::PromptSuppression;

    #[test]
    fn suppression_reasons_are_explicit() {
        assert!(!PromptSuppression::None.suppressed());
        assert!(PromptSuppression::Fullscreen.suppressed());
        assert!(PromptSuppression::DoNotDisturb.suppressed());
        assert!(
            PromptSuppression::Fullscreen
                .reason()
                .contains("full-screen")
        );
    }
}
