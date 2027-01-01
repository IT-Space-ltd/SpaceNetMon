#[cfg(target_os = "linux")]
pub(crate) fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name).is_ok_and(|value| {
        let value = value.trim().to_ascii_lowercase();
        !matches!(value.as_str(), "" | "0" | "false" | "no")
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn env_var_present(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|value| !value.is_empty())
}

#[cfg(target_os = "linux")]
pub(crate) fn forced_software_gl() -> bool {
    env_flag_enabled("LIBGL_ALWAYS_SOFTWARE")
        || std::env::var("GALLIUM_DRIVER").is_ok_and(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "llvmpipe" | "softpipe" | "swrast"
            )
        })
        || std::env::var("MESA_LOADER_DRIVER_OVERRIDE").is_ok_and(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "llvmpipe" | "softpipe" | "swrast"
            )
        })
}

#[cfg(target_os = "linux")]
fn x11_direct_rendering_present() -> Option<bool> {
    use x11rb::connection::RequestConnection;

    let (conn, _) = x11rb::connect(None).ok()?;
    let dri2 = conn.extension_information("DRI2").ok()?;
    let dri3 = conn.extension_information("DRI3").ok()?;
    Some(dri2.is_some() || dri3.is_some())
}

#[cfg(target_os = "linux")]
pub(crate) fn drm_device_present() -> bool {
    std::fs::read_dir("/dev/dri").is_ok_and(|entries| {
        entries.filter_map(Result::ok).any(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with("card") || name.starts_with("renderD")
        })
    })
}

#[cfg(target_os = "linux")]
fn software_renderer_recommended(
    forced_software: bool,
    wayland_without_drm: bool,
    x11_without_direct_rendering: bool,
) -> bool {
    forced_software || wayland_without_drm || x11_without_direct_rendering
}

#[cfg(target_os = "linux")]
fn linux_software_renderer_recommended() -> bool {
    let forced = forced_software_gl();
    let wayland_without_drm = env_var_present("WAYLAND_DISPLAY") && !drm_device_present();
    let x11_without_direct_rendering = !env_var_present("WAYLAND_DISPLAY")
        && env_var_present("DISPLAY")
        && x11_direct_rendering_present() == Some(false);
    software_renderer_recommended(forced, wayland_without_drm, x11_without_direct_rendering)
}

pub fn select_software_renderer_if_unaccelerated() -> Result<bool, String> {
    if std::env::var_os("SLINT_BACKEND").is_some_and(|value| !value.is_empty()) {
        return Ok(false);
    }
    #[cfg(target_os = "linux")]
    if linux_software_renderer_recommended() {
        slint::BackendSelector::new()
            .backend_name("winit".into())
            .renderer_name("software".into())
            .select()
            .map_err(|err| err.to_string())?;
        return Ok(true);
    }
    Ok(false)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::software_renderer_recommended;

    #[test]
    fn software_renderer_recommendation_is_limited_to_unaccelerated_evidence() {
        assert!(!software_renderer_recommended(false, false, false));
        assert!(software_renderer_recommended(true, false, false));
        assert!(software_renderer_recommended(false, true, false));
        assert!(software_renderer_recommended(false, false, true));
    }
}
