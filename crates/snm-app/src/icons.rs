use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Default)]
pub struct IconCache {
    icons: HashMap<String, Image>,
}

impl IconCache {
    pub fn icon_for(&mut self, app: &str, exe: &str) -> Image {
        // System-owned endpoints and inferred system services are one logical
        // group, so they share a single computer icon instead of letter blobs.
        if is_system_service_name(app) {
            if let Some(icon) = self.icons.get("system-pc") {
                return icon.clone();
            }
            let icon = system_pc_icon();
            self.icons.insert("system-pc".to_string(), icon.clone());
            return icon;
        }
        let canonical_app = canonical_name(app);
        let canonical_exe = Path::new(exe)
            .file_stem()
            .and_then(|stem| stem.to_str())
            .map(canonical_name)
            .unwrap_or_default();
        let base = if canonical_app.is_empty() {
            canonical_exe
        } else {
            canonical_app
        };
        let key = if base.is_empty() {
            format!("{app}|{exe}")
        } else {
            base
        };
        if let Some(icon) = self.icons.get(&key) {
            return icon.clone();
        }
        let icon = load_app_icon(app, exe).unwrap_or_else(|| fallback_icon(app));
        if self.icons.len() > 600 {
            // Evicting the entire cache caused every row render to rescan the
            // filesystem; a larger bounded cache avoids the lookup storm.
            self.icons.clear();
        }
        self.icons.insert(key, icon.clone());
        icon
    }
}

fn load_app_icon(app: &str, exe: &str) -> Option<Image> {
    #[cfg(target_os = "linux")]
    {
        linux_icon(app, exe)
    }
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        platform_icon(exe)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = (app, exe);
        None
    }
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn platform_icon(exe: &str) -> Option<Image> {
    if exe.is_empty() {
        return None;
    }
    systemicons::get_icon(exe, 32)
        .ok()
        .and_then(|bytes| Image::load_from_data(&bytes, Some("png")).ok())
}

#[cfg(target_os = "linux")]
fn linux_icon(app: &str, exe: &str) -> Option<Image> {
    let mut candidates = Vec::new();
    add_candidate(&mut candidates, app);
    if let Some(stem) = Path::new(exe).file_stem().and_then(|s| s.to_str()) {
        add_candidate(&mut candidates, stem);
    }
    for candidate in candidates.clone() {
        for alias in name_aliases(&candidate) {
            if !candidates.contains(&alias) {
                candidates.push(alias);
            }
        }
    }
    for candidate in &candidates {
        if let Some(icon) = desktop_entries()
            .iter()
            .find_map(|entry| entry.icon_for_candidate(candidate))
            && let Some(image) = load_named_icon(&icon)
        {
            return Some(image);
        }
    }
    for candidate in &candidates {
        if let Some(image) = load_named_icon(candidate) {
            return Some(image);
        }
    }
    bundled_icon(app, exe)
}

fn normalize_name(value: &str) -> String {
    value
        .trim()
        .trim_end_matches(".desktop")
        .trim_end_matches(".exe")
        .to_lowercase()
}

fn canonical_name(value: &str) -> String {
    let mut name = normalize_name(value);
    for suffix in [
        "-desktop",
        "-appimage",
        "-bin",
        "-client",
        "-app",
        "-gtk",
        "-qt",
    ] {
        if let Some(stripped) = name.strip_suffix(suffix) {
            name = stripped.to_string();
            break;
        }
    }
    name
}

fn add_candidate(candidates: &mut Vec<String>, value: &str) {
    for candidate in [normalize_name(value), canonical_name(value)] {
        if !candidate.is_empty() && !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    }
}

fn name_aliases(value: &str) -> Vec<String> {
    let mut aliases = Vec::new();
    let normalized = normalize_name(value);
    let base = canonical_name(value);
    if normalized.is_empty() && base.is_empty() {
        return aliases;
    }
    // Keep both the complete desktop/icon name and the canonical application
    // stem. Dropping the complete name made devin-desktop resolve as "devin"
    // only, so the exact devin-desktop icon in pixmaps could not be found.
    for seed in [normalized, base.clone()] {
        let punctuation = seed.replace(['_', '.'], "-");
        let squashed = punctuation.replace('-', "");
        for alias in [seed, punctuation, squashed] {
            if !alias.is_empty() && !aliases.contains(&alias) {
                aliases.push(alias);
            }
        }
    }
    if base.contains('.')
        && let Some(tail) = base.rsplit('.').next()
    {
        for alias in [tail.to_string(), tail.replace('_', "-")] {
            if !alias.is_empty() && !aliases.contains(&alias) {
                aliases.push(alias);
            }
        }
    }
    aliases
}

#[cfg(target_os = "linux")]
struct DesktopEntry {
    desktop_stem: String,
    exec_names: Vec<String>,
    icon: String,
}

#[cfg(target_os = "linux")]
impl DesktopEntry {
    fn icon_for_candidate(&self, candidate: &str) -> Option<String> {
        let candidate_aliases = name_aliases(candidate);
        let desktop_aliases = name_aliases(&self.desktop_stem);
        if candidate_aliases
            .iter()
            .any(|alias| desktop_aliases.contains(alias))
            || self.exec_names.iter().any(|name| {
                let exec_aliases = name_aliases(name);
                candidate_aliases
                    .iter()
                    .any(|alias| exec_aliases.contains(alias))
            })
        {
            return Some(self.icon.clone());
        }
        None
    }
}

#[cfg(target_os = "linux")]
fn desktop_entries() -> &'static [DesktopEntry] {
    static ENTRIES: std::sync::OnceLock<Vec<DesktopEntry>> = std::sync::OnceLock::new();
    ENTRIES.get_or_init(|| {
        let mut dirs = vec![
            PathBuf::from("/usr/share/applications"),
            PathBuf::from("/usr/local/share/applications"),
            PathBuf::from("/var/lib/flatpak/exports/share/applications"),
            PathBuf::from("/var/lib/snapd/desktop/applications"),
        ];
        if let Some(home) = dirs::home_dir() {
            dirs.push(home.join(".local/share/applications"));
        }
        let mut entries = Vec::new();
        for dir in dirs {
            let Ok(read_dir) = std::fs::read_dir(dir) else {
                continue;
            };
            for file in read_dir.flatten() {
                let path = file.path();
                if path.extension().and_then(|s| s.to_str()) != Some("desktop") {
                    continue;
                }
                if let Some(entry) = parse_desktop_entry(&path) {
                    entries.push(entry);
                }
            }
        }
        entries
    })
}

#[cfg(target_os = "linux")]
fn parse_desktop_entry(path: &Path) -> Option<DesktopEntry> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut exec = None;
    let mut try_exec = None;
    let mut icon = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("Exec=") {
            exec = Some(value.to_string());
        } else if let Some(value) = line.strip_prefix("TryExec=") {
            try_exec = Some(value.to_string());
        } else if let Some(value) = line.strip_prefix("Icon=") {
            icon = Some(value.trim().to_string());
        }
    }
    let mut exec_names = Vec::new();
    for value in [exec, try_exec].into_iter().flatten() {
        if let Some(first) = value.split_whitespace().next() {
            let clean = first.trim_matches('"');
            if let Some(name) = Path::new(clean).file_name().and_then(|s| s.to_str()) {
                exec_names.push(normalize_name(name));
            }
        }
    }
    Some(DesktopEntry {
        desktop_stem: normalize_name(
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default(),
        ),
        exec_names,
        icon: icon?,
    })
}

#[cfg(target_os = "linux")]
fn load_named_icon(name: &str) -> Option<Image> {
    if name.is_empty() {
        return None;
    }
    let path = if Path::new(name).is_absolute() {
        PathBuf::from(name)
    } else {
        name_aliases(name)
            .into_iter()
            .find_map(|alias| icon_index().get(&alias).cloned())?
    };
    if matches!(
        path.extension().and_then(|s| s.to_str()),
        Some("png" | "svg" | "jpg" | "jpeg")
    ) {
        return Image::load_from_path(&path).ok();
    }
    None
}

#[cfg(target_os = "linux")]
fn icon_index() -> &'static HashMap<String, PathBuf> {
    static INDEX: std::sync::OnceLock<HashMap<String, PathBuf>> = std::sync::OnceLock::new();
    INDEX.get_or_init(|| {
        let mut index = HashMap::new();
        let mut roots = vec![
            PathBuf::from("/usr/share/icons"),
            PathBuf::from("/usr/share/pixmaps"),
            PathBuf::from("/usr/local/share/icons"),
            PathBuf::from("/var/lib/flatpak/exports/share/icons"),
            PathBuf::from("/var/lib/snapd/desktop/icons"),
        ];
        if let Some(home) = dirs::home_dir() {
            roots.push(home.join(".local/share/icons"));
        }
        for root in roots {
            scan_icons(&root, 0, &mut index);
        }
        index
    })
}

#[cfg(target_os = "linux")]
fn scan_icons(dir: &Path, depth: usize, index: &mut HashMap<String, PathBuf>) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_icons(&path, depth + 1, index);
        } else if matches!(
            path.extension().and_then(|s| s.to_str()),
            Some("png" | "svg")
        ) && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        {
            let key = normalize_name(stem);
            let replace = index
                .get(&key)
                .map(|existing| icon_score(&path) > icon_score(existing))
                .unwrap_or(true);
            if replace {
                index.insert(key, path);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn icon_score(path: &Path) -> i32 {
    let text = path.to_string_lossy();
    let mut score = 0;
    if text.contains("hicolor") {
        score += 8;
    }
    if text.contains("48x48") {
        score += 5;
    }
    if text.contains("32x32") {
        score += 4;
    }
    if text.contains("scalable") {
        score += 3;
    }
    if text.ends_with(".png") {
        score += 2;
    }
    score
}

#[cfg(target_os = "linux")]
fn bundled_icon(app: &str, exe: &str) -> Option<Image> {
    let mut canonical = canonical_name(app);
    for suffix in ["-worker", "-daemon", "-service", "-server"] {
        if let Some(stripped) = canonical.strip_suffix(suffix) {
            canonical = stripped.to_string();
            break;
        }
    }
    let canonical = canonical.replace('-', "");
    if canonical.is_empty() || exe.is_empty() {
        return None;
    }
    for ancestor in Path::new(exe).ancestors().take(7) {
        let Some(dirname) = ancestor
            .file_name()
            .and_then(|name| name.to_str())
            .map(|name| name.to_lowercase())
        else {
            continue;
        };
        let interesting = dirname.contains(&canonical)
            || dirname.contains("venv")
            || dirname.contains(".venv")
            || dirname == "resources"
            || dirname == "app"
            || dirname.contains("site-packages");
        if !interesting {
            continue;
        }
        let mut best: Option<(i32, PathBuf)> = None;
        scan_bundled_icons(ancestor, &canonical, 0, &mut best);
        if let Some((_, path)) = best
            && let Ok(image) = Image::load_from_path(&path)
        {
            return Some(image);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn scan_bundled_icons(
    dir: &Path,
    canonical: &str,
    depth: usize,
    best: &mut Option<(i32, PathBuf)>,
) {
    if depth > 6 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_bundled_icons(&path, canonical, depth + 1, best);
            continue;
        }
        if !matches!(
            path.extension().and_then(|ext| ext.to_str()),
            Some("png" | "svg")
        ) {
            continue;
        }
        let lower = path
            .to_string_lossy()
            .to_lowercase()
            .replace(['-', '_'], "");
        let stem = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_default()
            .to_lowercase();
        let stem_key = stem.replace(['-', '_'], "");
        let stem_matches = stem_key.contains(canonical);
        let nearby_component_matches = path.ancestors().skip(1).take(2).any(|component| {
            component
                .file_name()
                .and_then(|name| name.to_str())
                .map(|name| {
                    name.to_lowercase()
                        .replace(['-', '_'], "")
                        .contains(canonical)
                })
                .unwrap_or(false)
        });
        // Installation roots often contain the application name in every path
        // (for example /usr/share/devin-desktop). Treating the whole path as a
        // match let unrelated extension artwork such as the PHP logo win. A
        // valid bundled icon must therefore match in its own filename or in a
        // nearby package/component directory.
        if !(stem_matches || nearby_component_matches)
            || !(stem.contains("icon")
                || stem.contains("logo")
                || lower.contains("static")
                || stem_matches)
        {
            continue;
        }
        let mut score = 0;
        if stem_key == canonical {
            score += 30;
        } else if stem_key.starts_with(canonical) {
            score += 18;
        } else if stem_matches {
            score += 10;
        }
        if nearby_component_matches {
            score += 8;
        }
        if stem == "icon" || stem == "logo" {
            score += 10;
        }
        if lower.contains("static") {
            score += 4;
        }
        if lower.contains("www") {
            score += 3;
        }
        if path.extension().and_then(|ext| ext.to_str()) == Some("png") {
            score += 2;
        }
        if [
            "welcome",
            "onboarding",
            "preview",
            "coach",
            "drinking",
            "sentry",
            "language",
            "php",
        ]
        .iter()
        .any(|word| stem.contains(word))
        {
            score -= 20;
        }
        if best
            .as_ref()
            .map(|(existing, _)| score > *existing)
            .unwrap_or(true)
        {
            *best = Some((score, path));
        }
    }
}

pub fn is_system_service_name(app: &str) -> bool {
    app == "system" || app.ends_with("(system service)") || app.ends_with("(system endpoint)")
}

fn system_pc_icon() -> Image {
    // Simple original monitor graphic: rounded screen, bezel, stand.
    let size = 32usize;
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(size as u32, size as u32);
    let pixels = buffer.make_mut_slice();
    let bezel = (88, 108, 132);
    let screen = (64, 130, 246);
    let stand = (110, 128, 150);
    let put = |pixels: &mut [Rgba8Pixel], x: usize, y: usize, c: (u8, u8, u8), a: u8| {
        pixels[y * size + x] = Rgba8Pixel {
            r: c.0,
            g: c.1,
            b: c.2,
            a,
        };
    };
    for y in 0..size {
        for x in 0..size {
            // monitor body: x 4..28, y 6..21 with rounded corners
            let in_body = (4..28).contains(&x) && (6..22).contains(&y);
            if in_body {
                let corner = !(7..25).contains(&x) && !(9..19).contains(&y);
                if corner {
                    continue;
                }
                let in_screen = (6..26).contains(&x) && (8..19).contains(&y);
                if in_screen {
                    put(pixels, x, y, screen, 235);
                } else {
                    put(pixels, x, y, bezel, 240);
                }
            }
            // neck
            if (14..18).contains(&x) && (22..25).contains(&y) {
                put(pixels, x, y, stand, 240);
            }
            // base
            if (10..22).contains(&x) && (25..27).contains(&y) {
                put(pixels, x, y, stand, 240);
            }
        }
    }
    Image::from_rgba8(buffer)
}

fn fallback_icon(app: &str) -> Image {
    let size = 32usize;
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(size as u32, size as u32);
    let pixels = buffer.make_mut_slice();
    let hash = app
        .bytes()
        .fold(0u32, |acc, b| acc.wrapping_mul(33).wrapping_add(b as u32));
    let base = [
        (95, 120, 148),
        (0, 182, 161),
        (241, 207, 110),
        (179, 200, 208),
        (241, 234, 199),
    ][(hash as usize) % 5];
    for y in 0..size as i32 {
        for x in 0..size as i32 {
            let dx = x as f32 - 15.5;
            let dy = y as f32 - 15.5;
            let dist = (dx * dx + dy * dy).sqrt();
            let alpha = if dist <= 14.5 { 230 } else { 0 };
            pixels[y as usize * size + x as usize] = Rgba8Pixel {
                r: base.0,
                g: base.1,
                b: base.2,
                a: alpha,
            };
        }
    }
    Image::from_rgba8(buffer)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn inspect_icon_resolution() {
        eprintln!("index size {}", icon_index().len());
        eprintln!(
            "gnome-software path {:?}",
            icon_index().get("gnome-software")
        );
        eprintln!(
            "gnome-calendar path {:?}",
            icon_index().get("gnome-calendar")
        );
        eprintln!(
            "org.gnome.software path {:?}",
            icon_index().get("org.gnome.software")
        );
        eprintln!("desktop entries {}", desktop_entries().len());
        eprintln!(
            "gnome-software load {:?}",
            load_named_icon("gnome-software").map(|i| i.size())
        );
        eprintln!(
            "linux icon {:?}",
            linux_icon("gnome-software", "/usr/bin/gnome-software").map(|i| i.size())
        );
        eprintln!(
            "buildbot icon {:?}",
            linux_icon(
                "buildbot-worker",
                "/tmp/to28-verify/final-payload/buildbot-venv/bin/buildbot-worker"
            )
            .map(|i| i.size())
        );
        eprintln!(
            "devin icon {:?}",
            linux_icon(
                "devin",
                "/usr/share/devin-desktop/resources/app/extensions/windsurf/devin/bin/devin"
            )
            .map(|i| i.size())
        );
    }

    #[test]
    fn aliases_reverse_dns_names() {
        assert!(name_aliases("org.gnome.Software").contains(&"software".to_string()));
        assert!(name_aliases("gnome_system-monitor").contains(&"gnome-system-monitor".to_string()));
        assert!(name_aliases("devin-desktop").contains(&"devin-desktop".to_string()));
        assert!(name_aliases("devin-desktop").contains(&"devin".to_string()));
    }
}
