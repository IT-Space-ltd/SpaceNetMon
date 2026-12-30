use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
use snm_core::cache::LruCache;
use std::collections::HashMap;
use std::path::Path;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::path::PathBuf;
use std::time::{Duration, Instant};

const ICON_SOURCE_SIZE: u32 = 64;
const MAX_CACHE_ENTRIES: usize = 2048;
const MAX_CACHE_BYTES: usize = 5 * 1024 * 1024;
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const PENDING_CACHE_TTL: Duration = Duration::from_secs(2);

thread_local! {
    static LETTER_TILES: std::cell::RefCell<HashMap<(char, usize), Image>> =
        std::cell::RefCell::new(HashMap::new());
}

fn shared_letter_tile_cache_bytes() -> usize {
    LETTER_TILES.with(|cache| {
        cache.borrow().len().saturating_mul(
            (ICON_SOURCE_SIZE as usize)
                .saturating_mul(ICON_SOURCE_SIZE as usize)
                .saturating_mul(4)
                .saturating_add(128),
        )
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CacheState {
    Positive,
    Bundled,
    Negative,
    Pending,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IconCoverage {
    pub platform: usize,
    pub bundled: usize,
    pub letter_fallback: usize,
    pub pending: usize,
    pub fallback_entries: Vec<String>,
    pub cache_entries: usize,
    pub cache_bytes: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IconPackInfo {
    pub available: bool,
    pub error: String,
    pub compressed_bytes: usize,
    pub entries: usize,
    pub source_license_counts: Vec<(String, String, usize)>,
}

struct CachedIcon {
    image: Image,
    state: CacheState,
    inserted: Instant,
    last_access: u64,
    bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IconPreferences {
    /// Try bundled catalog/category glyphs before installed platform icons.
    /// Platform icons remain the fallback for applications without any bundled
    /// match, so this preference cannot create an empty or misleading icon.
    pub prefer_builtin: bool,
    /// Permit curated third-party brand marks. When false, resolution uses
    /// category/process-type glyphs only and never decodes brand SVGs for rows.
    pub show_brand_logos: bool,
}

impl Default for IconPreferences {
    fn default() -> Self {
        Self {
            prefer_builtin: false,
            show_brand_logos: true,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct IconLookupHints {
    pub catalog_icon: Option<String>,
    pub category: Option<String>,
    pub service_name: Option<String>,
    pub preferences: IconPreferences,
}

#[derive(Default)]
pub struct IconCache {
    icons: HashMap<String, CachedIcon>,
    total_bytes: usize,
    access_clock: u64,
    coverage: IconCoverage,
    #[cfg(target_os = "windows")]
    resolved_process_paths: HashMap<u32, (Option<String>, Instant)>,
}

impl IconCache {
    pub fn icon_for(&mut self, app: &str, exe: &str) -> Image {
        self.icon_for_process(app, exe, 0)
    }

    pub fn icon_for_process(&mut self, app: &str, exe: &str, pid: u32) -> Image {
        self.icon_for_process_with_hints(app, exe, pid, &IconLookupHints::default())
    }

    pub fn icon_for_with_hints(&mut self, app: &str, exe: &str, hints: &IconLookupHints) -> Image {
        self.icon_for_process_with_hints(app, exe, 0, hints)
    }

    pub fn icon_for_process_with_hints(
        &mut self,
        app: &str,
        exe: &str,
        pid: u32,
        hints: &IconLookupHints,
    ) -> Image {
        if is_system_service_name(app) {
            return self.cached_generated(
                "glyph/system-service",
                || bundled_or_generated_icon("glyph/system-service", system_pc_icon),
                CacheState::Bundled,
            );
        }
        let resolved_exe = self.resolved_executable(exe, pid);
        let key = cache_key_with_hints(app, &resolved_exe, hints);
        if let Some(icon) = self.cached_valid(&key) {
            return icon;
        }
        let fallback_seed = if app.trim().is_empty() {
            resolved_exe.as_str()
        } else {
            app
        };
        let resolved = resolve_ordered_icon(
            || load_app_icon(app, &resolved_exe),
            || bundled_hint_icon(hints, app, &resolved_exe),
            hints.preferences.prefer_builtin,
        );
        let (image, state) = match resolved {
            OrderedIconResolution::Platform(image) => (image, CacheState::Positive),
            OrderedIconResolution::Bundled(image) => (image, CacheState::Bundled),
            OrderedIconResolution::NoIcon => {
                self.record_fallback_entry(fallback_seed);
                (letter_tile_icon(fallback_seed), CacheState::Negative)
            }
            OrderedIconResolution::Pending => {
                (letter_tile_icon(fallback_seed), CacheState::Pending)
            }
        };
        self.insert(key, image, state)
    }

    fn cached_generated(
        &mut self,
        key: &str,
        make: impl FnOnce() -> Image,
        state: CacheState,
    ) -> Image {
        if let Some(icon) = self.cached_valid(key) {
            return icon;
        }
        self.insert(key.to_string(), make(), state)
    }

    fn record_fallback_entry(&mut self, label: &str) {
        let label = if label.trim().is_empty() {
            "unknown".to_string()
        } else {
            label.trim().to_string()
        };
        if !self.coverage.fallback_entries.contains(&label) {
            if self.coverage.fallback_entries.len() >= 128 {
                self.coverage.fallback_entries.remove(0);
            }
            self.coverage.fallback_entries.push(label);
        }
    }

    pub fn coverage(&self) -> IconCoverage {
        let mut coverage = self.coverage.clone();
        coverage.cache_entries = self.icons.len();
        coverage.cache_bytes = self
            .total_bytes
            .saturating_add(shared_letter_tile_cache_bytes());
        coverage
    }

    /// Drop decoded entries after a user-visible preference change. This is
    /// deliberately not used for ordinary eviction; it makes preference-driven
    /// row refreshes immediate and keeps coverage counts from mixing rows that
    /// were resolved under different brand/platform ordering rules.
    pub fn clear_for_preference_change(&mut self) {
        self.icons.clear();
        self.total_bytes = 0;
        self.coverage = IconCoverage::default();
    }

    fn cached_valid(&mut self, key: &str) -> Option<Image> {
        let now = Instant::now();
        let mut remove = false;
        let result = if let Some(entry) = self.icons.get_mut(key) {
            let expired = match entry.state {
                CacheState::Positive | CacheState::Bundled => false,
                CacheState::Negative => now.duration_since(entry.inserted) >= NEGATIVE_CACHE_TTL,
                CacheState::Pending => {
                    now.duration_since(entry.inserted) >= PENDING_CACHE_TTL || linux_index_ready()
                }
            };
            if expired {
                remove = true;
                None
            } else {
                self.access_clock = self.access_clock.wrapping_add(1);
                entry.last_access = self.access_clock;
                Some(entry.image.clone())
            }
        } else {
            None
        };
        if remove {
            self.remove_entry(key);
        }
        result
    }

    fn insert(&mut self, key: String, image: Image, state: CacheState) -> Image {
        let metadata_bytes = key.len().saturating_add(128);
        let bytes = match state {
            CacheState::Positive | CacheState::Bundled => {
                estimated_image_bytes(&image).saturating_add(metadata_bytes)
            }
            CacheState::Negative | CacheState::Pending => metadata_bytes,
        };
        self.access_clock = self.access_clock.wrapping_add(1);
        self.remove_entry(&key);
        self.coverage_increment(state);
        self.icons.insert(
            key,
            CachedIcon {
                image: image.clone(),
                state,
                inserted: Instant::now(),
                last_access: self.access_clock,
                bytes,
            },
        );
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        self.enforce_limits();
        image
    }

    fn coverage_increment(&mut self, state: CacheState) {
        match state {
            CacheState::Positive => self.coverage.platform += 1,
            CacheState::Bundled => self.coverage.bundled += 1,
            CacheState::Negative => self.coverage.letter_fallback += 1,
            CacheState::Pending => self.coverage.pending += 1,
        }
    }

    fn coverage_decrement(&mut self, state: CacheState) {
        match state {
            CacheState::Positive => {
                self.coverage.platform = self.coverage.platform.saturating_sub(1)
            }
            CacheState::Bundled => self.coverage.bundled = self.coverage.bundled.saturating_sub(1),
            CacheState::Negative => {
                self.coverage.letter_fallback = self.coverage.letter_fallback.saturating_sub(1)
            }
            CacheState::Pending => self.coverage.pending = self.coverage.pending.saturating_sub(1),
        }
    }

    fn remove_entry(&mut self, key: &str) {
        if let Some(entry) = self.icons.remove(key) {
            self.coverage_decrement(entry.state);
            self.total_bytes = self.total_bytes.saturating_sub(entry.bytes);
        }
    }

    fn enforce_limits(&mut self) {
        let shared_tile_bytes = shared_letter_tile_cache_bytes();
        while self.icons.len() > MAX_CACHE_ENTRIES
            || self.total_bytes.saturating_add(shared_tile_bytes) > MAX_CACHE_BYTES
        {
            let Some((oldest_key, _)) = self
                .icons
                .iter()
                .min_by_key(|(_, entry)| entry.last_access)
                .map(|(key, entry)| (key.clone(), entry.last_access))
            else {
                break;
            };
            self.remove_entry(&oldest_key);
        }
    }

    fn resolved_executable(&mut self, exe: &str, pid: u32) -> String {
        if !exe.trim().is_empty() {
            return exe.to_string();
        }
        #[cfg(target_os = "windows")]
        {
            if pid == 0 {
                return String::new();
            }
            if let Some((cached, at)) = self.resolved_process_paths.get_mut(&pid)
                && at.elapsed() < Duration::from_secs(60)
            {
                let cached = cached.clone().unwrap_or_default();
                *at = Instant::now();
                return cached;
            }
            let resolved = query_windows_process_executable(pid);
            if self.resolved_process_paths.len() >= 512
                && let Some(oldest_pid) = self
                    .resolved_process_paths
                    .iter()
                    .min_by_key(|(_, (_, at))| *at)
                    .map(|(pid, _)| *pid)
            {
                self.resolved_process_paths.remove(&oldest_pid);
            }
            self.resolved_process_paths
                .insert(pid, (resolved.clone(), Instant::now()));
            resolved.unwrap_or_default()
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = pid;
            String::new()
        }
    }
}

fn non_empty_image(image: Image) -> Option<Image> {
    let size = image.size();
    (size.width > 0 && size.height > 0).then_some(image)
}

fn estimated_image_bytes(image: &Image) -> usize {
    let size = image.size();
    let width = (size.width as usize).max(ICON_SOURCE_SIZE as usize);
    let height = (size.height as usize).max(ICON_SOURCE_SIZE as usize);
    width
        .saturating_mul(height)
        .saturating_mul(4)
        .saturating_add(128)
}

#[cfg(test)]
fn cache_key(app: &str, exe: &str) -> String {
    cache_key_with_service(app, exe, None)
}

fn cache_key_with_hints(app: &str, exe: &str, hints: &IconLookupHints) -> String {
    let mut key = cache_key_with_service(app, exe, hints.service_name.as_deref());
    if let Some(icon) = hints.catalog_icon.as_deref()
        && !icon.trim().is_empty()
    {
        let icon = normalize_pack_icon_id(icon);
        if !icon.is_empty() {
            key.push_str("|pack=");
            key.push_str(&icon);
        }
    }
    if let Some(category) = hints.category.as_deref() {
        let category = canonical_name(category);
        if !category.is_empty() {
            key.push_str("|category=");
            key.push_str(&category);
        }
    }
    key.push_str(if hints.preferences.prefer_builtin {
        "|builtin-first"
    } else {
        "|platform-first"
    });
    key.push_str(if hints.preferences.show_brand_logos {
        "|brands"
    } else {
        "|glyphs-only"
    });
    key
}

fn cache_key_with_service(app: &str, exe: &str, service_hint: Option<&str>) -> String {
    let exe = exe.trim();
    let bundle_path = enclosing_app_bundle(exe);
    let bundle = macos_bundle_identity(exe)
        .or(bundle_path)
        .unwrap_or_default();
    let package = windows_store_package_identity(exe).unwrap_or_default();
    let service = service_hint
        .map(canonical_service_name)
        .filter(|service| !service.is_empty())
        .unwrap_or_else(|| {
            if is_system_service_name(app) || is_shared_service_host(exe) {
                canonical_service_name(app)
            } else {
                String::new()
            }
        });
    let mut parts = Vec::new();
    if !exe.is_empty() {
        #[cfg(target_os = "windows")]
        let exe = exe.to_lowercase();
        #[cfg(not(target_os = "windows"))]
        let exe = exe.to_string();
        parts.push(format!("exe={exe}"));
    }
    if !bundle.is_empty() {
        parts.push(format!("bundle={bundle}"));
    }
    if !package.is_empty() {
        parts.push(format!("package={package}"));
    }
    if !service.is_empty() {
        parts.push(format!("service={service}"));
    }
    if parts.is_empty() {
        let app_key = canonical_name(app);
        if app_key.is_empty() {
            "app=unknown".to_string()
        } else {
            format!("app={app_key}")
        }
    } else {
        parts.join("|")
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum IconResolution {
    Ready(Option<Image>),
    Pending,
}

enum OrderedIconResolution {
    Platform(Image),
    Bundled(Image),
    NoIcon,
    Pending,
}

fn resolve_ordered_icon(
    platform: impl FnOnce() -> IconResolution,
    bundled: impl FnOnce() -> Option<Image>,
    prefer_builtin: bool,
) -> OrderedIconResolution {
    let platform = platform();
    if matches!(&platform, IconResolution::Pending) {
        return OrderedIconResolution::Pending;
    }
    let mut bundled = Some(bundled);
    if prefer_builtin
        && let Some(load_bundled) = bundled.take()
        && let Some(image) = load_bundled()
    {
        return OrderedIconResolution::Bundled(image);
    }
    match platform {
        IconResolution::Ready(Some(image)) => OrderedIconResolution::Platform(image),
        IconResolution::Ready(None) => {
            if prefer_builtin {
                OrderedIconResolution::NoIcon
            } else if let Some(load_bundled) = bundled.take()
                && let Some(image) = load_bundled()
            {
                OrderedIconResolution::Bundled(image)
            } else {
                OrderedIconResolution::NoIcon
            }
        }
        IconResolution::Pending => OrderedIconResolution::Pending,
    }
}

fn load_app_icon(app: &str, exe: &str) -> IconResolution {
    #[cfg(target_os = "linux")]
    {
        linux_icon_resolution(app, exe)
    }
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        let _ = app;
        IconResolution::Ready(platform_icon(exe))
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = (app, exe);
        IconResolution::Ready(None)
    }
}

static ICON_PACK_DATA: &[u8] = include_bytes!("../assets/icons/icons.pack");
static ICON_PACK_MANIFEST: &str = include_str!("../assets/icons/icons-manifest.tsv");

fn embedded_icon_pack() -> Result<&'static crate::iconpack::IconPack<'static>, String> {
    static PACK: std::sync::OnceLock<Result<crate::iconpack::IconPack<'static>, String>> =
        std::sync::OnceLock::new();
    PACK.get_or_init(|| crate::iconpack::IconPack::parse(ICON_PACK_DATA))
        .as_ref()
        .map_err(|err| err.clone())
}

fn load_bundled_icon(id: &str) -> Option<Image> {
    let pack = embedded_icon_pack().ok()?;
    let svg = pack.svg(id).ok()??;
    Image::load_from_data(&svg, Some("svg"))
        .ok()
        .and_then(non_empty_image)
}

fn bundled_or_generated_icon(id: &str, generated: impl FnOnce() -> Image) -> Image {
    load_bundled_icon(id).unwrap_or_else(generated)
}

fn normalize_pack_icon_id(id: &str) -> String {
    let id = id
        .trim()
        .trim_start_matches("simple-icons:")
        .trim_start_matches("tabler:")
        .trim_matches('/');
    if id.starts_with("brand/")
        || id.starts_with("glyph/")
        || id.starts_with("category/")
        || id.starts_with("device/")
    {
        id.to_string()
    } else {
        format!("brand/{}", canonical_name(id))
    }
}

fn bundled_hint_icon(hints: &IconLookupHints, app: &str, exe: &str) -> Option<Image> {
    if hints.preferences.show_brand_logos
        && let Some(id) = hints.catalog_icon.as_deref()
    {
        let id = normalize_pack_icon_id(id);
        if let Some(image) = load_bundled_icon(&id) {
            return Some(image);
        }
    }
    if let Some(category) = hints.category.as_deref()
        && let Some(id) = category_icon_id(category)
        && let Some(image) = load_bundled_icon(id)
    {
        return Some(image);
    }
    process_type_glyph_id(app, exe).and_then(load_bundled_icon)
}

fn category_has_token(category: &str, token: &str) -> bool {
    category
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|part| part == token)
}

pub fn category_icon_id(category: &str) -> Option<&'static str> {
    let category = category.trim().to_lowercase();
    if category.is_empty() {
        return None;
    }
    if category.contains("advert")
        || category_has_token(&category, "ad")
        || category_has_token(&category, "ads")
        || category.contains("annoyance")
        || category.contains("adblock")
    {
        Some("category/ads")
    } else if category.contains("tracker") || category.contains("tracking") {
        Some("category/tracker")
    } else if category.contains("time") || category.contains("ntp") {
        Some("category/time")
    } else if category.contains("update") || category.contains("upgrade") {
        Some("category/update")
    } else if category.contains("backup") {
        Some("category/cloud")
    } else if category == "password-manager" {
        Some("glyph/unknown")
    } else if category == "network-tools" {
        Some("category/local")
    } else if category == "productivity" || category == "creative" {
        Some("glyph/unknown")
    } else if category == "file-transfer" {
        Some("category/local")
    } else if category == "email" {
        Some("category/domain")
    } else if category == "security" {
        Some("glyph/system-service")
    } else if category.contains("cloud") {
        Some("category/cloud")
    } else if category.contains("web-browser") || category == "browser" {
        Some("glyph/browser")
    } else if category.contains("terminal") || category.contains("shell") {
        Some("glyph/terminal")
    } else if category.contains("container") || category.contains("virtualization") {
        Some("glyph/container")
    } else if category.contains("software-management") || category.contains("package") {
        Some("glyph/package-manager")
    } else if category.contains("kernel") || category.contains("driver") {
        Some("glyph/kernel")
    } else if category.contains("server") || category.contains("service") {
        Some("category/service")
    } else if category.contains("local")
        || category.contains("network")
        || category.contains("dns")
        || category.contains("connectivity")
    {
        Some("category/local")
    } else if category.contains("domain") || category.contains("web") {
        Some("category/domain")
    } else {
        None
    }
}

fn process_type_glyph_id(app: &str, exe: &str) -> Option<&'static str> {
    let exe_name = Path::new(exe)
        .file_stem()
        .and_then(|name| name.to_str())
        .unwrap_or(exe);
    let name = canonical_name(if exe_name.trim().is_empty() {
        app
    } else {
        exe_name
    });
    if name.is_empty() {
        return None;
    }
    if matches!(
        name.as_str(),
        "firefox" | "chrome" | "chromium" | "brave" | "edge" | "safari" | "opera"
    ) || name.contains("browser")
    {
        Some("glyph/browser")
    } else if matches!(
        name.as_str(),
        "bash"
            | "sh"
            | "zsh"
            | "fish"
            | "dash"
            | "terminal"
            | "xterm"
            | "konsole"
            | "gnome-terminal"
    ) || name.contains("terminal")
    {
        Some("glyph/terminal")
    } else if matches!(
        name.as_str(),
        "python" | "python3" | "perl" | "ruby" | "node" | "php" | "lua" | "script"
    ) {
        Some("glyph/script")
    } else if name.contains("docker")
        || name.contains("podman")
        || name.contains("containerd")
        || name.contains("container")
    {
        Some("glyph/container")
    } else if name.contains("kernel") || name.starts_with("kthread") {
        Some("glyph/kernel")
    } else if matches!(
        name.as_str(),
        "apt" | "apt-get" | "dpkg" | "rpm" | "dnf" | "yum" | "pacman" | "zypper" | "packagekitd"
    ) || name.contains("package-manager")
    {
        Some("glyph/package-manager")
    } else if name.ends_with('d') || name.contains("daemon") || name.contains("service") {
        Some("glyph/daemon")
    } else {
        None
    }
}

pub fn category_icon(category: &str) -> Image {
    let Some(id) = category_icon_id(category) else {
        return category_icon_by_id("glyph/unknown");
    };
    category_icon_by_id(id)
}

#[derive(Clone)]
struct OptionalImageEntry {
    image: Option<Image>,
    inserted: Instant,
}

/// Small decoded-SVG cache used by category and network-device glyphs. Outer
/// `None` means no usable cache entry; inner `None` is a negative decode/pack
/// result that expires so a corrected pack or newly available asset is retried.
struct OptionalImageCache {
    entries: LruCache<String, OptionalImageEntry>,
    negative_ttl: Duration,
}

impl OptionalImageCache {
    fn new(capacity: usize) -> Self {
        Self {
            entries: LruCache::new(capacity),
            negative_ttl: NEGATIVE_CACHE_TTL,
        }
    }

    fn get(&mut self, key: &str) -> Option<Option<Image>> {
        let negative_ttl = self.negative_ttl;
        let outcome = self.entries.get(key).map(|entry| {
            let expired_negative =
                entry.image.is_none() && entry.inserted.elapsed() >= negative_ttl;
            (entry.image.clone(), expired_negative)
        });
        match outcome {
            Some((_, true)) => {
                self.entries.remove(key);
                None
            }
            Some((image, false)) => Some(image),
            None => None,
        }
    }

    fn insert(&mut self, key: &str, image: Option<Image>) {
        self.entries.insert(
            key.to_string(),
            OptionalImageEntry {
                image,
                inserted: Instant::now(),
            },
        );
    }
}

fn cached_bundled_icon(id: &str) -> Option<Image> {
    thread_local! {
        static PACK_CACHE: std::cell::RefCell<OptionalImageCache> =
            std::cell::RefCell::new(OptionalImageCache::new(96));
    }
    PACK_CACHE.with(|cache| {
        if let Some(image) = cache.borrow_mut().get(id) {
            return image;
        }
        let image = load_bundled_icon(id);
        cache.borrow_mut().insert(id, image.clone());
        image
    })
}

pub fn category_icon_by_id(id: &str) -> Image {
    cached_bundled_icon(id).unwrap_or_else(|| letter_tile_icon(id))
}

fn embedded_svg_icon(bytes: &[u8], fallback_id: &str) -> Image {
    thread_local! {
        static EMBEDDED_SVG_CACHE: std::cell::RefCell<OptionalImageCache> =
            std::cell::RefCell::new(OptionalImageCache::new(32));
    }
    EMBEDDED_SVG_CACHE.with(|cache| {
        if let Some(image) = cache.borrow_mut().get(fallback_id) {
            return image.unwrap_or_else(|| category_icon_by_id(fallback_id));
        }
        let image = Image::load_from_data(bytes, Some("svg"))
            .ok()
            .and_then(non_empty_image);
        cache.borrow_mut().insert(fallback_id, image.clone());
        image.unwrap_or_else(|| category_icon_by_id(fallback_id))
    })
}

/// Device pictograms used by the local network graph. Most come from the
/// permissive offline icon pack; the small NAS, switch/access-point,
/// this-computer, and Internet marks are project-drawn SVG originals because
/// the pack has no unambiguous equivalents for those node meanings.
pub fn network_device_icon(kind: crate::network::DeviceKind) -> Image {
    use crate::network::DeviceKind;
    match kind {
        DeviceKind::Laptop => category_icon_by_id("device/laptop"),
        DeviceKind::Desktop => category_icon_by_id("device/desktop"),
        DeviceKind::Phone => category_icon_by_id("device/phone"),
        DeviceKind::Tablet => category_icon_by_id("device/tablet"),
        DeviceKind::Tv => category_icon_by_id("device/tv"),
        DeviceKind::Speaker => category_icon_by_id("device/speaker"),
        DeviceKind::Printer => category_icon_by_id("device/printer"),
        DeviceKind::Router => category_icon_by_id("device/router"),
        DeviceKind::SwitchAccessPoint => embedded_svg_icon(
            include_bytes!("../assets/network-graph/switch-access-point.svg"),
            "device/router",
        ),
        DeviceKind::Nas => embedded_svg_icon(
            include_bytes!("../assets/network-graph/nas.svg"),
            "device/server",
        ),
        DeviceKind::Camera => category_icon_by_id("device/camera"),
        DeviceKind::GameConsole => category_icon_by_id("device/game-console"),
        DeviceKind::SmartHome => category_icon_by_id("device/smart-home"),
        DeviceKind::ThisComputer => embedded_svg_icon(
            include_bytes!("../assets/network-graph/this-computer.svg"),
            "device/desktop",
        ),
        DeviceKind::Unknown => category_icon_by_id("device/unknown"),
    }
}

pub fn internet_node_icon() -> Image {
    embedded_svg_icon(
        include_bytes!("../assets/network-graph/internet.svg"),
        "device/unknown",
    )
}

/// Resolve the small catalog-aware row glyph: a validated bundled brand mark
/// when brand logos are enabled and the catalog entry has one, otherwise the
/// category glyph. This helper is intentionally display-time-only and local;
/// callers pass catalog facts they already resolved in the GUI.
pub fn catalog_or_category_icon(
    catalog_icon: &str,
    category: &str,
    preferences: IconPreferences,
) -> Image {
    if preferences.show_brand_logos {
        let id = normalize_pack_icon_id(catalog_icon);
        if id.starts_with("brand/")
            && let Some(image) = cached_bundled_icon(&id)
        {
            return image;
        }
    }
    category_icon(category)
}

pub fn icon_pack_info() -> IconPackInfo {
    static INFO: std::sync::OnceLock<IconPackInfo> = std::sync::OnceLock::new();
    INFO.get_or_init(|| {
        let mut counts = std::collections::BTreeMap::<(String, String), usize>::new();
        let mut manifest_entries = 0usize;
        for line in ICON_PACK_MANIFEST.lines().skip(1) {
            let mut columns = line.split('\t');
            let Some(_id) = columns.next() else { continue };
            let Some(source) = columns.next() else {
                continue;
            };
            let Some(_upstream) = columns.next() else {
                continue;
            };
            let Some(license) = columns.next() else {
                continue;
            };
            manifest_entries += 1;
            *counts
                .entry((source.to_string(), license.to_string()))
                .or_default() += 1;
        }
        let (available, error, entries) = match embedded_icon_pack() {
            Ok(pack) => {
                if pack.len() == manifest_entries {
                    (true, String::new(), pack.len())
                } else {
                    (
                        false,
                        format!(
                            "pack has {} entries but manifest has {manifest_entries}",
                            pack.len()
                        ),
                        pack.len(),
                    )
                }
            }
            Err(err) => (false, err, 0),
        };
        IconPackInfo {
            available,
            error,
            compressed_bytes: ICON_PACK_DATA.len(),
            entries,
            source_license_counts: counts
                .into_iter()
                .map(|((source, license), count)| (source, license, count))
                .collect(),
        }
    })
    .clone()
}

pub fn format_icon_coverage_report(coverage: &IconCoverage) -> String {
    let pack = icon_pack_info();
    let mut text = String::new();
    if pack.available {
        text.push_str(&format!(
            "Icon pack: {} icons, {:.1} MiB compressed",
            pack.entries,
            pack.compressed_bytes as f64 / 1_048_576.0
        ));
    } else {
        text.push_str(&format!(
            "Icon pack unavailable: {}",
            if pack.error.is_empty() {
                "unknown error"
            } else {
                &pack.error
            }
        ));
    }
    for (source, license, count) in &pack.source_license_counts {
        text.push_str(&format!("\nPack contents: {source} / {license}: {count}"));
    }
    text.push('\n');
    text.push_str(&format!(
        "Resolution stages: platform {} · bundled {} · letter fallback {} · pending {}",
        coverage.platform, coverage.bundled, coverage.letter_fallback, coverage.pending
    ));
    text.push('\n');
    text.push_str(&format!(
        "Icon cache: {} entries, {:.1} MiB bound 5.0 MiB",
        coverage.cache_entries,
        coverage.cache_bytes as f64 / 1_048_576.0
    ));
    if coverage.fallback_entries.is_empty() {
        text.push_str("\nLetter-fallback entries: none\n");
    } else {
        text.push_str("\nLetter-fallback entries:\n");
        for entry in coverage.fallback_entries.iter().take(64) {
            text.push_str("- ");
            text.push_str(entry);
            text.push('\n');
        }
        if coverage.fallback_entries.len() > 64 {
            text.push_str(&format!(
                "… {} more\n",
                coverage.fallback_entries.len() - 64
            ));
        }
    }
    text
}

#[cfg(target_os = "windows")]
fn query_windows_process_executable(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut len = 1024u32;
    let mut buffer = vec![0u16; len as usize];
    let ok =
        unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut len as *mut u32) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 || len == 0 {
        return None;
    }
    let len = len.min((buffer.len() - 1) as u32) as usize;
    let path = String::from_utf16_lossy(&buffer[..len]);
    if path.trim().is_empty() {
        None
    } else {
        Some(path)
    }
}

fn is_shared_service_host(exe: &str) -> bool {
    let lower = exe
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(exe)
        .to_ascii_lowercase();
    let name = lower.trim_end_matches(".exe");
    matches!(name, "svchost" | "services" | "servicehost")
}

fn windows_store_package_identity(exe: &str) -> Option<String> {
    let normalized = exe.replace('/', "\\").to_lowercase();
    let marker = "\\windowsapps\\";
    let start = normalized.find(marker)? + marker.len();
    let package = normalized[start..]
        .split('\\')
        .next()
        .filter(|part| !part.is_empty())?;
    Some(package.to_string())
}

fn enclosing_app_bundle(exe: &str) -> Option<String> {
    if exe.is_empty() {
        return None;
    }
    // Nested helper bundles (e.g. `Vivaldi.app/.../Helpers/Vivaldi Helper.app`)
    // usually ship no icon of their own, while the user-facing identity is the
    // outermost application bundle, so prefer the highest `.app` ancestor.
    Path::new(exe)
        .ancestors()
        .filter(|ancestor| {
            ancestor
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| extension.eq_ignore_ascii_case("app"))
        })
        .last()
        .map(|path| path.to_string_lossy().into_owned())
}

fn macos_bundle_identity(exe: &str) -> Option<String> {
    crate::identify::macos_bundle_identity(exe)
}

#[cfg(target_os = "windows")]
fn windows_store_package_root(exe: &str) -> Option<PathBuf> {
    let package = windows_store_package_identity(exe)?;
    Path::new(exe).ancestors().find_map(|ancestor| {
        let matches = ancestor
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.to_lowercase() == package);
        matches.then(|| ancestor.to_path_buf())
    })
}

#[cfg(target_os = "windows")]
fn windows_store_logo_score(path: &Path) -> Option<(u32, u8, u32, String)> {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())?
        .to_ascii_lowercase();
    if !matches!(extension.as_str(), "png" | "jpg" | "jpeg") {
        return None;
    }
    let stem = path
        .file_stem()
        .and_then(|stem| stem.to_str())?
        .to_ascii_lowercase();
    if !stem.contains("logo") {
        return None;
    }
    let type_rank = if stem.starts_with("square44x44logo") {
        0
    } else if stem.starts_with("storelogo") {
        1
    } else if stem.starts_with("square150x150logo") {
        2
    } else {
        3
    };
    let scale = stem
        .split("scale-")
        .nth(1)
        .and_then(|suffix| {
            suffix
                .chars()
                .take_while(|ch| ch.is_ascii_digit())
                .collect::<String>()
                .parse::<u32>()
                .ok()
        })
        .unwrap_or(100);
    let base_size: u32 = if stem.starts_with("square44x44logo") {
        44
    } else if stem.starts_with("storelogo") {
        50
    } else if stem.starts_with("square150x150logo") {
        150
    } else {
        64
    };
    let effective_size = base_size.saturating_mul(scale) / 100;
    let distance = effective_size.abs_diff(ICON_SOURCE_SIZE);
    let undersized = u32::from(effective_size < ICON_SOURCE_SIZE) * 1_000;
    Some((undersized + distance, type_rank, u32::MAX - scale, stem))
}

#[cfg(target_os = "windows")]
fn scan_windows_store_assets(
    dir: &Path,
    depth: usize,
    candidates: &mut Vec<(u32, u8, u32, String, PathBuf)>,
    budget: &mut usize,
) {
    if depth > 2 || *budget == 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let path = entry.path();
        if path.is_dir() {
            scan_windows_store_assets(&path, depth + 1, candidates, budget);
        } else if let Some((distance, type_rank, scale_rank, stem)) =
            windows_store_logo_score(&path)
        {
            candidates.push((distance, type_rank, scale_rank, stem, path));
        }
    }
}

#[cfg(target_os = "windows")]
fn windows_store_logo_icon(exe: &str) -> Option<Image> {
    let root = windows_store_package_root(exe)?;
    let mut candidates = Vec::new();
    let mut budget = 512usize;
    scan_windows_store_assets(&root, 0, &mut candidates, &mut budget);
    candidates.sort();
    candidates
        .into_iter()
        .take(8)
        .find_map(|(_, _, _, _, path)| Image::load_from_path(&path).ok().and_then(non_empty_image))
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn platform_icon(exe: &str) -> Option<Image> {
    if exe.trim().is_empty() {
        return None;
    }
    #[cfg(target_os = "macos")]
    let effective = enclosing_app_bundle(exe).unwrap_or_else(|| exe.to_string());
    #[cfg(target_os = "windows")]
    let effective = {
        if windows_store_package_identity(exe).is_some() {
            if let Some(image) = windows_store_logo_icon(exe) {
                return Some(image);
            }
            if !Path::new(exe).exists() {
                return None;
            }
        }
        exe.to_string()
    };
    systemicons::get_icon(&effective, ICON_SOURCE_SIZE as i32)
        .ok()
        .and_then(|bytes| Image::load_from_data(&bytes, Some("png")).ok())
        .and_then(non_empty_image)
}

#[cfg(target_os = "linux")]
fn linux_icon_resolution(app: &str, exe: &str) -> IconResolution {
    let Some(index) = linux_icon_index() else {
        return IconResolution::Pending;
    };
    IconResolution::Ready(linux_icon_with_index(&index, app, exe))
}

#[cfg(target_os = "linux")]
fn desktop_entry_positions(index: &LinuxIconIndex, candidate: &str) -> Vec<usize> {
    let mut positions = std::collections::BTreeSet::new();
    for alias in name_aliases(candidate) {
        if let Some(entries) = index.desktop_alias_entries.get(&alias) {
            positions.extend(entries.iter().copied());
        }
    }
    positions.into_iter().collect()
}

#[cfg(target_os = "linux")]
fn build_desktop_alias_entries(entries: &[DesktopEntry]) -> HashMap<String, Vec<usize>> {
    let mut aliases = HashMap::<String, Vec<usize>>::new();
    for (position, entry) in entries.iter().enumerate() {
        let mut entry_aliases = name_aliases(&entry.desktop_stem);
        for exec_name in &entry.exec_names {
            for alias in name_aliases(exec_name) {
                if !entry_aliases.contains(&alias) {
                    entry_aliases.push(alias);
                }
            }
        }
        for alias in entry_aliases {
            aliases.entry(alias).or_default().push(position);
        }
    }
    aliases
}

#[cfg(target_os = "linux")]
fn linux_icon_with_index(index: &LinuxIconIndex, app: &str, exe: &str) -> Option<Image> {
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
        for entry_position in desktop_entry_positions(index, candidate) {
            if let Some(icon) = index.desktop_entries[entry_position].icon_for_candidate(candidate)
                && let Some(image) = load_named_icon(index, &icon)
            {
                return Some(image);
            }
        }
    }
    for candidate in &candidates {
        if let Some(image) = load_named_icon(index, candidate) {
            return Some(image);
        }
    }
    bundled_icon(app, exe)
}

fn normalize_name(value: &str) -> String {
    let lower = value.trim().to_lowercase();
    lower
        .trim_end_matches(".desktop")
        .trim_end_matches(".exe")
        .trim_end_matches(".png")
        .trim_end_matches(".svg")
        .trim_end_matches(".jpg")
        .trim_end_matches(".jpeg")
        .trim_end_matches(".xpm")
        .to_string()
}

fn canonical_service_name(value: &str) -> String {
    let lower = value.trim().to_lowercase();
    let stripped = lower
        .strip_suffix(" (system service)")
        .or_else(|| lower.strip_suffix(" (system endpoint)"))
        .unwrap_or(&lower);
    let canonical = canonical_name(stripped);
    if let Some(pos) = canonical.rfind('_') {
        let suffix = &canonical[pos + 1..];
        if suffix.len() >= 4 && suffix.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return canonical[..pos].to_string();
        }
    }
    canonical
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

#[cfg(target_os = "linux")]
fn add_candidate(candidates: &mut Vec<String>, value: &str) {
    for candidate in [normalize_name(value), canonical_name(value)] {
        if !candidate.is_empty() && !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    }
}

#[cfg(any(target_os = "linux", test))]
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
    if base.contains('.') {
        let components = base
            .split('.')
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>();
        let mut tail = components.last().copied().unwrap_or_default();
        if matches!(tail, "app" | "desktop" | "client") && components.len() > 1 {
            tail = components[components.len() - 2];
        }
        for alias in [tail.to_string(), tail.replace('_', "-")] {
            if !alias.is_empty() && !aliases.contains(&alias) {
                aliases.push(alias);
            }
        }
    }
    aliases
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LinuxDesktopEntryMetadata {
    pub name: String,
    pub generic_name: String,
    pub comment: String,
    pub categories: String,
}

#[cfg(target_os = "linux")]
struct DesktopEntry {
    desktop_stem: String,
    exec_names: Vec<String>,
    icon: Option<String>,
    metadata: LinuxDesktopEntryMetadata,
}

#[cfg(target_os = "linux")]
impl DesktopEntry {
    fn matches_candidate(&self, candidate: &str) -> bool {
        let candidate_aliases = name_aliases(candidate);
        let desktop_aliases = name_aliases(&self.desktop_stem);
        candidate_aliases
            .iter()
            .any(|alias| desktop_aliases.contains(alias))
            || self.exec_names.iter().any(|name| {
                let exec_aliases = name_aliases(name);
                candidate_aliases
                    .iter()
                    .any(|alias| exec_aliases.contains(alias))
            })
    }

    fn icon_for_candidate(&self, candidate: &str) -> Option<String> {
        self.matches_candidate(candidate)
            .then(|| self.icon.clone())
            .flatten()
    }
}

#[cfg(target_os = "linux")]
fn parse_desktop_entry(path: &Path) -> Option<DesktopEntry> {
    const DESKTOP_ENTRY_READ_CAP_BYTES: u64 = 64 * 1024;
    if std::fs::metadata(path).ok()?.len() > DESKTOP_ENTRY_READ_CAP_BYTES {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let mut exec = None;
    let mut try_exec = None;
    let mut icon = None;
    let mut metadata = LinuxDesktopEntryMetadata::default();
    let mut desktop_entry_section = false;
    for line in text.lines() {
        let line = line.trim_end();
        if line.starts_with('[') && line.ends_with(']') {
            desktop_entry_section = line == "[Desktop Entry]";
            continue;
        }
        if !desktop_entry_section {
            continue;
        }
        if let Some(value) = line.strip_prefix("Exec=") {
            exec = Some(value.to_string());
        } else if let Some(value) = line.strip_prefix("TryExec=") {
            try_exec = Some(value.to_string());
        } else if let Some(value) = line.strip_prefix("Icon=") {
            icon = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("Name=") {
            metadata.name = value.trim().to_string();
        } else if let Some(value) = line.strip_prefix("GenericName=") {
            metadata.generic_name = value.trim().to_string();
        } else if let Some(value) = line.strip_prefix("Comment=") {
            metadata.comment = value.trim().to_string();
        } else if let Some(value) = line.strip_prefix("Categories=") {
            metadata.categories = value.trim().to_string();
        }
    }
    let mut exec_names = Vec::new();
    for value in [exec, try_exec].into_iter().flatten() {
        for word in desktop_exec_program_words(&value) {
            if let Some(name) = Path::new(&word).file_name().and_then(|s| s.to_str()) {
                let name = normalize_name(name);
                if !name.is_empty() && !exec_names.contains(&name) {
                    exec_names.push(name);
                }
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
        icon,
        metadata,
    })
}

/// Resolve unlocalized Linux desktop-entry display metadata using the same
/// background-scanned desktop-entry index and candidate normalization as icon
/// matching. The index is shared rather than duplicated per process.
#[cfg(target_os = "linux")]
pub fn desktop_entry_metadata_for_executable(exe_path: &str) -> Option<LinuxDesktopEntryMetadata> {
    // Metadata reads deliberately use only the shared desktop-file scan. They
    // do not trigger icon-theme probing or helper process execution.
    let desktop_entries = shared_desktop_entries();
    let stem = Path::new(exe_path).file_stem()?.to_str()?;
    let mut candidates = Vec::new();
    add_candidate(&mut candidates, stem);
    for candidate in candidates.clone() {
        for alias in name_aliases(&candidate) {
            if !candidates.contains(&alias) {
                candidates.push(alias);
            }
        }
    }
    candidates.iter().find_map(|candidate| {
        desktop_entries
            .iter()
            .find(|entry| entry.matches_candidate(candidate))
            .map(|entry| entry.metadata.clone())
    })
}

#[cfg(target_os = "linux")]
fn split_exec_words(value: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut chars = value.chars().peekable();
    let mut quote = None;
    while let Some(ch) = chars.next() {
        if let Some(active) = quote {
            if ch == active {
                quote = None;
            } else if ch == '\\' && active == '"' {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            } else {
                current.push(ch);
            }
        } else if ch == '\'' || ch == '"' {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
        } else if ch == '\\' {
            if let Some(next) = chars.next() {
                current.push(next);
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

#[cfg(target_os = "linux")]
fn desktop_exec_program_words(value: &str) -> Vec<String> {
    let words = split_exec_words(value);
    if words.is_empty() {
        return words;
    }
    let mut start = 0usize;
    if words
        .first()
        .and_then(|word| Path::new(word).file_name())
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == "env")
    {
        start = 1;
        while start < words.len() {
            let word = &words[start];
            if (word.contains('=') && !word.starts_with('-'))
                || matches!(word.as_str(), "-i" | "-0" | "--ignore-environment")
            {
                start += 1;
            } else if matches!(word.as_str(), "-u" | "--unset") {
                start += 2;
            } else if word.starts_with('-') {
                start += 1;
            } else {
                break;
            }
        }
    }
    let mut result = Vec::new();
    if let Some(command) = words.get(start) {
        result.push(command.clone());
        let shell = Path::new(command)
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| matches!(name, "sh" | "bash" | "dash" | "zsh"));
        if shell
            && words.get(start + 1).is_some_and(|arg| arg == "-c")
            && let Some(script) = words.get(start + 2)
        {
            result.extend(
                split_exec_words(script)
                    .into_iter()
                    .take(1)
                    .filter(|inner| inner != command),
            );
        }
    }
    result
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ThemeDirectoryKind {
    Fixed,
    Scalable,
    Threshold,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Eq, PartialEq)]
struct ThemeDirectory {
    size: u32,
    scale: u32,
    kind: ThemeDirectoryKind,
    min_size: u32,
    max_size: u32,
    threshold: u32,
    context: String,
}

#[cfg(target_os = "linux")]
impl Default for ThemeDirectory {
    fn default() -> Self {
        Self {
            size: 48,
            scale: 1,
            kind: ThemeDirectoryKind::Threshold,
            min_size: 48,
            max_size: 48,
            threshold: 2,
            context: String::new(),
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Default)]
struct ThemeDefinition {
    inherits: Vec<String>,
    directories: HashMap<String, ThemeDirectory>,
}

#[cfg(target_os = "linux")]
struct ThemeSource {
    theme_root: PathBuf,
    definition: ThemeDefinition,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
struct IconFile {
    path: PathBuf,
    directory: ThemeDirectory,
}

#[cfg(target_os = "linux")]
struct LinuxIconIndex {
    desktop_entries: std::sync::Arc<Vec<DesktopEntry>>,
    /// Alias-to-entry-index lookup. Values remain in desktop-entry scan order;
    /// merging them through a sorted set preserves the previous scan-order
    /// priority while avoiding an O(entries × aliases) scan for every row.
    desktop_alias_entries: HashMap<String, Vec<usize>>,
    themes: HashMap<String, HashMap<String, Vec<IconFile>>>,
    theme_chain: Vec<String>,
    unthemed: HashMap<String, PathBuf>,
}

#[cfg(target_os = "linux")]
struct LinuxIconIndexState {
    index: Option<std::sync::Arc<LinuxIconIndex>>,
    building: bool,
    built_at: Option<Instant>,
}

#[cfg(target_os = "linux")]
fn linux_icon_state() -> &'static std::sync::Mutex<LinuxIconIndexState> {
    static STATE: std::sync::OnceLock<std::sync::Mutex<LinuxIconIndexState>> =
        std::sync::OnceLock::new();
    STATE.get_or_init(|| {
        std::sync::Mutex::new(LinuxIconIndexState {
            index: None,
            building: false,
            built_at: None,
        })
    })
}

#[cfg(target_os = "linux")]
fn linux_index_ready() -> bool {
    linux_icon_state()
        .lock()
        .map(|state| state.index.is_some())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
pub fn background_icons_ready() -> bool {
    linux_index_ready()
}

#[cfg(not(target_os = "linux"))]
fn linux_index_ready() -> bool {
    true
}

#[cfg(not(target_os = "linux"))]
pub fn background_icons_ready() -> bool {
    true
}

#[cfg(target_os = "linux")]
pub fn prepare_icon_index_async() {
    let _ = linux_icon_index();
}

#[cfg(not(target_os = "linux"))]
pub fn prepare_icon_index_async() {}

#[cfg(target_os = "linux")]
pub fn prepare_icon_index_blocking(timeout: Duration) -> bool {
    let start = Instant::now();
    let _ = linux_icon_index();
    while start.elapsed() < timeout {
        if linux_index_ready() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    linux_index_ready()
}

#[cfg(not(target_os = "linux"))]
pub fn prepare_icon_index_blocking(_timeout: Duration) -> bool {
    true
}

#[cfg(target_os = "linux")]
fn linux_icon_index() -> Option<std::sync::Arc<LinuxIconIndex>> {
    let mut build = false;
    let current = {
        let mut state = linux_icon_state()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let stale = state
            .built_at
            .map(|built| built.elapsed() >= NEGATIVE_CACHE_TTL)
            .unwrap_or(true);
        if stale && !state.building {
            state.building = true;
            build = true;
        }
        state.index.clone()
    };
    if build {
        let result = std::thread::Builder::new()
            .name("snm-icon-index".into())
            .spawn(|| {
                let started = crate::benchmark::timer();
                let built = std::panic::catch_unwind(build_linux_icon_index).ok();
                crate::benchmark::log_elapsed(
                    "icon_index_build",
                    || {
                        if built.is_some() {
                            "state=ready".to_string()
                        } else {
                            "state=failed".to_string()
                        }
                    },
                    started,
                );
                let mut state = linux_icon_state()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(index) = built {
                    state.index = Some(std::sync::Arc::new(index));
                }
                state.built_at = Some(Instant::now());
                state.building = false;
            });
        if result.is_err() {
            let mut state = linux_icon_state()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.building = false;
        }
    }
    current
}

#[cfg(target_os = "linux")]
struct LinuxDesktopEntryScan {
    entries: std::sync::Arc<Vec<DesktopEntry>>,
    built_at: Instant,
}

#[cfg(target_os = "linux")]
fn shared_desktop_entries() -> std::sync::Arc<Vec<DesktopEntry>> {
    static SCAN: std::sync::OnceLock<std::sync::Mutex<Option<LinuxDesktopEntryScan>>> =
        std::sync::OnceLock::new();
    let scan_lock = SCAN.get_or_init(|| std::sync::Mutex::new(None));
    let mut scan = scan_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(existing) = scan.as_ref()
        && existing.built_at.elapsed() < NEGATIVE_CACHE_TTL
    {
        return std::sync::Arc::clone(&existing.entries);
    }
    let mut entries = Vec::new();
    for dir in desktop_entry_dirs() {
        scan_desktop_entries(&dir, &mut entries);
    }
    let entries = std::sync::Arc::new(entries);
    *scan = Some(LinuxDesktopEntryScan {
        entries: std::sync::Arc::clone(&entries),
        built_at: Instant::now(),
    });
    entries
}

#[cfg(target_os = "linux")]
fn build_linux_icon_index() -> LinuxIconIndex {
    let roots = linux_icon_roots();
    let definitions = read_theme_definitions(&roots);
    let selected_theme = choose_icon_theme(&definitions);
    let theme_chain = resolve_theme_chain(&definitions, &selected_theme);
    let mut themes: HashMap<String, HashMap<String, Vec<IconFile>>> = HashMap::new();
    let mut file_budget = 60_000usize;
    for theme_key in &theme_chain {
        let mut icons = HashMap::new();
        if let Some(sources) = definitions.get(theme_key) {
            for source in sources {
                scan_theme_source(source, &mut icons, &mut file_budget);
            }
        }
        for root in &roots {
            for theme_root in theme_dirs_named(root, theme_key) {
                if theme_root.join("index.theme").is_file() {
                    continue;
                }
                let source = ThemeSource {
                    theme_root,
                    definition: ThemeDefinition::default(),
                };
                scan_theme_source(&source, &mut icons, &mut file_budget);
            }
        }
        themes.insert(theme_key.clone(), icons);
    }
    let desktop_entries = shared_desktop_entries();
    let desktop_alias_entries = build_desktop_alias_entries(desktop_entries.as_slice());
    let mut unthemed = HashMap::new();
    for root in unthemed_icon_roots() {
        scan_unthemed_icons(&root, 0, &mut unthemed, &mut file_budget);
    }
    LinuxIconIndex {
        desktop_entries,
        desktop_alias_entries,
        themes,
        theme_chain,
        unthemed,
    }
}

#[cfg(target_os = "linux")]
fn push_unique_path(paths: &mut Vec<PathBuf>, path: PathBuf) {
    if !path.as_os_str().is_empty() && !paths.contains(&path) {
        paths.push(path);
    }
}

#[cfg(target_os = "linux")]
fn xdg_data_home() -> PathBuf {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .or_else(|| dirs::home_dir().map(|home| home.join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

#[cfg(target_os = "linux")]
fn xdg_data_dirs() -> Vec<PathBuf> {
    std::env::var("XDG_DATA_DIRS")
        .unwrap_or_else(|_| "/usr/local/share:/usr/share".to_string())
        .split(':')
        .filter(|part| !part.is_empty())
        .map(PathBuf::from)
        .collect()
}

#[cfg(target_os = "linux")]
fn linux_icon_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let data_home = xdg_data_home();
    if let Some(home) = dirs::home_dir() {
        push_unique_path(&mut roots, home.join(".icons"));
    }
    push_unique_path(&mut roots, data_home.join("icons"));
    for data in xdg_data_dirs() {
        push_unique_path(&mut roots, data.join("icons"));
    }
    if let Some(home) = dirs::home_dir() {
        push_unique_path(
            &mut roots,
            home.join(".local/share/flatpak/exports/share/icons"),
        );
    }
    push_unique_path(
        &mut roots,
        PathBuf::from("/var/lib/flatpak/exports/share/icons"),
    );
    push_unique_path(&mut roots, PathBuf::from("/var/lib/snapd/desktop/icons"));
    roots
}

#[cfg(target_os = "linux")]
fn desktop_entry_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let data_home = xdg_data_home();
    push_unique_path(&mut dirs, data_home.join("applications"));
    for data in xdg_data_dirs() {
        push_unique_path(&mut dirs, data.join("applications"));
    }
    if let Some(home) = dirs::home_dir() {
        push_unique_path(
            &mut dirs,
            home.join(".local/share/flatpak/exports/share/applications"),
        );
        push_unique_path(&mut dirs, home.join(".local/share/appimagekit"));
    }
    push_unique_path(
        &mut dirs,
        PathBuf::from("/var/lib/flatpak/exports/share/applications"),
    );
    push_unique_path(
        &mut dirs,
        PathBuf::from("/var/lib/snapd/desktop/applications"),
    );
    dirs
}

#[cfg(target_os = "linux")]
fn unthemed_icon_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    push_unique_path(&mut roots, xdg_data_home().join("pixmaps"));
    for data in xdg_data_dirs() {
        push_unique_path(&mut roots, data.join("pixmaps"));
    }
    push_unique_path(&mut roots, PathBuf::from("/usr/share/pixmaps"));
    push_unique_path(&mut roots, PathBuf::from("/usr/local/share/pixmaps"));
    push_unique_path(
        &mut roots,
        PathBuf::from("/var/lib/flatpak/exports/share/pixmaps"),
    );
    push_unique_path(&mut roots, PathBuf::from("/var/lib/snapd/desktop/pixmaps"));
    if let Some(home) = dirs::home_dir() {
        push_unique_path(&mut roots, home.join(".icons"));
        push_unique_path(&mut roots, home.join(".local/share/appimagekit/icons"));
        push_unique_path(&mut roots, home.join(".local/share/appimagekit"));
        push_unique_path(&mut roots, home.join("Applications"));
    }
    roots
}

#[cfg(target_os = "linux")]
fn scan_desktop_entries(dir: &Path, entries: &mut Vec<DesktopEntry>) {
    scan_desktop_entries_at(dir, entries, 0);
}

#[cfg(target_os = "linux")]
fn scan_desktop_entries_at(dir: &Path, entries: &mut Vec<DesktopEntry>, depth: usize) {
    if depth > 2 || entries.len() >= 4_096 {
        return;
    }
    let Ok(read_dir) = std::fs::read_dir(dir) else {
        return;
    };
    for file in read_dir.flatten() {
        let path = file.path();
        if path.is_dir() {
            scan_desktop_entries_at(&path, entries, depth + 1);
        } else if path.extension().and_then(|s| s.to_str()) == Some("desktop")
            && let Some(entry) = parse_desktop_entry(&path)
        {
            entries.push(entry);
        }
    }
}

#[cfg(target_os = "linux")]
fn read_theme_definitions(roots: &[PathBuf]) -> HashMap<String, Vec<ThemeSource>> {
    let mut definitions: HashMap<String, Vec<ThemeSource>> = HashMap::new();
    for root in roots {
        let Ok(theme_dirs) = std::fs::read_dir(root) else {
            continue;
        };
        for theme_dir in theme_dirs.flatten() {
            let path = theme_dir.path();
            if !path.is_dir() {
                continue;
            }
            let index_path = path.join("index.theme");
            let Ok(text) = std::fs::read_to_string(index_path) else {
                continue;
            };
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let definition = parse_index_theme(&text);
            definitions
                .entry(name.to_lowercase())
                .or_default()
                .push(ThemeSource {
                    theme_root: path,
                    definition,
                });
        }
    }
    definitions
}

#[cfg(target_os = "linux")]
fn parse_index_theme(text: &str) -> ThemeDefinition {
    let mut definition = ThemeDefinition::default();
    let mut section = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if section == "Icon Theme" {
            match key {
                "Inherits" => {
                    definition.inherits = value
                        .split(',')
                        .map(str::trim)
                        .filter(|theme| !theme.is_empty())
                        .map(str::to_lowercase)
                        .collect();
                }
                "Directories" => {
                    for directory in value
                        .split(',')
                        .map(str::trim)
                        .filter(|dir| !dir.is_empty())
                    {
                        definition
                            .directories
                            .entry(directory.to_string())
                            .or_default();
                    }
                }
                _ => {}
            }
        } else if let Some(directory) = definition.directories.get_mut(&section) {
            match key {
                "Size" => {
                    if let Ok(size) = value.parse::<u32>() {
                        directory.size = size;
                        if directory.kind != ThemeDirectoryKind::Scalable {
                            directory.min_size = size;
                            directory.max_size = size;
                        }
                    }
                }
                "Scale" => {
                    if let Ok(scale) = value.parse::<u32>() {
                        directory.scale = scale.max(1);
                    }
                }
                "MinSize" => {
                    if let Ok(size) = value.parse::<u32>() {
                        directory.min_size = size;
                    }
                }
                "MaxSize" => {
                    if let Ok(size) = value.parse::<u32>() {
                        directory.max_size = size;
                    }
                }
                "Threshold" => {
                    if let Ok(threshold) = value.parse::<u32>() {
                        directory.threshold = threshold;
                    }
                }
                "Type" => {
                    directory.kind = match value.to_ascii_lowercase().as_str() {
                        "fixed" => ThemeDirectoryKind::Fixed,
                        "scalable" => ThemeDirectoryKind::Scalable,
                        _ => ThemeDirectoryKind::Threshold,
                    };
                }
                "Context" => {
                    directory.context = value.to_ascii_lowercase();
                }
                _ => {}
            }
        }
    }
    definition
}

#[cfg(target_os = "linux")]
fn theme_from_command_output(output: std::process::Output) -> Option<String> {
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let theme = text
        .lines()
        .next()?
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim();
    (!theme.is_empty()).then(|| theme.to_lowercase())
}

#[cfg(target_os = "linux")]
fn gnome_icon_theme() -> Option<String> {
    std::process::Command::new("gsettings")
        .args(["get", "org.gnome.desktop.interface", "icon-theme"])
        .output()
        .ok()
        .and_then(theme_from_command_output)
}

#[cfg(target_os = "linux")]
fn gtk_settings_icon_theme() -> Option<String> {
    let home = dirs::home_dir()?;
    for path in [
        home.join(".config/gtk-3.0/settings.ini"),
        home.join(".config/gtk-4.0/settings.ini"),
    ] {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in text.lines() {
            let line = line.trim();
            if let Some(value) = line.strip_prefix("gtk-icon-theme-name=") {
                let theme = value.trim().trim_matches('"').trim_matches('\'');
                if !theme.is_empty() {
                    return Some(theme.to_lowercase());
                }
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn kde_icon_theme() -> Option<String> {
    let path = dirs::home_dir()?.join(".config/kdeglobals");
    let text = std::fs::read_to_string(path).ok()?;
    let mut icons_section = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            icons_section = line == "[Icons]";
            continue;
        }
        if icons_section && let Some(value) = line.strip_prefix("Theme=") {
            let theme = value.trim();
            if !theme.is_empty() {
                return Some(theme.to_lowercase());
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn choose_icon_theme(definitions: &HashMap<String, Vec<ThemeSource>>) -> String {
    let desktop = std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .to_lowercase();
    let mut candidates = Vec::new();
    for variable in ["SNM_ICON_THEME", "XDG_ICON_THEME"] {
        if let Ok(value) = std::env::var(variable)
            && !value.trim().is_empty()
        {
            candidates.push(value.trim().to_lowercase());
        }
    }
    if (desktop.contains("gnome") || desktop.contains("zorin") || desktop.contains("unity"))
        && let Some(theme) = gnome_icon_theme()
    {
        candidates.push(theme);
    }
    if (desktop.contains("kde") || desktop.contains("plasma"))
        && let Some(theme) = kde_icon_theme()
    {
        candidates.push(theme);
    }
    if !(desktop.contains("kde") || desktop.contains("plasma"))
        && let Some(theme) = gtk_settings_icon_theme()
    {
        candidates.push(theme);
    }
    if desktop.contains("kde") || desktop.contains("plasma") {
        candidates.push("breeze".into());
    } else {
        candidates.push("adwaita".into());
    }
    candidates.push("hicolor".into());
    candidates
        .into_iter()
        .find(|candidate| definitions.contains_key(candidate))
        .unwrap_or_else(|| "hicolor".into())
}

#[cfg(target_os = "linux")]
fn resolve_theme_chain(
    definitions: &HashMap<String, Vec<ThemeSource>>,
    selected: &str,
) -> Vec<String> {
    fn visit(
        key: &str,
        definitions: &HashMap<String, Vec<ThemeSource>>,
        chain: &mut Vec<String>,
        visiting: &mut Vec<String>,
    ) {
        if chain.iter().any(|item| item == key) || visiting.iter().any(|item| item == key) {
            return;
        }
        visiting.push(key.to_string());
        chain.push(key.to_string());
        if let Some(sources) = definitions.get(key)
            && let Some(source) = sources.first()
        {
            for inherited in source.definition.inherits.clone() {
                visit(&inherited, definitions, chain, visiting);
            }
        }
        visiting.retain(|item| item != key);
    }

    let mut chain = Vec::new();
    let mut visiting = Vec::new();
    visit(
        &selected.to_lowercase(),
        definitions,
        &mut chain,
        &mut visiting,
    );
    visit("hicolor", definitions, &mut chain, &mut visiting);
    chain
}

#[cfg(target_os = "linux")]
fn theme_dirs_named(root: &Path, theme_key: &str) -> Vec<PathBuf> {
    let mut matches = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return matches;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir()
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.to_lowercase() == theme_key)
        {
            matches.push(path);
        }
    }
    matches
}

#[cfg(target_os = "linux")]
fn scan_theme_source(
    source: &ThemeSource,
    icons: &mut HashMap<String, Vec<IconFile>>,
    file_budget: &mut usize,
) {
    if source.definition.directories.is_empty() {
        scan_theme_directory_recursive(
            &source.theme_root,
            &ThemeDirectory::default(),
            0,
            icons,
            file_budget,
        );
        return;
    }
    for (subdir, directory) in &source.definition.directories {
        let leaf = subdir
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(subdir)
            .to_ascii_lowercase();
        let application_context = matches!(
            directory.context.as_str(),
            "apps" | "applications" | "categories"
        ) || (directory.context.is_empty()
            && matches!(leaf.as_str(), "apps" | "categories"));
        if application_context {
            let path = source.theme_root.join(subdir);
            scan_theme_files(&path, directory, icons, file_budget);
        }
    }
}

#[cfg(target_os = "linux")]
fn insert_icon_file(icons: &mut HashMap<String, Vec<IconFile>>, name: String, file: IconFile) {
    let files = icons.entry(name).or_default();
    if files.iter().any(|existing| existing.path == file.path) {
        return;
    }
    files.push(file);
    if files.len() > 4 {
        files.sort_by(|a, b| {
            icon_file_score(a, ICON_SOURCE_SIZE)
                .cmp(&icon_file_score(b, ICON_SOURCE_SIZE))
                .then_with(|| a.path.cmp(&b.path))
        });
        files.truncate(4);
    }
}

#[cfg(target_os = "linux")]
fn scan_theme_files(
    dir: &Path,
    directory: &ThemeDirectory,
    icons: &mut HashMap<String, Vec<IconFile>>,
    file_budget: &mut usize,
) {
    if *file_budget == 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *file_budget == 0 {
            return;
        }
        let path = entry.path();
        if !path.is_file() || !supported_icon_extension(&path) {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        insert_icon_file(
            icons,
            normalize_name(stem),
            IconFile {
                path,
                directory: directory.clone(),
            },
        );
        *file_budget -= 1;
    }
}

#[cfg(target_os = "linux")]
fn scan_theme_directory_recursive(
    dir: &Path,
    directory: &ThemeDirectory,
    depth: usize,
    icons: &mut HashMap<String, Vec<IconFile>>,
    file_budget: &mut usize,
) {
    if depth > 2 || *file_budget == 0 {
        return;
    }
    scan_theme_files(dir, directory, icons, file_budget);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_theme_directory_recursive(&path, directory, depth + 1, icons, file_budget);
        }
    }
}

#[cfg(target_os = "linux")]
fn supported_icon_extension(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|extension| extension.to_str())
            .map(|extension| extension.to_ascii_lowercase())
            .as_deref(),
        Some("png" | "svg" | "jpg" | "jpeg" | "xpm")
    )
}

#[cfg(target_os = "linux")]
fn scan_unthemed_icons(
    dir: &Path,
    depth: usize,
    index: &mut HashMap<String, PathBuf>,
    file_budget: &mut usize,
) {
    if depth > 2 || *file_budget == 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *file_budget == 0 {
            return;
        }
        let path = entry.path();
        if path.is_dir() {
            scan_unthemed_icons(&path, depth + 1, index, file_budget);
        } else if supported_icon_extension(&path)
            && let Some(stem) = path.file_stem().and_then(|stem| stem.to_str())
        {
            index.entry(normalize_name(stem)).or_insert(path);
            *file_budget -= 1;
        }
    }
}

#[cfg(target_os = "linux")]
fn icon_file_score(file: &IconFile, desired: u32) -> (u32, u32, u32) {
    let physical_size = file
        .directory
        .size
        .saturating_mul(file.directory.scale.max(1));
    let distance = physical_size.abs_diff(desired);
    let raster_scalable = file.directory.kind == ThemeDirectoryKind::Scalable
        && !matches!(
            file.path
                .extension()
                .and_then(|extension| extension.to_str())
                .map(|extension| extension.to_ascii_lowercase())
                .as_deref(),
            Some("svg" | "svgz")
        );
    match file.directory.kind {
        ThemeDirectoryKind::Scalable if raster_scalable => {
            if distance == 0 {
                (0, 0, 0)
            } else if distance <= file.directory.threshold {
                (1, distance, 0)
            } else {
                (3, distance, 0)
            }
        }
        ThemeDirectoryKind::Scalable => {
            let min = file.directory.min_size.min(file.directory.max_size);
            let max = file.directory.min_size.max(file.directory.max_size);
            if (min..=max).contains(&desired) {
                (0, 0, 1)
            } else {
                let outside = desired.abs_diff(if desired < min { min } else { max });
                (2, outside, distance)
            }
        }
        ThemeDirectoryKind::Fixed => {
            if distance == 0 {
                (0, 0, 0)
            } else if distance <= file.directory.threshold {
                (1, distance, 0)
            } else {
                (3, distance, 0)
            }
        }
        ThemeDirectoryKind::Threshold => {
            if distance <= file.directory.threshold {
                (1, distance, 0)
            } else {
                (3, distance, 0)
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn lookup_named_paths(index: &LinuxIconIndex, name: &str) -> Vec<PathBuf> {
    if name.is_empty() {
        return Vec::new();
    }
    if Path::new(name).is_absolute() {
        return vec![PathBuf::from(name)];
    }
    let mut paths = Vec::new();
    for alias in name_aliases(name) {
        for theme in &index.theme_chain {
            let Some(icons) = index.themes.get(theme).and_then(|theme| theme.get(&alias)) else {
                continue;
            };
            let mut ranked = icons.iter().collect::<Vec<_>>();
            ranked.sort_by_key(|file| {
                let score = icon_file_score(file, ICON_SOURCE_SIZE);
                (score, file.path.to_string_lossy().into_owned())
            });
            paths.extend(ranked.into_iter().take(4).map(|file| file.path.clone()));
        }
        if let Some(path) = index.unthemed.get(&alias) {
            paths.push(path.clone());
        }
    }
    let mut unique = Vec::new();
    for path in paths {
        if !unique.contains(&path) {
            unique.push(path);
        }
        if unique.len() >= 32 {
            break;
        }
    }
    unique
}

#[cfg(target_os = "linux")]
fn load_named_icon(index: &LinuxIconIndex, name: &str) -> Option<Image> {
    lookup_named_paths(index, name)
        .into_iter()
        .find_map(|path| {
            if supported_icon_extension(&path) {
                Image::load_from_path(&path).ok().and_then(non_empty_image)
            } else {
                None
            }
        })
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
            || dirname == "resources"
            || dirname == "app"
            || dirname.contains("site-packages");
        if !interesting {
            continue;
        }
        let mut best: Option<(i32, PathBuf)> = None;
        let mut scan_budget = 2_000usize;
        scan_bundled_icons(ancestor, &canonical, 0, &mut best, &mut scan_budget);
        if let Some((_, path)) = best
            && let Some(image) = Image::load_from_path(&path).ok().and_then(non_empty_image)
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
    scan_budget: &mut usize,
) {
    if depth > 6 || *scan_budget == 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *scan_budget == 0 {
            return;
        }
        *scan_budget -= 1;
        let path = entry.path();
        if path.is_dir() {
            scan_bundled_icons(&path, canonical, depth + 1, best, scan_budget);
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

fn put_pixel(
    pixels: &mut [Rgba8Pixel],
    size: usize,
    x: usize,
    y: usize,
    color: (u8, u8, u8),
    alpha: u8,
) {
    if x < size && y < size {
        pixels[y * size + x] = Rgba8Pixel {
            r: color.0,
            g: color.1,
            b: color.2,
            a: alpha,
        };
    }
}

fn system_pc_icon() -> Image {
    // Simple original monitor graphic: rounded screen, bezel, stand.
    let size = ICON_SOURCE_SIZE as usize;
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(size as u32, size as u32);
    let pixels = buffer.make_mut_slice();
    let bezel = (88, 108, 132);
    let screen = (64, 130, 246);
    let stand = (110, 128, 150);
    for y in 0..size {
        for x in 0..size {
            let in_body = (8..56).contains(&x) && (12..43).contains(&y);
            if in_body {
                let corner = !(13..51).contains(&x) && !(17..38).contains(&y);
                if corner {
                    continue;
                }
                let in_screen = (12..52).contains(&x) && (16..38).contains(&y);
                if in_screen {
                    put_pixel(pixels, size, x, y, screen, 235);
                } else {
                    put_pixel(pixels, size, x, y, bezel, 240);
                }
            }
            if (28..36).contains(&x) && (43..50).contains(&y) {
                put_pixel(pixels, size, x, y, stand, 240);
            }
            if (20..44).contains(&x) && (50..54).contains(&y) {
                put_pixel(pixels, size, x, y, stand, 240);
            }
        }
    }
    Image::from_rgba8(buffer)
}

pub fn globe_icon() -> Image {
    thread_local! {
        static GLOBE: std::cell::RefCell<Option<Image>> = const { std::cell::RefCell::new(None) };
    }
    GLOBE.with(|cached| {
        if let Some(image) = cached.borrow().as_ref() {
            return image.clone();
        }
        let image = make_globe_icon();
        *cached.borrow_mut() = Some(image.clone());
        image
    })
}

fn make_globe_icon() -> Image {
    let size = ICON_SOURCE_SIZE as usize;
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(size as u32, size as u32);
    let pixels = buffer.make_mut_slice();
    let center = (size as f32 - 1.0) / 2.0;
    let radius = 27.0f32;
    let ocean = (55, 123, 181);
    let line = (190, 222, 241);
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let distance = (dx * dx + dy * dy).sqrt();
            if distance > radius {
                continue;
            }
            let edge = distance > radius - 1.8;
            let meridian = (dx.abs() < 0.9)
                || ((dx * 0.45).abs() < 0.75 && distance < radius - 2.0)
                || ((dx * 0.8).abs() < 0.65 && distance < radius - 2.0);
            let latitude = (dy.abs() < 0.9)
                || ((dy - 12.0).abs() < 0.8 && distance < radius - 2.0)
                || ((dy + 12.0).abs() < 0.8 && distance < radius - 2.0);
            if edge || meridian || latitude {
                put_pixel(pixels, size, x, y, line, 235);
            } else {
                put_pixel(pixels, size, x, y, ocean, 225);
            }
        }
    }
    Image::from_rgba8(buffer)
}

pub fn letter_tile_icon(label: &str) -> Image {
    let hash = label
        .bytes()
        .fold(0u32, |acc, b| acc.wrapping_mul(33).wrapping_add(b as u32));
    let key = (fallback_letter(label), (hash as usize) % 7);
    LETTER_TILES.with(|cache| {
        let cached = cache.borrow().get(&key).cloned();
        if let Some(image) = cached {
            return image;
        }
        let image = make_letter_tile_icon(key.0, key.1);
        cache.borrow_mut().insert(key, image.clone());
        image
    })
}

fn make_letter_tile_icon(letter: char, color_index: usize) -> Image {
    let size = ICON_SOURCE_SIZE as usize;
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(size as u32, size as u32);
    let pixels = buffer.make_mut_slice();
    let base = [
        (44, 105, 141),
        (0, 132, 119),
        (126, 91, 171),
        (154, 91, 65),
        (70, 125, 73),
        (143, 76, 112),
        (82, 101, 144),
    ][color_index];
    for y in 0..size {
        for x in 0..size {
            let inset = 4usize;
            if x < inset || y < inset || x >= size - inset || y >= size - inset {
                continue;
            }
            let corner_distance = 9usize;
            let in_corner_cut = (x < inset + corner_distance
                && y < inset + corner_distance
                && x + y < inset * 2 + corner_distance)
                || (x >= size - inset - corner_distance
                    && y < inset + corner_distance
                    && (size - x) + y < inset * 2 + corner_distance)
                || (x < inset + corner_distance
                    && y >= size - inset - corner_distance
                    && x + (size - y) < inset * 2 + corner_distance)
                || (x >= size - inset - corner_distance
                    && y >= size - inset - corner_distance
                    && (size - x) + (size - y) < inset * 2 + corner_distance);
            if !in_corner_cut {
                put_pixel(pixels, size, x, y, base, 232);
            }
        }
    }
    draw_letter(pixels, size, letter, (246, 249, 252));
    Image::from_rgba8(buffer)
}

fn fallback_letter(label: &str) -> char {
    label
        .chars()
        .find(|ch| ch.is_ascii_alphanumeric())
        .map(|ch| ch.to_ascii_uppercase())
        .unwrap_or('?')
}

fn draw_letter(pixels: &mut [Rgba8Pixel], size: usize, letter: char, color: (u8, u8, u8)) {
    let Some(pattern) = letter_pattern(letter) else {
        return;
    };
    let scale = 6usize;
    let glyph_width = 5 * scale;
    let glyph_height = 7 * scale;
    let start_x = (size - glyph_width) / 2;
    let start_y = (size - glyph_height) / 2;
    for (row, bits) in pattern.iter().enumerate() {
        for col in 0..5usize {
            if bits & (1 << (4 - col)) == 0 {
                continue;
            }
            for yy in 0..scale {
                for xx in 0..scale {
                    put_pixel(
                        pixels,
                        size,
                        start_x + col * scale + xx,
                        start_y + row * scale + yy,
                        color,
                        245,
                    );
                }
            }
        }
    }
}

fn letter_pattern(letter: char) -> Option<[u8; 7]> {
    match letter {
        'A' => Some([
            0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ]),
        'B' => Some([
            0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110,
        ]),
        'C' => Some([
            0b01111, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b01111,
        ]),
        'D' => Some([
            0b11110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11110,
        ]),
        'E' => Some([
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111,
        ]),
        'F' => Some([
            0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000,
        ]),
        'G' => Some([
            0b01111, 0b10000, 0b10000, 0b10011, 0b10001, 0b10001, 0b01111,
        ]),
        'H' => Some([
            0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001,
        ]),
        'I' => Some([
            0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b11111,
        ]),
        'J' => Some([
            0b00111, 0b00010, 0b00010, 0b00010, 0b00010, 0b10010, 0b01100,
        ]),
        'K' => Some([
            0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001,
        ]),
        'L' => Some([
            0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111,
        ]),
        'M' => Some([
            0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001,
        ]),
        'N' => Some([
            0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001,
        ]),
        'O' => Some([
            0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ]),
        'P' => Some([
            0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000,
        ]),
        'Q' => Some([
            0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101,
        ]),
        'R' => Some([
            0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001,
        ]),
        'S' => Some([
            0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110,
        ]),
        'T' => Some([
            0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100,
        ]),
        'U' => Some([
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110,
        ]),
        'V' => Some([
            0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100,
        ]),
        'W' => Some([
            0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b10101, 0b01010,
        ]),
        'X' => Some([
            0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001,
        ]),
        'Y' => Some([
            0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100,
        ]),
        'Z' => Some([
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111,
        ]),
        '0' => Some([
            0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110,
        ]),
        '1' => Some([
            0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ]),
        '2' => Some([
            0b01110, 0b10001, 0b00001, 0b00010, 0b00100, 0b01000, 0b11111,
        ]),
        '3' => Some([
            0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110,
        ]),
        '4' => Some([
            0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010,
        ]),
        '5' => Some([
            0b11111, 0b10000, 0b10000, 0b11110, 0b00001, 0b00001, 0b11110,
        ]),
        '6' => Some([
            0b01110, 0b10000, 0b10000, 0b11110, 0b10001, 0b10001, 0b01110,
        ]),
        '7' => Some([
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000,
        ]),
        '8' => Some([
            0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110,
        ]),
        '9' => Some([
            0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110,
        ]),
        '?' => Some([
            0b01110, 0b10001, 0b00001, 0b00010, 0b00100, 0b00000, 0b00100,
        ]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn visible_pixels(image: &Image) -> usize {
        image
            .to_rgba8()
            .expect("generated icon should be rasterizable")
            .as_slice()
            .iter()
            .filter(|pixel| pixel.a > 20)
            .count()
    }

    fn same_pixels(left: &Image, right: &Image) -> bool {
        left.to_rgba8().expect("left pixels").as_slice()
            == right.to_rgba8().expect("right pixels").as_slice()
    }

    #[test]
    fn optional_image_cache_evicts_lru_and_expires_negative_entries() {
        let mut cache = OptionalImageCache::new(2);
        cache.insert("positive", Some(Image::default()));
        cache.insert("negative", None);
        assert!(matches!(cache.get("positive"), Some(Some(_))));
        cache.insert("new", Some(Image::default()));
        assert!(matches!(cache.get("positive"), Some(Some(_))));
        assert_eq!(cache.entries.len(), 2);
        assert!(cache.get("negative").is_none());

        let mut expiry_cache = OptionalImageCache::new(2);
        expiry_cache.negative_ttl = Duration::ZERO;
        expiry_cache.insert("missing", None);
        assert!(expiry_cache.get("missing").is_none());
        assert!(!expiry_cache.entries.contains_key("missing"));
    }

    #[test]
    fn fallback_tiles_are_non_empty_and_deterministic() {
        let first = letter_tile_icon("firefox");
        let second = letter_tile_icon("firefox");
        assert_eq!(first.size().width, ICON_SOURCE_SIZE);
        assert_eq!(first.size().height, ICON_SOURCE_SIZE);
        assert!(visible_pixels(&first) > 1_000);
        assert_eq!(fallback_letter("firefox"), 'F');
        assert_eq!(fallback_letter(" systemd"), 'S');
        assert_eq!(fallback_letter("---"), '?');
        assert_eq!(
            first.to_rgba8().expect("first pixels").as_slice(),
            second.to_rgba8().expect("second pixels").as_slice()
        );
    }

    #[test]
    fn globe_icon_is_non_empty() {
        let globe = globe_icon();
        assert_eq!(globe.size().width, ICON_SOURCE_SIZE);
        assert!(visible_pixels(&globe) > 1_000);
    }

    #[test]
    fn system_icon_is_non_empty() {
        let system = system_pc_icon();
        assert_eq!(system.size().width, ICON_SOURCE_SIZE);
        assert!(visible_pixels(&system) > 1_000);
    }

    #[test]
    fn default_image_is_rejected_as_empty() {
        assert!(non_empty_image(Image::default()).is_none());
        assert!(non_empty_image(letter_tile_icon("valid")).is_some());
    }

    #[test]
    fn cache_key_uses_executable_bundle_package_and_service_identity() {
        let exe_key = cache_key("Display Name", "/opt/example/bin/example");
        assert!(exe_key.starts_with("exe=/opt/example/bin/example"));
        assert!(!exe_key.contains("display name"));
        let bundle_key = cache_key(
            "Example",
            "/Applications/Example.app/Contents/MacOS/Example",
        );
        assert!(bundle_key.contains("exe=/Applications/Example.app/Contents/MacOS/Example"));
        assert!(bundle_key.contains("bundle=/Applications/Example.app"));
        let package_key = cache_key(
            "Store app",
            "C:\\Program Files\\WindowsApps\\Vendor.App_1.0_x64__abcdef\\App.exe",
        );
        assert!(package_key.contains("package=vendor.app_1.0_x64__abcdef"));
        let service_key = cache_key("sshd (system service)", "");
        assert_eq!(service_key, "service=sshd");
        let hinted = cache_key_with_service("Service host", "", Some("CDPUserSvc_1a2b3c"));
        assert_eq!(hinted, "service=cdpusersvc");
        let category_hinted = cache_key_with_hints(
            "Example",
            "/opt/example/bin/example",
            &IconLookupHints {
                catalog_icon: None,
                category: Some("web-browser".into()),
                service_name: None,
                preferences: IconPreferences::default(),
            },
        );
        assert_ne!(category_hinted, exe_key);
        assert!(category_hinted.contains("category=web-browser"));
        let mut preference_hints = IconLookupHints {
            catalog_icon: Some("brand/example".into()),
            category: Some("web-browser".into()),
            service_name: None,
            preferences: IconPreferences {
                prefer_builtin: true,
                show_brand_logos: false,
            },
        };
        let preference_key =
            cache_key_with_hints("Example", "/opt/example/bin/example", &preference_hints);
        assert!(preference_key.contains("pack=brand/example"));
        assert!(preference_key.contains("builtin-first"));
        assert!(preference_key.contains("glyphs-only"));
        preference_hints.preferences = IconPreferences::default();
        assert_ne!(
            cache_key_with_hints("Example", "/opt/example/bin/example", &preference_hints),
            preference_key
        );
    }

    #[test]
    fn resolution_order_honors_platform_brand_builtin_and_fallbacks() {
        let platform = letter_tile_icon("platform-choice");
        let bundled = letter_tile_icon("bundled-choice");
        let bundled_called = std::cell::Cell::new(false);
        let outcome = resolve_ordered_icon(
            || IconResolution::Ready(Some(platform.clone())),
            || {
                bundled_called.set(true);
                Some(bundled.clone())
            },
            false,
        );
        assert!(matches!(outcome, OrderedIconResolution::Platform(_)));
        assert!(!bundled_called.get());

        let outcome = resolve_ordered_icon(
            || IconResolution::Ready(Some(platform.clone())),
            || Some(bundled.clone()),
            true,
        );
        assert!(matches!(outcome, OrderedIconResolution::Bundled(_)));

        let outcome = resolve_ordered_icon(
            || IconResolution::Ready(None),
            || Some(bundled.clone()),
            false,
        );
        assert!(matches!(outcome, OrderedIconResolution::Bundled(_)));

        let outcome = resolve_ordered_icon(
            || IconResolution::Ready(Some(platform.clone())),
            || None,
            true,
        );
        assert!(matches!(outcome, OrderedIconResolution::Platform(_)));

        let outcome = resolve_ordered_icon(|| IconResolution::Ready(None), || None, true);
        assert!(matches!(outcome, OrderedIconResolution::NoIcon));

        let bundled_called = std::cell::Cell::new(false);
        let outcome = resolve_ordered_icon(
            || IconResolution::Pending,
            || {
                bundled_called.set(true);
                Some(bundled.clone())
            },
            true,
        );
        assert!(matches!(outcome, OrderedIconResolution::Pending));
        assert!(!bundled_called.get());
    }

    #[test]
    fn bundled_hint_uses_catalog_brand_before_category_and_honors_brand_toggle() {
        let brand = load_bundled_icon("brand/firefoxbrowser").expect("Firefox brand in pack");
        let browser_glyph = load_bundled_icon("glyph/browser").expect("browser glyph in pack");
        let mut hints = IconLookupHints {
            catalog_icon: Some("brand/firefoxbrowser".into()),
            category: Some("web-browser".into()),
            service_name: None,
            preferences: IconPreferences::default(),
        };
        let chosen = bundled_hint_icon(&hints, "firefox", "/usr/bin/firefox").expect("brand icon");
        assert!(same_pixels(&chosen, &brand));

        hints.preferences.show_brand_logos = false;
        let chosen =
            bundled_hint_icon(&hints, "firefox", "/usr/bin/firefox").expect("category glyph");
        assert!(same_pixels(&chosen, &browser_glyph));

        hints.preferences.show_brand_logos = true;
        hints.catalog_icon = Some("brand/not-in-the-pack".into());
        let chosen =
            bundled_hint_icon(&hints, "firefox", "/usr/bin/firefox").expect("category fallback");
        assert!(same_pixels(&chosen, &browser_glyph));
    }

    #[test]
    fn cache_evicts_least_recently_used_within_memory_cap() {
        let mut cache = IconCache::default();
        let image = letter_tile_icon("memory-test");
        for index in 0..400 {
            cache.insert(format!("test-{index}"), image.clone(), CacheState::Positive);
        }
        assert!(cache.total_bytes <= MAX_CACHE_BYTES);
        assert!(cache.icons.len() < 400);
        assert!(cache.icons.len() > 1);
        assert!(!cache.icons.contains_key("test-0"));
        assert!(cache.icons.contains_key("test-399"));
        let oldest = cache
            .icons
            .values()
            .map(|entry| entry.last_access)
            .min()
            .expect("cache has entries");
        assert!(oldest > 0);
    }

    #[test]
    fn negative_entries_survive_a_scale_working_set() {
        let mut cache = IconCache::default();
        for index in 0..1000 {
            let label = format!("missing-{index}");
            cache.insert(
                format!("missing-key-{index}"),
                letter_tile_icon(&label),
                CacheState::Negative,
            );
        }
        assert!(cache.icons.len() >= 1000);
        assert!(cache.icons.contains_key("missing-key-0"));
        assert!(cache.icons.contains_key("missing-key-999"));
        assert!(cache.total_bytes <= MAX_CACHE_BYTES);
        assert!(cache.coverage().cache_bytes <= MAX_CACHE_BYTES);
    }

    #[test]
    fn negative_entries_expire_after_ten_minutes() {
        let mut cache = IconCache::default();
        let image = letter_tile_icon("missing");
        cache.insert("missing".into(), image, CacheState::Negative);
        let entry = cache.icons.get_mut("missing").expect("negative entry");
        entry.inserted = Instant::now()
            .checked_sub(NEGATIVE_CACHE_TTL + Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        assert!(cache.cached_valid("missing").is_none());
        assert!(!cache.icons.contains_key("missing"));
    }

    #[test]
    fn pending_entries_expire_instead_of_becoming_permanent() {
        let mut cache = IconCache::default();
        let image = letter_tile_icon("pending");
        cache.insert("pending".into(), image, CacheState::Pending);
        let entry = cache.icons.get_mut("pending").expect("pending entry");
        entry.inserted = Instant::now()
            .checked_sub(PENDING_CACHE_TTL + Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        assert!(cache.cached_valid("pending").is_none());
        assert!(!cache.icons.contains_key("pending"));
    }

    #[test]
    fn coverage_counts_current_cache_stages_without_double_counting() {
        let mut cache = IconCache::default();
        let image = letter_tile_icon("coverage");
        cache.insert("same-key".into(), image.clone(), CacheState::Positive);
        assert_eq!(cache.coverage().platform, 1);
        cache.insert("same-key".into(), image.clone(), CacheState::Negative);
        let coverage = cache.coverage();
        assert_eq!(coverage.platform, 0);
        assert_eq!(coverage.letter_fallback, 1);
        let entry = cache.icons.get_mut("same-key").expect("coverage entry");
        entry.inserted = Instant::now()
            .checked_sub(NEGATIVE_CACHE_TTL + Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        assert!(cache.cached_valid("same-key").is_none());
        assert_eq!(cache.coverage().letter_fallback, 0);
        for index in 0..700 {
            cache.insert(
                format!("evict-{index}"),
                image.clone(),
                CacheState::Positive,
            );
        }
        let coverage = cache.coverage();
        assert_eq!(coverage.platform, coverage.cache_entries);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn theme_parser_reads_inheritance_sizes_scale_and_types() {
        let definition = parse_index_theme(
            "[Icon Theme]\nName=Test\nInherits=Parent,hicolor\nDirectories=32x32/apps,scalable/apps,64x64@2/apps\n\n[32x32/apps]\nContext=Applications\nSize=32\nType=Fixed\n\n[scalable/apps]\nSize=48\nMinSize=16\nMaxSize=128\nType=Scalable\n\n[64x64@2/apps]\nSize=64\nScale=2\nType=Fixed\n",
        );
        assert_eq!(definition.inherits, vec!["parent", "hicolor"]);
        let fixed = &definition.directories["32x32/apps"];
        assert_eq!(fixed.size, 32);
        assert_eq!(fixed.kind, ThemeDirectoryKind::Fixed);
        assert_eq!(fixed.context, "applications");
        let scalable = &definition.directories["scalable/apps"];
        assert_eq!(scalable.min_size, 16);
        assert_eq!(scalable.max_size, 128);
        assert_eq!(scalable.kind, ThemeDirectoryKind::Scalable);
        assert_eq!(definition.directories["64x64@2/apps"].scale, 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn icon_file_scoring_prefers_exact_then_scalable_then_nearby() {
        let exact = IconFile {
            path: PathBuf::from("/exact.png"),
            directory: ThemeDirectory {
                size: 64,
                kind: ThemeDirectoryKind::Fixed,
                ..Default::default()
            },
        };
        let near = IconFile {
            path: PathBuf::from("/near.png"),
            directory: ThemeDirectory {
                size: 48,
                kind: ThemeDirectoryKind::Fixed,
                ..Default::default()
            },
        };
        let scalable = IconFile {
            path: PathBuf::from("/scalable.svg"),
            directory: ThemeDirectory {
                size: 48,
                min_size: 16,
                max_size: 128,
                kind: ThemeDirectoryKind::Scalable,
                ..Default::default()
            },
        };
        let hidpi_exact = IconFile {
            path: PathBuf::from("/hidpi.png"),
            directory: ThemeDirectory {
                size: 32,
                scale: 2,
                kind: ThemeDirectoryKind::Fixed,
                ..Default::default()
            },
        };
        let raster_scalable = IconFile {
            path: PathBuf::from("/raster-scalable.png"),
            directory: ThemeDirectory {
                size: 512,
                min_size: 64,
                max_size: 512,
                kind: ThemeDirectoryKind::Scalable,
                ..Default::default()
            },
        };
        assert!(icon_file_score(&exact, 64) < icon_file_score(&scalable, 64));
        assert!(icon_file_score(&scalable, 64) < icon_file_score(&near, 64));
        assert!(icon_file_score(&near, 64) < icon_file_score(&raster_scalable, 64));
        assert!(icon_file_score(&hidpi_exact, 64) < icon_file_score(&near, 64));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn theme_chain_follows_inheritance_and_deduplicates_hicolor() {
        let mut definitions = HashMap::new();
        let make_source = |inherits: Vec<&str>| ThemeSource {
            theme_root: PathBuf::from("/test-theme"),
            definition: ThemeDefinition {
                inherits: inherits.into_iter().map(str::to_string).collect(),
                directories: HashMap::new(),
            },
        };
        definitions.insert(
            "child".to_string(),
            vec![make_source(vec!["parent", "hicolor"])],
        );
        definitions.insert("parent".to_string(), vec![make_source(vec!["hicolor"])]);
        definitions.insert("hicolor".to_string(), vec![make_source(Vec::new())]);
        assert_eq!(
            resolve_theme_chain(&definitions, "child"),
            vec![
                "child".to_string(),
                "parent".to_string(),
                "hicolor".to_string()
            ]
        );
    }

    #[cfg(target_os = "linux")]
    fn linux_test_dir(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "spacenetmon-icon-test-{}-{name}",
            std::process::id()
        ));
        if path.exists() {
            std::fs::remove_dir_all(&path).expect("remove stale icon test directory");
        }
        std::fs::create_dir_all(&path).expect("create icon test directory");
        path
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn desktop_exec_parser_handles_env_and_quoted_paths() {
        let root = linux_test_dir("desktop-exec");
        let desktop = root.join("org.example.Test.desktop");
        std::fs::write(
            &desktop,
            "[Desktop Entry]\nName=Example Application\nGenericName=Example Tool\nComment=Runs example workflows\nCategories=Development;Utility;\nExec=env TEST_VALUE=1 \"/opt/example/bin/example app\" --flag %u\nIcon=example-test\n[Desktop Action other]\nExec=other-binary\nName=Wrong Section Name\nIcon=other-icon\n",
        )
        .expect("write desktop entry");
        let entry = parse_desktop_entry(&desktop).expect("parse desktop entry");
        assert_eq!(entry.icon.as_deref(), Some("example-test"));
        assert_eq!(entry.metadata.name, "Example Application");
        assert_eq!(entry.metadata.generic_name, "Example Tool");
        assert_eq!(entry.metadata.comment, "Runs example workflows");
        assert_eq!(entry.metadata.categories, "Development;Utility;");
        assert!(entry.exec_names.contains(&"example app".to_string()));
        assert!(!entry.exec_names.contains(&"env".to_string()));
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn desktop_parser_rejects_oversized_files_and_reads_only_unlocalized_names() {
        let root = linux_test_dir("desktop-metadata");
        let desktop = root.join("example.desktop");
        std::fs::write(
            &desktop,
            "[Desktop Entry]\nName[en_US]=Localized Wrong\nName=Base Name\nGenericName=Generic\nComment=Comment\nCategories=Network;\nExec=/usr/bin/example\n",
        )
        .expect("write desktop entry");
        let entry = parse_desktop_entry(&desktop).expect("parse desktop entry");
        assert_eq!(entry.metadata.name, "Base Name");
        assert_eq!(entry.metadata.categories, "Network;");
        let oversized = root.join("oversized.desktop");
        std::fs::write(
            &oversized,
            format!("[Desktop Entry]\nName={}\n", "x".repeat(70_000)),
        )
        .expect("write oversized desktop entry");
        assert!(parse_desktop_entry(&oversized).is_none());
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn desktop_alias_lookup_preserves_scan_order_over_alias_order() {
        let entries = vec![
            DesktopEntry {
                desktop_stem: "scan-order-first".to_string(),
                exec_names: vec!["alpha".to_string()],
                icon: Some("first-icon".to_string()),
                metadata: LinuxDesktopEntryMetadata::default(),
            },
            DesktopEntry {
                desktop_stem: "scan-order-second".to_string(),
                exec_names: vec!["comexamplealphaapp".to_string()],
                icon: Some("second-icon".to_string()),
                metadata: LinuxDesktopEntryMetadata::default(),
            },
        ];
        let desktop_alias_entries = build_desktop_alias_entries(&entries);
        let index = LinuxIconIndex {
            desktop_entries: std::sync::Arc::new(entries),
            desktop_alias_entries,
            themes: HashMap::new(),
            theme_chain: Vec::new(),
            unthemed: HashMap::new(),
        };
        // The squashed complete reverse-domain alias is generated before the
        // short tail alias. Scan-order priority must still win over that alias
        // generation order, matching the former exhaustive entry scan.
        assert_eq!(
            desktop_entry_positions(&index, "com.example.alpha-app"),
            vec![0, 1]
        );
        assert!(desktop_entry_positions(&index, "unrelated").is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn theme_scan_prefers_selected_theme_before_parent_and_pixmaps() {
        let root = linux_test_dir("theme-scan");
        let png = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/assets/app-icon/app-icon-64.png"
        ))
        .expect("read test png");
        let mut themes = HashMap::new();
        let mut unthemed = HashMap::new();
        for theme in ["child", "parent", "hicolor"] {
            let dir = root.join(theme).join("64x64/apps");
            std::fs::create_dir_all(&dir).expect("create theme icon directory");
            let icon_path = dir.join("example.png");
            std::fs::write(&icon_path, png.as_slice()).expect("write theme png");
            let mut directories = HashMap::new();
            directories.insert(
                "64x64/apps".to_string(),
                ThemeDirectory {
                    size: 64,
                    kind: ThemeDirectoryKind::Fixed,
                    ..Default::default()
                },
            );
            let source = ThemeSource {
                theme_root: root.join(theme),
                definition: ThemeDefinition {
                    inherits: Vec::new(),
                    directories,
                },
            };
            let mut icons = HashMap::new();
            let mut budget = 32usize;
            scan_theme_source(&source, &mut icons, &mut budget);
            themes.insert(theme.to_string(), icons);
        }
        let pixmap = root.join("pixmaps");
        std::fs::create_dir_all(&pixmap).expect("create pixmap directory");
        let pixmap_path = pixmap.join("example.png");
        std::fs::write(&pixmap_path, png.as_slice()).expect("write pixmap png");
        unthemed.insert("example".to_string(), pixmap_path);
        let index = LinuxIconIndex {
            desktop_entries: std::sync::Arc::new(Vec::new()),
            desktop_alias_entries: HashMap::new(),
            themes,
            theme_chain: vec!["child".into(), "parent".into(), "hicolor".into()],
            unthemed,
        };
        let paths = lookup_named_paths(&index, "example");
        assert_eq!(
            paths.first().map(|path| path.as_path()),
            Some(root.join("child/64x64/apps/example.png").as_path())
        );
        let image = load_named_icon(&index, "example").expect("load scanned png");
        assert!(image.size().width > 0);
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn theme_source_without_directories_falls_back_to_bounded_recursive_scan() {
        let root = linux_test_dir("recursive-theme");
        let dir = root.join("64x64/apps");
        std::fs::create_dir_all(&dir).expect("create recursive theme directory");
        let png = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/assets/app-icon/app-icon-64.png"
        ))
        .expect("read test png");
        std::fs::write(dir.join("example.png"), png.as_slice()).expect("write recursive png");
        let source = ThemeSource {
            theme_root: root.clone(),
            definition: ThemeDefinition::default(),
        };
        let mut icons = HashMap::new();
        let mut budget = 32usize;
        scan_theme_source(&source, &mut icons, &mut budget);
        assert!(icons.contains_key("example"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn icon_insert_pruning_keeps_best_size_candidates() {
        let oversized = |index: usize| IconFile {
            path: PathBuf::from(format!("/theme/512x512/apps/example-{index}.png")),
            directory: ThemeDirectory {
                size: 512,
                min_size: 64,
                max_size: 512,
                kind: ThemeDirectoryKind::Scalable,
                ..Default::default()
            },
        };
        let mut icons = HashMap::new();
        for index in 0..5 {
            insert_icon_file(&mut icons, "example".to_string(), oversized(index));
        }
        insert_icon_file(
            &mut icons,
            "example".to_string(),
            IconFile {
                path: PathBuf::from("/theme/32x32@2x/apps/example.png"),
                directory: ThemeDirectory {
                    size: 32,
                    scale: 2,
                    kind: ThemeDirectoryKind::Fixed,
                    ..Default::default()
                },
            },
        );
        let files = icons.get("example").expect("example icon candidates");
        assert_eq!(files.len(), 4);
        assert_eq!(
            files.first().map(|file| file.path.as_path()),
            Some(Path::new("/theme/32x32@2x/apps/example.png"))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lookup_uses_theme_chain_before_pixmaps() {
        let directory = ThemeDirectory {
            size: 64,
            kind: ThemeDirectoryKind::Fixed,
            ..Default::default()
        };
        let themed = PathBuf::from("/themed/example.png");
        let unthemed_path = PathBuf::from("/pixmaps/example.png");
        let mut theme_icons = HashMap::new();
        theme_icons.insert(
            "example".to_string(),
            vec![IconFile {
                path: themed.clone(),
                directory,
            }],
        );
        let mut themes = HashMap::new();
        themes.insert("hicolor".to_string(), theme_icons);
        let mut unthemed = HashMap::new();
        unthemed.insert("example".to_string(), unthemed_path);
        let index = LinuxIconIndex {
            desktop_entries: std::sync::Arc::new(Vec::new()),
            desktop_alias_entries: HashMap::new(),
            themes,
            theme_chain: vec!["hicolor".into()],
            unthemed,
        };
        assert_eq!(lookup_named_paths(&index, "example").first(), Some(&themed));
    }

    #[test]
    fn plist_string_value_reads_bundle_identifier() {
        let plist = r#"<?xml version="1.0"?><plist><dict>
            <key>CFBundleName</key><string>Example</string>
            <key>CFBundleIdentifier</key><string>com.example.App&amp;Tools</string>
        </dict></plist>"#;
        assert_eq!(
            crate::identify::plist_string_value(plist, "CFBundleIdentifier").as_deref(),
            Some("com.example.App&Tools")
        );
    }

    #[test]
    fn row_icons_never_use_empty_images() {
        let source = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs"))
            .expect("main.rs must be readable for row-icon regression test");
        let compact = source
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect::<String>();
        for assignment in [
            concat!("icon:slint::", "Image::default()"),
            concat!("icon:Image::", "default()"),
            concat!("icon:Default::", "default()"),
        ] {
            assert!(
                !compact.contains(assignment),
                "row builders must not assign an empty Slint image to an icon property"
            );
        }
        assert!(letter_tile_icon("row-test").size().width > 0);
        assert!(globe_icon().size().width > 0);
    }

    #[test]
    fn embedded_pack_manifest_is_complete_permissive_and_indexed() {
        let pack = embedded_icon_pack().expect("embedded icon pack must parse");
        assert!(ICON_PACK_DATA.len() <= crate::iconpack::PACK_SOFT_BUDGET_BYTES);
        assert!(pack.len() > 3_000);
        let permitted = [
            "CC0-1.0",
            "Unlicense",
            "MIT",
            "ISC",
            "BSD-3-Clause",
            "Apache-2.0",
            "CC-BY-2.5",
            "CC-BY-3.0",
            "CC-BY-4.0",
        ];
        let mut manifest_ids = std::collections::HashSet::new();
        let mut manifest_count = 0usize;
        for (line_number, line) in ICON_PACK_MANIFEST.lines().enumerate().skip(1) {
            if line.trim().is_empty() {
                continue;
            }
            manifest_count += 1;
            let columns = line.split('\t').collect::<Vec<_>>();
            assert_eq!(
                columns.len(),
                4,
                "manifest line {line_number} must have id/source/upstream/license columns"
            );
            assert!(manifest_ids.insert(columns[0].to_string()));
            assert!(
                pack.contains(columns[0]),
                "manifest id {} missing from pack",
                columns[0]
            );
            assert!(
                permitted.contains(&columns[3]),
                "manifest id {} uses non-permitted license {}",
                columns[0],
                columns[3]
            );
        }
        assert_eq!(manifest_count, pack.len());
        for entry in pack.entries() {
            assert!(manifest_ids.contains(entry.id.as_str()));
            assert!(permitted.contains(&entry.license.as_str()));
        }
        let info = icon_pack_info();
        assert!(info.available, "icon pack info error: {}", info.error);
        assert_eq!(info.entries, pack.len());
        assert_eq!(info.compressed_bytes, ICON_PACK_DATA.len());
        assert!(!info.source_license_counts.is_empty());
    }

    #[test]
    fn required_pack_glyphs_decode_lazily_to_non_empty_images() {
        let pack = embedded_icon_pack().expect("embedded icon pack must parse");
        assert!(pack.svg("missing/icon").expect("missing lookup").is_none());
        for id in [
            "glyph/system-service",
            "glyph/daemon",
            "glyph/browser",
            "glyph/terminal",
            "glyph/script",
            "glyph/container",
            "glyph/kernel",
            "glyph/package-manager",
            "glyph/unknown",
            "category/ads",
            "category/tracker",
            "category/update",
            "category/time",
            "category/cloud",
            "category/local",
            "category/domain",
            "category/service",
        ] {
            let svg = pack
                .svg(id)
                .unwrap_or_else(|err| panic!("{id} must decode: {err}"))
                .unwrap_or_else(|| panic!("{id} must exist"));
            assert!(svg.starts_with(b"<svg") || svg.starts_with(b"<?xml"));
            let image =
                load_bundled_icon(id).unwrap_or_else(|| panic!("{id} must load as an image"));
            assert!(non_empty_image(image).is_some(), "{id} must not be empty");
        }
    }

    #[test]
    fn runtime_icon_modules_have_no_network_client_use() {
        for file in ["src/icons.rs", "src/iconpack.rs"] {
            let source = std::fs::read_to_string(format!("{}/{file}", env!("CARGO_MANIFEST_DIR")))
                .expect("runtime icon source must be readable");
            let runtime_source = source
                .split("#[cfg(test)]\nmod tests")
                .next()
                .unwrap_or(source.as_str());
            for forbidden in ["ureq::", "reqwest", "TcpStream", "UdpSocket", "lookup_host"] {
                assert!(
                    !runtime_source.contains(forbidden),
                    "{file} must not contain runtime network client use {forbidden}"
                );
            }
        }
    }

    #[test]
    fn category_icon_ids_cover_required_catalog_and_list_categories() {
        for (category, expected) in [
            ("Ads & trackers", "category/ads"),
            ("tracker", "category/tracker"),
            ("update", "category/update"),
            ("time-synchronization", "category/time"),
            ("cloud-sync", "category/cloud"),
            ("networking", "category/local"),
            ("dns", "category/local"),
            ("server", "category/service"),
            ("web-browser", "glyph/browser"),
            ("software-management", "glyph/package-manager"),
            ("containers", "glyph/container"),
            ("virtualization", "glyph/container"),
            ("backup", "category/cloud"),
            ("password-manager", "glyph/unknown"),
            ("network-tools", "category/local"),
            ("productivity", "glyph/unknown"),
            ("creative", "glyph/unknown"),
            ("file-transfer", "category/local"),
            ("email", "category/domain"),
            ("security", "glyph/system-service"),
        ] {
            assert_eq!(category_icon_id(category), Some(expected), "{category}");
        }
        assert_eq!(category_icon_id("loads"), None);
    }

    #[test]
    fn category_glyph_rows_are_wired_in_ui_and_builders() {
        let compact_source = |source: &str| {
            source
                .chars()
                .filter(|ch| !ch.is_whitespace())
                .collect::<String>()
        };
        let rendering =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/rendering.rs"))
                .expect("rendering.rs must be readable");
        let rendering_compact = compact_source(&rendering);
        for required in [
            "category_icon:group_category_icon",
            "category_icon:row_category_icon",
        ] {
            assert!(
                rendering_compact.contains(required),
                "missing row category wiring {required}"
            );
        }
        let adblock =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/adblock_ui.rs"))
                .expect("adblock_ui.rs must be readable");
        let adblock_compact = compact_source(&adblock);
        for required in [
            "icons::category_icon(&found.category)",
            ".map(icons::category_icon)",
        ] {
            assert!(
                adblock_compact.contains(required),
                "missing adblock category wiring {required}"
            );
        }
        let firewall =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/firewall_ui.rs"))
                .expect("firewall_ui.rs must be readable");
        assert!(
            firewall.contains("icon: firewall_service_icon(service, catalog, icon_preferences)")
        );
        let ui = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/ui.rs"))
            .expect("ui.rs must be readable");
        for required in ["row.category_icon", "row.icon", "icon_coverage_text"] {
            assert!(ui.contains(required), "missing UI icon surface {required}");
        }
    }

    #[test]
    fn aliases_reverse_dns_names() {
        assert!(name_aliases("org.gnome.Software").contains(&"software".to_string()));
        assert!(name_aliases("com.example.Tool.app").contains(&"tool".to_string()));
        assert!(!name_aliases("com.example.Tool.app").contains(&"app".to_string()));
        assert!(name_aliases("gnome_system-monitor").contains(&"gnome-system-monitor".to_string()));
        assert!(name_aliases("devin-desktop").contains(&"devin-desktop".to_string()));
        assert!(name_aliases("devin-desktop").contains(&"devin".to_string()));
    }
}
