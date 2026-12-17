use flate2::read::GzDecoder;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use snm_app::iconpack::{IconInput, PACK_SOFT_BUDGET_BYTES, build_pack};
use std::collections::BTreeMap;
use std::error::Error;
use std::io::Read;
use std::path::{Path, PathBuf};

const SIMPLE_ICONS_VERSION: &str = "16.38.1";
const SIMPLE_ICONS_URL: &str = "https://registry.npmjs.org/simple-icons/-/simple-icons-16.38.1.tgz";
const SIMPLE_ICONS_SHA256: &str =
    "8ad81af0009aa0935df4411080feb4547b72e13458bbcf4d803b259b1f078804";
const TABLER_VERSION: &str = "3.58.0";
const TABLER_URL: &str = "https://registry.npmjs.org/@tabler/icons/-/icons-3.58.0.tgz";
const TABLER_SHA256: &str = "c9cc69b659d11e9b2998e0e85c0037861afbd8cf581e067188482092548e2c06";

// The first group satisfies ICON-02. Category and device ids are deliberately
// stable even if the upstream glyph name changes in a future pin.
const TABLER_GLYPHS: &[(&str, &str)] = &[
    ("glyph/system-service", "server-cog"),
    ("glyph/daemon", "server"),
    ("glyph/browser", "browser"),
    ("glyph/terminal", "terminal-2"),
    ("glyph/script", "script"),
    ("glyph/container", "container"),
    ("glyph/kernel", "cpu"),
    ("glyph/package-manager", "packages"),
    ("glyph/unknown", "help"),
    ("category/ads", "ad-circle"),
    ("category/tracker", "radar"),
    ("category/update", "refresh"),
    ("category/time", "clock"),
    ("category/cloud", "cloud"),
    ("category/local", "network"),
    ("category/domain", "world"),
    ("category/service", "server"),
    ("device/laptop", "device-laptop"),
    ("device/desktop", "device-desktop"),
    ("device/phone", "device-mobile"),
    ("device/tablet", "device-tablet"),
    ("device/tv", "device-tv"),
    ("device/speaker", "device-speaker"),
    ("device/printer", "printer"),
    ("device/router", "router"),
    ("device/server", "server"),
    ("device/camera", "camera"),
    ("device/game-console", "device-gamepad"),
    ("device/smart-home", "plug"),
    ("device/unknown", "device-unknown"),
];

// Popularity is not supplied by Simple Icons. If the soft budget is ever
// exceeded, ids in this curated operating-system/browser/network-service list
// are preserved first; all other brands are treated as less common and are
// removed in reverse lexicographic order. The rule is deterministic and the
// dropped ids are written to icons-pack-report.txt.
const COMMON_BRAND_PRIORITY: &[&str] = &[
    "1password",
    "android",
    "apple",
    "archlinux",
    "bitwarden",
    "brave",
    "chrome",
    "chromium",
    "cloudflare",
    "debian",
    "discord",
    "docker",
    "dropbox",
    "edge",
    "electron",
    "element",
    "fedora",
    "ffmpeg",
    "firefox",
    "git",
    "github",
    "gitlab",
    "gnome",
    "gnu",
    "google",
    "googlechrome",
    "googledrive",
    "jetbrains",
    "kde",
    "keepassxc",
    "linux",
    "macos",
    "microsoft",
    "microsoftedge",
    "microsoftoffice",
    "microsoftonedrive",
    "microsoftoutlook",
    "microsoftstore",
    "microsoftteams",
    "microsoftwindows",
    "mozilla",
    "nextcloud",
    "nginx",
    "node.js",
    "npm",
    "nvidia",
    "openvpn",
    "opera",
    "python",
    "rust",
    "signal",
    "slack",
    "spotify",
    "steam",
    "syncthing",
    "teamviewer",
    "telegram",
    "thunderbird",
    "ubuntu",
    "vim",
    "visualstudiocode",
    "vlc",
    "whatsapp",
    "wireguard",
    "zoom",
];

const PERMISSIVE_BRAND_LICENSES: &[&str] = &[
    "CC0-1.0",
    "Unlicense",
    "MIT",
    "BSD-3-Clause",
    "Apache-2.0",
    "CC-BY-2.5",
    "CC-BY-3.0",
    "CC-BY-4.0",
];

#[derive(Clone, Debug, Deserialize)]
struct SimpleIconLicense {
    #[serde(rename = "type")]
    license_type: String,
}

#[derive(Clone, Debug, Deserialize)]
struct SimpleIconMetadata {
    title: String,
    slug: String,
    source: String,
    license: Option<SimpleIconLicense>,
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse()?;
    let simple_archive = load_archive(
        args.simple_icons.as_deref(),
        SIMPLE_ICONS_URL,
        SIMPLE_ICONS_SHA256,
        "simple-icons",
    )?;
    let tabler_archive = load_archive(
        args.tabler_icons.as_deref(),
        TABLER_URL,
        TABLER_SHA256,
        "tabler-icons",
    )?;

    let mut icons = Vec::new();
    let simple_entries = read_tar_gz(&simple_archive, |name| {
        (name.starts_with("package/icons/") && name.ends_with(".svg"))
            || name == "package/data/simple-icons.json"
    })?;
    let metadata_bytes = simple_entries
        .iter()
        .find(|(path, _)| path == "package/data/simple-icons.json")
        .map(|(_, bytes)| bytes.clone())
        .ok_or("simple-icons metadata is missing from the pinned archive")?;
    let metadata = serde_json::from_slice::<Vec<SimpleIconMetadata>>(&metadata_bytes)?;
    let metadata_by_slug = metadata
        .into_iter()
        .map(|item| (item.slug.clone(), item))
        .collect::<BTreeMap<_, _>>();
    let mut license_excluded = Vec::<(String, String)>::new();
    let mut attribution_lines = Vec::<String>::new();
    let mut package_license_count = 0usize;
    let mut simple_svg_count = 0usize;
    for (path, svg) in simple_entries {
        if !path.starts_with("package/icons/") || !path.ends_with(".svg") {
            continue;
        }
        simple_svg_count += 1;
        let file = path.rsplit('/').next().unwrap_or_default();
        let slug = file.strip_suffix(".svg").unwrap_or(file);
        if slug.is_empty() {
            continue;
        }
        let item = metadata_by_slug
            .get(slug)
            .ok_or_else(|| format!("simple-icons metadata missing for {slug}"))?;
        let explicit_license = item
            .license
            .as_ref()
            .map(|license| license.license_type.clone());
        // Simple Icons distributes the package itself as CC0-1.0. Where the
        // pinned per-icon metadata names a more specific license it wins;
        // absent metadata therefore means the upstream package license.
        let license = explicit_license.clone().unwrap_or_else(|| "CC0-1.0".into());
        if explicit_license.is_none() {
            package_license_count += 1;
        }
        if !PERMISSIVE_BRAND_LICENSES.contains(&license.as_str()) {
            license_excluded.push((format!("brand/{slug}"), license));
            continue;
        }
        if let Some(explicit) = explicit_license {
            attribution_lines.push(format!(
                "brand/{slug}\t{}\t{}\t{explicit}\n",
                item.title, item.source
            ));
        }
        icons.push(IconInput {
            id: format!("brand/{slug}"),
            source: format!("simple-icons {SIMPLE_ICONS_VERSION}"),
            upstream_file: format!("icons/{file}"),
            license,
            svg,
        });
    }
    if simple_svg_count < 3000 {
        return Err(format!(
            "simple-icons archive contained only {simple_svg_count} brand SVGs; expected the full pinned set"
        )
        .into());
    }
    let brand_attribution = format!(
        "icon_id\ttitle\tupstream_source\tlicense\n{}",
        attribution_lines.concat()
    );

    let tabler_files = read_tar_gz(&tabler_archive, |name| {
        name.starts_with("package/icons/outline/") && name.ends_with(".svg")
    })?;
    let tabler_by_name = tabler_files
        .into_iter()
        .filter_map(|(path, svg)| {
            let file = path.rsplit('/').next()?.strip_suffix(".svg")?.to_string();
            Some((file, svg))
        })
        .collect::<BTreeMap<_, _>>();
    for (id, upstream_name) in TABLER_GLYPHS {
        let svg = tabler_by_name
            .get(*upstream_name)
            .ok_or_else(|| format!("Tabler glyph {upstream_name}.svg missing from pinned archive"))?
            .clone();
        // Tabler's MIT license permits modification. The runtime has no CSS
        // cascade, so currentColor is pinned to a theme-neutral blue-gray;
        // brand SVGs from Simple Icons are not modified.
        let text = String::from_utf8(svg)?.replace("stroke=\"currentColor\"", "stroke=\"#7aa7d9\"");
        icons.push(IconInput {
            id: (*id).into(),
            source: format!("@tabler/icons {TABLER_VERSION}"),
            upstream_file: format!("icons/outline/{upstream_name}.svg"),
            license: "MIT".into(),
            svg: text.into_bytes(),
        });
    }

    let (icons, dropped) = enforce_soft_budget(icons)?;
    let pack = build_pack(icons.clone())?;

    let mut manifest = String::from("icon_id\tsource\tupstream_file\tlicense\n");
    for icon in &icons {
        manifest.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            icon.id, icon.source, icon.upstream_file, icon.license
        ));
    }

    let mut by_source_license = BTreeMap::<(String, String), usize>::new();
    for icon in &icons {
        *by_source_license
            .entry((icon.source.clone(), icon.license.clone()))
            .or_default() += 1;
    }
    let mut report = format!(
        "icons.pack compressed bytes: {}\nsoft budget bytes: {}\nicons total: {}\n",
        pack.len(),
        PACK_SOFT_BUDGET_BYTES,
        icons.len()
    );
    for ((source, license), count) in by_source_license {
        report.push_str(&format!("{source} / {license}: {count}\n"));
    }
    report.push_str(&format!(
        "simple-icons entries using upstream package CC0-1.0 because no per-icon license metadata exists: {package_license_count}\n"
    ));
    if license_excluded.is_empty() {
        report.push_str("license-excluded brands: none\n");
    } else {
        report.push_str(&format!(
            "license-excluded brands: {} (non-permissive, copyleft, noncommercial, no-derivatives, or custom terms)\n",
            license_excluded.len()
        ));
        for (id, license) in &license_excluded {
            report.push_str(&format!("license-excluded\t{id}\t{license}\n"));
        }
    }
    if dropped.is_empty() {
        report.push_str("dropped brands: none\n");
    } else {
        report.push_str(&format!("dropped brands: {}\n", dropped.len()));
        for id in &dropped {
            report.push_str(&format!("dropped\t{id}\n"));
        }
    }
    report.push_str(
        "drop rule: preserve the curated COMMON_BRAND_PRIORITY operating-system/browser/network-service ids first; all other brands are considered less common and removed in reverse lexicographic order until the soft budget fits.\n",
    );
    if args.check_icons {
        let mut mismatches = Vec::new();
        compare_bytes(
            &args.output.join("icons.pack"),
            &pack,
            "icons.pack",
            &mut mismatches,
        );
        compare_bytes(
            &args.output.join("icons-manifest.tsv"),
            manifest.as_bytes(),
            "icons-manifest.tsv",
            &mut mismatches,
        );
        compare_bytes(
            &args.output.join("icons-pack-report.txt"),
            report.as_bytes(),
            "icons-pack-report.txt",
            &mut mismatches,
        );
        compare_bytes(
            &args.output.join("brand-attribution.tsv"),
            brand_attribution.as_bytes(),
            "brand-attribution.tsv",
            &mut mismatches,
        );
        if !mismatches.is_empty() {
            return Err(format!(
                "icon pack reproducibility check failed: {}",
                mismatches.join("; ")
            )
            .into());
        }
        println!("icon pack reproducibility check passed");
    } else {
        std::fs::create_dir_all(&args.output)?;
        std::fs::write(args.output.join("icons.pack"), &pack)?;
        std::fs::write(args.output.join("icons-manifest.tsv"), manifest)?;
        std::fs::write(args.output.join("icons-pack-report.txt"), &report)?;
        std::fs::write(args.output.join("brand-attribution.tsv"), brand_attribution)?;
    }
    print!("{report}");
    Ok(())
}

fn compare_bytes(path: &Path, expected: &[u8], label: &str, mismatches: &mut Vec<String>) {
    match std::fs::read(path) {
        Ok(actual) if actual == expected => {}
        Ok(actual) => mismatches.push(format!(
            "{label} differs ({} existing bytes, {} reproducible bytes)",
            actual.len(),
            expected.len()
        )),
        Err(err) => mismatches.push(format!("{label} cannot be read: {err}")),
    }
}

struct Args {
    simple_icons: Option<PathBuf>,
    tabler_icons: Option<PathBuf>,
    output: PathBuf,
    check_icons: bool,
}

impl Args {
    fn parse() -> Result<Self, Box<dyn Error>> {
        let mut simple_icons = None;
        let mut tabler_icons = None;
        let mut output = PathBuf::from("crates/snm-app/assets/icons");
        let mut check_icons = false;
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--simple-icons" => {
                    simple_icons = Some(PathBuf::from(
                        args.next().ok_or("--simple-icons requires a path")?,
                    ))
                }
                "--tabler-icons" => {
                    tabler_icons = Some(PathBuf::from(
                        args.next().ok_or("--tabler-icons requires a path")?,
                    ))
                }
                "--output" => {
                    output = PathBuf::from(args.next().ok_or("--output requires a path")?)
                }
                "--check-icons" => check_icons = true,
                "--help" | "-h" => {
                    println!(
                        "icon-pack-builder [--simple-icons pinned.tgz] [--tabler-icons pinned.tgz] [--output dir] [--check-icons]\nDownloads and verifies the pinned npm archives when paths are omitted. --check-icons rebuilds in memory and verifies that all generated icon artifacts are byte-for-byte reproducible without overwriting them."
                    );
                    std::process::exit(0);
                }
                other => return Err(format!("unknown argument {other}").into()),
            }
        }
        Ok(Self {
            simple_icons,
            tabler_icons,
            output,
            check_icons,
        })
    }
}

fn load_archive(
    path: Option<&Path>,
    url: &str,
    expected_sha256: &str,
    name: &str,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let bytes = if let Some(path) = path {
        std::fs::read(path)?
    } else {
        let cache_dir = PathBuf::from("target/icon-pack-cache");
        std::fs::create_dir_all(&cache_dir)?;
        let cache = cache_dir.join(format!("{name}.tgz"));
        if cache.exists() {
            std::fs::read(&cache)?
        } else {
            let response = snm_app::http::agent(std::time::Duration::from_secs(120))
                .get(url)
                .call()?;
            let mut bytes = Vec::new();
            response
                .into_body()
                .into_reader()
                .take(128 * 1024 * 1024)
                .read_to_end(&mut bytes)?;
            std::fs::write(&cache, &bytes)?;
            bytes
        }
    };
    let digest = snm_core::hex_lower(Sha256::digest(&bytes));
    if digest != expected_sha256 {
        return Err(format!(
            "{name} archive sha256 mismatch: got {digest}, expected pinned {expected_sha256}"
        )
        .into());
    }
    Ok(bytes)
}

type TarEntries = Vec<(String, Vec<u8>)>;

fn read_tar_gz(
    archive: &[u8],
    mut include: impl FnMut(&str) -> bool,
) -> Result<TarEntries, Box<dyn Error>> {
    let mut decoder = GzDecoder::new(archive);
    let mut entries = Vec::new();
    let mut long_name = None::<String>;
    let mut pax_name = None::<String>;
    loop {
        let mut header = [0u8; 512];
        match decoder.read_exact(&mut header) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(err) => return Err(err.into()),
        }
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let size_text = std::str::from_utf8(&header[124..136])?
            .trim_end_matches('\0')
            .trim();
        let size = usize::from_str_radix(size_text, 8)?;
        let typeflag = header[156];
        let mut data = vec![0u8; size];
        decoder.read_exact(&mut data)?;
        let padding = (512 - (size % 512)) % 512;
        if padding != 0 {
            let mut ignored = vec![0u8; padding];
            decoder.read_exact(&mut ignored)?;
        }
        match typeflag {
            b'L' => {
                long_name = Some(String::from_utf8(data)?.trim_end_matches('\0').to_string());
            }
            b'x' | b'g' => {
                let text = String::from_utf8_lossy(&data);
                for line in text.lines() {
                    if let Some((_, value)) = line.split_once(" path=") {
                        pax_name = Some(value.trim_end_matches('\0').to_string());
                    } else if let Some(value) = line.strip_prefix("path=") {
                        pax_name = Some(value.trim_end_matches('\0').to_string());
                    }
                }
            }
            b'0' | 0 => {
                let name = pax_name
                    .take()
                    .or_else(|| long_name.take())
                    .unwrap_or_else(|| tar_header_name(&header));
                if include(&name) {
                    entries.push((name, data));
                }
            }
            _ => {
                pax_name = None;
                long_name = None;
            }
        }
    }
    Ok(entries)
}

fn tar_header_name(header: &[u8; 512]) -> String {
    let name = read_tar_string(&header[0..100]);
    let prefix = read_tar_string(&header[345..500]);
    if prefix.is_empty() {
        name
    } else {
        format!("{prefix}/{name}")
    }
}

fn read_tar_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn enforce_soft_budget(
    mut icons: Vec<IconInput>,
) -> Result<(Vec<IconInput>, Vec<String>), Box<dyn Error>> {
    let mut dropped = Vec::new();
    loop {
        let pack = build_pack(icons.clone())?;
        if pack.len() <= PACK_SOFT_BUDGET_BYTES {
            return Ok((icons, dropped));
        }
        let mut candidates = icons
            .iter()
            .filter(|icon| {
                icon.id.starts_with("brand/")
                    && !COMMON_BRAND_PRIORITY.contains(&icon.id.trim_start_matches("brand/"))
            })
            .map(|icon| icon.id.clone())
            .collect::<Vec<_>>();
        candidates.sort();
        if candidates.is_empty() {
            return Err(format!(
                "icon pack is {} bytes even after all non-priority brands were dropped",
                pack.len()
            )
            .into());
        }
        let remove_count = (candidates.len() / 10).max(1);
        let remove = candidates
            .into_iter()
            .rev()
            .take(remove_count)
            .collect::<std::collections::HashSet<_>>();
        dropped.extend(remove.iter().cloned());
        icons.retain(|icon| !remove.contains(&icon.id));
    }
}
