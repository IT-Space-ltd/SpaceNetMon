use crate::db::db_path;
use flate2::read::GzDecoder;
use maxminddb::{Reader, geoip2, path};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

const COUNTRY_DATABASE_NAMES: [&str; 3] = [
    "dbip-country-lite.mmdb",
    "GeoLite2-Country.mmdb",
    "country.mmdb",
];

pub struct GeoResolver {
    country: Option<GeoReader>,
    asn: Option<GeoReader>,
    country_path: Option<PathBuf>,
}

enum GeoReader {
    #[cfg(target_os = "linux")]
    Mapped(Reader<maxminddb::Mmap>),
    Heap(Reader<Vec<u8>>),
}

impl GeoReader {
    fn country(&self, ip: IpAddr) -> Option<geoip2::Country<'_>> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Mapped(reader) => reader.lookup(ip).ok()?.decode().ok()?,
            Self::Heap(reader) => reader.lookup(ip).ok()?.decode().ok()?,
        }
    }

    fn country_iso_code(&self, ip: IpAddr) -> Option<&str> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Mapped(reader) => reader
                .lookup(ip)
                .ok()?
                .decode_path(&path!["country", "iso_code"])
                .ok()?,
            Self::Heap(reader) => reader
                .lookup(ip)
                .ok()?
                .decode_path(&path!["country", "iso_code"])
                .ok()?,
        }
    }

    fn asn(&self, ip: IpAddr) -> Option<geoip2::Asn<'_>> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Mapped(reader) => reader.lookup(ip).ok()?.decode().ok()?,
            Self::Heap(reader) => reader.lookup(ip).ok()?.decode().ok()?,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct GeoInfo {
    pub country_code: String,
    pub country_name: String,
    pub asn_org: String,
}

impl GeoResolver {
    /// Resolver with no databases attached. Control-channel messages that
    /// deliberately never perform GeoIP lookups use this instead of paying for
    /// a duplicate MMDB open.
    pub fn empty() -> Self {
        Self {
            country: None,
            asn: None,
            country_path: None,
        }
    }

    pub fn load_default() -> Self {
        let dir = geo_dir();
        let (country, country_path) = open_first(&dir, &COUNTRY_DATABASE_NAMES)
            .map_or((None, None), |(reader, path)| (Some(reader), Some(path)));
        let (asn, _) = open_first(
            &dir,
            &["dbip-asn-lite.mmdb", "GeoLite2-ASN.mmdb", "asn.mmdb"],
        )
        .map_or((None, None), |(reader, path)| (Some(reader), Some(path)));
        Self {
            country,
            asn,
            country_path,
        }
    }

    pub fn reload(&mut self) {
        *self = Self::load_default();
    }

    pub fn country_available(&self) -> bool {
        self.country.is_some()
    }

    pub fn asn_available(&self) -> bool {
        self.asn.is_some()
    }

    /// Path of the country database selected by the existing loader. Review
    /// code uses this only for metadata; lookups still use the already-open
    /// resolver and no additional database scan is started.
    pub fn country_database_path(&self) -> Option<&Path> {
        self.country_path.as_deref()
    }

    /// Borrows the MMDB country code without allocating. This is used by the
    /// assistant network-history connection hot path; the owned [`GeoInfo`]
    /// lookup remains available for scorecard and display paths.
    pub fn country_code(&self, ip: &str) -> Option<&str> {
        let ip = ip.parse::<IpAddr>().ok()?;
        self.country.as_ref()?.country_iso_code(ip)
    }

    pub fn lookup(&self, ip: &str) -> GeoInfo {
        let Ok(ip) = ip.parse::<IpAddr>() else {
            return GeoInfo::default();
        };
        let mut info = GeoInfo::default();
        if let Some(reader) = &self.country
            && let Some(record) = reader.country(ip)
        {
            info.country_code = record.country.iso_code.unwrap_or_default().to_string();
            info.country_name = record.country.names.english.unwrap_or_default().to_string();
        }
        if let Some(reader) = &self.asn
            && let Some(record) = reader.asn(ip)
        {
            let number = record
                .autonomous_system_number
                .map(|value| format!("AS{value} "))
                .unwrap_or_default();
            let org = record.autonomous_system_organization.unwrap_or_default();
            info.asn_org = format!("{number}{org}");
        }
        info
    }
}

#[cfg(target_os = "linux")]
fn open_reader(path: PathBuf) -> Option<GeoReader> {
    // SAFETY: SpaceNetMon treats MMDB files in its data directory as immutable
    // while they are open. Its download/import paths write a temporary sibling
    // and then replace the directory entry; they never modify or truncate the
    // file object backing an existing mapping in place.
    match unsafe { Reader::open_mmap(&path) } {
        Ok(reader) => Some(GeoReader::Mapped(reader)),
        Err(_) => Reader::open_readfile(path).ok().map(GeoReader::Heap),
    }
}

#[cfg(not(target_os = "linux"))]
fn open_reader(path: PathBuf) -> Option<GeoReader> {
    Reader::open_readfile(path).ok().map(GeoReader::Heap)
}

fn open_first(dir: &std::path::Path, names: &[&str]) -> Option<(GeoReader, PathBuf)> {
    names
        .iter()
        .map(|name| dir.join(name))
        .find_map(|path| open_reader(path.clone()).map(|reader| (reader, path)))
}

/// First existing country-database candidate in the same priority order used
/// by the loader. Review metadata uses this as an explicit not-missing fallback
/// when a corrupt candidate prevented the resolver from opening a database.
pub fn default_country_database_path() -> Option<PathBuf> {
    let dir = geo_dir();
    COUNTRY_DATABASE_NAMES
        .iter()
        .map(|name| dir.join(name))
        .find(|path| path.exists())
}

pub fn geo_dir() -> PathBuf {
    db_path()
        .parent()
        .map(|path| path.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn download_dbip_databases() -> Result<String, String> {
    let dir = geo_dir();
    std::fs::create_dir_all(&dir).map_err(|err| err.to_string())?;
    let country = download_one("country", &dir.join("dbip-country-lite.mmdb"))?;
    let asn = download_one("asn", &dir.join("dbip-asn-lite.mmdb"))?;
    Ok(format!(
        "Downloaded DB-IP Lite country ({country:.1} MB) and ASN ({asn:.1} MB) databases"
    ))
}

fn download_one(kind: &str, destination: &std::path::Path) -> Result<f64, String> {
    let mut last_error = String::new();
    for (year, month) in current_and_previous_month() {
        let url = format!(
            "https://download.db-ip.com/free/dbip-{kind}-lite-{year:04}-{month:02}.mmdb.gz"
        );
        match download_gzip(&url, destination) {
            Ok(bytes) => return Ok(bytes as f64 / 1_048_576.0),
            Err(err) => last_error = format!("{url}: {err}"),
        }
    }
    Err(format!("DB-IP {kind} download failed ({last_error})"))
}

fn current_and_previous_month() -> Vec<(i32, u32)> {
    let now = time::OffsetDateTime::now_utc();
    let mut month = u32::from(u8::from(now.month()));
    let mut year = now.year();
    let current = (year, month);
    if month == 1 {
        year -= 1;
        month = 12;
    } else {
        month -= 1;
    }
    vec![current, (year, month)]
}

fn download_gzip(url: &str, destination: &std::path::Path) -> Result<usize, String> {
    let response = crate::http::agent(std::time::Duration::from_secs(90))
        .get(url)
        .call()
        .map_err(|err| err.to_string())?;
    let mut compressed = Vec::new();
    response
        .into_body()
        .into_reader()
        .take(30 * 1024 * 1024)
        .read_to_end(&mut compressed)
        .map_err(|err| err.to_string())?;
    let mut plain = Vec::new();
    GzDecoder::new(&compressed[..])
        .read_to_end(&mut plain)
        .map_err(|err| err.to_string())?;
    if plain.len() < 100_000 {
        return Err("downloaded database is unexpectedly small".into());
    }
    write_file_replacing(destination, |file| {
        file.write_all(&plain).map_err(|err| err.to_string())?;
        Ok(plain.len())
    })
}

fn write_file_replacing<T>(
    destination: &std::path::Path,
    write: impl FnOnce(&mut std::fs::File) -> Result<T, String>,
) -> Result<T, String> {
    let directory = destination
        .parent()
        .ok_or_else(|| "destination has no parent directory".to_string())?;
    let name = destination
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "destination file name is not valid UTF-8".to_string())?;
    let mut last_error = String::new();
    for attempt in 0..100_u32 {
        let temporary = directory.join(format!(".{name}.tmp-{}-{attempt}", std::process::id()));
        let file_result = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary);
        let mut file = match file_result {
            Ok(file) => file,
            Err(err) => {
                last_error = err.to_string();
                continue;
            }
        };
        let written = write(&mut file).and_then(|value| {
            file.sync_all().map_err(|err| err.to_string())?;
            Ok(value)
        });
        drop(file);
        let value = match written {
            Ok(value) => value,
            Err(err) => {
                let _ = std::fs::remove_file(&temporary);
                return Err(err);
            }
        };
        return match replace_completed_file(&temporary, destination) {
            Ok(()) => Ok(value),
            Err(err) => {
                let _ = std::fs::remove_file(&temporary);
                Err(format!(
                    "could not replace {}: {err}",
                    destination.display()
                ))
            }
        };
    }
    Err(format!(
        "could not create a unique temporary file for {}: {last_error}",
        destination.display()
    ))
}

#[cfg(not(target_os = "windows"))]
fn replace_completed_file(
    temporary: &std::path::Path,
    destination: &std::path::Path,
) -> std::io::Result<()> {
    std::fs::rename(temporary, destination)
}

#[cfg(target_os = "windows")]
fn replace_completed_file(
    temporary: &std::path::Path,
    destination: &std::path::Path,
) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    let wide = |path: &std::path::Path| {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>()
    };
    let temporary_wide = wide(temporary);
    let destination_wide = wide(destination);
    // SAFETY: both pointers are valid NUL-terminated wide strings that live for
    // the duration of the call. MoveFileExW performs the replacement itself.
    let result = unsafe {
        MoveFileExW(
            temporary_wide.as_ptr(),
            destination_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if result == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn import_mmdb(path: &std::path::Path) -> Result<String, String> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_lowercase();
    let target = if name.contains("asn") {
        "dbip-asn-lite.mmdb"
    } else if name.contains("country") {
        "dbip-country-lite.mmdb"
    } else {
        return Err("Could not determine whether this MMDB is an ASN or country database; include 'asn' or 'country' in the file name".into());
    };
    let dir = geo_dir();
    std::fs::create_dir_all(&dir).map_err(|err| err.to_string())?;
    let destination = dir.join(target);
    write_file_replacing(&destination, |file| {
        let mut source = std::fs::File::open(path).map_err(|err| err.to_string())?;
        std::io::copy(&mut source, file).map_err(|err| err.to_string())?;
        Ok(())
    })?;
    Ok(format!("Imported {}", destination.display()))
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore]
    fn downloads_dbip_databases() {
        let message = super::download_dbip_databases().expect("download should succeed");
        eprintln!("{message}");
        let geo = super::GeoResolver::load_default();
        assert!(geo.country_available());
        assert!(geo.asn_available());
    }
    #[test]
    fn geo_resolver_is_thread_shareable() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<super::GeoResolver>();
    }

    #[test]
    fn write_file_replacing_writes_new_contents_and_replaces_existing_file() {
        let directory =
            std::env::temp_dir().join(format!("spacenetmon-geo-write-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("create temporary test directory");
        let destination = directory.join("dbip-country-lite.mmdb");
        let previous_inode = directory.join("previous-inode.mmdb");
        std::fs::write(&destination, b"old").expect("write original test file");
        std::fs::hard_link(&destination, &previous_inode).expect("hard-link original test file");
        super::write_file_replacing(&destination, |file| {
            use std::io::Write;
            file.write_all(b"new-geo-data")
                .map_err(|err| err.to_string())
        })
        .expect("replace test file");
        assert_eq!(
            std::fs::read(&destination).expect("read replaced test file"),
            b"new-geo-data"
        );
        assert_eq!(
            std::fs::read(&previous_inode).expect("read previous inode test file"),
            b"old",
            "replacement must not modify the previously mapped file object in place",
        );
        assert_eq!(
            std::fs::read_dir(&directory)
                .expect("list test directory")
                .filter_map(|entry| entry.ok())
                .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
                .count(),
            0,
            "temporary replacement files must be cleaned up",
        );
        let _ = std::fs::remove_dir_all(&directory);
    }
}
