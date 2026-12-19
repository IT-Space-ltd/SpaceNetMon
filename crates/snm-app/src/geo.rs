use crate::db::db_path;
use flate2::read::GzDecoder;
use maxminddb::{Reader, geoip2};
use std::io::Read;
use std::net::IpAddr;
use std::path::PathBuf;

pub struct GeoResolver {
    country: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
}

#[derive(Clone, Debug, Default)]
pub struct GeoInfo {
    pub country_code: String,
    pub country_name: String,
    pub asn_org: String,
}

impl GeoResolver {
    pub fn load_default() -> Self {
        let dir = geo_dir();
        Self {
            country: open_first(
                &dir,
                &[
                    "dbip-country-lite.mmdb",
                    "GeoLite2-Country.mmdb",
                    "country.mmdb",
                ],
            ),
            asn: open_first(
                &dir,
                &["dbip-asn-lite.mmdb", "GeoLite2-ASN.mmdb", "asn.mmdb"],
            ),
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

    pub fn lookup(&self, ip: &str) -> GeoInfo {
        let Ok(ip) = ip.parse::<IpAddr>() else {
            return GeoInfo::default();
        };
        let mut info = GeoInfo::default();
        if let Some(reader) = &self.country
            && let Ok(result) = reader.lookup(ip)
            && let Ok(Some(record)) = result.decode::<geoip2::Country>()
        {
            info.country_code = record.country.iso_code.unwrap_or_default().to_string();
            info.country_name = record.country.names.english.unwrap_or_default().to_string();
        }
        if let Some(reader) = &self.asn
            && let Ok(result) = reader.lookup(ip)
            && let Ok(Some(record)) = result.decode::<geoip2::Asn>()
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

fn open_first(dir: &std::path::Path, names: &[&str]) -> Option<Reader<Vec<u8>>> {
    names
        .iter()
        .map(|name| dir.join(name))
        .find_map(|path| Reader::open_readfile(path).ok())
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

fn download_one(kind: &str, destination: &PathBuf) -> Result<f64, String> {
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

fn download_gzip(url: &str, destination: &PathBuf) -> Result<usize, String> {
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
    std::fs::write(destination, &plain).map_err(|err| err.to_string())?;
    Ok(plain.len())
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
    std::fs::copy(path, &destination).map_err(|err| err.to_string())?;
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
}
