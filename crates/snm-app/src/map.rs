use std::collections::HashMap;
use std::sync::OnceLock;

/// Country-level centroid lookup (lat, lon) from the bundled public-domain
/// centroid table. Retained for geographic aggregation logic even though the
/// raster map view was replaced by the endpoint-country table.
pub fn country_centroid(code: &str) -> Option<(f64, f64)> {
    static CENTROIDS: OnceLock<HashMap<String, (f64, f64)>> = OnceLock::new();
    let centroids = CENTROIDS.get_or_init(|| {
        include_str!("../assets/country_centroids.tsv")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| {
                let parts = line.split('\t').collect::<Vec<_>>();
                if parts.len() < 4 {
                    return None;
                }
                Some((
                    parts[0].to_string(),
                    (parts[2].parse().ok()?, parts[3].parse().ok()?),
                ))
            })
            .collect()
    });
    centroids.get(code).copied()
}
