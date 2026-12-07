use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
use std::collections::HashMap;
use std::sync::OnceLock;

pub const MAP_WIDTH: u32 = 1600;
pub const MAP_HEIGHT: u32 = 700;

#[derive(Clone, Copy)]
pub struct MapEndpoint {
    pub lat: f64,
    pub lon: f64,
    pub count: usize,
    pub malicious: bool,
    pub selected: bool,
    pub incoming: bool,
}

#[derive(Clone, Copy)]
pub struct MapViewport {
    pub zoom: f64,
    pub center_lat: f64,
    pub center_lon: f64,
}

impl Default for MapViewport {
    fn default() -> Self {
        Self { zoom: 1.0, center_lat: 20.0, center_lon: 0.0 }
    }
}

fn viewport_transform(x: f64, y: f64, width: usize, height: usize, view: &MapViewport) -> (f64, f64) {
    // Scale projected coordinates around the viewport center point.
    let (cx, cy) = project_raw(view.center_lat, view.center_lon, width, height);
    let zx = width as f64 / 2.0 + (x - cx) * view.zoom;
    let zy = height as f64 / 2.0 + (y - cy) * view.zoom;
    (zx, zy)
}

pub fn screen_to_geo(nx: f64, ny: f64, view: &MapViewport) -> (f64, f64) {
    // Inverse of projection+viewport for click hit-testing, normalized coords.
    let width = MAP_WIDTH as usize;
    let height = MAP_HEIGHT as usize;
    let x = nx * (width as f64 - 1.0);
    let y = ny * (height as f64 - 1.0);
    let (cx, cy) = project_raw(view.center_lat, view.center_lon, width, height);
    let bx = cx + (x - width as f64 / 2.0) / view.zoom;
    let by = cy + (y - height as f64 / 2.0) / view.zoom;
    let lon = bx / (width as f64 - 1.0) * 360.0 - 180.0;
    let lat = 90.0 - by / (height as f64 - 1.0) * 180.0;
    (lat.clamp(-89.0, 89.0), lon.clamp(-180.0, 180.0))
}

pub fn geo_to_screen(lat: f64, lon: f64, view: &MapViewport) -> (f64, f64) {
    // Normalized screen position of a geographic point under the viewport.
    let width = MAP_WIDTH as usize;
    let height = MAP_HEIGHT as usize;
    let (x, y) = project(lat, lon, width, height, view);
    (x / (width as f64 - 1.0), y / (height as f64 - 1.0))
}

type Ring = Vec<(f64, f64)>;

fn land_polygons() -> &'static [Ring] {
    static LAND: OnceLock<Vec<Ring>> = OnceLock::new();
    LAND.get_or_init(|| {
        let value: serde_json::Value = serde_json::from_str(include_str!("../assets/ne_110m_land.geojson")).unwrap_or(serde_json::Value::Null);
        let mut output = Vec::new();
        for feature in value.get("features").and_then(|value| value.as_array()).into_iter().flatten() {
            let geometry = feature.get("geometry").cloned().unwrap_or(serde_json::Value::Null);
            let kind = geometry.get("type").and_then(|value| value.as_str()).unwrap_or_default();
            let Some(coordinates) = geometry.get("coordinates") else { continue };
            if kind == "Polygon" {
                if let Some(ring) = coordinates.as_array().and_then(|poly| poly.first()).and_then(parse_ring) {
                    output.push(ring);
                }
            } else if kind == "MultiPolygon" {
                for polygon in coordinates.as_array().into_iter().flatten() {
                    if let Some(ring) = polygon.as_array().and_then(|poly| poly.first()).and_then(parse_ring) {
                        output.push(ring);
                    }
                }
            }
        }
        output
    })
}

fn parse_ring(value: &serde_json::Value) -> Option<Ring> {
    let points = value.as_array()?;
    let ring = points
        .iter()
        .filter_map(|point| {
            let pair = point.as_array()?;
            Some((pair.first()?.as_f64()?, pair.get(1)?.as_f64()?))
        })
        .collect::<Vec<_>>();
    (ring.len() >= 3).then_some(ring)
}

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
                Some((parts[0].to_string(), (parts[2].parse().ok()?, parts[3].parse().ok()?)))
            })
            .collect()
    });
    centroids.get(code).copied()
}

fn render_base_map(dark: bool, view: &MapViewport) -> SharedPixelBuffer<Rgba8Pixel> {
    // Static geography (ocean, grid, landmasses) is expensive to rasterize
    // from 50m polygon data, so it is cached and reused; endpoints and arcs
    // are cheap per-frame overlays on top of the cached base.
    static CACHE: OnceLock<std::sync::Mutex<Option<(bool, f64, f64, f64, SharedPixelBuffer<Rgba8Pixel>)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(None));
    {
        let guard = cache.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((cached_dark, zoom, clat, clon, buffer)) = guard.as_ref() {
            if *cached_dark == dark && (*zoom - view.zoom).abs() < f64::EPSILON && (*clat - view.center_lat).abs() < f64::EPSILON && (*clon - view.center_lon).abs() < f64::EPSILON {
                return buffer.clone();
            }
        }
    }

    let width = MAP_WIDTH as usize;
    let height = MAP_HEIGHT as usize;
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(MAP_WIDTH, MAP_HEIGHT);
    {
        let pixels = buffer.make_mut_slice();
        let _ = dark;
        let ocean = (11, 22, 38, 255);
        for pixel in pixels.iter_mut() {
            *pixel = Rgba8Pixel { r: ocean.0, g: ocean.1, b: ocean.2, a: ocean.3 };
        }

        let grid = (140, 170, 205, 14);
        for index in 1..6 {
            draw_hline(pixels, width, height, height * index / 6, grid);
        }
        for index in 1..12 {
            draw_vline(pixels, width, height, width * index / 12, grid);
        }

        let land = (52, 74, 84, 250);
        let coast = (96, 128, 146, 150);
        for ring in land_polygons() {
            let projected = ring.iter().map(|(lon, lat)| project(*lat, *lon, width, height, view)).collect::<Vec<_>>();
            fill_polygon(pixels, width, height, &projected, land);
            for segment in projected.windows(2) {
                draw_line(pixels, width, height, segment[0], segment[1], coast);
            }
        }
    }

    let mut guard = cache.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    *guard = Some((dark, view.zoom, view.center_lat, view.center_lon, buffer.clone()));
    buffer
}

pub fn render_map(dark: bool, endpoints: &[MapEndpoint], home: Option<(f64, f64)>, view: &MapViewport) -> Image {
    let width = MAP_WIDTH as usize;
    let height = MAP_HEIGHT as usize;
    let mut buffer = render_base_map(dark, view);
    let pixels = buffer.make_mut_slice();

    // Directional arcs from home to each endpoint: green for outgoing
    // connections, blue for incoming, drawn beneath the endpoint dots.
    if let Some((home_lat, home_lon)) = home {
        let (hx, hy) = project(home_lat, home_lon, width, height, view);
        for endpoint in endpoints {
            let (ex, ey) = project(endpoint.lat, endpoint.lon, width, height, view);
            let color = if endpoint.incoming { (92, 164, 255, 95) } else { (43, 193, 163, 95) };
            let strong = if endpoint.incoming { (92, 164, 255, 170) } else { (43, 193, 163, 170) };
            draw_arc(pixels, width, height, (hx, hy), (ex, ey), if endpoint.selected { strong } else { color });
        }
        // Home marker: bright white dot with a soft halo.
        fill_soft_circle(pixels, width, height, hx, hy, 9.0, (255, 255, 255, 45));
        fill_soft_circle(pixels, width, height, hx, hy, 4.6, (240, 246, 255, 250));
        fill_soft_circle(pixels, width, height, hx, hy, 2.2, (92, 164, 255, 255));
    }

    for endpoint in endpoints {
        let (x, y) = project(endpoint.lat, endpoint.lon, width, height, view);
        let halo = if endpoint.selected { 12.0 } else { 8.0 };
        let radius = if endpoint.selected { 5.4 } else { 4.2 };
        fill_soft_circle(pixels, width, height, x, y, halo, (76, 141, 255, if endpoint.selected { 58 } else { 32 }));
        fill_soft_circle(pixels, width, height, x, y, radius + 1.8, (226, 240, 255, 235));
        fill_soft_circle(pixels, width, height, x, y, radius, (92, 164, 255, 255));
        fill_soft_circle(pixels, width, height, x - 0.8, y - 0.8, 1.5, (210, 230, 255, 190));
    }

    Image::from_rgba8(buffer)
}

fn project_raw(lat: f64, lon: f64, width: usize, height: usize) -> (f64, f64) {
    let x = (lon + 180.0) / 360.0 * (width as f64 - 1.0);
    let y = (90.0 - lat.clamp(-84.0, 84.0)) / 180.0 * (height as f64 - 1.0);
    (x, y)
}

fn project(lat: f64, lon: f64, width: usize, height: usize, view: &MapViewport) -> (f64, f64) {
    let (x, y) = project_raw(lat, lon, width, height);
    viewport_transform(x, y, width, height, view)
}

fn blend(pixels: &mut [Rgba8Pixel], width: usize, height: usize, x: i32, y: i32, color: (u8, u8, u8, u8)) {
    if x < 0 || y < 0 || x >= width as i32 || y >= height as i32 {
        return;
    }
    let index = y as usize * width + x as usize;
    let alpha = color.3 as u32;
    let inverse = 255 - alpha;
    let existing = pixels[index];
    pixels[index] = Rgba8Pixel {
        r: ((color.0 as u32 * alpha + existing.r as u32 * inverse) / 255) as u8,
        g: ((color.1 as u32 * alpha + existing.g as u32 * inverse) / 255) as u8,
        b: ((color.2 as u32 * alpha + existing.b as u32 * inverse) / 255) as u8,
        a: 255,
    };
}

fn fill_polygon(pixels: &mut [Rgba8Pixel], width: usize, height: usize, points: &[(f64, f64)], color: (u8, u8, u8, u8)) {
    if points.len() < 3 {
        return;
    }
    let min_y = points.iter().map(|point| point.1).fold(f64::INFINITY, f64::min).floor().max(0.0) as i32;
    let max_y = points.iter().map(|point| point.1).fold(f64::NEG_INFINITY, f64::max).ceil().min(height as f64 - 1.0) as i32;
    for y in min_y..=max_y {
        let scan_y = y as f64 + 0.5;
        let mut intersections = Vec::new();
        for index in 0..points.len() {
            let (x1, y1) = points[index];
            let (x2, y2) = points[(index + 1) % points.len()];
            if (y1 <= scan_y && y2 > scan_y) || (y2 <= scan_y && y1 > scan_y) {
                intersections.push(x1 + (scan_y - y1) * (x2 - x1) / (y2 - y1));
            }
        }
        intersections.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        for pair in intersections.chunks_exact(2) {
            let start = pair[0].floor().max(0.0) as i32;
            let end = pair[1].ceil().min(width as f64 - 1.0) as i32;
            for x in start..=end {
                blend(pixels, width, height, x, y, color);
            }
        }
    }
}


fn draw_arc(pixels: &mut [Rgba8Pixel], width: usize, height: usize, from: (f64, f64), to: (f64, f64), color: (u8, u8, u8, u8)) {
    // Quadratic bezier bowed upward in screen space, giving readable hop lines.
    let dx = to.0 - from.0;
    let dy = to.1 - from.1;
    let distance = (dx * dx + dy * dy).sqrt();
    if distance < 2.0 {
        return;
    }
    let lift = (distance * 0.18).min(90.0);
    let cx = (from.0 + to.0) / 2.0;
    let cy = (from.1 + to.1) / 2.0 - lift;
    let steps = (distance / 6.0).ceil().max(12.0) as usize;
    let mut previous = from;
    for step in 1..=steps {
        let t = step as f64 / steps as f64;
        let mt = 1.0 - t;
        let x = mt * mt * from.0 + 2.0 * mt * t * cx + t * t * to.0;
        let y = mt * mt * from.1 + 2.0 * mt * t * cy + t * t * to.1;
        draw_line(pixels, width, height, previous, (x, y), color);
        previous = (x, y);
    }
}

fn draw_line(pixels: &mut [Rgba8Pixel], width: usize, height: usize, from: (f64, f64), to: (f64, f64), color: (u8, u8, u8, u8)) {
    let mut x0 = from.0 as i32;
    let mut y0 = from.1 as i32;
    let x1 = to.0 as i32;
    let y1 = to.1 as i32;
    let dx = (x1 - x0).abs();
    let sx = if x0 < x1 { 1 } else { -1 };
    let dy = -(y1 - y0).abs();
    let sy = if y0 < y1 { 1 } else { -1 };
    let mut err = dx + dy;
    loop {
        blend(pixels, width, height, x0, y0, color);
        if x0 == x1 && y0 == y1 {
            break;
        }
        let e2 = 2 * err;
        if e2 >= dy {
            err += dy;
            x0 += sx;
        }
        if e2 <= dx {
            err += dx;
            y0 += sy;
        }
    }
}

fn draw_hline(pixels: &mut [Rgba8Pixel], width: usize, height: usize, y: usize, color: (u8, u8, u8, u8)) {
    for x in 0..width {
        blend(pixels, width, height, x as i32, y as i32, color);
    }
}

fn draw_vline(pixels: &mut [Rgba8Pixel], width: usize, height: usize, x: usize, color: (u8, u8, u8, u8)) {
    for y in 0..height {
        blend(pixels, width, height, x as i32, y as i32, color);
    }
}


fn fill_soft_circle(pixels: &mut [Rgba8Pixel], width: usize, height: usize, cx: f64, cy: f64, radius: f64, color: (u8, u8, u8, u8)) {
    let min_x = (cx - radius - 1.0).floor() as i32;
    let max_x = (cx + radius + 1.0).ceil() as i32;
    let min_y = (cy - radius - 1.0).floor() as i32;
    let max_y = (cy + radius + 1.0).ceil() as i32;
    for y in min_y..=max_y {
        for x in min_x..=max_x {
            let distance = ((x as f64 - cx).powi(2) + (y as f64 - cy).powi(2)).sqrt();
            let coverage = (radius + 0.7 - distance).clamp(0.0, 1.0);
            if coverage > 0.0 {
                let alpha = (color.3 as f64 * coverage).round() as u8;
                blend(pixels, width, height, x, y, (color.0, color.1, color.2, alpha));
            }
        }
    }
}

