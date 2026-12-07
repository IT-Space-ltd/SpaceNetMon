use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
use std::collections::HashMap;
use std::sync::OnceLock;

pub const MAP_WIDTH: u32 = 960;
pub const MAP_HEIGHT: u32 = 420;

#[derive(Clone, Copy)]
pub struct MapEndpoint {
    pub lat: f64,
    pub lon: f64,
    pub count: usize,
    pub malicious: bool,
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

pub fn render_map(dark: bool, endpoints: &[MapEndpoint], _home: Option<(f64, f64)>) -> Image {
    let width = MAP_WIDTH as usize;
    let height = MAP_HEIGHT as usize;
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(MAP_WIDTH, MAP_HEIGHT);
    let pixels = buffer.make_mut_slice();
    let ocean = if dark { (13, 23, 34, 255) } else { (218, 235, 243, 255) };
    for pixel in pixels.iter_mut() {
        *pixel = Rgba8Pixel { r: ocean.0, g: ocean.1, b: ocean.2, a: ocean.3 };
    }

    let grid = if dark { (130, 155, 185, 10) } else { (90, 130, 150, 16) };
    for index in 1..6 {
        draw_hline(pixels, width, height, height * index / 6, grid);
    }
    for index in 1..12 {
        draw_vline(pixels, width, height, width * index / 12, grid);
    }

    let land = if dark { (54, 72, 69, 235) } else { (183, 207, 183, 240) };
    let coast = if dark { (91, 111, 108, 100) } else { (126, 153, 132, 105) };
    for ring in land_polygons() {
        let projected = ring.iter().map(|(lon, lat)| project(*lat, *lon, width, height)).collect::<Vec<_>>();
        fill_polygon(pixels, width, height, &projected, land);
        for segment in projected.windows(2) {
            draw_line(pixels, width, height, segment[0], segment[1], coast);
        }
    }

    for endpoint in endpoints {
        let (x, y) = project(endpoint.lat, endpoint.lon, width, height);
        fill_soft_circle(pixels, width, height, x, y, 8.0, (76, 141, 255, 32));
        fill_soft_circle(pixels, width, height, x, y, 4.2, (76, 141, 255, 238));
        fill_soft_circle(pixels, width, height, x - 0.8, y - 0.8, 1.5, (210, 230, 255, 190));
    }

    Image::from_rgba8(buffer)
}

fn project(lat: f64, lon: f64, width: usize, height: usize) -> (f64, f64) {
    let x = (lon + 180.0) / 360.0 * (width as f64 - 1.0);
    let y = (90.0 - lat.clamp(-84.0, 84.0)) / 180.0 * (height as f64 - 1.0);
    (x, y)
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
    let mid_x = (from.0 + to.0) / 2.0;
    let mid_y = (from.1 + to.1) / 2.0;
    let distance = ((to.0 - from.0).powi(2) + (to.1 - from.1).powi(2)).sqrt();
    let control = (mid_x, (mid_y - distance * 0.18).max(8.0));
    let mut previous = from;
    for step in 1..=64 {
        let t = step as f64 / 64.0;
        let inverse = 1.0 - t;
        let point = (
            inverse * inverse * from.0 + 2.0 * inverse * t * control.0 + t * t * to.0,
            inverse * inverse * from.1 + 2.0 * inverse * t * control.1 + t * t * to.1,
        );
        draw_line(pixels, width, height, previous, point, color);
        previous = point;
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

fn fill_circle(pixels: &mut [Rgba8Pixel], width: usize, height: usize, cx: i32, cy: i32, radius: i32, color: (u8, u8, u8, u8)) {
    let radius_sq = radius * radius;
    for y in cy - radius..=cy + radius {
        for x in cx - radius..=cx + radius {
            let dx = x - cx;
            let dy = y - cy;
            if dx * dx + dy * dy <= radius_sq {
                blend(pixels, width, height, x, y, color);
            }
        }
    }
}

fn fill_rect(pixels: &mut [Rgba8Pixel], width: usize, height: usize, x: i32, y: i32, w: i32, h: i32, color: (u8, u8, u8, u8)) {
    for yy in y..y + h {
        for xx in x..x + w {
            blend(pixels, width, height, xx, yy, color);
        }
    }
}
