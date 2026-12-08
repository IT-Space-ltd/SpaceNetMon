use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
use std::collections::VecDeque;
use std::time::Instant;

pub const CHART_WIDTH: u32 = 960;
pub const CHART_HEIGHT: u32 = 170;

#[derive(Clone, Copy)]
pub struct TrafficSample {
    pub rx: f64,
    pub tx: f64,
    pub at: Instant,
}

impl Default for TrafficSample {
    fn default() -> Self {
        Self { rx: 0.0, tx: 0.0, at: Instant::now() }
    }
}

pub type History = VecDeque<TrafficSample>;

pub fn push_history(history: &mut History, rx: f64, tx: f64) {
    let now = Instant::now();
    history.push_back(TrafficSample { rx, tx, at: now });
    while history.len() > 10_000 {
        history.pop_front();
    }
    while history
        .front()
        .is_some_and(|sample| now.duration_since(sample.at) > std::time::Duration::from_secs(2 * 60 * 60 + 300))
    {
        history.pop_front();
    }
}

pub fn render_chart(history: &History, dark: bool) -> Image {
    let width = CHART_WIDTH as usize;
    let height = CHART_HEIGHT as usize;
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(CHART_WIDTH, CHART_HEIGHT);
    let pixels = buffer.make_mut_slice();
    for p in pixels.iter_mut() {
        *p = Rgba8Pixel { r: 0, g: 0, b: 0, a: 0 };
    }

    let horizontal_grid = if dark { (125, 136, 160, 24) } else { (80, 90, 110, 34) };
    let vertical_grid = if dark { (125, 136, 160, 13) } else { (80, 90, 110, 22) };
    for i in 1..4 {
        let y = 8 + (height.saturating_sub(20)) * i / 4;
        draw_hline(pixels, width, height, y, horizontal_grid);
    }
    for i in 1..8 {
        let x = width * i / 8;
        draw_vline(pixels, width, height, x, vertical_grid);
    }
    draw_hline(pixels, width, height, height.saturating_sub(8), if dark { (150, 160, 185, 48) } else { (70, 80, 100, 58) });

    if history.len() > 1 {
        let max_value = history
            .iter()
            .map(|s| s.rx.max(s.tx))
            .fold(1.0_f64, f64::max) * 1.08;
        let usable_h = height.saturating_sub(22) as f64;
        draw_series(pixels, width, height, history, usable_h, max_value, true, (76, 141, 255, 235));
        draw_series(pixels, width, height, history, usable_h, max_value, false, (43, 193, 163, 228));
    }
    Image::from_rgba8(buffer)
}

fn point(index: usize, len: usize, width: usize, height: usize, value: f64, max: f64, usable_h: f64) -> (f64, f64) {
    let x = if len <= 1 { 4.0 } else { index as f64 * (width.saturating_sub(10) as f64) / (len - 1) as f64 + 5.0 };
    let normalized = (value / max).min(1.0);
    let y = height as f64 - 9.0 - normalized * usable_h;
    (x, y.max(6.0))
}

fn smoothed_values(history: &History, rx: bool) -> Vec<f64> {
    let raw = history.iter().map(|sample| if rx { sample.rx } else { sample.tx }).collect::<Vec<_>>();
    raw.iter()
        .enumerate()
        .map(|(index, value)| {
            let previous = index.checked_sub(1).map(|i| raw[i]).unwrap_or(*value);
            let next = raw.get(index + 1).copied().unwrap_or(*value);
            value * 0.52 + previous * 0.24 + next * 0.24
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn draw_series(
    pixels: &mut [Rgba8Pixel],
    width: usize,
    height: usize,
    history: &History,
    usable_h: f64,
    max: f64,
    rx: bool,
    color: (u8, u8, u8, u8),
) {
    let values = smoothed_values(history, rx);
    if values.len() < 2 {
        return;
    }
    let points = values
        .iter()
        .enumerate()
        .map(|(index, value)| point(index, values.len(), width, height, *value, max, usable_h))
        .collect::<Vec<_>>();
    let dense = catmull_rom_points(&points, 12);
    fill_series(pixels, width, height, &dense, color);
    for segment in dense.windows(2) {
        let from = (segment[0].0 as i32, segment[0].1 as i32);
        let to = (segment[1].0 as i32, segment[1].1 as i32);
        draw_line(pixels, width, height, (from.0, from.1 + 1), (to.0, to.1 + 1), (color.0, color.1, color.2, 58));
        draw_line(pixels, width, height, from, to, color);
    }
}

fn catmull_rom_points(points: &[(f64, f64)], subdivisions: usize) -> Vec<(f64, f64)> {
    if points.len() < 2 {
        return points.to_vec();
    }
    let mut output = Vec::new();
    for index in 0..points.len() - 1 {
        let p0 = points[index.saturating_sub(1)];
        let p1 = points[index];
        let p2 = points[index + 1];
        let p3 = points[(index + 2).min(points.len() - 1)];
        for step in 0..subdivisions {
            let t = step as f64 / subdivisions as f64;
            output.push((catmull(p0.0, p1.0, p2.0, p3.0, t), catmull(p0.1, p1.1, p2.1, p3.1, t)));
        }
    }
    output.push(*points.last().unwrap());
    output
}

fn catmull(p0: f64, p1: f64, p2: f64, p3: f64, t: f64) -> f64 {
    let t2 = t * t;
    let t3 = t2 * t;
    0.5 * ((2.0 * p1) + (-p0 + p2) * t + (2.0 * p0 - 5.0 * p1 + 4.0 * p2 - p3) * t2 + (-p0 + 3.0 * p1 - 3.0 * p2 + p3) * t3)
}

fn fill_series(pixels: &mut [Rgba8Pixel], width: usize, height: usize, points: &[(f64, f64)], color: (u8, u8, u8, u8)) {
    let bottom = height.saturating_sub(8) as f64;
    for segment in points.windows(2) {
        let (x0, y0) = segment[0];
        let (x1, y1) = segment[1];
        let start = x0.floor().max(0.0) as i32;
        let end = x1.ceil().min(width as f64 - 1.0) as i32;
        for x in start..=end {
            let span = (x1 - x0).abs().max(0.001);
            let t = ((x as f64 - x0) / span).clamp(0.0, 1.0);
            let line_y = (y0 + (y1 - y0) * t).clamp(5.0, bottom);
            let y_start = line_y.floor() as i32;
            let y_end = bottom as i32;
            for y in y_start..=y_end {
                let depth = ((y as f64 - line_y) / (bottom - line_y).max(1.0)).clamp(0.0, 1.0);
                let alpha = (7.0 + (1.0 - depth) * 28.0) as u8;
                set_pixel(pixels, width, height, x, y, (color.0, color.1, color.2, alpha));
            }
        }
    }
}

fn draw_hline(pixels: &mut [Rgba8Pixel], width: usize, height: usize, y: usize, color: (u8, u8, u8, u8)) {
    if y >= height {
        return;
    }
    for x in 0..width {
        set_pixel(pixels, width, height, x as i32, y as i32, color);
    }
}

fn draw_vline(pixels: &mut [Rgba8Pixel], width: usize, height: usize, x: usize, color: (u8, u8, u8, u8)) {
    if x >= width {
        return;
    }
    for y in 0..height {
        set_pixel(pixels, width, height, x as i32, y as i32, color);
    }
}

fn draw_line(
    pixels: &mut [Rgba8Pixel],
    width: usize,
    height: usize,
    from: (i32, i32),
    to: (i32, i32),
    color: (u8, u8, u8, u8),
) {
    let (mut x0, mut y0) = from;
    let (x1, y1) = to;
    let dx = (x1 - x0).abs();
    let sx = if x0 < x1 { 1 } else { -1 };
    let dy = -(y1 - y0).abs();
    let sy = if y0 < y1 { 1 } else { -1 };
    let mut err = dx + dy;
    loop {
        set_pixel(pixels, width, height, x0, y0, color);
        set_pixel(pixels, width, height, x0 + 1, y0, color);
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

fn set_pixel(pixels: &mut [Rgba8Pixel], width: usize, height: usize, x: i32, y: i32, color: (u8, u8, u8, u8)) {
    if x < 0 || y < 0 || x as usize >= width || y as usize >= height {
        return;
    }
    let index = y as usize * width + x as usize;
    let dst = pixels[index];
    let sa = color.3 as f32 / 255.0;
    let da = dst.a as f32 / 255.0;
    let out_a = sa + da * (1.0 - sa);
    if out_a <= 0.0 {
        pixels[index] = Rgba8Pixel { r: 0, g: 0, b: 0, a: 0 };
        return;
    }
    let blend = |src: u8, dst: u8| ((src as f32 * sa + dst as f32 * da * (1.0 - sa)) / out_a).round() as u8;
    pixels[index] = Rgba8Pixel {
        r: blend(color.0, dst.r),
        g: blend(color.1, dst.g),
        b: blend(color.2, dst.b),
        a: (out_a * 255.0).round() as u8,
    };
}

pub fn make_tray_icon(history: &History) -> Image {
    let size = 32;
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(size, size);
    let pixels = buffer.make_mut_slice();
    for p in pixels.iter_mut() {
        *p = Rgba8Pixel { r: 0, g: 0, b: 0, a: 0 };
    }
    let center = 15.5_f64;
    for y in 0..size as i32 {
        for x in 0..size as i32 {
            let dx = x as f64 - center;
            let dy = y as f64 - center;
            let dist = (dx * dx + dy * dy).sqrt();
            let color = if (11.0..=14.0).contains(&dist) {
                Some((76, 141, 255, 255))
            } else if dist <= 4.0 {
                Some((43, 193, 163, 255))
            } else if (dy.abs() < 1.5 && x > 15 && x < 27) || (dx.abs() < 1.5 && y > 15 && y < 27) {
                Some((76, 141, 255, 190))
            } else {
                None
            };
            if let Some(color) = color {
                set_pixel(pixels, size as usize, size as usize, x, y, color);
            }
        }
    }

    if history.len() > 1 {
        let samples: Vec<_> = history.iter().rev().take(18).collect::<Vec<_>>().into_iter().rev().cloned().collect();
        let max = samples.iter().map(|s| s.rx.max(s.tx)).fold(1.0_f64, f64::max);
        for (series_rx, color) in [(true, (76, 141, 255, 255)), (false, (43, 193, 163, 255))] {
            let mut previous = None;
            for (index, sample) in samples.iter().enumerate() {
                let value = if series_rx { sample.rx } else { sample.tx };
                let x = 5 + index as i32 * 22 / samples.len().saturating_sub(1).max(1) as i32;
                let y = 27 - ((value / max).min(1.0) * 7.0) as i32;
                let current = (x, y.max(18));
                if let Some(previous) = previous {
                    draw_line(pixels, size as usize, size as usize, previous, current, color);
                }
                previous = Some(current);
            }
        }
    }
    Image::from_rgba8(buffer)
}
