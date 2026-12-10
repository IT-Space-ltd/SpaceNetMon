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
        Self {
            rx: 0.0,
            tx: 0.0,
            at: Instant::now(),
        }
    }
}

pub type History = VecDeque<TrafficSample>;

pub fn push_history(history: &mut History, rx: f64, tx: f64) {
    let now = Instant::now();
    history.push_back(TrafficSample { rx, tx, at: now });
    while history.len() > 10_000 {
        history.pop_front();
    }
    while history.front().is_some_and(|sample| {
        now.duration_since(sample.at) > std::time::Duration::from_secs(2 * 60 * 60 + 300)
    }) {
        history.pop_front();
    }
}

pub fn render_chart(history: &History, dark: bool) -> Image {
    render_chart_sized(history, dark, CHART_WIDTH, CHART_HEIGHT)
}

pub fn render_chart_sized(history: &History, dark: bool, width: u32, height: u32) -> Image {
    let width = width.max(1);
    let height = height.max(1);
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(width, height);
    {
        let pixels = buffer.make_mut_slice();
        let mut canvas = Canvas::new(pixels, width as usize, height as usize);
        canvas.clear((0, 0, 0, 0));
        draw_grid(&mut canvas, dark);

        if history.len() > 1 {
            let max_value = history
                .iter()
                .map(|sample| sample.rx.max(sample.tx))
                .fold(1.0_f64, f64::max)
                * 1.08;
            let usable_h = canvas.height.saturating_sub(22) as f64;
            let download = if dark {
                (179, 200, 208, 235)
            } else {
                (95, 120, 148, 235)
            };
            draw_series(&mut canvas, history, usable_h, max_value, true, download);
            draw_series(
                &mut canvas,
                history,
                usable_h,
                max_value,
                false,
                (0, 182, 161, 228),
            );
        }
    }
    Image::from_rgba8(buffer)
}

fn draw_grid(canvas: &mut Canvas<'_>, dark: bool) {
    let horizontal_grid = if dark {
        (125, 136, 160, 24)
    } else {
        (80, 90, 110, 34)
    };
    let vertical_grid = if dark {
        (125, 136, 160, 13)
    } else {
        (80, 90, 110, 22)
    };
    for index in 1..4 {
        let y = 8 + canvas.height.saturating_sub(20) * index / 4;
        canvas.hline(y, horizontal_grid);
    }
    for index in 1..8 {
        let x = canvas.width * index / 8;
        canvas.vline(x, vertical_grid);
    }
    canvas.hline(
        canvas.height.saturating_sub(8),
        if dark {
            (150, 160, 185, 48)
        } else {
            (70, 80, 100, 58)
        },
    );
}

fn point(
    index: usize,
    len: usize,
    width: usize,
    height: usize,
    value: f64,
    max: f64,
    usable_h: f64,
) -> (f64, f64) {
    let x = if len <= 1 {
        4.0
    } else {
        index as f64 * (width.saturating_sub(10) as f64) / (len - 1) as f64 + 5.0
    };
    let normalized = (value / max).min(1.0);
    let y = height as f64 - 9.0 - normalized * usable_h;
    (x, y.max(6.0))
}

fn series_values(history: &History, rx: bool, max_points: usize) -> Vec<f64> {
    let raw = history
        .iter()
        .map(|sample| if rx { sample.rx } else { sample.tx })
        .collect::<Vec<_>>();
    if raw.len() <= max_points || max_points == 0 {
        return raw;
    }

    // Dense two-hour histories used to produce more than a hundred thousand
    // curve segments for a 960-pixel bitmap. Bucket them first; averaging keeps
    // the area representative while capping raster work proportionally to the
    // output width.
    let buckets = max_points.max(1);
    (0..buckets)
        .map(|bucket| {
            let start = bucket * raw.len() / buckets;
            let end = ((bucket + 1) * raw.len() / buckets)
                .max(start + 1)
                .min(raw.len());
            raw[start..end].iter().sum::<f64>() / (end - start) as f64
        })
        .collect()
}

fn smoothed_values(raw: &[f64]) -> Vec<f64> {
    raw.iter()
        .enumerate()
        .map(|(index, value)| {
            let previous = index.checked_sub(1).map(|i| raw[i]).unwrap_or(*value);
            let next = raw.get(index + 1).copied().unwrap_or(*value);
            value * 0.52 + previous * 0.24 + next * 0.24
        })
        .collect()
}

fn draw_series(
    canvas: &mut Canvas<'_>,
    history: &History,
    usable_h: f64,
    max: f64,
    rx: bool,
    color: (u8, u8, u8, u8),
) {
    let point_budget = (canvas.width / 2).clamp(96, 520);
    let values = smoothed_values(&series_values(history, rx, point_budget));
    if values.len() < 2 {
        return;
    }
    let points = values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            point(
                index,
                values.len(),
                canvas.width,
                canvas.height,
                *value,
                max,
                usable_h,
            )
        })
        .collect::<Vec<_>>();
    let subdivisions = if points.len() > 240 { 4 } else { 10 };
    let dense = catmull_rom_points(&points, subdivisions);
    canvas.fill_series(&dense, color);
    for segment in dense.windows(2) {
        let from = (segment[0].0 as i32, segment[0].1 as i32);
        let to = (segment[1].0 as i32, segment[1].1 as i32);
        canvas.line(
            (from.0, from.1 + 1),
            (to.0, to.1 + 1),
            (color.0, color.1, color.2, 58),
        );
        canvas.line(from, to, color);
    }
}

fn catmull_rom_points(points: &[(f64, f64)], subdivisions: usize) -> Vec<(f64, f64)> {
    if points.len() < 2 {
        return points.to_vec();
    }
    let subdivisions = subdivisions.max(1);
    let mut output = Vec::with_capacity(points.len() * subdivisions);
    for index in 0..points.len() - 1 {
        let p0 = points[index.saturating_sub(1)];
        let p1 = points[index];
        let p2 = points[index + 1];
        let p3 = points[(index + 2).min(points.len() - 1)];
        for step in 0..subdivisions {
            let t = step as f64 / subdivisions as f64;
            output.push((
                catmull(p0.0, p1.0, p2.0, p3.0, t),
                catmull(p0.1, p1.1, p2.1, p3.1, t),
            ));
        }
    }
    output.push(*points.last().unwrap());
    output
}

fn catmull(p0: f64, p1: f64, p2: f64, p3: f64, t: f64) -> f64 {
    let t2 = t * t;
    let t3 = t2 * t;
    0.5 * ((2.0 * p1)
        + (-p0 + p2) * t
        + (2.0 * p0 - 5.0 * p1 + 4.0 * p2 - p3) * t2
        + (-p0 + 3.0 * p1 - 3.0 * p2 + p3) * t3)
}

fn point_segment_distance(px: f64, py: f64, from: (f64, f64), to: (f64, f64)) -> f64 {
    let dx = to.0 - from.0;
    let dy = to.1 - from.1;
    let length_squared = dx * dx + dy * dy;
    if length_squared <= f64::EPSILON {
        return ((px - from.0).powi(2) + (py - from.1).powi(2)).sqrt();
    }
    let t = (((px - from.0) * dx + (py - from.1) * dy) / length_squared).clamp(0.0, 1.0);
    let closest_x = from.0 + t * dx;
    let closest_y = from.1 + t * dy;
    ((px - closest_x).powi(2) + (py - closest_y).powi(2)).sqrt()
}

struct Canvas<'a> {
    pixels: &'a mut [Rgba8Pixel],
    width: usize,
    height: usize,
}

impl<'a> Canvas<'a> {
    fn new(pixels: &'a mut [Rgba8Pixel], width: usize, height: usize) -> Self {
        Self {
            pixels,
            width,
            height,
        }
    }

    fn clear(&mut self, color: (u8, u8, u8, u8)) {
        for pixel in self.pixels.iter_mut() {
            *pixel = Rgba8Pixel {
                r: color.0,
                g: color.1,
                b: color.2,
                a: color.3,
            };
        }
    }

    fn hline(&mut self, y: usize, color: (u8, u8, u8, u8)) {
        if y >= self.height {
            return;
        }
        for x in 0..self.width {
            self.blend_pixel(x as i32, y as i32, color);
        }
    }

    fn vline(&mut self, x: usize, color: (u8, u8, u8, u8)) {
        if x >= self.width {
            return;
        }
        for y in 0..self.height {
            self.blend_pixel(x as i32, y as i32, color);
        }
    }

    fn fill_series(&mut self, points: &[(f64, f64)], color: (u8, u8, u8, u8)) {
        let bottom = self.height.saturating_sub(8) as f64;
        for segment in points.windows(2) {
            let (x0, y0) = segment[0];
            let (x1, y1) = segment[1];
            let start = x0.floor().max(0.0) as i32;
            let end = x1.ceil().min(self.width as f64 - 1.0) as i32;
            for x in start..=end {
                let span = (x1 - x0).abs().max(0.001);
                let t = ((x as f64 - x0) / span).clamp(0.0, 1.0);
                let line_y = (y0 + (y1 - y0) * t).clamp(5.0, bottom);
                let y_start = line_y.floor() as i32;
                let y_end = bottom as i32;
                for y in y_start..=y_end {
                    let depth = ((y as f64 - line_y) / (bottom - line_y).max(1.0)).clamp(0.0, 1.0);
                    let alpha = (7.0 + (1.0 - depth) * 28.0) as u8;
                    self.blend_pixel(x, y, (color.0, color.1, color.2, alpha));
                }
            }
        }
    }

    fn line(&mut self, from: (i32, i32), to: (i32, i32), color: (u8, u8, u8, u8)) {
        let (mut x0, mut y0) = from;
        let (x1, y1) = to;
        let dx = (x1 - x0).abs();
        let sx = if x0 < x1 { 1 } else { -1 };
        let dy = -(y1 - y0).abs();
        let sy = if y0 < y1 { 1 } else { -1 };
        let mut err = dx + dy;
        loop {
            self.blend_pixel(x0, y0, color);
            self.blend_pixel(x0 + 1, y0, color);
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

    fn stroke_polyline(&mut self, points: &[(f64, f64)], width: f64, color: (u8, u8, u8, u8)) {
        if points.len() < 2 {
            return;
        }
        let radius = width * 0.5;
        let feather = 0.65;
        let outer = radius + feather;
        let min_x = points
            .iter()
            .map(|point| point.0)
            .fold(f64::INFINITY, f64::min)
            - outer
            - 1.0;
        let max_x = points
            .iter()
            .map(|point| point.0)
            .fold(f64::NEG_INFINITY, f64::max)
            + outer
            + 1.0;
        let min_y = points
            .iter()
            .map(|point| point.1)
            .fold(f64::INFINITY, f64::min)
            - outer
            - 1.0;
        let max_y = points
            .iter()
            .map(|point| point.1)
            .fold(f64::NEG_INFINITY, f64::max)
            + outer
            + 1.0;
        for y in min_y.floor().max(0.0) as i32..=max_y.ceil().min(self.height as f64 - 1.0) as i32 {
            for x in
                min_x.floor().max(0.0) as i32..=max_x.ceil().min(self.width as f64 - 1.0) as i32
            {
                let px = x as f64 + 0.5;
                let py = y as f64 + 0.5;
                let distance = points
                    .windows(2)
                    .map(|segment| point_segment_distance(px, py, segment[0], segment[1]))
                    .fold(f64::INFINITY, f64::min);
                if distance >= outer {
                    continue;
                }
                let coverage = if distance <= radius {
                    1.0
                } else {
                    ((outer - distance) / feather).clamp(0.0, 1.0)
                };
                let alpha = (color.3 as f64 * coverage).round() as u8;
                if alpha > 0 {
                    self.blend_pixel(x, y, (color.0, color.1, color.2, alpha));
                }
            }
        }
    }

    fn fill_circle(&mut self, center_x: f64, center_y: f64, radius: f64, color: (u8, u8, u8, u8)) {
        let feather = 0.55;
        let outer = radius + feather;
        for y in (center_y - outer - 1.0).floor().max(0.0) as i32
            ..=(center_y + outer + 1.0)
                .ceil()
                .min(self.height as f64 - 1.0) as i32
        {
            for x in (center_x - outer - 1.0).floor().max(0.0) as i32
                ..=(center_x + outer + 1.0).ceil().min(self.width as f64 - 1.0) as i32
            {
                let distance = ((x as f64 + 0.5 - center_x).powi(2)
                    + (y as f64 + 0.5 - center_y).powi(2))
                .sqrt();
                if distance >= outer {
                    continue;
                }
                let coverage = if distance <= radius {
                    1.0
                } else {
                    ((outer - distance) / feather).clamp(0.0, 1.0)
                };
                let alpha = (color.3 as f64 * coverage).round() as u8;
                if alpha > 0 {
                    self.blend_pixel(x, y, (color.0, color.1, color.2, alpha));
                }
            }
        }
    }

    fn fill_rect(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, color: (u8, u8, u8, u8)) {
        for y in y0.max(0)..=y1.min(self.height as i32 - 1) {
            for x in x0.max(0)..=x1.min(self.width as i32 - 1) {
                self.blend_pixel(x, y, color);
            }
        }
    }

    fn fill_rounded_rect(
        &mut self,
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        radius: i32,
        color: (u8, u8, u8, u8),
    ) {
        for y in y0..=y1 {
            for x in x0..=x1 {
                let cx = if x < x0 + radius {
                    x0 + radius
                } else if x > x1 - radius {
                    x1 - radius
                } else {
                    x
                };
                let cy = if y < y0 + radius {
                    y0 + radius
                } else if y > y1 - radius {
                    y1 - radius
                } else {
                    y
                };
                let dx = x - cx;
                let dy = y - cy;
                if dx * dx + dy * dy <= radius * radius {
                    self.blend_pixel(x, y, color);
                }
            }
        }
    }

    fn blend_pixel(&mut self, x: i32, y: i32, color: (u8, u8, u8, u8)) {
        if x < 0 || y < 0 || x as usize >= self.width || y as usize >= self.height {
            return;
        }
        let index = y as usize * self.width + x as usize;
        let dst = self.pixels[index];
        let sa = color.3 as f32 / 255.0;
        let da = dst.a as f32 / 255.0;
        let out_a = sa + da * (1.0 - sa);
        if out_a <= 0.0 {
            self.pixels[index] = Rgba8Pixel {
                r: 0,
                g: 0,
                b: 0,
                a: 0,
            };
            return;
        }
        let blend = |src: u8, dst: u8| {
            ((src as f32 * sa + dst as f32 * da * (1.0 - sa)) / out_a).round() as u8
        };
        self.pixels[index] = Rgba8Pixel {
            r: blend(color.0, dst.r),
            g: blend(color.1, dst.g),
            b: blend(color.2, dst.b),
            a: (out_a * 255.0).round() as u8,
        };
    }
}

#[cfg(test)]
pub fn make_tray_icon(history: &History) -> Image {
    Image::from_rgba8(render_tray_icon_buffer(history))
}

/// Raw RGBA tray pixels for StatusNotifier implementations.
pub fn make_tray_icon_rgba(history: &History) -> (Vec<u8>, u32, u32) {
    let buffer = render_tray_icon_buffer(history);
    (buffer.as_bytes().to_vec(), 32, 32)
}

fn render_tray_icon_buffer(history: &History) -> SharedPixelBuffer<Rgba8Pixel> {
    // StatusNotifier implementations usually render this at only 16–24 px.
    // A normal linear traffic chart becomes almost invisible at that size, so
    // the tray uses a purpose-built miniature: a full-canvas rounded chart tile,
    // peak-preserving buckets, and square-root scaling to keep small current
    // activity visible without hiding large spikes.
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(32, 32);
    {
        let pixels = buffer.make_mut_slice();
        let mut canvas = Canvas::new(pixels, 32, 32);
        canvas.clear((0, 0, 0, 0));
        canvas.fill_rounded_rect(1, 2, 30, 29, 6, (11, 25, 48, 246));
        canvas.fill_rounded_rect(2, 3, 29, 28, 5, (18, 38, 68, 210));

        canvas.fill_rect(3, 28, 28, 28, (92, 118, 164, 58));

        let mut values = history
            .iter()
            .rev()
            .take(48)
            .map(|sample| (sample.rx, sample.tx))
            .collect::<Vec<_>>();
        values.reverse();
        if values.len() == 1 {
            values.insert(0, values[0]);
        }
        if values.len() >= 2 {
            let max_value = values
                .iter()
                .map(|(rx, tx)| rx.max(*tx))
                .fold(1.0_f64, f64::max);
            draw_tray_series(&mut canvas, &values, max_value, true, (92, 166, 255, 255));
            draw_tray_series(&mut canvas, &values, max_value, false, (45, 224, 190, 255));
        } else {
            canvas.stroke_polyline(&[(4.0, 24.0), (28.0, 24.0)], 1.35, (92, 166, 255, 190));
            canvas.stroke_polyline(&[(4.0, 25.5), (28.0, 25.5)], 1.35, (45, 224, 190, 190));
        }
    }
    buffer
}

fn tray_bucketed(values: &[(f64, f64)], rx: bool, buckets: usize) -> Vec<f64> {
    if values.len() <= buckets {
        return values
            .iter()
            .map(|(down, up)| if rx { *down } else { *up })
            .collect();
    }
    (0..buckets)
        .map(|bucket| {
            let start = bucket * values.len() / buckets;
            let end = ((bucket + 1) * values.len() / buckets)
                .max(start + 1)
                .min(values.len());
            values[start..end]
                .iter()
                .map(|(down, up)| if rx { *down } else { *up })
                .fold(0.0_f64, f64::max)
        })
        .collect()
}

fn draw_tray_series(
    canvas: &mut Canvas<'_>,
    values: &[(f64, f64)],
    max_value: f64,
    rx: bool,
    line_color: (u8, u8, u8, u8),
) {
    let series = tray_bucketed(values, rx, 24);
    if series.len() < 2 {
        return;
    }
    let points = series
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let x = 4.0 + index as f64 * 24.0 / (series.len() - 1) as f64;
            let mut normalized = (*value / max_value).clamp(0.0, 1.0).sqrt();
            if *value > 0.0 {
                // Keep the lower of the two traffic series perceptible at tray size;
                // otherwise a much smaller upload/download line degenerates into the baseline.
                normalized = normalized.max(0.16);
            }
            let y = 26.0 - normalized * 20.0;
            (x, y.max(5.0))
        })
        .collect::<Vec<_>>();
    let dense = catmull_rom_points(&points, 3);
    canvas.stroke_polyline(&dense, 1.45, line_color);
    if let Some((x, y)) = dense.last() {
        canvas.fill_circle(*x, *y, 1.45, line_color);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dense_series_are_capped_for_raster_width() {
        let history = (0..10_000)
            .map(|index| TrafficSample {
                rx: index as f64,
                tx: 0.0,
                at: Instant::now(),
            })
            .collect::<History>();
        assert_eq!(series_values(&history, true, 520).len(), 520);
        assert_eq!(series_values(&history, true, 0).len(), 10_000);
    }

    #[test]
    fn tray_icon_is_compact_chart_with_visible_series() {
        let mut history = History::new();
        for index in 0..40 {
            history.push_back(TrafficSample {
                rx: 1000.0 + index as f64 * 20.0,
                tx: 500.0 + index as f64 * 10.0,
                at: Instant::now(),
            });
        }
        let image = make_tray_icon(&history);
        assert_eq!(image.size().width, 32);
        assert_eq!(image.size().height, 32);
        let pixels = image.to_rgba8().expect("tray chart should be rasterizable");
        let visible = pixels
            .as_slice()
            .iter()
            .filter(|pixel| pixel.a > 40)
            .count();
        assert!(
            visible > 80,
            "miniature chart should fill enough of the tray icon to remain visible"
        );
    }

    #[test]
    fn smoothing_preserves_series_shape() {
        let smoothed = smoothed_values(&[0.0, 10.0, 0.0]);
        assert_eq!(smoothed.len(), 3);
        assert!(smoothed[1] < 10.0);
        assert!(smoothed[0] > 0.0);
    }
}
