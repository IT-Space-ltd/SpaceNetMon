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
    let default_sample = TrafficSample::default();
    assert_eq!(default_sample.rx, 0.0);
    assert_eq!(default_sample.tx, 0.0);
    assert!(default_sample.at <= Instant::now());

    let smoothed = smoothed_values(&[0.0, 10.0, 0.0]);
    assert_eq!(smoothed.len(), 3);
    assert!(smoothed[1] < 10.0);
    assert!(smoothed[0] > 0.0);
}
#[test]
fn main_chart_renders_dark_and_light_series_and_push_history_bounds_age_and_len() {
    let mut history = History::new();
    let old = Instant::now()
        .checked_sub(std::time::Duration::from_secs(2 * 60 * 60 + 301))
        .expect("old instant");
    history.push_back(TrafficSample {
        rx: 9999.0,
        tx: 9999.0,
        at: old,
    });
    push_history(&mut history, 100.0, 40.0);
    assert_eq!(history.len(), 1);
    for _ in 0..10_100 {
        push_history(&mut history, 100.0, 40.0);
    }
    assert_eq!(history.len(), 10_000);

    let small = history.iter().take(20).cloned().collect::<History>();
    for dark in [false, true] {
        let image = render_chart_sized(&small, dark, 120, 60);
        assert_eq!(image.size().width, 120);
        assert_eq!(image.size().height, 60);
        let pixels = image.to_rgba8().expect("main chart rasterizes");
        assert!(pixels.as_slice().iter().any(|pixel| pixel.a > 0));
    }
}

#[test]
fn curve_and_distance_helpers_handle_degenerate_inputs() {
    assert_eq!(catmull_rom_points(&[(2.0, 3.0)], 8), vec![(2.0, 3.0)]);
    assert_eq!(
        point_segment_distance(4.0, 4.0, (2.0, 2.0), (2.0, 2.0)),
        2.0_f64.hypot(2.0)
    );
    let clamped = point_segment_distance(10.0, 0.0, (0.0, 0.0), (5.0, 0.0));
    assert_eq!(clamped, 5.0);
}

#[test]
fn canvas_edge_clipping_and_shape_helpers_are_bounded() {
    let mut pixels = vec![
        Rgba8Pixel {
            r: 0,
            g: 0,
            b: 0,
            a: 0,
        };
        16
    ];
    {
        let mut canvas = Canvas::new(&mut pixels, 4, 4);
        canvas.hline(20, (255, 0, 0, 255));
        canvas.vline(20, (255, 0, 0, 255));
        canvas.fill_rect(-10, -10, 10, 10, (10, 20, 30, 255));
        canvas.fill_rounded_rect(0, 0, 3, 3, 2, (40, 50, 60, 128));
        canvas.fill_circle(1.5, 1.5, 1.0, (70, 80, 90, 128));
        canvas.stroke_polyline(&[(0.0, 0.0), (3.0, 3.0)], 1.0, (100, 110, 120, 200));
        canvas.stroke_polyline(&[(0.0, 0.0)], 1.0, (100, 110, 120, 200));
    }
    assert!(pixels.iter().any(|pixel| pixel.a > 0));
}

#[test]
fn tray_bucketing_preserves_short_series_without_resampling() {
    let values = [(1.0, 4.0), (2.0, 3.0)];
    assert_eq!(tray_bucketed(&values, true, 32), vec![1.0, 2.0]);
    assert_eq!(tray_bucketed(&values, false, 32), vec![4.0, 3.0]);
}

pub fn make_tray_icon(history: &History) -> Image {
    Image::from_rgba8(render_tray_icon_buffer(history))
}
