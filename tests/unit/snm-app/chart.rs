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
pub fn make_tray_icon(history: &History) -> Image {
    Image::from_rgba8(render_tray_icon_buffer(history))
}
