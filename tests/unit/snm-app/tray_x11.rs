use super::{LegacyIconFrame, rgba_to_scaled_bgrx};

#[test]
fn transparent_pixels_are_composited_to_tray_background() {
    let frame = LegacyIconFrame {
        rgba: vec![0, 0, 0, 0],
        width: 1,
        height: 1,
    };
    assert_eq!(
        rgba_to_scaled_bgrx(&frame, 1, 1, (23, 26, 33)),
        vec![33, 26, 23, 0]
    );
}

#[test]
fn opaque_pixels_scale_without_color_channel_swap() {
    let frame = LegacyIconFrame {
        rgba: vec![200, 100, 50, 255, 1, 2, 3, 255, 4, 5, 6, 255, 7, 8, 9, 255],
        width: 2,
        height: 2,
    };
    assert_eq!(
        &rgba_to_scaled_bgrx(&frame, 1, 1, (0, 0, 0))[..4],
        &[50, 100, 200, 0]
    );
}
