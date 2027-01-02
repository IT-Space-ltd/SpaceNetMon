use super::rgba_to_argb_network;

#[test]
fn rgba_converts_to_network_argb() {
    assert_eq!(
        rgba_to_argb_network(vec![0x11, 0x22, 0x33, 0x44]),
        vec![0x44, 0x11, 0x22, 0x33]
    );
}
