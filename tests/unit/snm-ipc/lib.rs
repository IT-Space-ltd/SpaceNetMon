use super::*;

#[test]
fn request_envelope_roundtrip() {
    let req = WireRequest {
        version: IPC_PROTOCOL_VERSION,
        command: IpcCommand::Status,
    };
    let mut bytes = Vec::new();
    write_frame(&mut bytes, &req).unwrap();
    let decoded: WireRequest = read_frame(&bytes[..]).unwrap();
    assert_eq!(decoded.version, IPC_PROTOCOL_VERSION);
    assert!(matches!(decoded.command, IpcCommand::Status));
}

#[test]
fn oversized_length_is_rejected() {
    let bytes = (MAX_FRAME_BYTES + 1).to_le_bytes();
    let err = read_frame::<_, WireRequest>(&bytes[..]).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}
