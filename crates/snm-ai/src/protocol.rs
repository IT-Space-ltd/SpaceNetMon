use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::io::{self, BufRead, Write};

pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;
pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_OUTPUT_TOKENS: u32 = 96;

pub const ERROR_PROTOCOL: &str = "protocol";
pub const ERROR_VERSION_MISMATCH: &str = "version_mismatch";
pub const ERROR_MODEL_MISSING: &str = "model_missing";
pub const ERROR_MODEL_CORRUPT: &str = "model_corrupt";
pub const ERROR_ENGINE_UNAVAILABLE: &str = "engine_unavailable";
pub const ERROR_INPUT_REJECTED: &str = "input_rejected";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Hello {
    pub version: String,
    pub build_id: String,
    #[serde(default)]
    pub protocol: u16,
    #[serde(default)]
    pub isolation: String,
    #[serde(default)]
    pub isolation_detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RewriteLimits {
    #[serde(default)]
    pub max_input_bytes: Option<u32>,
    #[serde(default)]
    pub max_output_tokens: Option<u32>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Rewrite {
    pub id: u64,
    pub masked_text: String,
    pub prompt_version: String,
    #[serde(default)]
    pub limits: RewriteLimits,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RewriteResult {
    pub id: u64,
    pub text: String,
    pub tokens: u32,
    pub ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorMessage {
    #[serde(default)]
    pub id: Option<u64>,
    pub code: String,
    #[serde(default)]
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Hello(Hello),
    Rewrite(Rewrite),
    Result(RewriteResult),
    Error(ErrorMessage),
}

impl Message {
    pub fn message_type(&self) -> &'static str {
        match self {
            Self::Hello(_) => "hello",
            Self::Rewrite(_) => "rewrite",
            Self::Result(_) => "result",
            Self::Error(_) => "error",
        }
    }

    pub fn error(id: Option<u64>, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Error(ErrorMessage {
            id,
            code: code.into(),
            message: message.into(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtocolParseError {
    MalformedJson(String),
    MissingType,
    UnknownType(String),
    InvalidMessage {
        message_type: String,
        reason: String,
    },
}

impl Display for ProtocolParseError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MalformedJson(error) => write!(formatter, "malformed JSON message: {error}"),
            Self::MissingType => formatter.write_str("JSON message has no string `type` field"),
            Self::UnknownType(message_type) => {
                write!(formatter, "unknown protocol message type {message_type:?}")
            }
            Self::InvalidMessage {
                message_type,
                reason,
            } => write!(formatter, "invalid {message_type} message: {reason}"),
        }
    }
}

impl Error for ProtocolParseError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtocolEncodeError {
    Serialize(String),
    Oversized { len: usize, limit: usize },
}

impl Display for ProtocolEncodeError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Serialize(error) => {
                write!(formatter, "could not serialize protocol message: {error}")
            }
            Self::Oversized { len, limit } => write!(
                formatter,
                "encoded protocol message is {len} bytes, over the {limit}-byte limit"
            ),
        }
    }
}

impl Error for ProtocolEncodeError {}

fn typed_value(message_type: &str, value: Value) -> Result<Value, ProtocolEncodeError> {
    let Value::Object(mut object) = value else {
        return Err(ProtocolEncodeError::Serialize(
            "protocol payload did not serialize as an object".to_string(),
        ));
    };
    object.insert("type".to_string(), Value::String(message_type.to_string()));
    Ok(Value::Object(object))
}

pub fn message_value(message: &Message) -> Result<Value, ProtocolEncodeError> {
    match message {
        Message::Hello(payload) => typed_value(
            "hello",
            serde_json::to_value(payload)
                .map_err(|error| ProtocolEncodeError::Serialize(error.to_string()))?,
        ),
        Message::Rewrite(payload) => typed_value(
            "rewrite",
            serde_json::to_value(payload)
                .map_err(|error| ProtocolEncodeError::Serialize(error.to_string()))?,
        ),
        Message::Result(payload) => typed_value(
            "result",
            serde_json::to_value(payload)
                .map_err(|error| ProtocolEncodeError::Serialize(error.to_string()))?,
        ),
        Message::Error(payload) => typed_value(
            "error",
            serde_json::to_value(payload)
                .map_err(|error| ProtocolEncodeError::Serialize(error.to_string()))?,
        ),
    }
}

pub fn serialize_message(message: &Message) -> Result<Vec<u8>, ProtocolEncodeError> {
    let value = message_value(message)?;
    let encoded = serde_json::to_vec(&value)
        .map_err(|error| ProtocolEncodeError::Serialize(error.to_string()))?;
    if encoded.len() > MAX_MESSAGE_BYTES {
        return Err(ProtocolEncodeError::Oversized {
            len: encoded.len(),
            limit: MAX_MESSAGE_BYTES,
        });
    }
    Ok(encoded)
}

fn decode_payload<T>(message_type: &str, value: Value) -> Result<T, ProtocolParseError>
where
    T: for<'de> Deserialize<'de>,
{
    serde_json::from_value(value).map_err(|error| ProtocolParseError::InvalidMessage {
        message_type: message_type.to_string(),
        reason: error.to_string(),
    })
}

pub fn parse_message(bytes: &[u8]) -> Result<Message, ProtocolParseError> {
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(ProtocolParseError::MalformedJson(format!(
            "message is {} bytes, over the {MAX_MESSAGE_BYTES}-byte limit",
            bytes.len()
        )));
    }
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|error| ProtocolParseError::MalformedJson(error.to_string()))?;
    let Some(message_type) = value
        .get("type")
        .and_then(Value::as_str)
        .map(str::to_string)
    else {
        return Err(ProtocolParseError::MissingType);
    };
    match message_type.as_str() {
        "hello" => decode_payload::<Hello>(&message_type, value).map(Message::Hello),
        "rewrite" => decode_payload::<Rewrite>(&message_type, value).map(Message::Rewrite),
        "result" => decode_payload::<RewriteResult>(&message_type, value).map(Message::Result),
        "error" => decode_payload::<ErrorMessage>(&message_type, value).map(Message::Error),
        unknown => Err(ProtocolParseError::UnknownType(unknown.to_string())),
    }
}

#[derive(Debug)]
pub enum LineReadError {
    Io(io::Error),
    Oversized { limit: usize },
    UnexpectedEof { bytes: usize },
}

impl Display for LineReadError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(
                formatter,
                "I/O error while reading a protocol line: {error}"
            ),
            Self::Oversized { limit } => {
                write!(formatter, "protocol line exceeded the {limit}-byte limit")
            }
            Self::UnexpectedEof { bytes } => write!(
                formatter,
                "input ended after {bytes} bytes without a newline"
            ),
        }
    }
}

impl Error for LineReadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// Read one newline-delimited message with a hard memory bound. `BufRead`
/// buffering keeps the one-byte logical loop cheap; the oversized remainder is
/// discarded incrementally so a hostile peer cannot allocate memory in either
/// process. If the peer never terminates the line, the caller's normal idle or
/// process teardown bound still applies because this function does not allocate.
pub fn read_limited_line<R: BufRead>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<Vec<u8>>, LineReadError> {
    let mut out = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        let count = reader.read(&mut byte).map_err(LineReadError::Io)?;
        if count == 0 {
            if out.is_empty() {
                return Ok(None);
            }
            return Err(LineReadError::UnexpectedEof { bytes: out.len() });
        }
        if byte[0] == b'\n' {
            return Ok(Some(out));
        }
        if out.len() >= limit {
            let mut discard = [0_u8; 1];
            loop {
                let discarded = reader.read(&mut discard).map_err(LineReadError::Io)?;
                if discarded == 0 || discard[0] == b'\n' {
                    break;
                }
            }
            return Err(LineReadError::Oversized { limit });
        }
        out.push(byte[0]);
    }
}

pub fn write_message<W: Write>(writer: &mut W, message: &Message) -> io::Result<()> {
    let encoded = serialize_message(message)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    writer.write_all(&encoded)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    fn sample_rewrite() -> Message {
        Message::Rewrite(Rewrite {
            id: 7,
            masked_text: "A masked finding sentence.".to_string(),
            prompt_version: "plain-v1".to_string(),
            limits: RewriteLimits {
                max_input_bytes: Some(4096),
                max_output_tokens: Some(96),
                timeout_ms: Some(15_000),
            },
        })
    }

    #[test]
    fn protocol_messages_round_trip_and_ignore_unknown_fields() {
        for message in [
            Message::Hello(Hello {
                version: "1.0.2".to_string(),
                build_id: "build".to_string(),
                protocol: PROTOCOL_VERSION,
                isolation: "linux-seccomp".to_string(),
                isolation_detail: "detail".to_string(),
            }),
            sample_rewrite(),
            Message::Result(RewriteResult {
                id: 7,
                text: "Rewritten.".to_string(),
                tokens: 2,
                ms: 11,
            }),
            Message::error(Some(7), ERROR_PROTOCOL, "bad input"),
        ] {
            let encoded = serialize_message(&message).expect("message serializes");
            assert!(encoded.len() <= MAX_MESSAGE_BYTES);
            let mut value: Value = serde_json::from_slice(&encoded).expect("encoded JSON parses");
            value
                .as_object_mut()
                .expect("message object")
                .insert("future_extension".to_string(), Value::from(true));
            let encoded = serde_json::to_vec(&value).expect("extended value serializes");
            assert_eq!(parse_message(&encoded), Ok(message));
        }
    }

    #[test]
    fn unknown_missing_and_malformed_types_are_protocol_errors() {
        assert_eq!(
            parse_message(br#"{"type":"explode","id":1}"#),
            Err(ProtocolParseError::UnknownType("explode".to_string()))
        );
        assert_eq!(
            parse_message(br#"{"id":1}"#),
            Err(ProtocolParseError::MissingType)
        );
        assert!(matches!(
            parse_message(b"not json"),
            Err(ProtocolParseError::MalformedJson(_))
        ));
        assert!(matches!(
            parse_message(br#"{"type":"rewrite","id":"wrong"}"#),
            Err(ProtocolParseError::InvalidMessage { .. })
        ));
    }

    #[test]
    fn line_reader_enforces_size_without_large_allocation() {
        let oversized = vec![b'x'; MAX_MESSAGE_BYTES + 32];
        let mut input = oversized.clone();
        input.push(b'\n');
        input.extend_from_slice(b"{}\n");
        let mut reader = BufReader::new(input.as_slice());
        assert!(matches!(
            read_limited_line(&mut reader, MAX_MESSAGE_BYTES),
            Err(LineReadError::Oversized { .. })
        ));
        assert_eq!(
            read_limited_line(&mut reader, MAX_MESSAGE_BYTES).expect("next line reads"),
            Some(b"{}".to_vec())
        );

        let mut eof_reader = BufReader::new(b"unterminated".as_slice());
        assert!(matches!(
            read_limited_line(&mut eof_reader, MAX_MESSAGE_BYTES),
            Err(LineReadError::UnexpectedEof { bytes: 12 })
        ));
    }

    #[test]
    fn encoder_refuses_oversized_output() {
        let message = Message::Rewrite(Rewrite {
            id: 1,
            masked_text: "x".repeat(MAX_MESSAGE_BYTES),
            prompt_version: "plain-v1".to_string(),
            limits: RewriteLimits::default(),
        });
        assert!(matches!(
            serialize_message(&message),
            Err(ProtocolEncodeError::Oversized { .. })
        ));
    }
}
